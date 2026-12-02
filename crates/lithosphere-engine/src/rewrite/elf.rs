use super::*;
pub(super) fn build(image: &Image, r: &Request, payload: &[u8]) -> Result<Built> {
    let old = &image.bytes;
    if range(old, 0, 6)? != b"\x7fELF\x02\x01" || !matches!(u16le(old, 16)?, 2 | 3) {
        return Err(bad("ELF append requires ELF64LE ET_EXEC/ET_DYN"));
    }
    let phoff = usize::try_from(u64le(old, 32)?).map_err(|_| bad("ELF phoff exceeds host"))?;
    let phnum = u16le(old, 56)? as usize;
    let shoff = usize::try_from(u64le(old, 40)?).map_err(|_| bad("ELF shoff exceeds host"))?;
    let shnum = u16le(old, 60)? as usize;
    let stridx = u16le(old, 62)? as usize;
    if u16le(old, 54)? != 56
        || u16le(old, 58)? != 64
        || phnum == 0
        || phnum > 128
        || shnum == 0
        || shnum >= 4096
        || stridx >= shnum
    {
        return Err(bad(
            "ELF append requires bounded ordinary program/section headers and shstrtab indices",
        ));
    }
    range(old, phoff, phnum * 56)?;
    let mut sections = range(old, shoff, shnum * 64)?.to_vec();
    let mut alignment = 4096;
    let mut last_load = 0;
    let mut nulls = vec![];
    for i in 0..phnum {
        let h = phoff + i * 56;
        match u32le(old, h)? {
            1 => {
                last_load = i;
                alignment = alignment.max(u64le(old, h + 48)?);
            }
            0 => nulls.push(i),
            _ => {}
        }
    }
    let slot = nulls.into_iter().find(|i| *i > last_load);
    if !r.at.address.0.is_multiple_of(alignment) {
        return Err(bad(
            "ELF destination must match maximum segment/page alignment",
        ));
    }
    let offset = align(old.len() as u64, alignment)? as usize;
    let mut bytes = old.clone();
    extend(&mut bytes, offset + payload.len(), old.len())?;
    bytes[offset..offset + payload.len()].copy_from_slice(payload);
    let flags = 4
        | if r.permissions.contains('w') { 2 } else { 0 }
        | if r.permissions.contains('x') { 1 } else { 0 };
    let write_load = |data: &mut [u8], header: usize, length: usize| -> Result<()> {
        data[header..header + 56].fill(0);
        put32(data, header, 1)?;
        put32(data, header + 4, flags)?;
        r.at.address
            .0
            .checked_add(length as u64)
            .ok_or_else(|| bad("ELF mapped payload/headers overflow"))?;
        for (field, value) in [
            (8, offset as u64),
            (16, r.at.address.0),
            (24, r.at.address.0),
            (32, length as u64),
            (40, length as u64),
            (48, alignment),
        ] {
            put64(data, header + field, value)?;
        }
        Ok(())
    };
    if let Some(slot) = slot {
        write_load(&mut bytes, phoff + slot * 56, payload.len())?;
    } else {
        // A normal linked image need not reserve header slack. Relocate only the
        // program-header metadata into the new load segment, preserving all old
        // PT_LOAD addresses/offsets and making PT_PHDR describe the actual table.
        let mut headers = range(old, phoff, phnum * 56)?.to_vec();
        let existing = (0..phnum)
            .filter(|i| u32le(&headers, i * 56).ok() == Some(6))
            .collect::<Vec<_>>();
        if existing.len() > 1 {
            return Err(bad("multiple PT_PHDR entries are unsupported"));
        }
        let phdr = if let Some(index) = existing.first() {
            *index * 56
        } else {
            headers.splice(0..0, vec![0; 56]);
            0
        };
        let load = headers.len();
        headers.resize(load + 56, 0);
        if headers.len() / 56 > 128 {
            return Err(bad("grown ELF program header count exceeds128"));
        }
        let table = align(bytes.len() as u64, 8)? as usize;
        let table_address =
            r.at.address
                .0
                .checked_add((table - offset) as u64)
                .ok_or_else(|| bad("PT_PHDR address overflows"))?;
        headers[phdr..phdr + 56].fill(0);
        put32(&mut headers, phdr, 6)?;
        put32(&mut headers, phdr + 4, 4)?;
        let length = headers.len() as u64;
        for (field, value) in [
            (8, table as u64),
            (16, table_address),
            (24, table_address),
            (32, length),
            (40, length),
            (48, 8),
        ] {
            put64(&mut headers, phdr + field, value)?;
        }
        let segment_size = table + headers.len() - offset;
        write_load(&mut headers, load, segment_size)?;
        extend(&mut bytes, table + headers.len(), old.len())?;
        bytes[table..].copy_from_slice(&headers);
        put64(&mut bytes, 32, table as u64)?;
        put16(&mut bytes, 56, (headers.len() / 56) as u16)?;
    }
    let strh = stridx * 64;
    if u32le(&sections, strh + 4)? != 3 {
        return Err(bad("ELF shstrtab must be a string table"));
    }
    let strings_at = usize::try_from(u64le(&sections, strh + 24)?)
        .map_err(|_| bad("ELF string offset exceeds host"))?;
    let strings_size = usize::try_from(u64le(&sections, strh + 32)?)
        .map_err(|_| bad("ELF string size exceeds host"))?;
    if strings_size > 65536 || u64le(&sections, strh + 8)? & 2 != 0 {
        return Err(bad("ELF shstrtab must be bounded and nonallocated"));
    }
    let mut strings = range(old, strings_at, strings_size)?.to_vec();
    if strings.first() != Some(&0) || strings.last() != Some(&0) {
        return Err(bad("ELF shstrtab lacks null bounds"));
    }
    let name = strings.len();
    strings.extend_from_slice(r.name.as_bytes());
    strings.push(0);
    let new_strings = bytes.len();
    extend(&mut bytes, new_strings + strings.len(), old.len())?;
    bytes[new_strings..].copy_from_slice(&strings);
    put64(&mut sections, strh + 24, new_strings as u64)?;
    put64(&mut sections, strh + 32, strings.len() as u64)?;
    let added = sections.len();
    sections.resize(added + 64, 0);
    put32(&mut sections, added, name as u64)?;
    put32(&mut sections, added + 4, 1)?;
    put64(
        &mut sections,
        added + 8,
        2 | if r.permissions.contains('w') { 1 } else { 0 }
            | if r.permissions.contains('x') { 4 } else { 0 },
    )?;
    put64(&mut sections, added + 16, r.at.address.0)?;
    put64(&mut sections, added + 24, offset as u64)?;
    put64(&mut sections, added + 32, payload.len() as u64)?;
    put64(
        &mut sections,
        added + 48,
        if image.info.architecture == "aarch64" {
            4
        } else {
            1
        },
    )?;
    let table = align(bytes.len() as u64, 8)? as usize;
    extend(&mut bytes, table + sections.len(), old.len())?;
    bytes[table..].copy_from_slice(&sections);
    put64(&mut bytes, 40, table as u64)?;
    put16(&mut bytes, 60, (shnum + 1) as u16)?;
    Ok(Built{bytes,offset,profile:"elf64le-append-load-section-v1",checksum:"ELF has no required whole-file checksum; existing build IDs remain source identifiers",signature:"No platform signature generated or verified; external/detached signatures may be invalidated"})
}
