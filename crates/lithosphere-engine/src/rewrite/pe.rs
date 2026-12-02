use super::*;
pub(super) fn build(image: &Image, r: &Request, payload: &[u8]) -> Result<Built> {
    let old = &image.bytes;
    let pe = u32le(old, 0x3c)? as usize;
    if range(old, pe, 4)? != b"PE\0\0" {
        return Err(bad("PE signature missing"));
    }
    let coff = pe + 4;
    let count = u16le(old, coff + 2)? as usize;
    let optional = coff + 20;
    let optional_size = u16le(old, coff + 16)? as usize;
    if count == 0 || count >= 96 || optional_size < 112 || u16le(old, optional)? != 0x20b {
        return Err(bad(
            "PE append requires bounded PE32+ section/optional headers",
        ));
    }
    range(old, optional, optional_size)?;
    let dirs = u32le(old, optional + 108)? as usize;
    if dirs > 16 || 112 + dirs * 8 > optional_size {
        return Err(bad("PE optional directory extent differs"));
    }
    if dirs > 4
        && (u32le(old, optional + 112 + 4 * 8)? != 0 || u32le(old, optional + 116 + 4 * 8)? != 0)
    {
        return Err(bad("signed/certificate-bearing PE growth requires unsupported certificate relocation; original certificate is preserved"));
    }
    let base = u64le(old, optional + 24)?;
    let section_alignment = u32le(old, optional + 32)? as u64;
    let file_alignment = u32le(old, optional + 36)? as u64;
    if section_alignment < 4096 || file_alignment < 512 || file_alignment > section_alignment {
        return Err(bad("PE append requires ordinary page/file alignments"));
    }
    align(0, section_alignment)?;
    align(0, file_alignment)?;
    let rva =
        r.at.address
            .0
            .checked_sub(base)
            .ok_or_else(|| bad("PE destination precedes image base"))?;
    if !rva.is_multiple_of(section_alignment) {
        return Err(bad("PE destination requires SectionAlignment"));
    }
    let table = optional + optional_size;
    range(old, table, count * 40)?;
    let added = table + count * 40;
    let headers = u32le(old, optional + 60)? as usize;
    let mut first_raw = old.len();
    for i in 0..count {
        let h = table + i * 40;
        let offset = u32le(old, h + 20)? as usize;
        if u32le(old, h + 16)? > 0 {
            first_raw = first_raw.min(offset);
        }
    }
    if added + 40 > headers
        || added + 40 > first_raw
        || range(old, added, 40)?.iter().any(|b| *b != 0)
    {
        return Err(bad(
            "PE has no zero section-header capacity; shifting existing sections is unsupported",
        ));
    }
    let offset = align(old.len() as u64, file_alignment)? as usize;
    let raw_size = align(payload.len() as u64, file_alignment)?;
    let image_size = align(rva + payload.len() as u64, section_alignment)?;
    let mut bytes = old.clone();
    extend(&mut bytes, offset + raw_size as usize, old.len())?;
    bytes[offset..offset + payload.len()].copy_from_slice(payload);
    bytes[added..added + 40].fill(0);
    bytes[added..added + r.name.len()].copy_from_slice(r.name.as_bytes());
    put32(&mut bytes, added + 8, payload.len() as u64)?;
    put32(&mut bytes, added + 12, rva)?;
    put32(&mut bytes, added + 16, raw_size)?;
    put32(&mut bytes, added + 20, offset as u64)?;
    let executable = r.permissions.contains('x');
    let flags = 0x40000000
        | if executable { 0x20000020 } else { 0x40 }
        | if r.permissions.contains('w') {
            0x80000000
        } else {
            0
        };
    put32(&mut bytes, added + 36, flags)?;
    put16(&mut bytes, coff + 2, (count + 1) as u16)?;
    put32(&mut bytes, optional + 56, image_size)?;
    let total = optional + if executable { 4 } else { 8 };
    put32(&mut bytes, total, u32le(old, total)? as u64 + raw_size)?;
    put32(&mut bytes, optional + 64, 0)?;
    Ok(Built {
        bytes,
        offset,
        profile: "pe32plus-append-section-v1",
        checksum: "PE CheckSum cleared; checked binary export must recompute it",
        signature: "No embedded certificate present; no platform signature generated or verified",
    })
}
