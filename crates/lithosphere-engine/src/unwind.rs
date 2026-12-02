//! Native unwind-range evidence. This does not execute CFA programs or walk a
//! live stack; language handlers, chained records and raw encodings stay visible.
use crate::{Address, Error, Image, Location, Result};
use gimli::{BaseAddresses, CieOrFde, EndianSlice, LittleEndian, UnwindSection};
use object::{Object, ObjectSection};
use serde::Serialize;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 65536;
#[derive(Debug, Serialize)]
pub struct Range {
    pub start: Location,
    pub end: Address,
    pub format: String,
    pub encoding: String,
    pub source_section: String,
    pub source_file_offset: Option<Address>,
    pub source_record_offset: Address,
    pub details: serde_json::Value,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub available: bool,
    pub complete: bool,
    pub capability: &'static str,
    pub records_scanned: usize,
    pub section_bytes: usize,
    pub ranges: Vec<Range>,
    pub diagnostics: Vec<Error>,
}
fn bad(message: impl std::fmt::Display) -> Error {
    Error::new("unwind_format", message.to_string())
}
fn limit() -> Error {
    Error::new(
        "unwind_limit",
        "unwind metadata exceeds its entry/byte budget",
    )
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| bad("unwind address overflows"))
}
fn bytes(data: &[u8], at: u64, count: u64) -> Result<&[u8]> {
    let end = add(at, count)?;
    data.get(
        usize::try_from(at).map_err(|_| bad("offset exceeds host"))?
            ..usize::try_from(end).map_err(|_| bad("extent exceeds host"))?,
    )
    .ok_or_else(|| bad("truncated unwind metadata"))
}
fn u16le(data: &[u8], at: u64) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(data, at, 2)?.try_into().unwrap()))
}
fn u32le(data: &[u8], at: u64) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(data, at, 4)?.try_into().unwrap()))
}
fn checkpoint(count: usize, cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        return Err(Error::new("cancelled", "unwind import cancelled"));
    }
    if count >= MAX_ENTRIES {
        return Err(limit());
    }
    Ok(())
}
fn tick(report: &mut Report, cancel: &dyn Fn() -> bool) -> Result<()> {
    checkpoint(report.records_scanned, cancel)?;
    report.records_scanned += 1;
    Ok(())
}
fn executable(image: &Image, start: u64, end: u64) -> Result<()> {
    if end <= start
        || !image.regions.iter().any(|r| {
            r.space == "virtual"
                && r.permissions.contains('x')
                && start >= r.start.0
                && r.end().is_ok_and(|e| end <= e)
        })
    {
        return Err(bad("unwind range is empty or leaves executable mappings"));
    }
    Ok(())
}
fn runtime_file(image: &Image, address: u64, count: usize) -> Result<(Vec<u8>, Address)> {
    if count > MAX_BYTES {
        return Err(limit());
    }
    let candidates: Vec<_> = image
        .regions
        .iter()
        .filter(|r| {
            r.space == "virtual"
                && address >= r.start.0
                && (address - r.start.0)
                    .checked_add(count as u64)
                    .is_some_and(|e| e <= r.file_size)
        })
        .collect();
    if candidates.len() != 1 {
        return Err(bad("unwind data must identify one file-backed mapping"));
    }
    let r = candidates[0];
    let offset = Address(add(r.file_offset.0, address - r.start.0)?);
    Ok((
        bytes(&image.bytes, offset.0, count as u64)?.to_vec(),
        offset,
    ))
}
fn push(report: &mut Report, image: &Image, entry: Range, cancel: &dyn Fn() -> bool) -> Result<()> {
    checkpoint(report.ranges.len(), cancel)?;
    executable(image, entry.start.address.0, entry.end.0)?;
    report.ranges.push(entry);
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Preserve target and original-file coordinates explicitly.
fn dwarf<'a, S: UnwindSection<EndianSlice<'a, LittleEndian>>>(
    image: &Image,
    section: S,
    bases: &BaseAddresses,
    name: &str,
    file_offset: Option<Address>,
    slide: i128,
    report: &mut Report,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    let mut entries = section.entries(bases);
    while let Some(entry) = entries.next().map_err(bad)? {
        tick(report, cancel)?;
        if let CieOrFde::Fde(partial) = entry {
            let fde = partial.parse(S::cie_from_offset).map_err(bad)?;
            let start = u64::try_from(fde.initial_address() as i128 + slide)
                .map_err(|_| bad("debug-frame address slide overflows"))?;
            let end = add(start, fde.len())?;
            let offset = fde.offset() as u64;
            push(
                report,
                image,
                Range {
                    start: Location {
                        space: "virtual".into(),
                        address: Address(start),
                    },
                    end: Address(end),
                    format: name.into(),
                    encoding: format!("{:?}", fde.cie().fde_address_encoding()),
                    source_section: name.into(),
                    source_file_offset: file_offset.map(|f| Address(f.0 + offset)),
                    source_record_offset: Address(offset),
                    details: serde_json::json!({"cie_offset":fde.cie().offset(),"return_address_register":fde.cie().return_address_register().0,"address_size":fde.cie().address_size(),"signal_trampoline":fde.cie().is_signal_trampoline()}),
                },
                cancel,
            )?;
        }
    }
    Ok(())
}
fn pe(
    image: &Image,
    file: &object::File<'_>,
    report: &mut Report,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    use object::endian::LittleEndian as LE;
    let directory = match file {
        object::File::Pe64(pe) => pe
            .data_directories()
            .get(object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
            .map(|d| (d.virtual_address.get(LE) as u64, d.size.get(LE) as usize)),
        _ => None,
    };
    let Some((rva, size)) = directory.filter(|(r, s)| *r != 0 && *s != 0) else {
        return Ok(());
    };
    if size > MAX_BYTES {
        return Err(limit());
    }
    let base = image.info.load_base.unwrap_or_default().0;
    let (data, source) = runtime_file(image, add(base, rva)?, size)?;
    report.available = true;
    let stride = match image.info.architecture.as_str() {
        "x86_64" => 12,
        "aarch64" => 8,
        _ => {
            report.complete = false;
            report.diagnostics.push(Error::new(
                "unsupported_unwind",
                "PE unwind architecture is unavailable",
            ));
            return Ok(());
        }
    };
    if data.len() % stride != 0 || data.len() / stride > MAX_ENTRIES {
        return Err(bad("PE runtime-function table has an invalid extent"));
    }
    let mut previous = None;
    for (index, row) in data.chunks_exact(stride).enumerate() {
        tick(report, cancel)?;
        let begin = u32le(row, 0)? as u64;
        if previous.is_some_and(|p| begin <= p) {
            return Err(bad("PE runtime functions are not strictly ordered"));
        }
        previous = Some(begin);
        let (length, encoding, details) = if stride == 12 {
            let end = u32le(row, 4)? as u64;
            let unwind = u32le(row, 8)? as u64;
            if end <= begin || unwind & 3 != 0 {
                return Err(bad("invalid x64 unwind RVA/range"));
            }
            let (header, _) = runtime_file(image, add(base, unwind)?, 4)?;
            let version = header[0] & 7;
            let flags = header[0] >> 3;
            let count = header[2] as usize;
            let code_bytes = 4 + count.div_ceil(2) * 4;
            let extra = if flags & 4 != 0 {
                12
            } else if flags & 3 != 0 {
                4
            } else {
                0
            };
            let (raw, _) = runtime_file(image, add(base, unwind)?, code_bytes + extra)?;
            if flags & 4 != 0 && flags & 3 != 0 {
                return Err(bad("chained x64 unwind info also declares a handler"));
            }
            if !matches!(version, 1 | 2) {
                report.complete = false;
                report.diagnostics.push(Error::new(
                    "unsupported_unwind",
                    format!("x64 unwind version{version} is retained as range evidence only"),
                ));
            }
            (
                end - begin,
                format!("x64-unwind-v{version}"),
                serde_json::json!({"unwind_rva":Address(unwind),"flags":flags,"prologue_bytes":header[1],"code_slots":count,"frame_register":header[3]&15,"frame_offset_units16":header[3]>>4,"raw":crate::hex(&raw),"handler_rva":if flags&3!=0{Some(Address(u32le(&raw,code_bytes as u64)?as u64))}else{None}}),
            )
        } else {
            let value = u32le(row, 4)?;
            let flag = value & 3;
            match flag {
                1 | 2 => {
                    let words = (value >> 2) & 0x7ff;
                    if words == 0 {
                        return Err(bad("empty packed ARM64 unwind range"));
                    }
                    (
                        u64::from(words) * 4,
                        format!("arm64-packed-{flag}"),
                        serde_json::json!({"packed_word":format!("{value:08x}"),"floating_registers":(value>>13)&7,"integer_registers":(value>>16)&15,"homes_parameters":value&(1<<20)!=0,"chain_return":(value>>21)&3,"frame_units16":value>>23}),
                    )
                }
                0 => {
                    let xdata = value as u64;
                    let (header, _) = runtime_file(image, add(base, xdata)?, 4)?;
                    let bits = u32le(&header, 0)?;
                    let words = bits & 0x3ffff;
                    let version = (bits >> 18) & 3;
                    if words == 0 {
                        return Err(bad("empty ARM64 xdata range"));
                    }
                    if version != 0 {
                        report.complete = false;
                        report.diagnostics.push(Error::new(
                            "unsupported_unwind",
                            format!(
                                "ARM64 unwind version{version} is retained as range evidence only"
                            ),
                        ));
                    }
                    (
                        u64::from(words) * 4,
                        "arm64-xdata".into(),
                        serde_json::json!({"xdata_rva":Address(xdata),"header":format!("{bits:08x}"),"version":version,"exception_handler":bits&(1<<20)!=0,"single_epilogue":bits&(1<<21)!=0,"epilogue_count_field":(bits>>22)&31,"code_words_field":bits>>27}),
                    )
                }
                _ => return Err(bad("reserved ARM64 packed-unwind flag")),
            }
        };
        push(
            report,
            image,
            Range {
                start: Location {
                    space: "virtual".into(),
                    address: Address(add(base, begin)?),
                },
                end: Address(add(add(base, begin)?, length)?),
                format: "pe-runtime-function".into(),
                encoding,
                source_section: "exception-directory".into(),
                source_file_offset: Some(Address(source.0 + index as u64 * stride as u64)),
                source_record_offset: Address(index as u64 * stride as u64),
                details,
            },
            cancel,
        )?;
    }
    Ok(())
}

fn compact(
    image: &Image,
    data: &[u8],
    file_offset: Option<Address>,
    report: &mut Report,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    if u32le(data, 0)? != 1 {
        return Err(bad("unsupported compact-unwind version"));
    }
    let common = u32le(data, 4)? as u64;
    let common_count = u32le(data, 8)? as u64;
    let index = u32le(data, 20)? as u64;
    let count = u32le(data, 24)? as u64;
    if common_count > MAX_ENTRIES as u64 || count > MAX_ENTRIES as u64 {
        return Err(limit());
    }
    bytes(data, common, common_count * 4)?;
    bytes(data, index, count * 12)?;
    if count < 1 {
        return Err(bad("compact-unwind index lacks sentinel"));
    }
    let base = image.info.load_base.unwrap_or_default().0;
    let mut previous = None;
    for page in 0..count - 1 {
        tick(report, cancel)?;
        let row = index + page * 12;
        let first = u32le(data, row)? as u64;
        let next = u32le(data, row + 12)? as u64;
        let at = u32le(data, row + 4)? as u64;
        if next < first || previous.is_some_and(|p| first < p) {
            return Err(bad("compact-unwind index is not ordered"));
        }
        previous = Some(next);
        if at == 0 {
            continue;
        }
        let kind = u32le(data, at)?;
        let entries = add(at, u16le(data, at + 4)? as u64)?;
        let n = u16le(data, at + 6)? as u64;
        if n > MAX_ENTRIES as u64 {
            return Err(limit());
        }
        let stride = match kind {
            2 => 8,
            3 => 4,
            _ => return Err(bad("unsupported compact-unwind page kind")),
        };
        bytes(data, entries, n * stride)?;
        let mut decoded = Vec::new();
        for item in 0..n {
            tick(report, cancel)?;
            let offset = entries + item * stride;
            let value = u32le(data, offset)?;
            let (start, encoding) = if kind == 2 {
                (value as u64, u32le(data, offset + 4)?)
            } else {
                let i = (value >> 24) as u64;
                let enc = if i < common_count {
                    u32le(data, common + i * 4)?
                } else {
                    let local = u16le(data, at + 10)? as u64;
                    if i - common_count >= local {
                        return Err(bad("compact-unwind encoding index exceeds page table"));
                    }
                    u32le(
                        data,
                        add(at, u16le(data, at + 8)? as u64)? + (i - common_count) * 4,
                    )?
                };
                (add(first, (value & 0xffffff) as u64)?, enc)
            };
            if start < first
                || start >= next
                || decoded.last().is_some_and(|(last, _, _)| start <= *last)
            {
                return Err(bad(
                    "compact-unwind function offsets are not ordered within page",
                ));
            }
            decoded.push((start, encoding, offset));
        }
        for item in 0..decoded.len() {
            let (start, encoding, offset) = decoded[item];
            let end = decoded.get(item + 1).map_or(next, |r| r.0);
            push(
                report,
                image,
                Range {
                    start: Location {
                        space: "virtual".into(),
                        address: Address(add(base, start)?),
                    },
                    end: Address(add(base, end)?),
                    format: "macho-compact".into(),
                    encoding: format!("{encoding:08x}"),
                    source_section: "__unwind_info".into(),
                    source_file_offset: file_offset.map(|f| Address(f.0 + offset)),
                    source_record_offset: Address(offset),
                    details: serde_json::json!({"second_level_kind":kind,"personality_index":(encoding>>28)&3,"has_lsda":encoding&(1<<30)!=0,"range_only":true,"unwind_available":encoding!=0}),
                },
                cancel,
            )?;
        }
    }
    Ok(())
}

pub fn import(image: &Image, cancel: &dyn Fn() -> bool) -> Result<Report> {
    checkpoint(0, cancel)?;
    let mut report = Report {
        artifact_sha256: image.info.artifact_sha256.clone(),
        available: false,
        complete: true,
        capability: "unwind_ranges_and_encoding_evidence",
        records_scanned: 0,
        section_bytes: 0,
        ranges: vec![],
        diagnostics: vec![],
    };
    if image.info.format == "raw" {
        return Ok(report);
    }
    if image.info.relocatable {
        report.complete = false;
        report.diagnostics.push(Error::new(
            "unwind_placement",
            "linked section placement is required for executable unwind ranges",
        ));
        return Ok(report);
    }
    if image.info.bits != 64 || image.info.endianness != "little" {
        return Err(Error::new(
            "unsupported_unwind",
            "unwind range profile requires little-endian64",
        ));
    }
    let file = object::File::parse(image.object_bytes()).map_err(bad)?;
    if image.info.format == "pe" {
        pe(image, &file, &mut report, cancel)?;
        return Ok(report);
    }
    for section in file.sections() {
        let name = section.name().map_err(bad)?;
        if !matches!(
            name,
            ".eh_frame" | "__eh_frame" | ".debug_frame" | "__debug_frame" | "__unwind_info"
        ) {
            continue;
        }
        if section.size() > MAX_BYTES as u64 {
            return Err(limit());
        }
        report.section_bytes = report
            .section_bytes
            .checked_add(section.size() as usize)
            .filter(|n| *n <= 32 * 1024 * 1024)
            .ok_or_else(limit)?;
        report.available = true;
        let file_offset = section
            .file_range()
            .map(|(o, _)| Address(o + image.object_offset as u64));
        let runtime = image
            .sections
            .iter()
            .find(|s| s.index == section.index().0)
            .map(|s| s.location.address.0)
            .unwrap_or(section.address());
        let raw = section.data().map_err(bad)?;
        let bases = BaseAddresses::default().set_eh_frame(runtime).set_text(
            image
                .sections
                .iter()
                .find(|s| matches!(s.name.as_str(), ".text" | "__text"))
                .map_or(0, |s| s.location.address.0),
        );
        if name == "__unwind_info" {
            compact(image, raw, file_offset, &mut report, cancel)?;
        } else if matches!(name, ".eh_frame" | "__eh_frame") {
            let (data, _) = runtime_file(image, runtime, raw.len())?;
            if image.relocations.iter().any(|r| {
                !r.is_applied()
                    && r.location.space == "virtual"
                    && r.location.address.0 >= runtime
                    && r.location.address.0 - runtime < raw.len() as u64
            }) {
                report.complete = false;
                report.diagnostics.push(Error::new(
                    "unwind_relocation",
                    "EH frame has an unresolved runtime relocation",
                ));
                continue;
            }
            let mut input = gimli::EhFrame::new(&data, LittleEndian);
            input.set_address_size(8);
            dwarf(
                image,
                input,
                &bases,
                name,
                file_offset,
                0,
                &mut report,
                cancel,
            )?;
        } else {
            let slide = image
                .info
                .rebase
                .as_ref()
                .map_or(Ok(0), |r| r.slide.parse::<i128>().map_err(bad))?;
            let mut input = gimli::DebugFrame::new(raw, LittleEndian);
            input.set_address_size(8);
            dwarf(
                image,
                input,
                &bases,
                name,
                file_offset,
                slide,
                &mut report,
                cancel,
            )?;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw() -> Image {
        Image::from_bytes(
            vec![0x90; 4096],
            Some(crate::RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            crate::Limits::default(),
        )
        .unwrap()
    }
    fn report() -> Report {
        Report {
            artifact_sha256: String::new(),
            available: false,
            complete: true,
            capability: "unwind_ranges_and_encoding_evidence",
            records_scanned: 0,
            section_bytes: 0,
            ranges: vec![],
            diagnostics: vec![],
        }
    }
    #[test]
    fn raw_absence_and_cancellation_are_distinct() {
        let image = raw();
        let r = import(&image, &|| false).unwrap();
        assert!(!r.available && r.ranges.is_empty());
        assert_eq!(import(&image, &|| true).unwrap_err().code, "cancelled");
    }
    #[test]
    fn malformed_compact_indexes_and_shared_work_budget_fail_before_output() {
        let image = raw();
        let mut r = report();
        assert_eq!(
            compact(&image, &[0; 28], None, &mut r, &|| false)
                .unwrap_err()
                .code,
            "unwind_format"
        );
        let mut bytes = vec![0u8; 28];
        bytes[0..4].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&28u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            compact(&image, &bytes, None, &mut r, &|| false)
                .unwrap_err()
                .code,
            "unwind_format"
        );
        assert!(r.ranges.is_empty());
        r.records_scanned = MAX_ENTRIES;
        assert_eq!(tick(&mut r, &|| false).unwrap_err().code, "unwind_limit");
    }
    #[test]
    fn range_end_and_file_backing_are_checked_independently() {
        let image = raw();
        assert!(executable(&image, 0x1000, 0x1000).is_err());
        assert!(executable(&image, 0x1000, 0x2001).is_err());
        assert!(runtime_file(&image, 0x1fff, 2).is_err());
        assert_eq!(runtime_file(&image, 0x1008, 4).unwrap().1, Address(8));
        assert_eq!(add(u64::MAX, 1).unwrap_err().code, "unwind_format");
    }
}
