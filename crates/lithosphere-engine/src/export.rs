//! Checked file export. Runtime rebasing overlays and signing are not file edits.
use crate::{Address, Error, Image, LoadOptions, RawConfig, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
pub const VERSION: &str = "lithosphere-binary-export-v1";
#[derive(Debug, Serialize)]
pub struct FileRange {
    pub file_offset: Address,
    pub size: u64,
}
#[derive(Debug, Serialize)]
pub struct Signature {
    pub kind: &'static str,
    pub slice: Option<usize>,
    pub file_offset: Address,
    pub size: u64,
    pub covered_file_ranges: Vec<FileRange>,
    pub coverage_complete: bool,
}
#[derive(Debug, Serialize)]
pub struct Checksum {
    pub kind: &'static str,
    pub file_offset: Address,
    pub previous: u32,
    pub computed: u32,
    pub changed: bool,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub source_sha256: String,
    pub view_sha256: String,
    pub result_sha256: String,
    pub file_size: u64,
    pub format: String,
    pub mapping_sha256: String,
    pub checksum: Option<Checksum>,
    pub source_signatures: Vec<Signature>,
    pub output_signatures: Vec<Signature>,
    pub signed_content_changed: bool,
    pub source_signature_invalidated: Option<bool>,
    pub signature_coverage_complete: bool,
    pub signature_validity: &'static str,
    pub signing_performed: bool,
    pub existing_relocations: usize,
    pub unresolved_runtime_relocations: usize,
    pub runtime_overlays_written: bool,
    pub unwind_ranges: usize,
    pub unwind_complete: bool,
    pub source_unwind_ranges_preserved: bool,
    pub reload_verified: bool,
    pub whole_container: bool,
    pub constraints: Vec<&'static str>,
    pub sha256: String,
}
fn bad(message: impl std::fmt::Display) -> Error {
    Error::new("unsupported_export", message.to_string())
}
fn data(bytes: &[u8], at: usize, n: usize) -> Result<&[u8]> {
    bytes
        .get(
            at..at
                .checked_add(n)
                .ok_or_else(|| bad("export metadata range overflows"))?,
        )
        .ok_or_else(|| bad("export metadata leaves file"))
}
fn word(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(data(bytes, at, 4)?.try_into().unwrap()))
}
fn short(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(data(bytes, at, 2)?.try_into().unwrap()))
}
fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "binary export cancelled"))
    } else {
        Ok(())
    }
}
fn pe_fields(bytes: &[u8]) -> Result<(usize, usize, usize)> {
    let header = word(bytes, 0x3c)? as usize;
    let optional = header
        .checked_add(24)
        .ok_or_else(|| bad("PE header offset overflows"))?;
    if data(bytes, header, 4)? != b"PE\0\0" {
        return Err(bad("PE header signature differs"));
    }
    let size = short(bytes, header + 20)? as usize;
    data(bytes, optional, size)?;
    let directories = match short(bytes, optional)? {
        0x10b => 96,
        0x20b => 112,
        _ => return Err(bad("unknown PE optional header")),
    };
    let count = word(bytes, optional + directories - 4)? as usize;
    if count > 16 || directories + count * 8 > size {
        return Err(bad("PE directory extent differs"));
    }
    Ok((optional + 64, optional + directories, count))
}
pub fn pe_checksum(bytes: &[u8], checksum_offset: usize, cancel: &dyn Fn() -> bool) -> Result<u32> {
    data(bytes, checksum_offset, 4)?;
    let mut sum = 0u64;
    for (i, pair) in bytes.chunks(2).enumerate() {
        if i.is_multiple_of(32768) {
            check(cancel)?;
        }
        let at = i * 2;
        let a = if (checksum_offset..checksum_offset + 4).contains(&at) {
            0
        } else {
            pair[0]
        };
        let b = if (checksum_offset..checksum_offset + 4).contains(&(at + 1)) {
            0
        } else {
            pair.get(1).copied().unwrap_or(0)
        };
        sum += u16::from_le_bytes([a, b]) as u64;
        sum = (sum & 65535) + (sum >> 16);
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    u32::try_from(sum + bytes.len() as u64)
        .map_err(|_| bad("PE checksum/file extent exceeds32bits"))
}
fn macho_coverage(
    blob: &[u8],
    slice_base: usize,
    signature_offset: usize,
) -> (Vec<FileRange>, bool) {
    let be = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(
            b.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let parse = || -> Option<u64> {
        let mut directories = vec![];
        match be(blob, 0)? {
            0xfade0c02 => directories.push(blob),
            0xfade0cc0 => {
                let length = be(blob, 4)? as usize;
                let b = blob.get(..length)?;
                let count = be(b, 8)? as usize;
                if count > 64 {
                    return None;
                }
                b.get(12..12 + count * 8)?;
                for i in 0..count {
                    let at = be(b, 16 + i * 8)? as usize;
                    let magic = be(b, at)?;
                    let n = be(b, at + 4)? as usize;
                    let part = b.get(at..at.checked_add(n)?)?;
                    if magic == 0xfade0c02 {
                        directories.push(part);
                    }
                }
            }
            _ => return None,
        }
        if directories.is_empty() {
            return None;
        }
        let mut limit = None;
        for b in directories {
            let length = be(b, 4)? as usize;
            let b = b.get(..length)?;
            b.get(..44)?;
            let version = be(b, 8)?;
            if !(0x20000..=0x20600).contains(&version) {
                return None;
            }
            if version >= 0x20100 && be(b, 44)? != 0 {
                return None;
            } // scatter vector is outside this contiguous profile
            let value = be(b, 32)? as u64;
            if value == 0 || value == u32::MAX as u64 || value > signature_offset as u64 {
                return None;
            }
            if version >= 0x20300 {
                let wide = u64::from_be_bytes(b.get(56..64)?.try_into().ok()?);
                if wide != 0 && wide != value {
                    return None;
                }
            }
            if limit.is_some_and(|old| old != value) {
                return None;
            }
            limit = Some(value);
        }
        limit
    };
    match parse() {
        Some(size) => (
            vec![FileRange {
                file_offset: Address(slice_base as u64),
                size,
            }],
            true,
        ),
        None => (vec![], false),
    }
}
fn pe_coverage(bytes: &[u8], certificate: usize, size: usize) -> Result<Vec<FileRange>> {
    let (checksum, dirs, _) = pe_fields(bytes)?;
    let header = word(bytes, 0x3c)? as usize;
    let count = short(bytes, header + 6)? as usize;
    let optional = header + 24;
    let table = optional + short(bytes, header + 20)? as usize;
    if count > 256 {
        return Ok(vec![]);
    }
    let header_size = word(bytes, optional + 60)? as usize;
    data(bytes, 0, header_size)?;
    data(bytes, table, count * 40)?;
    let mut ranges = vec![(0, header_size)];
    for i in 0..count {
        let at = table + i * 40;
        let length = word(bytes, at + 16)? as usize;
        let offset = word(bytes, at + 20)? as usize;
        if length > 0 {
            data(bytes, offset, length)?;
            ranges.push((offset, offset + length));
        }
    }
    for (start, end) in [
        (checksum, checksum + 4),
        (dirs + 32, dirs + 40),
        (certificate, certificate + size),
    ] {
        let mut next = vec![];
        for (a, b) in ranges {
            if b <= start || a >= end {
                next.push((a, b));
            } else {
                if a < start {
                    next.push((a, start));
                }
                if b > end {
                    next.push((end, b));
                }
            }
        }
        ranges = next;
    }
    Ok(ranges
        .into_iter()
        .map(|(a, b)| FileRange {
            file_offset: Address(a as u64),
            size: (b - a) as u64,
        })
        .collect())
}
fn signatures(image: &Image) -> Result<Vec<Signature>> {
    let bytes = &image.bytes;
    let mut result = vec![];
    match image.info.format.as_str() {
        "pe" => {
            let (_, dirs, count) = pe_fields(bytes)?;
            if count > 4 {
                let at = word(bytes, dirs + 32)? as usize;
                let size = word(bytes, dirs + 36)? as usize;
                if at != 0 || size != 0 {
                    if at == 0 || size < 8 || !at.is_multiple_of(8) {
                        return Err(bad("invalid certificate table extent/alignment"));
                    }
                    data(bytes, at, size)?;
                    result.push(Signature {
                        kind: "pe_attribute_certificate_table",
                        slice: None,
                        file_offset: Address(at as u64),
                        size: size as u64,
                        covered_file_ranges: pe_coverage(bytes, at, size)?,
                        coverage_complete: false,
                    });
                }
            }
        }
        "macho" => {
            let slices = crate::formats::slices(bytes, &image.limits)?;
            let ranges = if slices.is_empty() {
                vec![(None, 0, bytes.len())]
            } else {
                slices
                    .into_iter()
                    .map(|s| {
                        (
                            Some(s.index),
                            s.file_offset.0 as usize,
                            s.file_size as usize,
                        )
                    })
                    .collect()
            };
            for (slice, base, size) in ranges {
                let b = data(bytes, base, size)?;
                let header = match word(b, 0)? {
                    0xfeedfacf => 32,
                    0xfeedface => 28,
                    _ => return Err(bad("signature scan supports little-endian Mach-O slices")),
                };
                let count = word(b, 16)? as usize;
                let length = word(b, 20)? as usize;
                if count > 4096 {
                    return Err(bad("Mach-O signature scan load-command limit"));
                }
                let commands = data(b, header, length)?;
                let mut at = 0;
                for _ in 0..count {
                    let cmd = word(commands, at)?;
                    let n = word(commands, at + 4)? as usize;
                    if n < 8 || !n.is_multiple_of(4) {
                        return Err(bad("invalid Mach-O command extent"));
                    }
                    data(commands, at, n)?;
                    if cmd == 0x1d {
                        if n != 16 {
                            return Err(bad("invalid LC_CODE_SIGNATURE extent"));
                        }
                        let off = word(commands, at + 8)? as usize;
                        let length = word(commands, at + 12)? as usize;
                        if length == 0 {
                            return Err(bad("empty LC_CODE_SIGNATURE"));
                        }
                        let blob = data(b, off, length)?;
                        let (covered_file_ranges, coverage_complete) =
                            macho_coverage(blob, base, off);
                        result.push(Signature {
                            kind: "macho_code_signature_blob",
                            slice,
                            file_offset: Address((base + off) as u64),
                            size: length as u64,
                            covered_file_ranges,
                            coverage_complete,
                        });
                    }
                    at += n;
                }
                if at != commands.len() {
                    return Err(bad("Mach-O command count/size differ"));
                }
            }
        }
        _ => {}
    }
    Ok(result)
}
fn signed_content_changed(
    original: &Image,
    output: &[u8],
    sigs: &[Signature],
    cancel: &dyn Fn() -> bool,
) -> Result<bool> {
    for signature in sigs {
        for range in &signature.covered_file_ranges {
            check(cancel)?;
            let at = range.file_offset.0 as usize;
            let size = range.size as usize;
            if output.get(at..at + size) != Some(data(&original.bytes, at, size)?) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub fn prepare(
    original: &Image,
    current: &Image,
    raw: Option<RawConfig>,
    options: LoadOptions,
    cancel: &dyn Fn() -> bool,
) -> Result<(Report, Vec<u8>)> {
    check(cancel)?;
    let mut output = current.bytes.clone();
    let checksum = if current.info.format == "pe" {
        let (offset, _, _) = pe_fields(&output)?;
        let previous = word(&output, offset)?;
        let computed = pe_checksum(&output, offset, cancel)?;
        output[offset..offset + 4].copy_from_slice(&computed.to_le_bytes());
        Some(Checksum {
            kind: "pe_checksum",
            file_offset: Address(offset as u64),
            previous,
            computed,
            changed: previous != computed,
        })
    } else {
        None
    };
    check(cancel)?;
    let reloaded =
        Image::from_bytes_with_options(output.clone(), raw, options, current.limits.clone())
            .map_err(|e| {
                bad(format!(
                    "export does not reload in its declared configuration: {e}"
                ))
            })?;
    let layout = |i: &Image| {
        crate::recognition::hash(&(
            &i.regions,
            &i.sections,
            &i.imports,
            &i.relocations,
            &i.info.entry,
            &i.info.load_base,
            &i.info.architecture,
        ))
    };
    if layout(current)? != layout(&reloaded)? {
        return Err(bad(
            "export checksum adjustment changed layout/imports/relocations",
        ));
    }
    let source_signatures = signatures(original)?;
    let output_signatures = signatures(&reloaded)?;
    let signed_content_changed =
        signed_content_changed(original, &output, &source_signatures, cancel)?;
    let source_unwind = crate::unwind::import(original, cancel)?;
    let unwind = crate::unwind::import(&reloaded, cancel)?;
    let preserved = crate::recognition::hash(&source_unwind.ranges)?
        == crate::recognition::hash(&unwind.ranges)?;
    let coverage_complete = source_signatures.iter().all(|s| s.coverage_complete);
    let checksum_only_change =
        if original.info.format == "pe" && original.bytes.len() == output.len() {
            let (offset, _, _) = pe_fields(&original.bytes)?;
            original.bytes[..offset] == output[..offset]
                && original.bytes[offset + 4..] == output[offset + 4..]
        } else {
            false
        };
    let invalidated = if signed_content_changed {
        Some(true)
    } else if coverage_complete || original.bytes == output || checksum_only_change {
        Some(false)
    } else {
        None
    };
    let mut report=Report{version:VERSION,source_sha256:original.info.artifact_sha256.clone(),view_sha256:current.info.artifact_sha256.clone(),result_sha256:format!("{:x}",Sha256::digest(&output)),file_size:output.len()as u64,format:current.info.format.clone(),mapping_sha256:crate::recognition::hash(&reloaded.regions)?,checksum,source_signatures,output_signatures,signed_content_changed,source_signature_invalidated:invalidated,signature_coverage_complete:coverage_complete,signature_validity:if invalidated==Some(true){"original embedded signature invalidated by changed signed content; original trust was not verified"}else{"embedded/external signature validity and trust not verified"},signing_performed:false,existing_relocations:reloaded.relocations.len(),unresolved_runtime_relocations:reloaded.info.rebase.as_ref().map_or(0,|r|r.unresolved),runtime_overlays_written:false,unwind_ranges:unwind.ranges.len(),unwind_complete:unwind.complete,source_unwind_ranges_preserved:preserved,reload_verified:true,whole_container:true,constraints:vec!["Export writes current file bytes and recomputes the PE checksum; it does not persist derived runtime rebasing/binding overlays or change the preferred image base.","Declared signature metadata is retained. Coverage uses bounded contiguous Mach-O CodeDirectory limits and guaranteed PE header/section ranges. Unknown/scattered/64-bit or additional PE coverage remains explicit (null invalidation when undetermined); unchanged covered bytes never establish signature validity. No trust/signing/stripping or identity changes are performed; external signatures may also be invalidated.","Existing relocations and unwind evidence describe the exported file. New code may lack required unwind, loader/CFI or relocation support; export/reload does not prove OS launchability, runtime correctness or ABI compatibility.","Original source files remain separate. Source build/debug identifiers are retained as linkage, while the output SHA identifies the modified container."],sha256:String::new()};
    report.sha256 = crate::recognition::hash(&report)?;
    check(cancel)?;
    Ok((report, output))
}
