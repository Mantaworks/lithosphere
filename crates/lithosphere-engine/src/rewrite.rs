//! Append-only native container growth. Existing loaded addresses never move.
mod elf;
mod pe;
use crate::{Address, Error, Image, Location, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub const VERSION: &str = "lithosphere-append-rewrite-v1";
pub const MAX_GROWTH: usize = 1024 * 1024;
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct LocationSchema {
    space: String,
    address: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub name: String,
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub at: Location,
    pub bytes: String,
    pub permissions: String,
    #[serde(default)]
    pub allow_unwind_gap: bool,
}
#[derive(Debug, Serialize)]
pub struct Change {
    pub file_offset: Address,
    pub before: String,
    pub after: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub profile: &'static str,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub result_sha256: String,
    pub result_mapping_sha256: String,
    pub original_file_size: u64,
    pub file_size: u64,
    pub payload: Location,
    pub payload_file_offset: Address,
    pub payload_size: usize,
    pub permissions: String,
    pub header_changes: Vec<Change>,
    pub appended_bytes: usize,
    pub appended_sha256: String,
    pub existing_regions_preserved: bool,
    pub relocations_preserved: bool,
    pub existing_unwind_preserved: bool,
    pub new_unwind_coverage: bool,
    pub checksum: &'static str,
    pub platform_signature: &'static str,
    pub constraints: Vec<&'static str>,
    pub requires_review: bool,
    pub sha256: String,
}
fn bad(message: impl std::fmt::Display) -> Error {
    Error::new("unsupported_rewrite", message.to_string())
}
fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "container rewrite cancelled"))
    } else {
        Ok(())
    }
}
fn range(bytes: &[u8], at: usize, n: usize) -> Result<&[u8]> {
    bytes
        .get(
            at..at
                .checked_add(n)
                .ok_or_else(|| bad("header range overflows"))?,
        )
        .ok_or_else(|| bad("header leaves file"))
}
fn u16le(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(range(bytes, at, 2)?.try_into().unwrap()))
}
fn u32le(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(range(bytes, at, 4)?.try_into().unwrap()))
}
fn u64le(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(range(bytes, at, 8)?.try_into().unwrap()))
}
fn put16(bytes: &mut [u8], at: usize, value: u16) -> Result<()> {
    range(bytes, at, 2)?;
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    Ok(())
}
fn put32(bytes: &mut [u8], at: usize, value: u64) -> Result<()> {
    let v = u32::try_from(value).map_err(|_| bad("32-bit container field overflows"))?;
    range(bytes, at, 4)?;
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn put64(bytes: &mut [u8], at: usize, value: u64) -> Result<()> {
    range(bytes, at, 8)?;
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    Ok(())
}
fn align(value: u64, alignment: u64) -> Result<u64> {
    if !alignment.is_power_of_two() || alignment > 65536 {
        return Err(bad("unsupported container alignment"));
    }
    value
        .checked_add(alignment - 1)
        .map(|v| v & !(alignment - 1))
        .ok_or_else(|| bad("aligned container extent overflows"))
}
fn extend(bytes: &mut Vec<u8>, end: usize, original: usize) -> Result<()> {
    if end < bytes.len()
        || end.saturating_sub(original) > MAX_GROWTH
        || end as u64 > crate::Limits::default().max_file_bytes
    {
        return Err(Error::new(
            "rewrite_limit",
            "rewrite growth exceeds1MiB or file bound",
        ));
    }
    bytes.resize(end, 0);
    Ok(())
}
struct Built {
    bytes: Vec<u8>,
    offset: usize,
    profile: &'static str,
    checksum: &'static str,
    signature: &'static str,
}
pub fn append(
    image: &Image,
    request: &Request,
    cancel: &dyn Fn() -> bool,
) -> Result<(Report, Vec<u8>)> {
    check(cancel)?;
    if request.name.is_empty()
        || request.name.len() > 8
        || !request
            .name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._".contains(&c))
    {
        return Err(bad(
            "new section name requires1..8 ASCII letters/digits/dot/underscore",
        ));
    }
    if request.at.space != "virtual" || !matches!(request.permissions.as_str(), "r" | "rw" | "rx") {
        return Err(bad(
            "append requires explicit virtual address and r/rw/rx permissions",
        ));
    }
    if image.info.bits != 64
        || image.info.endianness != "little"
        || image.info.relocatable
        || image.info.selected_slice.is_some()
        || image.info.rebase.is_some()
        || !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
    {
        return Err(bad("growth supports unre-based thin native64-bit little-endian x64/AArch64 executables/shared images"));
    }
    if image.sections.iter().any(|s| s.name == request.name) {
        return Err(bad("section name already exists"));
    }
    let payload = crate::patch::bytes(&request.bytes)?;
    let end = request
        .at
        .address
        .0
        .checked_add(payload.len() as u64)
        .ok_or_else(|| bad("payload virtual extent overflows"))?;
    if image
        .regions
        .iter()
        .any(|r| r.space == "virtual" && r.end().is_ok_and(|v| request.at.address.0 < v))
    {
        return Err(bad("new payload must follow all existing loaded regions"));
    }
    if request.permissions.contains('x') && !request.allow_unwind_gap {
        return Err(Error::new("rewrite_unwind","new executable payload has no generated unwind coverage; explicit allow_unwind_gap review is required"));
    }
    if request.permissions.contains('x')
        && image.info.architecture == "aarch64"
        && (!request.at.address.0.is_multiple_of(4) || !payload.len().is_multiple_of(4))
    {
        return Err(bad(
            "AArch64 executable payload requires whole aligned4-byte instructions",
        ));
    }
    let built=match image.info.format.as_str(){"elf"=>elf::build(image,request,&payload)?,"pe"=>pe::build(image,request,&payload)?,_=>return Err(bad("append growth supports ELF64/PE32+ profiles; raw, relocatable objects, Mach-O and universal/container shifting reject"))};
    check(cancel)?;
    let candidate = Image::from_bytes(built.bytes.clone(), None, image.limits.clone())
        .map_err(|e| bad(format!("rewritten container does not reload: {e}")))?;
    if candidate.info.entry != image.info.entry
        || candidate.info.load_base != image.info.load_base
        || candidate.info.architecture != image.info.architecture
    {
        return Err(bad("rewrite changed original entry/base/architecture"));
    }
    let new_regions = candidate
        .regions
        .iter()
        .map(crate::recognition::hash)
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    for region in &image.regions {
        if !new_regions.contains(&crate::recognition::hash(region)?) {
            return Err(bad("rewrite changed an existing loaded region"));
        }
    }
    if crate::recognition::hash(&image.relocations)?
        != crate::recognition::hash(&candidate.relocations)?
        || crate::recognition::hash(&image.imports)?
            != crate::recognition::hash(&candidate.imports)?
    {
        return Err(bad("rewrite changed existing imports/relocations"));
    }
    let old_unwind = crate::unwind::import(image, cancel)?;
    let new_unwind = crate::unwind::import(&candidate, cancel)?;
    if crate::recognition::hash(&(
        &old_unwind.ranges,
        old_unwind.complete,
        &old_unwind.diagnostics,
    ))? != crate::recognition::hash(&(
        &new_unwind.ranges,
        new_unwind.complete,
        &new_unwind.diagnostics,
    ))? {
        return Err(bad("rewrite changed existing unwind metadata"));
    }
    if candidate
        .read_file(Address(built.offset as u64), payload.len())?
        .hex
        != request.bytes.to_lowercase()
        || candidate.memory_bytes(&request.at, payload.len())?.0 != payload
    {
        return Err(bad("reloaded payload file/virtual mapping differs"));
    }
    if !candidate.regions.iter().any(|r| {
        r.start == request.at.address
            && r.end().is_ok_and(|v| v >= end)
            && r.permissions.replace('-', "") == request.permissions
    }) {
        return Err(bad("reloaded payload permissions/extent differ"));
    }
    let mut changes = vec![];
    let mut i = 0;
    while i < image.bytes.len() {
        check(cancel)?;
        if image.bytes[i] == built.bytes[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < image.bytes.len()
            && image.bytes[i] != built.bytes[i]
            && i - start < crate::patch::MAX_EDIT_BYTES
        {
            i += 1;
        }
        changes.push(Change {
            file_offset: Address(start as u64),
            before: crate::hex(&image.bytes[start..i]),
            after: crate::hex(&built.bytes[start..i]),
        });
        if changes.len() > 4096 {
            return Err(Error::new(
                "rewrite_limit",
                "header changes exceed4096spans",
            ));
        }
    }
    let appended = &built.bytes[image.bytes.len()..];
    let mut report=Report{version:VERSION,profile:built.profile,artifact_sha256:image.info.artifact_sha256.clone(),mapping_sha256:crate::recognition::hash(&image.regions)?,result_sha256:candidate.info.artifact_sha256.clone(),result_mapping_sha256:crate::recognition::hash(&candidate.regions)?,original_file_size:image.bytes.len()as u64,file_size:built.bytes.len()as u64,payload:request.at.clone(),payload_file_offset:Address(built.offset as u64),payload_size:payload.len(),permissions:request.permissions.clone(),header_changes:changes,appended_bytes:appended.len(),appended_sha256:format!("{:x}", Sha256::digest(appended)),existing_regions_preserved:true,relocations_preserved:true,existing_unwind_preserved:true,new_unwind_coverage:false,checksum:built.checksum,platform_signature:built.signature,constraints:vec!["Append-only payload placement does not move existing loaded addresses or rewrite inbound references.","Payload bytes are supplied for the explicit PC. No new runtime relocations, dynamic imports, unwind records or execution/equivalence proof are generated.","Existing build IDs/debug identities are retained as source linkage, not regenerated output identities; output SHA identifies the modified file.","New executable bytes require explicit review of their missing unwind coverage and platform protections; successful parsing is not OS launch acceptance."],requires_review:true,sha256:String::new()};
    report.sha256 = crate::recognition::hash(&report)?;
    check(cancel)?;
    Ok((report, built.bytes))
}
