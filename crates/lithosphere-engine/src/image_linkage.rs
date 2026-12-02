//! Static native module identity. This module never opens a process or pathname.
use crate::{Address, Error, Image, Location, Region, Result};
use object::Object;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize)]
pub struct Identity {
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub format: String,
    pub architecture: String,
    pub linkage_kind: &'static str,
    pub linkage_hex: String,
    pub header: Location,
    pub regions: Vec<Region>,
}

fn error(message: impl std::fmt::Display) -> Error {
    Error::new("native_module_identity", message.to_string())
}

fn header(regions: &[Region], file_offset: u64) -> Result<Location> {
    let mut locations = vec![];
    for region in regions {
        if region.space != "virtual" || region.file_size == 0 {
            continue;
        }
        let Some(delta) = file_offset.checked_sub(region.file_offset.0) else {
            continue;
        };
        if delta >= region.file_size {
            continue;
        }
        let address = region
            .start
            .0
            .checked_add(delta)
            .ok_or_else(|| error("native header mapping overflows"))?;
        let location = Location {
            space: region.space.clone(),
            address: Address(address),
        };
        if !locations.contains(&location) {
            locations.push(location);
        }
    }
    match locations.as_slice() {
        [location] => Ok(location.clone()),
        [] => Err(error(
            "object header is not file-backed in the static memory map",
        )),
        _ => Err(error("object header has ambiguous static memory aliases")),
    }
}

/// UUID/build-id is linkage evidence, not a replacement for the whole-file hash.
/// The header follows the selected object offset and any explicit image rebase.
pub fn inspect(image: &Image) -> Result<Identity> {
    if image.info.relocatable
        || image.info.bits != 64
        || image.info.endianness != "little"
        || !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
    {
        return Err(error(
            "runtime linkage profile requires a linked little-endian64 x86-64/AArch64 image",
        ));
    }
    let object = object::File::parse(image.object_bytes()).map_err(error)?;
    let (kind, bytes) = match image.info.format.as_str() {
        "macho" => (
            "macho_uuid",
            object
                .mach_uuid()
                .map_err(error)?
                .ok_or_else(|| error("Mach-O image has no UUID"))?
                .to_vec(),
        ),
        "elf" => (
            "elf_build_id",
            object
                .build_id()
                .map_err(error)?
                .ok_or_else(|| error("ELF image has no build-id"))?
                .to_vec(),
        ),
        _ => {
            return Err(error(
                "runtime linkage profile currently supports native ELF/Mach-O modules",
            ))
        }
    };
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(error("native linkage identifier must contain1..64bytes"));
    }
    Ok(Identity {
        artifact_sha256: image.info.artifact_sha256.clone(),
        mapping_sha256: format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&image.regions).map_err(error)?)
        ),
        format: image.info.format.clone(),
        architecture: image.info.architecture.clone(),
        linkage_kind: kind,
        linkage_hex: crate::hex(&bytes),
        header: header(&image.regions, image.object_offset as u64)?,
        regions: image.regions.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn region(start: u64, file_offset: u64, file_size: u64) -> Region {
        Region {
            name: "test".into(),
            space: "virtual".into(),
            start: Address(start),
            size: file_size,
            file_offset: Address(file_offset),
            file_size,
            permissions: "r-x".into(),
        }
    }
    #[test]
    fn header_uses_selected_file_offset_and_rebased_virtual_address() {
        assert_eq!(
            header(&[region(0x100010000, 0x4000, 0x1000)], 0x4200)
                .unwrap()
                .address,
            Address(0x100010200)
        );
        assert!(header(&[region(0x100010000, 0x4000, 0x1000)], 0x5000).is_err());
    }
    #[test]
    fn unmapped_ambiguous_and_overflowing_headers_reject() {
        assert!(header(&[region(0, 0, 0)], 0).is_err());
        assert!(header(&[region(0x1000, 0, 0x100), region(0x2000, 0, 0x100)], 0).is_err());
        assert!(header(&[region(u64::MAX, 0, 8)], 1).is_err());
    }
}

/// Match a linked Darwin arm64 import stub against the loader's import slot.
pub(crate) fn linked_arm64_import(image: &Image, at: &Location) -> Option<(usize, Vec<Location>)> {
    if image.info.format != "macho"
        || image.info.architecture != "aarch64"
        || image.info.relocatable
        || !image.sections.iter().any(|s| {
            s.name == "__stubs"
                && s.location.space == at.space
                && at
                    .address
                    .0
                    .checked_sub(s.location.address.0)
                    .filter(|d| d % 12 == 0)
                    .and_then(|d| d.checked_add(12))
                    .is_some_and(|end| end <= s.file_size)
        })
    {
        return None;
    }
    let decoded = crate::decode(image, at, 12, 3).ok()?;
    if decoded.len() != 3
        || decoded
            .iter()
            .any(|i| !i.valid || i.overlaps_unapplied_relocation)
    {
        return None;
    }
    let (bytes, _) = image.memory_bytes(at, 12).ok()?;
    let op = |index: usize| u32::from_le_bytes(bytes[index..index + 4].try_into().unwrap());
    let (page, load, branch) = (op(0), op(4), op(8));
    let reg = page & 31;
    if !matches!(reg, 16 | 17)
        || page & 0x9f00_0000 != 0x9000_0000
        || load & 0xffc0_03ff != 0xf940_0000 | (reg << 5) | reg
        || branch != 0xd61f_0000 | (reg << 5)
    {
        return None;
    }
    let imm = ((page >> 29) & 3) | (((page >> 5) & 0x7ffff) << 2);
    let pages = i64::from(((imm as i32) << 11) >> 11);
    let slot = (at.address.0 & !0xfff)
        .checked_add_signed(pages * 4096)?
        .checked_add(u64::from((load >> 10) & 0xfff) * 8)?;
    let mut bindings = image.imports.iter().enumerate().filter(|(_, import)| {
        import
            .slot
            .as_ref()
            .is_some_and(|loc| loc.space == at.space && loc.address == Address(slot))
    });
    let (record, binding) = bindings.next()?;
    if bindings.next().is_some() || binding.name.is_empty() {
        return None;
    }
    Some((record, decoded.into_iter().map(|i| i.location).collect()))
}
