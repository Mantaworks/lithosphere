//! Derived memory overlays keep the immutable source and file offsets intact.
use crate::{Address, Error, Image, Location, Result};
use serde::Serialize;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    AddSlide64,
    AddSlide32,
    Relative64,
    LinkedBytes,
    Chained64,
    Chained64Offset,
    ChainedArm64e,
    ChainedArm64eOffset,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Resolution {
    Applied {
        original_bytes: String,
        bytes: String,
    },
    Linked,
    Unresolved {
        reason: &'static str,
    },
}
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub preferred_base: Address,
    pub load_base: Address,
    pub slide: String,
    pub applied: usize,
    pub unresolved: usize,
}
#[derive(Debug)]
pub(crate) struct Patch {
    pub bytes: Vec<u8>,
    pub relocation: usize,
}
fn slide(value: u64, delta: i128) -> Result<u64> {
    u64::try_from(value as i128 + delta)
        .map_err(|_| Error::new("rebase_range", "rebased address is outside u64"))
}
fn location(at: &mut Location, delta: i128) -> Result<()> {
    if at.space == "virtual" {
        at.address = Address(slide(at.address.0, delta)?);
    }
    Ok(())
}
pub(crate) fn apply(image: &mut Image, requested: Option<Address>) -> Result<()> {
    if image.info.format == "raw" {
        return Ok(());
    }
    if image.info.relocatable {
        if requested.is_some() {
            return Err(Error::new(
                "unsupported_rebase",
                "relocatable objects require explicit section placement, not an image slide",
            ));
        }
        return Ok(());
    }
    let preferred = image.info.load_base.unwrap_or_default();
    let base = requested.unwrap_or(preferred);
    let delta = base.0 as i128 - preferred.0 as i128;
    if delta != 0 && !image.can_rebase {
        return Err(Error::new(
            "unsupported_rebase",
            "this image does not declare supported runtime rebasing",
        ));
    }
    if delta % image.rebase_alignment as i128 != 0 {
        return Err(Error::new(
            "rebase_alignment",
            "slide violates the target image alignment",
        ));
    }
    let mut applied = 0;
    let mut unresolved = 0;
    let mut patches = std::collections::BTreeMap::<(String, Address), Patch>::new();
    for index in 0..image.relocations.len() {
        let record = image.relocations[index].clone();
        if record.location.space != "virtual" {
            continue;
        }
        let resolution = match record.operation {
            Some(Operation::LinkedBytes) => {
                applied += 1;
                Resolution::Linked
            }
            Some(operation) => {
                let width = if operation == Operation::AddSlide32 {
                    4
                } else {
                    8
                };
                let (original, _) = image.memory_bytes(&record.location, width)?;
                let stored = if width == 4 {
                    u32::from_le_bytes(original.as_slice().try_into().unwrap()) as u64
                } else {
                    u64::from_le_bytes(original.as_slice().try_into().unwrap())
                };
                let value = if operation == Operation::Relative64 && !record.implicit_addend {
                    record.addend.parse::<i64>().map_err(|_| {
                        Error::new("relocation_addend", "relative addend is not an i64")
                    })? as u64
                } else {
                    stored
                };
                // Relocation fields are target-width bit vectors. Their
                // addition wraps; the actual slot and mapping addresses below
                // still require checked host-independent address arithmetic.
                let value = match operation {
                    Operation::Chained64 => {
                        ((stored & 0xf_ffff_ffff).wrapping_add(delta as u64)
                            & 0x00ff_ffff_ffff_ffff)
                            | (((stored >> 36) & 255) << 56)
                    }
                    Operation::Chained64Offset => ((stored & 0xf_ffff_ffff)
                        | (((stored >> 36) & 255) << 56))
                        .wrapping_add(base.0),
                    Operation::ChainedArm64e => ((stored & 0x7ff_ffff_ffff)
                        | (((stored >> 43) & 255) << 56))
                        .wrapping_add(delta as u64),
                    Operation::ChainedArm64eOffset => ((stored & 0x7ff_ffff_ffff)
                        | (((stored >> 43) & 255) << 56))
                        .wrapping_add(base.0),
                    _ => value.wrapping_add(delta as u64),
                };
                let bytes = if width == 4 {
                    (value as u32).to_le_bytes().to_vec()
                } else {
                    value.to_le_bytes().to_vec()
                };
                let address = Address(slide(record.location.address.0, delta)?);
                let key = (record.location.space.clone(), address);
                if patches.range(..=key.clone()).next_back().is_some_and(
                    |((space, start), patch)| {
                        space == &key.0
                            && start.0 as u128 + patch.bytes.len() as u128 > address.0 as u128
                    },
                ) || patches
                    .range(key.clone()..)
                    .next()
                    .is_some_and(|((space, start), _)| {
                        space == &key.0
                            && (start.0 as u128) < address.0 as u128 + bytes.len() as u128
                    })
                {
                    return Err(Error::new(
                        "relocation_overlap",
                        "derived relocation writes overlap",
                    ));
                }
                applied += 1;
                patches.insert(
                    key,
                    Patch {
                        bytes: bytes.clone(),
                        relocation: index,
                    },
                );
                Resolution::Applied {
                    original_bytes: crate::hex(&original),
                    bytes: crate::hex(&bytes),
                }
            }
            None => {
                unresolved += 1;
                Resolution::Unresolved{reason:"relocation requires an unsupported encoding, symbol, import or environment binding"}
            }
        };
        image.relocations[index].resolution = Some(resolution);
    }
    if delta != 0 {
        for region in &mut image.regions {
            if region.space == "virtual"
                && !(image.info.format == "macho" && region.name == "__PAGEZERO")
            {
                region.start = Address(slide(region.start.0, delta)?);
                region.end()?;
            }
        }
        for section in &mut image.sections {
            location(&mut section.location, delta)?;
        }
        for symbol in &mut image.symbols {
            if let Some(at) = &mut symbol.location {
                location(at, delta)?;
            }
        }
        for record in &mut image.relocations {
            location(&mut record.location, delta)?;
        }
        for import in &mut image.imports {
            if let Some(at) = &mut import.slot {
                location(at, delta)?;
            }
        }
        if let Some(at) = &mut image.info.entry {
            location(at, delta)?;
        }
    }
    image.patches = patches;
    if requested.is_some() || !image.relocations.is_empty() {
        image.info.load_base = Some(base);
        image.info.relocations_applied = unresolved == 0;
        image.info.rebase = Some(Report {
            preferred_base: preferred,
            load_base: base,
            slide: delta.to_string(),
            applied,
            unresolved,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, RawConfig, Relocation};
    fn at(address: u64) -> Location {
        Location {
            space: "virtual".into(),
            address: Address(address),
        }
    }
    fn record(address: u64) -> Relocation {
        Relocation {
            location: at(address),
            kind: "trusted test base fixup".into(),
            encoding: "generic".into(),
            bits: 64,
            target: "image-base".into(),
            addend: "0".into(),
            implicit_addend: true,
            flags: "fixture".into(),
            operation: Some(Operation::AddSlide64),
            resolution: None,
        }
    }
    fn image() -> Image {
        let mut bytes = vec![0x5a; 0x6000];
        bytes[8..16].copy_from_slice(&0x1800u64.to_le_bytes());
        bytes[0x1008..0x1010].copy_from_slice(&0x5000u64.to_le_bytes());
        let mut image = Image::from_bytes(
            bytes,
            Some(RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            Limits::default(),
        )
        .unwrap();
        image.info.format = "pe".into();
        image.info.kind = "executable".into();
        image.can_rebase = true;
        image.rebase_alignment = 4096;
        image.relocations = vec![record(0x1008), record(0x2008)];
        image
    }
    #[test]
    fn overlays_snapshot_all_original_words_before_sliding_and_preserve_source_file() {
        let mut image = image();
        let before = image.bytes.clone();
        let digest = image.info.artifact_sha256.clone();
        apply(&mut image, Some(Address(0x2000))).unwrap();
        assert_eq!(
            image.read_memory(&at(0x2008), 8).unwrap().hex,
            crate::hex(&0x2800u64.to_le_bytes())
        );
        // First derived patch lies on the second original read location. The
        // second result must still use its original0x5000 word, not that patch.
        assert_eq!(
            image.read_memory(&at(0x3008), 8).unwrap().hex,
            crate::hex(&0x6000u64.to_le_bytes())
        );
        assert_eq!(
            image.read_file(Address(8), 8).unwrap().hex,
            crate::hex(&0x1800u64.to_le_bytes())
        );
        assert_eq!(image.bytes, before);
        assert_eq!(image.info.artifact_sha256, digest);
        let read = image.read_memory(&at(0x2000), 32).unwrap();
        assert_eq!(read.spans.iter().map(|s| s.length).sum::<usize>(), 32);
        assert_eq!(
            read.spans
                .iter()
                .filter_map(|s| s.fixup)
                .collect::<Vec<_>>(),
            vec![0]
        );
        let patch = read.spans.iter().find(|s| s.fixup.is_some()).unwrap();
        assert_eq!(patch.file_offset, Some(Address(8)));
        assert_eq!(patch.length, 8);
        assert!(!patch.zero_fill);
        assert!(image.info.relocations_applied);
        assert_eq!(image.info.rebase.as_ref().unwrap().applied, 2);
    }
    #[test]
    fn overlapping_overflowing_and_misaligned_relocations_cannot_commit_memory_patches() {
        let mut overlap = image();
        overlap.relocations[1].location = at(0x1008);
        let before = overlap.bytes.clone();
        assert_eq!(
            apply(&mut overlap, Some(Address(0x2000))).unwrap_err().code,
            "relocation_overlap"
        );
        assert!(overlap.patches.is_empty());
        assert_eq!(overlap.bytes, before);
        let mut overflow = image();
        assert_eq!(
            apply(&mut overflow, Some(Address(0xffff_ffff_ffff_f000)))
                .unwrap_err()
                .code,
            "rebase_range"
        );
        assert!(overflow.patches.is_empty());
        let mut alignment = image();
        assert_eq!(
            apply(&mut alignment, Some(Address(0x2001)))
                .unwrap_err()
                .code,
            "rebase_alignment"
        );
        assert!(alignment.patches.is_empty());
    }
    #[test]
    fn relocation_words_wrap_at_target_width_while_source_bytes_stay_immutable() {
        for (operation, bits) in [
            (Operation::AddSlide32, 32),
            (Operation::AddSlide64, 64),
            (Operation::Relative64, 64),
        ] {
            for (base, expected) in [(0x2000, 0xfffu64), (0, u64::MAX - 0x1000)] {
                let mut image = image();
                image.bytes[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
                image.relocations.truncate(1);
                image.relocations[0].operation = Some(operation);
                image.relocations[0].bits = bits;
                apply(&mut image, Some(Address(base))).unwrap();
                let count = (bits / 8) as usize;
                assert_eq!(
                    image.read_memory(&at(base + 8), count).unwrap().hex,
                    crate::hex(&expected.to_le_bytes()[..count])
                );
                assert_eq!(
                    image.read_file(Address(8), count).unwrap().hex,
                    crate::hex(&u64::MAX.to_le_bytes()[..count])
                );
            }
        }
    }
    #[test]
    fn unavailable_fixups_stay_explicit_and_do_not_become_resolved_bytes() {
        let mut image = image();
        image.relocations[1].operation = None;
        apply(&mut image, Some(Address(0x2000))).unwrap();
        assert!(!image.info.relocations_applied);
        assert!(matches!(
            image.relocations[1].resolution,
            Some(Resolution::Unresolved { .. })
        ));
        assert!(!image.relocations[1].is_applied());
        assert_eq!(image.info.rebase.as_ref().unwrap().unresolved, 1);
        assert_eq!(
            image.read_memory(&at(0x3008), 8).unwrap().hex,
            crate::hex(&0x5000u64.to_le_bytes())
        );
    }
}
