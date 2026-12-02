use crate::{Address, Error, Image, Location, Result};
use serde::Serialize;

const MAX_CODE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MATCHES: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct EncodedReference {
    pub from: Location,
    pub kind: &'static str,
    pub section: usize,
    pub instruction_hex: String,
}

#[derive(Default)]
pub struct EncodedReferenceScan {
    pub candidates: Vec<EncodedReference>,
    pub truncated: bool,
}

/// Look for aligned B/BL encodings in file-backed executable text. These are
/// cross-reference candidates, independent of recursive control-flow recovery.
pub fn aarch64_encoded_references_to(
    image: &Image,
    target: &Location,
    cancel: &dyn Fn() -> bool,
) -> Result<EncodedReferenceScan> {
    let mut result = EncodedReferenceScan::default();
    let check = || {
        if cancel() {
            Err(Error::new("cancelled", "encoded reference scan cancelled"))
        } else {
            Ok(())
        }
    };
    check()?;
    if image.info.architecture != "aarch64"
        || image.info.endianness != "little"
        || image.info.relocatable
        || target.address.0 % 4 != 0
        || !image.regions.iter().any(|r| {
            r.space == target.space
                && r.permissions.contains('x')
                && target
                    .address
                    .0
                    .checked_sub(r.start.0)
                    .is_some_and(|d| d < r.file_size)
        })
    {
        return Ok(result);
    }

    let mut relocations: Vec<_> = image
        .relocations
        .iter()
        .filter(|r| r.location.space == target.space && !r.is_applied())
        .map(|r| {
            let start = r.location.address.0;
            let end = if r.bits == 0 {
                u64::MAX
            } else {
                start.saturating_add(u64::from(r.bits).div_ceil(8))
            };
            (start, end)
        })
        .collect();
    relocations.sort_unstable();
    let mut max_end = 0;
    for (_, end) in &mut relocations {
        max_end = max_end.max(*end);
        *end = max_end;
    }

    let mut remaining = MAX_CODE_BYTES;
    for section in &image.sections {
        check()?;
        if section.kind != "Text"
            || section.location.space != target.space
            || section.location.address.0 % 4 != 0
        {
            continue;
        }
        let size = section.size.min(section.file_size) / 4 * 4;
        if size == 0 {
            continue;
        }
        let start = section.location.address.0;
        // Check the section bytes against the executable mapping rather than
        // accepting unmapped headers, zero fill, or data-only mappings.
        if !image.regions.iter().any(|r| {
            r.space == target.space
                && r.permissions.contains('x')
                && start.checked_sub(r.start.0).is_some_and(|d| {
                    d.checked_add(size).is_some_and(|end| end <= r.file_size)
                        && r.file_offset.0.checked_add(d).map(Address) == section.file_offset
                })
        }) {
            continue;
        }
        let count = size.min(remaining as u64) as usize;
        result.truncated |= (count as u64) < size;
        for offset in (0..count).step_by(64 * 1024) {
            check()?;
            let address = start
                .checked_add(offset as u64)
                .ok_or_else(|| Error::new("range_overflow", "encoded reference range overflows"))?;
            let location = Location {
                space: target.space.clone(),
                address: Address(address),
            };
            let (bytes, _) = image.memory_bytes_with_cancel(
                &location,
                (count - offset).min(64 * 1024),
                cancel,
            )?;
            for (index, bytes) in bytes.chunks_exact(4).enumerate() {
                let word = u32::from_le_bytes(bytes.try_into().unwrap());
                let kind = match word >> 26 {
                    0b000101 => "branch",
                    0b100101 => "call",
                    _ => continue,
                };
                let pc = address + (index * 4) as u64;
                let immediate = i64::from(((word as i32) << 6) >> 6);
                if pc.checked_add_signed(immediate * 4) != Some(target.address.0) {
                    continue;
                }
                let after = relocations.partition_point(|(start, _)| *start < pc + 4);
                if after > 0 && relocations[after - 1].1 > pc {
                    continue;
                }
                if result.candidates.len() == MAX_MATCHES {
                    result.truncated = true;
                    return Ok(result);
                }
                result.candidates.push(EncodedReference {
                    from: Location {
                        space: target.space.clone(),
                        address: Address(pc),
                    },
                    kind,
                    section: section.index,
                    instruction_hex: crate::image::hex(bytes),
                });
            }
        }
        remaining -= count;
    }
    Ok(result)
}
