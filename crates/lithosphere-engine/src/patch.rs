//! Bounded file-backed byte transactions. Originals and runtime fixups stay distinct.
use crate::{Address, Error, Image, Location, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub const VERSION: &str = "lithosphere-byte-patch-v1";
pub const MAX_EDITS: usize = 64;
pub const MAX_EDIT_BYTES: usize = 65536;
pub const MAX_BYTES: usize = 1024 * 1024;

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
pub struct Edit {
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub at: Location,
    pub before: String,
    pub after: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct Alias {
    pub at: Location,
    pub length: usize,
    pub permissions: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub requested_at: Location,
    pub file_offset: Address,
    pub before: String,
    pub after: String,
    pub aliases: Vec<Alias>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Preview {
    pub version: &'static str,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub result_sha256: String,
    pub changes: Vec<Change>,
    pub changed_bytes: usize,
    pub size_preserving: bool,
    pub sha256: String,
}
pub fn bytes(hex: &str) -> Result<Vec<u8>> {
    if hex.is_empty()
        || hex.len() > MAX_EDIT_BYTES * 2
        || !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::new(
            "patch_bytes",
            "each byte sequence requires1..65536 bytes of even-length hex",
        ));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| Error::new("patch_bytes", "invalid hex byte"))
        })
        .collect()
}
fn cancelled(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "byte patch preparation cancelled"))
    } else {
        Ok(())
    }
}
fn offset(image: &Image, at: &Location, length: usize) -> Result<u64> {
    let read = if at.space == "file" {
        image.read_file(at.address, length)?
    } else {
        image.read_memory(at, length)?
    };
    let first = read
        .spans
        .first()
        .and_then(|s| s.file_offset)
        .ok_or_else(|| {
            Error::new(
                "patch_unbacked",
                "patch requires file-backed bytes; zero-fill/gaps cannot be overwritten in place",
            )
        })?
        .0;
    let mut consumed = 0;
    for span in &read.spans {
        if span.zero_fill
            || span.fixup.is_some()
            || span.file_offset != Some(Address(first + consumed as u64))
        {
            return Err(Error::new("patch_mapping","patch must map to contiguous original file bytes without derived runtime fixups; use an explicit file location or checked rewrite"));
        }
        consumed += span.length;
    }
    Ok(first)
}
fn aliases(image: &Image, start: u64, length: usize) -> Vec<Alias> {
    let end = start + length as u64;
    image
        .regions
        .iter()
        .filter_map(|r| {
            let lo = start.max(r.file_offset.0);
            let hi = end.min(r.file_offset.0 + r.file_size);
            (lo < hi).then(|| Alias {
                at: Location {
                    space: r.space.clone(),
                    address: Address(r.start.0 + (lo - r.file_offset.0)),
                },
                length: (hi - lo) as usize,
                permissions: r.permissions.clone(),
            })
        })
        .collect()
}
pub fn preview(image: &Image, edits: &[Edit], cancel: &dyn Fn() -> bool) -> Result<Preview> {
    cancelled(cancel)?;
    if edits.is_empty() || edits.len() > MAX_EDITS {
        return Err(Error::new(
            "patch_limit",
            "a patch transaction requires1..64 edits",
        ));
    }
    let mut changes = vec![];
    let mut size = 0;
    let mut changed_bytes = 0;
    for edit in edits {
        cancelled(cancel)?;
        let before = bytes(&edit.before)?;
        let after = bytes(&edit.after)?;
        if before.len() != after.len() {
            return Err(Error::new("patch_size","size-preserving edits require equal original/replacement lengths; use a checked rewrite for growth"));
        }
        size += before.len();
        if size > MAX_BYTES {
            return Err(Error::new("patch_limit", "a patch transaction exceeds1MiB"));
        }
        let start = offset(image, &edit.at, before.len())?;
        if image.bytes[start as usize..start as usize + before.len()] != before {
            return Err(Error::new(
                "patch_precondition",
                "original bytes differ from the current image; refresh the preview",
            ));
        }
        changed_bytes += before.iter().zip(&after).filter(|(a, b)| a != b).count();
        changes.push(Change {
            requested_at: edit.at.clone(),
            file_offset: Address(start),
            before: crate::hex(&before),
            after: crate::hex(&after),
            aliases: aliases(image, start, before.len()),
        });
    }
    changes.sort_by_key(|c| c.file_offset);
    for pair in changes.windows(2) {
        if pair[0].file_offset.0 + (pair[0].before.len() / 2) as u64 > pair[1].file_offset.0 {
            return Err(Error::new(
                "patch_overlap",
                "edits overlap in file bytes, including aliases; group each file range once",
            ));
        }
    }
    if changed_bytes == 0 {
        return Err(Error::new(
            "patch_empty",
            "selected edits do not change any bytes",
        ));
    }
    let mut hash = Sha256::new();
    let mut cursor = 0;
    for change in &changes {
        cancelled(cancel)?;
        let start = change.file_offset.0 as usize;
        hash.update(&image.bytes[cursor..start]);
        hash.update(bytes(&change.after)?);
        cursor = start + change.after.len() / 2;
    }
    hash.update(&image.bytes[cursor..]);
    let mut result = Preview {
        version: VERSION,
        artifact_sha256: image.info.artifact_sha256.clone(),
        mapping_sha256: crate::recognition::hash(&image.regions)?,
        result_sha256: format!("{:x}", hash.finalize()),
        changes,
        changed_bytes,
        size_preserving: true,
        sha256: String::new(),
    };
    result.sha256 = crate::recognition::hash(&result)?;
    Ok(result)
}
pub fn materialize(image: &Image, plan: &Preview, cancel: &dyn Fn() -> bool) -> Result<Vec<u8>> {
    cancelled(cancel)?;
    let request = plan
        .changes
        .iter()
        .map(|c| Edit {
            at: c.requested_at.clone(),
            before: c.before.clone(),
            after: c.after.clone(),
        })
        .collect::<Vec<_>>();
    let checked = preview(image, &request, cancel)?;
    let mut declared = plan.clone();
    declared.sha256.clear();
    if plan.sha256 != checked.sha256 || crate::recognition::hash(&declared)? != plan.sha256 {
        return Err(Error::new(
            "patch_preview_changed",
            "patch preview identity differs from current image/mapping/edits",
        ));
    }
    let mut output = image.bytes.clone();
    for change in &checked.changes {
        cancelled(cancel)?;
        let bytes = bytes(&change.after)?;
        let start = change.file_offset.0 as usize;
        output[start..start + bytes.len()].copy_from_slice(&bytes);
    }
    Ok(output)
}
