//! Local source-permitted signature evidence; collisions never become names.
use super::{compatible, hash, validate, Features, VERSION};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_ENTRIES: usize = 256;
pub const MAX_SET_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub origin: String,
    /// The creator's explicit permission/licence declaration, not a legal verdict.
    pub permission: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub features: Features,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Set {
    pub schema_version: u32,
    pub normalization: String,
    pub library: String,
    pub provenance: Provenance,
    pub entries: Vec<Entry>,
    pub sha256: String,
}
impl Set {
    fn identity(&self) -> Result<String> {
        hash(&(
            self.schema_version,
            &self.normalization,
            &self.library,
            &self.provenance,
            &self.entries,
        ))
    }
    pub fn validate(&self, cancel: &dyn Fn() -> bool) -> Result<()> {
        compatible(self.schema_version, &self.normalization)?;
        text(&self.library, 256)?;
        text(&self.provenance.origin, 4096)?;
        text(&self.provenance.permission, 4096)?;
        if self.entries.is_empty() || self.entries.len() > MAX_ENTRIES {
            return Err(Error::new(
                "signature_limit",
                "signature sets require 1..256 entries",
            ));
        }
        let mut size = 0;
        for entry in &self.entries {
            if cancel() {
                return Err(Error::new("cancelled", "signature validation cancelled"));
            }
            text(&entry.name, 256)?;
            validate(&entry.features)?;
            size += serde_json::to_vec(entry)
                .map_err(|e| Error::new("signature_encoding", e.to_string()))?
                .len();
            if size > MAX_SET_BYTES {
                return Err(Error::new("signature_limit", "signature set exceeds16MiB"));
            }
        }
        if self.sha256 != self.identity()? {
            return Err(Error::new("signature_identity", "signature content differs from identity; recreate from the permitted original images"));
        }
        Ok(())
    }
}
fn text(value: &str, limit: usize) -> Result<()> {
    if value.trim().is_empty() || value.len() > limit || value.contains('\0') {
        Err(Error::new(
            "signature_metadata",
            "signature names/provenance must be nonempty bounded text without NUL",
        ))
    } else {
        Ok(())
    }
}

pub fn create(
    library: String,
    provenance: Provenance,
    entries: Vec<Entry>,
    cancel: &dyn Fn() -> bool,
) -> Result<Set> {
    text(&library, 256)?;
    text(&provenance.origin, 4096)?;
    text(&provenance.permission, 4096)?;
    let mut set = Set {
        schema_version: 1,
        normalization: VERSION.into(),
        library,
        provenance,
        entries,
        sha256: String::new(),
    };
    // Bound before serializing the complete set, including caller-supplied data.
    let mut size = 0;
    if set.entries.len() > MAX_ENTRIES {
        return Err(Error::new("signature_limit", "at most256 signatures"));
    }
    for entry in &set.entries {
        if cancel() {
            return Err(Error::new("cancelled", "signature generation cancelled"));
        }
        validate(&entry.features)?;
        size += serde_json::to_vec(entry)
            .map_err(|e| Error::new("signature_encoding", e.to_string()))?
            .len();
        if size > MAX_SET_BYTES {
            return Err(Error::new("signature_limit", "signature set exceeds16MiB"));
        }
    }
    set.sha256 = set.identity()?;
    set.validate(cancel)?;
    Ok(set)
}

#[derive(Debug, Serialize)]
pub struct Candidate {
    pub source_ir_complete: bool,
    pub entry: usize,
    pub name: String,
    pub source_artifact_sha256: String,
    pub source_mapping_sha256: String,
    pub source_entry: crate::Location,
    pub byte_match: bool,
    pub normalized_match: bool,
    pub evidence: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub target_ir_complete: bool,
    pub signature_sha256: String,
    pub normalization: String,
    pub target_artifact_sha256: String,
    pub target_mapping_sha256: String,
    pub target_entry: crate::Location,
    pub target_bytes_sha256: String,
    pub candidates: Vec<Candidate>,
    pub status: &'static str,
    pub requires_review: bool,
    pub equivalence_proof: bool,
}

/// Apply the signature set as derived identification evidence. Naming is a
/// separate explicitly selected, revision-checked annotation transfer.
pub fn apply(set: &Set, target: &Features, cancel: &dyn Fn() -> bool) -> Result<Report> {
    set.validate(cancel)?;
    validate(target)?;
    let mut bytes: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    let mut normalized: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (id, entry) in set.entries.iter().enumerate() {
        bytes
            .entry((&entry.features.architecture, &entry.features.bytes_sha256))
            .or_default()
            .push(id);
        if entry.features.ir_complete {
            normalized
                .entry((
                    &entry.features.architecture,
                    &entry.features.normalized_sha256,
                ))
                .or_default()
                .push(id);
        }
    }
    let exact = bytes.get(&(target.architecture.as_str(), target.bytes_sha256.as_str()));
    let strict = if target.ir_complete {
        normalized.get(&(
            target.architecture.as_str(),
            target.normalized_sha256.as_str(),
        ))
    } else {
        None
    };
    let mut ids = std::collections::BTreeSet::new();
    ids.extend(exact.into_iter().flatten().copied());
    ids.extend(strict.into_iter().flatten().copied());
    let mut candidates = vec![];
    for id in ids {
        if cancel() {
            return Err(Error::new("cancelled", "signature matching cancelled"));
        }
        let entry = &set.entries[id];
        candidates.push(Candidate {
            source_ir_complete: entry.features.ir_complete,
            entry: id,
            name: entry.name.clone(),
            source_artifact_sha256: entry.features.artifact_sha256.clone(),
            source_mapping_sha256: entry.features.mapping_sha256.clone(),
            source_entry: entry.features.entry.clone(),
            byte_match: entry.features.bytes_sha256 == target.bytes_sha256,
            normalized_match: entry.features.ir_complete
                && target.ir_complete
                && entry.features.normalized_sha256 == target.normalized_sha256,
            evidence: if entry.features.bytes_sha256 == target.bytes_sha256 {
                "exact_reachable_bytes"
            } else {
                "normalized_machine_ir"
            },
        });
    }
    Ok(Report {
        target_ir_complete: target.ir_complete,
        signature_sha256: set.sha256.clone(),
        normalization: VERSION.into(),
        target_artifact_sha256: target.artifact_sha256.clone(),
        target_mapping_sha256: target.mapping_sha256.clone(),
        target_entry: target.entry.clone(),
        target_bytes_sha256: target.bytes_sha256.clone(),
        status: match candidates.len() {
            0 => "unmatched",
            1 => "unique_candidate",
            _ => "ambiguous",
        },
        candidates,
        requires_review: true,
        equivalence_proof: false,
    })
}
