//! Bounded inverted retrieval index over independently normalized IR features.
use super::{compatible, hash, validate, Features, VERSION};
use crate::{Error, Location, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    #[serde(default = "super::complete")]
    pub ir_complete: bool,
    pub name: String,
    pub architecture: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub entry: Location,
    pub bytes_sha256: String,
    pub normalized_sha256: String,
    pub histogram: BTreeMap<String, u32>,
    pub instructions: usize,
    pub blocks: usize,
    pub edges: usize,
    pub calls: usize,
}
impl Record {
    pub fn from_features(name: String, features: &Features) -> Result<Self> {
        validate(features)?;
        let record = Self {
            ir_complete: features.ir_complete,
            name,
            architecture: features.architecture.clone(),
            artifact_sha256: features.artifact_sha256.clone(),
            mapping_sha256: features.mapping_sha256.clone(),
            entry: features.entry.clone(),
            bytes_sha256: features.bytes_sha256.clone(),
            normalized_sha256: features.normalized_sha256.clone(),
            histogram: features.histogram.clone(),
            instructions: features.instruction_count,
            blocks: features.blocks.len(),
            edges: features.blocks.iter().map(|b| b.successors.len()).sum(),
            calls: features.call_count,
        };
        record.validate()?;
        Ok(record)
    }
    fn validate(&self) -> Result<()> {
        let sha = |value: &str| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
        if self.name.trim().is_empty()
            || self.name.len() > 256
            || self.name.contains('\0')
            || !matches!(self.architecture.as_str(), "x86_64" | "aarch64")
            || ![
                &self.artifact_sha256,
                &self.mapping_sha256,
                &self.bytes_sha256,
                &self.normalized_sha256,
            ]
            .iter()
            .all(|h| sha(h))
            || self.entry.space.is_empty()
            || self.entry.space.len() > 64
            || self.instructions == 0
            || self.instructions > super::MAX_INSTRUCTIONS
            || self.blocks == 0
            || self.blocks > self.instructions
            || self.calls > self.instructions
            || self.histogram.is_empty()
            || self.histogram.len() > 8192
            || self
                .histogram
                .iter()
                .any(|(k, n)| k.len() > 512 || *n == 0 || *n > super::MAX_TOKENS_BYTES as u32)
        {
            Err(Error::new(
                "recognition_index",
                "invalid retrieval record; rebuild the index from original images",
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub schema_version: u32,
    pub normalization: String,
    pub name: String,
    pub records: Vec<Record>,
    pub postings: BTreeMap<String, Vec<usize>>,
    pub sha256: String,
}
fn postings(records: &[Record]) -> BTreeMap<String, Vec<usize>> {
    let mut result: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (id, record) in records.iter().enumerate() {
        for key in record.histogram.keys() {
            result.entry(key.clone()).or_default().push(id);
        }
    }
    result
}
impl Index {
    fn identity(&self) -> Result<String> {
        hash(&(
            self.schema_version,
            &self.normalization,
            &self.name,
            &self.records,
            &self.postings,
        ))
    }
    pub fn validate(&self, cancel: &dyn Fn() -> bool) -> Result<()> {
        compatible(self.schema_version, &self.normalization)?;
        if self.name.trim().is_empty()
            || self.name.len() > 256
            || self.name.contains('\0')
            || self.records.is_empty()
            || self.records.len() > MAX_ENTRIES
        {
            return Err(Error::new(
                "recognition_index",
                "index requires a name and1..10000 records",
            ));
        }
        let mut size = 0;
        for record in &self.records {
            if cancel() {
                return Err(Error::new("cancelled", "index validation cancelled"));
            }
            record.validate()?;
            size += serde_json::to_vec(record)
                .expect("record serialization")
                .len();
            if size > MAX_BYTES {
                return Err(Error::new(
                    "recognition_limit",
                    "index exceeds8MiB; create another bounded index",
                ));
            }
        }
        if self.postings != postings(&self.records) || self.sha256 != self.identity()? {
            return Err(Error::new(
                "recognition_index",
                "index evidence/content identity differs; rebuild from original images",
            ));
        }
        if serde_json::to_vec(self).expect("index serialization").len() > MAX_BYTES {
            return Err(Error::new(
                "recognition_limit",
                "index exceeds8MiB; create another bounded index",
            ));
        }
        Ok(())
    }
}
pub fn build(name: String, records: Vec<Record>, cancel: &dyn Fn() -> bool) -> Result<Index> {
    if records.is_empty() || records.len() > MAX_ENTRIES {
        return Err(Error::new("recognition_limit", "select1..10000 functions"));
    }
    let mut size = 0;
    for record in &records {
        if cancel() {
            return Err(Error::new("cancelled", "index build cancelled"));
        }
        record.validate()?;
        size += serde_json::to_vec(record)
            .expect("record serialization")
            .len();
        if size > MAX_BYTES {
            return Err(Error::new(
                "recognition_limit",
                "index exceeds8MiB; create another bounded index",
            ));
        }
    }
    let mut index = Index {
        schema_version: 1,
        normalization: VERSION.into(),
        name,
        postings: postings(&records),
        records,
        sha256: String::new(),
    };
    index.sha256 = index.identity()?;
    index.validate(cancel)?;
    Ok(index)
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub ir_complete: bool,
    pub record: usize,
    pub name: String,
    pub source_artifact_sha256: String,
    pub source_mapping_sha256: String,
    pub source_entry: Location,
    pub score_basis_points: u16,
    pub common_features: usize,
    pub byte_match: bool,
    pub normalized_match: bool,
    pub reasons: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct Retrieval {
    pub target_ir_complete: bool,
    pub index_sha256: String,
    pub normalization: String,
    pub target_artifact_sha256: String,
    pub target_mapping_sha256: String,
    pub target_entry: Location,
    pub candidates: Vec<Hit>,
    pub records_considered: usize,
    pub records_indexed: usize,
    pub minimum_score_basis_points: u16,
    pub top_score_tied: bool,
    pub equivalence_proof: bool,
}
fn norm(values: &BTreeMap<String, u32>) -> f64 {
    values
        .values()
        .map(|v| (*v as f64).powi(2))
        .sum::<f64>()
        .sqrt()
}
pub fn query(
    index: &Index,
    target: &Features,
    minimum: u16,
    cancel: &dyn Fn() -> bool,
) -> Result<Retrieval> {
    index.validate(cancel)?;
    validate(target)?;
    if minimum > 10000 {
        return Err(Error::new(
            "recognition_score",
            "minimum score must be0..10000",
        ));
    }
    let mut selected = BTreeSet::new();
    for key in target.histogram.keys() {
        if let Some(ids) = index.postings.get(key) {
            selected.extend(ids.iter().copied());
        }
    }
    let considered = selected.len();
    let target_norm = norm(&target.histogram);
    let mut candidates = vec![];
    for id in selected {
        if cancel() {
            return Err(Error::new("cancelled", "similarity retrieval cancelled"));
        }
        let record = &index.records[id];
        let dot: f64 = target
            .histogram
            .iter()
            .map(|(k, n)| *n as f64 * record.histogram.get(k).copied().unwrap_or(0) as f64)
            .sum();
        let divisor = target_norm * norm(&record.histogram);
        let score = if divisor == 0. {
            0.
        } else {
            (dot / divisor).clamp(0., 1.)
        };
        let score = (score * 10000.).round() as u16;
        if score < minimum {
            continue;
        }
        let common = target
            .histogram
            .keys()
            .filter(|k| record.histogram.contains_key(*k))
            .count();
        let same_arch = record.architecture == target.architecture;
        let exact = same_arch && record.bytes_sha256 == target.bytes_sha256;
        let normalized = same_arch
            && record.ir_complete
            && target.ir_complete
            && record.normalized_sha256 == target.normalized_sha256;
        let mut reasons = vec![
            format!("{common} shared normalized data/control-flow features"),
            format!(
                "CFG blocks {}→{}; edges {}→{}",
                record.blocks,
                target.blocks.len(),
                record.edges,
                target
                    .blocks
                    .iter()
                    .map(|b| b.successors.len())
                    .sum::<usize>()
            ),
        ];
        if exact {
            reasons.push("equal reachable instruction bytes".into());
        }
        if normalized {
            reasons.push("equal strict normalized machine IR; not an equivalence proof".into());
        }
        if !same_arch {
            reasons.push("different architecture; broad features only".into());
        }
        if !record.ir_complete || !target.ir_complete {
            reasons.push("opaque decoded instruction effects; pattern evidence only".into());
        }
        candidates.push(Hit {
            ir_complete: record.ir_complete && target.ir_complete,
            record: id,
            name: record.name.clone(),
            source_artifact_sha256: record.artifact_sha256.clone(),
            source_mapping_sha256: record.mapping_sha256.clone(),
            source_entry: record.entry.clone(),
            score_basis_points: score,
            common_features: common,
            byte_match: exact,
            normalized_match: normalized,
            reasons,
        });
    }
    candidates.sort_by(|a, b| {
        b.score_basis_points
            .cmp(&a.score_basis_points)
            .then_with(|| b.normalized_match.cmp(&a.normalized_match))
            .then_with(|| b.byte_match.cmp(&a.byte_match))
            .then_with(|| a.record.cmp(&b.record))
    });
    let tied = candidates.len() > 1
        && candidates[0].score_basis_points == candidates[1].score_basis_points;
    Ok(Retrieval {
        target_ir_complete: target.ir_complete,
        index_sha256: index.sha256.clone(),
        normalization: VERSION.into(),
        target_artifact_sha256: target.artifact_sha256.clone(),
        target_mapping_sha256: target.mapping_sha256.clone(),
        target_entry: target.entry.clone(),
        candidates,
        records_considered: considered,
        records_indexed: index.records.len(),
        minimum_score_basis_points: minimum,
        top_score_tied: tied,
        equivalence_proof: false,
    })
}
