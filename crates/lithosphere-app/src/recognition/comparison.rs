//! Project-scoped version matching and replayable byte-linked block inspection.
use super::{LoadedIndex, NamedFunction};
use crate::{project::Project, review::Cancellation, Inspection, Query};
use lithosphere_engine::{
    recognition::{self, comparison, signatures::Entry},
    Address, Error, Result,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

fn minimum() -> u16 {
    9000
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareRequest {
    pub index: String,
    pub source_records: Option<Vec<usize>>,
    pub target_functions: Vec<NamedFunction>,
    #[serde(default = "minimum")]
    pub minimum_score_basis_points: u16,
}
#[derive(Debug)]
pub struct ComparisonResult {
    pub report: comparison::Report,
    pub index_key: String,
    pub index_sha256: String,
    pub source_record_ids: Vec<usize>,
    pub source_artifact: String,
    pub source_revision: Address,
    pub target_artifact: String,
    pub target_revision: Address,
    pub source_features: Vec<Entry>,
    pub target_features: Vec<Entry>,
}
impl ComparisonResult {
    pub fn block_review(
        &self,
        source: usize,
        target: usize,
        cancel: &Cancellation,
    ) -> Result<BlockReview> {
        Ok(BlockReview {
            comparison_sha256: self.report.sha256.clone(),
            source_artifact: self.source_artifact.clone(),
            source_revision: self.source_revision,
            target_artifact: self.target_artifact.clone(),
            target_revision: self.target_revision,
            source_function: source,
            target_function: target,
            report: self.blocks(source, target, cancel)?,
        })
    }
    pub fn blocks(
        &self,
        source: usize,
        target: usize,
        cancel: &Cancellation,
    ) -> Result<comparison::BlockReport> {
        cancel.check()?;
        let source = self.source_features.get(source).ok_or_else(|| {
            Error::new(
                "comparison_selection",
                "source function id outside this comparison",
            )
        })?;
        let target = self.target_features.get(target).ok_or_else(|| {
            Error::new(
                "comparison_selection",
                "target function id outside this comparison",
            )
        })?;
        let result = comparison::compare_blocks(
            &source.features,
            &target.features,
            self.report.minimum_score_basis_points,
            &|| cancel.check().is_err(),
        );
        cancel.check()?;
        result
    }
}
#[derive(Serialize)]
pub struct BlockReview {
    pub comparison_sha256: String,
    pub source_artifact: String,
    pub source_revision: Address,
    pub target_artifact: String,
    pub target_revision: Address,
    pub source_function: usize,
    pub target_function: usize,
    pub report: comparison::BlockReport,
}
fn feature(service: &Inspection, function: &NamedFunction, cancel: &Cancellation) -> Result<Entry> {
    Ok(Entry {
        name: function.name.clone(),
        features: service.recognition_features(
            Some(function.at.clone()),
            None,
            function.byte_limit,
            function.instruction_limit,
            None,
            cancel,
        )?,
    })
}
fn source_features(
    service: &Inspection,
    saved: &LoadedIndex,
    ids: &[usize],
    cancel: &Cancellation,
) -> Result<Vec<Entry>> {
    let mut entries = vec![];
    let mut bytes = 0;
    for &id in ids {
        cancel.check()?;
        let record =
            saved.index.records.get(id).ok_or_else(|| {
                Error::new("comparison_selection", "source record id outside index")
            })?;
        let function = &saved.request.functions[id];
        let entry = feature(service, function, cancel)?;
        let actual = &entry.features;
        if actual.bytes_sha256 != record.bytes_sha256
            || actual.normalized_sha256 != record.normalized_sha256
            || actual.histogram != record.histogram
            || actual.artifact_sha256 != record.artifact_sha256
            || actual.mapping_sha256 != record.mapping_sha256
            || actual.ir_complete != record.ir_complete
            || actual.entry != record.entry
            || entry.name != record.name
        {
            return Err(Error::new(
                "recognition_index_stale",
                "replayed source function differs from stored evidence; rebuild the index",
            ));
        }
        bytes += serde_json::to_vec(actual)
            .map_err(|e| Error::new("recognition_encoding", e.to_string()))?
            .len();
        if bytes > comparison::MAX_BYTES {
            return Err(Error::new(
                "recognition_limit",
                "source comparison features exceed32MiB; select fewer records",
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}
impl Project {
    pub fn recognition_compare(
        &self,
        expected: Address,
        target: &str,
        request: &CompareRequest,
        cancel: &Cancellation,
    ) -> Result<ComparisonResult> {
        cancel.check()?;
        if self.info()?.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before version comparison",
            ));
        }
        let saved = self.recognition_load_index(&request.index, cancel)?;
        let ids = request
            .source_records
            .clone()
            .unwrap_or_else(|| (0..saved.index.records.len()).collect());
        if ids.is_empty()
            || ids.len() > comparison::MAX_FUNCTIONS
            || request.target_functions.is_empty()
            || request.target_functions.len() > comparison::MAX_FUNCTIONS
        {
            return Err(Error::new(
                "recognition_limit",
                "select1..256 source and target functions",
            ));
        }
        if ids.iter().copied().collect::<BTreeSet<_>>().len() != ids.len() {
            return Err(Error::new(
                "comparison_selection",
                "source record ids cannot repeat",
            ));
        }
        let source_service = self.inspection_at(&saved.source_artifact, expected)?;
        let source = source_features(&source_service, &saved, &ids, cancel)?;
        let service = self.inspection_at(target, expected)?;
        let mut targets = vec![];
        let mut bytes = 0;
        for function in &request.target_functions {
            let entry = feature(&service, function, cancel)?;
            bytes += serde_json::to_vec(&entry.features)
                .map_err(|e| Error::new("recognition_encoding", e.to_string()))?
                .len();
            if bytes > comparison::MAX_BYTES {
                return Err(Error::new(
                    "recognition_limit",
                    "target comparison features exceed32MiB; select fewer functions",
                ));
            }
            targets.push(entry);
        }
        let report = comparison::compare(
            &source,
            &targets,
            request.minimum_score_basis_points,
            &|| cancel.check().is_err(),
        )?;
        cancel.check()?;
        Ok(ComparisonResult {
            report,
            index_key: request.index.clone(),
            index_sha256: saved.index.sha256,
            source_record_ids: ids,
            source_artifact: saved.source_artifact,
            source_revision: saved.source_revision,
            target_artifact: target.into(),
            target_revision: expected,
            source_features: source,
            target_features: targets,
        })
    }
}
#[derive(Serialize)]
pub struct ComparisonPage<'a> {
    pub comparison_sha256: &'a str,
    pub normalization: &'a str,
    pub index_key: &'a str,
    pub index_sha256: &'a str,
    pub source_record_ids: &'a [usize],
    pub source_artifact: &'a str,
    pub source_revision: Address,
    pub target_artifact: &'a str,
    pub target_revision: Address,
    pub source: &'a [comparison::Function],
    pub target: &'a [comparison::Function],
    pub source_calls: &'a [comparison::Edge],
    pub target_calls: &'a [comparison::Edge],
    pub page: crate::Page<&'a comparison::Match>,
    pub unmatched_source: &'a [usize],
    pub unmatched_target: &'a [usize],
    pub minimum_score_basis_points: u16,
    pub equivalence_proof: bool,
}
pub fn comparison_page<'a>(
    result: &'a ComparisonResult,
    query: &Query,
) -> Result<ComparisonPage<'a>> {
    let report = &result.report;
    let rows = report.matches.iter().filter(|m| {
        query.filter.as_ref().is_none_or(|f| {
            report.target[m.target]
                .name
                .to_lowercase()
                .contains(&f.to_lowercase())
        })
    });
    Ok(ComparisonPage {
        comparison_sha256: &report.sha256,
        normalization: recognition::VERSION,
        index_key: &result.index_key,
        index_sha256: &result.index_sha256,
        source_record_ids: &result.source_record_ids,
        source_artifact: &result.source_artifact,
        source_revision: result.source_revision,
        target_artifact: &result.target_artifact,
        target_revision: result.target_revision,
        source: &report.source,
        target: &report.target,
        source_calls: &report.source_calls,
        target_calls: &report.target_calls,
        page: crate::page(rows, query)?,
        unmatched_source: &report.unmatched_source,
        unmatched_target: &report.unmatched_target,
        minimum_score_basis_points: report.minimum_score_basis_points,
        equivalence_proof: false,
    })
}
