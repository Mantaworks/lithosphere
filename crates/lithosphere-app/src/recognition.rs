//! Shared, bounded recognition work; desktop and agents use identical evidence.
mod comparison;
mod transfer;
use crate::{
    project::{AnalysisSpec, Dependency, Project, ENGINE},
    Query,
};
use crate::{review::Cancellation, Inspection};
pub use comparison::{comparison_page, BlockReview, CompareRequest, ComparisonResult};
use lithosphere_engine::recognition::signatures;
use lithosphere_engine::{recognition, Location, Result};
use lithosphere_engine::{Address, Error};
use recognition::index;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use transfer::{
    TransferApply, TransferFact, TransferField, TransferMapping, TransferPreview, TransferRequest,
};

fn bytes_default() -> usize {
    256
}
fn instructions_default() -> usize {
    1024
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedFunction {
    pub name: String,
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    #[serde(default = "bytes_default")]
    pub byte_limit: usize,
    #[serde(default = "instructions_default")]
    pub instruction_limit: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureRequest {
    pub library: String,
    pub provenance: signatures::Provenance,
    pub functions: Vec<NamedFunction>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    #[serde(default = "bytes_default")]
    pub byte_limit: usize,
    #[serde(default = "instructions_default")]
    pub instruction_limit: usize,
}
fn minimum_score() -> u16 {
    1000
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IndexQuery {
    pub index: String,
    pub function: Target,
    #[serde(default = "minimum_score")]
    pub minimum_score_basis_points: u16,
}
#[derive(Debug, Serialize)]
pub struct IndexBuilt {
    pub ir_complete_records: usize,
    pub pattern_records: usize,
    pub key: String,
    pub sha256: String,
    pub normalization: &'static str,
    pub source_artifact: String,
    pub source_revision: Address,
    pub records: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIndex {
    index: index::Index,
    request: SignatureRequest,
}
#[derive(Debug)]
pub struct LoadedIndex {
    pub index: index::Index,
    pub request: SignatureRequest,
    pub source_artifact: String,
    pub source_revision: Address,
}
#[derive(Debug)]
pub struct RetrievalResult {
    pub report: index::Retrieval,
    pub index_key: String,
    pub source_artifact: String,
    pub source_revision: Address,
    pub target_artifact: String,
    pub target_revision: Address,
}

impl Project {
    pub fn recognition_index(
        &mut self,
        expected: Address,
        artifact: &str,
        request: &SignatureRequest,
        cancel: &Cancellation,
    ) -> Result<IndexBuilt> {
        cancel.check()?;
        if request.functions.is_empty() || request.functions.len() > index::MAX_ENTRIES {
            return Err(Error::new(
                "recognition_limit",
                "select1..10000 functions for a bounded index",
            ));
        }
        for (text, limit) in [
            (&request.library, 256),
            (&request.provenance.origin, 4096),
            (&request.provenance.permission, 4096),
        ] {
            if text.trim().is_empty() || text.len() > limit || text.contains('\0') {
                return Err(Error::new(
                    "signature_metadata",
                    "index name and source-permission metadata must be nonempty bounded text",
                ));
            }
        }
        let service = self.inspection_at(artifact, expected)?;
        let mut records = vec![];
        let mut bytes = 0;
        for function in &request.functions {
            cancel.check()?;
            let features = service.recognition_features(
                Some(function.at.clone()),
                None,
                function.byte_limit,
                function.instruction_limit,
                None,
                cancel,
            )?;
            let record = index::Record::from_features(function.name.clone(), &features)?;
            bytes += serde_json::to_vec(&record)
                .map_err(|e| Error::new("recognition_encoding", e.to_string()))?
                .len();
            if bytes > index::MAX_BYTES {
                return Err(Error::new(
                    "recognition_limit",
                    "index exceeds8MiB; create another bounded index",
                ));
            }
            records.push(record);
        }
        let index = index::build(request.library.clone(), records, &|| {
            cancel.check().is_err()
        })?;
        let count = index.records.len();
        let ir_complete_records = index.records.iter().filter(|r| r.ir_complete).count();
        let sha256 = index.sha256.clone();
        let spec = AnalysisSpec {
            artifact: artifact.into(),
            engine: ENGINE.into(),
            configuration: serde_json::json!({"operation":"recognition_index","normalization":recognition::VERSION,"request_sha256":recognition::hash(request)?}),
            entry: request.functions[0].at.clone(),
            dependencies: vec![Dependency::Debug(artifact.into())],
        };
        let payload = serde_json::to_value(StoredIndex {
            index,
            request: request.clone(),
        })
        .map_err(|e| Error::new("recognition_encoding", e.to_string()))?;
        cancel.check()?;
        let key = self.put_analysis(expected, &spec, &payload)?;
        Ok(IndexBuilt {
            ir_complete_records,
            pattern_records: count - ir_complete_records,
            key,
            sha256,
            normalization: recognition::VERSION,
            source_artifact: artifact.into(),
            source_revision: expected,
            records: count,
        })
    }
    pub fn recognition_load_index(&self, key: &str, cancel: &Cancellation) -> Result<LoadedIndex> {
        cancel.check()?;
        let saved = self.analysis(key)?.ok_or_else(|| {
            Error::new(
                "recognition_index_missing",
                "index not found; build it from the original source image",
            )
        })?;
        if !saved.valid || saved.spec.configuration["operation"] != "recognition_index" {
            return Err(Error::new(
                "recognition_index_stale",
                "index is stale or is a different analysis kind; rebuild from the original source image",
            ));
        }
        let normalization = saved.spec.configuration["normalization"]
            .as_str()
            .unwrap_or("");
        recognition::compatible(1, normalization)?;
        let stored: StoredIndex = serde_json::from_value(saved.payload)
            .map_err(|e| Error::new("recognition_index", format!("invalid index; rebuild: {e}")))?;
        stored.index.validate(&|| cancel.check().is_err())?;
        if saved.spec.configuration["request_sha256"] != recognition::hash(&stored.request)?
            || stored.request.functions.len() != stored.index.records.len()
        {
            return Err(Error::new(
                "recognition_index",
                "stored selection differs; rebuild the index",
            ));
        }
        cancel.check()?;
        Ok(LoadedIndex {
            index: stored.index,
            request: stored.request,
            source_artifact: saved.spec.artifact,
            source_revision: saved.revision,
        })
    }
    pub fn recognition_query(
        &self,
        expected: Address,
        artifact: &str,
        query: &IndexQuery,
        cancel: &Cancellation,
    ) -> Result<RetrievalResult> {
        if self.info()?.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project revision changed before similarity retrieval",
            ));
        }
        let saved = self.recognition_load_index(&query.index, cancel)?;
        let f = &query.function;
        let target = self
            .inspection_at(artifact, expected)?
            .recognition_features(
                Some(f.at.clone()),
                None,
                f.byte_limit,
                f.instruction_limit,
                None,
                cancel,
            )?;
        let result = index::query(
            &saved.index,
            &target,
            query.minimum_score_basis_points,
            &|| cancel.check().is_err(),
        );
        cancel.check()?;
        Ok(RetrievalResult {
            report: result?,
            index_key: query.index.clone(),
            source_artifact: saved.source_artifact,
            source_revision: saved.source_revision,
            target_artifact: artifact.into(),
            target_revision: expected,
        })
    }
}

#[derive(Serialize)]
pub struct RetrievalPage<'a> {
    pub target_ir_complete: bool,
    pub index_key: &'a str,
    pub source_artifact: &'a str,
    pub source_revision: Address,
    pub target_artifact: &'a str,
    pub target_revision: Address,
    pub index_sha256: &'a str,
    pub normalization: &'a str,
    pub target_artifact_sha256: &'a str,
    pub target_mapping_sha256: &'a str,
    pub target_entry: &'a Location,
    pub page: crate::Page<&'a index::Hit>,
    pub records_considered: usize,
    pub records_indexed: usize,
    pub minimum_score_basis_points: u16,
    pub top_score_tied: bool,
    pub equivalence_proof: bool,
}
pub fn retrieval_page<'a>(result: &'a RetrievalResult, query: &Query) -> Result<RetrievalPage<'a>> {
    let report = &result.report;
    let rows = report.candidates.iter().filter(|hit| {
        query
            .filter
            .as_ref()
            .is_none_or(|f| hit.name.to_lowercase().contains(&f.to_lowercase()))
    });
    Ok(RetrievalPage {
        target_ir_complete: report.target_ir_complete,
        index_key: &result.index_key,
        source_artifact: &result.source_artifact,
        source_revision: result.source_revision,
        target_artifact: &result.target_artifact,
        target_revision: result.target_revision,
        index_sha256: &report.index_sha256,
        normalization: &report.normalization,
        target_artifact_sha256: &report.target_artifact_sha256,
        target_mapping_sha256: &report.target_mapping_sha256,
        target_entry: &report.target_entry,
        page: crate::page(rows, query)?,
        records_considered: report.records_considered,
        records_indexed: report.records_indexed,
        minimum_score_basis_points: report.minimum_score_basis_points,
        top_score_tied: report.top_score_tied,
        equivalence_proof: false,
    })
}

impl Inspection {
    pub fn signatures_create(
        &self,
        request: &SignatureRequest,
        cancel: &Cancellation,
    ) -> Result<signatures::Set> {
        cancel.check()?;
        if request.functions.is_empty() || request.functions.len() > signatures::MAX_ENTRIES {
            return Err(lithosphere_engine::Error::new(
                "signature_limit",
                "select1..256 library functions",
            ));
        }
        let mut entries = vec![];
        let mut size = 0;
        for function in &request.functions {
            let features = self.recognition_features(
                Some(function.at.clone()),
                None,
                function.byte_limit,
                function.instruction_limit,
                None,
                cancel,
            )?;
            let entry = signatures::Entry {
                name: function.name.clone(),
                features,
            };
            size += serde_json::to_vec(&entry)
                .map_err(|e| lithosphere_engine::Error::new("signature_encoding", e.to_string()))?
                .len();
            if size > signatures::MAX_SET_BYTES {
                return Err(lithosphere_engine::Error::new(
                    "signature_limit",
                    "signature set exceeds16MiB",
                ));
            }
            entries.push(entry);
        }
        let result = signatures::create(
            request.library.clone(),
            request.provenance.clone(),
            entries,
            &|| cancel.check().is_err(),
        );
        cancel.check()?;
        result
    }
    pub fn signatures_apply(
        &self,
        set: &signatures::Set,
        at: Option<Location>,
        symbol: Option<&str>,
        byte_limit: usize,
        instruction_limit: usize,
        cancel: &Cancellation,
    ) -> Result<signatures::Report> {
        cancel.check()?;
        set.validate(&|| cancel.check().is_err())?;
        let target =
            self.recognition_features(at, symbol, byte_limit, instruction_limit, None, cancel)?;
        let result = signatures::apply(set, &target, &|| cancel.check().is_err());
        cancel.check()?;
        result
    }
    pub fn recognition_features(
        &self,
        at: Option<Location>,
        symbol: Option<&str>,
        byte_limit: usize,
        instruction_limit: usize,
        expected_normalization: Option<&str>,
        cancel: &Cancellation,
    ) -> Result<recognition::Features> {
        cancel.check()?;
        recognition::compatible(1, expected_normalization.unwrap_or(recognition::VERSION))?;
        let decoded = self.disassemble(at, symbol, byte_limit, instruction_limit)?;
        let mut lifted = Vec::with_capacity(decoded.len());
        for instruction in &decoded {
            cancel.check()?;
            lifted.push(lithosphere_engine::lift::lift(instruction));
        }
        let result = recognition::features(self.image(), &lifted, &|| cancel.check().is_err());
        cancel.check()?;
        result
    }
}
