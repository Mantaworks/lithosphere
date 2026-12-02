//! Reviewed function-entry facts; matching never writes analyst assertions itself.
use super::{CompareRequest, ComparisonResult};
use crate::{
    project::{Batch, Commit, Edit, Evidence, FactKey, Field, Project},
    review::Cancellation,
};
use lithosphere_engine::{recognition, Address, Error, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransferField {
    Name,
    Comment,
    Type,
}
impl TransferField {
    fn field(self) -> Field {
        match self {
            Self::Name => Field::Name,
            Self::Comment => Field::Comment,
            Self::Type => Field::Type,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferMapping {
    /// Resolve a unique local evidence anchor. Applying still requires review.
    UniqueAnchor,
    /// A human/agent explicitly selected this source, including weak alternatives.
    Reviewed { source: usize },
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    pub comparison: CompareRequest,
    pub comparison_sha256: String,
    pub target: usize,
    pub mapping: TransferMapping,
    pub fields: Vec<TransferField>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferApply {
    pub request: TransferRequest,
    pub preview_sha256: String,
    pub overwrite_conflicts: bool,
    pub author: String,
}
#[derive(Debug, Serialize)]
pub struct TransferFact {
    pub source_key: FactKey,
    pub target_key: FactKey,
    pub source_value: Option<Value>,
    pub target_value: Option<Value>,
    pub status: &'static str,
}
#[derive(Debug, Serialize)]
pub struct TransferPreview {
    pub schema_version: u32,
    pub project_id: String,
    pub facts_revision: Address,
    pub comparison_sha256: String,
    pub index_key: String,
    pub index_sha256: String,
    pub index_source_revision: Address,
    pub source_artifact: String,
    pub target_artifact: String,
    pub source: recognition::comparison::Function,
    pub target: recognition::comparison::Function,
    pub mapping: TransferMapping,
    pub match_status: String,
    pub facts: Vec<TransferFact>,
    pub changes: usize,
    pub conflicts: usize,
    pub requires_review: bool,
    pub equivalence_proof: bool,
    pub sha256: String,
}

impl Project {
    pub fn recognition_transfer_preview(
        &self,
        expected: Address,
        target: &str,
        request: &TransferRequest,
        cancel: &Cancellation,
    ) -> Result<TransferPreview> {
        let comparison = self.recognition_compare(expected, target, &request.comparison, cancel)?;
        self.transfer_preview_at(expected, request, &comparison, cancel)
    }
    fn transfer_preview_at(
        &self,
        expected: Address,
        request: &TransferRequest,
        comparison: &ComparisonResult,
        cancel: &Cancellation,
    ) -> Result<TransferPreview> {
        cancel.check()?;
        if request.comparison_sha256 != comparison.report.sha256 {
            return Err(Error::new(
                "comparison_changed",
                "comparison identity differs; review the current comparison",
            ));
        }
        if request.fields.is_empty()
            || request.fields.len() > 3
            || request
                .fields
                .iter()
                .enumerate()
                .any(|(i, f)| request.fields[..i].contains(f))
        {
            return Err(Error::new(
                "transfer_fields",
                "select1..3 distinct function-entry fields: name, comment, type",
            ));
        }
        let matched = comparison
            .report
            .matches
            .iter()
            .find(|m| m.target == request.target)
            .ok_or_else(|| {
                Error::new(
                    "comparison_selection",
                    "target function id outside comparison",
                )
            })?;
        let source_id = match request.mapping {
            TransferMapping::UniqueAnchor => matched.source_anchor.ok_or_else(|| Error::new(
                "transfer_ambiguous", "no unique source anchor; explicitly review a source/target pair before transferring facts"))?,
            TransferMapping::Reviewed { source } => source,
        };
        let source = comparison
            .report
            .source
            .get(source_id)
            .ok_or_else(|| {
                Error::new(
                    "comparison_selection",
                    "source function id outside comparison",
                )
            })?
            .clone();
        let target = comparison.report.target[request.target].clone();
        if comparison.source_artifact == comparison.target_artifact && source.entry == target.entry
        {
            return Err(Error::new(
                "transfer_selection",
                "source and target are the same function entry",
            ));
        }
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before annotation preview",
            ));
        }
        let project_id = snapshot.info()?.identity;
        let mut facts = vec![];
        let mut changes = 0;
        let mut conflicts = 0;
        for field in &request.fields {
            cancel.check()?;
            let source_key = FactKey {
                artifact: comparison.source_artifact.clone(),
                location: source.entry.clone(),
                field: field.field(),
            };
            let target_key = FactKey {
                artifact: comparison.target_artifact.clone(),
                location: target.entry.clone(),
                field: field.field(),
            };
            let source_value = snapshot.fact(&source_key)?;
            let target_value = snapshot.fact(&target_key)?;
            let status = if source_value.is_none() {
                "source_missing"
            } else if source_value == target_value {
                "already_equal"
            } else {
                changes += 1;
                if target_value.is_some() {
                    conflicts += 1;
                    "conflict"
                } else {
                    "ready"
                }
            };
            facts.push(TransferFact {
                source_key,
                target_key,
                source_value,
                target_value,
                status,
            });
        }
        let mut preview = TransferPreview {
            schema_version: 1,
            project_id,
            facts_revision: expected,
            comparison_sha256: comparison.report.sha256.clone(),
            index_key: comparison.index_key.clone(),
            index_sha256: comparison.index_sha256.clone(),
            index_source_revision: comparison.source_revision,
            source_artifact: comparison.source_artifact.clone(),
            target_artifact: comparison.target_artifact.clone(),
            source,
            target,
            mapping: request.mapping.clone(),
            match_status: matched.status.into(),
            facts,
            changes,
            conflicts,
            requires_review: true,
            equivalence_proof: false,
            sha256: String::new(),
        };
        preview.sha256 = recognition::hash(&preview)?;
        Ok(preview)
    }
    pub fn recognition_transfer_apply(
        &mut self,
        expected: Address,
        target: &str,
        apply: &TransferApply,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        let comparison =
            self.recognition_compare(expected, target, &apply.request.comparison, cancel)?;
        let preview = self.transfer_preview_at(expected, &apply.request, &comparison, cancel)?;
        if preview.sha256 != apply.preview_sha256 {
            return Err(Error::new(
                "transfer_preview_changed",
                "preview identity differs; review the current source/target facts",
            ));
        }
        if preview.conflicts > 0 && !apply.overwrite_conflicts {
            return Err(Error::new(
                "transfer_conflict",
                "selected target facts differ; explicitly review and approve replacement",
            ));
        }
        let edits = preview
            .facts
            .iter()
            .filter(|f| matches!(f.status, "ready" | "conflict"))
            .map(|f| Edit {
                key: f.target_key.clone(),
                value: f.source_value.clone(),
            })
            .collect::<Vec<_>>();
        if edits.is_empty() {
            return Err(Error::new(
                "transfer_empty",
                "no selected source facts change the target",
            ));
        }
        let mut evidence = vec![];
        for (artifact, features) in [
            (
                &comparison.source_artifact,
                &comparison.source_features[preview.source.id].features,
            ),
            (
                &comparison.target_artifact,
                &comparison.target_features[preview.target.id].features,
            ),
        ] {
            let (at, bytes) = features.instruction_bytes.first().ok_or_else(|| {
                Error::new(
                    "transfer_evidence",
                    "function has no original instruction bytes",
                )
            })?;
            evidence.push(Evidence {
                artifact: artifact.clone(),
                location: at.clone(),
                hex: bytes.clone(),
                description: format!(
                    "Reviewed annotation transfer {}; preview {}; full function bytes {}",
                    comparison.report.sha256, preview.sha256, features.bytes_sha256
                ),
            });
        }
        cancel.check()?;
        // No cancellation check after commit: once durable, always return its revision.
        self.commit(
            expected,
            &Batch {
                author: apply.author.clone(),
                label: "Transfer reviewed function annotations".into(),
                edits,
                evidence,
            },
        )
    }
}
