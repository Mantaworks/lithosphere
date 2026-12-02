//! Analyst ranges use the existing revisioned bookmark fact and undo history.
use crate::{
    project::{Batch, Commit, Edit, Evidence, FactKey, Field, Project, ProjectInfo},
    review::Cancellation,
    Query,
};
use lithosphere_engine::{
    data::{self, Range},
    Address, Error, Location, Result,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedRange {
    pub schema_version: u32,
    pub label: String,
    pub length: u64,
}
impl SavedRange {
    pub(crate) fn validate(&self, at: &Location) -> Result<()> {
        if self.schema_version != 1
            || self.label.trim().is_empty()
            || self.label.len() > 512
            || self.label.contains('\0')
        {
            return Err(Error::new(
                "bookmark_value",
                "range bookmark requires schema1 and a nonempty label of at most512 bytes without NUL",
            ));
        }
        Range {
            at: at.clone(),
            length: self.length,
        }
        .bounded(data::MAX_RANGE_BYTES)
    }
    pub(crate) fn from_value(value: &serde_json::Value, at: &Location) -> Result<Self> {
        let saved: Self = serde_json::from_value(value.clone())
            .map_err(|e| Error::new("bookmark_value", e.to_string()))?;
        saved.validate(at)?;
        Ok(saved)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Bookmark {
    pub artifact: String,
    pub artifact_sha256: String,
    pub range: Range,
    pub label: String,
    pub legacy_point: bool,
}
pub fn list(info: &ProjectInfo, artifact: &str, cancel: &Cancellation) -> Result<Vec<Bookmark>> {
    cancel.check()?;
    let artifact_info = info
        .artifacts
        .iter()
        .find(|a| a.id == artifact)
        .ok_or_else(|| Error::new("artifact_missing", "artifact is not in this project"))?;
    let mut rows = Vec::new();
    for edit in &info.facts {
        cancel.check()?;
        if edit.key.artifact != artifact || edit.key.field != Field::Bookmark {
            continue;
        }
        let Some(value) = edit.value.as_ref() else {
            continue;
        };
        let (label, length, legacy_point) = if let Some(label) = value.as_str() {
            (label.to_owned(), 1, true)
        } else {
            let saved = SavedRange::from_value(value, &edit.key.location)?;
            (saved.label, saved.length, false)
        };
        rows.push(Bookmark {
            artifact: artifact.into(),
            artifact_sha256: artifact_info.sha256.clone(),
            range: Range {
                at: edit.key.location.clone(),
                length,
            },
            label,
            legacy_point,
        });
    }
    rows.sort_by(|a, b| {
        (&a.range.at.space, a.range.at.address, &a.label).cmp(&(
            &b.range.at.space,
            b.range.at.address,
            &b.label,
        ))
    });
    Ok(rows)
}
pub fn page<'a>(rows: &'a [Bookmark], query: &Query) -> Result<crate::Page<&'a Bookmark>> {
    crate::page(
        rows.iter().filter(|row| {
            query.filter.as_ref().is_none_or(|f| {
                format!(
                    "{} {} {}",
                    row.label, row.range.at.space, row.range.at.address
                )
                .to_lowercase()
                .contains(&f.to_lowercase())
            })
        }),
        query,
    )
}

impl Project {
    pub fn set_bookmark(
        &mut self,
        expected: Address,
        artifact: &str,
        range: &Range,
        label: &str,
        author: &str,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        let value = SavedRange {
            schema_version: 1,
            label: label.into(),
            length: range.length,
        };
        value.validate(&range.at)?;
        cancel.check()?;
        let service = self.inspection_at(artifact, expected)?;
        let mut first = Vec::new();
        let mut offset = 0;
        // Validate the entire selected range without retaining a64MiB copy.
        // Gaps/reserved mappings cannot be saved as apparently readable data.
        while offset < range.length {
            cancel.check()?;
            let length = (range.length - offset)
                .min(65536)
                .min(service.image().max_read_bytes() as u64);
            if length == 0 {
                return Err(Error::new(
                    "read_limit",
                    "bookmark validation has no read budget",
                ));
            }
            let (bytes, _) = data::read(
                service.image(),
                &Range {
                    at: Location {
                        space: range.at.space.clone(),
                        address: Address(range.at.address.0 + offset),
                    },
                    length,
                },
                &|| cancel.check().is_err(),
            )?;
            if offset == 0 {
                first.extend_from_slice(&bytes[..bytes.len().min(32)]);
            }
            offset += length;
        }
        let hex = first.iter().map(|b| format!("{b:02x}")).collect();
        cancel.check()?;
        self.commit(
            expected,
            &Batch {
                author: author.into(),
                label: format!("Bookmark: {label}"),
                edits: vec![Edit {
                    key: FactKey {
                        artifact: artifact.into(),
                        location: range.at.clone(),
                        field: Field::Bookmark,
                    },
                    value: Some(
                        serde_json::to_value(value)
                            .map_err(|e| Error::new("bookmark_value", e.to_string()))?,
                    ),
                }],
                evidence: vec![Evidence {
                    artifact: artifact.into(),
                    location: range.at.clone(),
                    hex,
                    description: format!("Start of analyst range ({} bytes)", range.length),
                }],
            },
        )
    }
    pub fn remove_bookmark(
        &mut self,
        expected: Address,
        artifact: &str,
        at: &Location,
        author: &str,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        cancel.check()?;
        self.commit(
            expected,
            &Batch {
                author: author.into(),
                label: "Remove bookmark".into(),
                edits: vec![Edit {
                    key: FactKey {
                        artifact: artifact.into(),
                        location: at.clone(),
                        field: Field::Bookmark,
                    },
                    value: None,
                }],
                evidence: vec![],
            },
        )
    }
}
