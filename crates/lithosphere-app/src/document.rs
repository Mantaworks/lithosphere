//! Shared read model for a raw binary or a durable project's analyst snapshot.
use crate::{
    project::{Field, Project},
    review::{Cancellation, Index},
    Inspection,
};
use lithosphere_engine::{Address, Error, Limits, Location, Result};
use std::{collections::BTreeMap, io::Read, path::Path};
pub struct ProjectContext {
    pub identity: String,
    pub revision: Address,
    pub artifact: String,
    pub type_hints: Vec<lithosphere_engine::types::recovery::Hint>,
    annotations: BTreeMap<(String, Address), Vec<String>>,
}
impl ProjectContext {
    pub fn apply_bookmark_commit(
        &mut self,
        base: Address,
        commit: &crate::project::Commit,
        edits: &[crate::project::Edit],
    ) -> Result<()> {
        if self.revision != base || base.0.checked_add(1) != Some(commit.revision.0) {
            return Err(Error::new(
                "revision_conflict",
                "native bookmark snapshot changed",
            ));
        }
        let updates = edits
            .iter()
            .map(|edit| {
                if edit.key.artifact != self.artifact || edit.key.field != Field::Bookmark {
                    return Err(Error::new(
                        "artifact_scope",
                        "bookmark refresh must contain only this artifact's bookmark edits",
                    ));
                }
                let label = edit
                    .value
                    .as_ref()
                    .map(|value| {
                        if let Some(text) = value.as_str() {
                            Ok(text.to_owned())
                        } else {
                            let saved = crate::bookmarks::SavedRange::from_value(
                                value,
                                &edit.key.location,
                            )?;
                            Ok(format!("{} · {} bytes", saved.label, saved.length))
                        }
                    })
                    .transpose()?;
                Ok((edit.key.location.clone(), label))
            })
            .collect::<Result<Vec<_>>>()?;
        for (at, label) in updates {
            let lines = self.annotations.entry((at.space, at.address)).or_default();
            lines.retain(|line| !line.starts_with("Bookmark: "));
            if let Some(label) = label {
                lines.push(format!("Bookmark: {label}"));
            }
        }
        self.revision = commit.revision;
        Ok(())
    }
    pub fn annotations(&self, at: &Location) -> &[String] {
        self.annotations
            .get(&(at.space.clone(), at.address))
            .map_or(&[], Vec::as_slice)
    }
}
pub struct Document {
    pub inspection: Inspection,
    pub index: Index,
    pub project: Option<ProjectContext>,
}
impl Document {
    pub fn open(path: &Path, artifact: Option<&str>, cancel: &Cancellation) -> Result<Self> {
        cancel.check()?;
        let mut header = [0u8; 16];
        let mut file =
            std::fs::File::open(path).map_err(|e| Error::new("file_open", e.to_string()))?;
        if !file
            .metadata()
            .map_err(|e| Error::new("file_metadata", e.to_string()))?
            .is_file()
        {
            return Err(Error::new(
                "not_regular_file",
                "document must be a regular file",
            ));
        }
        let n = file
            .read(&mut header)
            .map_err(|e| Error::new("file_read", e.to_string()))?;
        if n != 16 || &header != b"SQLite format 3\0" {
            if artifact.is_some() {
                return Err(Error::new(
                    "not_project",
                    "artifact selection requires a project",
                ));
            }
            let inspection = Inspection::open(path, None, Limits::default())?;
            let index = inspection.review_index(cancel)?;
            return Ok(Self {
                inspection,
                index,
                project: None,
            });
        }
        let project = Project::open(path)?;
        let snapshot = project.snapshot()?;
        let info = snapshot.info()?;
        let selected = match artifact {
            Some(id) => info
                .artifacts
                .iter()
                .find(|a| a.id == id)
                .ok_or_else(|| Error::new("artifact_missing", "selected artifact not found"))?,
            None if info.artifacts.len() == 1 => &info.artifacts[0],
            _ => {
                return Err(Error::new(
                    "project_artifact_required",
                    "select an artifact explicitly for an empty or multi-artifact project",
                ));
            }
        };
        let inspection = project.inspection(&selected.id)?;
        drop(snapshot);
        let mut index = inspection.review_index(cancel)?;
        let mut type_hints = vec![];
        let mut names = BTreeMap::new();
        let mut annotations: BTreeMap<_, Vec<String>> = BTreeMap::new();
        for fact in info
            .facts
            .into_iter()
            .filter(|f| f.key.artifact == selected.id)
        {
            let Some(value) = fact.value else {
                continue;
            };
            if fact.key.field == Field::Type {
                if let Some(text) = value.as_str() {
                    type_hints.push(lithosphere_engine::types::recovery::Hint {
                        entry: fact.key.location.clone(),
                        declaration: text.into(),
                    });
                }
            }
            let at = (fact.key.location.space, fact.key.location.address);
            if fact.key.field == Field::Name {
                if let Some(name) = value.as_str() {
                    names.insert(at.clone(), name.to_owned());
                }
            }
            let label = match fact.key.field {
                Field::Name => "Analyst name",
                Field::Type => "Analyst type",
                Field::Comment => "Comment",
                Field::Bookmark => "Bookmark",
                Field::Override => "Explicit override",
            };
            let text = value.as_str().map_or_else(
                || {
                    if fact.key.field == Field::Bookmark {
                        if let Ok(saved) = crate::bookmarks::SavedRange::from_value(
                            &value,
                            &Location {
                                space: at.0.clone(),
                                address: at.1,
                            },
                        ) {
                            return format!("{} · {} bytes", saved.label, saved.length);
                        }
                    }
                    value.to_string()
                },
                str::to_owned,
            );
            annotations
                .entry(at)
                .or_default()
                .push(format!("{label}: {text}"));
        }
        for function in &mut index.functions {
            if let Some(name) =
                names.get(&(function.location.space.clone(), function.location.address))
            {
                function.name = name.clone();
                function.source = "analyst";
            }
        }
        cancel.check()?;
        Ok(Self {
            inspection,
            index,
            project: Some(ProjectContext {
                identity: info.identity,
                revision: info.revision,
                artifact: selected.id.clone(),
                type_hints,
                annotations,
            }),
        })
    }
}
