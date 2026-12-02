//! Bounded metadata for native investigation browsing. Payloads load on selection.
use super::{Project, ENGINE};
use crate::Page;
use lithosphere_engine::{Address, Error, Location, Result};
use rusqlite::params;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisSummary {
    pub key: String,
    pub revision: Address,
    pub kind: String,
    pub label: String,
    pub entry: Location,
    pub valid: bool,
    pub stale_reason: Option<&'static str>,
    pub engine: String,
}
const CATALOG:&str="WITH catalog AS (SELECT key,revision,valid,json_extract(spec,'$.engine') AS engine,coalesce(json_extract(spec,'$.configuration.kind'),'analysis') AS kind,coalesce(json_extract(spec,'$.configuration.label'),json_extract(payload,'$.label'),'Saved analysis') AS label,json_extract(spec,'$.entry') AS entry FROM analysis WHERE artifact=?1) ";
impl Project {
    pub fn analysis_catalog(
        &self,
        expected: Address,
        artifact: &str,
        offset: usize,
        limit: usize,
        filter: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Page<AnalysisSummary>> {
        if limit == 0
            || limit > 200
            || offset > 1000000
            || filter.len() > 256
            || filter.contains('\0')
        {
            return Err(Error::new("analysis_catalog_limit","catalog requires1..200 rows, bounded offset and a literal UTF-8 filter of at most256bytes"));
        }
        if cancelled() {
            return Err(Error::new("cancelled", "investigation catalog cancelled"));
        }
        let snapshot = self.snapshot()?;
        super::check_revision(&snapshot.transaction, expected)?;
        let found: bool = snapshot
            .transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM artifacts WHERE id=?1)",
                [artifact],
                |r| r.get(0),
            )
            .map_err(super::sql)?;
        if !found {
            return Err(Error::new("artifact_scope", "catalog artifact missing"));
        }
        let predicate = " WHERE instr(label,?2)>0 OR instr(kind,?2)>0";
        let total: u64 = snapshot
            .transaction
            .query_row(
                &format!("{CATALOG} SELECT count(*) FROM catalog{predicate}"),
                params![artifact, filter],
                |r| r.get(0),
            )
            .map_err(super::sql)?;
        if cancelled() {
            return Err(Error::new("cancelled", "investigation catalog cancelled"));
        }
        let mut query=snapshot.transaction.prepare(&format!("{CATALOG} SELECT key,revision,valid,engine,kind,label,entry FROM catalog{predicate} ORDER BY revision DESC,key LIMIT ?3 OFFSET ?4")).map_err(super::sql)?;
        let mut rows = query
            .query(params![artifact, filter, limit as u64, offset as u64])
            .map_err(super::sql)?;
        let mut items = vec![];
        while let Some(row) = rows.next().map_err(super::sql)? {
            if cancelled() {
                return Err(Error::new("cancelled", "investigation catalog cancelled"));
            }
            let revision = Address(row.get(1).map_err(super::sql)?);
            let stored_valid: bool = row.get(2).map_err(super::sql)?;
            let engine: String = row.get(3).map_err(super::sql)?;
            let stale_reason = if !stored_valid {
                Some("dependencies_changed")
            } else if engine != ENGINE {
                Some("engine_version_changed")
            } else if revision != expected {
                Some("project_revision_changed")
            } else {
                None
            };
            let entry: String = row.get(6).map_err(super::sql)?;
            let entry: Location = serde_json::from_str(&entry)
                .map_err(|e| Error::new("project_corrupt", e.to_string()))?;
            items.push(AnalysisSummary {
                key: row.get(0).map_err(super::sql)?,
                revision,
                engine,
                kind: row.get(4).map_err(super::sql)?,
                label: row.get(5).map_err(super::sql)?,
                entry,
                valid: stale_reason.is_none(),
                stale_reason,
            });
        }
        let total = usize::try_from(total).map_err(|_| {
            Error::new(
                "analysis_catalog_limit",
                "catalog count exceeds platform bounds",
            )
        })?;
        let end = offset.saturating_add(items.len());
        Ok(Page {
            items,
            total,
            offset,
            limit,
            next_offset: (end < total).then_some(end),
        })
    }
}
