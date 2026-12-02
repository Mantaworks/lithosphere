//! Scoped change review: page metadata first, then bounded diffs or byte evidence.
use super::*;
use crate::review::Cancellation;
use crate::Page;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

struct ReadBudget<'a>(&'a Connection);
impl Drop for ReadBudget<'_> {
    fn drop(&mut self) {
        self.0.progress_handler(0, None::<fn() -> bool>);
    }
}
impl Project {
    /// A scoped SQLite VM hook stops active reads, including a count with no rows.
    /// The hook owns its token and is removed before this connection can be reused.
    pub(crate) fn read_with_budget<T>(
        &self,
        cancel: &Cancellation,
        max_ms: u64,
        work: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        cancel.check()?;
        let start = std::time::Instant::now();
        let duration = Duration::from_millis(max_ms);
        let expired = Arc::new(AtomicBool::new(false));
        let hit = expired.clone();
        let token = cancel.clone();
        self.connection.progress_handler(
            1000,
            Some(move || {
                if token.check().is_err() {
                    return true;
                }
                if start.elapsed() >= duration {
                    hit.store(true, Ordering::Release);
                    return true;
                }
                false
            }),
        );
        let registration = ReadBudget(&self.connection);
        let result = work(self);
        drop(registration);
        cancel.check()?;
        if expired.load(Ordering::Acquire) || start.elapsed() >= duration {
            return Err(Error::new(
                "analysis_budget",
                "Change review exceeded its read deadline",
            ));
        }
        result
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChangeSummary {
    pub revision: Address,
    pub author: String,
    pub label: String,
    pub changes: usize,
    pub evidence: usize,
    pub undo_of: Option<Address>,
    pub artifact_only: bool,
    pub already_undone: bool,
}

#[derive(Debug, Serialize)]
pub struct ChangeEdit {
    pub key: FactKey,
    pub before: Option<Value>,
    pub after: Option<Value>,
}
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ChangeRow {
    Edit(ChangeEdit),
    Evidence(Evidence),
}
#[derive(Debug, Serialize)]
pub struct ChangePage {
    pub summary: ChangeSummary,
    pub page: Page<ChangeRow>,
    pub author_is_claimed_label: bool,
}
const SCOPED: &str =
    "EXISTS(SELECT 1 FROM json_each(h.forward) f WHERE json_extract(f.value,'$.key.artifact')=?1)";
const META:&str="h.revision,h.author,h.label,(SELECT count(*) FROM json_each(h.forward) f WHERE json_extract(f.value,'$.key.artifact')=?1),(SELECT count(*) FROM json_each(coalesce(e.evidence,'[]')) f WHERE json_extract(f.value,'$.artifact')=?1),h.undo_of,NOT EXISTS(SELECT 1 FROM json_each(h.forward) f WHERE json_extract(f.value,'$.key.artifact')<>?1),EXISTS(SELECT 1 FROM history u WHERE u.undo_of=h.revision)";
fn summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeSummary> {
    Ok(ChangeSummary {
        revision: Address(row.get(0)?),
        author: row.get(1)?,
        label: row.get(2)?,
        changes: row.get(3)?,
        evidence: row.get(4)?,
        undo_of: row.get::<_, Option<u64>>(5)?.map(Address),
        artifact_only: row.get(6)?,
        already_undone: row.get(7)?,
    })
}
fn check_page(offset: usize, limit: usize) -> Result<()> {
    if limit == 0 || limit > 200 || offset > 1000000 {
        Err(Error::new(
            "page_limit",
            "Review requires1..200 rows and an offset at most1000000",
        ))
    } else {
        Ok(())
    }
}
fn check_artifact(snapshot: &Snapshot<'_>, artifact: &str) -> Result<()> {
    let found: bool = snapshot
        .transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE id=?1)",
            [artifact],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if found {
        Ok(())
    } else {
        Err(Error::new(
            "artifact_scope",
            "Change review artifact is missing",
        ))
    }
}
impl Project {
    pub fn changes_catalog(
        &self,
        expected: Address,
        artifact: &str,
        offset: usize,
        limit: usize,
        filter: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Page<ChangeSummary>> {
        check_page(offset, limit)?;
        bounded(filter, 256)?;
        if cancelled() {
            return Err(Error::new("cancelled", "Change review cancelled"));
        }
        let snapshot = self.snapshot()?;
        check_revision(&snapshot.transaction, expected)?;
        check_artifact(&snapshot, artifact)?;
        let predicate = format!("{SCOPED} AND (instr(h.author,?2)>0 OR instr(h.label,?2)>0)");
        let total: usize = snapshot
            .transaction
            .query_row(
                &format!("SELECT count(*) FROM history h WHERE {predicate}"),
                params![artifact, filter],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let mut query=snapshot.transaction.prepare(&format!("SELECT {META} FROM history h LEFT JOIN batch_evidence e USING(revision) WHERE {predicate} ORDER BY h.revision DESC LIMIT ?3 OFFSET ?4")).map_err(sql)?;
        let mut rows = query
            .query(params![artifact, filter, limit, offset])
            .map_err(sql)?;
        let mut items = vec![];
        while let Some(row) = rows.next().map_err(sql)? {
            if cancelled() {
                return Err(Error::new("cancelled", "Change review cancelled"));
            }
            items.push(summary(row).map_err(sql)?);
        }
        let end = offset.saturating_add(items.len());
        Ok(Page {
            items,
            total,
            offset,
            limit,
            next_offset: (end < total).then_some(end),
        })
    }
    pub fn change_page(
        &self,
        expected: Address,
        artifact: &str,
        batch: Address,
        offset: usize,
        limit: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ChangePage> {
        check_page(offset, limit)?;
        if cancelled() {
            return Err(Error::new("cancelled", "Change review cancelled"));
        }
        let snapshot = self.snapshot()?;
        check_revision(&snapshot.transaction, expected)?;
        check_artifact(&snapshot, artifact)?;
        let summary=snapshot.transaction.query_row(&format!("SELECT {META} FROM history h LEFT JOIN batch_evidence e USING(revision) WHERE h.revision=?2 AND {SCOPED}"),params![artifact,batch.0],summary).optional().map_err(sql)?.ok_or_else(||Error::new("batch_missing","No change for this artifact at that revision"))?;
        // Only selected rows leave SQLite. The complete transaction remains the undo authority.
        let query="WITH rows AS (SELECT 0 AS kind,CAST(f.key AS INTEGER) AS ordinal,f.value AS forward,i.value AS inverse FROM history h,json_each(h.forward) f JOIN json_each(h.inverse) i ON json_extract(i.value,'$.key')=json_extract(f.value,'$.key') WHERE h.revision=?2 AND json_extract(f.value,'$.key.artifact')=?1 UNION ALL SELECT 1,CAST(e.key AS INTEGER),e.value,NULL FROM batch_evidence b,json_each(b.evidence) e WHERE b.revision=?2 AND json_extract(e.value,'$.artifact')=?1) SELECT kind,forward,inverse FROM rows ORDER BY kind,ordinal LIMIT ?3 OFFSET ?4";
        let mut statement = snapshot.transaction.prepare(query).map_err(sql)?;
        let mut rows = statement
            .query(params![artifact, batch.0, limit, offset])
            .map_err(sql)?;
        let mut items = vec![];
        while let Some(row) = rows.next().map_err(sql)? {
            if cancelled() {
                return Err(Error::new("cancelled", "Change review cancelled"));
            }
            let forward: String = row.get(1).map_err(sql)?;
            if row.get::<_, u8>(0).map_err(sql)? == 0 {
                let edit: Edit = decode(&forward)?;
                let inverse: Edit = decode(&row.get::<_, String>(2).map_err(sql)?)?;
                items.push(ChangeRow::Edit(ChangeEdit {
                    key: edit.key,
                    before: inverse.value,
                    after: edit.value,
                }));
            } else {
                items.push(ChangeRow::Evidence(decode(&forward)?));
            }
        }
        let total = summary.changes + summary.evidence;
        let end = offset.saturating_add(items.len());
        Ok(ChangePage {
            summary,
            page: Page {
                items,
                total,
                offset,
                limit,
                next_offset: (end < total).then_some(end),
            },
            author_is_claimed_label: true,
        })
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn active_sql_read_is_interrupted_and_connection_is_reusable() {
        let path = std::env::temp_dir().join(format!(
            "lithosphere-p23-read-budget-{}.litho",
            std::process::id()
        ));
        let p = Project::create(&path).unwrap();
        let expensive = |p: &Project| {
            p.connection.query_row("WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<100000000) SELECT sum(x) FROM n",[],|r|r.get::<_,u64>(0)).map_err(sql)
        };
        let start = std::time::Instant::now();
        assert_eq!(
            p.read_with_budget(&Cancellation::default(), 5, expensive)
                .unwrap_err()
                .code,
            "analysis_budget"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(p.info().unwrap().revision, Address(0));
        let cancellation = Cancellation::default();
        let request = cancellation.clone();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            request.cancel();
        });
        assert_eq!(
            p.read_with_budget(&cancellation, 1000, expensive)
                .unwrap_err()
                .code,
            "cancelled"
        );
        trigger.join().unwrap();
        assert_eq!(p.info().unwrap().revision, Address(0));
        assert_eq!(
            p.read_with_budget(&Cancellation::default(), 100, |p| p.revision())
                .unwrap(),
            Address(0)
        );
        drop(p);
        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_file(path.with_extension("litho-wal"));
        let _ = std::fs::remove_file(path.with_extension("litho-shm"));
    }
}
