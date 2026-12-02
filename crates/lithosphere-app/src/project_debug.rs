//! Immutable debug blobs and append-only, revisioned artifact bindings.
use super::*;
use lithosphere_engine::types::pdb;
pub(super) const SCHEMA: &str = r#"
CREATE TABLE debug_sources (sha256 TEXT PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE artifact_debug (artifact TEXT NOT NULL REFERENCES artifacts(id), revision INTEGER NOT NULL, sha256 TEXT NOT NULL REFERENCES debug_sources(sha256), name TEXT NOT NULL, identity TEXT NOT NULL, PRIMARY KEY(artifact,revision));
CREATE INDEX debug_revision ON artifact_debug(artifact,revision DESC);
"#;
const MAX_PDB: u64 = 64 * 1024 * 1024;
#[derive(Debug, Serialize, Deserialize)]
pub struct DebugAttachment {
    pub revision: Address,
    pub name: String,
    pub identity: pdb::Identity,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct DebugCommit {
    pub revision: Address,
    pub invalidated: usize,
    pub changed: bool,
    pub attachment: DebugAttachment,
}
fn selected(c: &Connection, artifact: &str, revision: Address) -> Result<Option<DebugAttachment>> {
    let row: Option<(u64,String,String)> = c.query_row(
        "SELECT revision,name,identity FROM artifact_debug WHERE artifact=?1 AND revision<=?2 ORDER BY revision DESC LIMIT 1",
        params![artifact,revision.0], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    row.map(|(revision, name, identity)| {
        Ok(DebugAttachment {
            revision: Address(revision),
            name,
            identity: decode(&identity)?,
        })
    })
    .transpose()
}
pub(super) fn selected_digest(c: &Connection, artifact: &str, revision: Address) -> Result<String> {
    Ok(selected(c, artifact, revision)?.map_or_else(|| "none".into(), |s| s.identity.pdb_sha256))
}
pub(super) fn inspection(c: &Connection, artifact: &str, revision: Address) -> Result<Inspection> {
    inspection_view(c, artifact, revision, true)
}
pub(super) fn original_inspection(
    c: &Connection,
    artifact: &str,
    revision: Address,
) -> Result<Inspection> {
    inspection_view(c, artifact, revision, false)
}
fn inspection_view(
    c: &Connection,
    artifact: &str,
    revision: Address,
    patched: bool,
) -> Result<Inspection> {
    let row: Option<(String, String, u64)> = c
        .query_row(
            "SELECT sha256,raw,length(bytes) FROM artifacts WHERE id=?1",
            [artifact],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    let (sha, raw, size) =
        row.ok_or_else(|| Error::new("artifact_missing", "artifact not found"))?;
    if size > Limits::default().max_file_bytes {
        return Err(Error::new(
            "artifact_corrupt",
            "stored artifact exceeds its file bound",
        ));
    }
    let bytes: Vec<u8> = c
        .query_row("SELECT bytes FROM artifacts WHERE id=?1", [artifact], |r| {
            r.get(0)
        })
        .map_err(sql)?;
    if digest(&bytes) != sha {
        return Err(Error::new(
            "artifact_corrupt",
            "stored artifact digest differs",
        ));
    }
    let (raw, options) = decode_input(&raw)?;
    let expected_id = if raw.is_some() || options != LoadOptions::default() {
        format!(
            "{}-{}",
            sha,
            digest(encode_input(&raw, &options)?.as_bytes())
        )
    } else {
        sha.clone()
    };
    if artifact != expected_id {
        return Err(Error::new(
            "artifact_corrupt",
            "stored mapping identity differs",
        ));
    }
    let (bytes, state) = if patched {
        patches::materialize(c, artifact, bytes)?
    } else {
        (bytes, None)
    };
    let service = Inspection::from_image(Image::from_bytes_with_options(
        bytes,
        raw.as_ref().map(RawInput::engine),
        options,
        Limits::default(),
    )?)
    .with_patch_identity(sha, state);
    let Some(attachment) = selected(c, artifact, revision)? else {
        return Ok(service);
    };
    let sha = &attachment.identity.pdb_sha256;
    let size: Option<u64> = c
        .query_row(
            "SELECT length(bytes) FROM debug_sources WHERE sha256=?1",
            [sha],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    if size.is_none_or(|n| n > MAX_PDB) {
        return Err(Error::new(
            "debug_corrupt",
            "stored PDB is missing or exceeds64MiB",
        ));
    }
    let bytes: Vec<u8> = c
        .query_row(
            "SELECT bytes FROM debug_sources WHERE sha256=?1",
            [sha],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if digest(&bytes) != *sha {
        return Err(Error::new("debug_corrupt", "stored PDB digest differs"));
    }
    let service = service.with_pdb(&bytes, &Default::default())?;
    if encode(&service.pdb().unwrap().identity)? != encode(&attachment.identity)? {
        return Err(Error::new(
            "debug_corrupt",
            "stored PDB linkage metadata differs",
        ));
    }
    Ok(service)
}
impl Project {
    pub fn debug_attachment(
        &self,
        artifact: &str,
        expected: Address,
    ) -> Result<Option<DebugAttachment>> {
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "debug selection revision differs",
            ));
        }
        exists_artifact(&snapshot.transaction, artifact)?;
        selected(&snapshot.transaction, artifact, expected)
    }
    pub fn attach_pdb(
        &mut self,
        expected: Address,
        artifact: &str,
        name: &str,
        bytes: Vec<u8>,
        cancel: &crate::review::Cancellation,
    ) -> Result<DebugCommit> {
        bounded(name, 4096)?;
        if bytes.len() as u64 > MAX_PDB {
            return Err(Error::new("pdb_bounds", "PDB input exceeds64MiB"));
        }
        // Validate against the selected image before opening a writer transaction.
        let image = self.inspection_at(artifact, expected)?;
        let result = pdb::import(image.image(), &bytes, &|| cancel.check().is_err());
        cancel.check()?;
        let report = result?;
        cancel.check()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        if let Some(attachment) = selected(&tx, artifact, expected)? {
            if attachment.identity.pdb_sha256 == report.identity.pdb_sha256 {
                return Ok(DebugCommit {
                    revision: expected,
                    invalidated: 0,
                    changed: false,
                    attachment,
                });
            }
        }
        let sha = &report.identity.pdb_sha256;
        tx.execute(
            "INSERT OR IGNORE INTO debug_sources VALUES(?1,?2)",
            params![sha, bytes],
        )
        .map_err(sql)?;
        let next = next_revision(&tx)?;
        tx.execute(
            "INSERT INTO artifact_debug VALUES(?1,?2,?3,?4,?5)",
            params![artifact, next.0, sha, name, encode(&report.identity)?],
        )
        .map_err(sql)?;
        let invalidated=tx.execute("WITH RECURSIVE affected(key) AS (SELECT analysis FROM dependencies WHERE dependency=?1 UNION SELECT d.analysis FROM dependencies d JOIN affected a ON d.dependency='analysis:'||a.key) UPDATE analysis SET valid=0 WHERE valid=1 AND key IN (SELECT key FROM affected)",[format!("debug:{artifact}")]).map_err(sql)?;
        cancel.check()?;
        tx.commit().map_err(sql)?;
        Ok(DebugCommit {
            revision: next,
            invalidated,
            changed: true,
            attachment: DebugAttachment {
                revision: next,
                name: name.into(),
                identity: report.identity,
            },
        })
    }
}

impl Snapshot<'_> {
    pub fn inspection(&self, artifact: &str) -> Result<Inspection> {
        inspection(&self.transaction, artifact, self.revision)
    }
}
