//! Durable analyst authority, independent of replaceable analysis results.
use crate::Inspection;
use lithosphere_engine::{
    Address, Error, Image, Limits, LoadOptions, Location, RawConfig, RawMapping, Result,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[path = "project_catalog.rs"]
mod catalog;
#[path = "project_changes.rs"]
mod changes;
#[path = "project_debug.rs"]
mod debug;
#[path = "project_patch.rs"]
pub mod patches;
#[path = "project_portable.rs"]
pub mod portable;
pub use catalog::AnalysisSummary;
pub use changes::{ChangeEdit, ChangePage, ChangeRow, ChangeSummary};
pub use debug::{DebugAttachment, DebugCommit};

const APPLICATION_ID: i64 = 0x4c495448;
pub const SCHEMA: u32 = 5;
pub const ENGINE: &str = "lithosphere-native-p12-matrix-v7";
const CORE_SCHEMA: &str = r#"
CREATE TABLE project (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=0));
INSERT INTO project VALUES(1,lower(hex(randomblob(16))),0);
CREATE TABLE artifacts (id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, name TEXT NOT NULL, raw TEXT NOT NULL, bytes BLOB NOT NULL);
CREATE TABLE facts (artifact TEXT NOT NULL REFERENCES artifacts(id), space TEXT NOT NULL, address TEXT NOT NULL, field TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(artifact,space,address,field));
CREATE TABLE history (revision INTEGER PRIMARY KEY, author TEXT NOT NULL, label TEXT NOT NULL, forward TEXT NOT NULL, inverse TEXT NOT NULL, undo_of INTEGER REFERENCES history(revision));
CREATE TABLE analysis (key TEXT PRIMARY KEY, artifact TEXT NOT NULL REFERENCES artifacts(id), spec TEXT NOT NULL, payload TEXT NOT NULL, revision INTEGER NOT NULL, valid INTEGER NOT NULL CHECK(valid IN(0,1)));
CREATE TABLE dependencies (analysis TEXT NOT NULL REFERENCES analysis(key) ON DELETE CASCADE, dependency TEXT NOT NULL, PRIMARY KEY(analysis,dependency));
CREATE INDEX dependency_lookup ON dependencies(dependency);
"#;
const JOB_SCHEMA: &str = r#"
CREATE TABLE jobs (id TEXT PRIMARY KEY, artifact TEXT NOT NULL REFERENCES artifacts(id), operation TEXT NOT NULL, request TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN('queued','running','completed','failed','cancelled','interrupted')), result TEXT, owner TEXT, lease_until INTEGER, revision INTEGER NOT NULL);
CREATE INDEX job_state ON jobs(state,lease_until);
"#;
const EVIDENCE_SCHEMA: &str = "CREATE TABLE batch_evidence (revision INTEGER PRIMARY KEY REFERENCES history(revision), evidence TEXT NOT NULL);";
fn sql(error: rusqlite::Error) -> Error {
    let code = match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            "project_busy"
        }
        _ => "project_database",
    };
    Error::new(code, error.to_string())
}
fn io(error: std::io::Error) -> Error {
    Error::new("project_io", error.to_string())
}
fn encode<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| Error::new("project_json", e.to_string()))
}
fn decode<T: for<'a> Deserialize<'a>>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| Error::new("project_corrupt", e.to_string()))
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn bounded(text: &str, max: usize) -> Result<()> {
    if text.len() > max || text.contains('\0') {
        return Err(Error::new(
            "project_limit",
            "text exceeds its bound or contains NUL",
        ));
    }
    Ok(())
}
fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::new("clock", e.to_string()))?
        .as_secs()
        .min(i64::MAX as u64) as i64)
}
fn revision(c: &Connection) -> Result<Address> {
    c.query_row("SELECT revision FROM project WHERE id=1", [], |r| {
        r.get::<_, u64>(0)
    })
    .map(Address)
    .map_err(sql)
}
fn check_revision(c: &Connection, expected: Address) -> Result<Address> {
    let current = revision(c)?;
    if current != expected {
        return Err(Error::new(
            "revision_conflict",
            format!("expected {expected}, current {current}"),
        ));
    }
    Ok(current)
}
fn next_revision(c: &Connection) -> Result<Address> {
    let n = revision(c)?
        .0
        .checked_add(1)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or_else(|| Error::new("revision_limit", "revision exhausted"))?;
    c.execute("UPDATE project SET revision=?1 WHERE id=1", [n])
        .map_err(sql)?;
    Ok(Address(n))
}
fn identify(c: &Connection) -> Result<u32> {
    let id: i64 = c
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(sql)?;
    if id != APPLICATION_ID {
        return Err(Error::new(
            "not_lithosphere_project",
            "database application identity differs",
        ));
    }
    c.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(sql)
}
fn exists_artifact(c: &Connection, artifact: &str) -> Result<()> {
    if !c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE id=?1)",
            [artifact],
            |r| r.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err(Error::new(
            "artifact_missing",
            "artifact is not in this project",
        ));
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawInput {
    pub architecture: String,
    pub base: Address,
    pub virtual_size: Option<u64>,
    pub mappings: Option<Vec<RawMapping>>,
}
impl RawInput {
    fn engine(&self) -> RawConfig {
        RawConfig {
            architecture: self.architecture.clone(),
            base: self.base,
            virtual_size: self.virtual_size,
            mappings: self.mappings.clone(),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredInput {
    raw: Option<RawInput>,
    load_options: LoadOptions,
}
fn encode_input(raw: &Option<RawInput>, options: &LoadOptions) -> Result<String> {
    if options == &LoadOptions::default() {
        encode(raw)
    } else {
        encode(&StoredInput {
            raw: raw.clone(),
            load_options: options.clone(),
        })
    }
}
fn decode_input(text: &str) -> Result<(Option<RawInput>, LoadOptions)> {
    let value: Value = decode(text)?;
    if value.get("load_options").is_some() {
        let input: StoredInput = decode(text)?;
        Ok((input.raw, input.load_options))
    } else {
        Ok((decode(text)?, LoadOptions::default()))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub sha256: String,
    pub name: String,
    pub byte_count: u64,
    pub raw: Option<RawInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_options: Option<LoadOptions>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Name,
    Comment,
    Bookmark,
    Type,
    Override,
}
impl Field {
    fn key(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Comment => "comment",
            Self::Bookmark => "bookmark",
            Self::Type => "type",
            Self::Override => "override",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FactKey {
    pub artifact: String,
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub location: Location,
    pub field: Field,
}
impl FactKey {
    fn identity(&self) -> Result<String> {
        Ok(format!("fact:{}", encode(self)?))
    }
    fn validate(&self) -> Result<()> {
        bounded(&self.artifact, 160)?;
        bounded(&self.location.space, 256)?;
        if self.location.space.is_empty() {
            return Err(Error::new("invalid_location", "address space is empty"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub key: FactKey,
    pub value: Option<Value>,
}
impl Edit {
    fn validate(&self) -> Result<()> {
        self.key.validate()?;
        if let Some(v) = &self.value {
            bounded(&encode(v)?, 65536)?;
            match self.key.field {
                Field::Bookmark if v.is_object() => {
                    crate::bookmarks::SavedRange::from_value(v, &self.key.location)?;
                }
                Field::Override if v.is_object() => (),
                Field::Name | Field::Type | Field::Comment | Field::Bookmark if v.is_string() => {
                    let s = v.as_str().unwrap();
                    bounded(
                        s,
                        if matches!(self.key.field, Field::Name | Field::Bookmark) {
                            512
                        } else {
                            32768
                        },
                    )?;
                    if matches!(self.key.field, Field::Name | Field::Type) && s.trim().is_empty() {
                        return Err(Error::new("invalid_fact", "name/type cannot be empty"));
                    }
                }
                _ => {
                    return Err(Error::new(
                        "invalid_fact",
                        "name/type/comment require text; bookmarks accept text or a typed range; overrides require an object",
                    ));
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub author: String,
    pub label: String,
    pub edits: Vec<Edit>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub artifact: String,
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub location: Location,
    pub hex: String,
    pub description: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Commit {
    pub revision: Address,
    pub changed: usize,
    pub invalidated: usize,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub identity: String,
    pub revision: Address,
    pub schema: u32,
    pub artifacts: Vec<Artifact>,
    pub facts: Vec<Edit>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct History {
    pub revision: Address,
    pub author: String,
    pub label: String,
    pub edits: Vec<Edit>,
    pub undo_of: Option<Address>,
    pub evidence: Vec<Evidence>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "key",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Dependency {
    Fact(FactKey),
    Debug(String),
    Analysis(String),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisSpec {
    pub artifact: String,
    pub engine: String,
    pub configuration: Value,
    pub entry: Location,
    pub dependencies: Vec<Dependency>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct CachedAnalysis {
    pub key: String,
    pub spec: AnalysisSpec,
    pub payload: Value,
    pub revision: Address,
    pub valid: bool,
    pub stale_reason: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub artifact: String,
    pub operation: String,
    pub request: Value,
    pub state: String,
    pub result: Option<Value>,
    pub owner: Option<String>,
    pub lease_until: Option<i64>,
    pub revision: Address,
}

pub struct Project {
    connection: Connection,
}
pub struct Snapshot<'a> {
    transaction: rusqlite::Transaction<'a>,
    pub revision: Address,
}
impl Project {
    pub fn create(path: &Path) -> Result<Self> {
        // Reserving the path prevents replacing any existing file, including a symlink.
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(io)?,
        );
        let mut c = Connection::open(path).map_err(sql)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        tx.execute_batch(CORE_SCHEMA).map_err(sql)?;
        tx.execute_batch(JOB_SCHEMA).map_err(sql)?;
        tx.execute_batch(EVIDENCE_SCHEMA).map_err(sql)?;
        tx.execute_batch(debug::SCHEMA).map_err(sql)?;
        tx.execute_batch(patches::SCHEMA).map_err(sql)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(sql)?;
        tx.pragma_update(None, "user_version", SCHEMA)
            .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Self::configure(c)
    }
    pub fn open(path: &Path) -> Result<Self> {
        // Validate with a read-only connection before any persistent PRAGMA or migration.
        let ro =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql)?;
        let version = identify(&ro)?;
        if version != SCHEMA {
            return Err(Error::new(
                if version < SCHEMA {
                    "migration_required"
                } else {
                    "project_version"
                },
                format!("schema {version}, supported {SCHEMA}"),
            ));
        }
        drop(ro);
        Self::configure(
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(sql)?,
        )
    }
    fn configure(c: Connection) -> Result<Self> {
        c.busy_timeout(Duration::from_secs(2)).map_err(sql)?;
        c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;").map_err(sql)?;
        if identify(&c)? != SCHEMA {
            return Err(Error::new(
                "project_version",
                "schema changed while opening",
            ));
        }
        Ok(Self { connection: c })
    }
    pub fn revision(&self) -> Result<Address> {
        revision(&self.connection)
    }
    pub fn snapshot(&self) -> Result<Snapshot<'_>> {
        let transaction = self.connection.unchecked_transaction().map_err(sql)?;
        let revision = revision(&transaction)?;
        Ok(Snapshot {
            transaction,
            revision,
        })
    }
    pub fn info(&self) -> Result<ProjectInfo> {
        self.snapshot()?.info()
    }
    /// Immutable history lets a native read model apply exactly the observed
    /// commit even if another writer has already advanced the live project.
    pub fn committed_edits(&self, revision: Address) -> Result<Vec<Edit>> {
        let encoded: String = self
            .connection
            .query_row(
                "SELECT forward FROM history WHERE revision=?1",
                [revision.0],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or_else(|| Error::new("history_missing", "committed revision not found"))?;
        decode(&encoded)
    }
    pub fn import(
        &mut self,
        expected: Address,
        name: &str,
        bytes: Vec<u8>,
        raw: Option<RawInput>,
    ) -> Result<Artifact> {
        self.import_with_options(expected, name, bytes, raw, LoadOptions::default())
    }
    pub fn import_with_options(
        &mut self,
        expected: Address,
        name: &str,
        bytes: Vec<u8>,
        raw: Option<RawInput>,
        options: LoadOptions,
    ) -> Result<Artifact> {
        bounded(name, 4096)?;
        let image = Image::from_bytes_with_options(
            bytes.clone(),
            raw.as_ref().map(RawInput::engine),
            options.clone(),
            Limits::default(),
        )?;
        let sha = image.info.artifact_sha256;
        let raw_json = encode_input(&raw, &options)?;
        let id = if raw.is_some() || options != LoadOptions::default() {
            format!("{}-{}", sha, digest(raw_json.as_bytes()))
        } else {
            sha.clone()
        };
        let mut artifact = Artifact {
            id: id.clone(),
            sha256: sha,
            name: name.into(),
            byte_count: bytes.len() as u64,
            load_options: (options != LoadOptions::default()).then_some(options),
            raw,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        let added = tx
            .execute(
                "INSERT OR IGNORE INTO artifacts VALUES(?1,?2,?3,?4,?5)",
                params![id, artifact.sha256, name, raw_json, bytes],
            )
            .map_err(sql)?;
        if added > 0 {
            next_revision(&tx)?;
        }
        artifact.name = tx
            .query_row(
                "SELECT name FROM artifacts WHERE id=?1",
                [&artifact.id],
                |r| r.get(0),
            )
            .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(artifact)
    }
    pub fn inspection(&self, artifact: &str) -> Result<Inspection> {
        if !self.connection.is_autocommit() {
            return debug::inspection(&self.connection, artifact, revision(&self.connection)?);
        }
        let snapshot = self.snapshot()?;
        debug::inspection(&snapshot.transaction, artifact, snapshot.revision)
    }
    pub fn inspection_at(&self, artifact: &str, expected: Address) -> Result<Inspection> {
        if !self.connection.is_autocommit() {
            check_revision(&self.connection, expected)?;
            return debug::inspection(&self.connection, artifact, expected);
        }
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "debug/analyst state changed before inspection",
            ));
        }
        debug::inspection(&snapshot.transaction, artifact, expected)
    }
    pub fn commit(&mut self, expected: Address, batch: &Batch) -> Result<Commit> {
        check_revision(&self.connection, expected)?;
        if batch.evidence.len() > 64 {
            return Err(Error::new("evidence_limit", "at most64 evidence ranges"));
        }
        let mut images = std::collections::BTreeMap::new();
        for evidence in &batch.evidence {
            bounded(&evidence.description, 2048)?;
            if evidence.hex.is_empty()
                || evidence.hex.len() > 512
                || evidence.hex.len() % 2 != 0
                || !evidence.hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Error::new(
                    "invalid_evidence",
                    "evidence requires1..256 exact bytes as hex",
                ));
            }
            if !images.contains_key(&evidence.artifact) {
                images.insert(
                    evidence.artifact.clone(),
                    self.inspection(&evidence.artifact)?,
                );
            }
            let service = &images[&evidence.artifact];
            let actual = if evidence.location.space == "file" {
                service.read_file(evidence.location.address, evidence.hex.len() / 2)?
            } else {
                service.read_memory(&evidence.location, evidence.hex.len() / 2)?
            };
            if actual.hex != evidence.hex.to_lowercase() {
                return Err(Error::new(
                    "evidence_mismatch",
                    "evidence bytes differ from the immutable artifact/mapping",
                ));
            }
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        let result = apply_batch(&tx, batch, None)?;
        tx.commit().map_err(sql)?;
        Ok(result)
    }
    pub fn undo(&mut self, expected: Address, target: Address, author: &str) -> Result<Commit> {
        self.undo_inner(expected, target, author, None)
    }
    pub fn undo_artifact(
        &mut self,
        expected: Address,
        target: Address,
        author: &str,
        artifact: &str,
    ) -> Result<Commit> {
        self.undo_inner(expected, target, author, Some(artifact))
    }
    fn undo_inner(
        &mut self,
        expected: Address,
        target: Address,
        author: &str,
        artifact: Option<&str>,
    ) -> Result<Commit> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        let (forward, inverse): (String, String) = tx
            .query_row(
                "SELECT forward,inverse FROM history WHERE revision=?1",
                [target.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or_else(|| Error::new("batch_missing", "undo target not found"))?;
        let undone: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM history WHERE undo_of=?1)",
                [target.0],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if undone {
            return Err(Error::new(
                "undo_conflict",
                "batch already has an inverse commit",
            ));
        }
        for edit in decode::<Vec<Edit>>(&forward)? {
            if artifact.is_some_and(|artifact| edit.key.artifact != artifact) {
                return Err(Error::new(
                    "artifact_scope",
                    "undo batch changes another artifact",
                ));
            }
            if fact(&tx, &edit.key)? != edit.value {
                return Err(Error::new(
                    "undo_conflict",
                    "a later edit changed the target fact",
                ));
            }
        }
        let result = apply_batch(
            &tx,
            &Batch {
                author: author.into(),
                label: format!("Undo {target}"),
                edits: decode(&inverse)?,
                evidence: vec![],
            },
            Some(target),
        )?;
        tx.commit().map_err(sql)?;
        Ok(result)
    }
    pub fn history(&self, offset: usize, limit: usize) -> Result<Vec<History>> {
        page_limit(limit)?;
        let mut q=self.connection.prepare("SELECT h.revision,h.author,h.label,h.forward,h.undo_of,e.evidence FROM history h LEFT JOIN batch_evidence e USING(revision) ORDER BY h.revision DESC LIMIT ?1 OFFSET ?2").map_err(sql)?;
        let mut rows = q.query(params![limit as i64, offset as i64]).map_err(sql)?;
        let mut out = vec![];
        while let Some(r) = rows.next().map_err(sql)? {
            out.push(History {
                revision: Address(r.get(0).map_err(sql)?),
                author: r.get(1).map_err(sql)?,
                label: r.get(2).map_err(sql)?,
                edits: decode(&r.get::<_, String>(3).map_err(sql)?)?,
                undo_of: r.get::<_, Option<u64>>(4).map_err(sql)?.map(Address),
                evidence: r
                    .get::<_, Option<String>>(5)
                    .map_err(sql)?
                    .map(|s| decode(&s))
                    .transpose()?
                    .unwrap_or_default(),
            });
        }
        Ok(out)
    }
    pub fn put_analysis(
        &mut self,
        expected: Address,
        spec: &AnalysisSpec,
        payload: &Value,
    ) -> Result<String> {
        self.put_analysis_inner(expected, spec, payload, None)
    }
    fn put_analysis_inner(
        &mut self,
        expected: Address,
        spec: &AnalysisSpec,
        payload: &Value,
        job: Option<(&str, &str)>,
    ) -> Result<String> {
        bounded(&encode(spec)?, 1024 * 1024)?;
        bounded(&spec.engine, 512)?;
        bounded(&encode(payload)?, 16 * 1024 * 1024)?;
        if spec.engine.is_empty() || spec.dependencies.len() > 4096 {
            return Err(Error::new(
                "analysis_limit",
                "engine identity required; at most4096 dependencies",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        if let Some((id, owner)) = job {
            let live:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE id=?1 AND owner=?2 AND state='running' AND lease_until>?3)",params![id,owner,now()?],|r|r.get(0)).map_err(sql)?;
            if !live {
                return Err(Error::new(
                    "job_conflict",
                    "analysis job was cancelled, replaced or expired",
                ));
            }
        }
        exists_artifact(&tx, &spec.artifact)?;
        let mut fingerprints = vec![(
            format!("image:{}", spec.artifact),
            patches::fingerprint(&tx, &spec.artifact)?,
        )];
        let mut dependencies = BTreeSet::new();
        for dep in &spec.dependencies {
            let (identity, value) = match dep {
                Dependency::Debug(artifact) => {
                    exists_artifact(&tx, artifact)?;
                    (
                        format!("debug:{artifact}"),
                        debug::selected_digest(&tx, artifact, expected)?,
                    )
                }
                Dependency::Fact(key) => {
                    key.validate()?;
                    exists_artifact(&tx, &key.artifact)?;
                    (key.identity()?, encode(&fact(&tx, key)?)?)
                }
                Dependency::Analysis(key) => {
                    let payload: String = tx
                        .query_row(
                            "SELECT payload FROM analysis WHERE key=?1 AND valid=1",
                            [key],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(sql)?
                        .ok_or_else(|| {
                            Error::new(
                                "analysis_dependency",
                                "required analysis is missing or invalid",
                            )
                        })?;
                    (format!("analysis:{key}"), digest(payload.as_bytes()))
                }
            };
            if !dependencies.insert(identity.clone()) {
                return Err(Error::new("analysis_dependency", "duplicate dependency"));
            }
            fingerprints.push((identity, value));
        }
        fingerprints.sort();
        let spec_json = encode(spec)?;
        let key = digest(encode(&(spec, &fingerprints))?.as_bytes());
        let payload_json = encode(payload)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM analysis WHERE key=?1", [&key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sql)?;
        if old.as_ref().is_some_and(|old| *old != payload_json) {
            return Err(Error::new(
                "analysis_nondeterminism",
                "identical analysis inputs produced different output; advance the engine/configuration identity",
            ));
        }
        tx.execute("INSERT INTO analysis VALUES(?1,?2,?3,?4,?5,1) ON CONFLICT(key) DO UPDATE SET revision=excluded.revision,valid=1",params![key,spec.artifact,spec_json,payload_json,expected.0]).map_err(sql)?;
        tx.execute("DELETE FROM dependencies WHERE analysis=?1", [&key])
            .map_err(sql)?;
        for dependency in dependencies {
            tx.execute(
                "INSERT INTO dependencies VALUES(?1,?2)",
                params![key, dependency],
            )
            .map_err(sql)?;
        }
        if let Some((id, owner)) = job {
            tx.execute("UPDATE jobs SET state='completed',result=?3,lease_until=NULL WHERE id=?1 AND owner=?2",params![id,owner,encode(&serde_json::json!({"analysis_key":key}))?]).map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        Ok(key)
    }
    pub fn analysis(&self, key: &str) -> Result<Option<CachedAnalysis>> {
        self.snapshot()?.analysis(key)
    }
    pub fn analyze_function(
        &mut self,
        expected: Address,
        artifact: &str,
        entry: Location,
    ) -> Result<String> {
        self.analyze_function_cancellable(expected, artifact, entry, &Default::default())
    }
    pub fn analyze_function_cancellable(
        &mut self,
        expected: Address,
        artifact: &str,
        entry: Location,
        cancel: &crate::review::Cancellation,
    ) -> Result<String> {
        self.analyze_function_inner(expected, artifact, entry, cancel, None)
    }
    pub(crate) fn analyze_function_job(
        &mut self,
        expected: Address,
        artifact: &str,
        entry: Location,
        cancel: &crate::review::Cancellation,
        id: &str,
        owner: &str,
    ) -> Result<String> {
        self.analyze_function_inner(expected, artifact, entry, cancel, Some((id, owner)))
    }
    fn analyze_function_inner(
        &mut self,
        expected: Address,
        artifact: &str,
        entry: Location,
        cancel: &crate::review::Cancellation,
        job: Option<(&str, &str)>,
    ) -> Result<String> {
        cancel.check()?;
        check_revision(&self.connection, expected)?;
        let inspection = self.inspection(artifact)?;
        let index = inspection.review_index(cancel)?;
        let byte_count = index
            .functions
            .iter()
            .find(|f| f.location == entry)
            .map(|f| f.size as usize)
            .filter(|n| *n > 0)
            .unwrap_or(4096)
            .min(4096);
        let review = inspection.review_function(&entry, byte_count, 1024, cancel)?;
        let mut targets = vec![entry.clone()];
        for reference in &index.references {
            if reference.function == entry
                && reference.kind == "call"
                && !targets.contains(&reference.to)
            {
                targets.push(reference.to.clone());
            }
        }
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "analyst state changed during analysis",
            ));
        }
        let mut dependencies = vec![Dependency::Debug(artifact.into())];
        let mut facts = vec![];
        for at in targets {
            for field in [
                Field::Name,
                Field::Type,
                Field::Override,
                Field::Comment,
                Field::Bookmark,
            ] {
                let key = FactKey {
                    artifact: artifact.into(),
                    location: at.clone(),
                    field,
                };
                facts.push(Edit {
                    value: snapshot.fact(&key)?,
                    key: key.clone(),
                });
                dependencies.push(Dependency::Fact(key));
            }
        }
        drop(snapshot);
        cancel.check()?;
        self.put_analysis_inner(expected,&AnalysisSpec{artifact:artifact.into(),engine:ENGINE.into(),configuration:serde_json::json!({"operation":"review_function","bytes":4096,"instructions":1024,"source_map":1}),entry,dependencies},&serde_json::json!({"review":review,"analyst_facts":facts,"authority":"user assertions remain separate from inferred machine semantics"}),job)
    }
    pub fn backup(&self, destination: &Path) -> Result<()> {
        backup_connection(&self.connection, destination)
    }
    /// Migrate one known historical schema after making a non-overwriting SQLite backup.
    pub fn migrate(path: &Path, backup: &Path) -> Result<()> {
        let mut c =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(sql)?;
        let version = identify(&c)?;
        if !matches!(version, 1..=4) {
            return Err(Error::new(
                "migration_version",
                "only schema1/2/3/4 -> schema5 is defined",
            ));
        }
        backup_connection(&c, backup)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        if identify(&tx)? != version {
            return Err(Error::new(
                "migration_conflict",
                "schema changed before migration",
            ));
        }
        if version == 1 {
            tx.execute_batch(JOB_SCHEMA).map_err(sql)?;
        }
        if version < 3 {
            tx.execute_batch(EVIDENCE_SCHEMA).map_err(sql)?;
        }
        if version < 4 {
            tx.execute_batch(debug::SCHEMA).map_err(sql)?;
        }
        tx.execute_batch(patches::SCHEMA).map_err(sql)?;
        tx.pragma_update(None, "user_version", SCHEMA)
            .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(())
    }
    pub fn enqueue(
        &mut self,
        expected: Address,
        artifact: &str,
        operation: &str,
        request: &Value,
    ) -> Result<Job> {
        bounded(operation, 128)?;
        bounded(&encode(request)?, 1024 * 1024)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        exists_artifact(&tx, artifact)?;
        let pending: u64 = tx
            .query_row(
                "SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if pending >= 32 {
            return Err(Error::new("job_limit", "at most32 queued/running jobs"));
        }
        let id: String = tx
            .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
            .map_err(sql)?;
        tx.execute(
            "INSERT INTO jobs VALUES(?1,?2,?3,?4,'queued',NULL,NULL,NULL,?5)",
            params![id, artifact, operation, encode(request)?, expected.0],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        self.job(&id)
    }
    pub fn claim_job(&mut self, id: &str, lease_seconds: u32) -> Result<Job> {
        if !(1..=300).contains(&lease_seconds) {
            return Err(Error::new("job_lease", "lease must be1..300 seconds"));
        }
        let owner: String = self
            .connection
            .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
            .map_err(sql)?;
        let n=self.connection.execute("UPDATE jobs SET state='running',owner=?2,lease_until=?3 WHERE id=?1 AND state='queued'",params![id,owner,now()?+i64::from(lease_seconds)]).map_err(sql)?;
        if n != 1 {
            return Err(Error::new("job_conflict", "job is not queued"));
        }
        self.job(id)
    }
    pub fn renew_job(&mut self, id: &str, owner: &str, lease_seconds: u32) -> Result<()> {
        if !(1..=300).contains(&lease_seconds) {
            return Err(Error::new("job_lease", "lease must be1..300 seconds"));
        }
        let time = now()?;
        let n=self.connection.execute("UPDATE jobs SET lease_until=?3 WHERE id=?1 AND owner=?2 AND state='running' AND lease_until>?4",params![id,owner,time+i64::from(lease_seconds),time]).map_err(sql)?;
        if n != 1 {
            return Err(Error::new(
                "job_conflict",
                "running lease is missing or expired",
            ));
        }
        Ok(())
    }
    pub fn finish_job(
        &mut self,
        id: &str,
        owner: &str,
        success: bool,
        result: &Value,
    ) -> Result<Job> {
        bounded(&encode(result)?, 16 * 1024 * 1024)?;
        let n=self.connection.execute("UPDATE jobs SET state=?3,result=?4,lease_until=NULL WHERE id=?1 AND owner=?2 AND state='running' AND lease_until>?5",params![id,owner,if success{"completed"}else{"failed"},encode(result)?,now()?]).map_err(sql)?;
        if n != 1 {
            return Err(Error::new(
                "job_conflict",
                "running lease is missing or expired",
            ));
        }
        self.job(id)
    }
    pub fn cancel_job(&mut self, id: &str) -> Result<Job> {
        let n=self.connection.execute("UPDATE jobs SET state='cancelled',lease_until=NULL WHERE id=?1 AND state IN('queued','running')",[id]).map_err(sql)?;
        if n != 1 {
            return Err(Error::new(
                "job_conflict",
                "job is already terminal or missing",
            ));
        }
        self.job(id)
    }
    pub fn recover_jobs(&mut self) -> Result<usize> {
        self.connection.execute("UPDATE jobs SET state='interrupted',lease_until=NULL WHERE state='running' AND lease_until<=?1",[now()?]).map_err(sql)
    }
    pub fn job(&self, id: &str) -> Result<Job> {
        let mut q=self.connection.prepare("SELECT id,artifact,operation,request,state,result,owner,lease_until,revision FROM jobs WHERE id=?1").map_err(sql)?;
        let mut rows = q.query([id]).map_err(sql)?;
        read_job(
            rows.next()
                .map_err(sql)?
                .ok_or_else(|| Error::new("job_missing", "job not found"))?,
        )
    }
    pub fn jobs(&self, offset: usize, limit: usize) -> Result<Vec<Job>> {
        page_limit(limit)?;
        let mut q=self.connection.prepare("SELECT id,artifact,operation,request,state,result,owner,lease_until,revision FROM jobs ORDER BY rowid DESC LIMIT ?1 OFFSET ?2").map_err(sql)?;
        let mut rows = q.query(params![limit as i64, offset as i64]).map_err(sql)?;
        let mut out = vec![];
        while let Some(r) = rows.next().map_err(sql)? {
            out.push(read_job(r)?);
        }
        Ok(out)
    }
}
fn page_limit(limit: usize) -> Result<()> {
    if limit == 0 || limit > 1000 {
        return Err(Error::new("page_limit", "limit must be1..1000"));
    }
    Ok(())
}
fn read_job(r: &rusqlite::Row<'_>) -> Result<Job> {
    Ok(Job {
        id: r.get(0).map_err(sql)?,
        artifact: r.get(1).map_err(sql)?,
        operation: r.get(2).map_err(sql)?,
        request: decode(&r.get::<_, String>(3).map_err(sql)?)?,
        state: r.get(4).map_err(sql)?,
        result: r
            .get::<_, Option<String>>(5)
            .map_err(sql)?
            .map(|v| decode(&v))
            .transpose()?,
        owner: r.get(6).map_err(sql)?,
        lease_until: r.get(7).map_err(sql)?,
        revision: Address(r.get(8).map_err(sql)?),
    })
}
fn backup_connection(c: &Connection, destination: &Path) -> Result<()> {
    drop(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(io)?,
    );
    c.backup(rusqlite::MAIN_DB, destination, None)
        .map_err(sql)?;
    let b =
        Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql)?;
    let integrity: String = b
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(sql)?;
    if integrity != "ok" {
        return Err(Error::new("backup_integrity", integrity));
    }
    Ok(())
}
fn fact(c: &Connection, key: &FactKey) -> Result<Option<Value>> {
    c.query_row(
        "SELECT value FROM facts WHERE artifact=?1 AND space=?2 AND address=?3 AND field=?4",
        params![
            key.artifact,
            key.location.space,
            key.location.address.to_string(),
            key.field.key()
        ],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(sql)?
    .map(|s| decode(&s))
    .transpose()
}
fn apply_batch(c: &Connection, batch: &Batch, undo_of: Option<Address>) -> Result<Commit> {
    bounded(&batch.author, 256)?;
    bounded(&batch.label, 1024)?;
    if batch.edits.is_empty() || batch.edits.len() > 1000 {
        return Err(Error::new("batch_limit", "batch requires1..1000 edits"));
    }
    let mut seen = BTreeSet::new();
    let mut forward = vec![];
    let mut inverse = vec![];
    for edit in &batch.edits {
        edit.validate()?;
        exists_artifact(c, &edit.key.artifact)?;
        if !seen.insert(edit.key.identity()?) {
            return Err(Error::new(
                "duplicate_edit",
                "a batch may change each fact once",
            ));
        }
        let before = fact(c, &edit.key)?;
        if before != edit.value {
            forward.push(edit.clone());
            inverse.push(Edit {
                key: edit.key.clone(),
                value: before,
            });
        }
    }
    if forward.is_empty() {
        return Ok(Commit {
            revision: revision(c)?,
            changed: 0,
            invalidated: 0,
        });
    }
    let mut invalidated = 0;
    for edit in &forward {
        match &edit.value {
            Some(value) => {
                c.execute("INSERT INTO facts VALUES(?1,?2,?3,?4,?5) ON CONFLICT(artifact,space,address,field) DO UPDATE SET value=excluded.value",params![edit.key.artifact,edit.key.location.space,edit.key.location.address.to_string(),edit.key.field.key(),encode(value)?]).map_err(sql)?;
            }
            None => {
                c.execute(
                    "DELETE FROM facts WHERE artifact=?1 AND space=?2 AND address=?3 AND field=?4",
                    params![
                        edit.key.artifact,
                        edit.key.location.space,
                        edit.key.location.address.to_string(),
                        edit.key.field.key()
                    ],
                )
                .map_err(sql)?;
            }
        }
        invalidated+=c.execute("WITH RECURSIVE affected(key) AS (SELECT analysis FROM dependencies WHERE dependency=?1 UNION SELECT d.analysis FROM dependencies d JOIN affected a ON d.dependency='analysis:'||a.key) UPDATE analysis SET valid=0 WHERE valid=1 AND key IN (SELECT key FROM affected)",[edit.key.identity()?]).map_err(sql)?;
    }
    let revision = next_revision(c)?;
    c.execute(
        "INSERT INTO history VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            revision.0,
            batch.author,
            batch.label,
            encode(&forward)?,
            encode(&inverse)?,
            undo_of.map(|r| r.0)
        ],
    )
    .map_err(sql)?;
    if !batch.evidence.is_empty() {
        c.execute(
            "INSERT INTO batch_evidence VALUES(?1,?2)",
            params![revision.0, encode(&batch.evidence)?],
        )
        .map_err(sql)?;
    }
    Ok(Commit {
        revision,
        changed: forward.len(),
        invalidated,
    })
}
impl Snapshot<'_> {
    pub fn fact(&self, key: &FactKey) -> Result<Option<Value>> {
        fact(&self.transaction, key)
    }
    pub fn info(&self) -> Result<ProjectInfo> {
        let identity = self
            .transaction
            .query_row("SELECT identity FROM project WHERE id=1", [], |r| r.get(0))
            .map_err(sql)?;
        let mut q = self
            .transaction
            .prepare(
                "SELECT id,sha256,name,length(bytes),raw FROM artifacts ORDER BY id LIMIT 1001",
            )
            .map_err(sql)?;
        let mut rows = q.query([]).map_err(sql)?;
        let mut artifacts = vec![];
        while let Some(r) = rows.next().map_err(sql)? {
            let (raw, options) = decode_input(&r.get::<_, String>(4).map_err(sql)?)?;
            artifacts.push(Artifact {
                id: r.get(0).map_err(sql)?,
                sha256: r.get(1).map_err(sql)?,
                name: r.get(2).map_err(sql)?,
                byte_count: r.get(3).map_err(sql)?,
                raw,
                load_options: (options != LoadOptions::default()).then_some(options),
            });
        }
        let mut q=self.transaction.prepare("SELECT artifact,space,address,field,value FROM facts ORDER BY artifact,space,address,field LIMIT 20001").map_err(sql)?;
        let mut rows = q.query([]).map_err(sql)?;
        let mut facts = vec![];
        while let Some(r) = rows.next().map_err(sql)? {
            let field: String = r.get(3).map_err(sql)?;
            facts.push(Edit {
                key: FactKey {
                    artifact: r.get(0).map_err(sql)?,
                    location: Location {
                        space: r.get(1).map_err(sql)?,
                        address: Address(
                            lithosphere_engine::parse_address(&r.get::<_, String>(2).map_err(sql)?)
                                .map_err(|e| Error::new("project_corrupt", e))?,
                        ),
                    },
                    field: decode(&format!("\"{field}\""))?,
                },
                value: Some(decode(&r.get::<_, String>(4).map_err(sql)?)?),
            });
        }
        if artifacts.len() > 1000 || facts.len() > 20000 {
            return Err(Error::new(
                "snapshot_limit",
                "snapshot exceeds1000 artifacts/20000 facts",
            ));
        }
        Ok(ProjectInfo {
            identity,
            revision: self.revision,
            schema: SCHEMA,
            artifacts,
            facts,
        })
    }
    pub fn analysis(&self, key: &str) -> Result<Option<CachedAnalysis>> {
        let row: Option<(String, String, u64, bool)> = self
            .transaction
            .query_row(
                "SELECT spec,payload,revision,valid FROM analysis WHERE key=?1",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sql)?;
        row.map(|(spec, payload, revision, valid)| {
            let spec: AnalysisSpec = decode(&spec)?;
            let stale_reason = if spec.engine != ENGINE {
                Some("engine_version_changed")
            } else if !valid {
                Some("dependencies_changed")
            } else {
                None
            };
            Ok(CachedAnalysis {
                key: key.into(),
                spec,
                payload: decode(&payload)?,
                revision: Address(revision),
                valid: stale_reason.is_none(),
                stale_reason: stale_reason.map(str::to_owned),
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
        thread,
        time::Instant,
    };
    static ID: AtomicUsize = AtomicUsize::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "lithosphere-project-{}-{}-{}",
                std::process::id(),
                now().unwrap(),
                ID.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
        fn db(&self) -> PathBuf {
            self.0.join("review.litho")
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn setup() -> (Directory, Project, String) {
        let dir = Directory::new();
        let mut p = Project::create(&dir.db()).unwrap();
        let a = p
            .import(
                Address(0),
                "raw fixture",
                vec![0x89, 0xf8, 0xc3],
                Some(RawInput {
                    architecture: "x86_64".into(),
                    base: Address(0x20_0000_0000_0001),
                    virtual_size: None,
                    mappings: None,
                }),
            )
            .unwrap();
        (dir, p, a.id)
    }
    fn key(artifact: &str, n: u64, field: Field) -> FactKey {
        FactKey {
            artifact: artifact.into(),
            location: Location {
                space: "virtual".into(),
                address: Address(n),
            },
            field,
        }
    }
    fn batch(edits: Vec<Edit>) -> Batch {
        Batch {
            author: "fixture analyst".into(),
            label: "name and type".into(),
            edits,
            evidence: vec![],
        }
    }
    #[test]
    fn revisions_snapshot_undo_and_immutable_artifacts() {
        let (d, mut p, a) = setup();
        assert!(Project::create(&d.db()).is_err());
        let k = key(&a, 0x20_0000_0000_0001, Field::Name);
        let t = key(&a, k.location.address.0, Field::Type);
        let reader = Project::open(&d.db()).unwrap();
        let snapshot = reader.snapshot().unwrap();
        let commit = p
            .commit(
                Address(1),
                &batch(vec![
                    Edit {
                        key: k.clone(),
                        value: Some(json!("inspect")),
                    },
                    Edit {
                        key: t.clone(),
                        value: Some(json!("uint32_t inspect(uint32_t)")),
                    },
                ]),
            )
            .unwrap();
        assert_eq!(commit.revision, Address(2));
        assert_eq!(commit.changed, 2);
        let document = crate::document::Document::open(&d.db(), None, &Default::default()).unwrap();
        assert_eq!(document.project.as_ref().unwrap().revision, Address(2));
        assert!(document
            .project
            .as_ref()
            .unwrap()
            .annotations(&k.location)
            .iter()
            .any(|line| line.contains("uint32_t inspect")));
        assert_eq!(document.index.functions[0].name, "inspect");
        assert_ne!(
            document
                .inspection
                .image()
                .symbols
                .first()
                .map(|s| s.name.as_str()),
            Some("inspect")
        );

        assert_eq!(snapshot.fact(&k).unwrap(), None);
        assert_eq!(snapshot.revision, Address(1));
        assert_eq!(
            p.commit(
                Address(1),
                &batch(vec![Edit {
                    key: k.clone(),
                    value: None
                }])
            )
            .unwrap_err()
            .code,
            "revision_conflict"
        );
        drop(snapshot);
        drop(p);
        let mut p = Project::open(&d.db()).unwrap();
        assert_eq!(
            p.snapshot().unwrap().fact(&k).unwrap(),
            Some(json!("inspect"))
        );
        let original = p.inspection(&a).unwrap();
        assert_eq!(original.image().info.file_size, 3);
        p.undo(Address(2), Address(2), "test").unwrap();
        assert_eq!(p.snapshot().unwrap().fact(&k).unwrap(), None);
        p.undo(Address(3), Address(3), "test redo").unwrap();
        assert_eq!(
            p.snapshot().unwrap().fact(&k).unwrap(),
            Some(json!("inspect"))
        );
        assert_eq!(
            p.undo(Address(4), Address(2), "test").unwrap_err().code,
            "undo_conflict"
        );
        let rev = p.revision().unwrap();
        let bad = Edit {
            key: t,
            value: Some(json!(42)),
        };
        assert_eq!(
            p.commit(
                rev,
                &batch(vec![
                    Edit {
                        key: k.clone(),
                        value: Some(json!("lost"))
                    },
                    bad
                ])
            )
            .unwrap_err()
            .code,
            "invalid_fact"
        );
        assert_eq!(p.revision().unwrap(), rev);
        assert_eq!(
            p.snapshot().unwrap().fact(&k).unwrap(),
            Some(json!("inspect"))
        );
        let other = p
            .import(
                rev,
                "same bytes other mapping",
                vec![0x89, 0xf8, 0xc3],
                Some(RawInput {
                    architecture: "x86_64".into(),
                    base: Address(4),
                    virtual_size: None,
                    mappings: None,
                }),
            )
            .unwrap();
        assert_ne!(a, other.id);
        assert_eq!(original.image().info.artifact_sha256, other.sha256);
    }
    #[test]
    fn cache_dependency_invalidation_and_namespaces() {
        let (_d, mut p, a) = setup();
        let k = key(&a, 0x20_0000_0000_0001, Field::Type);
        let spec = AnalysisSpec {
            artifact: a.clone(),
            engine: ENGINE.into(),
            configuration: json!({"bits":32}),
            entry: k.location.clone(),
            dependencies: vec![Dependency::Fact(k.clone())],
        };
        let first = p
            .put_analysis(Address(1), &spec, &json!({"inferred":"u32"}))
            .unwrap();
        let mut caller = spec.clone();
        caller.entry.address = Address(33);
        caller.dependencies = vec![Dependency::Analysis(first.clone())];
        let second = p
            .put_analysis(Address(1), &caller, &json!("caller"))
            .unwrap();
        let mut independent = spec.clone();
        independent.entry.address = Address(88);
        independent.dependencies = vec![];
        let third = p
            .put_analysis(Address(1), &independent, &json!("independent"))
            .unwrap();
        let result = p
            .commit(
                Address(1),
                &batch(vec![Edit {
                    key: k,
                    value: Some(json!("uint64_t")),
                }]),
            )
            .unwrap();
        assert_eq!(result.invalidated, 2);
        assert!(!p.analysis(&first).unwrap().unwrap().valid);
        assert!(!p.analysis(&second).unwrap().unwrap().valid);
        assert!(p.analysis(&third).unwrap().unwrap().valid);
        assert_eq!(
            p.put_analysis(Address(1), &spec, &json!("stale"))
                .unwrap_err()
                .code,
            "revision_conflict"
        );
        let next = p
            .put_analysis(Address(2), &spec, &json!({"inferred":"u64"}))
            .unwrap();
        assert_ne!(first, next);
        let mut version = spec.clone();
        version.engine = "v2".into();
        assert_ne!(
            next,
            p.put_analysis(Address(2), &version, &json!({"inferred":"u64"}))
                .unwrap()
        );
        assert_eq!(
            p.put_analysis(Address(2), &spec, &json!("different output"))
                .unwrap_err()
                .code,
            "analysis_nondeterminism"
        );
    }
    #[test]
    fn an_engine_upgrade_marks_old_cache_stale_and_preserves_analyst_facts() {
        let (d, mut p, artifact) = setup();
        let fact = key(&artifact, 0x20_0000_0000_0001, Field::Name);
        p.commit(
            Address(1),
            &batch(vec![Edit {
                key: fact.clone(),
                value: Some(json!("switch_router")),
            }]),
        )
        .unwrap();
        let mut spec = AnalysisSpec {
            artifact,
            engine: "lithosphere-native-p06-v1".into(),
            configuration: json!({"operation":"review_function"}),
            entry: fact.location.clone(),
            dependencies: vec![Dependency::Fact(fact.clone())],
        };
        let old_key = p
            .put_analysis(Address(2), &spec, &json!({"old_result":true}))
            .unwrap();
        drop(p);
        let mut p = Project::open(&d.db()).unwrap();
        let old = p.analysis(&old_key).unwrap().unwrap();
        assert!(!old.valid);
        assert_eq!(old.stale_reason.as_deref(), Some("engine_version_changed"));
        assert_eq!(old.payload, json!({"old_result":true}));
        assert!(p
            .info()
            .unwrap()
            .facts
            .iter()
            .any(|f| f.key == fact && f.value == Some(json!("switch_router"))));
        spec.engine = ENGINE.into();
        let new_key = p
            .put_analysis(Address(2), &spec, &json!({"new_result":true}))
            .unwrap();
        assert_ne!(new_key, old_key);
        assert!(p.analysis(&new_key).unwrap().unwrap().valid);
        assert_eq!(p.revision().unwrap(), Address(2));
    }
    #[test]
    fn backup_migration_and_failure_preserve_source() {
        let (d, p, _a) = setup();
        let backup = d.0.join("backup.litho");
        p.backup(&backup).unwrap();
        assert_eq!(
            Project::open(&backup).unwrap().info().unwrap().identity,
            p.info().unwrap().identity
        );
        assert!(p.backup(&backup).is_err());
        drop(p);
        let c = Connection::open(d.db()).unwrap();
        c.execute_batch("DROP TABLE patch_history; DROP TABLE patch_state; DROP TABLE artifact_debug; DROP TABLE debug_sources; DROP TABLE batch_evidence; DROP TABLE jobs; PRAGMA user_version=1; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(c);
        assert_eq!(
            Project::open(&d.db()).err().unwrap().code,
            "migration_required"
        );
        Project::migrate(&d.db(), &d.0.join("schema1-backup")).unwrap();
        assert_eq!(
            Project::open(&d.db()).unwrap().jobs(0, 10).unwrap().len(),
            0
        );
        let c = Connection::open(d.db()).unwrap();
        c.execute_batch("PRAGMA user_version=1; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(c);
        let before = digest(&std::fs::read(d.db()).unwrap());
        assert!(Project::migrate(&d.db(), &d.0.join("failed-backup")).is_err());
        assert_eq!(digest(&std::fs::read(d.db()).unwrap()), before);
        let c = Connection::open(d.db()).unwrap();
        let v: u32 = c
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
        c.pragma_update(None, "user_version", 99).unwrap();
        drop(c);
        let before = digest(&std::fs::read(d.db()).unwrap());
        assert_eq!(
            Project::open(&d.db()).err().unwrap().code,
            "project_version"
        );
        assert_eq!(digest(&std::fs::read(d.db()).unwrap()), before);
    }
    #[test]
    fn durable_jobs_have_exclusive_leases_and_truthful_recovery() {
        let (d, mut p, a) = setup();
        let job = p
            .enqueue(
                Address(1),
                &a,
                "review",
                &json!({"address":"0x20000000000001"}),
            )
            .unwrap();
        let running = p.claim_job(&job.id, 30).unwrap();
        assert_eq!(p.claim_job(&job.id, 30).unwrap_err().code, "job_conflict");
        assert_eq!(p.recover_jobs().unwrap(), 0);
        assert_eq!(
            p.finish_job(&job.id, "wrong owner", true, &json!({}))
                .unwrap_err()
                .code,
            "job_conflict"
        );
        p.renew_job(&job.id, running.owner.as_ref().unwrap(), 60)
            .unwrap();
        p.finish_job(
            &job.id,
            running.owner.as_ref().unwrap(),
            true,
            &json!({"key":"result"}),
        )
        .unwrap();
        assert_eq!(p.cancel_job(&job.id).unwrap_err().code, "job_conflict");
        let next = p.enqueue(Address(1), &a, "review", &json!({})).unwrap();
        p.claim_job(&next.id, 30).unwrap();
        p.connection
            .execute("UPDATE jobs SET lease_until=0 WHERE id=?1", [&next.id])
            .unwrap();
        drop(p);
        let mut p = Project::open(&d.db()).unwrap();
        assert_eq!(p.recover_jobs().unwrap(), 1);
        assert_eq!(p.job(&next.id).unwrap().state, "interrupted");
        assert_eq!(p.job(&job.id).unwrap().state, "completed");
    }
    #[test]
    fn byte_evidence_and_job_completion_share_real_authority() {
        let (d, mut p, a) = setup();
        let at = key(&a, 0x20_0000_0000_0001, Field::Name);
        let mut edit = batch(vec![Edit {
            key: at.clone(),
            value: Some(json!("observed")),
        }]);
        edit.evidence = vec![Evidence {
            artifact: a.clone(),
            location: at.location.clone(),
            hex: "ffff".into(),
            description: "encoded source instruction".into(),
        }];
        assert_eq!(
            p.commit(Address(1), &edit).unwrap_err().code,
            "evidence_mismatch"
        );
        assert!(p.history(0, 10).unwrap().is_empty());
        edit.evidence[0].hex = "89f8".into();
        p.commit(Address(1), &edit).unwrap();
        assert_eq!(p.history(0, 10).unwrap()[0].evidence[0].hex, "89f8");
        let cancelled = p
            .enqueue(Address(2), &a, "agent.review_function", &json!({}))
            .unwrap();
        let claimed = p.claim_job(&cancelled.id, 30).unwrap();
        p.cancel_job(&cancelled.id).unwrap();
        assert_eq!(
            p.analyze_function_job(
                Address(2),
                &a,
                at.location.clone(),
                &Default::default(),
                &cancelled.id,
                claimed.owner.as_deref().unwrap()
            )
            .unwrap_err()
            .code,
            "job_conflict"
        );
        assert_eq!(
            p.connection
                .query_row("SELECT count(*) FROM analysis", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            0
        );
        let malformed = p
            .enqueue(
                Address(2),
                &a,
                "agent.review_function",
                &json!({"invalid":true}),
            )
            .unwrap();
        let session = crate::agent::Session::open(&d.db(), true).unwrap();
        assert!(session.run_one_job().unwrap());
        assert_eq!(p.job(&malformed.id).unwrap().state, "failed");
        let scope = crate::agent::Scope {
            project_id: p.info().unwrap().identity,
            revision: Address(2),
            artifact: a.clone(),
        };
        let job = p
            .enqueue(
                Address(2),
                &a,
                "agent.review_function",
                &json!({"scope":scope,"at":at.location,"max_ms":5000}),
            )
            .unwrap();
        assert!(session.run_one_job().unwrap());
        let completed = p.job(&job.id).unwrap();
        assert_eq!(completed.state, "completed");
        let analysis = p
            .analysis(completed.result.unwrap()["analysis_key"].as_str().unwrap())
            .unwrap()
            .unwrap();
        assert!(analysis.valid);
        assert_eq!(analysis.revision, Address(2));
    }
    #[test]
    fn artifact_scoped_undo_cannot_change_a_different_artifact() {
        let (_d, mut p, a) = setup();
        let other = p
            .import(
                Address(1),
                "other",
                vec![0x89, 0xf8, 0xc3],
                Some(RawInput {
                    architecture: "x86_64".into(),
                    base: Address(4),
                    virtual_size: None,
                    mappings: None,
                }),
            )
            .unwrap();
        p.commit(
            Address(2),
            &batch(vec![Edit {
                key: key(&a, 0x20_0000_0000_0001, Field::Name),
                value: Some(json!("original")),
            }]),
        )
        .unwrap();
        assert_eq!(
            p.undo_artifact(Address(3), Address(3), "test", &other.id)
                .unwrap_err()
                .code,
            "artifact_scope"
        );
        assert_eq!(p.revision().unwrap(), Address(3));
        p.undo_artifact(Address(3), Address(3), "test", &a).unwrap();
        assert!(p.info().unwrap().facts.is_empty());
    }
    #[test]
    fn killed_writer_recovers_without_a_partial_batch() {
        let (d, mut p, a) = setup();
        let k = key(&a, 0x20_0000_0000_0001, Field::Name);
        p.commit(
            Address(1),
            &batch(vec![Edit {
                key: k.clone(),
                value: Some(json!("committed")),
            }]),
        )
        .unwrap();
        drop(p);
        let ready = d.0.join("prepared");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "project::tests::crash_child_writer"])
            .env("LITHOSPHERE_TEST_PROJECT", d.db())
            .env("LITHOSPHERE_TEST_READY", &ready)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !ready.exists() && start.elapsed() < Duration::from_secs(8) {
            assert!(
                child.try_wait().unwrap().is_none(),
                "writer exited before reaching uncommitted transaction"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let prepared = ready.exists();
        let _ = child.kill();
        let status = child.wait().unwrap();
        assert!(prepared, "writer did not reach transaction barrier");
        assert!(!status.success());
        let mut reopened = Project::open(&d.db()).unwrap();
        assert_eq!(reopened.revision().unwrap(), Address(2));
        assert_eq!(reopened.info().unwrap().facts.len(), 1);
        assert_eq!(
            reopened.snapshot().unwrap().fact(&k).unwrap(),
            Some(json!("committed"))
        );
        assert_eq!(reopened.history(0, 10).unwrap().len(), 1);
        reopened
            .undo(Address(2), Address(2), "after recovery")
            .unwrap();
        assert!(reopened.info().unwrap().facts.is_empty());
    }
    #[test]
    #[ignore = "subprocess barrier exercised by killed_writer_recovers_without_a_partial_batch"]
    fn crash_child_writer() {
        let Some(path) = std::env::var_os("LITHOSPHERE_TEST_PROJECT") else {
            return;
        };
        let ready = std::env::var_os("LITHOSPHERE_TEST_READY").unwrap();
        let mut p = Project::open(Path::new(&path)).unwrap();
        let a = p.info().unwrap().artifacts[0].id.clone();
        p.connection.execute_batch("PRAGMA cache_size=16;").unwrap();
        let tx = p
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        check_revision(&tx, Address(2)).unwrap();
        let edits = (0..1000)
            .map(|n| Edit {
                key: key(&a, n, Field::Comment),
                value: Some(json!("x".repeat(32000))),
            })
            .collect();
        let result = apply_batch(&tx, &batch(edits), None).unwrap();
        assert_eq!(result.changed, 1000);
        std::fs::write(ready, b"actual uncommitted SQL batch ready").unwrap();
        // Parent SIGKILLs this process; there is deliberately no commit.
        thread::sleep(Duration::from_secs(10));
        drop(tx);
        panic!("parent failed to terminate the test writer");
    }
}
