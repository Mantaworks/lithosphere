//! Revisioned patch state is separate from analyst facts and immutable source blobs.
#[path = "project_patch/rewrite.rs"]
mod rewrite;
use super::*;
use crate::review::Cancellation;
use lithosphere_engine::patch as core;
pub use rewrite::{RewriteApply, RewritePreview};
#[path = "project_patch/export.rs"]
mod export;
pub use export::{
    write_new_output, Bundle, BundleApply, BundlePreview, ExportChunk, ExportKind, ExportOptions,
    ExportPreview, ExportRequest,
};
use schemars::JsonSchema;
pub(super) const SCHEMA: &str = r#"
CREATE TABLE patch_state (artifact TEXT PRIMARY KEY REFERENCES artifacts(id), payload TEXT NOT NULL, sha256 TEXT NOT NULL);
CREATE TABLE patch_history (revision INTEGER PRIMARY KEY, artifact TEXT NOT NULL REFERENCES artifacts(id), author TEXT NOT NULL, label TEXT NOT NULL, forward TEXT NOT NULL, inverse TEXT NOT NULL, undo_of INTEGER UNIQUE REFERENCES patch_history(revision));
"#;
const MAX_SPANS: usize = 4096;
const MAX_STATE: usize = 8 * 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Span {
    #[schemars(with = "String")]
    pub file_offset: Address,
    pub original: String,
    pub replacement: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version: u32,
    spans: Vec<Span>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    appended: String,
}
impl Default for State {
    fn default() -> Self {
        Self {
            schema_version: 1,
            spans: vec![],
            appended: String::new(),
        }
    }
}
fn identity(state: &State) -> Result<String> {
    Ok(digest(encode(state)?.as_bytes()))
}
fn load(c: &Connection, artifact: &str) -> Result<State> {
    let size: Option<u64> = c
        .query_row(
            "SELECT length(payload) FROM patch_state WHERE artifact=?1",
            [artifact],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    let Some(size) = size else {
        return Ok(State::default());
    };
    if size > MAX_STATE as u64 {
        return Err(Error::new(
            "patch_state_corrupt",
            "stored patch state exceeds8MiB",
        ));
    }
    let (payload, sha): (String, String) = c
        .query_row(
            "SELECT payload,sha256 FROM patch_state WHERE artifact=?1",
            [artifact],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    let state: State = decode(&payload)?;
    if identity(&state)? != sha {
        return Err(Error::new(
            "patch_state_corrupt",
            "stored state identity differs",
        ));
    }
    validate_state(&state)?;
    Ok(state)
}
fn validate_state(state: &State) -> Result<()> {
    if state.schema_version != (if state.appended.is_empty() { 1 } else { 2 })
        || state.spans.len() > MAX_SPANS
    {
        return Err(Error::new(
            "patch_state_corrupt",
            "patch state version/identity/span bound differs",
        ));
    }
    let mut end = 0;
    let mut count = tail_bytes(&state.appended)?.len();
    for span in &state.spans {
        let a = core::bytes(&span.original)?;
        let b = core::bytes(&span.replacement)?;
        if a.len() != b.len() || span.file_offset.0 < end || a == b {
            return Err(Error::new(
                "patch_state_corrupt",
                "stored patch lengths/order/differences invalid",
            ));
        }
        end = span
            .file_offset
            .0
            .checked_add(a.len() as u64)
            .ok_or_else(|| Error::new("patch_state_corrupt", "stored patch overflows"))?;
        count += a.len();
        if count > core::MAX_BYTES {
            return Err(Error::new(
                "patch_state_corrupt",
                "stored patch exceeds1MiB",
            ));
        }
    }
    Ok(())
}
pub(super) fn fingerprint(c: &Connection, artifact: &str) -> Result<String> {
    identity(&load(c, artifact)?)
}
pub(super) fn materialize(
    c: &Connection,
    artifact: &str,
    bytes: Vec<u8>,
) -> Result<(Vec<u8>, Option<String>)> {
    let state = load(c, artifact)?;
    let bytes = apply_state(bytes, &state)?;
    let sha = if state.spans.is_empty() && state.appended.is_empty() {
        None
    } else {
        Some(identity(&state)?)
    };
    Ok((bytes, sha))
}
fn apply_state(mut bytes: Vec<u8>, state: &State) -> Result<Vec<u8>> {
    validate_state(state)?;
    for span in &state.spans {
        let original = core::bytes(&span.original)?;
        let replacement = core::bytes(&span.replacement)?;
        let begin = usize::try_from(span.file_offset.0)
            .map_err(|_| Error::new("patch_state_corrupt", "patch offset exceeds host range"))?;
        let end = begin
            .checked_add(original.len())
            .filter(|n| *n <= bytes.len())
            .ok_or_else(|| {
                Error::new("patch_state_corrupt", "stored patch exceeds immutable file")
            })?;
        if bytes[begin..end] != original {
            return Err(Error::new(
                "patch_state_corrupt",
                "stored patch original bytes differ from immutable source",
            ));
        }
        bytes[begin..end].copy_from_slice(&replacement);
    }
    bytes.extend(tail_bytes(&state.appended)?);
    if bytes.len() as u64 > Limits::default().max_file_bytes {
        return Err(Error::new(
            "patch_state_corrupt",
            "stored growth exceeds file bound",
        ));
    }
    Ok(bytes)
}
fn tail_bytes(hex: &str) -> Result<Vec<u8>> {
    if hex.len() > core::MAX_BYTES * 2 || !hex.len().is_multiple_of(2) {
        return Err(Error::new(
            "patch_limit",
            "appended state exceeds1MiB or hex alignment",
        ));
    }
    let mut result = Vec::new();
    for chunk in hex.as_bytes().chunks(core::MAX_EDIT_BYTES * 2) {
        let text = std::str::from_utf8(chunk)
            .map_err(|_| Error::new("patch_state_corrupt", "appended hex is invalid"))?;
        result.extend(core::bytes(text)?);
    }
    Ok(result)
}
fn compose(original: &Image, candidate: &[u8], cancel: &Cancellation) -> Result<State> {
    let length = original.info.file_size as usize;
    if candidate.len() < length || candidate.len() - length > core::MAX_BYTES {
        return Err(Error::new(
            "patch_limit",
            "state cannot shrink originals or grow beyond1MiB",
        ));
    }
    let mut spans = vec![];
    let mut count = candidate.len() - length;
    let mut offset = 0usize;
    let mut before = vec![];
    let mut after = vec![];
    let flush = |spans: &mut Vec<Span>,
                 offset: usize,
                 before: &mut Vec<u8>,
                 after: &mut Vec<u8>|
     -> Result<()> {
        if !before.is_empty() {
            spans.push(Span {
                file_offset: Address(offset as u64),
                original: lithosphere_engine::hex(before),
                replacement: lithosphere_engine::hex(after),
            });
            before.clear();
            after.clear();
            if spans.len() > MAX_SPANS {
                return Err(Error::new(
                    "patch_limit",
                    "active differences exceed4096spans",
                ));
            }
        }
        Ok(())
    };
    for start in (0..length).step_by(core::MAX_EDIT_BYTES) {
        cancel.check()?;
        let end = (start + core::MAX_EDIT_BYTES).min(length);
        let raw = core::bytes(&original.read_file(Address(start as u64), end - start)?.hex)?;
        for (i, a) in raw.into_iter().enumerate() {
            let at = start + i;
            let b = candidate[at];
            if a == b {
                flush(&mut spans, offset, &mut before, &mut after)?;
                continue;
            }
            if before.len() == core::MAX_EDIT_BYTES {
                flush(&mut spans, offset, &mut before, &mut after)?;
            }
            if before.is_empty() {
                offset = at;
            }
            before.push(a);
            after.push(b);
            count += 1;
            if count > core::MAX_BYTES {
                return Err(Error::new(
                    "patch_limit",
                    "active differences and growth exceed1MiB",
                ));
            }
        }
    }
    flush(&mut spans, offset, &mut before, &mut after)?;
    let appended = lithosphere_engine::hex(&candidate[length..]);
    Ok(State {
        schema_version: if appended.is_empty() { 1 } else { 2 },
        spans,
        appended,
    })
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub edits: Vec<core::Edit>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Apply {
    pub request: Request,
    pub preview_sha256: String,
    pub author: String,
    pub label: String,
}
#[derive(Debug, Serialize)]
pub struct Preview {
    pub schema_version: u32,
    pub project_id: String,
    pub revision: Address,
    pub artifact: String,
    pub source_sha256: String,
    pub configuration_sha256: String,
    pub previous_state_sha256: String,
    pub next_state_sha256: String,
    pub bytes: core::Preview,
    pub sha256: String,
}
#[derive(Debug, Serialize)]
pub struct Assembled {
    pub assembly: lithosphere_engine::assembly::Report,
    pub original_bytes: String,
    pub patch_preview: Option<Preview>,
}
#[derive(Debug, Serialize)]
pub struct Relocated {
    pub relocation: lithosphere_engine::relocation::Report,
    pub original_destination: String,
    pub patch_preview: Option<Preview>,
}
#[derive(Debug, Serialize)]
pub struct Status {
    pub project_id: String,
    pub revision: Address,
    pub artifact: String,
    pub source_sha256: String,
    pub view_sha256: String,
    pub state_sha256: String,
    pub spans: Vec<Span>,
    pub appended_bytes: usize,
    pub file_size: u64,
}
#[derive(Debug, Serialize)]
pub struct Commit {
    pub revision: Address,
    pub changed_bytes: usize,
    pub invalidated: usize,
    pub state_sha256: String,
    pub view_sha256: String,
    pub undo_of: Option<Address>,
}
#[derive(Debug, Serialize)]
pub struct History {
    pub revision: Address,
    pub artifact: String,
    pub author: String,
    pub label: String,
    pub previous_state_sha256: String,
    pub state_sha256: String,
    pub undo_of: Option<Address>,
}
fn store(c: &Connection, artifact: &str, state: &State) -> Result<usize> {
    let payload = encode(state)?;
    bounded(&payload, MAX_STATE)?;
    if state.spans.is_empty() && state.appended.is_empty() {
        c.execute("DELETE FROM patch_state WHERE artifact=?1", [artifact])
            .map_err(sql)?;
    } else {
        c.execute("INSERT INTO patch_state VALUES(?1,?2,?3) ON CONFLICT(artifact) DO UPDATE SET payload=excluded.payload,sha256=excluded.sha256",params![artifact,payload,identity(state)?]).map_err(sql)?;
    }
    c.execute("WITH RECURSIVE affected(key) AS (SELECT key FROM analysis WHERE artifact=?1 UNION SELECT analysis FROM dependencies WHERE dependency='debug:'||?1 UNION SELECT d.analysis FROM dependencies d JOIN affected a ON d.dependency='analysis:'||a.key) UPDATE analysis SET valid=0 WHERE valid=1 AND key IN (SELECT key FROM affected)",[artifact]).map_err(sql)
}
impl Project {
    pub fn patch_relocate(
        &self,
        expected: Address,
        artifact: &str,
        request: &lithosphere_engine::relocation::Request,
        cancel: &Cancellation,
    ) -> Result<Relocated> {
        let service = self.inspection_at(artifact, expected)?;
        let relocation =
            lithosphere_engine::relocation::relocate(service.image(), request, &|| {
                cancel.is_cancelled()
            })?;
        let original_destination = service
            .read_memory(&request.destination, relocation.bytes.len() / 2)?
            .hex;
        let patch_preview = if original_destination == relocation.bytes {
            None
        } else {
            Some(self.patch_preview(
                expected,
                artifact,
                &Request {
                    edits: vec![core::Edit {
                        at: request.destination.clone(),
                        before: original_destination.clone(),
                        after: relocation.bytes.clone(),
                    }],
                },
                cancel,
            )?)
        };
        cancel.check()?;
        if self.revision()? != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed during instruction relocation",
            ));
        }
        Ok(Relocated {
            relocation,
            original_destination,
            patch_preview,
        })
    }
    pub fn patch_assemble(
        &self,
        expected: Address,
        artifact: &str,
        request: &lithosphere_engine::assembly::Request,
        cancel: &Cancellation,
    ) -> Result<Assembled> {
        let service = self.inspection_at(artifact, expected)?;
        if request.at.space == "file" {
            return Err(Error::new(
                "assembly_location",
                "assembly PC requires a memory/section address, not a file offset",
            ));
        }
        let assembly = lithosphere_engine::assembly::assemble(
            &service.image().info.architecture,
            request,
            &|| cancel.is_cancelled(),
        )?;
        let original_bytes = service
            .read_memory(&request.at, assembly.bytes.len() / 2)?
            .hex;
        let patch_preview = if original_bytes == assembly.bytes {
            None
        } else {
            Some(self.patch_preview(
                expected,
                artifact,
                &Request {
                    edits: vec![core::Edit {
                        at: request.at.clone(),
                        before: original_bytes.clone(),
                        after: assembly.bytes.clone(),
                    }],
                },
                cancel,
            )?)
        };
        cancel.check()?;
        if self.revision()? != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed during replacement assembly",
            ));
        }
        Ok(Assembled {
            assembly,
            original_bytes,
            patch_preview,
        })
    }
    fn prepare_patch(
        &self,
        expected: Address,
        artifact: &str,
        request: &Request,
        cancel: &Cancellation,
    ) -> Result<(Preview, State)> {
        cancel.check()?;
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before patch preparation",
            ));
        }
        let info = snapshot.info()?;
        let source = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "patch artifact absent"))?;
        let service = debug::inspection(&snapshot.transaction, artifact, expected)?;
        let original = debug::original_inspection(&snapshot.transaction, artifact, expected)?;
        let previous = load(&snapshot.transaction, artifact)?;
        let bytes = core::preview(service.image(), &request.edits, &|| cancel.is_cancelled())?;
        let candidate = core::materialize(service.image(), &bytes, &|| cancel.is_cancelled())?;
        let next = compose(original.image(), &candidate, cancel)?;
        let image = Image::from_bytes_with_options(
            candidate,
            source.raw.as_ref().map(RawInput::engine),
            source.load_options.clone().unwrap_or_default(),
            Limits::default(),
        )
        .map_err(|e| {
            Error::new(
                "unsupported_rewrite",
                format!("replacement does not reload in the original container/configuration: {e}"),
            )
        })?;
        if digest(
            encode(&(
                &image.regions,
                &image.sections,
                &image.imports,
                &image.relocations,
                image.info.entry.clone(),
                &image.info.architecture,
            ))?
            .as_bytes(),
        ) != digest(
            encode(&(
                &service.image().regions,
                &service.image().sections,
                &service.image().imports,
                &service.image().relocations,
                service.image().info.entry.clone(),
                &service.image().info.architecture,
            ))?
            .as_bytes(),
        ) {
            return Err(Error::new(
                "unsupported_rewrite",
                "byte edit changes layout/import/relocation metadata; select a checked format rewrite",
            ));
        }
        if let Some(pdb) = service.pdb() {
            let blob: Vec<u8> = snapshot
                .transaction
                .query_row(
                    "SELECT bytes FROM debug_sources WHERE sha256=?1",
                    [&pdb.identity.pdb_sha256],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            Inspection::from_image(image)
                .with_patch_identity(source.sha256.clone(), None)
                .with_pdb(&blob, cancel)
                .map_err(|e| {
                    Error::new(
                        "unsupported_rewrite",
                        format!("replacement breaks the source debug linkage: {e}"),
                    )
                })?;
        }
        cancel.check()?;
        let mut preview = Preview {
            schema_version: 1,
            project_id: info.identity,
            revision: expected,
            artifact: artifact.into(),
            source_sha256: source.sha256.clone(),
            configuration_sha256: digest(
                encode_input(
                    &source.raw,
                    &source.load_options.clone().unwrap_or_default(),
                )?
                .as_bytes(),
            ),
            previous_state_sha256: identity(&previous)?,
            next_state_sha256: identity(&next)?,
            bytes,
            sha256: String::new(),
        };
        preview.sha256 = digest(encode(&preview)?.as_bytes());
        Ok((preview, next))
    }
    pub fn patch_preview(
        &self,
        expected: Address,
        artifact: &str,
        request: &Request,
        cancel: &Cancellation,
    ) -> Result<Preview> {
        Ok(self.prepare_patch(expected, artifact, request, cancel)?.0)
    }
    pub fn patch_apply(
        &mut self,
        expected: Address,
        artifact: &str,
        apply: &Apply,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        bounded(&apply.author, 256)?;
        bounded(&apply.label, 1024)?;
        let (preview, next) = self.prepare_patch(expected, artifact, &apply.request, cancel)?;
        if preview.sha256 != apply.preview_sha256 {
            return Err(Error::new(
                "patch_preview_changed",
                "reviewed patch preview differs from the current project/input/edits",
            ));
        }
        cancel.check()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        let previous = load(&tx, artifact)?;
        if identity(&previous)? != preview.previous_state_sha256 {
            return Err(Error::new(
                "patch_state_changed",
                "active patches changed before commit",
            ));
        }
        let invalidated = store(&tx, artifact, &next)?;
        let revision = next_revision(&tx)?;
        tx.execute(
            "INSERT INTO patch_history VALUES(?1,?2,?3,?4,?5,?6,NULL)",
            params![
                revision.0,
                artifact,
                apply.author,
                apply.label,
                encode(&next)?,
                encode(&previous)?
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(Commit {
            revision,
            changed_bytes: preview.bytes.changed_bytes,
            invalidated,
            state_sha256: preview.next_state_sha256,
            view_sha256: preview.bytes.result_sha256,
            undo_of: None,
        })
    }
    pub fn patch_status(
        &self,
        expected: Address,
        artifact: &str,
        cancel: &Cancellation,
    ) -> Result<Status> {
        cancel.check()?;
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before patch status",
            ));
        }
        let info = snapshot.info()?;
        let source = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "patch artifact absent"))?;
        let state = load(&snapshot.transaction, artifact)?;
        let service = debug::inspection(&snapshot.transaction, artifact, expected)?;
        cancel.check()?;
        Ok(Status {
            project_id: info.identity,
            revision: expected,
            artifact: artifact.into(),
            source_sha256: source.sha256.clone(),
            view_sha256: service.image().info.artifact_sha256.clone(),
            state_sha256: identity(&state)?,
            appended_bytes: state.appended.len() / 2,
            file_size: service.image().info.file_size,
            spans: state.spans,
        })
    }
    pub fn patch_undo(
        &mut self,
        expected: Address,
        artifact: &str,
        target: Address,
        author: &str,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        cancel.check()?;
        bounded(author, 256)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        check_revision(&tx, expected)?;
        let (owner, forward, inverse, undo_of): (String, String, String, Option<u64>) = tx
            .query_row(
                "SELECT artifact,forward,inverse,undo_of FROM patch_history WHERE revision=?1",
                [target.0],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or_else(|| Error::new("patch_history_missing", "patch revision not found"))?;
        if owner != artifact {
            return Err(Error::new(
                "artifact_scope",
                "patch undo targets another artifact",
            ));
        }
        let already: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM patch_history WHERE undo_of=?1)",
                [target.0],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let current = load(&tx, artifact)?;
        let forward: State = decode(&forward)?;
        let inverse: State = decode(&inverse)?;
        if undo_of.is_some() || already || identity(&current)? != identity(&forward)? {
            return Err(Error::new(
                "patch_undo_conflict",
                "patch was already undone or later edits changed this artifact; undo later patch transactions first",
            ));
        }
        let before = debug::inspection(&tx, artifact, expected)?;
        cancel.check()?;
        let invalidated = store(&tx, artifact, &inverse)?;
        let after = debug::inspection(&tx, artifact, expected)?;
        let mut ranges = current
            .spans
            .iter()
            .chain(&inverse.spans)
            .map(|span| {
                (
                    span.file_offset.0,
                    span.file_offset.0 + span.original.len() as u64 / 2,
                )
            })
            .collect::<Vec<_>>();
        let original_size: u64 = tx
            .query_row(
                "SELECT length(bytes) FROM artifacts WHERE id=?1",
                [artifact],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let common = before
            .image()
            .info
            .file_size
            .min(after.image().info.file_size);
        if common > original_size {
            ranges.push((original_size, common));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = vec![];
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut().filter(|last| start <= last.1) {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        let mut changed_bytes = before
            .image()
            .info
            .file_size
            .abs_diff(after.image().info.file_size) as usize;
        for (mut at, end) in merged {
            while at < end {
                cancel.check()?;
                let count = (end - at).min(core::MAX_EDIT_BYTES as u64) as usize;
                let a = core::bytes(&before.read_file(Address(at), count)?.hex)?;
                let b = core::bytes(&after.read_file(Address(at), count)?.hex)?;
                changed_bytes += a.iter().zip(b).filter(|(a, b)| **a != *b).count();
                at += count as u64;
            }
        }
        cancel.check()?;
        let revision = next_revision(&tx)?;
        let state_sha256 = identity(&inverse)?;
        let view_sha256 = after.image().info.artifact_sha256.clone();
        tx.execute(
            "INSERT INTO patch_history VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                revision.0,
                artifact,
                author,
                format!("Undo patch {target}"),
                encode(&inverse)?,
                encode(&current)?,
                target.0
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(Commit {
            revision,
            changed_bytes,
            invalidated,
            state_sha256,
            view_sha256,
            undo_of: Some(target),
        })
    }
    pub fn patch_history(
        &self,
        expected: Address,
        artifact: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<History>> {
        page_limit(limit)?;
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before patch history",
            ));
        }
        exists_artifact(&snapshot.transaction, artifact)?;
        let mut q=snapshot.transaction.prepare("SELECT revision,author,label,forward,inverse,undo_of FROM patch_history WHERE artifact=?1 ORDER BY revision DESC LIMIT ?2 OFFSET ?3").map_err(sql)?;
        let mut rows = q.query(params![artifact, limit, offset]).map_err(sql)?;
        let mut result = vec![];
        while let Some(row) = rows.next().map_err(sql)? {
            let forward: State = decode(&row.get::<_, String>(3).map_err(sql)?)?;
            let inverse: State = decode(&row.get::<_, String>(4).map_err(sql)?)?;
            result.push(History {
                revision: Address(row.get(0).map_err(sql)?),
                artifact: artifact.into(),
                author: row.get(1).map_err(sql)?,
                label: row.get(2).map_err(sql)?,
                previous_state_sha256: identity(&inverse)?,
                state_sha256: identity(&forward)?,
                undo_of: row.get::<_, Option<u64>>(5).map_err(sql)?.map(Address),
            });
        }
        Ok(result)
    }
}
