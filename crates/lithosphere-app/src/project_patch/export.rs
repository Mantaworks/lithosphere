use super::*;
const BUNDLE_VERSION: &str = "lithosphere-patch-bundle-v1";
const MAX_RECIPES: usize = 16;
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub version: String,
    pub source_sha256: String,
    pub source_file_size: u64,
    pub configuration_sha256: String,
    pub original_mapping_sha256: String,
    pub view_sha256: String,
    pub binary_sha256: String,
    pub state_sha256: String,
    pub growth: Vec<lithosphere_engine::rewrite::Request>,
    state: State,
    pub sha256: String,
}
#[derive(Debug, Serialize)]
pub struct BundlePreview {
    pub project_id: String,
    pub revision: Address,
    pub artifact: String,
    pub bundle_sha256: String,
    pub source_sha256: String,
    pub configuration_sha256: String,
    pub previous_state_sha256: String,
    pub next_state_sha256: String,
    pub changed_original_spans: Vec<Span>,
    pub appended_bytes: usize,
    pub growth_profiles: Vec<String>,
    pub output: lithosphere_engine::export::Report,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleApply {
    pub bundle: Bundle,
    pub preview_sha256: String,
    pub author: String,
    pub label: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    Binary,
    Bundle,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    pub kind: ExportKind,
}
#[derive(Debug, Serialize)]
pub struct ExportPreview {
    pub project_id: String,
    pub revision: Address,
    pub artifact: String,
    pub kind: ExportKind,
    pub source_sha256: String,
    pub configuration_sha256: String,
    pub state_sha256: String,
    pub result_sha256: String,
    pub size: u64,
    pub binary: Option<lithosphere_engine::export::Report>,
    pub bundle_sha256: Option<String>,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportOptions {
    pub kind: ExportKind,
    pub preview_sha256: String,
    #[schemars(with = "String")]
    pub offset: Address,
    pub length: usize,
}
#[derive(Debug, Serialize)]
pub struct ExportChunk {
    pub preview_sha256: String,
    pub result_sha256: String,
    pub offset: Address,
    pub hex: String,
    pub size: u64,
    pub next_offset: Option<Address>,
}
fn configuration(a: &Artifact) -> Result<String> {
    Ok(digest(
        encode_input(&a.raw, &a.load_options.clone().unwrap_or_default())?.as_bytes(),
    ))
}
fn layout(image: &Image) -> Result<String> {
    lithosphere_engine::recognition::hash(&(
        &image.regions,
        &image.sections,
        &image.imports,
        &image.relocations,
        &image.info.entry,
        &image.info.load_base,
        &image.info.architecture,
    ))
}
fn source_bytes(c: &Connection, artifact: &str) -> Result<Vec<u8>> {
    let length: u64 = c
        .query_row(
            "SELECT length(bytes) FROM artifacts WHERE id=?1",
            [artifact],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if length > Limits::default().max_file_bytes {
        return Err(Error::new("artifact_corrupt", "source blob exceeds128MiB"));
    }
    c.query_row("SELECT bytes FROM artifacts WHERE id=?1", [artifact], |r| {
        r.get(0)
    })
    .map_err(sql)
}
fn image(bytes: Vec<u8>, artifact: &Artifact) -> Result<Image> {
    Image::from_bytes_with_options(
        bytes,
        artifact.raw.as_ref().map(RawInput::engine),
        artifact.load_options.clone().unwrap_or_default(),
        Limits::default(),
    )
}
fn growth_recipes(
    c: &Connection,
    artifact: &Artifact,
    original: &[u8],
    current: &Image,
    cancel: &Cancellation,
) -> Result<Vec<lithosphere_engine::rewrite::Request>> {
    let(count,size):(u64,u64)=c.query_row("SELECT count(*),coalesce(sum(length(forward)+length(inverse)),0) FROM patch_history WHERE artifact=?1",[&artifact.id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if count > 128 || size > MAX_STATE as u64 {
        return Err(Error::new(
            "bundle_limit",
            "growth provenance history exceeds128transactions/8MiB; binary export remains available",
        ));
    }
    let mut query = c
        .prepare("SELECT forward,inverse FROM patch_history WHERE artifact=?1 ORDER BY revision")
        .map_err(sql)?;
    let mut rows = query.query([&artifact.id]).map_err(sql)?;
    let mut recipes: Vec<(usize, lithosphere_engine::rewrite::Request)> = vec![];
    while let Some(row) = rows.next().map_err(sql)? {
        cancel.check()?;
        let next: State = decode(&row.get::<_, String>(0).map_err(sql)?)?;
        let previous: State = decode(&row.get::<_, String>(1).map_err(sql)?)?;
        validate_state(&next)?;
        validate_state(&previous)?;
        let next_size = original.len() + next.appended.len() / 2;
        let old_size = original.len() + previous.appended.len() / 2;
        if next_size < old_size {
            recipes.retain(|(size, _)| *size <= next_size);
        } else if next_size > old_size {
            let before = image(apply_state(original.to_vec(), &previous)?, artifact)?;
            let after_bytes = apply_state(original.to_vec(), &next)?;
            let after = image(after_bytes.clone(), artifact)?;
            let added = after
                .sections
                .iter()
                .filter(|s| !before.sections.iter().any(|old| old.name == s.name))
                .collect::<Vec<_>>();
            if added.is_empty() || added.len() > MAX_RECIPES {
                return Err(Error::new(
                    "bundle_provenance",
                    "grown transaction has no bounded declared new sections",
                ));
            }
            let mut reference = before;
            for section in added {
                if section.size == 0 || section.size > core::MAX_EDIT_BYTES as u64 {
                    return Err(Error::new(
                        "bundle_limit",
                        "growth recipe payload exceeds64KiB",
                    ));
                }
                let bytes = after
                    .memory_bytes(&section.location, section.size as usize)?
                    .0;
                let region = after
                    .regions
                    .iter()
                    .find(|r| {
                        r.space == section.location.space && r.start == section.location.address
                    })
                    .ok_or_else(|| {
                        Error::new("bundle_provenance", "new section has no matching region")
                    })?;
                let request = lithosphere_engine::rewrite::Request {
                    name: section.name.clone(),
                    at: section.location.clone(),
                    bytes: lithosphere_engine::hex(&bytes),
                    permissions: region.permissions.replace('-', ""),
                    allow_unwind_gap: region.permissions.contains('x'),
                };
                let (_, recreated) =
                    lithosphere_engine::rewrite::append(&reference, &request, &|| {
                        cancel.is_cancelled()
                    })?;
                let size = recreated.len();
                reference = image(recreated, artifact)?;
                recipes.push((size, request));
                if recipes.len() > MAX_RECIPES {
                    return Err(Error::new(
                        "bundle_limit",
                        "bundle supports at most16active growth recipes",
                    ));
                }
            }
            if reference.info.file_size != after.info.file_size
                || layout(&reference)? != layout(&after)?
            {
                return Err(Error::new(
                    "bundle_provenance",
                    "stored growth does not reproduce its checked append layout",
                ));
            }
        }
    }
    recipes
        .into_iter()
        .map(|(_, mut r)| {
            cancel.check()?;
            r.bytes = lithosphere_engine::hex(&current.memory_bytes(&r.at, r.bytes.len() / 2)?.0);
            Ok(r)
        })
        .collect()
}
fn bundle_from_connection(
    c: &Connection,
    artifact: &Artifact,
    expected: Address,
    cancel: &Cancellation,
) -> Result<Bundle> {
    let original = debug::original_inspection(c, &artifact.id, expected)?;
    let current = debug::inspection(c, &artifact.id, expected)?;
    let state = load(c, &artifact.id)?;
    let growth = if state.appended.is_empty() {
        vec![]
    } else {
        growth_recipes(
            c,
            artifact,
            &source_bytes(c, &artifact.id)?,
            current.image(),
            cancel,
        )?
    };
    let (output, _) = lithosphere_engine::export::prepare(
        original.image(),
        current.image(),
        artifact.raw.as_ref().map(RawInput::engine),
        artifact.load_options.clone().unwrap_or_default(),
        &|| cancel.is_cancelled(),
    )?;
    let mut bundle = Bundle {
        version: BUNDLE_VERSION.into(),
        source_sha256: artifact.sha256.clone(),
        source_file_size: original.image().info.file_size,
        configuration_sha256: configuration(artifact)?,
        original_mapping_sha256: lithosphere_engine::recognition::hash(&original.image().regions)?,
        view_sha256: current.image().info.artifact_sha256.clone(),
        binary_sha256: output.result_sha256,
        state_sha256: identity(&state)?,
        growth,
        state,
        sha256: String::new(),
    };
    bundle.sha256 = digest(encode(&bundle)?.as_bytes());
    bounded(&encode(&bundle)?, MAX_STATE)?;
    cancel.check()?;
    Ok(bundle)
}
impl Project {
    pub fn patch_bundle(
        &self,
        expected: Address,
        artifact: &str,
        cancel: &Cancellation,
    ) -> Result<Bundle> {
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before bundle export",
            ));
        }
        let info = snapshot.info()?;
        let artifact = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "bundle artifact absent"))?;
        bundle_from_connection(&snapshot.transaction, artifact, expected, cancel)
    }

    fn prepare_bundle(
        &self,
        expected: Address,
        artifact: &str,
        bundle: &Bundle,
        cancel: &Cancellation,
    ) -> Result<(BundlePreview, State)> {
        cancel.check()?;
        bounded(&encode(bundle)?, MAX_STATE)?;
        if bundle.version != BUNDLE_VERSION {
            return Err(Error::new(
                "bundle_version",
                "unsupported patch bundle version",
            ));
        }
        let mut checked = bundle.clone();
        checked.sha256.clear();
        if digest(encode(&checked)?.as_bytes()) != bundle.sha256 {
            return Err(Error::new(
                "bundle_tampered",
                "bundle payload identity differs",
            ));
        }
        validate_state(&bundle.state)?;
        if identity(&bundle.state)? != bundle.state_sha256 || bundle.growth.len() > MAX_RECIPES {
            return Err(Error::new(
                "bundle_tampered",
                "bundle state identity/recipe bound differs",
            ));
        }
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before bundle preview",
            ));
        }
        let info = snapshot.info()?;
        let source = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "bundle target absent"))?;
        let previous = load(&snapshot.transaction, artifact)?;
        if !previous.spans.is_empty() || !previous.appended.is_empty() {
            return Err(Error::new(
                "bundle_stale",
                "bundle applies to the unchanged original view; undo existing patches first",
            ));
        }
        let config = configuration(source)?;
        if bundle.source_sha256 != source.sha256 || bundle.configuration_sha256 != config {
            return Err(Error::new(
                "bundle_input",
                "bundle source/configuration differs from selected artifact",
            ));
        }
        let original = debug::original_inspection(&snapshot.transaction, artifact, expected)?;
        if bundle.source_file_size != original.image().info.file_size
            || bundle.original_mapping_sha256
                != lithosphere_engine::recognition::hash(&original.image().regions)?
        {
            return Err(Error::new(
                "bundle_input",
                "bundle original size/mapping differs",
            ));
        }
        let bytes = source_bytes(&snapshot.transaction, artifact)?;
        let mut reference = image(bytes.clone(), source)?;
        let mut profiles = vec![];
        for recipe in &bundle.growth {
            cancel.check()?;
            let (report, next) =
                lithosphere_engine::rewrite::append(&reference, recipe, &|| cancel.is_cancelled())?;
            profiles.push(report.profile.into());
            reference = image(next, source)?;
        }
        let candidate_bytes = apply_state(bytes, &bundle.state)?;
        let candidate = image(candidate_bytes.clone(), source)?;
        if candidate.info.artifact_sha256 != bundle.view_sha256
            || candidate.info.file_size != reference.info.file_size
            || layout(&candidate)? != layout(&reference)?
        {
            return Err(Error::new(
                "unsupported_rewrite",
                "bundle edits do not preserve the declared checked growth layout/import/relocation configuration",
            ));
        }
        if let Some(pdb) = original.pdb() {
            let blob: Vec<u8> = snapshot
                .transaction
                .query_row(
                    "SELECT bytes FROM debug_sources WHERE sha256=?1",
                    [&pdb.identity.pdb_sha256],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            Inspection::from_image(image(candidate_bytes, source)?)
                .with_patch_identity(source.sha256.clone(), None)
                .with_pdb(&blob, cancel)?;
        }
        let (output, _) = lithosphere_engine::export::prepare(
            original.image(),
            &candidate,
            source.raw.as_ref().map(RawInput::engine),
            source.load_options.clone().unwrap_or_default(),
            &|| cancel.is_cancelled(),
        )?;
        if output.result_sha256 != bundle.binary_sha256 {
            return Err(Error::new(
                "bundle_tampered",
                "bundle checked binary output identity differs",
            ));
        }
        let mut preview = BundlePreview {
            project_id: info.identity,
            revision: expected,
            artifact: artifact.into(),
            bundle_sha256: bundle.sha256.clone(),
            source_sha256: source.sha256.clone(),
            configuration_sha256: config,
            previous_state_sha256: identity(&previous)?,
            next_state_sha256: bundle.state_sha256.clone(),
            changed_original_spans: bundle.state.spans.clone(),
            appended_bytes: bundle.state.appended.len() / 2,
            growth_profiles: profiles,
            output,
            sha256: String::new(),
        };
        preview.sha256 = digest(encode(&preview)?.as_bytes());
        cancel.check()?;
        Ok((preview, bundle.state.clone()))
    }
    pub fn bundle_preview(
        &self,
        expected: Address,
        artifact: &str,
        bundle: &Bundle,
        cancel: &Cancellation,
    ) -> Result<BundlePreview> {
        Ok(self.prepare_bundle(expected, artifact, bundle, cancel)?.0)
    }
    pub fn bundle_apply(
        &mut self,
        expected: Address,
        artifact: &str,
        apply: &BundleApply,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        bounded(&apply.author, 256)?;
        bounded(&apply.label, 1024)?;
        let (preview, next) = self.prepare_bundle(expected, artifact, &apply.bundle, cancel)?;
        if preview.sha256 != apply.preview_sha256 {
            return Err(Error::new(
                "patch_preview_changed",
                "bundle preview differs from reviewed target/revision/state",
            ));
        }
        if preview.previous_state_sha256 == preview.next_state_sha256 {
            return Err(Error::new(
                "patch_no_changes",
                "bundle has no active differences",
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
                "bundle_stale",
                "target state changed before bundle commit",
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
            changed_bytes: next
                .spans
                .iter()
                .map(|s| s.original.len() / 2)
                .sum::<usize>()
                + next.appended.len() / 2,
            invalidated,
            state_sha256: preview.next_state_sha256,
            view_sha256: apply.bundle.view_sha256.clone(),
            undo_of: None,
        })
    }
    pub fn export_bytes(
        &self,
        expected: Address,
        artifact: &str,
        kind: ExportKind,
        cancel: &Cancellation,
    ) -> Result<(ExportPreview, Vec<u8>)> {
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before export",
            ));
        }
        let info = snapshot.info()?;
        let source = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "export artifact absent"))?;
        let state = load(&snapshot.transaction, artifact)?;
        let (binary, bundle_sha256, bytes) = match kind {
            ExportKind::Binary => {
                let original =
                    debug::original_inspection(&snapshot.transaction, artifact, expected)?;
                let current = debug::inspection(&snapshot.transaction, artifact, expected)?;
                let (report, bytes) = lithosphere_engine::export::prepare(
                    original.image(),
                    current.image(),
                    source.raw.as_ref().map(RawInput::engine),
                    source.load_options.clone().unwrap_or_default(),
                    &|| cancel.is_cancelled(),
                )?;
                (Some(report), None, bytes)
            }
            ExportKind::Bundle => {
                let bundle =
                    bundle_from_connection(&snapshot.transaction, source, expected, cancel)?;
                (
                    None,
                    Some(bundle.sha256.clone()),
                    encode(&bundle)?.into_bytes(),
                )
            }
        };
        let mut preview = ExportPreview {
            project_id: info.identity,
            revision: expected,
            artifact: artifact.into(),
            kind,
            source_sha256: source.sha256.clone(),
            configuration_sha256: configuration(source)?,
            state_sha256: identity(&state)?,
            result_sha256: digest(&bytes),
            size: bytes.len() as u64,
            binary,
            bundle_sha256,
            sha256: String::new(),
        };
        preview.sha256 = digest(encode(&preview)?.as_bytes());
        cancel.check()?;
        Ok((preview, bytes))
    }
    pub fn export_preview(
        &self,
        expected: Address,
        artifact: &str,
        kind: ExportKind,
        cancel: &Cancellation,
    ) -> Result<ExportPreview> {
        Ok(self.export_bytes(expected, artifact, kind, cancel)?.0)
    }
    pub fn export_chunk(
        &self,
        expected: Address,
        artifact: &str,
        options: &ExportOptions,
        cancel: &Cancellation,
    ) -> Result<ExportChunk> {
        if options.length == 0 || options.length > 65536 {
            return Err(Error::new(
                "export_limit",
                "export chunks require1..65536bytes",
            ));
        }
        let (preview, bytes) = self.export_bytes(expected, artifact, options.kind, cancel)?;
        if preview.sha256 != options.preview_sha256 {
            return Err(Error::new(
                "patch_preview_changed",
                "export preview changed before reading output",
            ));
        }
        let start = usize::try_from(options.offset.0)
            .map_err(|_| Error::new("export_range", "export offset exceeds host"))?;
        if start >= bytes.len() {
            return Err(Error::new(
                "export_range",
                "export offset is outside output",
            ));
        }
        let end = start.saturating_add(options.length).min(bytes.len());
        Ok(ExportChunk {
            preview_sha256: preview.sha256,
            result_sha256: preview.result_sha256,
            offset: options.offset,
            hex: lithosphere_engine::hex(&bytes[start..end]),
            size: bytes.len() as u64,
            next_offset: (end < bytes.len()).then_some(Address(end as u64)),
        })
    }
}

pub fn write_new_output(path: &std::path::Path, bytes: &[u8], executable: bool) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Error::new("export_file", e.to_string()))?
        .as_nanos();
    let temporary = parent.join(format!(
        ".lithosphere-export-{}-{nonce}",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if executable { 0o700 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut file = options
        .open(&temporary)
        .map_err(|e| Error::new("export_file", e.to_string()))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::hard_link(&temporary, path)?;
        Ok(())
    })();
    drop(file);
    let cleanup = std::fs::remove_file(&temporary);
    result.map_err(|e| {
        Error::new(
            "export_file",
            format!("new output could not be committed; existing paths are never overwritten: {e}"),
        )
    })?;
    cleanup.map_err(|e| {
        Error::new(
            "export_cleanup",
            format!("output written, but temporary hard link cleanup failed: {e}"),
        )
    })?;
    Ok(())
}
