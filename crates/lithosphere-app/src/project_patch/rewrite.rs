use super::*;
#[derive(Debug, Serialize)]
pub struct RewritePreview {
    pub schema_version: u32,
    pub project_id: String,
    pub revision: Address,
    pub artifact: String,
    pub source_sha256: String,
    pub configuration_sha256: String,
    pub previous_state_sha256: String,
    pub next_state_sha256: String,
    pub rewrite: lithosphere_engine::rewrite::Report,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RewriteApply {
    pub request: lithosphere_engine::rewrite::Request,
    pub preview_sha256: String,
    pub author: String,
    pub label: String,
}
impl Project {
    fn prepare_rewrite(
        &self,
        expected: Address,
        artifact: &str,
        request: &lithosphere_engine::rewrite::Request,
        cancel: &Cancellation,
    ) -> Result<(RewritePreview, State)> {
        cancel.check()?;
        let snapshot = self.snapshot()?;
        if snapshot.revision != expected {
            return Err(Error::new(
                "revision_conflict",
                "project changed before format rewrite preparation",
            ));
        }
        let info = snapshot.info()?;
        let source = info
            .artifacts
            .iter()
            .find(|a| a.id == artifact)
            .ok_or_else(|| Error::new("artifact_missing", "rewrite artifact absent"))?;
        if source.raw.is_some()
            || source.load_options.clone().unwrap_or_default() != LoadOptions::default()
        {
            return Err(Error::new(
                "unsupported_rewrite",
                "append rewrite requires the original native thin-container mapping/configuration",
            ));
        }
        let service = debug::inspection(&snapshot.transaction, artifact, expected)?;
        let original = debug::original_inspection(&snapshot.transaction, artifact, expected)?;
        let previous = load(&snapshot.transaction, artifact)?;
        let (rewrite, candidate) =
            lithosphere_engine::rewrite::append(service.image(), request, &|| {
                cancel.is_cancelled()
            })?;
        let next = compose(original.image(), &candidate, cancel)?;
        if let Some(pdb) = service.pdb() {
            let blob: Vec<u8> = snapshot
                .transaction
                .query_row(
                    "SELECT bytes FROM debug_sources WHERE sha256=?1",
                    [&pdb.identity.pdb_sha256],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            Inspection::from_image(Image::from_bytes(candidate, None, Limits::default())?)
                .with_patch_identity(source.sha256.clone(), None)
                .with_pdb(&blob, cancel)
                .map_err(|e| {
                    Error::new(
                        "unsupported_rewrite",
                        format!("rewrite breaks original debug linkage: {e}"),
                    )
                })?;
        }
        cancel.check()?;
        let mut preview = RewritePreview {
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
            rewrite,
            sha256: String::new(),
        };
        preview.sha256 = digest(encode(&preview)?.as_bytes());
        Ok((preview, next))
    }
    pub fn rewrite_preview(
        &self,
        expected: Address,
        artifact: &str,
        request: &lithosphere_engine::rewrite::Request,
        cancel: &Cancellation,
    ) -> Result<RewritePreview> {
        Ok(self.prepare_rewrite(expected, artifact, request, cancel)?.0)
    }
    pub fn rewrite_apply(
        &mut self,
        expected: Address,
        artifact: &str,
        apply: &RewriteApply,
        cancel: &Cancellation,
    ) -> Result<Commit> {
        bounded(&apply.author, 256)?;
        bounded(&apply.label, 1024)?;
        let (preview, next) = self.prepare_rewrite(expected, artifact, &apply.request, cancel)?;
        if preview.sha256 != apply.preview_sha256 {
            return Err(Error::new(
                "patch_preview_changed",
                "reviewed format rewrite differs from current project/input/configuration",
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
                "patch state changed before rewrite commit",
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
            changed_bytes: preview
                .rewrite
                .header_changes
                .iter()
                .map(|c| c.before.len() / 2)
                .sum::<usize>()
                + preview.rewrite.appended_bytes,
            invalidated,
            state_sha256: preview.next_state_sha256,
            view_sha256: preview.rewrite.result_sha256,
            undo_of: None,
        })
    }
}
