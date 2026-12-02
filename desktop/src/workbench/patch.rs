//! Native branch review is a client of the revisioned patch/export operations.
mod render;
use super::*;
use lithosphere_app::{
    project::{Project, patches},
    review::Cancellation,
};
use lithosphere_engine::{InstructionView, assembly};
#[derive(Default)]
pub(super) struct State {
    current: Option<Arc<Current>>,
    preview: Option<Arc<Preview>>,
    export: Option<Arc<patches::ExportPreview>>,
    notice: Option<String>,
    pub(super) reload_document: bool,
}
struct Current {
    status: patches::Status,
    architecture: String,
    instruction: Option<InstructionView>,
    replacement: Option<String>,
    unsupported: Option<String>,
    undo: Option<Address>,
}
struct Preview {
    assembled: patches::Assembled,
    after: InstructionView,
}
#[derive(Clone)]
struct Stamp {
    path: PathBuf,
    identity: String,
    artifact: String,
    revision: Address,
    at: Location,
}
impl Stamp {
    fn open(&self) -> Result<Project> {
        let p = Project::open(&self.path)?;
        let info = p.info()?;
        if info.identity != self.identity {
            return Err(Error::new(
                "project_replaced",
                "project was replaced; reopen it",
            ));
        }
        if info.revision != self.revision {
            return Err(Error::new(
                "revision_conflict",
                "project changed; reopen it before patching",
            ));
        }
        if !info.artifacts.iter().any(|a| a.id == self.artifact) {
            return Err(Error::new(
                "artifact_scope",
                "selected artifact no longer exists",
            ));
        }
        Ok(p)
    }
}
enum Job {
    Open,
    Review,
    Apply(Arc<Preview>),
    Undo(Address),
    Export,
    Save { path: PathBuf, sha256: String },
}
enum Reply {
    Open(Current),
    Review(Preview),
    Export(patches::ExportPreview),
    Committed {
        commit: patches::Commit,
        undo: bool,
        refresh: Result<Current>,
    },
    Saved {
        path: PathBuf,
        preview: patches::ExportPreview,
    },
}
fn reverse(instruction: &InstructionView, architecture: &str) -> Result<String> {
    if !instruction.valid
        || instruction.flow_control != "ConditionalBranch"
        || instruction.location.space != "virtual"
    {
        return Err(Error::new(
            "patch_branch",
            "Select a supported conditional branch in Assembly or Hex",
        ));
    }
    let target = instruction
        .encoded_target
        .as_ref()
        .ok_or_else(|| Error::new("patch_branch", "branch has no resolved encoded target"))?;
    let bytes = lithosphere_engine::patch::bytes(&instruction.bytes)?;
    if architecture == "x86_64" {
        let (condition, width) = match bytes.as_slice() {
            [op, _] if (0x70..=0x7f).contains(op) => (*op & 15, "short"),
            [0x0f, op, _, _, _, _] if (0x80..=0x8f).contains(op) => (*op & 15, "near"),
            _ => {
                return Err(Error::new(
                    "patch_branch",
                    "Native reverse supports ordinary short/near x64 conditions; use the CLI for prefixed or loop branches",
                ));
            }
        };
        let names = [
            "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl",
            "jge", "jle", "jg",
        ];
        return Ok(format!(
            "{} {width} {}",
            names[(condition ^ 1) as usize],
            target.address
        ));
    }
    if architecture == "aarch64" && bytes.len() == 4 {
        let word = u32::from_le_bytes(bytes.try_into().unwrap());
        if word & 0xff000010 == 0x54000000 && word & 15 < 14 {
            let names = [
                "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
            ];
            return Ok(format!(
                "b.{} {}",
                names[((word & 15) ^ 1) as usize],
                target.address
            ));
        }
        let register = word & 31;
        let reg = |wide: bool| {
            if register == 31 {
                if wide { "xzr".into() } else { "wzr".into() }
            } else {
                format!("{}{register}", if wide { "x" } else { "w" })
            }
        };
        if word & 0x7e000000 == 0x34000000 {
            return Ok(format!(
                "{} {}, {}",
                if word & (1 << 24) == 0 { "cbnz" } else { "cbz" },
                reg(word >> 31 != 0),
                target.address
            ));
        }
        if word & 0x7e000000 == 0x36000000 {
            let bit = ((word >> 31) << 5) | ((word >> 19) & 31);
            return Ok(format!(
                "{} {}, #{bit}, {}",
                if word & (1 << 24) == 0 { "tbnz" } else { "tbz" },
                reg(bit >= 32),
                target.address
            ));
        }
    }
    Err(Error::new(
        "patch_branch",
        "This branch condition is outside native reverse support; inspect it through the CLI",
    ))
}
fn current(p: &Project, stamp: &Stamp, cancel: &Cancellation) -> Result<Current> {
    let status = p.patch_status(stamp.revision, &stamp.artifact, cancel)?;
    let service = p.inspection_at(&stamp.artifact, stamp.revision)?;
    let instruction = lithosphere_engine::decode(service.image(), &stamp.at, 16, 1)?
        .into_iter()
        .next();
    let candidate = instruction
        .as_ref()
        .map(|i| reverse(i, &service.image().info.architecture));
    let (replacement, unsupported) = match candidate {
        Some(Ok(s)) => (Some(s), None),
        Some(Err(e)) => (None, Some(e.message)),
        None => (
            None,
            Some("No decoded instruction at this selection".into()),
        ),
    };
    let history = p.patch_history(stamp.revision, &stamp.artifact, 0, 200)?;
    let undone = history
        .iter()
        .filter_map(|h| h.undo_of)
        .collect::<std::collections::BTreeSet<_>>();
    let undo = history
        .iter()
        .find(|h| {
            h.undo_of.is_none()
                && !undone.contains(&h.revision)
                && h.state_sha256 == status.state_sha256
        })
        .map(|h| h.revision);
    cancel.check()?;
    Ok(Current {
        status,
        architecture: service.image().info.architecture.clone(),
        instruction,
        replacement,
        unsupported,
        undo,
    })
}
fn perform(job: Job, stamp: &Stamp, cancel: &Cancellation) -> Result<Reply> {
    cancel.check()?;
    let mut p = stamp.open()?;
    match job {
        Job::Open => Ok(Reply::Open(current(&p, stamp, cancel)?)),
        Job::Review => {
            let loaded = current(&p, stamp, cancel)?;
            let old = loaded
                .instruction
                .ok_or_else(|| Error::new("patch_branch", "No selected instruction"))?;
            let source = loaded.replacement.ok_or_else(|| {
                Error::new(
                    "patch_branch",
                    loaded
                        .unsupported
                        .unwrap_or_else(|| "Unsupported condition".into()),
                )
            })?;
            let assembled = p.patch_assemble(
                stamp.revision,
                &stamp.artifact,
                &assembly::Request {
                    at: stamp.at.clone(),
                    source,
                    pad_to: None,
                },
                cancel,
            )?;
            let bytes = lithosphere_engine::patch::bytes(&assembled.assembly.bytes)?;
            if bytes.len() != old.length || assembled.original_bytes != old.bytes {
                return Err(Error::new(
                    "patch_width",
                    "reversed condition must preserve the exact selected instruction width/bytes",
                ));
            }
            let image = lithosphere_engine::Image::from_bytes(
                bytes,
                Some(lithosphere_engine::RawConfig {
                    architecture: loaded.architecture,
                    base: stamp.at.address,
                    virtual_size: None,
                    mappings: None,
                }),
                lithosphere_engine::Limits::default(),
            )?;
            let after = lithosphere_engine::decode(&image, &stamp.at, old.length, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| Error::new("patch_decode", "replacement did not decode"))?;
            if !after.valid
                || after.length != old.length
                || after.encoded_target != old.encoded_target
                || after.flow_control != old.flow_control
            {
                return Err(Error::new(
                    "patch_target",
                    "replacement changed the branch boundary or target",
                ));
            }
            if assembled.patch_preview.is_none() {
                return Err(Error::new(
                    "patch_no_changes",
                    "condition produced no byte difference",
                ));
            }
            Ok(Reply::Review(Preview { assembled, after }))
        }
        Job::Apply(preview) => {
            let reviewed =
                preview.assembled.patch_preview.as_ref().ok_or_else(|| {
                    Error::new("patch_preview_missing", "Review the change first")
                })?;
            if preview.assembled.assembly.at != stamp.at
                || reviewed.project_id != stamp.identity
                || reviewed.artifact != stamp.artifact
                || reviewed.revision != stamp.revision
            {
                return Err(Error::new(
                    "patch_preview_changed",
                    "selection or project scope changed; review the branch again",
                ));
            }
            let request = patches::Request {
                edits: reviewed
                    .bytes
                    .changes
                    .iter()
                    .map(|c| lithosphere_engine::patch::Edit {
                        at: c.requested_at.clone(),
                        before: c.before.clone(),
                        after: c.after.clone(),
                    })
                    .collect(),
            };
            let commit = p.patch_apply(
                stamp.revision,
                &stamp.artifact,
                &patches::Apply {
                    request,
                    preview_sha256: reviewed.sha256.clone(),
                    author: "native analyst".into(),
                    label: "Reverse branch condition".into(),
                },
                cancel,
            )?;
            let next = Stamp {
                revision: commit.revision,
                ..stamp.clone()
            };
            Ok(Reply::Committed {
                commit,
                undo: false,
                refresh: current(&p, &next, &Cancellation::default()),
            })
        }
        Job::Undo(batch) => {
            let commit = p.patch_undo(
                stamp.revision,
                &stamp.artifact,
                batch,
                "native analyst",
                cancel,
            )?;
            let next = Stamp {
                revision: commit.revision,
                ..stamp.clone()
            };
            Ok(Reply::Committed {
                commit,
                undo: true,
                refresh: current(&p, &next, &Cancellation::default()),
            })
        }
        Job::Export => Ok(Reply::Export(p.export_preview(
            stamp.revision,
            &stamp.artifact,
            patches::ExportKind::Binary,
            cancel,
        )?)),
        Job::Save { path, sha256 } => {
            let (preview, bytes) = p.export_bytes(
                stamp.revision,
                &stamp.artifact,
                patches::ExportKind::Binary,
                cancel,
            )?;
            if preview.sha256 != sha256 {
                return Err(Error::new(
                    "patch_preview_changed",
                    "export changed; review it again",
                ));
            }
            cancel.check()?;
            patches::write_new_output(&path, &bytes, false)?;
            Ok(Reply::Saved { path, preview })
        }
    }
}
impl Workbench {
    pub(super) fn patch_open(&mut self, cx: &mut Context<Self>) {
        self.patch.current = None;
        self.patch.preview = None;
        self.patch.export = None;
        self.patch_job(Job::Open, cx);
    }
    fn patch_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let (Some(path), Some(context), Some(selection)) = (
            self.path.clone(),
            self.project.as_ref(),
            self.navigation.current(),
        ) else {
            self.error =
                Some("Open a durable project and select an instruction before patching".into());
            cx.notify();
            return;
        };
        let stamp = Stamp {
            path,
            identity: context.identity.clone(),
            artifact: context.artifact.clone(),
            revision: context.revision,
            at: selection.location.clone(),
        };
        self.data.mutating = matches!(job, Job::Apply(_) | Job::Undo(_) | Job::Save { .. });
        let ticket = match self.gate.begin() {
            Ok(t) => t,
            Err(e) => {
                self.data.mutating = false;
                self.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        self.error = None;
        let (send, receive) = async_channel::bounded(1);
        let submitted = self
            .worker
            .as_ref()
            .ok_or_else(|| Error::new("worker_start", "patch worker unavailable"))
            .and_then(|w| {
                w.submit(ticket.clone(), move |cancel| {
                    let reply = perform(job, &stamp, cancel);
                    let _ = send.send_blocking(reply);
                })
            });
        if let Err(e) = submitted {
            self.data.mutating = false;
            self.gate.finish(&ticket, false);
            self.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.task=Some(cx.spawn(async move|this,cx|{
            let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","patch worker returned no result")));
            let _=this.update(cx,|this,cx|{
                if !this.gate.finish(&ticket,result.is_ok()){return;}
                this.data.mutating=false;
                match result{
                    Ok(Reply::Open(current))=>{this.patch_record(&current);this.patch.current=Some(Arc::new(current));},
                    Ok(Reply::Review(preview))=>{this.event("patch_preview",json!({"preview":preview.assembled.patch_preview,"replacement":preview.after}));this.patch.preview=Some(Arc::new(preview));this.patch.export=None;},
                    Ok(Reply::Export(preview))=>{this.event("patch_export_preview",json!(preview));this.patch.export=Some(Arc::new(preview));},
                    Ok(Reply::Committed{commit,undo,refresh})=>{
                        this.event("patch_committed",json!({"undo":undo,"commit":commit}));
                        if let Some(context)=this.project.as_mut(){context.revision=commit.revision;}
                        this.patch.preview=None;this.patch.export=None;this.patch.reload_document=true;this.review=None;
                        this.patch.notice=Some(format!("{} · revision {}",if undo{"Restored patch"}else{"Patch applied"},commit.revision));
                        match refresh{Ok(current)=>{this.patch_record(&current);this.patch.current=Some(Arc::new(current));},Err(e)=>{this.patch.current=None;this.error=Some(format!("Patch committed at revision {}; refresh failed: {e}. Reopen the project.",commit.revision));}}
                    },
                    Ok(Reply::Saved{path,preview})=>{this.event("patch_export_saved",json!({"path":path,"sha256":preview.result_sha256,"size":preview.size,"revision":preview.revision}));this.patch.notice=Some(format!("Exported {}",path.file_name().unwrap_or_default().to_string_lossy()));},
                    Err(e)=>{this.event("patch_error",json!({"code":e.code,"message":e.message}));this.error=Some(e.to_string());},
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    fn patch_record(&self, current: &Current) {
        self.event("patch_snapshot",json!({"revision":current.status.revision,"artifact":current.status.artifact,"source_sha256":current.status.source_sha256,"view_sha256":current.status.view_sha256,"state_sha256":current.status.state_sha256,"spans":current.status.spans.len(),"appended_bytes":current.status.appended_bytes,"instruction":current.instruction,"undo":current.undo}));
    }
    fn patch_choose_export(&mut self, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(export) = self.patch.export.clone() else {
            return;
        };
        let directory = self
            .path
            .as_ref()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| std::path::Path::new("."));
        let receiver = cx.prompt_for_new_path(directory, Some("patched.bin"));
        cx.spawn(async move |this, cx| {
            let result = receiver.await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(Ok(Some(path))) => this.patch_job(
                    Job::Save {
                        path,
                        sha256: export.sha256.clone(),
                    },
                    cx,
                ),
                Ok(Err(e)) => {
                    this.error = Some(e.to_string());
                    cx.notify();
                }
                _ => {}
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::reverse;
    use lithosphere_engine::{Address, Location, assembly};
    #[test]
    fn reverse_assembles_exact_width_and_preserves_independently_decoded_targets() {
        for (architecture, before, expected) in [
            ("x86_64", "7406", "7506"),
            ("x86_64", "0f8404000000", "0f8504000000"),
            ("aarch64", "60000054", "61000054"),
            ("aarch64", "80000034", "80000035"),
            ("aarch64", "80001836", "80001837"),
        ] {
            let at = Location {
                space: "virtual".into(),
                address: Address(0x1000),
            };
            let image = lithosphere_engine::Image::from_bytes(
                lithosphere_engine::patch::bytes(before).unwrap(),
                Some(lithosphere_engine::RawConfig {
                    architecture: architecture.into(),
                    base: at.address,
                    virtual_size: None,
                    mappings: None,
                }),
                lithosphere_engine::Limits::default(),
            )
            .unwrap();
            let old = lithosphere_engine::decode(&image, &at, before.len() / 2, 1)
                .unwrap()
                .remove(0);
            let source = reverse(&old, architecture).unwrap();
            let result = assembly::assemble(
                architecture,
                &assembly::Request {
                    at,
                    source,
                    pad_to: None,
                },
                &|| false,
            )
            .unwrap();
            assert_eq!(result.bytes, expected, "{architecture} {before}");
        }
    }
}
