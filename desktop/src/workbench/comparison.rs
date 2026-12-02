//! Native review client for the shared version comparison and fact transactions.
mod render;
use super::*;
use lithosphere_app::{
    project::{Commit, Project, ProjectInfo},
    recognition::{
        BlockReview, CompareRequest, ComparisonResult, TransferApply, TransferField,
        TransferMapping, TransferPreview, TransferRequest,
    },
    review::Cancellation,
};
use std::io::Read;

pub(super) struct State {
    info: Option<Arc<ProjectInfo>>,
    target: Option<String>,
    request: Option<CompareRequest>,
    manifest: Option<PathBuf>,
    result: Option<Arc<ComparisonResult>>,
    target_function: usize,
    source_function: Option<usize>,
    explicit_pair: bool,
    fields: Vec<TransferField>,
    pair: Option<Arc<Pair>>,
    preview: Option<Arc<TransferPreview>>,
    last_commit: Option<Address>,
    notice: Option<String>,
    pub(super) reload_document: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            info: None,
            target: None,
            request: None,
            manifest: None,
            result: None,
            target_function: 0,
            source_function: None,
            explicit_pair: false,
            fields: vec![TransferField::Name, TransferField::Comment],
            pair: None,
            preview: None,
            last_commit: None,
            notice: None,
            reload_document: false,
        }
    }
}
struct Pair {
    blocks: BlockReview,
    source: Arc<Vec<String>>,
    target: Arc<Vec<String>>,
}
#[derive(Clone)]
struct Stamp {
    path: PathBuf,
    identity: String,
    revision: Address,
}
impl Stamp {
    fn open(&self) -> Result<Project> {
        let p = Project::open(&self.path)?;
        let info = p.info()?;
        if info.identity != self.identity {
            return Err(Error::new(
                "project_replaced",
                "comparison project was replaced; reopen it",
            ));
        }
        if info.revision != self.revision {
            return Err(Error::new(
                "revision_conflict",
                "project changed; reload the comparison snapshot",
            ));
        }
        Ok(p)
    }
}
enum Job {
    Open,
    Load(PathBuf),
    Compare {
        target: String,
        request: CompareRequest,
    },
    Pair {
        result: Arc<ComparisonResult>,
        source: usize,
        target: usize,
    },
    Preview {
        target: String,
        request: TransferRequest,
    },
    Apply {
        target: String,
        apply: TransferApply,
    },
    Undo {
        target: String,
        revision: Address,
    },
}
enum Reply {
    Open(ProjectInfo),
    Load(CompareRequest, PathBuf),
    Compare(ComparisonResult),
    Pair(Pair),
    Preview(Box<TransferPreview>),
    Committed {
        info: ProjectInfo,
        commit: Commit,
        undo: bool,
    },
}
fn lines(
    project: &Project,
    artifact: &str,
    revision: Address,
    blocks: &[lithosphere_engine::recognition::comparison::Block],
    cancel: &Cancellation,
) -> Result<Arc<Vec<String>>> {
    let service = project.inspection_at(artifact, revision)?;
    let mut rows = vec![];
    for block in blocks {
        rows.push(format!(
            "Block {} · {}:{} · successors {:?}",
            block.id, block.at.space, block.at.address, block.successors
        ));
        for (at, bytes) in &block.instructions {
            cancel.check()?;
            let decoded = service.disassemble(Some(at.clone()), None, bytes.len() / 2, 1)?;
            let instruction = decoded
                .first()
                .ok_or_else(|| Error::new("comparison_decode", "missing original instruction"))?;
            if instruction.bytes != *bytes {
                return Err(Error::new(
                    "comparison_bytes",
                    "decoded instruction differs from comparison evidence",
                ));
            }
            rows.push(format!(
                "{}  {:<24} {}",
                at.address, bytes, instruction.text
            ));
        }
        rows.push(String::new());
    }
    Ok(Arc::new(rows))
}
fn perform(job: Job, stamp: &Stamp, cancel: &Cancellation) -> Result<Reply> {
    cancel.check()?;
    let mut p = stamp.open()?;
    let mutation = matches!(job, Job::Apply { .. } | Job::Undo { .. });
    let reply = match job {
        Job::Open => Reply::Open(p.info()?),
        Job::Load(path) => {
            let file = std::fs::File::open(&path)
                .map_err(|e| Error::new("comparison_file", e.to_string()))?;
            if !file
                .metadata()
                .map_err(|e| Error::new("comparison_file", e.to_string()))?
                .is_file()
            {
                return Err(Error::new(
                    "comparison_file",
                    "comparison manifest must be a regular file",
                ));
            }
            let mut bytes = vec![];
            file.take(2 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| Error::new("comparison_file", e.to_string()))?;
            if bytes.len() > 2 * 1024 * 1024 {
                return Err(Error::new(
                    "comparison_limit",
                    "comparison manifest exceeds2MiB",
                ));
            }
            Reply::Load(
                serde_json::from_slice(&bytes)
                    .map_err(|e| Error::new("comparison_manifest", e.to_string()))?,
                path,
            )
        }
        Job::Compare { target, request } => {
            Reply::Compare(p.recognition_compare(stamp.revision, &target, &request, cancel)?)
        }
        Job::Pair {
            result,
            source,
            target,
        } => {
            let blocks = result.block_review(source, target, cancel)?;
            Reply::Pair(Pair {
                source: lines(
                    &p,
                    &result.source_artifact,
                    stamp.revision,
                    &blocks.report.source,
                    cancel,
                )?,
                target: lines(
                    &p,
                    &result.target_artifact,
                    stamp.revision,
                    &blocks.report.target,
                    cancel,
                )?,
                blocks,
            })
        }
        Job::Preview { target, request } => Reply::Preview(Box::new(
            p.recognition_transfer_preview(stamp.revision, &target, &request, cancel)?,
        )),
        Job::Apply { target, apply } => {
            let commit = p.recognition_transfer_apply(stamp.revision, &target, &apply, cancel)?;
            // A post-commit cancellation never hides a durable outcome.
            Reply::Committed {
                info: p.info()?,
                commit,
                undo: false,
            }
        }
        Job::Undo { target, revision } => {
            cancel.check()?;
            let commit = p.undo_artifact(stamp.revision, revision, "native analyst", &target)?;
            Reply::Committed {
                info: p.info()?,
                commit,
                undo: true,
            }
        }
    };
    if !mutation {
        cancel.check()?;
        stamp.open()?;
    }
    Ok(reply)
}
impl Workbench {
    pub(super) fn comparison_open(&mut self, cx: &mut Context<Self>) {
        if self.comparison.info.is_none() {
            self.comparison_job(Job::Open, cx);
        }
    }
    fn comparison_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(path) = self.path.clone() else {
            return;
        };
        let Some(context) = self.project.as_ref() else {
            self.error = Some("Open a durable project before comparing versions".into());
            cx.notify();
            return;
        };
        let stamp = Stamp {
            path,
            identity: context.identity.clone(),
            revision: self
                .comparison
                .info
                .as_ref()
                .map_or(context.revision, |i| i.revision),
        };
        self.data.mutating = matches!(job, Job::Apply { .. } | Job::Undo { .. });
        let ticket = match self.gate.begin() {
            Ok(ticket) => ticket,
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
            .ok_or_else(|| Error::new("worker_start", "comparison worker unavailable"))
            .and_then(|worker| {
                worker.submit(ticket.clone(), move |cancel| {
                    let result = perform(job, &stamp, cancel);
                    let _ = send.send_blocking(result);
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
            let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","comparison worker did not return a result")));
            let _=this.update(cx,|this,cx|{
                if !this.gate.finish(&ticket,result.is_ok()){return;}
                this.data.mutating=false;
                match result {
                    Ok(Reply::Open(info))=>{this.comparison.target=Some(this.project.as_ref().map_or_else(||info.artifacts.first().map_or(String::new(),|a|a.id.clone()),|p|p.artifact.clone()));this.comparison.info=Some(Arc::new(info));},
                    Ok(Reply::Load(request,path))=>{this.comparison.request=Some(request);this.comparison.manifest=Some(path);this.comparison.result=None;this.comparison.pair=None;this.comparison.preview=None;},
                    Ok(Reply::Compare(result))=>{this.event("comparison_finished",json!({"comparison_sha256":result.report.sha256,"source_artifact":result.source_artifact,"target_artifact":result.target_artifact,"source_revision":result.source_revision,"target_revision":result.target_revision,"matches":result.report.matches,"unmatched_source":result.report.unmatched_source,"unmatched_target":result.report.unmatched_target}));this.comparison.result=Some(Arc::new(result));this.comparison_select_target(0,cx);},
                    Ok(Reply::Pair(pair))=>{this.event("comparison_pair",json!({"blocks":pair.blocks}));this.comparison.pair=Some(Arc::new(pair));},
                    Ok(Reply::Preview(preview))=>{this.event("comparison_transfer_preview",json!(preview));this.comparison.preview=Some(Arc::from(preview));},
                    Ok(Reply::Committed {info,commit,undo})=>{
                        this.event("comparison_transfer_committed",json!({"undo":undo,"revision":commit.revision,"changed":commit.changed,"facts":info.facts}));
                        if let Some(context)=this.project.as_mut(){context.revision=commit.revision;}
                        this.comparison.info=Some(Arc::new(info));this.comparison.preview=None;
                        this.comparison.last_commit=(!undo).then_some(commit.revision);
                        this.comparison.notice=Some(format!("{} · revision {}",if undo{"Restored target annotations"}else{"Transferred selected annotations"},commit.revision));
                        this.comparison.reload_document=true;this.review=None;
                    },
                    Err(e)=>{this.event("comparison_error",json!({"code":e.code,"message":e.message}));this.error=Some(e.to_string());},
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    fn comparison_choose(&mut self, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open comparison manifest".into()),
        });
        cx.spawn(async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update(cx, |this, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        this.comparison_job(Job::Load(path.clone()), cx);
                    }
                }
                Ok(Err(e)) => {
                    this.error = Some(e.to_string());
                    cx.notify();
                }
                _ => (),
            });
        })
        .detach();
    }
    fn comparison_run(&mut self, cx: &mut Context<Self>) {
        if let (Some(target), Some(request)) = (
            self.comparison.target.clone(),
            self.comparison.request.clone(),
        ) {
            self.comparison.preview = None;
            self.comparison.result = None;
            self.comparison.pair = None;
            self.comparison_job(Job::Compare { target, request }, cx);
        }
    }
    fn comparison_select_target(&mut self, target: usize, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(result) = self.comparison.result.clone() else {
            return;
        };
        let Some(matched) = result.report.matches.iter().find(|m| m.target == target) else {
            return;
        };
        let source = matched
            .source_anchor
            .or_else(|| matched.candidates.first().map(|c| c.source));
        self.comparison.target_function = target;
        self.comparison.source_function = source;
        self.comparison.explicit_pair = false;
        self.comparison.preview = None;
        self.comparison.pair = None;
        if let Some(source) = source {
            self.comparison_job(
                Job::Pair {
                    result,
                    source,
                    target,
                },
                cx,
            );
        }
        cx.notify();
    }
    fn comparison_select_source(&mut self, source: usize, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(result) = self.comparison.result.clone() else {
            return;
        };
        self.comparison.source_function = Some(source);
        self.comparison.explicit_pair = true;
        self.comparison.preview = None;
        self.comparison.pair = None;
        self.comparison_job(
            Job::Pair {
                result,
                source,
                target: self.comparison.target_function,
            },
            cx,
        );
    }
    fn comparison_transfer_request(&self) -> Option<TransferRequest> {
        let state = &self.comparison;
        let result = state.result.as_ref()?;
        Some(TransferRequest {
            comparison: state.request.clone()?,
            comparison_sha256: result.report.sha256.clone(),
            target: state.target_function,
            mapping: if state.explicit_pair {
                TransferMapping::Reviewed {
                    source: state.source_function?,
                }
            } else {
                TransferMapping::UniqueAnchor
            },
            fields: state.fields.clone(),
        })
    }
    fn comparison_preview(&mut self, cx: &mut Context<Self>) {
        if let (Some(request), Some(target)) = (
            self.comparison_transfer_request(),
            self.comparison.target.clone(),
        ) {
            self.comparison.preview = None;
            self.comparison_job(Job::Preview { target, request }, cx);
        }
    }
    fn comparison_apply(&mut self, overwrite_conflicts: bool, cx: &mut Context<Self>) {
        if let (Some(request), Some(target), Some(preview)) = (
            self.comparison_transfer_request(),
            self.comparison.target.clone(),
            self.comparison.preview.as_ref(),
        ) {
            let apply = TransferApply {
                request,
                preview_sha256: preview.sha256.clone(),
                overwrite_conflicts,
                author: "native analyst".into(),
            };
            self.comparison_job(Job::Apply { target, apply }, cx);
        }
    }
}
