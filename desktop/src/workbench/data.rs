//! One byte selection shared by all native data tasks. Computation stays on the
//! existing serial worker; the view never becomes an analysis authority.
mod render;
use super::*;
use lithosphere_app::{
    bookmarks::Bookmark,
    project::{Commit, Edit, Project, ProjectInfo},
    review::Cancellation,
};
use lithosphere_engine::data::{
    self as core, Endian, Range,
    search::{Encoding, NumberType, Query},
};
use std::io::Read;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Inspect,
    Structure,
    Map,
    Search,
    Rules,
    Saved,
}
impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Inspect => "Inspect",
            Self::Structure => "Structure",
            Self::Map => "Map",
            Self::Search => "Search",
            Self::Rules => "Rules",
            Self::Saved => "Saved",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchKind {
    Text,
    Strings,
    Regex,
    Bytes,
    Instructions,
    Number,
}
impl SearchKind {
    fn label(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Strings => "Strings",
            Self::Regex => "Regex",
            Self::Bytes => "Bytes",
            Self::Instructions => "Instruction",
            Self::Number => "Number",
        }
    }
}
pub(super) struct State {
    mode: Mode,
    scope: Option<Range>,
    pub(super) selection: Option<Range>,
    selection_name: String,
    endian: Endian,
    pub(super) inspector_open: bool,
    pub(super) mutating: bool,
    scope_edit: bool,
    save_edit: bool,
    start: Entity<InputState>,
    length: Entity<InputState>,
    pub(super) query: Entity<InputState>,
    minimum: Entity<InputState>,
    maximum: Entity<InputState>,
    label: Entity<InputState>,
    search_kind: SearchKind,
    encoding: Encoding,
    number: NumberType,
    alignment: u8,
    case_insensitive: bool,
    null_terminated: bool,
    bytes: Option<Arc<BytesView>>,
    maps: Arc<Vec<core::Mapping>>,
    stats: Option<Arc<core::Statistics>>,
    pattern: Option<Arc<core::pattern::Report>>,
    search: Option<Arc<core::search::Report>>,
    rules: Option<Arc<lithosphere_app::data_rules::Report>>,
    bookmarks: Arc<Vec<Bookmark>>,
    description_path: Option<PathBuf>,
    rules_path: Option<PathBuf>,
    history: Vec<Range>,
    history_at: usize,
    last_commit: Option<Address>,
    notice: Option<String>,
    pub(super) focus: FocusHandle,
}
impl State {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Workbench>) -> Self {
        Self {
            mode: Mode::Inspect,
            scope: None,
            selection: None,
            selection_name: String::new(),
            endian: Endian::Little,
            inspector_open: true,
            mutating: false,
            scope_edit: false,
            save_edit: false,
            start: cx.new(|cx| InputState::new(window, cx).default_value("0x0")),
            length: cx.new(|cx| InputState::new(window, cx).default_value("16")),
            query: cx.new(|cx| InputState::new(window, cx).placeholder("Text or pattern…")),
            minimum: cx.new(|cx| InputState::new(window, cx).default_value("4")),
            maximum: cx.new(|cx| InputState::new(window, cx).placeholder("Maximum")),
            label: cx.new(|cx| InputState::new(window, cx).placeholder("Range name")),
            search_kind: SearchKind::Text,
            encoding: Encoding::Utf8,
            number: NumberType::U32,
            alignment: 1,
            case_insensitive: false,
            null_terminated: false,
            bytes: None,
            maps: Arc::new(vec![]),
            stats: None,
            pattern: None,
            search: None,
            rules: None,
            bookmarks: Arc::new(vec![]),
            description_path: None,
            rules_path: None,
            history: vec![],
            history_at: 0,
            last_commit: None,
            notice: None,
            focus: cx.focus_handle(),
        }
    }
    pub(super) fn reset(&mut self) {
        self.scope = None;
        self.selection = None;
        self.bytes = None;
        self.maps = Arc::new(vec![]);
        self.stats = None;
        self.pattern = None;
        self.search = None;
        self.rules = None;
        self.bookmarks = Arc::new(vec![]);
        self.history.clear();
        self.history_at = 0;
        self.last_commit = None;
        self.notice = None;
        self.description_path = None;
        self.rules_path = None;
    }
    pub(super) fn can_back(&self) -> bool {
        self.history_at > 0
    }
    pub(super) fn can_forward(&self) -> bool {
        self.history_at + 1 < self.history.len()
    }
}
struct BytesView {
    start: Location,
    bytes: Vec<u8>,
    inspector: Option<core::Inspector>,
}
#[derive(Clone)]
struct Stamp {
    path: PathBuf,
    identity: String,
    artifact: String,
    revision: Address,
}
impl Stamp {
    fn open(&self, service: &Inspection, cancel: &Cancellation) -> Result<(Project, ProjectInfo)> {
        cancel.check()?;
        let project = Project::open(&self.path)?;
        let info = project.info()?;
        if info.identity != self.identity {
            return Err(Error::new(
                "project_replaced",
                "data project was replaced; reopen it",
            ));
        }
        if info.revision != self.revision {
            return Err(Error::new(
                "revision_conflict",
                "project changed; reopen to refresh the data snapshot",
            ));
        }
        if !info
            .artifacts
            .iter()
            .any(|a| a.id == self.artifact && a.sha256 == service.source_artifact_sha256())
        {
            return Err(Error::new(
                "artifact_scope",
                "data artifact differs from this project snapshot",
            ));
        }
        Ok((project, info))
    }
}
enum Job {
    Scope {
        scope: Range,
        selected: Range,
        endian: Endian,
    },
    Select {
        selected: Range,
        endian: Endian,
        viewport: Option<Location>,
    },
    Parse {
        scope: Range,
        path: PathBuf,
    },
    Search {
        scope: Range,
        query: Query,
    },
    Rules {
        scope: Range,
        path: PathBuf,
    },
    Bookmark {
        range: Range,
        label: String,
    },
    RemoveBookmark {
        at: Location,
    },
    Undo {
        revision: Address,
    },
}
enum Reply {
    Scope {
        bytes: BytesView,
        maps: Vec<core::Mapping>,
        stats: core::Statistics,
        bookmarks: Vec<Bookmark>,
    },
    Select(BytesView),
    Parse(core::pattern::Report),
    Search(core::search::Report),
    Rules(lithosphere_app::data_rules::Report),
    Committed {
        base: Address,
        commit: Commit,
        edits: Vec<Edit>,
        bookmarks: Vec<Bookmark>,
        undo: bool,
    },
}
fn file(path: &PathBuf) -> Result<Vec<u8>> {
    let input = std::fs::File::open(path).map_err(|e| Error::new("data_file", e.to_string()))?;
    let metadata = input
        .metadata()
        .map_err(|e| Error::new("data_file", e.to_string()))?;
    if !metadata.is_file() || metadata.len() > 65536 {
        return Err(Error::new(
            "data_limit",
            "description/rules must be a regular file of at most64KiB",
        ));
    }
    let mut bytes = Vec::new();
    input
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("data_file", e.to_string()))?;
    if bytes.len() > 65536 {
        return Err(Error::new(
            "data_limit",
            "description/rules grew beyond64KiB",
        ));
    }
    Ok(bytes)
}
fn inspect(
    service: &Inspection,
    selected: &Range,
    endian: Endian,
    viewport: Option<Location>,
    cancel: &Cancellation,
) -> Result<BytesView> {
    cancel.check()?;
    selected.end()?;
    if selected.length == 0 {
        return Ok(BytesView {
            start: selected.at.clone(),
            bytes: vec![],
            inspector: None,
        });
    }
    let inspector = service.data_inspect(
        &Range {
            at: selected.at.clone(),
            length: selected.length.min(16),
        },
        endian,
        cancel,
    )?;
    let target = viewport.unwrap_or_else(|| selected.at.clone());
    let (begin, end) = if target.space == "file" {
        (0, service.image().info.file_size)
    } else {
        let region = service
            .image()
            .regions
            .iter()
            .find(|r| {
                r.space == target.space
                    && r.start.0 <= target.address.0
                    && r.end().is_ok_and(|end| target.address.0 < end)
            })
            .ok_or_else(|| Error::new("unmapped_address", "selected data is not mapped"))?;
        (region.start.0, region.end()?)
    };
    if target.address.0 >= end {
        return Err(Error::new("file_range", "selected data exceeds bytes"));
    }
    let start = Location {
        space: target.space,
        address: Address((target.address.0 / 16 * 16).max(begin)),
    };
    let length = (end - start.address.0)
        .min(512)
        .min(service.image().max_read_bytes() as u64);
    let (bytes, _) = core::read(
        service.image(),
        &Range {
            at: start.clone(),
            length,
        },
        &|| cancel.check().is_err(),
    )?;
    Ok(BytesView {
        start,
        bytes,
        inspector: Some(inspector),
    })
}
fn perform(
    job: Job,
    service: &Inspection,
    stamp: Option<&Stamp>,
    cancel: &Cancellation,
) -> Result<Reply> {
    let project = stamp.map(|s| s.open(service, cancel)).transpose()?;
    let mutation = matches!(
        job,
        Job::Bookmark { .. } | Job::RemoveBookmark { .. } | Job::Undo { .. }
    );
    let reply = match job {
        Job::Scope {
            scope,
            selected,
            endian,
        } => {
            scope.bounded(core::MAX_RANGE_BYTES)?;
            let bytes = inspect(service, &selected, endian, None, cancel)?;
            let maps = service.data_mappings(cancel)?;
            let stats = service.data_statistics(
                &scope,
                256.max(scope.length.div_ceil(core::MAX_BLOCKS)),
                cancel,
            )?;
            let bookmarks = match (project.as_ref(), stamp) {
                (Some((_, info)), Some(stamp)) => {
                    lithosphere_app::bookmarks::list(info, &stamp.artifact, cancel)?
                }
                (None, None) => vec![],
                _ => {
                    return Err(Error::new(
                        "project_scope",
                        "data project snapshot is inconsistent",
                    ));
                }
            };
            Reply::Scope {
                bytes,
                maps,
                stats,
                bookmarks,
            }
        }
        Job::Select {
            selected,
            endian,
            viewport,
        } => Reply::Select(inspect(service, &selected, endian, viewport, cancel)?),
        Job::Parse { scope, path } => {
            let description = serde_json::from_slice::<core::pattern::Description>(&file(&path)?)
                .map_err(|e| Error::new("pattern_description", e.to_string()))?;
            Reply::Parse(service.data_parse(&scope, &description, cancel)?)
        }
        Job::Search { scope, query } => {
            Reply::Search(service.data_search(&[scope], &query, 10000, cancel)?)
        }
        Job::Rules { scope, path } => {
            let bytes = file(&path)?;
            let source = std::str::from_utf8(&bytes)
                .map_err(|e| Error::new("rules_compile", e.to_string()))?;
            Reply::Rules(service.data_rules(Some(&scope), source, 5000, cancel)?)
        }
        other => {
            let stamp = stamp
                .ok_or_else(|| Error::new("project_required", "open a project to save ranges"))?;
            let (mut project, mut info) = project
                .ok_or_else(|| Error::new("project_required", "project snapshot missing"))?;
            let undo = matches!(other, Job::Undo { .. });
            let commit = match other {
                Job::Bookmark { range, label } => project.set_bookmark(
                    stamp.revision,
                    &stamp.artifact,
                    &range,
                    &label,
                    "native analyst",
                    cancel,
                )?,
                Job::RemoveBookmark { at } => project.remove_bookmark(
                    stamp.revision,
                    &stamp.artifact,
                    &at,
                    "native analyst",
                    cancel,
                )?,
                Job::Undo { revision } => {
                    cancel.check()?;
                    project.undo_artifact(
                        stamp.revision,
                        revision,
                        "native analyst",
                        &stamp.artifact,
                    )?
                }
                _ => return Err(Error::new("data_job", "unknown data mutation")),
            };
            let edits = project.committed_edits(commit.revision)?;
            for edit in &edits {
                info.facts.retain(|old| old.key != edit.key);
                if edit.value.is_some() {
                    info.facts.push(edit.clone());
                }
            }
            info.revision = commit.revision;
            let bookmarks =
                lithosphere_app::bookmarks::list(&info, &stamp.artifact, &Cancellation::default())?;
            Reply::Committed {
                base: stamp.revision,
                commit,
                edits,
                bookmarks,
                undo,
            }
        }
    };
    if !mutation {
        cancel.check()?;
        if let Some(stamp) = stamp {
            stamp.open(service, cancel)?;
        }
    }
    Ok(reply)
}

impl Workbench {
    fn data_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(service) = self.artifact.clone() else {
            return;
        };
        self.data.mutating = matches!(
            job,
            Job::Bookmark { .. } | Job::RemoveBookmark { .. } | Job::Undo { .. }
        );
        let stamp = self.project.as_ref().and_then(|p| {
            self.path.as_ref().map(|path| Stamp {
                path: path.clone(),
                identity: p.identity.clone(),
                artifact: p.artifact.clone(),
                revision: p.revision,
            })
        });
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
            .ok_or_else(|| Error::new("worker_start", "data worker unavailable"))
            .and_then(|worker| {
                worker.submit(ticket.clone(), move |cancel| {
                    let result = perform(job, &service, stamp.as_ref(), cancel);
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
            let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","data worker did not return a result")));
            let _=this.update(cx,|this,cx|{
                if !this.gate.finish(&ticket,result.is_ok()){return;}
                this.data.mutating=false;
                match result {
                    Ok(Reply::Scope {bytes,maps,stats,bookmarks})=>{this.data.bytes=Some(Arc::new(bytes));this.data.maps=Arc::new(maps);this.data.stats=Some(Arc::new(stats));this.data.bookmarks=Arc::new(bookmarks);},
                    Ok(Reply::Select(bytes))=>{this.event("data_inspected",json!({"selection":this.data.selection,"inspector":bytes.inspector}));this.data.bytes=Some(Arc::new(bytes));},
                    Ok(Reply::Parse(report))=>{this.event("data_parsed",json!({"source":report.source_range,"description_sha256":report.description_sha256,"fields":report.fields.len()}));this.data.pattern=Some(Arc::new(report));},
                    Ok(Reply::Search(report))=>{this.event("data_searched",json!({"query":report.query,"ranges":report.ranges,"matches":report.matches.len(),"complete":report.complete}));this.data.search=Some(Arc::new(report));},
                    Ok(Reply::Rules(report))=>{this.event("data_rules",json!({"range":report.source_range,"source_sha256":report.result.source_sha256,"matches":report.matches.len()}));this.data.rules=Some(Arc::new(report));},
                    Ok(Reply::Committed {base,commit,edits,bookmarks,undo})=>{
                        let applied=this.project.as_mut().ok_or_else(||Error::new("project_required","project closed during bookmark edit")).and_then(|p|p.apply_bookmark_commit(base,&commit,&edits));
                        if let Err(e)=applied {this.error=Some(format!("Saved revision {}; reopen to refresh: {e}",commit.revision));}else{this.data.bookmarks=Arc::new(bookmarks);this.data.last_commit=(!undo).then_some(commit.revision);this.data.save_edit=false;this.data.notice=Some(format!("{} · revision {}",if undo{"Restored bookmark"}else{"Bookmark saved"},commit.revision));this.event("data_bookmark_committed",json!({"base":base,"revision":commit.revision,"edits":edits}));}
                    },
                    Err(error)=>this.error=Some(error.to_string()),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    pub(super) fn open_data(&mut self, cx: &mut Context<Self>) {
        if self.data.scope.is_none()
            && let Some(service) = &self.artifact
        {
            self.data_scope(
                Range {
                    at: Location {
                        space: "file".into(),
                        address: Address(0),
                    },
                    length: service.image().info.file_size,
                },
                cx,
            );
        }
    }
    fn data_scope(&mut self, scope: Range, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let selected = Range {
            at: scope.at.clone(),
            length: scope.length.min(16),
        };
        self.data.scope = Some(scope.clone());
        self.data.selection = Some(selected.clone());
        self.data.selection_name.clear();
        self.data.bytes = None;
        self.data.stats = None;
        self.data.pattern = None;
        self.data.search = None;
        self.data.rules = None;
        self.data.history = vec![selected.clone()];
        self.data.history_at = 0;
        self.data_job(
            Job::Scope {
                scope,
                selected,
                endian: self.data.endian,
            },
            cx,
        );
    }
    fn data_select(&mut self, range: Range, name: String, record: bool, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        if range.end().is_err() {
            self.error = Some("Selected range exceeds64-bit addresses".into());
            cx.notify();
            return;
        }
        if record && self.data.history.get(self.data.history_at) != Some(&range) {
            self.data.history.truncate(self.data.history_at + 1);
            self.data.history.push(range.clone());
            if self.data.history.len() > 128 {
                self.data.history.remove(0);
            }
            self.data.history_at = self.data.history.len() - 1;
        }
        self.data.selection = Some(range.clone());
        self.data.selection_name = name;
        self.data.bytes = None;
        self.event(
            "data_selected",
            json!({"range":range,"name":self.data.selection_name}),
        );
        self.data_job(
            Job::Select {
                selected: range,
                endian: self.data.endian,
                viewport: None,
            },
            cx,
        );
    }
    pub(super) fn data_back(&mut self, forward: bool, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        if forward && self.data.can_forward() {
            self.data.history_at += 1;
        } else if !forward && self.data.can_back() {
            self.data.history_at -= 1;
        } else {
            return;
        }
        if let Some(range) = self.data.history.get(self.data.history_at).cloned() {
            self.data_select(range, String::new(), false, cx);
        }
    }
    pub(super) fn data_go(&mut self, address: u64, cx: &mut Context<Self>) {
        let space = self
            .data
            .selection
            .as_ref()
            .map_or("file".into(), |r| r.at.space.clone());
        self.data_select(
            Range {
                at: Location {
                    space,
                    address: Address(address),
                },
                length: 1,
            },
            String::new(),
            true,
            cx,
        );
    }
    fn data_endian(&mut self, endian: Endian, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        self.data.endian = endian;
        if let Some(selected) = self.data.selection.clone() {
            self.data_job(
                Job::Select {
                    selected,
                    endian,
                    viewport: None,
                },
                cx,
            );
        }
    }
    fn data_choose(&mut self, rules: bool, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                if rules {
                    "Open YARA rules"
                } else {
                    "Open format description"
                }
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update(cx, |this, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let (Some(path), Some(scope)) = (paths.first(), this.data.scope.clone()) {
                        if rules {
                            this.data.rules = None;
                            this.data.rules_path = Some(path.clone());
                            this.data_job(
                                Job::Rules {
                                    scope,
                                    path: path.clone(),
                                },
                                cx,
                            );
                        } else {
                            this.data.pattern = None;
                            this.data.description_path = Some(path.clone());
                            this.data_job(
                                Job::Parse {
                                    scope,
                                    path: path.clone(),
                                },
                                cx,
                            );
                        }
                    }
                }
                Ok(Ok(None)) => {}
                _ => {
                    this.error = Some("The file picker could not open".into());
                    cx.notify();
                }
            });
        })
        .detach();
    }
    pub(super) fn data_search(&mut self, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(scope) = self.data.scope.clone() else {
            return;
        };
        let text = self.data.query.read(cx).value().to_string();
        let query =
            (|| -> Result<Query> {
                Ok(match self.data.search_kind {
                    SearchKind::Text => {
                        if text.is_empty() {
                            return Err(Error::new("search_pattern", "Enter text to find"));
                        }
                        let bytes = match self.data.encoding {
                            Encoding::Ascii => {
                                if !text.is_ascii() {
                                    return Err(Error::new(
                                        "search_pattern",
                                        "ASCII text contains non-ASCII characters",
                                    ));
                                }
                                text.into_bytes()
                            }
                            Encoding::Utf8 => text.into_bytes(),
                            Encoding::Utf16Le => {
                                text.encode_utf16().flat_map(u16::to_le_bytes).collect()
                            }
                            Encoding::Utf16Be => {
                                text.encode_utf16().flat_map(u16::to_be_bytes).collect()
                            }
                        };
                        Query::Bytes {
                            pattern: bytes
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" "),
                        }
                    }
                    SearchKind::Strings => Query::Strings {
                        encoding: self.data.encoding,
                        min_chars: self.data.minimum.read(cx).value().trim().parse().map_err(
                            |_| {
                                Error::new(
                                    "search_pattern",
                                    "Minimum string length must be a positive number",
                                )
                            },
                        )?,
                        null_terminated: self.data.null_terminated,
                    },
                    SearchKind::Regex => Query::Regex {
                        pattern: text,
                        case_insensitive: self.data.case_insensitive,
                    },
                    SearchKind::Bytes => Query::Bytes { pattern: text },
                    SearchKind::Instructions => Query::Instructions {
                        pattern: text,
                        case_insensitive: self.data.case_insensitive,
                    },
                    SearchKind::Number => Query::Number {
                        ty: self.data.number,
                        endian: self.data.endian,
                        minimum: self.data.minimum.read(cx).value().to_string(),
                        maximum: self.data.maximum.read(cx).value().to_string(),
                        alignment: self.data.alignment,
                    },
                })
            })();
        match query {
            Ok(query) => {
                self.data.search = None;
                self.data_job(Job::Search { scope, query }, cx);
            }
            Err(e) => {
                self.error = Some(e.to_string());
                cx.notify();
            }
        }
    }
    pub(super) fn data_focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.data.mode = Mode::Search;
        self.data.query.read(cx).focus_handle(cx).focus(window, cx);
        cx.notify();
    }
    pub(super) fn data_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        if let Some(range) = self.data.selection.clone() {
            let address = if forward {
                range.at.address.0.checked_add(1)
            } else {
                range.at.address.0.checked_sub(1)
            };
            if let Some(address) = address {
                self.data_go(address, cx);
            }
        }
    }
    pub(super) fn history_move(
        &mut self,
        forward: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.input(if forward { "forward" } else { "back" }, window);
        if self.data.mutating {
            return;
        }
        if self.effective_view() == View::Data {
            self.data_back(forward, cx);
        } else {
            if forward {
                self.navigation.forward();
            } else {
                self.navigation.back();
            }
            self.apply_selection(cx);
        }
    }
}
