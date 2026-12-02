mod annotations;
mod chrome;
mod commands;
mod comparison;
mod data;
mod debugger;
mod graph;
mod hex;
mod investigations;
mod languages;
mod panes;
mod patch;
pub(crate) mod preview;
mod recordings;
use gpui::{prelude::*, *};
use gpui_component::{
    Disableable, Selectable, Sizable,
    button::{Button, ButtonVariants},
    input::{Input, InputEvent, InputState},
    menu::ContextMenuExt,
    menu::{DropdownMenu, PopupMenuItem},
};
use lithosphere_app::{
    Inspection,
    document::{Document, ProjectContext},
    review::{FunctionReview, Index, JobState, Navigation, RequestGate, Selection},
    review_worker::SerialWorker,
};
use lithosphere_engine::{Address, Error, Location, Result};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

actions!(
    lithosphere,
    [
        Open,
        NewWindow,
        Commands,
        ToggleSplit,
        CodeNext,
        CodePrevious,
        CopyCode,
        IncreaseCodeSize,
        DecreaseCodeSize,
        ResetCodeSize,
        Changes,
        EditName,
        EditComment,
        EditType,
        ChangeNext,
        ChangePrevious,
        Back,
        Forward,
        Pseudocode,
        Assembly,
        Bytes,
        Graph,
        Types,
        Data,
        Compare,
        Patches,
        Languages,
        Debugger,
        Investigations,
        InvestigationNext,
        InvestigationPrevious,
        DebugContinue,
        DebugPause,
        DebugStep,
        DebugNext,
        DebugOut,
        DebugClose,
        RecordedNext,
        RecordedPrevious,
        RecordedOriginal,
        NextByte,
        PreviousByte,
        Functions,
        Strings,
        Filter,
        AddressEntry,
        Go,
        Cancel,
        NextRow,
        PreviousRow,
        ActivateRow,
        CaptureTimings,
        TabNext,
        TabPrevious,
        Quit,
        CloseWindow,
        CompactWindow,
        WideWindow,
        Retry,
        ToggleDetails,
        ToggleReferences,
        ToggleState
    ]
);
const BG: u32 = 0x18181b;
const PANEL: u32 = 0x111113;
const TEXT: u32 = 0xe3e3e8;
const MUTED: u32 = 0xa0a0aa;
const SELECTED: u32 = 0x2c2c32;
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Pseudocode,
    Assembly,
    Bytes,
    Graph,
    Types,
    Data,
    Compare,
    Patch,
    Languages,
    Debugger,
    Investigations,
    Changes,
}
impl View {
    fn label(self) -> &'static str {
        match self {
            Self::Pseudocode => "Pseudocode",
            Self::Assembly => "Assembly",
            Self::Bytes => "Bytes",
            Self::Graph => "Graph",
            Self::Types => "Types",
            Self::Data => "Data",
            Self::Compare => "Compare",
            Self::Patch => "Patch",
            Self::Languages => "Languages",
            Self::Debugger => "Debug",
            Self::Investigations => "Saved",
            Self::Changes => "Changes",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sidebar {
    Functions,
    Strings,
}
#[derive(Default)]
pub struct Trace {
    pub enabled: bool,
    pub events: Mutex<Vec<Value>>,
    pub frames: Mutex<gpui::profiler::FrameTimingCollector>,
}
impl Trace {
    fn push(&self, value: Value) {
        if !self.enabled {
            return;
        }
        let mut values = self.events.lock().unwrap_or_else(|p| p.into_inner());
        if values.len() < 4096 {
            values.push(value);
        }
    }
}
type ListingRow = (String, Vec<Location>);
struct Listing {
    rows: Arc<Vec<ListingRow>>,
    display: Arc<Vec<crate::code_projection::Row>>,
    width: f32,
}
impl Listing {
    fn new(rows: Vec<ListingRow>) -> Self {
        let width = (rows
            .iter()
            .map(|(text, _)| text.len())
            .max()
            .unwrap_or(0)
            .min(2048) as f32
            * 7.1
            + 90.)
            .max(700.);
        Self {
            display: Arc::new(crate::code_projection::prepare(&rows, false)),
            rows: Arc::new(rows),
            width,
        }
    }
}
struct PreparedReview {
    data: Arc<FunctionReview>,
    assembly_listing: Listing,
    pseudocode_listing: Listing,
    compact_listing: Listing,
    types_listing: Listing,
    type_status: Value,
}
impl PreparedReview {
    fn new(review: FunctionReview, types: Result<lithosphere_app::type_review::Report>) -> Self {
        let (type_rows, type_status) = match types {
            Ok(report) => (
                crate::type_rows::prepare(&report),
                json!({"debug":report.debug,"complete":report.recovery.as_ref().map(|r|r.complete),"conflicts":report.recovery.as_ref().map(|r|r.conflicts.len())}),
            ),
            Err(error) => (
                vec![(format!("Type recovery unavailable: {error}"), vec![])],
                json!({"error":error}),
            ),
        };
        let assembly = Listing::new(
            review
                .instructions
                .iter()
                .map(|i| {
                    (
                        format!("{:<18}  {:<28} {}", i.location.address, i.bytes, i.text),
                        vec![i.location.clone()],
                    )
                })
                .collect(),
        );
        let pseudocode = Listing::new(
            review
                .pseudocode
                .iter()
                .map(|line| (line.text.clone(), line.locations.clone()))
                .collect(),
        );
        let mut compact = Listing::new(vec![]);
        compact.display = Arc::new(crate::code_projection::prepare(&pseudocode.rows, true));
        compact.width = pseudocode.width;
        Self {
            data: Arc::new(review),
            assembly_listing: assembly,
            pseudocode_listing: pseudocode,
            compact_listing: compact,
            types_listing: Listing::new(type_rows),
            type_status,
        }
    }
}
impl std::ops::Deref for PreparedReview {
    type Target = FunctionReview;
    fn deref(&self) -> &FunctionReview {
        &self.data
    }
}
pub struct Workbench {
    worker: Option<SerialWorker>,
    gate: RequestGate,
    task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
    artifact: Option<Arc<Inspection>>,
    project: Option<ProjectContext>,
    index: Option<Arc<Index>>,
    review: Option<Arc<PreparedReview>>,
    reference_rows: Arc<Vec<(String, Selection)>>,
    path: Option<PathBuf>,
    preview: Option<preview::Control>,
    reopen_selection: Option<(String, Selection)>,
    navigation: Navigation,
    view: View,
    sidebar: Sidebar,
    filtered: Vec<usize>,
    cursor: usize,
    filter: Entity<InputState>,
    address: Entity<InputState>,
    root_focus: FocusHandle,
    list_focus: FocusHandle,
    list_scroll: UniformListScrollHandle,
    code_scroll: UniformListScrollHandle,
    hex_scroll: UniformListScrollHandle,
    hex_horizontal: ScrollHandle,
    hex_reveal_column: bool,
    paired_scroll: UniformListScrollHandle,
    code_focus: FocusHandle,
    paired_focus: FocusHandle,
    paired: Option<View>,
    details: Option<bool>,
    graph_ui: graph::State,
    references_open: bool,
    show_state: bool,
    code_size_step: u8,
    data: data::State,
    comparison: comparison::State,
    patch: patch::State,
    languages: languages::State,
    debugger: debugger::State,
    recordings: recordings::State,
    investigations: investigations::State,
    annotations: annotations::State,
    error: Option<String>,
    trace: Arc<Trace>,
    started: Instant,
}
impl Workbench {
    pub fn can_close(&mut self, cx: &mut Context<Self>) -> bool {
        if self.data.mutating {
            self.error = Some(
                "A project transaction is finishing; close the window after it completes".into(),
            );
            cx.notify();
            false
        } else if self.annotations.pending() {
            self.view = View::Changes;
            self.annotations.error = Some("Apply or cancel the current edit before closing".into());
            cx.notify();
            false
        } else {
            true
        }
    }
    fn effective_view(&self) -> View {
        if matches!(
            self.view,
            View::Data
                | View::Compare
                | View::Patch
                | View::Languages
                | View::Debugger
                | View::Investigations
                | View::Changes
        ) {
            return self.view;
        }
        if self
            .navigation
            .current()
            .is_some_and(|s| s.function.is_none())
        {
            View::Bytes
        } else {
            self.view
        }
    }
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        trace: Arc<Trace>,
        initial: Option<PathBuf>,
        preview: Option<preview::Control>,
    ) -> Self {
        let filter = cx.new(|cx| InputState::new(window, cx).placeholder("Filter symbols…"));
        let address = cx.new(|cx| InputState::new(window, cx).placeholder("Go to address…"));
        let data = data::State::new(window, cx);
        let languages = languages::State::new(window, cx);
        let debugger = debugger::State::new(window, cx);
        let investigations = investigations::State::new(window, cx);
        let annotations = annotations::State::new(window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&investigations.query, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.investigation_load(0, cx);
                }
            }),
            cx.subscribe_in(&annotations.query, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) && !this.annotations.pending() {
                    this.changes_load(0, cx);
                }
            }),
            cx.subscribe_in(&languages.query, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.language_load(0, cx);
                }
            }),
            cx.subscribe_in(&data.query, window, |this, _state, event, _window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.data_search(cx);
                }
            }),
            cx.subscribe_in(&filter, window, |this, _state, event, window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.refilter(cx);
                    this.input("filter", window);
                    cx.notify();
                } else if matches!(event, InputEvent::PressEnter { .. }) {
                    this.select_row(this.cursor, window, cx);
                }
            }),
            cx.subscribe_in(&address, window, |this, _state, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.go_address(window, cx);
                }
            }),
        ];
        let (worker, error) = match SerialWorker::new() {
            Ok(worker) => (Some(worker), None),
            Err(error) => (None, Some(error.to_string())),
        };
        let root_focus = cx.focus_handle();
        window.focus(&root_focus, cx);
        let mut this = Self {
            worker,
            gate: RequestGate::default(),
            task: None,
            _subscriptions: subscriptions,
            artifact: None,
            project: None,
            index: None,
            review: None,
            reference_rows: Arc::new(vec![]),
            path: None,
            preview,
            reopen_selection: None,
            navigation: Navigation::default(),
            view: View::Pseudocode,
            sidebar: Sidebar::Functions,
            filtered: vec![],
            cursor: 0,
            filter,
            address,
            root_focus,
            list_focus: cx.focus_handle(),
            list_scroll: UniformListScrollHandle::new(),
            code_scroll: UniformListScrollHandle::new(),
            hex_scroll: UniformListScrollHandle::new(),
            hex_horizontal: ScrollHandle::new(),
            hex_reveal_column: false,
            paired_scroll: UniformListScrollHandle::new(),
            code_focus: cx.focus_handle(),
            paired_focus: cx.focus_handle(),
            paired: None,
            details: None,
            graph_ui: graph::State::default(),
            references_open: false,
            show_state: false,
            code_size_step: 0,
            data,
            comparison: comparison::State::default(),
            patch: patch::State::default(),
            languages,
            debugger,
            recordings: recordings::State::new(cx),
            investigations,
            annotations,
            error,
            trace,
            started: Instant::now(),
        };
        let initial = if let Some(preview) = &this.preview {
            this.view = preview.view();
            Some(preview.path())
        } else {
            initial
        };
        if let Some(path) = initial {
            this.open_path(path, cx);
        }
        this
    }
    fn event(&self, kind: &str, extra: Value) {
        self.trace.push(json!({"kind":kind,"elapsed_us":self.started.elapsed().as_micros() as u64,"view":self.effective_view().label(),"preview":self.preview.is_some(),"job":format!("{:?}",self.gate.state),"selection":self.navigation.current(),"detail":extra}));
    }
    fn code_scale(&self) -> f32 {
        1. + f32::from(self.code_size_step) * 0.25
    }
    fn set_code_size(&mut self, step: u8, window: &mut Window, cx: &mut Context<Self>) {
        self.code_size_step = step.min(4);
        self.graph_ui.invalidate_size();
        for handle in [&self.code_scroll, &self.paired_scroll] {
            let scroll = &handle.0.borrow().base_handle;
            scroll.set_offset(point(px(0.), scroll.offset().y));
        }
        self.reveal_selection();
        self.reveal_paired();
        self.input("code_size", window);
        self.event("code_size", json!({"percent":self.code_scale()*100.}));
        cx.notify();
    }
    fn input(&self, action: &'static str, window: &mut Window) {
        self.event("input", json!({"action":action,"window_active":window.is_window_active(),"visibility":format!("{:?}",window.visibility())}));
        let trace = self.trace.clone();
        let begin = Instant::now();
        window.on_next_frame(move|_,_|trace.push(json!({"kind":"input_to_next_callback","action":action,"elapsed_us":begin.elapsed().as_micros() as u64})));
    }
    fn open_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        if self.annotations.pending() {
            self.error = Some(
                "Apply or cancel the current edit before opening or reloading a document".into(),
            );
            cx.notify();
            return;
        }
        self.reopen_selection = if self.path.as_ref() == Some(&path) {
            self.index.as_ref().and_then(|i| {
                self.navigation
                    .current()
                    .cloned()
                    .map(|s| (i.artifact_sha256.clone(), s))
            })
        } else {
            None
        };
        self.data.reset();
        self.comparison = comparison::State::default();
        self.patch = patch::State::default();
        self.languages.reset();
        self.debugger.reset();
        self.recordings.reset();
        self.investigations.reset();
        self.annotations.reset();
        if self.view == View::Patch {
            self.view = View::Pseudocode;
        }
        self.gate.cancel();
        self.task = None;
        self.artifact = None;
        self.project = None;
        self.index = None;
        self.review = None;
        self.hex_scroll = UniformListScrollHandle::new();
        self.hex_horizontal = ScrollHandle::new();
        self.hex_reveal_column = false;
        self.graph_ui = graph::State::default();
        self.reference_rows = Arc::new(vec![]);
        self.navigation = Navigation::default();
        self.filtered.clear();
        self.path = Some(path.clone());
        self.error = None;
        let ticket = match self.gate.begin() {
            Ok(ticket) => ticket,
            Err(e) => {
                self.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        let (send, receive) = async_channel::bounded(1);
        let work_path = path.clone();
        let preview = self.preview.clone();
        let result = self
            .worker
            .as_ref()
            .ok_or_else(|| Error::new("worker_start", "review worker unavailable"))
            .and_then(|worker| {
                worker.submit(ticket.clone(), move |cancel| {
                    let result = (|| {
                        cancel.check()?;
                        if let Some(preview) = &preview {
                            preview.check(&work_path)?;
                            if preview.loading() {
                                for _ in 0..200 {
                                    cancel.check()?;
                                    std::thread::sleep(std::time::Duration::from_millis(10));
                                }
                            }
                        }
                        let document = match Document::open(&work_path, None, cancel) {
                            Err(e) if e.code == "project_artifact_required" => {
                                let project = lithosphere_app::project::Project::open(&work_path)?;
                                let info = project.info()?;
                                let first = info.artifacts.first().ok_or(e)?;
                                Document::open(&work_path, Some(&first.id), cancel)?
                            }
                            result => result?,
                        };
                        Ok((
                            Arc::new(document.inspection),
                            Arc::new(document.index),
                            document.project,
                        ))
                    })();
                    let _ = send.send_blocking(result);
                })
            });
        if let Err(error) = result {
            self.gate.finish(&ticket, false);
            self.error = Some(error.to_string());
            cx.notify();
            return;
        }
        self.event("open_started", json!({"path":path}));
        self.task = Some(cx.spawn(async move |this, cx| {
            let result: Result<(Arc<Inspection>, Arc<Index>, Option<ProjectContext>)> =
                receive.recv().await.unwrap_or_else(|_| {
                    Err(Error::new(
                        "worker_failed",
                        "review worker did not return a result",
                    ))
                });
            let _ = this.update(cx, |this, cx| {
                if !this.gate.finish(&ticket, result.is_ok()) {
                    this.event("stale_result_rejected", json!({"id":ticket.id}));
                    return;
                }
                match result {
                    Ok((artifact, index, project)) => this.opened(artifact, index, project, cx),
                    Err(error) => this.error = Some(error.to_string()),
                };
                cx.notify();
            });
        }));
        cx.notify();
    }
    fn opened(
        &mut self,
        artifact: Arc<Inspection>,
        index: Arc<Index>,
        project: Option<ProjectContext>,
        cx: &mut Context<Self>,
    ) {
        self.event("open_finished",json!({"artifact":index.artifact_sha256,"functions":index.functions.len(),"strings":index.strings.len(),"references":index.references.len()}));
        let restored = self
            .reopen_selection
            .take()
            .filter(|(identity, _)| identity == &index.artifact_sha256)
            .map(|(_, mut selection)| {
                selection.function = selection
                    .function
                    .filter(|at| index.functions.iter().any(|f| f.location == *at))
                    .or_else(|| {
                        index
                            .function_at(&selection.location)
                            .map(|f| f.location.clone())
                    });
                selection
            });
        self.artifact = Some(artifact);
        self.index = Some(index);
        self.project = project;
        if let Some(p) = &self.project {
            self.event(
                "project_snapshot",
                json!({"identity":p.identity,"revision":p.revision,"artifact":p.artifact}),
            );
        }
        self.refilter(cx);
        if let Some(selection) = restored.or_else(|| self.selection_for_row(0)) {
            self.navigation.visit(selection);
        }
        if self.view == View::Changes {
            self.changes_load(0, cx);
        } else if self.view == View::Investigations {
            self.investigation_load(0, cx);
        } else if self.view == View::Debugger && self.recordings.active {
            self.recordings_load(None, 0, None, cx);
        } else if self.view == View::Languages {
            self.language_load(0, cx);
        } else if self.view == View::Data {
            self.open_data(cx);
        } else {
            self.apply_selection(cx);
        }
    }
    fn choose_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.preview.is_some() {
            self.error = Some("Use the preview scenarios to open isolated sample projects".into());
            cx.notify();
            return;
        }
        if self.data.mutating {
            return;
        }
        if self.annotations.pending() {
            self.view = View::Changes;
            self.annotations.error =
                Some("Apply or cancel the current edit before opening another document".into());
            cx.notify();
            return;
        }
        self.input("open_dialog", window);
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open binary or project".into()),
        });
        cx.spawn(async move|this,cx|{
            let result=receiver.await;
            let _=this.update(cx,|this,cx|{match result{Ok(Ok(Some(paths)))=>if let Some(path)=paths.first(){this.open_path(path.clone(),cx);},Ok(Ok(None))=>{},_=>{this.error=Some("The file picker could not open. You can launch Lithosphere with a binary path.".into());cx.notify();}}});
        }).detach();
    }
    fn refilter(&mut self, cx: &App) {
        let started = self.trace.enabled.then(Instant::now);
        let query = self.filter.read(cx).value().to_lowercase();
        self.filtered = match &self.index {
            Some(index) => match self.sidebar {
                Sidebar::Functions => index
                    .functions
                    .iter()
                    .enumerate()
                    .filter_map(|(n, f)| f.name.to_lowercase().contains(&query).then_some(n))
                    .collect(),
                Sidebar::Strings => index
                    .strings
                    .iter()
                    .enumerate()
                    .filter_map(|(n, s)| s.text.to_lowercase().contains(&query).then_some(n))
                    .collect(),
            },
            None => vec![],
        };
        self.cursor = 0;
        self.list_scroll.scroll_to_item(0, ScrollStrategy::Top);
        if let Some(started) = started {
            self.event("index_page", json!({
                "elapsed_us": started.elapsed().as_micros() as u64,
                "filtered_items": self.filtered.len(),
                "sidebar": match self.sidebar {
                    Sidebar::Functions => "functions",
                    Sidebar::Strings => "strings",
                },
                "scope": "In-memory indexed query and viewport reset; visible feedback is measured separately"
            }));
        }
    }
    fn visit(&mut self, selection: Selection, cx: &mut Context<Self>) {
        // An address belongs to an immutable loaded artifact. A navigation
        // request during file opening must not cancel the index/open ticket.
        if self.data.mutating || self.artifact.is_none() {
            return;
        }
        self.navigation.visit(selection);
        self.apply_selection(cx);
    }
    fn apply_selection(&mut self, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(selection) = self.navigation.current().cloned() else {
            return;
        };
        self.event("navigate", json!({"location":selection.location}));
        self.refresh_references();
        self.error = None;
        if self.view == View::Patch {
            self.patch_open(cx);
            return;
        }
        if self.view == View::Bytes {
            self.gate.cancel();
            self.task = None;
            self.reveal_hex_selection();
            cx.notify();
            return;
        }
        let Some(function) = selection.function else {
            self.gate.cancel();
            self.task = None;
            cx.notify();
            return;
        };
        if self
            .review
            .as_ref()
            .is_some_and(|review| review.entry == function)
        {
            self.reveal_selection();
            cx.notify();
            return;
        }
        let Some(service) = self.artifact.clone() else {
            return;
        };
        let bytes = self
            .index
            .as_ref()
            .and_then(|index| index.functions.iter().find(|f| f.location == function))
            .map_or(4096, |f| {
                if f.size == 0 {
                    4096
                } else {
                    f.size.min(4096) as usize
                }
            });
        let ticket = match self.gate.begin() {
            Ok(ticket) => ticket,
            Err(error) => {
                self.error = Some(error.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        let (send, receive) = async_channel::bounded(1);
        let at = function.clone();
        let hints = self
            .project
            .as_ref()
            .map_or_else(Vec::new, |p| p.type_hints.clone());
        if let Err(error) = self
            .worker
            .as_ref()
            .ok_or_else(|| Error::new("worker_start", "review worker unavailable"))
            .and_then(|worker| {
                worker.submit(ticket.clone(), move |cancel| {
                    let result =
                        service
                            .review_function(&at, bytes, 1024, cancel)
                            .and_then(|review| {
                                let hints =
                                    lithosphere_app::type_review::relevant_hints(&hints, &review);
                                let types = service.review_types(&review, &hints, cancel);
                                cancel.check()?;
                                Ok(Arc::new(PreparedReview::new(review, types)))
                            });
                    let _ = send.send_blocking(result);
                })
            })
        {
            self.gate.finish(&ticket, false);
            self.error = Some(error.to_string());
            cx.notify();
            return;
        }
        self.event("analysis_started", json!({"function":function}));
        self.task=Some(cx.spawn(async move|this,cx|{
            let result:Result<Arc<PreparedReview>>=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","analysis worker did not return a result")));
            let _=this.update(cx,|this,cx|{if !this.gate.finish(&ticket,result.is_ok()){this.event("stale_result_rejected",json!({"id":ticket.id}));return;}match result{Ok(review)=>{this.event("analysis_finished",json!({"function":review.entry,"rows":review.pseudocode.len(),"diagnostic":review.diagnostic,"types":review.type_status}));this.review=Some(review);this.reveal_selection();},Err(error)=>this.error=Some(error.to_string())};cx.notify();});
        }));
        cx.notify();
    }
    fn reveal_selection(&mut self) {
        if self.view == View::Graph {
            self.reveal_graph_selection();
            return;
        }
        if self.view == View::Bytes {
            self.reveal_hex_selection();
            return;
        }
        let Some(selection) = self.navigation.current() else {
            return;
        };
        let Some(review) = &self.review else {
            return;
        };
        let row = match self.view {
            View::Assembly => review
                .instructions
                .iter()
                .position(|i| i.location == selection.location),
            View::Pseudocode => (if self.show_state {
                &review.pseudocode_listing
            } else {
                &review.compact_listing
            })
            .display
            .iter()
            .position(|line| line.locations.contains(&selection.location)),
            View::Types => review
                .types_listing
                .rows
                .iter()
                .position(|(_, locations)| locations.contains(&selection.location)),
            _ => None,
        };
        if let Some(row) = row {
            self.code_scroll.scroll_to_item(row, ScrollStrategy::Center);
        }
        self.reveal_paired();
    }
    fn selection_for_row(&self, row: usize) -> Option<Selection> {
        self.index.as_ref().and_then(|index| {
            self.filtered.get(row).and_then(|&n| match self.sidebar {
                Sidebar::Functions => index.functions.get(n).map(|f| Selection {
                    location: f.location.clone(),
                    function: Some(f.location.clone()),
                }),
                Sidebar::Strings => index.strings.get(n).map(|s| Selection {
                    location: s.location.clone(),
                    function: None,
                }),
            })
        })
    }
    fn select_row(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.cursor = index;
        let selection = self.selection_for_row(index);
        if let Some(selection) = selection {
            self.input("select_row", window);
            self.visit(selection, cx);
        }
    }
    fn go_address(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.input("go_address", window);
        if self.data.mutating || self.artifact.is_none() {
            return;
        }
        match lithosphere_engine::parse_address(self.address.read(cx).value().trim()) {
            Ok(value) => {
                if self.effective_view() == View::Data {
                    self.data_go(value, cx);
                    return;
                }
                let at = Location {
                    space: self
                        .navigation
                        .current()
                        .map_or("virtual".into(), |s| s.location.space.clone()),
                    address: Address(value),
                };
                let function = self.function_for_location(&at);
                self.visit(
                    Selection {
                        location: at,
                        function,
                    },
                    cx,
                );
            }
            Err(error) => {
                self.error = Some(error);
                cx.notify();
            }
        }
    }
    fn set_view(&mut self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        if !self.view_allowed(view) {
            self.error=Some("This preview covers code, saved investigations and analyst changes; external tools are disabled".into());
            cx.notify();
            return;
        }
        if self.data.mutating {
            return;
        }
        // A focused graph/menu control can disappear with the old surface.
        self.root_focus.focus(window, cx);
        self.input(view.label(), window);
        self.view = view;
        if view == View::Patch {
            self.patch_open(cx);
        } else if view == View::Compare {
            self.comparison_open(cx);
        } else if (self.comparison.reload_document || self.patch.reload_document)
            && let Some(path) = self.path.clone()
        {
            self.open_path(path, cx);
            return;
        }
        if view == View::Languages && self.languages.result.is_none() {
            self.language_load(0, cx);
        }
        if view == View::Data {
            self.data.focus.focus(window, cx);
            self.open_data(cx);
        }
        if view == View::Investigations {
            self.investigations.focus.focus(window, cx);
            self.investigation_load(0, cx);
        }
        if view == View::Changes && !self.annotations.pending() {
            self.annotations.focus.focus(window, cx);
            self.changes_load(0, cx);
        }
        if view == View::Debugger && self.recordings.active && self.recordings.catalog.is_none() {
            self.recordings_load(None, 0, None, cx);
        }
        if matches!(
            view,
            View::Pseudocode | View::Assembly | View::Graph | View::Types
        ) && self.active_review().is_none()
        {
            self.apply_selection(cx);
        }
        self.code_scroll = UniformListScrollHandle::new();
        self.reveal_selection();
        cx.notify();
    }
    fn set_sidebar(&mut self, sidebar: Sidebar, window: &mut Window, cx: &mut Context<Self>) {
        self.input("sidebar", window);
        self.sidebar = sidebar;
        self.refilter(cx);
        cx.notify();
    }
    fn cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        self.input("cancel", window);
        self.gate.cancel();
        self.task = None;
        self.event("cancelled", Value::Null);
        cx.notify();
    }
    fn capture(&self, window: &mut Window) {
        if !self.trace.enabled {
            return;
        }
        let window_id = window.window_handle().window_id();
        let events = self
            .trace
            .frames
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .collect_unseen();
        let mut total = 0;
        let mut sampled = Vec::new();
        for event in events {
            if let gpui::profiler::FrameEvent::Draw(frame) = event
                && frame.window_id == window_id
            {
                total += 1;
                if sampled.len() < 2048 {
                    sampled.push(json!({
                        "draw_ns":frame.draw_duration().as_nanos() as u64,
                        "request_layout_ns":frame.phases.request_layout.as_nanos() as u64,
                        "prepaint_ns":frame.phases.prepaint.as_nanos() as u64,
                        "paint_ns":frame.phases.paint.as_nanos() as u64,
                        "age_ns":frame.draw_end.elapsed().as_nanos() as u64,
                        "refresh_interval_ns":frame.refresh_interval.map(|d| d.as_nanos() as u64),
                    }));
                }
            }
        }
        self.event("draw_phases",json!({"total":total,"truncated":total>sampled.len(),"frames":sampled,"scope":"CPU draw work since the previous capture; not input-to-visible latency"}));
        let bounds = window.bounds();
        self.event("window_geometry", json!({"x":f32::from(bounds.origin.x),"y":f32::from(bounds.origin.y),"width":f32::from(bounds.size.width),"height":f32::from(bounds.size.height)}));
        let frames = window.frame_duration_snapshot();
        let input = window.input_latency_snapshot();
        let by_refresh = frames.by_refresh_interval.iter().map(|rate| json!({
            "interval_ns": rate.refresh_interval.map(|d| d.as_nanos() as u64),
            "drawn": rate.frames_drawn,
            "on_time": rate.frames_on_time,
            "late": rate.frames_late,
            "unmeasured": rate.frames_unmeasured,
            "missed_refreshes": rate.missed_refreshes,
            "work_samples": rate.work.len(),
            "work_p95_ns": (!rate.work.is_empty()).then(|| rate.work.value_at_quantile(0.95)),
            "work_p99_ns": (!rate.work.is_empty()).then(|| rate.work.value_at_quantile(0.99)),
        })).collect::<Vec<_>>();
        self.event("timings",json!({
            "window_active": window.is_window_active(),
            "visibility": format!("{:?}",window.visibility()),
            "draw":{"samples":frames.draw_duration_histogram.len(),"p50_ns":frames.draw_duration_histogram.value_at_quantile(0.5),"p95_ns":frames.draw_duration_histogram.value_at_quantile(0.95),"p99_ns":frames.draw_duration_histogram.value_at_quantile(0.99),"max_ns":frames.draw_duration_histogram.max()},
            "dirty_to_present":{"samples":frames.dirty_to_present_histogram.len(),"p95_ns":(!frames.dirty_to_present_histogram.is_empty()).then(|| frames.dirty_to_present_histogram.value_at_quantile(0.95)),"p99_ns":(!frames.dirty_to_present_histogram.is_empty()).then(|| frames.dirty_to_present_histogram.value_at_quantile(0.99))},
            "input":{"samples":input.latency_histogram.len(),"p95_ns":(!input.latency_histogram.is_empty()).then(|| input.latency_histogram.value_at_quantile(0.95)),"p99_ns":(!input.latency_histogram.is_empty()).then(|| input.latency_histogram.value_at_quantile(0.99)),"mid_draw_dropped":input.mid_draw_events_dropped},
            "present_interval":{"samples":frames.present_interval_histogram.len(),"p95_ns":(!frames.present_interval_histogram.is_empty()).then(|| frames.present_interval_histogram.value_at_quantile(0.95)),"p99_ns":(!frames.present_interval_histogram.is_empty()).then(|| frames.present_interval_histogram.value_at_quantile(0.99))},
            "by_refresh_interval": by_refresh,
        }));
    }
}
fn command(label: &'static str) -> Button {
    Button::new(label).label(label).ghost().small()
}
fn accessible_text(id: impl Into<ElementId>, value: impl Into<SharedString>) -> Stateful<Div> {
    let value = value.into();
    div()
        .id(id)
        .role(Role::Label)
        .aria_label(value.clone())
        .child(value)
}
impl Workbench {
    fn sidebar_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let index = self.index.clone();
        let filtered = self.filtered.clone();
        let sidebar = self.sidebar;
        let selected = self.navigation.current().cloned();
        let list = uniform_list(
            "catalog",
            filtered.len(),
            cx.processor(move |_this, range: std::ops::Range<usize>, _window, cx| {
                range
                    .filter_map(|ix| {
                        let source = *filtered.get(ix)?;
                        let index = index.as_ref()?;
                        let (label, at, active, candidate) = match sidebar {
                            Sidebar::Functions => {
                                let f = index.functions.get(source)?;
                                (
                                    f.name.clone(),
                                    f.location.clone(),
                                    selected.as_ref().and_then(|s| s.function.as_ref())
                                        == Some(&f.location),
                                    f.confidence == "candidate",
                                )
                            }
                            Sidebar::Strings => {
                                let s = index.strings.get(source)?;
                                (
                                    s.text.clone(),
                                    s.location.clone(),
                                    selected
                                        .as_ref()
                                        .is_some_and(|selection| selection.location == s.location),
                                    false,
                                )
                            }
                        };
                        Some(
                            div()
                                .id(SharedString::from(format!(
                                    "catalog-{}-{}",
                                    at.space, at.address
                                )))
                                .h(px(34.))
                                .w_full()
                                .px(px(8.))
                                .rounded(px(5.))
                                .flex()
                                .items_center()
                                .overflow_hidden()
                                .bg(rgb(if active { SELECTED } else { PANEL }))
                                .hover(|style| style.bg(rgb(0x232326)))
                                .role(Role::ListBoxOption)
                                .aria_label(SharedString::from(format!(
                                    "{label}, {}{}",
                                    at.address,
                                    if candidate {
                                        ", inferred call candidate"
                                    } else {
                                        ""
                                    }
                                )))
                                .aria_selected(active)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, window, cx| {
                                        window.focus(&this.list_focus, cx)
                                    }),
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.select_row(ix, window, cx)
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .ml(px(8.))
                                        .font_family("Menlo")
                                        .text_size(px(10.))
                                        .text_color(rgb(MUTED))
                                        .child(format!("{:x}", at.address.0)),
                                )
                                .when(candidate, |row| {
                                    row.child(
                                        div()
                                            .ml_2()
                                            .text_size(px(11.))
                                            .text_color(rgb(MUTED))
                                            .child("candidate"),
                                    )
                                })
                                .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.list_scroll)
        .h_full();
        let count = self.filtered.len();
        div()
            .id("sidebar")
            .key_context("Catalog")
            .track_focus(&self.list_focus)
            .w(px(220.))
            .min_w(px(180.))
            .h_full()
            .bg(rgb(PANEL))
            .flex()
            .flex_col()
            .child(
                div()
                    .h(px(38.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(
                        command("Functions")
                            .selected(self.sidebar == Sidebar::Functions)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.set_sidebar(Sidebar::Functions, window, cx)
                            })),
                    )
                    .child(
                        command("Strings")
                            .selected(self.sidebar == Sidebar::Strings)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.set_sidebar(Sidebar::Strings, window, cx)
                            })),
                    ),
            )
            .child(
                div().px_2().pb_2().child(
                    Input::new(&self.filter)
                        .small()
                        .aria_label("Filter functions or strings")
                        .cleanable(false)
                        .bordered(false),
                ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .px(px(8.))
                    .id("catalog-list")
                    .role(Role::ListBox)
                    .aria_label(if sidebar == Sidebar::Functions {
                        "Functions"
                    } else {
                        "Strings"
                    })
                    .child(list),
            )
            .child(
                div()
                    .h(px(28.))
                    .px_3()
                    .flex()
                    .items_center()
                    .text_color(rgb(MUTED))
                    .text_size(px(11.))
                    .child(format!(
                        "{count} {}",
                        if sidebar == Sidebar::Functions {
                            if count == 1 { "function" } else { "functions" }
                        } else if count == 1 {
                            "string"
                        } else {
                            "strings"
                        }
                    )),
            )
            .into_any_element()
    }
    fn active_review(&self) -> Option<Arc<FunctionReview>> {
        let function = self.navigation.current()?.function.as_ref()?;
        self.review
            .as_ref()
            .filter(|review| review.entry == *function)
            .map(|review| review.data.clone())
    }
    fn function_for_location(&self, location: &Location) -> Option<Location> {
        self.active_review()
            .filter(|review| crate::selection::review_owns(review, location))
            .map(|review| review.entry.clone())
            .or_else(|| {
                self.index
                    .as_ref()
                    .and_then(|index| index.function_at(location))
                    .map(|function| function.location.clone())
            })
    }
    fn source_click(&mut self, view: View, location: Location, cx: &mut Context<Self>) {
        let function = if view == View::Assembly {
            let function = self.function_for_location(&location);
            if function.is_none() {
                self.view = View::Bytes;
            }
            function
        } else {
            self.navigation.current().and_then(|s| s.function.clone())
        };
        self.visit(Selection { location, function }, cx);
    }
    fn listing(&mut self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        self.paired_listing(window, cx)
    }
    fn listing_for(&mut self, view: View, secondary: bool, cx: &mut Context<Self>) -> AnyElement {
        let selected = self.navigation.current().map(|s| s.location.clone());
        if view == View::Bytes
            || self
                .navigation
                .current()
                .is_some_and(|s| s.function.is_none())
        {
            return self.hex_view(cx);
        }
        let Some(review) = self.active_review() else {
            return div()
                .p_4()
                .text_color(rgb(MUTED))
                .child(if matches!(self.gate.state, JobState::Running(_)) {
                    "Analyzing function…"
                } else {
                    "Select a function or string"
                })
                .into_any_element();
        };
        if view == View::Graph {
            return self.graph_view(review, cx);
        }
        let Some(prepared) = self.review.as_ref() else {
            return div().into_any_element();
        };
        let listing = if view == View::Assembly {
            &prepared.assembly_listing
        } else if view == View::Types {
            &prepared.types_listing
        } else if self.show_state {
            &prepared.pseudocode_listing
        } else {
            &prepared.compact_listing
        };
        let rows = listing.display.clone();
        let scale = self.code_scale();
        let width = listing.width * scale;
        let length = rows.len();
        if length == 0 {
            return div()
                .p_4()
                .child(
                    review
                        .diagnostic
                        .as_ref()
                        .map_or("No reconstructed output".into(), |e| e.to_string()),
                )
                .into_any_element();
        }
        let mut listing = uniform_list(
            if secondary { "paired-code" } else { "code" },
            length,
            cx.processor(move |_this, range: std::ops::Range<usize>, _window, cx| {
                range
                    .map(|row| {
                        let display = &rows[row];
                        let text = &display.text;
                        let locations = &display.locations;
                        let folded = display.folded_lines > 0;
                        let at = locations.first().cloned();
                        let copy_text = text.clone();
                        let copy_locations = locations
                            .iter()
                            .map(|at| format!("{}:{}", at.space, at.address))
                            .collect::<Vec<_>>()
                            .join("\n");
                        let active = selected
                            .as_ref()
                            .is_some_and(|selected| locations.contains(selected));
                        div()
                            .id((
                                if secondary {
                                    "paired-code-row"
                                } else {
                                    "code-row"
                                },
                                row,
                            ))
                            .w(px(width))
                            .h(px(21. * scale))
                            .pr(px(20. * scale))
                            .flex()
                            .items_center()
                            .bg(rgb(if active { SELECTED } else { BG }))
                            .font_family("Menlo")
                            .text_size(px(11.5 * scale))
                            .role(Role::ListBoxOption)
                            .aria_selected(active)
                            .aria_label(SharedString::from(text.clone()))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.input("code_location", window);
                                if folded {
                                    this.toggle_state(window, cx);
                                } else if let Some(at) = at.clone() {
                                    this.source_click(view, at, cx);
                                }
                            }))
                            .child(div().w(px(3.)).h_full().flex_shrink_0().bg(rgb(if active {
                                0xaaa4bd
                            } else {
                                BG
                            })))
                            .child(
                                div()
                                    .w(px(48. * scale))
                                    .flex_shrink_0()
                                    .pr(px(12. * scale))
                                    .text_right()
                                    .text_color(rgb(MUTED))
                                    .child(format!("{}", display.first_line)),
                            )
                            .child(crate::code_style::code(text.clone()))
                            .context_menu(move |menu, _, _| {
                                let text = copy_text.clone();
                                let locations = copy_locations.clone();
                                menu.item(PopupMenuItem::new("Copy line").on_click(
                                    move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            text.clone(),
                                        ))
                                    },
                                ))
                                .item(
                                    PopupMenuItem::new("Copy source addresses")
                                        .disabled(locations.is_empty())
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                locations.clone(),
                                            ))
                                        }),
                                )
                            })
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(if secondary {
            &self.paired_scroll
        } else {
            &self.code_scroll
        })
        .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
        .size_full();
        listing.style().restrict_scroll_to_axis = Some(true);
        let scroll = if secondary {
            &self.paired_scroll
        } else {
            &self.code_scroll
        };
        let scrollbar = gpui_component::scroll::Scrollbar::horizontal(scroll)
            .mode(gpui_component::scroll::ScrollbarMode::Always)
            .viewport_from_layout()
            .scroll_size(size(px(width), px(length as f32 * 21. * scale)))
            .styles(|styles| {
                styles
                    .track(|style| style.bg(rgb(0x19191d).into()).width(px(12.)))
                    .thumb(|style| style.bg(rgb(0x68686f)).width(px(6.)))
            });
        div()
            .id(if secondary {
                "paired-code-scroll-x"
            } else {
                "code-scroll-x"
            })
            .key_context("CodeListing")
            .track_focus(if secondary {
                &self.paired_focus
            } else {
                &self.code_focus
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    (if secondary {
                        &this.paired_focus
                    } else {
                        &this.code_focus
                    })
                    .focus(window, cx);
                }),
            )
            .size_full()
            .relative()
            .overflow_hidden()
            .child(listing)
            .child(div().absolute().inset_0().child(scrollbar))
            .into_any_element()
    }
    fn refresh_references(&mut self) {
        let mut rows = vec![];
        if let (Some(index), Some(selection)) = (&self.index, self.navigation.current()) {
            for r in &index.references {
                let incoming = r.to == selection.location
                    || selection.function.as_ref().is_some_and(|at| *at == r.to);
                let outgoing = r.from == selection.location;
                if !incoming && !outgoing {
                    continue;
                }
                if incoming {
                    let name = index
                        .functions
                        .iter()
                        .find(|f| f.location == r.function)
                        .map_or("unknown function", |f| f.name.as_str());
                    rows.push((
                        format!("{name} · {} at {}", r.kind, r.from.address),
                        Selection {
                            location: r.from.clone(),
                            function: Some(r.function.clone()),
                        },
                    ));
                } else {
                    let label = index
                        .strings
                        .iter()
                        .find(|s| s.location == r.to)
                        .map(|s| format!("\"{}\"", s.text))
                        .unwrap_or_else(|| {
                            index
                                .functions
                                .iter()
                                .find(|f| f.location == r.to)
                                .map_or(r.to.address.to_string(), |f| f.name.clone())
                        });
                    rows.push((
                        format!("{} → {label} ({})", r.kind, r.to.address),
                        Selection {
                            location: r.to.clone(),
                            function: index.function_at(&r.to).map(|f| f.location.clone()),
                        },
                    ));
                }
            }
        }
        self.reference_rows = Arc::new(rows);
    }
    fn references_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let rows = self.reference_rows.clone();
        let length = rows.len();
        let list = uniform_list(
            "references",
            length,
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|n| {
                        let (label, selection) = rows[n].clone();
                        div()
                            .id(("xref", n))
                            .h(px(28.))
                            .px_3()
                            .flex()
                            .items_center()
                            .role(Role::Button)
                            .aria_label(SharedString::from(label.clone()))
                            .cursor_pointer()
                            .hover(|style| style.bg(rgb(PANEL)))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.input("follow_reference", window);
                                this.visit(selection.clone(), cx);
                            }))
                            .child(label)
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .h_full();
        div()
            .id("reference-pane")
            .h(px(if self.references_open { 132. } else { 28. }))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(rgb(0x1c1c1f))
            .child(
                div()
                    .h(px(30.))
                    .px_3()
                    .flex()
                    .items_center()
                    .text_color(rgb(MUTED))
                    .w_full()
                    .id("toggle-references")
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "{} references, {}",
                        length,
                        if self.references_open {
                            "expanded"
                        } else {
                            "collapsed"
                        }
                    )))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.references_open = !this.references_open;
                        cx.notify();
                    }))
                    .child(format!(
                        "{}  References",
                        if self.references_open { "⌄" } else { "›" }
                    ))
                    .child(
                        div()
                            .ml(px(8.))
                            .text_size(px(10.))
                            .text_color(rgb(MUTED))
                            .child(length.to_string()),
                    ),
            )
            .when(self.references_open, |pane| {
                pane.child(div().flex_1().min_h_0().child(if length == 0 {
                    div()
                        .px_3()
                        .text_color(rgb(MUTED))
                        .child("No references in indexed code")
                        .into_any_element()
                } else {
                    list.into_any_element()
                }))
            })
            .into_any_element()
    }
}
impl Render for Workbench {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let name = self
            .path
            .as_ref()
            .and_then(|p| p.file_name())
            .map_or("Lithosphere".into(), |p| p.to_string_lossy().into_owned());
        let selection = if self.effective_view() == View::Data {
            self.data
                .selection
                .as_ref()
                .map_or("No byte selection".into(), |r| {
                    format!("{}:{} · {} bytes", r.at.space, r.at.address, r.length)
                })
        } else {
            self.navigation
                .current()
                .map_or("No selection".into(), |s| {
                    format!("{}:{}", s.location.space, s.location.address)
                })
        };
        let status = match self.gate.state {
            JobState::Running(_) => {
                if self.effective_view() == View::Data {
                    "Inspecting…"
                } else if self.effective_view() == View::Patch {
                    "Working…"
                } else {
                    "Analyzing…"
                }
            }
            JobState::Cancelled(_) => "Cancelled",
            _ if self.index.as_ref().is_some_and(|index| !index.complete) => "Index partial",
            _ => "",
        };
        let sidebar = self.sidebar_view(cx);
        let is_comparison = self.effective_view() == View::Compare;
        let is_patch = self.effective_view() == View::Patch;
        let is_language = self.effective_view() == View::Languages;
        let is_debugger = self.effective_view() == View::Debugger;
        let is_investigation = self.effective_view() == View::Investigations;
        let is_changes = self.effective_view() == View::Changes;
        let is_data = self.effective_view() == View::Data
            || is_comparison
            || is_patch
            || is_language
            || is_debugger
            || is_investigation;
        let is_data = is_data || is_changes;
        let listing = if is_changes {
            self.changes_view(cx)
        } else if is_investigation {
            self.investigation_view(cx)
        } else if is_debugger {
            self.runtime_view(window, cx)
        } else if is_language {
            self.language_view(window, cx)
        } else if is_patch {
            self.patch_view(cx)
        } else if is_comparison {
            self.comparison_view(cx)
        } else if is_data {
            self.data_view(window, cx)
        } else {
            self.listing(window, cx)
        };
        let references = self.references_view(cx);
        let diagnostic = if is_data {
            None
        } else {
            self.active_review()
                .and_then(|r| r.diagnostic.clone())
                .map(|e| e.to_string())
        };
        let annotation_lines = self
            .project
            .as_ref()
            .and_then(|p| {
                self.navigation
                    .current()
                    .map(|s| p.annotations(s.function.as_ref().unwrap_or(&s.location)))
            })
            .unwrap_or(&[]);
        let annotations = div()
            .px(px(20.))
            .when(!annotation_lines.is_empty(), |line| line.pb(px(6.)))
            .flex()
            .flex_col()
            .text_size(px(10.))
            .text_color(rgb(MUTED))
            .children(annotation_lines.iter().enumerate().map(|(n, line)| {
                div()
                    .id(("annotation", n))
                    .role(Role::Label)
                    .aria_label(SharedString::from(line.clone()))
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(line.clone())
            }));
        let project_status = self
            .project
            .as_ref()
            .map(|p| format!("Project revision {}", p.revision))
            .unwrap_or_default();
        let toolbar = self.toolbar(name, window, cx);
        let preview_bar = self.preview_bar(cx);
        let tabs = self.view_tabs(cx);
        let heading = self.function_heading();
        let inspector = (!is_data && self.details_visible(window)).then(|| self.inspector(cx));
        let root = div()
            .id("workbench")
            .key_context("Workbench")
            .track_focus(&self.root_focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(PANEL))
            .text_color(rgb(TEXT))
            .font_family(".SystemUIFont")
            .text_size(px(13.))
            .on_action(cx.listener(|this, _: &CloseWindow, window, cx| {
                if this.can_close(cx) {
                    window.remove_window();
                }
            }))
            .on_action(cx.listener(|this, _: &NewWindow, _, cx| {
                if let Err(error) =
                    crate::open_workbench_window(cx, this.trace.clone(), None, this.preview.clone())
                {
                    this.error = Some(error);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &Commands, w, cx| this.open_commands(w, cx)))
            .on_action(cx.listener(|this, _: &ToggleSplit, w, cx| this.toggle_split(w, cx)))
            .on_action(cx.listener(|this, _: &CodeNext, w, cx| this.code_step(true, w, cx)))
            .on_action(cx.listener(|this, _: &CodePrevious, w, cx| this.code_step(false, w, cx)))
            .on_action(cx.listener(|this, _: &CopyCode, w, cx| this.copy_code(w, cx)))
            .on_action(cx.listener(|this, _: &ChangeNext, w, cx| {
                if this.annotations.focus.is_focused(w) {
                    this.changes_step(true, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ChangePrevious, w, cx| {
                if this.annotations.focus.is_focused(w) {
                    this.changes_step(false, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Changes, w, cx| this.set_view(View::Changes, w, cx)))
            .on_action(cx.listener(|this, _: &EditName, w, cx| {
                this.edit_annotation(lithosphere_app::project::Field::Name, w, cx)
            }))
            .on_action(cx.listener(|this, _: &EditComment, w, cx| {
                this.edit_annotation(lithosphere_app::project::Field::Comment, w, cx)
            }))
            .on_action(cx.listener(|this, _: &EditType, w, cx| {
                this.edit_annotation(lithosphere_app::project::Field::Type, w, cx)
            }))
            .on_action(cx.listener(|this, _: &CompactWindow, window, cx| {
                this.input("compact_window", window);
                window.resize(size(px(900.), px(650.)));
                this.event("window_size", json!({"width":900,"height":650}));
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &WideWindow, window, cx| {
                this.input("wide_window", window);
                window.resize(size(px(1440.), px(900.)));
                this.event("window_size", json!({"width":1440,"height":900}));
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Retry, _, cx| {
                if let Some(path) = this.path.clone() {
                    this.open_path(path, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Open, window, cx| this.choose_file(window, cx)))
            .on_action(cx.listener(|this, _: &Back, window, cx| {
                this.history_move(false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Forward, window, cx| {
                this.history_move(true, window, cx);
            }))
            .on_action(
                cx.listener(|this, _: &Pseudocode, w, cx| this.set_view(View::Pseudocode, w, cx)),
            )
            .on_action(
                cx.listener(|this, _: &Assembly, w, cx| this.set_view(View::Assembly, w, cx)),
            )
            .on_action(
                cx.listener(|this, _: &Debugger, w, cx| this.set_view(View::Debugger, w, cx)),
            )
            .on_action(
                cx.listener(|this, _: &DebugContinue, _, cx| this.debugger_control("continue", cx)),
            )
            .on_action(
                cx.listener(|this, _: &DebugPause, _, cx| this.debugger_control("pause", cx)),
            )
            .on_action(
                cx.listener(|this, _: &DebugStep, _, cx| this.debugger_control("step_in", cx)),
            )
            .on_action(cx.listener(|this, _: &DebugNext, _, cx| this.debugger_control("next", cx)))
            .on_action(
                cx.listener(|this, _: &DebugOut, _, cx| this.debugger_control("step_out", cx)),
            )
            .on_action(cx.listener(|this, _: &DebugClose, _, cx| this.debugger_close(cx)))
            .on_action(cx.listener(|this, _: &Bytes, w, cx| this.set_view(View::Bytes, w, cx)))
            .on_action(cx.listener(|this, _: &Graph, w, cx| this.set_view(View::Graph, w, cx)))
            .on_action(cx.listener(|this, _: &Types, w, cx| this.set_view(View::Types, w, cx)))
            .on_action(cx.listener(|this, _: &Data, w, cx| this.set_view(View::Data, w, cx)))
            .on_action(cx.listener(|this, _: &Compare, w, cx| this.set_view(View::Compare, w, cx)))
            .on_action(cx.listener(|this, _: &Patches, w, cx| this.set_view(View::Patch, w, cx)))
            .on_action(
                cx.listener(|this, _: &Languages, w, cx| this.set_view(View::Languages, w, cx)),
            )
            .on_action(cx.listener(|this, _: &Investigations, w, cx| {
                this.set_view(View::Investigations, w, cx)
            }))
            .on_action(cx.listener(|this, _: &InvestigationNext, w, cx| {
                if this.investigations.focus.is_focused(w) {
                    this.investigation_step(true, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &InvestigationPrevious, w, cx| {
                if this.investigations.focus.is_focused(w) {
                    this.investigation_step(false, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &NextByte, _, cx| this.data_step(true, cx)))
            .on_action(cx.listener(|this, _: &PreviousByte, _, cx| this.data_step(false, cx)))
            .on_action(
                cx.listener(|this, _: &Functions, w, cx| {
                    this.set_sidebar(Sidebar::Functions, w, cx)
                }),
            )
            .on_action(
                cx.listener(|this, _: &Strings, w, cx| this.set_sidebar(Sidebar::Strings, w, cx)),
            )
            .on_action(cx.listener(|this, _: &Filter, w, cx| {
                this.input("focus_filter", w);
                if this.effective_view() == View::Languages {
                    this.languages.query.read(cx).focus_handle(cx).focus(w, cx);
                } else if this.effective_view() == View::Changes {
                    this.annotations
                        .query
                        .read(cx)
                        .focus_handle(cx)
                        .focus(w, cx);
                } else if this.effective_view() == View::Investigations {
                    this.investigations
                        .query
                        .read(cx)
                        .focus_handle(cx)
                        .focus(w, cx);
                } else if this.effective_view() == View::Data {
                    this.data_focus_search(w, cx);
                } else {
                    this.filter.read(cx).focus_handle(cx).focus(w, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &AddressEntry, w, cx| {
                this.input("focus_address", w);
                this.address.read(cx).focus_handle(cx).focus(w, cx);
                w.dispatch_action(Box::new(gpui_component::input::SelectAll), cx);
            }))
            .on_action(cx.listener(|this, _: &Go, w, cx| this.go_address(w, cx)))
            .on_action(cx.listener(|this, _: &Cancel, w, cx| this.cancel(w, cx)))
            .on_action(cx.listener(|this, _: &ToggleDetails, w, cx| this.toggle_details(w, cx)))
            .on_action(cx.listener(|this, _: &ToggleState, w, cx| this.toggle_state(w, cx)))
            .on_action(cx.listener(|this, _: &IncreaseCodeSize, w, cx| {
                this.set_code_size(this.code_size_step.saturating_add(1), w, cx)
            }))
            .on_action(cx.listener(|this, _: &DecreaseCodeSize, w, cx| {
                this.set_code_size(this.code_size_step.saturating_sub(1), w, cx)
            }))
            .on_action(cx.listener(|this, _: &ResetCodeSize, w, cx| this.set_code_size(0, w, cx)))
            .on_action(cx.listener(|this, _: &ToggleReferences, _, cx| {
                this.references_open = !this.references_open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NextRow, w, cx| {
                if this.effective_view() == View::Languages {
                    this.language_step(true, cx);
                    return;
                }
                this.cursor = (this.cursor + 1).min(this.filtered.len().saturating_sub(1));
                this.list_scroll
                    .scroll_to_item(this.cursor, ScrollStrategy::Center);
                this.select_row(this.cursor, w, cx);
            }))
            .on_action(cx.listener(|this, _: &PreviousRow, w, cx| {
                if this.effective_view() == View::Languages {
                    this.language_step(false, cx);
                    return;
                }
                this.cursor = this.cursor.saturating_sub(1);
                this.list_scroll
                    .scroll_to_item(this.cursor, ScrollStrategy::Center);
                this.select_row(this.cursor, w, cx);
            }))
            .on_action(
                cx.listener(|this, _: &ActivateRow, w, cx| this.select_row(this.cursor, w, cx)),
            )
            .on_action(cx.listener(|this, _: &CaptureTimings, w, _| this.capture(w)))
            .on_action(cx.listener(|this, _: &RecordedNext, _, cx| this.recordings_step(true, cx)))
            .on_action(
                cx.listener(|this, _: &RecordedPrevious, _, cx| this.recordings_step(false, cx)),
            )
            .on_action(
                cx.listener(|this, _: &RecordedOriginal, _, cx| {
                    this.recordings_original(false, cx)
                }),
            )
            .on_action(cx.listener(|_, _: &TabNext, w, cx| w.focus_next(cx)))
            .on_action(cx.listener(|_, _: &TabPrevious, w, cx| w.focus_prev(cx)))
            .on_action(cx.listener(|this, _: &Quit, w, cx| {
                this.capture(w);
                cx.defer(crate::request_quit);
            }))
            .child(toolbar)
            .when_some(preview_bar, |root, bar| root.child(bar))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .pb(px(8.))
                    .pr(px(8.))
                    .when(!is_data, |pane| pane.child(sidebar))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .rounded(px(10.))
                            .overflow_hidden()
                            .bg(rgb(BG))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(tabs)
                                    .when(!is_data, |pane| pane.child(heading).child(annotations))
                                    .child(div().flex_1().min_h_0().child(listing))
                                    .when(!is_data, |pane| pane.child(references)),
                            )
                            .when_some(inspector, |pane, inspector| pane.child(inspector)),
                    ),
            )
            .child(
                div()
                    .h(px(24.))
                    .flex_shrink_0()
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .text_size(px(10.))
                    .text_color(rgb(MUTED))
                    .child(
                        accessible_text("current-source-selection", selection)
                            .font_family("Menlo")
                            .flex_1(),
                    )
                    .when(self.code_size_step > 0, |bar| {
                        bar.child(accessible_text(
                            "code-text-size",
                            format!("Code text {}%", (self.code_scale() * 100.) as u32),
                        ))
                    })
                    .when(self.debugger.snapshot.is_some(), |bar| {
                        bar.child(
                            command("Debug session")
                                .tooltip(shortcut_label("Return to live debugger · ⌘0"))
                                .on_click(cx.listener(|this, _, w, cx| {
                                    this.set_view(View::Debugger, w, cx)
                                })),
                        )
                    })
                    .when_some(self.debugger.last_mapping.as_ref(), |bar, mapping| {
                        bar.child(
                            div()
                                .id("debug-byte-agreement")
                                .role(Role::Label)
                                .aria_label(if mapping["runtime_byte_agreement"] == true {
                                    "Live bytes match original"
                                } else {
                                    "Original static bytes; live agreement not established"
                                })
                                .child(if mapping["runtime_byte_agreement"] == true {
                                    "Live bytes match original"
                                } else {
                                    "Original static bytes; live agreement not established"
                                }),
                        )
                    })
                    .child(
                        div()
                            .id("project-revision")
                            .role(Role::Label)
                            .aria_label(SharedString::from(project_status.clone()))
                            .child(project_status),
                    )
                    .child(
                        div()
                            .id("job-status")
                            .role(Role::Label)
                            .aria_label(status)
                            .child(status),
                    )
                    .when(matches!(self.gate.state, JobState::Running(_)), |bar| {
                        bar.child(
                            command("Cancel analysis")
                                .disabled(self.data.mutating)
                                .on_click(cx.listener(|this, _, w, cx| this.cancel(w, cx))),
                        )
                    }),
            );
        let root = if let Some(error) = self.error.as_ref().or(diagnostic.as_ref()) {
            root.child(
                div()
                    .id("analysis-diagnostic")
                    .role(Role::Label)
                    .aria_label(error.clone())
                    .px_3()
                    .py_2()
                    .bg(rgb(0x493b32))
                    .child(error.clone()),
            )
        } else {
            root
        };
        let _ = window;
        root
    }
}
impl Drop for Workbench {
    fn drop(&mut self) {
        self.gate.cancel();
    }
}

fn shortcut_label(value: &str) -> String {
    if cfg!(target_os = "macos") {
        value.to_owned()
    } else {
        value
            .replace('⌘', "Ctrl+")
            .replace('⌥', "Alt+")
            .replace('⇧', "Shift+")
    }
}
pub fn bind_keys(cx: &mut App) {
    // Static explicit modifiers keep GPUI's native menu equivalents and focused
    // component shortcuts consistent with the platform's primary modifier.
    macro_rules! primary_key {
        ($suffix:literal, $action:expr, $context:expr) => {{
            #[cfg(target_os = "macos")]
            let key = concat!("cmd-", $suffix);
            #[cfg(not(target_os = "macos"))]
            let key = concat!("ctrl-", $suffix);
            KeyBinding::new(key, $action, $context)
        }};
    }
    cx.bind_keys([
        primary_key!("o", Open, Some("Workbench")),
        primary_key!("n", NewWindow, Some("Workbench")),
        primary_key!("k", Commands, Some("Workbench")),
        KeyBinding::new("down", ChangeNext, Some("ChangeHistory")),
        KeyBinding::new("up", ChangePrevious, Some("ChangeHistory")),
        primary_key!("alt-h", Changes, Some("Workbench")),
        primary_key!("shift-n", EditName, Some("Workbench")),
        primary_key!("shift-t", EditType, Some("Workbench")),
        primary_key!("\\", ToggleSplit, Some("Workbench")),
        KeyBinding::new("down", CodeNext, Some("CodeListing")),
        KeyBinding::new("up", CodePrevious, Some("CodeListing")),
        primary_key!("c", CopyCode, Some("CodeListing")),
        primary_key!("+", IncreaseCodeSize, Some("Workbench")),
        primary_key!("=", IncreaseCodeSize, Some("Workbench")),
        primary_key!("-", DecreaseCodeSize, Some("Workbench")),
        primary_key!("i", ToggleDetails, Some("Workbench")),
        primary_key!("shift-s", ToggleState, Some("Workbench")),
        primary_key!("alt-r", ToggleReferences, Some("Workbench")),
        primary_key!("w", CloseWindow, Some("Workbench")),
        primary_key!("alt-9", CompactWindow, Some("Workbench")),
        primary_key!("alt-0", WideWindow, Some("Workbench")),
        primary_key!("r", Retry, Some("Workbench")),
        primary_key!("[", Back, Some("Workbench")),
        primary_key!("]", Forward, Some("Workbench")),
        primary_key!("1", Pseudocode, Some("Workbench")),
        primary_key!("2", Assembly, Some("Workbench")),
        primary_key!("3", Bytes, Some("Workbench")),
        primary_key!("4", Graph, Some("Workbench")),
        primary_key!("5", Types, Some("Workbench")),
        primary_key!("6", Data, Some("Workbench")),
        primary_key!("7", Compare, Some("Workbench")),
        primary_key!("8", Patches, Some("Workbench")),
        primary_key!("9", Languages, Some("Workbench")),
        primary_key!("0", Debugger, Some("Workbench")),
        primary_key!("alt-i", Investigations, Some("Workbench")),
        KeyBinding::new("down", InvestigationNext, Some("Investigations")),
        KeyBinding::new("up", InvestigationPrevious, Some("Investigations")),
        KeyBinding::new("f5", DebugContinue, Some("Workbench")),
        KeyBinding::new("f6", DebugPause, Some("Workbench")),
        KeyBinding::new("f10", DebugNext, Some("Workbench")),
        KeyBinding::new("f11", DebugStep, Some("Workbench")),
        KeyBinding::new("shift-f11", DebugOut, Some("Workbench")),
        KeyBinding::new("shift-f5", DebugClose, Some("Workbench")),
        KeyBinding::new("down", NextRow, Some("LanguageRecords")),
        KeyBinding::new("up", PreviousRow, Some("LanguageRecords")),
        KeyBinding::new("right", NextByte, Some("Data")),
        KeyBinding::new("left", PreviousByte, Some("Data")),
        primary_key!("f", Filter, Some("Workbench")),
        primary_key!("l", AddressEntry, Some("Workbench")),
        primary_key!(".", Cancel, Some("Workbench")),
        primary_key!("shift-p", CaptureTimings, Some("Workbench")),
        primary_key!("alt-1", Functions, Some("Workbench")),
        primary_key!("alt-2", Strings, Some("Workbench")),
        primary_key!("q", Quit, None),
        KeyBinding::new("down", NextRow, Some("Catalog")),
        KeyBinding::new("up", PreviousRow, Some("Catalog")),
        KeyBinding::new("enter", ActivateRow, Some("Catalog")),
        KeyBinding::new("down", RecordedNext, Some("RecordedCalls")),
        KeyBinding::new("up", RecordedPrevious, Some("RecordedCalls")),
        KeyBinding::new("enter", RecordedOriginal, Some("RecordedCalls")),
        KeyBinding::new("tab", TabNext, Some("Workbench")),
        KeyBinding::new("shift-tab", TabPrevious, Some("Workbench")),
    ]);
}
