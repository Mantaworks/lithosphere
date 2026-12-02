//! Read-only retained runtime calls. No SDK, process or file I/O runs on the UI thread.
use super::*;
use lithosphere_app::{instrumentation as runtime, review::Cancellation};

pub(super) struct State {
    pub active: bool,
    pub catalog: Option<Arc<Value>>,
    page: Option<Arc<Value>>,
    selected: usize,
    offset: usize,
    identities: bool,
    focus: FocusHandle,
    scroll: UniformListScrollHandle,
    detail_scroll: ScrollHandle,
    error: Option<String>,
    folder: Option<PathBuf>,
}
impl State {
    pub fn new(cx: &mut App) -> Self {
        Self {
            active: false,
            catalog: None,
            page: None,
            selected: 0,
            offset: 0,
            identities: false,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            detail_scroll: ScrollHandle::new(),
            error: None,
            folder: None,
        }
    }
    pub fn reset(&mut self) {
        self.catalog = None;
        self.page = None;
        self.selected = 0;
        self.offset = 0;
        self.detail_scroll = ScrollHandle::new();
        self.error = None;
        self.folder = None;
    }
    fn id(&self) -> Option<String> {
        self.page
            .as_ref()?
            .get("recording")?
            .get("id")?
            .as_str()
            .map(str::to_owned)
    }
    fn events(&self) -> &[Value] {
        self.page
            .as_ref()
            .and_then(|p| p["events"].as_array())
            .map_or(&[], Vec::as_slice)
    }
}
#[derive(Clone)]
struct Snapshot {
    path: PathBuf,
    project: String,
    revision: Address,
    artifact: String,
}
impl Snapshot {
    fn check(&self, cancel: &Cancellation) -> Result<()> {
        cancel.check()?;
        let info = lithosphere_app::project::Project::open(&self.path)?.info()?;
        if info.identity != self.project || info.revision != self.revision {
            return Err(Error::new(
                "revision_conflict",
                "Project changed; reload before navigating recorded calls",
            ));
        }
        Ok(())
    }
}
struct Reply {
    catalog: Arc<Value>,
    page: Option<Arc<Value>>,
    jump: Option<(Location, bool)>,
}
fn convert(error: runtime::Error) -> Error {
    Error::new(error.code, error.message)
}
fn label(id: impl Into<ElementId>, value: impl Into<SharedString>) -> Stateful<Div> {
    let value = value.into();
    div()
        .id(id)
        .role(Role::Label)
        .aria_label(value.clone())
        .child(value)
}
fn note(value: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(value.into())
}
fn button(id: impl Into<ElementId>, value: impl Into<SharedString>) -> Button {
    Button::new(id).label(value).ghost().small()
}
fn short(id: &str) -> String {
    id.chars()
        .rev()
        .take(8)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}
fn title(record: &Value) -> String {
    format!(
        "{} retained · {} · {}",
        record["retained"],
        record["state"].as_str().unwrap_or("unknown"),
        short(record["id"].as_str().unwrap_or(""))
    )
}
fn word(value: &str) -> String {
    runtime::number(value)
        .map(|n| format!("{value}  ({n})"))
        .unwrap_or_else(|_| value.into())
}
fn hash_lines(value: &str) -> String {
    value
        .as_bytes()
        .chunks(32)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

impl Workbench {
    fn recordings_choose_folder(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Open this project's .observations folder".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = receiver.await;
            let _ = this.update(cx, |this, cx| {
                if this.path.as_ref() != Some(&path) {
                    return;
                }
                match result {
                    Ok(Ok(Some(paths))) => {
                        if let Some(folder) = paths.first() {
                            this.recordings.folder = Some(folder.clone());
                            this.recordings_load(None, 0, None, cx);
                        }
                    }
                    Ok(Ok(None)) => {}
                    _ => {
                        this.recordings.error =
                            Some("Could not open folder picker; try again".into())
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn recordings_load(
        &mut self,
        wanted: Option<String>,
        offset: usize,
        jump: Option<(String, bool)>,
        cx: &mut Context<Self>,
    ) {
        if self.data.mutating {
            return;
        }
        let (Some(image), Some(project), Some(path)) = (
            self.artifact.clone(),
            self.project.as_ref(),
            self.path.clone(),
        ) else {
            self.recordings.error =
                Some("Open a project to inspect its saved runtime recordings".into());
            cx.notify();
            return;
        };
        let snapshot = Snapshot {
            path,
            project: project.identity.clone(),
            revision: project.revision,
            artifact: project.artifact.clone(),
        };
        let navigation = jump.is_some();
        let selected = self.recordings.selected;
        let keep_selection = wanted == self.recordings.id() && offset == self.recordings.offset;
        let previous = self.recordings.id();
        let cached = if wanted.is_some() {
            self.recordings.catalog.clone()
        } else {
            None
        };
        let approved_folder = self.recordings.folder.clone();
        let ticket = match self.gate.begin() {
            Ok(t) => t,
            Err(e) => {
                self.recordings.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        self.recordings.error = None;
        let (send, receive) = async_channel::bounded(1);
        let submitted=self.worker.as_ref().ok_or_else(||Error::new("worker_start","Recording reader unavailable")).and_then(|worker|worker.submit(ticket.clone(),move|cancel|{
            let result=(||{
                snapshot.check(cancel)?;
                let mut sidecar = snapshot.path.as_os_str().to_os_string();
                sidecar.push(".observations");
                let sidecar = PathBuf::from(sidecar);
                if let Some(folder) = approved_folder {
                    let expected = std::fs::canonicalize(&sidecar).map_err(|e|Error::new("recording_access",e.to_string()))?;
                    let selected = std::fs::canonicalize(folder).map_err(|e|Error::new("recording_access",e.to_string()))?;
                    if expected != selected { return Err(Error::new("recording_access","Choose the .observations folder beside this project")); }
                } else if sidecar.exists() {
                    // A file-panel selection grants the project file, not necessarily
                    // its sibling directory. Do not enter a potentially blocked
                    // macOS directory open before explicit folder selection.
                    return Err(Error::new("recording_access","Open this project's .observations folder to review saved calls"));
                }
                let identity=runtime::identity(snapshot.project.clone(),snapshot.revision,snapshot.artifact.clone(),&image)?;
                let service=runtime::Service::new(runtime::store::Store::for_project(&snapshot.path));
                let catalog=match cached{Some(v)=>v,None=>Arc::new(service.inspect(&identity,runtime::ReadRequest::List{offset:0,limit:64}).map_err(convert)?)};
                let records=catalog["records"].as_array().ok_or_else(||Error::new("recording_schema","Missing recording catalog"))?;
                let id=wanted.or(previous).filter(|id|records.iter().any(|r|r["id"]==*id)).or_else(||records.first()?.get("id")?.as_str().map(str::to_owned));
                let page=id.map(|recording_id|service.inspect(&identity,runtime::ReadRequest::Inspect{recording_id,offset,limit:64,thread_id:None,hook:None}).map(Arc::new).map_err(convert)).transpose()?;
                let jump=if let Some((runtime_address,code))=jump {
                    let data=page.as_ref().ok_or_else(||Error::new("recording_missing","Recording is no longer available"))?;
                    if data["recording"]["identity_matches"]!=true{return Err(Error::new("stale_recording","Historical recording has a different artifact, mapping or project revision"));}
                    let module:runtime::Module=serde_json::from_value(data["module"].clone()).map_err(|e|Error::new("recording_schema",e.to_string()))?;
                    let address=module.map(runtime::number(&runtime_address).map_err(convert)?).ok_or_else(||Error::new("recording_mapping","Frame is outside the recorded executable module"))?;
                    let at=Location{space:"virtual".into(),address:Address(address)};
                    image.image().read_memory(&at,4)?;
                    Some((at,code))
                }else{None};
                snapshot.check(cancel)?;cancel.check()?;Ok(Reply{catalog,page,jump})
            })();let _=send.send_blocking(result);
        }));
        if let Err(e) = submitted {
            self.gate.finish(&ticket, false);
            self.recordings.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.event(
            "recordings_started",
            json!({"offset":offset,"navigation":navigation}),
        );
        self.task=Some(cx.spawn(async move|this,cx|{
            let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","Recording reader did not return a result")));
            let _=this.update(cx,|this,cx|{
                if !this.gate.finish(&ticket,result.is_ok()){return;}
                match result {
                    Ok(reply)=>{
                        this.event("recordings_finished",json!({"total":reply.catalog["total"],"recording":reply.page.as_ref().map(|p|&p["recording"]),"page_hash":reply.page.as_ref().map(|p|&p["content_sha256"]),"offset":offset,"jump":reply.jump.as_ref().map(|(at,_)|at)}));
                        this.recordings.catalog=Some(reply.catalog);this.recordings.page=reply.page;this.recordings.offset=offset;this.recordings.selected=if keep_selection{selected.min(this.recordings.events().len().saturating_sub(1))}else{0};if !keep_selection{this.recordings.scroll=UniformListScrollHandle::new();this.recordings.detail_scroll=ScrollHandle::new();}
                        if let Some((at,code))=reply.jump {
                            let function=this.index.as_ref().and_then(|i|i.function_at(&at)).map(|f|f.location.clone());
                            this.view=if code{View::Pseudocode}else{View::Assembly};
                            this.visit(Selection{location:at,function},cx);
                            let window=this.debugger.window_handle();let focus=this.root_focus.clone();
                            cx.defer(move|cx|{let _=cx.update_window(window,move|_,window,cx|{focus.focus(window,cx);});});
                        }
                    },
                    Err(e)=>{this.event("recordings_failed",json!({"code":e.code,"message":e.message}));this.recordings.error=Some(e.to_string());}
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    pub(super) fn recordings_original(&mut self, code: bool, cx: &mut Context<Self>) {
        if self.recordings.error.is_some() {
            return;
        }
        let Some(event) = self.recordings.events().get(self.recordings.selected) else {
            return;
        };
        let Some(address) = event["location"]["runtime"].as_str().map(str::to_owned) else {
            return;
        };
        self.recordings_load(
            self.recordings.id(),
            self.recordings.offset,
            Some((address, code)),
            cx,
        );
    }
    pub(super) fn recordings_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let count = self.recordings.events().len();
        self.recordings.selected = if forward {
            (self.recordings.selected + 1).min(count.saturating_sub(1))
        } else {
            self.recordings.selected.saturating_sub(1)
        };
        self.recordings
            .scroll
            .scroll_to_item(self.recordings.selected, ScrollStrategy::Center);
        self.recordings.detail_scroll = ScrollHandle::new();
        self.event("recording_call_selected",json!({"row":self.recordings.selected,"event":self.recordings.events().get(self.recordings.selected),"input":"keyboard"}));
        cx.notify();
    }
    fn recording_choice(&self, cx: &mut Context<Self>) -> AnyElement {
        let rows = self
            .recordings
            .catalog
            .as_ref()
            .and_then(|c| c["records"].as_array())
            .cloned()
            .unwrap_or_default();
        let text = self
            .recordings
            .page
            .as_ref()
            .map(|p| title(&p["recording"]))
            .unwrap_or_else(|| "Choose recording".into());
        let owner = cx.entity().downgrade();
        button("recording-choice", text)
            .accessibility_label("Choose saved runtime recording")
            .disabled(rows.is_empty())
            .dropdown_menu(move |mut menu, _, _| {
                for record in &rows {
                    let Some(id) = record["id"].as_str().map(str::to_owned) else {
                        continue;
                    };
                    let owner = owner.clone();
                    menu = menu.item(PopupMenuItem::new(title(record)).on_click(
                        move |_, _, app| {
                            let _ = owner.update(app, |this, cx| {
                                this.recordings_load(Some(id.clone()), 0, None, cx)
                            });
                        },
                    ));
                }
                menu
            })
            .into_any_element()
    }
    fn recordings_detail(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(page) = &self.recordings.page else {
            return label(
                "recordings-empty",
                if self.recordings.error.is_some() {
                    "Recording inspection unavailable. Correct the error and refresh."
                } else if matches!(self.gate.state, JobState::Running(_)) {
                    "Reading recordings…"
                } else {
                    "No saved recordings. Captures made through the CLI or agent appear here."
                },
            )
            .text_size(px(11.))
            .text_color(rgb(MUTED))
            .p_4()
            .into_any_element();
        };
        let record = &page["recording"];
        let matched = record["identity_matches"] == true;
        let mut detail = div().flex().flex_col().gap_2().p_3();
        if !matched {
            detail = detail.child(
                label(
                    "recording-stale",
                    "Historical recording · identity differs from this project revision",
                )
                .text_color(rgb(0xd1b787)),
            );
        }
        if record["loss_unknown"] == true {
            detail = detail.child(
                label("recording-incomplete", "Capture completeness is unknown")
                    .text_color(rgb(0xd1b787)),
            );
        }
        if let Some(event) = self.recordings.events().get(self.recordings.selected) {
            detail = detail
                .child(
                    label(
                        "recorded-call-name",
                        format!(
                            "{} · call {}",
                            event["hook"].as_str().unwrap_or("Call"),
                            event["sequence"]
                        ),
                    )
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(14.)),
                )
                .child(note(format!(
                    "Thread {} · {}",
                    event["thread_id"],
                    event["location"]["static_address"]
                        .as_str()
                        .unwrap_or("unmapped")
                )))
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .child(
                            button("recorded-assembly", "Assembly")
                                .accessibility_label("Inspect recorded call in original assembly")
                                .disabled(!matched || self.recordings.error.is_some())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.recordings_original(false, cx)
                                })),
                        )
                        .child(
                            button("recorded-pseudocode", "Pseudocode")
                                .accessibility_label("Inspect recorded call in original pseudocode")
                                .disabled(!matched || self.recordings.error.is_some())
                                .on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.recordings_original(true, cx)
                                    }),
                                ),
                        ),
                )
                .child(note("Arguments · raw native words"));
            for (index, arg) in event["arguments"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                detail = detail.child(
                    label(
                        ("recorded-argument", index),
                        format!("a{index}  {}", word(arg.as_str().unwrap_or("?"))),
                    )
                    .aria_label(format!(
                        "Captured argument {index}: {}",
                        word(arg.as_str().unwrap_or("?"))
                    ))
                    .font_family("Menlo")
                    .text_size(px(11.5)),
                );
            }
            detail = detail.child(note("Return")).child(
                label(
                    "recorded-return",
                    word(event["return_value"].as_str().unwrap_or("?")),
                )
                .aria_label(format!(
                    "Captured return value: {}",
                    word(event["return_value"].as_str().unwrap_or("?"))
                ))
                .font_family("Menlo")
                .text_size(px(11.5)),
            );
            let tracing = page["options"]["hooks"]
                .as_array()
                .and_then(|hooks| hooks.iter().find(|h| h["id"] == event["hook"]))
                .and_then(|h| h["trace"].as_bool());
            let caption = if event["trace"].as_array().is_some_and(|f| !f.is_empty()) {
                "Call trace · accurate unwind"
            } else if tracing == Some(false) {
                "Call trace not captured"
            } else {
                "Call trace unavailable"
            };
            detail = detail.child(
                label("recording-trace-state", caption)
                    .text_size(px(11.))
                    .text_color(rgb(MUTED)),
            );
            for (index, frame) in event["trace"].as_array().into_iter().flatten().enumerate() {
                let runtime = frame["runtime"].as_str().unwrap_or("?").to_owned();
                let mapped = frame["static_address"].as_str();
                let id = self.recordings.id();
                let offset = self.recordings.offset;
                let text = match mapped {
                    Some(at) => format!("{index}  {at}"),
                    None => format!("{index}  {runtime} · unmapped"),
                };
                detail = detail.child(
                    Button::new(("recorded-frame", index))
                        .ghost()
                        .small()
                        .child(
                            div()
                                .flex_1()
                                .font_family("Menlo")
                                .text_size(px(11.))
                                .child(text),
                        )
                        .accessibility_label(match mapped {
                            Some(at) => format!(
                                "Inspect recorded frame {index} in original assembly at {at}"
                            ),
                            None => format!("Unmapped recorded frame {index} at {runtime}"),
                        })
                        .disabled(!matched || mapped.is_none() || self.recordings.error.is_some())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.recordings_load(
                                id.clone(),
                                offset,
                                Some((runtime.clone(), false)),
                                cx,
                            )
                        })),
                );
            }
            if let Some(error) = event["trace_error"].as_str() {
                detail = detail.child(note(error.to_owned()));
            }
        }
        if self.recordings.identities {
            detail = detail.child(note("Recording identity"));
            let backend = format!(
                "{} {}",
                match page["backend"]["backend"].as_str() {
                    Some("frida-rust") => "Frida",
                    Some(name) => name,
                    None => "Instrumentation",
                },
                page["backend"]["core_version"].as_str().unwrap_or("?")
            );
            for (index, (name, value)) in [
                (
                    "Project",
                    record["identity"]["project_id"].as_str().unwrap_or("?"),
                ),
                (
                    "Revision",
                    record["identity"]["revision"].as_str().unwrap_or("?"),
                ),
                (
                    "Artifact SHA-256",
                    record["identity"]["artifact_sha256"]
                        .as_str()
                        .unwrap_or("?"),
                ),
                (
                    "Mapping SHA-256",
                    record["identity"]["mapping_sha256"].as_str().unwrap_or("?"),
                ),
                ("Backend", backend.as_str()),
            ]
            .into_iter()
            .enumerate()
            {
                detail = detail.child(
                    label(
                        ("recording-identity", index),
                        format!("{name}\n{}", hash_lines(value)),
                    )
                    .font_family("Menlo")
                    .text_size(px(10.5)),
                );
            }
        }
        div()
            .id("recording-detail")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.recordings.detail_scroll)
            .child(detail)
            .into_any_element()
    }
    fn recordings_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut view = div().size_full().min_h_0().flex().flex_col().child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .px_3()
                .py_2()
                .child(self.recording_choice(cx))
                .child(
                    button("recording-folder", "Open recordings folder")
                        .disabled(self.project.is_none())
                        .on_click(cx.listener(|this, _, _, cx| this.recordings_choose_folder(cx))),
                )
                .child(div().flex_1())
                .child(button("recording-refresh", "Refresh").on_click(cx.listener(
                    |this, _, _, cx| this.recordings_load(None, this.recordings.offset, None, cx),
                )))
                .child(
                    button("recording-identity-toggle", "Identity")
                        .selected(self.recordings.identities)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.recordings.identities = !this.recordings.identities;
                            cx.notify();
                        })),
                ),
        );
        if let Some(page) = &self.recordings.page {
            let record = &page["recording"];
            view=view.child(label("recording-counts",format!("{} retained · {} seen · {} filtered · {} dropped · {} beyond retention · {} in flight",record["retained"],record["counts"]["seen"],record["counts"]["filtered"],record["counts"]["dropped"],record["retained_dropped"],record["counts"]["in_flight"])).text_size(px(11.)).text_color(rgb(MUTED)).px_3().pb_2());
        }
        let count = self.recordings.events().len();
        let list = uniform_list(
            "recorded-calls",
            count,
            cx.processor(|this, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|index| {
                        let event = &this.recordings.events()[index];
                        let name = event["hook"].as_str().unwrap_or("Call");
                        Button::new(("recorded-call", index))
                            .ghost()
                            .small()
                            .child(
                                div()
                                    .flex_1()
                                    .font_family("Menlo")
                                    .text_size(px(11.5))
                                    .child(format!("{}  {name}", event["sequence"])),
                            )
                            .w_full()
                            .selected(this.recordings.selected == index)
                            .accessibility_label(format!(
                                "Recorded {name}, call {}, thread {}",
                                event["sequence"], event["thread_id"]
                            ))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.recordings.selected = index;
                                this.recordings.focus.focus(window, cx);
                                this.recordings.detail_scroll = ScrollHandle::new();
                                this.event(
                                    "recording_call_selected",
                                    json!({"row":index,"event":this.recordings.events()[index]}),
                                );
                                cx.notify();
                            }))
                            .into_any_element()
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.recordings.scroll)
        .h_full()
        .w(px(210.))
        .flex_shrink_0();
        view = view.child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .child(
                    div()
                        .id("recorded-call-list")
                        .key_context("RecordedCalls")
                        .track_focus(&self.recordings.focus)
                        .h_full()
                        .child(list),
                )
                .child(self.recordings_detail(cx)),
        );
        if let Some(page) = &self.recordings.page {
            let offset = self.recordings.offset;
            let total = page["filtered_total"].as_u64().unwrap_or(0) as usize;
            view = view.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .child(
                        button("recording-previous", "Previous")
                            .disabled(offset == 0)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.recordings_load(
                                    this.recordings.id(),
                                    offset.saturating_sub(64),
                                    None,
                                    cx,
                                )
                            })),
                    )
                    .child(note(format!(
                        "{}–{} of {total}",
                        if total == 0 { 0 } else { offset + 1 },
                        (offset + count).min(total)
                    )))
                    .child(
                        button("recording-next", "Next")
                            .disabled(offset + count >= total)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.recordings_load(this.recordings.id(), offset + 64, None, cx)
                            })),
                    ),
            );
        }
        if let Some(error) = &self.recordings.error {
            view = view.child(
                label("recordings-error", error.clone())
                    .text_size(px(11.))
                    .p_3()
                    .bg(rgb(0x493b32)),
            );
        }
        view.child(
            note("Runtime observations · unobserved paths remain possible")
                .px_3()
                .py_2(),
        )
        .into_any_element()
    }
    pub(super) fn runtime_view(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        div()
            .size_full()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .px_3()
                    .py_1()
                    .child(
                        button("runtime-debugger-mode", "Debugger")
                            .selected(!self.recordings.active)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.recordings.active = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        button("runtime-recordings-mode", "Recordings")
                            .selected(self.recordings.active)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.recordings.active = true;
                                this.recordings_load(None, 0, None, cx);
                            })),
                    ),
            )
            .child(div().flex_1().min_h_0().child(if self.recordings.active {
                self.recordings_view(cx)
            } else {
                self.debugger_view(window, cx)
            }))
            .into_any_element()
    }
}
