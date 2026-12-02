//! Saved investigations use the shared service; all storage/reproduction is off-thread.
use super::*;
use lithosphere_app::{agent::Scope, project::CachedAnalysis, review::Cancellation};

#[derive(serde::Deserialize)]
struct Summary {
    key: String,
    revision: Address,
    kind: String,
    label: String,
    entry: Location,
    valid: bool,
}
#[derive(serde::Deserialize)]
struct Catalog {
    items: Vec<Summary>,
    total: usize,
    offset: usize,
    next_offset: Option<usize>,
}

pub(super) struct State {
    pub(super) query: Entity<InputState>,
    page: Option<Arc<Catalog>>,
    selected: Option<String>,
    detail: Option<Arc<Detail>>,
    offset: usize,
    error: Option<String>,
    pub(super) focus: FocusHandle,
    scroll: UniformListScrollHandle,
}
impl State {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            query: cx.new(|cx| InputState::new(window, cx).placeholder("Filter investigations…")),
            page: None,
            selected: None,
            detail: None,
            offset: 0,
            error: None,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
        }
    }
    pub fn reset(&mut self) {
        self.page = None;
        self.selected = None;
        self.detail = None;
        self.offset = 0;
        self.error = None;
        self.scroll = UniformListScrollHandle::new();
    }
    fn rows(&self) -> &[Summary] {
        self.page.as_ref().map_or(&[], |p| p.items.as_slice())
    }
    fn selected_row(&self) -> Option<&Summary> {
        self.rows()
            .iter()
            .find(|r| Some(&r.key) == self.selected.as_ref())
    }
}
struct Detail {
    lines: Vec<(String, String)>,
    output: Option<String>,
    reproduced: bool,
}
fn word(value: &Value) -> String {
    value.as_str().map_or_else(
        || {
            if value.is_null() {
                "Not recorded".into()
            } else {
                value.to_string()
            }
        },
        str::to_owned,
    )
}
fn kind(value: &str) -> &str {
    match value {
        "emulation_derivation" => "Concrete emulation",
        "symbolic_investigation" => "Symbolic exploration",
        "rr_investigation" => "Historical replay",
        _ => "Saved analysis",
    }
}
fn prepare(record: &CachedAnalysis) -> Detail {
    let payload = &record.payload;
    let source = &payload["source"];
    let name = record.spec.configuration["kind"]
        .as_str()
        .unwrap_or("analysis");
    let mut lines = vec![
        ("Investigation".into(), kind(name).into()),
        ("Recorded revision".into(), word(&source["revision"])),
        (
            "Entry".into(),
            format!("{}:{}", record.spec.entry.space, record.spec.entry.address),
        ),
        ("Engine".into(), record.spec.engine.clone()),
    ];
    let output = match name {
        "emulation_derivation" => {
            lines.push((
                "Memory".into(),
                format!("Private memory at {}", word(&payload["output"]["address"])),
            ));
            lines.push((
                "Execution".into(),
                "Lithosphere's bounded machine model; no host target process".into(),
            ));
            payload["output"]["hex"].as_str().map(str::to_owned)
        }
        "symbolic_investigation" => {
            lines.push(("Stored outcome".into(), word(&payload["result"]["outcome"])));
            lines.push((
                "Assumptions".into(),
                "Result is conditional on its saved inputs, bounds and environment summaries"
                    .into(),
            ));
            None
        }
        "rr_investigation" => {
            lines.push(("Historical event".into(), word(&payload["event"])));
            lines.push(("Historical PC".into(), word(&payload["pc"])));
            lines.push((
                "State".into(),
                "Recorded execution; separate from the current live process".into(),
            ));
            payload["hex"].as_str().map(str::to_owned)
        }
        _ => {
            lines.push((
                "Preview".into(),
                "This saved format has no detailed native preview yet".into(),
            ));
            None
        }
    };
    Detail {
        lines,
        output,
        reproduced: false,
    }
}
#[derive(Clone)]
struct Stamp {
    path: PathBuf,
    scope: Scope,
}
impl Stamp {
    fn matches(&self, this: &Workbench) -> bool {
        this.path.as_ref() == Some(&self.path)
            && this.project.as_ref().is_some_and(|p| {
                p.identity == self.scope.project_id
                    && p.revision == self.scope.revision
                    && p.artifact == self.scope.artifact
            })
    }
}
enum Job {
    Catalog(usize, String),
    Inspect(String),
    Reproduce(String),
}
enum Reply {
    Catalog(Catalog),
    Detail(String, Detail),
}
fn arguments(scope: &Scope, options: Value) -> Value {
    json!({"scope":scope,"options":options,"max_ms":5000,"max_output_bytes":1048576})
}
fn inspect(
    session: &lithosphere_app::agent::Session,
    scope: &Scope,
    key: &str,
    cancel: &Cancellation,
) -> Result<CachedAnalysis> {
    let reply = session.execute(
        "analysis.result",
        arguments(scope, json!({"key":key})),
        cancel,
    )?;
    serde_json::from_value(reply["data"].clone())
        .map_err(|e| Error::new("investigation_format", e.to_string()))
}
impl Workbench {
    fn investigation_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let (Some(path), Some(project)) = (self.path.clone(), self.project.as_ref()) else {
            self.investigations.error =
                Some("Open a project to browse its saved investigations".into());
            cx.notify();
            return;
        };
        let stamp = Stamp {
            path,
            scope: Scope {
                project_id: project.identity.clone(),
                revision: project.revision,
                artifact: project.artifact.clone(),
            },
        };
        let check = stamp.clone();
        let ticket = match self.gate.begin() {
            Ok(t) => t,
            Err(e) => {
                self.investigations.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        self.investigations.error = None;
        let (send, receive) = async_channel::bounded(1);
        let submitted=self.worker.as_ref().ok_or_else(||Error::new("worker_start","Investigation reader unavailable")).and_then(|worker|worker.submit(ticket.clone(),move|cancel:&Cancellation|{
            let result=(||{cancel.check()?;let session=lithosphere_app::agent::Session::open(&stamp.path,false)?;
                match job{
                    Job::Catalog(offset,filter)=>{let result=session.execute("analysis.catalog",arguments(&stamp.scope,json!({"offset":offset,"limit":64,"filter":filter})),cancel)?;let page=serde_json::from_value(result["data"]["page"].clone()).map_err(|e|Error::new("investigation_format",e.to_string()))?;Ok(Reply::Catalog(page))},
                    Job::Inspect(key)=>{let record=inspect(&session,&stamp.scope,&key,cancel)?;Ok(Reply::Detail(key,prepare(&record)))},
                    Job::Reproduce(key)=>{
                        let record=inspect(&session,&stamp.scope,&key,cancel)?;
                        if !record.valid || record.revision!=stamp.scope.revision || record.spec.configuration["kind"]!="emulation_derivation" {return Err(Error::new("investigation_unavailable","Reload a compatible concrete investigation before reproducing it"));}
                        let result=session.execute("emulation.replay",arguments(&stamp.scope,json!({"key":key})),cancel)?;
                        if result["data"]["reproduced"]!=true {return Err(Error::new("investigation_mismatch","The saved investigation did not reproduce"));}
                        cancel.check()?;
                        let mut detail=prepare(&record);detail.reproduced=true;Ok(Reply::Detail(key,detail))
                    },
                }
            })();let _=send.send_blocking(result);
        }));
        if let Err(e) = submitted {
            self.gate.finish(&ticket, false);
            self.investigations.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.event(
            "investigation_started",
            json!({"revision":check.scope.revision}),
        );
        self.task=Some(cx.spawn(async move|this,cx|{let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","Investigation reader did not return")));let _=this.update(cx,|this,cx|{
            if !this.gate.finish(&ticket,result.is_ok())||!check.matches(this){return;}
            let mut inspect=None;
            match result{Ok(Reply::Catalog(page))=>{this.investigations.offset=page.offset;let selected=this.investigations.selected.clone().filter(|k|page.items.iter().any(|r|&r.key==k)).or_else(||page.items.first().map(|r|r.key.clone()));this.investigations.page=Some(Arc::new(page));this.investigations.selected=selected.clone();this.investigations.detail=None;inspect=selected;},Ok(Reply::Detail(key,detail))=>{if this.investigations.selected.as_ref()==Some(&key){this.investigations.detail=Some(Arc::new(detail));}},Err(e)=>this.investigations.error=Some(e.to_string())}
            this.event("investigation_finished",json!({"selected":this.investigations.selected,"error":this.investigations.error}));if let Some(key)=inspect{this.investigation_job(Job::Inspect(key),cx);}cx.notify();
        });}));
        cx.notify();
    }
    pub(super) fn investigation_load(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.investigation_job(
            Job::Catalog(
                offset,
                self.investigations.query.read(cx).value().to_string(),
            ),
            cx,
        );
    }
    fn investigation_select(&mut self, key: String, cx: &mut Context<Self>) {
        self.investigations.selected = Some(key.clone());
        self.investigations.detail = None;
        self.investigation_job(Job::Inspect(key), cx);
    }
    pub(super) fn investigation_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let rows = self.investigations.rows();
        if rows.is_empty() {
            return;
        }
        let index = rows
            .iter()
            .position(|r| Some(&r.key) == self.investigations.selected.as_ref())
            .unwrap_or(0);
        let next = if forward {
            (index + 1).min(rows.len() - 1)
        } else {
            index.saturating_sub(1)
        };
        let key = rows[next].key.clone();
        self.investigations
            .scroll
            .scroll_to_item(next, ScrollStrategy::Center);
        self.investigation_select(key, cx);
    }
    pub(super) fn investigation_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let busy = matches!(self.gate.state, JobState::Running(_));
        let rows = self.investigations.page.clone();
        let selected = self.investigations.selected.clone();
        let count = rows.as_ref().map_or(0, |p| p.items.len());
        let list = uniform_list(
            "saved-investigation-list",
            count,
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .filter_map(|index| {
                        let row = rows.as_ref()?.items.get(index)?;
                        let key = row.key.clone();
                        let clicked = key.clone();
                        let active = Some(&key) == selected.as_ref();
                        Some(
                            div()
                                .id(SharedString::from(key))
                                .role(Role::ListBoxOption)
                                .aria_label(SharedString::from(format!(
                                    "{} · {} · recorded {}",
                                    row.label,
                                    kind(&row.kind),
                                    row.revision
                                )))
                                .aria_selected(active)
                                .cursor_pointer()
                                .px(px(12.))
                                .py(px(10.))
                                .when(active, |d| d.bg(rgb(SELECTED)))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.investigations.focus.focus(window, cx);
                                    this.investigation_select(clicked.clone(), cx);
                                }))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_ellipsis()
                                        .child(row.label.clone()),
                                )
                                .child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(
                                    format!(
                                        "{} · {}",
                                        kind(&row.kind),
                                        if row.valid {
                                            "Source matches opened revision"
                                        } else {
                                            "Source revision or dependencies changed"
                                        }
                                    ),
                                ))
                                .into_any_element(),
                        )
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.investigations.scroll)
        .size_full();
        let mut detail = div()
            .flex_1()
            .min_w_0()
            .p(px(20.))
            .flex()
            .flex_col()
            .gap(px(12.));
        if let Some(row) = self.investigations.selected_row() {
            let entry = row.entry.clone();
            let valid = row.valid;
            let can_reproduce = valid && row.kind == "emulation_derivation";
            let key = row.key.clone();
            detail = detail
                .child(
                    accessible_text("saved-investigation-title", row.label.clone())
                        .text_size(px(15.)),
                )
                .child(
                    accessible_text(
                        "saved-observation-scope",
                        "Saved observations are separate from current live execution.",
                    )
                    .text_size(px(11.))
                    .text_color(rgb(MUTED)),
                );
            if let Some(preview) = self.investigations.detail.clone() {
                for (label, value) in &preview.lines {
                    detail = detail.child(
                        div()
                            .id(SharedString::from(format!("saved-detail-{label}")))
                            .role(Role::Label)
                            .aria_label(SharedString::from(format!("{label}: {value}")))
                            .flex()
                            .gap(px(12.))
                            .child(
                                div()
                                    .w(px(125.))
                                    .text_color(rgb(MUTED))
                                    .child(label.clone()),
                            )
                            .child(div().flex_1().min_w_0().child(value.clone())),
                    );
                }
                if let Some(output) = &preview.output {
                    let mut shown = output.chars().take(512).collect::<String>();
                    if output.len() > shown.len() {
                        shown.push_str(&format!("… (first 256 of {} bytes)", output.len() / 2));
                    }
                    detail = detail.child(
                        accessible_text(
                            "saved-investigation-output",
                            format!("Output bytes: {shown}"),
                        )
                        .font_family("Menlo")
                        .text_size(px(12.)),
                    );
                }
                detail = detail.child(
                    accessible_text(
                        "saved-reproduction-status",
                        if preview.reproduced {
                            "Reproduced from the saved inputs in this session"
                        } else {
                            "Stored result · not reproduced in this session"
                        },
                    )
                    .text_size(px(11.)),
                );
            }
            detail=detail.child(div().flex().gap(px(8.)).child(Button::new("investigation-static").label("Show static bytes").ghost().small().disabled(busy||!valid).on_click(cx.listener(move|this,_,_,cx|{this.view=View::Bytes;let function=this.index.as_ref().and_then(|i|i.function_at(&entry)).map(|f|f.location.clone());this.visit(Selection{location:entry.clone(),function},cx);}))).child(Button::new("investigation-reproduce").label("Reproduce").ghost().small().disabled(busy||!can_reproduce).tooltip(if can_reproduce{"Reopen and compare the saved concrete investigation"}else{"This source or optional backend is unavailable for reproduction here"}).on_click(cx.listener(move|this,_,_,cx|this.investigation_job(Job::Reproduce(key.clone()),cx)))));
        } else {
            detail = detail.child(accessible_text(
                "saved-detail-empty",
                "Select a saved investigation",
            ));
        }
        let mut body = div()
            .id("saved-investigations")
            .key_context("Investigations")
            .track_focus(&self.investigations.focus)
            .size_full()
            .flex()
            .flex_col()
            .min_h_0()
            .child(
                div()
                    .h(px(40.))
                    .flex_shrink_0()
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(accessible_text("saved-catalog-title", "Saved investigations").flex_1())
                    .child(
                        div().w(px(220.)).child(
                            Input::new(&self.investigations.query)
                                .small()
                                .aria_label("Filter saved investigations")
                                .disabled(busy),
                        ),
                    )
                    .child(
                        command("Find")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| this.investigation_load(0, cx))),
                    )
                    .child(
                        Button::new("investigations-refresh")
                            .label("Refresh")
                            .ghost()
                            .small()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.investigation_load(this.investigations.offset, cx)
                            })),
                    ),
            );
        if let Some(error) = &self.investigations.error {
            body = body.child(
                div()
                    .px(px(12.))
                    .py(px(8.))
                    .child(accessible_text("saved-catalog-error", error.clone()))
                    .child(
                        Button::new("investigations-reload-project")
                            .label("Reload project")
                            .ghost()
                            .small()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(path) = this.path.clone() {
                                    this.open_path(path, cx);
                                }
                            })),
                    ),
            );
        }
        if self.project.is_none() {
            return body
                .child(
                    accessible_text(
                        "saved-project-required",
                        "Open a project to inspect saved investigations",
                    )
                    .p(px(20.)),
                )
                .into_any_element();
        }
        if count == 0 {
            body = body.child(
                accessible_text(
                    "saved-catalog-state",
                    if busy {
                        "Loading saved investigations…"
                    } else if self.investigations.query.read(cx).value().is_empty() {
                        "No saved investigations for this artifact"
                    } else {
                        "No saved investigations match this filter"
                    },
                )
                .p(px(20.)),
            );
        } else {
            body = body.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(
                        div()
                            .id("saved-investigations-listbox")
                            .w(px(290.))
                            .flex_shrink_0()
                            .role(Role::ListBox)
                            .aria_label("Saved investigations")
                            .child(list),
                    )
                    .child(detail),
            );
        }
        let offset = self.investigations.offset;
        let next = self
            .investigations
            .page
            .as_ref()
            .and_then(|p| p.next_offset);
        let total = self.investigations.page.as_ref().map_or(0, |p| p.total);
        body.child(
            div()
                .h(px(34.))
                .px(px(12.))
                .flex()
                .items_center()
                .gap(px(10.))
                .child(
                    accessible_text(
                        "saved-catalog-count",
                        format!(
                            "{} saved · showing {}–{}",
                            total,
                            if count == 0 { 0 } else { offset + 1 },
                            offset + count
                        ),
                    )
                    .flex_1(),
                )
                .child(
                    Button::new("investigation-prev")
                        .label("Previous page")
                        .ghost()
                        .small()
                        .disabled(busy || offset == 0)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.investigation_load(offset.saturating_sub(64), cx)
                        })),
                )
                .child(
                    Button::new("investigation-next")
                        .label("Next page")
                        .ghost()
                        .small()
                        .disabled(busy || next.is_none())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(offset) = next {
                                this.investigation_load(offset, cx);
                            }
                        })),
                ),
        )
        .into_any_element()
    }
}
