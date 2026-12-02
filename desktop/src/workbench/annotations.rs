//! Native analyst editing and paged change review share the headless transactions.
use super::*;
use gpui_component::input::{Textarea, TextareaState};
use lithosphere_app::{
    agent::{Scope, Session},
    project::{ChangeSummary, Field, Project},
    review::Cancellation,
};

#[derive(serde::Deserialize)]
struct Catalog {
    items: Vec<ChangeSummary>,
    total: usize,
    offset: usize,
    next_offset: Option<usize>,
}
#[derive(Clone)]
struct Source {
    path: PathBuf,
    scope: Scope,
}
impl Source {
    fn matches(&self, this: &Workbench) -> bool {
        this.path.as_ref() == Some(&self.path)
            && this.project.as_ref().is_some_and(|p| {
                p.identity == self.scope.project_id
                    && p.revision == self.scope.revision
                    && p.artifact == self.scope.artifact
            })
    }
}
#[derive(Clone)]
struct Draft {
    source: Source,
    at: Location,
    field: Field,
}
pub(super) struct State {
    draft: Option<Draft>,
    name: Entity<InputState>,
    text: Entity<TextareaState>,
    pub(super) query: Entity<InputState>,
    catalog: Option<Arc<Catalog>>,
    selected: Option<Address>,
    detail: Option<Arc<Value>>,
    offset: usize,
    pub(super) error: Option<String>,
    notice: Option<String>,
    pub(super) focus: FocusHandle,
    scroll: UniformListScrollHandle,
}
impl State {
    pub fn new(window: &mut Window, cx: &mut Context<Workbench>) -> Self {
        Self {
            draft: None,
            name: cx.new(|cx| InputState::new(window, cx)),
            text: cx.new(|cx| TextareaState::new(window, cx)),
            query: cx.new(|cx| InputState::new(window, cx).placeholder("Filter changes…")),
            catalog: None,
            selected: None,
            detail: None,
            offset: 0,
            error: None,
            notice: None,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
        }
    }
    pub fn reset(&mut self) {
        self.draft = None;
        self.catalog = None;
        self.selected = None;
        self.detail = None;
        self.offset = 0;
        self.error = None;
        self.notice = None;
        self.scroll = UniformListScrollHandle::new();
    }
    pub fn pending(&self) -> bool {
        self.draft.is_some()
    }
}
enum Job {
    History(usize, String),
    Detail(Address, usize),
    Apply(Draft, Option<String>),
    Undo(Address),
}
enum Reply {
    History(Catalog),
    Detail(Address, Value),
    Committed(Address),
}
fn args(scope: &Scope, options: Value) -> Value {
    json!({"scope":scope,"options":options,"max_ms":5000,"max_output_bytes":1048576})
}
fn title(field: Field) -> &'static str {
    match field {
        Field::Name => "Name",
        Field::Comment => "Comment",
        Field::Type => "Type declaration",
        _ => "Analyst assertion",
    }
}
fn text(value: &Value) -> String {
    if value.is_null() {
        "No override".into()
    } else {
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    }
}
fn shorten(value: &Value) -> String {
    let full = text(value);
    let mut out = full.chars().take(500).collect::<String>();
    if out.len() < full.len() {
        out.push_str("…  (copy to read the complete value)");
    }
    out
}

impl Workbench {
    pub(super) fn edit_annotation(
        &mut self,
        field: Field,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.data.mutating {
            return;
        }
        if self.annotations.pending() {
            self.view = View::Changes;
            self.annotations.error =
                Some("Apply or cancel the current edit before starting another".into());
            cx.notify();
            return;
        }
        let (Some(path), Some(project), Some(selection)) = (
            self.path.clone(),
            self.project.as_ref(),
            self.navigation.current(),
        ) else {
            self.error = Some("Open a project and select code or data before editing".into());
            cx.notify();
            return;
        };
        let at = if matches!(field, Field::Name | Field::Type) {
            selection
                .function
                .as_ref()
                .unwrap_or(&selection.location)
                .clone()
        } else {
            selection.location.clone()
        };
        if field == Field::Type && selection.function.is_none() {
            self.error = Some("Select a function to edit its C type declaration".into());
            cx.notify();
            return;
        }
        let value = match field {
            Field::Type => project
                .type_hints
                .iter()
                .find(|h| h.entry == at)
                .map(|h| h.declaration.clone())
                .unwrap_or_default(),
            Field::Name => self
                .index
                .as_ref()
                .and_then(|i| i.functions.iter().find(|f| f.location == at))
                .map(|f| f.name.clone())
                .unwrap_or_default(),
            Field::Comment => project
                .annotations(&at)
                .iter()
                .find_map(|s| s.strip_prefix("Comment: ").map(str::to_owned))
                .unwrap_or_default(),
            _ => String::new(),
        };
        let draft = Draft {
            source: Source {
                path,
                scope: Scope {
                    project_id: project.identity.clone(),
                    revision: project.revision,
                    artifact: project.artifact.clone(),
                },
            },
            at,
            field,
        };
        if field == Field::Name {
            self.annotations
                .name
                .update(cx, |s, cx| s.set_value(value, window, cx));
            self.annotations
                .name
                .read(cx)
                .focus_handle(cx)
                .focus(window, cx);
        } else {
            self.annotations
                .text
                .update(cx, |s, cx| s.set_value(value, window, cx));
            self.annotations
                .text
                .read(cx)
                .focus_handle(cx)
                .focus(window, cx);
        }
        self.view = View::Changes;
        self.annotations.draft = Some(draft);
        self.annotations.error = None;
        self.annotations.notice = None;
        cx.notify();
    }
    fn annotation_apply(&mut self, remove: bool, cx: &mut Context<Self>) {
        let Some(draft) = self.annotations.draft.clone() else {
            return;
        };
        let value = if remove {
            None
        } else {
            Some(if draft.field == Field::Name {
                self.annotations.name.read(cx).value().to_string()
            } else {
                self.annotations.text.read(cx).value().to_string()
            })
        };
        self.annotation_job(Job::Apply(draft, value), cx);
    }
    fn annotation_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let (Some(path), Some(project)) = (self.path.clone(), self.project.as_ref()) else {
            self.annotations.error = Some("Open a project to review its changes".into());
            cx.notify();
            return;
        };
        let source = Source {
            path,
            scope: Scope {
                project_id: project.identity.clone(),
                revision: project.revision,
                artifact: project.artifact.clone(),
            },
        };
        let check = source.clone();
        let mutation = matches!(job, Job::Apply(..) | Job::Undo(..));
        let ticket = match self.gate.begin() {
            Ok(t) => t,
            Err(e) => {
                self.annotations.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        self.annotations.error = None;
        self.data.mutating = mutation;
        let (send, receive) = async_channel::bounded(1);
        let result=self.worker.as_ref().ok_or_else(||Error::new("worker_start","Change reader unavailable")).and_then(|w|w.submit(ticket.clone(),move|cancel:&Cancellation|{
            let result=(||{cancel.check()?;let session=Session::open(&source.path,mutation)?;
                match job{
                    Job::History(offset,filter)=>{let reply=session.execute("annotations.history",args(&source.scope,json!({"offset":offset,"limit":32,"filter":filter})),cancel)?;let page=serde_json::from_value(reply["data"]["page"].clone()).map_err(|e|Error::new("change_format",e.to_string()))?;Ok(Reply::History(page))},
                    Job::Detail(batch,offset)=>{let reply=session.execute("annotations.change",args(&source.scope,json!({"batch":batch,"page":{"offset":offset,"limit":4}})),cancel)?;Ok(Reply::Detail(batch,reply["data"].clone()))},
                    Job::Undo(batch)=>{let reply=session.execute("annotations.undo",args(&source.scope,json!({"batch":batch,"author":"analyst"})),cancel)?;let revision=serde_json::from_value(reply["data"]["revision"].clone()).map_err(|e|Error::new("change_format",e.to_string()))?;Ok(Reply::Committed(revision))},
                    Job::Apply(draft,value)=>{
                        if draft.source.scope.project_id!=source.scope.project_id || draft.source.scope.revision!=source.scope.revision || draft.source.scope.artifact!=source.scope.artifact || draft.source.path!=source.path{return Err(Error::new("revision_conflict","Edit belongs to an earlier project snapshot; cancel it and reload"));}
                        let p=Project::open(&source.path)?;let inspection=p.inspection_at(&source.scope.artifact,source.scope.revision)?;
                        if draft.field==Field::Type && let Some(value)=&value{
                            let declaration=if value.trim_end().ends_with(';'){value.clone()}else{format!("{value};")};let catalog=lithosphere_engine::types::declarations::parse(&declaration,lithosphere_engine::abi::Profile::for_image(inspection.image())?.data_layout())?;
                            let functions=catalog.declarations.iter().filter(|d|!d.typedef&&catalog.resolve(&d.ty).is_ok_and(|t|matches!(t.kind,lithosphere_engine::types::Kind::Function{..}))).count();
                            if functions!=1{return Err(Error::new("type_declaration","Declare exactly one C function signature"));}
                        }
                        let bytes=if draft.at.space=="file"{inspection.read_file(draft.at.address,1)?}else{inspection.read_memory(&draft.at,1)?};
                        cancel.check()?;
                        let batch=json!({"author":"analyst","label":format!("Edit {} at {}:{}",title(draft.field),draft.at.space,draft.at.address),"edits":[{"key":{"artifact":source.scope.artifact,"location":draft.at,"field":draft.field},"value":value}],"evidence":[{"artifact":source.scope.artifact,"location":draft.at,"hex":bytes.hex,"description":"Source byte at the explicitly selected analyst edit; declaration is an assertion, not recovered source truth"}]});
                        let reply=session.execute("annotations.apply",args(&source.scope,json!({"batch":batch})),cancel)?;
                        let revision=serde_json::from_value(reply["data"]["revision"].clone()).map_err(|e|Error::new("change_format",e.to_string()))?;Ok(Reply::Committed(revision))
                    }
                }
            })();let _=send.send_blocking(result);
        }));
        if let Err(e) = result {
            self.data.mutating = false;
            self.gate.finish(&ticket, false);
            self.annotations.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.event(
            "change_review_started",
            json!({"mutation":mutation,"revision":check.scope.revision}),
        );
        self.task = Some(cx.spawn(async move |this, cx| {
            let result = receive.recv().await.unwrap_or_else(|_| {
                Err(Error::new(
                    "worker_failed",
                    "Change operation did not return",
                ))
            });
            let _ = this.update(cx, |this, cx| {
                if !this.gate.finish(&ticket, result.is_ok()) || !check.matches(this) {
                    return;
                }
                this.data.mutating = false;
                let mut inspect = None;
                match result {
                    Ok(Reply::History(page)) => {
                        this.annotations.offset = page.offset;
                        let selected = this
                            .annotations
                            .selected
                            .filter(|r| page.items.iter().any(|h| h.revision == *r))
                            .or_else(|| page.items.first().map(|h| h.revision));
                        this.annotations.catalog = Some(Arc::new(page));
                        this.annotations.selected = selected;
                        this.annotations.detail = None;
                        inspect = selected;
                    }
                    Ok(Reply::Detail(batch, detail)) => {
                        if this.annotations.selected == Some(batch) {
                            this.annotations.detail = Some(Arc::new(detail));
                        }
                    }
                    Ok(Reply::Committed(revision)) => {
                        this.event("analyst_committed", json!({"revision":revision}));
                        this.annotations.draft = None;
                        this.view = View::Changes;
                        this.open_path(check.path.clone(), cx);
                        this.annotations.notice = Some(format!("Saved revision {revision}"));
                    }
                    Err(e) => {
                        this.annotations.error = Some(e.to_string());
                    }
                }
                if let Some(batch) = inspect {
                    this.annotation_job(Job::Detail(batch, 0), cx);
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    pub(super) fn changes_load(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.annotation_job(
            Job::History(offset, self.annotations.query.read(cx).value().to_string()),
            cx,
        );
    }
    pub(super) fn changes_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(page) = &self.annotations.catalog else {
            return;
        };
        if page.items.is_empty() {
            return;
        }
        let index = page
            .items
            .iter()
            .position(|r| Some(r.revision) == self.annotations.selected)
            .unwrap_or(0);
        let index = if forward {
            (index + 1).min(page.items.len() - 1)
        } else {
            index.saturating_sub(1)
        };
        let batch = page.items[index].revision;
        self.annotations.selected = Some(batch);
        self.annotations.detail = None;
        self.annotations
            .scroll
            .scroll_to_item(index, ScrollStrategy::Center);
        self.annotation_job(Job::Detail(batch, 0), cx);
    }
    pub(super) fn changes_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let busy = matches!(self.gate.state, JobState::Running(_));
        let mut root = div()
            .id("project-changes")
            .key_context("ChangeHistory")
            .track_focus(&self.annotations.focus)
            .size_full()
            .flex()
            .flex_col()
            .min_h_0()
            .child(
                div()
                    .h(px(40.))
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(accessible_text("change-catalog-title", "Project changes").flex_1())
                    .child(
                        div().w(px(220.)).child(
                            Input::new(&self.annotations.query)
                                .small()
                                .aria_label("Filter committed changes")
                                .disabled(busy || self.annotations.pending()),
                        ),
                    )
                    .child(
                        command("Find")
                            .disabled(busy || self.annotations.pending())
                            .on_click(cx.listener(|this, _, _, cx| this.changes_load(0, cx))),
                    )
                    .child(
                        command("Refresh")
                            .disabled(busy || self.annotations.pending())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.changes_load(this.annotations.offset, cx)
                            })),
                    ),
            );
        if let Some(notice) = &self.annotations.notice {
            root = root.child(
                accessible_text("change-notice", notice.clone())
                    .px(px(12.))
                    .py(px(6.)),
            );
        }
        if let Some(error) = &self.annotations.error {
            root = root.child(
                accessible_text("change-error", error.clone())
                    .px(px(12.))
                    .py(px(8.)),
            );
        }
        if let Some(draft) = self.annotations.draft.clone() {
            let field = draft.field;
            let input = if field == Field::Name {
                Input::new(&self.annotations.name)
                    .aria_label("Analyst name")
                    .disabled(self.data.mutating)
                    .into_any_element()
            } else {
                Textarea::new(&self.annotations.text)
                    .aria_label(title(field))
                    .disabled(self.data.mutating)
                    .h(px(200.))
                    .into_any_element()
            };
            return root.child(div().p(px(20.)).flex().flex_col().gap(px(12.)).child(accessible_text("analyst-draft-title", format!("{} · {}:{} · revision {}",title(field),draft.at.space,draft.at.address,draft.source.scope.revision))).child(accessible_text("analyst-draft-scope", "Analyst assertions remain separate from inferred results. Apply records an undoable change.")).child(input).child(div().flex().gap(px(8.)).child(command("Apply").disabled(busy).on_click(cx.listener(|this,_,w,cx|{this.root_focus.focus(w,cx);this.annotation_apply(false,cx);}))).child(command("Remove override").disabled(busy).on_click(cx.listener(|this,_,w,cx|{this.root_focus.focus(w,cx);this.annotation_apply(true,cx);}))).child(command("Cancel edit").disabled(busy).on_click(cx.listener(|this,_,w,cx|{this.annotations.draft=None;this.annotations.error=None;this.root_focus.focus(w,cx);this.changes_load(0,cx);}))))).into_any_element();
        }
        if self.project.is_none() {
            return root
                .child(
                    accessible_text(
                        "change-project-required",
                        "Open a project to review analyst and agent changes",
                    )
                    .p(px(20.)),
                )
                .into_any_element();
        }
        let page = self.annotations.catalog.clone();
        let count = page.as_ref().map_or(0, |p| p.items.len());
        let selected = self.annotations.selected;
        let list = uniform_list(
            "project-change-catalog",
            count,
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .filter_map(|index| {
                        let row = page.as_ref()?.items.get(index)?;
                        let revision = row.revision;
                        Some(
                            div()
                                .id(SharedString::from(format!("change-{revision}")))
                                .role(Role::ListBoxOption)
                                .aria_label(SharedString::from(format!(
                                    "{} · {} · {}",
                                    row.revision, row.author, row.label
                                )))
                                .aria_selected(selected == Some(revision))
                                .px(px(12.))
                                .py(px(10.))
                                .when(selected == Some(revision), |d| d.bg(rgb(SELECTED)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.annotations.focus.focus(window, cx);
                                    this.annotations.selected = Some(revision);
                                    this.annotations.detail = None;
                                    this.annotation_job(Job::Detail(revision, 0), cx);
                                }))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_ellipsis()
                                        .child(row.label.clone()),
                                )
                                .child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(
                                    format!(
                                        "{} · {} · {} changes",
                                        revision, row.author, row.changes
                                    ),
                                ))
                                .into_any_element(),
                        )
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.annotations.scroll)
        .size_full();
        let mut detail = div()
            .id("project-change-details")
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .p(px(16.))
            .flex()
            .flex_col()
            .gap(px(12.));
        if let Some(value) = &self.annotations.detail {
            let summary = &value["summary"];
            detail = detail
                .child(accessible_text(
                    "change-detail-title",
                    text(&summary["label"]),
                ))
                .child(
                    accessible_text(
                        "change-detail-author",
                        format!(
                            "Revision {} · supplied author label: {}",
                            text(&summary["revision"]),
                            text(&summary["author"])
                        ),
                    )
                    .text_size(px(11.))
                    .text_color(rgb(MUTED)),
                );
            for (index, row) in value["page"]["items"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let item = &row["value"];
                if row["kind"] == "edit" {
                    let before = item["before"].clone();
                    let after = item["after"].clone();
                    detail = detail.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(accessible_text(
                                ("change-field", index),
                                format!(
                                    "{} · {}:{}",
                                    text(&item["key"]["field"]),
                                    text(&item["key"]["location"]["space"]),
                                    text(&item["key"]["location"]["address"])
                                ),
                            ))
                            .child(accessible_text(
                                ("change-before", index),
                                format!("Before: {}", shorten(&before)),
                            ))
                            .child(accessible_text(
                                ("change-after", index),
                                format!("After: {}", shorten(&after)),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .gap(px(8.))
                                    .child(
                                        Button::new(("copy-change-before", index))
                                            .label("Copy before")
                                            .ghost()
                                            .small()
                                            .on_click(move |_, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    text(&before),
                                                ))
                                            }),
                                    )
                                    .child(
                                        Button::new(("copy-change-after", index))
                                            .label("Copy after")
                                            .ghost()
                                            .small()
                                            .on_click(move |_, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    text(&after),
                                                ))
                                            }),
                                    ),
                            ),
                    );
                } else {
                    detail = detail.child(
                        accessible_text(
                            ("change-byte-evidence", index),
                            format!(
                                "Byte evidence · {}:{} · {}\n{}",
                                text(&item["location"]["space"]),
                                text(&item["location"]["address"]),
                                text(&item["hex"]),
                                text(&item["description"])
                            ),
                        )
                        .text_size(px(11.)),
                    );
                }
            }
            if let Some(batch) = self.annotations.selected {
                let offset = value["page"]["offset"].as_u64().unwrap_or(0) as usize;
                let next = value["page"]["next_offset"].as_u64().map(|n| n as usize);
                let can_undo =
                    summary["artifact_only"] == true && summary["already_undone"] == false;
                detail=detail.child(div().flex().gap(px(8.)).child(command("Previous rows").disabled(busy||offset==0).on_click(cx.listener(move|this,_,_,cx|this.annotation_job(Job::Detail(batch,offset.saturating_sub(4)),cx)))).child(command("Next rows").disabled(busy||next.is_none()).on_click(cx.listener(move|this,_,_,cx|{if let Some(n)=next{this.annotation_job(Job::Detail(batch,n),cx);}}))).child(command("Undo change").disabled(busy||!can_undo).tooltip("Undo checks the current revision and every changed fact; later edits are preserved").on_click(cx.listener(move|this,_,_,cx|this.annotation_job(Job::Undo(batch),cx)))));
            }
        } else {
            detail = detail.child(if busy {
                "Loading changes…"
            } else {
                "Select a committed change"
            });
        }
        if count == 0 {
            root = root.child(
                accessible_text(
                    "change-catalog-state",
                    if busy {
                        "Loading changes…"
                    } else if self.annotations.query.read(cx).value().is_empty() {
                        "No committed changes for this artifact"
                    } else {
                        "No committed changes match this filter"
                    },
                )
                .p(px(20.)),
            );
        } else {
            root = root.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(
                        div()
                            .id("committed-changes-listbox")
                            .w(px(290.))
                            .h_full()
                            .role(Role::ListBox)
                            .aria_label("Committed project changes")
                            .child(list),
                    )
                    .child(detail),
            );
        }
        let offset = self.annotations.offset;
        let next = self
            .annotations
            .catalog
            .as_ref()
            .and_then(|p| p.next_offset);
        let total = self.annotations.catalog.as_ref().map_or(0, |p| p.total);
        root.child(
            div()
                .h(px(34.))
                .px(px(12.))
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    accessible_text("change-catalog-count", format!("{total} committed changes"))
                        .flex_1(),
                )
                .child(
                    command("Previous page")
                        .disabled(busy || offset == 0)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.changes_load(offset.saturating_sub(32), cx)
                        })),
                )
                .child(
                    command("Next page")
                        .disabled(busy || next.is_none())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(n) = next {
                                this.changes_load(n, cx);
                            }
                        })),
                ),
        )
        .into_any_element()
    }
}
