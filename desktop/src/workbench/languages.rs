//! Read-only language client. Target and explicitly chosen debug bytes stay separate.
mod render;
use super::*;
use lithosphere_app::{Query, language::View as LanguageView, review::Cancellation};
use lithosphere_engine::{Limits, language};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Family {
    #[default]
    All,
    Objc,
    Cpp,
    Go,
    Rust,
    Swift,
}
impl Family {
    const ALL: [Self; 6] = [
        Self::All,
        Self::Objc,
        Self::Cpp,
        Self::Go,
        Self::Rust,
        Self::Swift,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::All => "All languages",
            Self::Objc => "Objective-C",
            Self::Cpp => "C++",
            Self::Go => "Go",
            Self::Rust => "Rust",
            Self::Swift => "Swift",
        }
    }
    fn profiles(self) -> Vec<String> {
        let profiles: &[&str] = match self {
            Self::All => &[],
            Self::Objc => &["objc2-64-v1"],
            Self::Cpp => &[language::CPP_SYMBOLS, "itanium-cxx64-v1"],
            Self::Go => &["go1.26.5-macho64-v1"],
            Self::Rust => &[language::RUST_SYMBOLS, "rust1.97.1-dwarf4-a64-v1"],
            Self::Swift => &["swift6.3-macho64-v1"],
        };
        profiles.iter().map(|s| (*s).into()).collect()
    }
}
pub(super) struct State {
    family: Family,
    pub(super) query: Entity<InputState>,
    pub(super) result: Option<Arc<LanguageView>>,
    selected: usize,
    scroll: UniformListScrollHandle,
    focus: FocusHandle,
    debug: Option<Arc<Inspection>>,
    debug_path: Option<PathBuf>,
    identities_open: bool,
}
impl State {
    pub(super) fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            family: Family::All,
            query: cx.new(|cx| InputState::new(window, cx).placeholder("Filter language records…")),
            result: None,
            selected: 0,
            scroll: UniformListScrollHandle::new(),
            focus: cx.focus_handle(),
            debug: None,
            debug_path: None,
            identities_open: false,
        }
    }
    pub(super) fn reset(&mut self) {
        self.result = None;
        self.debug = None;
        self.debug_path = None;
        self.selected = 0;
        self.scroll = UniformListScrollHandle::new();
    }
}

#[derive(Clone)]
struct Snapshot {
    path: PathBuf,
    identity: String,
    revision: Address,
}
impl Snapshot {
    fn check(&self, cancel: &Cancellation) -> Result<()> {
        cancel.check()?;
        let info = lithosphere_app::project::Project::open(&self.path)?.info()?;
        if info.identity != self.identity || info.revision != self.revision {
            return Err(Error::new(
                "revision_conflict",
                "Project changed; reload the document before inspecting languages",
            ));
        }
        Ok(())
    }
}
struct Reply {
    view: LanguageView,
    debug: Option<Arc<Inspection>>,
    debug_path: Option<PathBuf>,
}
impl Workbench {
    pub(super) fn language_load(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.language_job(offset, None, cx);
    }
    fn language_job(&mut self, offset: usize, load_debug: Option<PathBuf>, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        let Some(service) = self.artifact.clone() else {
            return;
        };
        if let Some(path) = load_debug {
            // Preserve the latest file choice even if a new filter cancels its
            // analysis before the companion has finished loading.
            self.languages.debug = None;
            self.languages.debug_path = Some(path);
        }
        let load_debug = self
            .languages
            .debug
            .is_none()
            .then(|| self.languages.debug_path.clone())
            .flatten();
        let request = language::Request {
            version: Some(language::VERSION.into()),
            profiles: self.languages.family.profiles(),
            max_records: 8192,
            ..Default::default()
        };
        let filter = self.languages.query.read(cx).value().to_string();
        let query = Query {
            offset,
            limit: 64,
            filter: (!filter.is_empty()).then_some(filter),
        };
        let snapshot = self.project.as_ref().and_then(|p| {
            self.path.as_ref().map(|path| Snapshot {
                path: path.clone(),
                identity: p.identity.clone(),
                revision: p.revision,
            })
        });
        let debug = self.languages.debug.clone();
        let debug_path = self.languages.debug_path.clone();
        let ticket = match self.gate.begin() {
            Ok(ticket) => ticket,
            Err(e) => {
                self.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.task = None;
        self.error = None;
        self.languages.result = None;
        let (send, receive) = async_channel::bounded(1);
        let submitted = self
            .worker
            .as_ref()
            .ok_or_else(|| Error::new("worker_start", "Language worker unavailable"))
            .and_then(|worker| {
                worker.submit(ticket.clone(), move |cancel| {
                    let result = (|| {
                        cancel.check()?;
                        if let Some(snapshot) = &snapshot {
                            snapshot.check(cancel)?;
                        }
                        let (debug, debug_path) = if let Some(path) = load_debug {
                            let inspection = Inspection::open(
                                &path,
                                None,
                                Limits {
                                    max_file_bytes: 32 * 1024 * 1024,
                                    ..Default::default()
                                },
                            )?;
                            cancel.check()?;
                            (Some(Arc::new(inspection)), Some(path))
                        } else {
                            (debug, debug_path)
                        };
                        let view = service.language_inspect_with_debug(
                            &request,
                            &query,
                            debug.as_deref(),
                            cancel,
                        )?;
                        if let Some(snapshot) = &snapshot {
                            snapshot.check(cancel)?;
                        }
                        cancel.check()?;
                        Ok(Reply {
                            view,
                            debug,
                            debug_path,
                        })
                    })();
                    let _ = send.send_blocking(result);
                })
            });
        if let Err(e) = submitted {
            self.gate.finish(&ticket, false);
            self.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.event(
            "language_started",
            json!({"family":self.languages.family.label(),"offset":offset,"debug_path":self.languages.debug_path}),
        );
        self.task = Some(cx.spawn(async move |this, cx| {
            let result = receive.recv().await.unwrap_or_else(|_| Err(Error::new("worker_failed", "Language worker did not return a result")));
            let _ = this.update(cx, |this, cx| {
                if !this.gate.finish(&ticket, result.is_ok()) { return; }
                match result {
                    Ok(reply) => {
                        this.event("language_finished", json!({"source":reply.view.source_artifact_sha256,"summary":reply.view.summary,"total":reply.view.page.total,"offset":reply.view.page.offset,"rows":reply.view.page.items.len()}));
                        this.languages.debug = reply.debug;
                        this.languages.debug_path = reply.debug_path;
                        this.languages.result = Some(Arc::new(reply.view));
                        this.languages.selected = 0;
                        this.languages.scroll = UniformListScrollHandle::new();
                    }
                    Err(e) => { this.error = Some(e.to_string()); }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    fn language_choose_debug(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(source) = self.artifact.clone() else {
            return;
        };
        self.input("language_debug_picker", window);
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose companion DWARF file".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = receiver.await;
            let _ = this.update(cx, |this, cx| {
                // A picker may outlive the document that opened it.
                if !this
                    .artifact
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &source))
                {
                    return;
                }
                match result {
                    Ok(Ok(Some(paths))) => {
                        if let Some(path) = paths.first() {
                            this.language_job(0, Some(path.clone()), cx);
                        }
                    }
                    Ok(Ok(None)) => {}
                    _ => {
                        this.error = Some("Could not open the companion picker; try again".into());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }
    pub(super) fn language_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let count = self
            .languages
            .result
            .as_ref()
            .map_or(0, |r| r.page.items.len());
        let selected = if forward {
            (self.languages.selected + 1).min(count.saturating_sub(1))
        } else {
            self.languages.selected.saturating_sub(1)
        };
        self.language_select(selected, cx);
        self.languages
            .scroll
            .scroll_to_item(selected, ScrollStrategy::Center);
    }
    fn language_select(&mut self, selected: usize, cx: &mut Context<Self>) {
        self.languages.selected = selected;
        if let Some(record) = self
            .languages
            .result
            .as_ref()
            .and_then(|r| r.page.items.get(selected))
        {
            self.event("language_selected", json!({"name":record.name,"kind":record.kind,"profile":record.profile,"at":record.at,"related":record.related,"evidence":record.evidence,"limitations":record.limitations}));
        }
        cx.notify();
    }
    fn language_jump(
        &mut self,
        at: Location,
        code: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let function = self
            .index
            .as_ref()
            .and_then(|index| index.function_at(&at))
            .map(|f| f.location.clone());
        self.view = if code && function.is_some() {
            View::Assembly
        } else {
            View::Bytes
        };
        self.root_focus.focus(window, cx);
        self.event("language_evidence_jump", json!({"at":at,"code":code}));
        self.visit(
            Selection {
                location: at,
                function,
            },
            cx,
        );
    }
}
