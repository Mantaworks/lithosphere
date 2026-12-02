//! The window holds presentation only. One bounded worker owns the real runtime.
use super::*;
use lithosphere_app::{debugger as runtime, review::Cancellation};
use std::{sync::mpsc, thread, time::Duration};
mod render;

type Work =
    Box<dyn FnOnce(&mut runtime::Service, &dyn runtime::Cancellation) -> Result<Reply> + Send>;
struct Job {
    cancel: Cancellation,
    work: Work,
    reply: async_channel::Sender<Result<Reply>>,
}
struct Worker {
    send: mpsc::SyncSender<Job>,
    stop: Cancellation,
}
impl Worker {
    fn new(cx: &mut Context<Workbench>) -> Result<Self> {
        let (send, receive) = mpsc::sync_channel::<Job>(1);
        let stop = Cancellation::default();
        let stopped = stop.clone();
        let (finished, done) = async_channel::bounded(1);
        thread::Builder::new()
            .name("lithosphere-debugger".into())
            .spawn(move || {
                let mut service = runtime::Service::default();
                while !stopped.is_cancelled() {
                    let job = match receive.recv_timeout(Duration::from_millis(100)) {
                        Ok(job) => job,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let cancelled = || stopped.is_cancelled() || job.cancel.is_cancelled();
                    let result = if cancelled() {
                        service.close();
                        Err(Error::new("cancelled", "Debugger request cancelled"))
                    } else {
                        (job.work)(&mut service, &cancelled)
                    };
                    if cancelled() {
                        service.close();
                    }
                    let _ = job.reply.try_send(result);
                }
                service.close();
                let _ = finished.try_send(());
            })
            .map_err(|e| Error::new("worker_start", e.to_string()))?;
        // Keep this callback until app shutdown, including after the last window
        // is dropped. No sender is captured; completed windows finish immediately.
        let quitting = stop.clone();
        App::on_app_quit(cx, move |cx| {
            quitting.cancel();
            let done = done.clone();
            cx.background_executor().spawn(async move {
                let _ = done.recv().await;
            })
        })
        .detach();
        Ok(Self { send, stop })
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Pane {
    Stack,
    Threads,
    Modules,
    Values,
    Memory,
    Points,
}
impl Pane {
    const ALL: [Self; 6] = [
        Self::Stack,
        Self::Threads,
        Self::Modules,
        Self::Values,
        Self::Memory,
        Self::Points,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Stack => "Stack",
            Self::Threads => "Threads",
            Self::Modules => "Modules",
            Self::Values => "Values",
            Self::Memory => "Memory",
            Self::Points => "Breakpoints",
        }
    }
}
pub(super) struct State {
    window: AnyWindowHandle,
    worker: Option<Worker>,
    gate: RequestGate,
    task: Option<Task<()>>,
    poll: Option<Task<()>>,
    pub(super) snapshot: Option<Value>,
    result: Value,
    error: Option<String>,
    pane: Pane,
    program: Option<PathBuf>,
    adapter: Option<PathBuf>,
    remote: bool,
    remote_owned: bool,
    endpoint: Entity<InputState>,
    function: Entity<InputState>,
    argument: Entity<InputState>,
    arguments: Vec<String>,
    arguments_open: bool,
    memory: Entity<InputState>,
    memory_count: usize,
    watch_size: u8,
    watch_access: &'static str,
    functions: Vec<String>,
    watchpoints: Vec<Value>,
    point_result: Value,
    thread: i64,
    frame: i64,
    pc: Option<String>,
    module: Option<String>,
    module_offset: usize,
    stack_offset: usize,
    values_reference: i64,
    values_offset: usize,
    thread_offset: usize,
    pub(super) last_mapping: Option<Value>,
    scroll: ScrollHandle,
}
impl State {
    pub(super) fn window_handle(&self) -> AnyWindowHandle {
        self.window
    }
    pub(super) fn new(window: &mut Window, cx: &mut Context<Workbench>) -> Self {
        let worker = Worker::new(cx);
        let error = worker.as_ref().err().map(ToString::to_string);
        Self {
            window: window.window_handle(),
            worker: worker.ok(),
            gate: RequestGate::default(),
            task: None,
            poll: None,
            snapshot: None,
            result: Value::Null,
            error,
            pane: Pane::Stack,
            program: None,
            adapter: if cfg!(target_os = "macos") {
                Some(PathBuf::from(
                    "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb-dap",
                ))
            } else {
                None
            },
            remote: false,
            remote_owned: false,
            endpoint: cx.new(|cx| InputState::new(window, cx).placeholder("127.0.0.1:1234")),
            function: cx.new(|cx| InputState::new(window, cx).placeholder("Break at function…")),
            argument: cx.new(|cx| InputState::new(window, cx).placeholder("One exact argument…")),
            arguments: vec![],
            arguments_open: false,
            memory: cx
                .new(|cx| InputState::new(window, cx).placeholder("Runtime address, e.g. 0x1000")),
            memory_count: 64,
            watch_size: 8,
            watch_access: "write",
            functions: vec![],
            watchpoints: vec![],
            point_result: Value::Null,
            thread: 0,
            frame: 0,
            pc: None,
            module: None,
            module_offset: 0,
            stack_offset: 0,
            values_reference: 0,
            values_offset: 0,
            thread_offset: 0,
            last_mapping: None,
            scroll: ScrollHandle::new(),
        }
    }
    fn busy(&self) -> bool {
        matches!(self.gate.state, JobState::Running(_))
    }
    fn state(&self) -> &str {
        self.snapshot
            .as_ref()
            .and_then(|s| s["state"].as_str())
            .unwrap_or("idle")
    }
    fn stop(&self) -> Option<Value> {
        self.snapshot.as_ref().map(|s| s["stop"].clone())
    }
    pub(super) fn reset(&mut self) {
        self.gate.cancel();
        self.task = None;
        self.poll = None;
        self.snapshot = None;
        self.result = Value::Null;
        self.program = None;
        self.pc = None;
        self.module = None;
        self.last_mapping = None;
        self.functions.clear();
        self.watchpoints.clear();
        self.point_result = Value::Null;
        if let Some(worker) = &self.worker {
            let (reply, _) = async_channel::bounded(1);
            // If full, the already-cancelled queued job closes the service before
            // it can run. Cleanup never waits on the window thread.
            let _ = worker.send.try_send(Job {
                cancel: Cancellation::default(),
                work: Box::new(|service, _| {
                    service.close();
                    Ok(Reply::closed())
                }),
                reply,
            });
        }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.gate.cancel();
    }
}
struct Reply {
    snapshot: Option<Value>,
    result: Value,
    navigate: Option<(Location, View)>,
}
impl Reply {
    fn closed() -> Self {
        Self {
            snapshot: None,
            result: Value::Null,
            navigate: None,
        }
    }
    fn from_value(value: Value) -> Self {
        if value.get("session_id").is_some() && value.get("state").is_some() {
            Self {
                snapshot: Some(value),
                result: Value::Null,
                navigate: None,
            }
        } else {
            let mut result = value.get("result").cloned().unwrap_or(Value::Null);
            if let Some(data) = result["data"].as_str()
                && let Some(hex) = memory_hex(data)
            {
                result["hex"] = json!(hex);
            }
            Self {
                snapshot: value.get("snapshot").cloned(),
                result,
                navigate: None,
            }
        }
    }
}
fn runtime_error(e: runtime::Error) -> Error {
    Error::new(e.code, e.message)
}
struct Source {
    image: Arc<Inspection>,
    project: String,
    revision: Address,
    artifact: String,
    snapshot: Option<(PathBuf, String, Address)>,
}

// Standard DAP base64, bounded by the supported4096-byte read.
fn memory_hex(text: &str) -> Option<String> {
    if text.len() > 5464 || !text.len().is_multiple_of(4) {
        return None;
    }
    fn digit(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let mut output = String::new();
    let count = text.len() / 4;
    for (i, chunk) in text.as_bytes().chunks_exact(4).enumerate() {
        let a = digit(chunk[0])?;
        let b = digit(chunk[1])?;
        let pad = if chunk[2] == b'=' {
            if chunk[3] != b'=' || b & 15 != 0 {
                return None;
            }
            2
        } else if chunk[3] == b'=' {
            1
        } else {
            0
        };
        if pad > 0 && i + 1 != count {
            return None;
        }
        let c = if pad == 2 { 0 } else { digit(chunk[2])? };
        let d = if pad > 0 { 0 } else { digit(chunk[3])? };
        if pad == 1 && c & 3 != 0 {
            return None;
        }
        let value = (a << 18) | (b << 12) | (c << 6) | d;
        for shift in [16, 8, 0].into_iter().take(3 - pad) {
            output.push_str(&format!("{:02x}", (value >> shift) & 255));
        }
    }
    (output.len() <= 8192).then_some(output)
}

impl Workbench {
    fn debugger_job(&mut self, action: &'static str, work: Work, cx: &mut Context<Self>) {
        if self.preview.is_some() {
            self.error = Some("External execution is disabled in preview windows".into());
            cx.notify();
            return;
        }
        if self.debugger.busy() {
            return;
        }
        let ticket = match self.debugger.gate.begin() {
            Ok(t) => t,
            Err(e) => {
                self.debugger.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        let (reply, receive) = async_channel::bounded(1);
        let result = self
            .debugger
            .worker
            .as_ref()
            .ok_or_else(|| Error::new("worker_start", "Debugger worker unavailable"))
            .and_then(|worker| {
                worker
                    .send
                    .try_send(Job {
                        cancel: ticket.cancellation.clone(),
                        work,
                        reply,
                    })
                    .map_err(|_| Error::new("debugger_busy", "Debugger worker busy; retry"))
            });
        if let Err(e) = result {
            self.debugger.gate.finish(&ticket, false);
            self.debugger.error = Some(e.to_string());
            cx.notify();
            return;
        }
        self.debugger.error = None;
        self.debugger.task=Some(cx.spawn(async move |this,cx| {
            let result=receive.recv().await.unwrap_or_else(|_|Err(Error::new("worker_failed","Debugger worker did not return a result")));
            let _=this.update(cx,|this,cx|{
                if !this.debugger.gate.finish(&ticket,result.is_ok()){return;}
                match result {
                    Ok(reply)=>{
                        let previous=this.debugger.snapshot.as_ref().map(|s|s["stop"].clone());
                        let changed=reply.snapshot.as_ref().is_some_and(|s|previous.as_ref()!=Some(&s["stop"])||
                            this.debugger.snapshot.as_ref().is_some_and(|old|old["module_generation"]!=s["module_generation"]));
                        this.debugger.snapshot=reply.snapshot;
                        if action=="start" {
                            let handle=this.debugger.window;let focus=this.root_focus.clone();
                            cx.defer(move|cx|{let _=cx.update_window(handle,|_,window,cx|focus.focus(window,cx));});
                        }
                        if changed {
                            this.debugger.pc=None;this.debugger.module=None;this.debugger.frame=0;
                            this.debugger.last_mapping=None;
                            this.debugger.result=Value::Null;this.debugger.values_reference=0;
                            this.debugger.module_offset=0;this.debugger.stack_offset=0;this.debugger.values_offset=0;
                            if let Some(snap)=&this.debugger.snapshot {
                                this.debugger.thread=snap["events"].as_array().into_iter().flatten().rev()
                                    .find(|e|e["event"]=="stopped").and_then(|e|e["body"]["threadId"].as_i64()).unwrap_or(0);
                            }
                        }
                        if !reply.result.is_null() {
                            if action=="function_breakpoints"||action=="watchpoints" {this.debugger.point_result=reply.result.clone();}
                            if let Some(frame)=reply.result["stackFrames"].as_array().and_then(|rows|rows.first()) {
                                this.debugger.frame=frame["id"].as_i64().unwrap_or(0);
                                this.debugger.pc=frame["instructionPointerReference"].as_str().map(str::to_owned);
                                this.debugger.module=frame["moduleId"].as_str().map(str::to_owned);
                            }
                            if action!="map"&&action!="refresh_frame" {this.debugger.result=reply.result.clone();}
                        }
                        if action!="poll"||changed {
                            this.event("debugger_result",json!({"action":action,"state":this.debugger.state(),
                                "stop":this.debugger.stop(),"module_generation":this.debugger.snapshot.as_ref().map(|s|s["module_generation"].clone()),
                                "result":reply.result}));
                        }
                        if let Some((at,view))=reply.navigate {
                            this.debugger.last_mapping=Some(reply.result.clone());
                            let function=this.index.as_ref().and_then(|index|index.function_at(&at)).map(|f|f.location.clone());
                            this.event("debugger_static_jump",json!({"at":at,"view":view.label()}));
                            this.view=view;this.visit(Selection{location:at,function},cx);
                            let handle=this.debugger.window;let focus=this.root_focus.clone();
                            cx.defer(move|cx|{let _=cx.update_window(handle,|_,window,cx|focus.focus(window,cx));});
                        } else if action=="refresh_frame" {
                            if this.debugger.pc.is_some(){this.debugger_load(cx);}
                            else{this.debugger.error=Some("No current stopped frame was reported for this thread".into());}
                        } else if changed&&this.debugger.state()=="stopped" {
                            this.debugger_load(cx);
                        }
                        this.debugger_schedule_poll(cx);
                    }
                    Err(error)=>{
                        this.event("debugger_error",json!({"action":action,"error":error.to_string()}));
                        this.debugger.error=Some(error.to_string());
                        // Transport uncertainty closes the core session. Keep no
                        // enabled stale controls; Stop can explicitly reset it.
                        if matches!(error.code,"cancelled"|"debugger_timeout"|"debugger_transport"|"debugger_protocol"|"debugger_eof"|"debugger_backend"|"debugger_no_session"|"revision_conflict") {
                            this.debugger.snapshot=None;this.debugger.pc=None;this.debugger.module=None;
                            this.debugger.last_mapping=None;
                        }
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
    fn debugger_context(&self) -> Result<Source> {
        let image = self
            .artifact
            .clone()
            .ok_or_else(|| Error::new("artifact", "Open a binary before debugging"))?;
        let (project, revision, artifact, snapshot) = if let Some(p) = &self.project {
            (
                p.identity.clone(),
                p.revision,
                p.artifact.clone(),
                self.path
                    .clone()
                    .map(|path| (path, p.identity.clone(), p.revision)),
            )
        } else {
            (
                format!("native:{}", image.image().info.artifact_sha256),
                Address(0),
                image.image().info.artifact_sha256.clone(),
                None,
            )
        };
        Ok(Source {
            image,
            project,
            revision,
            artifact,
            snapshot,
        })
    }
    fn debugger_checked(
        &mut self,
        action: &'static str,
        work: impl FnOnce(
            &mut runtime::Service,
            runtime::Identity,
            Arc<Inspection>,
            &dyn runtime::Cancellation,
        ) -> Result<Reply>
        + Send
        + 'static,
        cx: &mut Context<Self>,
    ) {
        let Source {
            image,
            project,
            revision,
            artifact,
            snapshot,
        } = match self.debugger_context() {
            Ok(c) => c,
            Err(e) => {
                self.debugger.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        self.debugger_job(
            action,
            Box::new(move |service, cancel| {
                if let Some((path, id, revision)) = &snapshot {
                    let info = lithosphere_app::project::Project::open(path)?.info()?;
                    if &info.identity != id || &info.revision != revision {
                        service.close();
                        return Err(Error::new(
                            "revision_conflict",
                            "Project changed; reload before debugging",
                        ));
                    }
                }
                let identity = runtime::identity(project, revision, artifact, &image)?;
                let reply = work(service, identity, image, cancel)?;
                if let Some((path, id, revision)) = &snapshot {
                    let info = lithosphere_app::project::Project::open(path)?.info()?;
                    if &info.identity != id || &info.revision != revision {
                        service.close();
                        return Err(Error::new(
                            "revision_conflict",
                            "Project changed during debugger operation; reload",
                        ));
                    }
                }
                Ok(reply)
            }),
            cx,
        );
    }
    pub(super) fn debugger_start(&mut self, cx: &mut Context<Self>) {
        if self.debugger.busy() || self.debugger.snapshot.is_some() {
            return;
        }
        let Some(adapter) = self.debugger.adapter.clone() else {
            self.debugger.error =
                Some("Choose an installed LLDB DAP adapter before running".into());
            cx.notify();
            return;
        };
        let program = self
            .debugger
            .program
            .clone()
            .or_else(|| self.project.is_none().then(|| self.path.clone()).flatten());
        let Some(program) = program else {
            self.debugger.error =
                Some("Choose the executable that matches the open artifact".into());
            cx.notify();
            return;
        };
        let remote = if self.debugger.remote {
            match self.debugger.endpoint.read(cx).value().parse() {
                Ok(endpoint) => Some(runtime::RemoteConfiguration {
                    endpoint,
                    terminate_owned_target: self.debugger.remote_owned,
                }),
                Err(_) => {
                    self.debugger.error =
                        Some("Enter a numeric IP address and port, such as127.0.0.1:1234".into());
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };
        let configuration = runtime::Configuration { adapter, remote };
        let remote = self.debugger.remote;
        let name = self.debugger.function.read(cx).value().trim().to_owned();
        let functions = if name.is_empty() { vec![] } else { vec![name] };
        self.debugger.functions = functions.clone();
        self.debugger.watchpoints.clear();
        self.debugger.point_result = Value::Null;
        self.debugger.pane = Pane::Stack;
        self.debugger.program = Some(program.clone());
        let arguments = self.debugger.arguments.clone();
        self.debugger_checked(
            "start",
            move |service, identity, image, cancel| {
                *service = runtime::Service::configured(configuration);
                let stop_on_entry = functions.is_empty();
                let value = if remote {
                    service.connect_remote(
                        identity.clone(),
                        runtime::RemoteRequest {
                            options: runtime::RemoteOptions {
                                program,
                                functions,
                                stop_on_entry,
                            },
                            image: runtime::static_module(identity.artifact, &image)?,
                        },
                        10000,
                        cancel,
                    )
                } else {
                    service.execute(
                        identity,
                        runtime::Request::Launch {
                            program,
                            arguments,
                            functions,
                            stop_on_entry,
                        },
                        10000,
                        cancel,
                    )
                }
                .map_err(runtime_error)?;
                Ok(Reply::from_value(value))
            },
            cx,
        );
    }
    fn debugger_execute(&mut self, action: &'static str, options: Value, cx: &mut Context<Self>) {
        self.debugger_checked(
            action,
            move |service, identity, _, cancel| {
                let request = serde_json::from_value(options)
                    .map_err(|e| Error::new("debugger_request", e.to_string()))?;
                service
                    .execute(identity, request, 10000, cancel)
                    .map(Reply::from_value)
                    .map_err(runtime_error)
            },
            cx,
        );
    }
    fn debugger_schedule_poll(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.debugger.state(), "running" | "pausing") {
            self.debugger.poll = None;
            return;
        }
        if self.debugger.poll.is_some() {
            return;
        }
        self.debugger.poll = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;
            let _ = this.update(cx, |this, cx| {
                this.debugger.poll = None;
                if this.debugger.busy() {
                    this.debugger_schedule_poll(cx);
                    return;
                }
                if let Some(snapshot) = &this.debugger.snapshot
                    && matches!(this.debugger.state(), "running" | "pausing")
                {
                    this.debugger_execute(
                        "poll",
                        json!({"action":"poll","session_id":snapshot["session_id"],"wait_ms":0}),
                        cx,
                    );
                }
            });
        }));
    }
    pub(super) fn debugger_control(&mut self, command: &'static str, cx: &mut Context<Self>) {
        if self.debugger.busy()
            || if command == "pause" {
                self.debugger.state() != "running"
            } else {
                self.debugger.state() != "stopped"
            }
        {
            return;
        }
        let Some(stop) = self.debugger.stop() else {
            return;
        };
        self.debugger_execute(command,json!({"action":"control","stop":stop,"command":command,"thread_id":self.debugger.thread}),cx);
    }
    pub(super) fn debugger_close(&mut self, cx: &mut Context<Self>) {
        self.debugger.gate.cancel();
        self.debugger.task = None;
        self.debugger.poll = None;
        // Cancellation of an in-flight request closes the uncertain core. This
        // queued unconditional close also handles idle sessions and EOF recovery.
        self.debugger.snapshot = None;
        self.debugger.result = Value::Null;
        self.debugger.last_mapping = None;
        self.debugger.pc = None;
        self.debugger.module = None;
        self.debugger_job(
            "close",
            Box::new(|service, _| {
                service.close();
                Ok(Reply::closed())
            }),
            cx,
        );
    }
    fn debugger_load(&mut self, cx: &mut Context<Self>) {
        let Some(stop) = self.debugger.stop() else {
            return;
        };
        if self.debugger.state() != "stopped" || self.debugger.busy() {
            return;
        }
        if self.debugger.pane != Pane::Stack && self.debugger.pc.is_none() {
            self.debugger_execute(
                "refresh_frame",
                json!({"action":"inspect","stop":stop,
                "query":{"kind":"stack","thread_id":self.debugger.thread,"offset":0,"limit":1}}),
                cx,
            );
            return;
        }
        let query = match self.debugger.pane {
            Pane::Stack => {
                json!({"kind":"stack","thread_id":self.debugger.thread,"offset":self.debugger.stack_offset,"limit":64})
            }
            Pane::Threads => json!({"kind":"threads"}),
            Pane::Modules => {
                json!({"kind":"modules","offset":self.debugger.module_offset,"limit":64})
            }
            Pane::Values => {
                if self.debugger.values_reference > 0 {
                    json!({"kind":"variables","reference":self.debugger.values_reference,"offset":self.debugger.values_offset,"limit":64})
                } else {
                    json!({"kind":"scopes","frame_id":self.debugger.frame})
                }
            }
            Pane::Memory => {
                let reference = self.debugger.memory.read(cx).value().trim().to_owned();
                if reference.is_empty() {
                    return;
                }
                json!({"kind":"memory","reference":reference,"offset":0,"count":self.debugger.memory_count})
            }
            Pane::Points => return,
        };
        self.debugger_execute(
            "inspect",
            json!({"action":"inspect","stop":stop,"query":query}),
            cx,
        );
    }
    fn debugger_set_pane(&mut self, pane: Pane, cx: &mut Context<Self>) {
        if self.debugger.busy() {
            return;
        }
        self.debugger.pane = pane;
        self.debugger.result = Value::Null;
        self.debugger.scroll = ScrollHandle::new();
        self.debugger_load(cx);
        cx.notify();
    }
    fn debugger_pick(&mut self, adapter: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.debugger.snapshot.is_some() || self.debugger.busy() {
            return;
        }
        self.input("debugger_picker", window);
        let artifact = self.artifact.clone();
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                if adapter {
                    "Choose LLDB DAP adapter"
                } else {
                    "Choose matching executable or symbol image"
                }
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let result = receiver.await;
            let _ = this.update(cx, |this, cx| {
                if !matches!((&artifact,&this.artifact),(Some(a),Some(b))if Arc::ptr_eq(a,b)) {
                    return;
                }
                match result {
                    Ok(Ok(Some(paths))) => {
                        if let Some(path) = paths.first() {
                            if adapter {
                                this.debugger.adapter = Some(path.clone());
                            } else {
                                this.debugger.program = Some(path.clone());
                            }
                        }
                    }
                    Ok(Ok(None)) => {}
                    _ => this.debugger.error = Some("Could not open file picker; try again".into()),
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn debugger_navigate(&mut self, view: View, cx: &mut Context<Self>) {
        let (Some(stop), Some(pc), Some(module), Some(file)) = (
            self.debugger.stop(),
            self.debugger.pc.clone(),
            self.debugger.module.clone(),
            self.debugger.program.clone(),
        ) else {
            return;
        };
        self.debugger_checked("map",move|service,identity,image,cancel|{
            let stop:runtime::Stop=serde_json::from_value(stop).map_err(|e|Error::new("debugger_request",e.to_string()))?;
            let bound=service.bind(identity.clone(),runtime::BindRequest{stop:stop.clone(),module_id:module,image:runtime::static_module(identity.artifact.clone(),&image)?,file},10000,cancel).map_err(runtime_error)?;
            let id=bound["binding"]["id"].as_str().ok_or_else(||Error::new("debugger_protocol","Binding ID missing"))?.to_owned();
            let mapped=service.map(identity.clone(),runtime::MapRequest{stop:stop.clone(),binding_id:id,address:pc.clone(),direction:runtime::MapDirection::RuntimeToStatic},10000,cancel).map_err(runtime_error)?;
            let at:Location=serde_json::from_value(mapped["mapping"]["static_location"].clone()).map_err(|e|Error::new("debugger_protocol",e.to_string()))?;
            let length=mapped["mapping"]["preview_bytes"].as_u64().unwrap_or(0)as usize;
            if !(1..=16).contains(&length){return Err(Error::new("debugger_mapping","Invalid static preview length"));}
            let original=image.read_memory(&at,length)?;
            let live=service.execute(identity,runtime::Request::Inspect{stop,query:runtime::Query::Memory{reference:pc,offset:0,count:length}},10000,cancel).map_err(runtime_error)?;
            let actual=live["result"]["data"].as_str().and_then(memory_hex);
            let agreement=actual.as_ref().map(|hex|hex==&original.hex);
            Ok(Reply{snapshot:live.get("snapshot").cloned(),result:json!({"mapping":mapped["mapping"],"static_preview":original,"runtime_hex":actual,"runtime_byte_agreement":agreement}),navigate:Some((at,view))})
        },cx);
    }
    fn debugger_points(&mut self, watch: bool, cx: &mut Context<Self>) {
        self.debugger.point_result = Value::Null;
        let Some(stop) = self.debugger.stop() else {
            return;
        };
        let request = if watch {
            json!({"action":"watchpoints","stop":stop,"points":self.debugger.watchpoints})
        } else {
            json!({"action":"function_breakpoints","stop":stop,"names":self.debugger.functions})
        };
        self.debugger_execute(
            if watch {
                "watchpoints"
            } else {
                "function_breakpoints"
            },
            request,
            cx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::memory_hex;
    #[test]
    fn target_memory_is_decoded_without_expressions() {
        assert_eq!(
            memory_hex("BwAAAAAAAAA=").as_deref(),
            Some("0700000000000000")
        );
        assert_eq!(
            memory_hex("EwAAAAAAAAA=").as_deref(),
            Some("1300000000000000")
        );
        assert_eq!(memory_hex("AP9/gA==").as_deref(), Some("00ff7f80"));
        for bad in ["B===", "Bx==", "AAB=", "AAAA=AAA", "éééé"] {
            assert!(memory_hex(bad).is_none());
        }
    }
}
