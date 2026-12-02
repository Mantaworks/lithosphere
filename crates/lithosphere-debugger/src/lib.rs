//! Optional, explicitly authorized runtime service. Opening an image never runs it.
mod dap;
pub mod mapping;
mod support;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub use support::{Cancellation, Error, Result};

const MAX_EVENTS: usize = 64;
static SERIAL: AtomicU64 = AtomicU64::new(1);

/// Selected by the operator, never a path obtained from the inspected binary.
#[derive(Clone)]
pub struct Configuration {
    pub adapter: PathBuf,
    pub remote: Option<RemoteConfiguration>,
}
/// Set by the operator at service startup, never by inspected metadata or an
/// agent-supplied connection string. Existing remote targets detach by default.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteConfiguration {
    pub endpoint: SocketAddr,
    pub terminate_owned_target: bool,
}
fn yes() -> bool {
    true
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteOptions {
    pub program: PathBuf,
    #[serde(default)]
    pub functions: Vec<String>,
    #[serde(default = "yes")]
    pub stop_on_entry: bool,
}
pub struct RemoteRequest {
    pub options: RemoteOptions,
    pub image: mapping::StaticModule,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub project_id: String,
    pub revision: String,
    pub artifact: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Stop {
    pub session_id: String,
    pub generation: u64,
}
/// Static metadata is supplied by the application, never deserialized as a
/// trusted image descriptor from an agent request.
pub struct BindRequest {
    pub stop: Stop,
    pub module_id: String,
    pub image: mapping::StaticModule,
    pub file: PathBuf,
}
#[derive(Default, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MapDirection {
    #[default]
    RuntimeToStatic,
    StaticToRuntime,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MapRequest {
    pub stop: Stop,
    pub binding_id: String,
    pub address: String,
    #[serde(default)]
    pub direction: MapDirection,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Probe,
    Launch {
        program: PathBuf,
        #[serde(default)]
        arguments: Vec<String>,
        #[serde(default)]
        functions: Vec<String>,
        #[serde(default)]
        stop_on_entry: bool,
    },
    Poll {
        session_id: String,
        #[serde(default)]
        wait_ms: u64,
    },
    Inspect {
        stop: Stop,
        query: Query,
    },
    Control {
        stop: Stop,
        command: Control,
        thread_id: i64,
    },
    FunctionBreakpoints {
        stop: Stop,
        names: Vec<String>,
    },
    Watchpoints {
        stop: Stop,
        points: Vec<Watchpoint>,
    },
    Close {
        session_id: String,
    },
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    Threads,
    Modules {
        offset: usize,
        limit: usize,
    },
    Stack {
        thread_id: i64,
        offset: usize,
        limit: usize,
    },
    Scopes {
        frame_id: i64,
    },
    Variables {
        reference: i64,
        offset: usize,
        limit: usize,
    },
    Memory {
        reference: String,
        offset: i64,
        count: usize,
    },
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Continue,
    Next,
    StepIn,
    StepOut,
    Pause,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Watchpoint {
    pub address: String,
    pub bytes: usize,
    pub access: WatchAccess,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum WatchAccess {
    Read,
    Write,
    ReadWrite,
}

#[derive(Default)]
pub struct Service {
    configuration: Option<Configuration>,
    session: Option<Session>,
}
impl Service {
    pub fn configured(configuration: Configuration) -> Self {
        Self {
            configuration: Some(configuration),
            session: None,
        }
    }
    pub fn enabled(&self) -> bool {
        self.configuration.is_some()
    }
    pub fn execute(
        &mut self,
        identity: Identity,
        request: Request,
        max_ms: u64,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        cancel.check()?;
        let configuration = self.configuration.as_ref().ok_or_else(|| {
            Error::new(
                "execution_denied",
                "runtime execution requires explicit debugger capability; --write is separate",
            )
        })?;
        if !(1..=10000).contains(&max_ms) {
            return Err(Error::new(
                "debugger_limit",
                "debugger max_ms must be1..10000",
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(max_ms);
        if matches!(request, Request::Probe) {
            let hash = file_hash(&configuration.adapter, 64 * 1024 * 1024)?;
            let session =
                Session::connect(&configuration.adapter, hash, identity, deadline, cancel)?;
            return Ok(
                json!({"adapter_sha256":session.adapter_sha256,"capabilities":session.capabilities,
                "closed":true,"target_launched":false,"user_init_files_disabled":true}),
            );
        }
        if let Request::Launch {
            program,
            arguments,
            functions,
            stop_on_entry,
        } = request
        {
            if self.session.is_some() {
                return Err(Error::new(
                    "debugger_session_active",
                    "close the current session before launching another target",
                ));
            }
            if arguments.len() > 32
                || functions.len() > 64
                || arguments
                    .iter()
                    .chain(functions.iter())
                    .any(|s| s.len() > 4096 || s.contains('\0'))
                || arguments
                    .iter()
                    .chain(functions.iter())
                    .map(String::len)
                    .sum::<usize>()
                    > 8192
            {
                return Err(Error::new(
                    "debugger_limit",
                    "launch arguments/breakpoints exceed bounds",
                ));
            }
            let program = program
                .canonicalize()
                .map_err(|e| Error::new("debugger_file", e.to_string()))?;
            if file_hash(&program, 128 * 1024 * 1024)? != identity.artifact_sha256 {
                return Err(Error::new(
                    "debugger_binary_identity",
                    "explicit executable does not match this artifact's current bytes",
                ));
            }
            let adapter_hash = file_hash(&configuration.adapter, 64 * 1024 * 1024)?;
            let mut session = Session::start(
                &configuration.adapter,
                adapter_hash,
                identity,
                &program,
                &arguments,
                &functions,
                stop_on_entry,
                deadline,
                cancel,
            )?;
            // Verify again after backend setup; never claim a changed executable
            // is bound merely because its original pathname matched.
            if file_hash(&program, 128 * 1024 * 1024)? != session.identity.artifact_sha256 {
                return Err(Error::new(
                    "debugger_binary_identity",
                    "executable changed during launch",
                ));
            }
            let result = session.snapshot();
            self.session = Some(session);
            return Ok(result);
        }
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| Error::new("debugger_no_session", "no active runtime session"))?;
        let closing_owned = matches!(&request, Request::Close { .. })
            && session.identity.project_id == identity.project_id
            && session.identity.artifact == identity.artifact;
        if session.identity != identity && !closing_owned {
            return Err(Error::new(
                "debugger_scope",
                "runtime session belongs to a different artifact/revision/mapping",
            ));
        }
        let result = session.execute(request, deadline, cancel);
        // An interrupted request leaves backend state uncertain. Close the
        // owned target rather than accepting late responses against new work.
        if result.as_ref().err().is_some_and(|e| {
            matches!(
                e.code,
                "cancelled"
                    | "debugger_timeout"
                    | "debugger_transport"
                    | "debugger_protocol"
                    | "debugger_eof"
                    | "debugger_backend"
            )
        }) || result.as_ref().ok().is_some_and(|v| v["closed"] == true)
        {
            self.session.take();
        }
        result
    }
    pub fn close(&mut self) {
        self.session.take();
    }
    fn active(&mut self, identity: &Identity) -> Result<&mut Session> {
        if self.configuration.is_none() {
            return Err(Error::new(
                "execution_denied",
                "runtime access requires explicit debugger capability",
            ));
        }
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| Error::new("debugger_no_session", "no active runtime session"))?;
        if &session.identity != identity {
            return Err(Error::new(
                "debugger_scope",
                "runtime session belongs to a different project/revision/artifact/map",
            ));
        }
        Ok(session)
    }
    pub fn bind(
        &mut self,
        identity: Identity,
        request: BindRequest,
        max_ms: u64,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        let deadline = operation_deadline(max_ms)?;
        let result = self.active(&identity)?.bind(request, deadline, cancel);
        self.discard_uncertain(&result);
        result
    }
    pub fn map(
        &mut self,
        identity: Identity,
        request: MapRequest,
        max_ms: u64,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        let deadline = operation_deadline(max_ms)?;
        let result = self.active(&identity)?.map(request, deadline, cancel);
        self.discard_uncertain(&result);
        result
    }
    fn discard_uncertain(&mut self, result: &Result<Value>) {
        if result.as_ref().err().is_some_and(|e| {
            matches!(
                e.code,
                "cancelled"
                    | "debugger_timeout"
                    | "debugger_transport"
                    | "debugger_protocol"
                    | "debugger_eof"
                    | "debugger_backend"
            )
        }) {
            self.session.take();
        }
    }
    pub fn connect_remote(
        &mut self,
        identity: Identity,
        request: RemoteRequest,
        max_ms: u64,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        cancel.check()?;
        let configuration = self.configuration.as_ref().ok_or_else(|| {
            Error::new(
                "execution_denied",
                "runtime access requires explicit debugger capability",
            )
        })?;
        let remote = configuration.remote.clone().ok_or_else(|| {
            Error::new(
                "debugger_remote_denied",
                "remote endpoint must be selected by the operator at service startup",
            )
        })?;
        if remote.endpoint.port() == 0 {
            return Err(Error::new(
                "debugger_remote_endpoint",
                "remote port must be1..65535",
            ));
        }
        if self.session.is_some() {
            return Err(Error::new(
                "debugger_session_active",
                "close the active session before connecting",
            ));
        }
        let options = request.options;
        if options.functions.len() > 64
            || options
                .functions
                .iter()
                .any(|n| n.len() > 256 || n.contains('\0'))
        {
            return Err(Error::new(
                "debugger_limit",
                "at most64 function breakpoints,256bytes per name",
            ));
        }
        if request.image.artifact != identity.artifact
            || request.image.artifact_sha256 != identity.artifact_sha256
            || request.image.mapping_sha256 != identity.mapping_sha256
        {
            return Err(Error::new(
                "debugger_scope",
                "remote static descriptor differs from the application scope",
            ));
        }
        let program = options
            .program
            .canonicalize()
            .map_err(|e| Error::new("debugger_file", e.to_string()))?;
        if file_hash(&program, 128 * 1024 * 1024)? != identity.artifact_sha256 {
            return Err(Error::new(
                "debugger_binary_identity",
                "explicit remote symbol image differs from the artifact",
            ));
        }
        let deadline = operation_deadline(max_ms)?;
        let hash = file_hash(&configuration.adapter, 64 * 1024 * 1024)?;
        let mut session =
            Session::connect(&configuration.adapter, hash, identity, deadline, cancel)?;
        session.transport.terminate_debuggee = remote.terminate_owned_target;
        let version = session.capabilities["$__lldb_version"]
            .as_str()
            .unwrap_or("");
        if !version.starts_with("lldb version 21.") && !version.starts_with("lldb-2103.") {
            return Err(Error::new(
                "debugger_unsupported",
                "structured gdb-remote profile is verified against LLDB21/Apple2103 only",
            ));
        }
        session.remote = Some(remote.clone());
        session.state = "configuring";
        session.call("attach",json!({"program":program,"stopOnEntry":true,
            "gdb-remote-hostname":remote.endpoint.ip().to_string(),"gdb-remote-port":remote.endpoint.port(),
            "initCommands":["settings set target.load-script-from-symbol-file false"]}),deadline,cancel)?;
        let expected = mapping::linkage(&request.image.linkage_hex)?;
        let modules = session.loaded_modules(deadline, cancel)?;
        let matches: Vec<_> = modules
            .iter()
            .filter(|module| {
                module["id"]
                    .as_str()
                    .is_some_and(|id| mapping::linkage(id).ok().as_ref() == Some(&expected))
                    && module["addressRange"]
                        .as_str()
                        .and_then(|s| mapping::address(s).ok())
                        .is_some_and(|address| address != u64::MAX)
            })
            .collect();
        if matches.len() != 1 {
            return Err(Error::new(
                "debugger_module_identity",
                "remote process must contain one loaded module matching the static UUID/build-id",
            ));
        }
        session.finish_configuration(
            &options.functions,
            options.stop_on_entry,
            deadline,
            cancel,
        )?;
        let result = session.snapshot();
        self.session = Some(session);
        Ok(result)
    }
}
fn operation_deadline(max_ms: u64) -> Result<Instant> {
    if !(1..=10000).contains(&max_ms) {
        return Err(Error::new(
            "debugger_limit",
            "debugger max_ms must be1..10000",
        ));
    }
    Ok(Instant::now() + Duration::from_millis(max_ms))
}

fn file_hash(path: &Path, limit: u64) -> Result<String> {
    let file = File::open(path).map_err(|e| Error::new("debugger_file", e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::new("debugger_file", e.to_string()))?;
    if !meta.is_file() || meta.len() > limit {
        return Err(Error::new(
            "debugger_file",
            "expected bounded regular executable file",
        ));
    }
    let mut bytes = vec![];
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("debugger_file", e.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(Error::new("debugger_file", "executable grew beyond limit"));
    }
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

struct Session {
    transport: dap::Transport,
    identity: Identity,
    id: String,
    adapter_sha256: String,
    capabilities: Value,
    state: &'static str,
    generation: u64,
    module_generation: u64,
    events: VecDeque<Value>,
    omitted_events: u64,
    bindings: VecDeque<mapping::Binding>,
    remote: Option<RemoteConfiguration>,
}
impl Session {
    #[allow(clippy::too_many_arguments)]
    fn start(
        adapter: &Path,
        adapter_sha256: String,
        identity: Identity,
        program: &Path,
        arguments: &[String],
        functions: &[String],
        stop_on_entry: bool,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Self> {
        let mut session = Self::connect(adapter, adapter_sha256, identity, deadline, cancel)?;
        session.configure(
            program,
            arguments,
            functions,
            stop_on_entry,
            deadline,
            cancel,
        )?;
        Ok(session)
    }
    fn connect(
        adapter: &Path,
        adapter_sha256: String,
        identity: Identity,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut session = Self {
            transport: dap::Transport::spawn(adapter)?,
            identity,
            id: format!(
                "debug-{}-{nanos:x}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ),
            adapter_sha256,
            capabilities: Value::Null,
            state: "initializing",
            generation: 0,
            module_generation: 0,
            events: VecDeque::new(),
            omitted_events: 0,
            bindings: VecDeque::new(),
            remote: None,
        };
        session.capabilities = session.call(
            "initialize",
            json!({"adapterID":"lldb-dap", "clientID":"lithosphere",
            "pathFormat":"path","linesStartAt1":true,"columnsStartAt1":true,
            "supportsVariableType":true,"supportsMemoryReferences":true,"sourceInitFile":false}),
            deadline,
            cancel,
        )?;
        session.state = "initialized";
        Ok(session)
    }
    fn configure(
        &mut self,
        program: &Path,
        arguments: &[String],
        functions: &[String],
        stop_on_entry: bool,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<()> {
        let session = self;
        session.state = "configuring";
        session.call(
            "launch",
            json!({"program":program,"args":arguments,"cwd":program.parent(),
            "stopOnEntry":true,"disableASLR":false,
            "initCommands":["settings set target.load-script-from-symbol-file false"]}),
            deadline,
            cancel,
        )?;
        session.finish_configuration(functions, stop_on_entry, deadline, cancel)
    }
    fn finish_configuration(
        &mut self,
        functions: &[String],
        stop_on_entry: bool,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<()> {
        let session = self;
        if !functions.is_empty() {
            session.require_capability("supportsFunctionBreakpoints")?;
            let breakpoints: Vec<_> = functions.iter().map(|name| json!({"name":name})).collect();
            session.call(
                "setFunctionBreakpoints",
                json!({"breakpoints":breakpoints}),
                deadline,
                cancel,
            )?;
        }
        session.require_capability("supportsConfigurationDoneRequest")?;
        session.call("configurationDone", json!({}), deadline, cancel)?;
        // LLDB's automatic Continue inside configurationDone can stall in the
        // macOS loader. Negotiate an actual entry stop first, then issue the
        // ordinary explicit control request, as with a user-initiated resume.
        while session.state != "stopped" {
            let message = session.transport.receive(deadline, cancel)?;
            if message["type"] != "event" {
                return Err(Error::new(
                    "debugger_protocol",
                    "expected initial stopped event",
                ));
            }
            session.event(message)?;
            if session.state == "exited" {
                return Err(Error::new(
                    "debugger_backend",
                    "target exited before entry handshake",
                ));
            }
        }
        if !stop_on_entry {
            let thread_id = session
                .events
                .iter()
                .rev()
                .find(|e| e["event"] == "stopped")
                .and_then(|e| e.pointer("/body/threadId"))
                .and_then(Value::as_i64)
                .filter(|id| *id > 0)
                .ok_or_else(|| {
                    Error::new("debugger_protocol", "entry stop has no target thread")
                })?;
            // LLDB's configurationDone contract asks the client to obtain the
            // initial thread baseline. On the observed Apple backend, omitting
            // this barrier can leave the subsequent resume in the loader.
            let threads = session.call("threads", json!({}), deadline, cancel)?;
            if !threads["threads"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["id"].as_i64() == Some(thread_id)))
            {
                return Err(Error::new(
                    "debugger_protocol",
                    "entry thread missing from initial baseline",
                ));
            }
            session.generation = session
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::new("debugger_protocol", "stop generation exhausted"))?;
            session.state = "running";
            session.call(
                "continue",
                json!({"threadId":thread_id,"singleThread":false}),
                deadline,
                cancel,
            )?;
        }
        Ok(())
    }
    fn snapshot(&mut self) -> Value {
        json!({"session_id":self.id,"identity":self.identity,"state":self.state,
            "stop":Stop {session_id:self.id.clone(),generation:self.generation},
            "module_generation":self.module_generation,"adapter_sha256":self.adapter_sha256,
            "capabilities":self.capabilities,"events":self.events,"omitted_events":self.omitted_events,
            "user_init_files_disabled":true,"source_scripts_disabled":true,
            "launch_handshake":"explicit_entry_threads_continue_v1",
            "remote":self.remote,
            "target_ownership":if self.transport.terminate_debuggee {"operator_owned"} else {"external_detach"},
            "limitations":["Runtime/static navigation requires an explicit current UUID/file-hash/region binding; source and runtime bytes are distinct observations.",
                "Execution is not a sandbox. Runtime mutations do not edit project facts or immutable artifact bytes.",
                "Event history retains the latest64 entries; target output is bounded per event."]})
    }
    fn event(&mut self, mut message: Value) -> Result<()> {
        match message["event"].as_str() {
            Some("stopped") => {
                self.state = "stopped";
                self.generation = self
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| Error::new("debugger_protocol", "stop generation exhausted"))?;
            }
            Some("continued") => {
                self.state = "running";
            }
            Some("terminated" | "exited") => {
                self.state = "exited";
            }
            Some("module") => {
                self.module_generation =
                    self.module_generation.checked_add(1).ok_or_else(|| {
                        Error::new("debugger_protocol", "module generation exhausted")
                    })?;
            }
            _ => {}
        }
        if let Some(output) = message.pointer_mut("/body/output") {
            if let Some(text) = output.as_str().filter(|text| text.len() > 16384) {
                let mut end = 16384;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                let short = text[..end].to_owned();
                *output = json!(short);
                message["body"]["output_truncated"] = json!(true);
            }
        }
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
            self.omitted_events += 1;
        }
        self.events.push_back(message);
        Ok(())
    }
    fn call(
        &mut self,
        command: &str,
        arguments: Value,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        cancel.check()?;
        let seq = self.transport.send(command, arguments)?;
        loop {
            let message = self.transport.receive(deadline, cancel)?;
            match message["type"].as_str() {
                Some("event") => self.event(message)?,
                Some("response")
                    if message["request_seq"].as_u64() == Some(seq)
                        && message["command"] == command =>
                {
                    if message["success"] != true {
                        let text = message["message"]
                            .as_str()
                            .unwrap_or("adapter rejected request");
                        return Err(Error::new(
                            "debugger_backend",
                            text.chars().take(4096).collect::<String>(),
                        ));
                    }
                    return Ok(message.get("body").cloned().unwrap_or_else(|| json!({})));
                }
                _ => {
                    return Err(Error::new(
                        "debugger_protocol",
                        "unexpected adapter response/correlation",
                    ))
                }
            }
        }
    }
    fn drain(&mut self) -> Result<()> {
        for _ in 0..128 {
            let Some(message) = self.transport.try_receive()? else {
                return Ok(());
            };
            if message["type"] != "event" {
                return Err(Error::new(
                    "debugger_protocol",
                    "unexpected unsolicited adapter message",
                ));
            }
            self.event(message)?;
        }
        Err(Error::new(
            "debugger_protocol",
            "adapter event burst exceeds bound",
        ))
    }
    fn require_session(&self, id: &str) -> Result<()> {
        if id != self.id {
            return Err(Error::new(
                "debugger_session",
                "stale or wrong runtime session",
            ));
        }
        Ok(())
    }
    fn module(&mut self, id: &str, deadline: Instant, cancel: &dyn Cancellation) -> Result<Value> {
        if id.len() > 192 {
            return Err(Error::new(
                "debugger_module_identity",
                "module ID exceeds bounds",
            ));
        }
        let rows = self.loaded_modules(deadline, cancel)?;
        let mut found = rows.iter().filter(|m| m["id"].as_str() == Some(id));
        let module = found.next().cloned().ok_or_else(|| {
            Error::new(
                "debugger_module_unloaded",
                "selected module is no longer loaded",
            )
        })?;
        if found.next().is_some() {
            return Err(Error::new(
                "debugger_module_identity",
                "module ID is ambiguous",
            ));
        }
        Ok(module)
    }
    fn loaded_modules(
        &mut self,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Vec<Value>> {
        self.require_capability("supportsModulesRequest")?;
        let body = self.call(
            "modules",
            json!({"startModule":0,"moduleCount":2048}),
            deadline,
            cancel,
        )?;
        let rows = body["modules"]
            .as_array()
            .ok_or_else(|| Error::new("debugger_protocol", "modules array missing"))?;
        if rows.len() > 2048 {
            return Err(Error::new("debugger_limit", "module inventory exceeds2048"));
        }
        Ok(rows.clone())
    }
    fn bind(
        &mut self,
        request: BindRequest,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        cancel.check()?;
        self.drain()?;
        self.require_stop(&request.stop)?;
        let module = self.module(&request.module_id, deadline, cancel)?;
        self.require_stop(&request.stop)?;
        let file = request
            .file
            .canonicalize()
            .map_err(|e| Error::new("debugger_file", e.to_string()))?;
        if module["path"].as_str() != file.to_str() {
            return Err(Error::new(
                "debugger_module_identity",
                "explicit module file differs from the backend's loaded module path",
            ));
        }
        if file_hash(&file, 128 * 1024 * 1024)? != request.image.artifact_sha256 {
            return Err(Error::new(
                "debugger_binary_identity",
                "explicit module file does not match the static artifact's bytes",
            ));
        }
        let header = mapping::address(module["addressRange"].as_str().ok_or_else(|| {
            Error::new(
                "debugger_module_identity",
                "module has no loaded object-header address",
            )
        })?)?;
        let binding = mapping::Binding::new(
            self.identity.clone(),
            request.stop,
            request.module_id,
            self.module_generation,
            header,
            request.image,
        )?;
        let summary = binding.summary();
        self.bindings.retain(|b| b.id != binding.id);
        if self.bindings.len() == 32 {
            self.bindings.pop_front();
        }
        self.bindings.push_back(binding);
        Ok(json!({"binding":summary,"snapshot":self.snapshot()}))
    }
    fn map(
        &mut self,
        request: MapRequest,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        cancel.check()?;
        self.drain()?;
        self.require_stop(&request.stop)?;
        let binding = self
            .bindings
            .iter()
            .find(|b| b.id == request.binding_id)
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    "debugger_stale_binding",
                    "unknown or expired runtime/static binding",
                )
            })?;
        binding.current(&self.identity, &request.stop, self.module_generation)?;
        let module = self.module(&binding.module_id, deadline, cancel)?;
        self.require_stop(&request.stop)?;
        binding.current(&self.identity, &request.stop, self.module_generation)?;
        let header = mapping::address(module["addressRange"].as_str().ok_or_else(|| {
            Error::new(
                "debugger_module_identity",
                "module has no loaded object-header address",
            )
        })?)?;
        if header != binding.runtime_header {
            return Err(Error::new(
                "debugger_stale_binding",
                "loaded module header changed; rebind explicitly",
            ));
        }
        let address = mapping::address(&request.address)?;
        let mapped = match request.direction {
            MapDirection::RuntimeToStatic => binding.map(address)?,
            MapDirection::StaticToRuntime => binding.map_static(address)?,
        };
        Ok(json!({"mapping":mapped,"snapshot":self.snapshot()}))
    }
    fn require_stop(&self, stop: &Stop) -> Result<()> {
        self.require_session(&stop.session_id)?;
        if stop.generation != self.generation || self.state != "stopped" {
            return Err(Error::new(
                "debugger_stale_stop",
                "refresh stopped state before using frame, variable or runtime references",
            ));
        }
        Ok(())
    }
    fn require_capability(&self, name: &str) -> Result<()> {
        if self.capabilities[name] != true {
            return Err(Error::new(
                "debugger_unsupported",
                format!("adapter did not negotiate {name}"),
            ));
        }
        Ok(())
    }
    fn execute(
        &mut self,
        request: Request,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        self.drain()?;
        let data = match request {
            Request::Launch { .. } | Request::Probe => unreachable!(),
            Request::Close { session_id } => {
                self.require_session(&session_id)?;
                self.transport.close();
                return Ok(json!({"closed":true,"session_id":self.id}));
            }
            Request::Poll {
                session_id,
                wait_ms,
            } => {
                self.require_session(&session_id)?;
                if wait_ms > 1000 {
                    return Err(Error::new("debugger_limit", "poll wait_ms must be0..1000"));
                }
                if wait_ms > 0 {
                    let until = deadline.min(Instant::now() + Duration::from_millis(wait_ms));
                    match self.transport.receive(until, cancel) {
                        Ok(message) if message["type"] == "event" => {
                            self.event(message)?;
                            self.drain()?;
                        }
                        Ok(_) => {
                            return Err(Error::new(
                                "debugger_protocol",
                                "unsolicited adapter response",
                            ))
                        }
                        Err(error) if error.code == "debugger_timeout" => {}
                        Err(error) => return Err(error),
                    }
                }
                json!({})
            }
            Request::Inspect { stop, query } => {
                self.require_stop(&stop)?;
                self.inspect(query, deadline, cancel)?
            }
            Request::FunctionBreakpoints { stop, names } => {
                self.require_stop(&stop)?;
                self.require_capability("supportsFunctionBreakpoints")?;
                if names.len() > 64 || names.iter().any(|n| n.len() > 256 || n.contains('\0')) {
                    return Err(Error::new(
                        "debugger_limit",
                        "at most64 function breakpoints,256bytes per name",
                    ));
                }
                let breakpoints: Vec<_> = names.iter().map(|name| json!({"name":name})).collect();
                self.call(
                    "setFunctionBreakpoints",
                    json!({"breakpoints":breakpoints}),
                    deadline,
                    cancel,
                )?
            }
            Request::Watchpoints { stop, points } => {
                self.require_stop(&stop)?;
                self.require_capability("supportsDataBreakpoints")?;
                if points.len() > 4 {
                    return Err(Error::new(
                        "debugger_limit",
                        "at most4 hardware watchpoints; backend may support fewer",
                    ));
                }
                let mut breakpoints = vec![];
                for point in points {
                    let address = u64::from_str_radix(
                        point.address.strip_prefix("0x").unwrap_or(&point.address),
                        16,
                    )
                    .map_err(|_| {
                        Error::new(
                            "debugger_address",
                            "watchpoint requires a hexadecimal address",
                        )
                    })?;
                    if ![1, 2, 4, 8].contains(&point.bytes)
                        || address.checked_add(point.bytes as u64).is_none()
                    {
                        return Err(Error::new(
                            "debugger_limit",
                            "watchpoint size must be1,2,4or8 with a non-overflowing range",
                        ));
                    }
                    let access = match point.access {
                        WatchAccess::Read => "read",
                        WatchAccess::Write => "write",
                        WatchAccess::ReadWrite => "readWrite",
                    };
                    breakpoints.push(
                        json!({"dataId":format!("{address:x}/{}",point.bytes),"accessType":access}),
                    );
                }
                let result = self.call(
                    "setDataBreakpoints",
                    json!({"breakpoints":breakpoints}),
                    deadline,
                    cancel,
                )?;
                json!({"backend":result,"write_semantics":"LLDB write-on-modify; equal-value writes may not stop"})
            }
            Request::Control {
                stop,
                command,
                thread_id,
            } => {
                self.require_session(&stop.session_id)?;
                if thread_id <= 0 {
                    return Err(Error::new(
                        "debugger_thread",
                        "positive target thread id required",
                    ));
                }
                let name = match command {
                    Control::Continue => "continue",
                    Control::Next => "next",
                    Control::StepIn => "stepIn",
                    Control::StepOut => "stepOut",
                    Control::Pause => "pause",
                };
                if matches!(command, Control::Pause) {
                    if self.state != "running" {
                        return Err(Error::new(
                            "debugger_state",
                            "pause requires a running target",
                        ));
                    }
                } else {
                    self.require_stop(&stop)?;
                }
                // Invalidate before resume, even if no continued event arrives.
                self.generation += 1;
                self.state = if matches!(command, Control::Pause) {
                    "pausing"
                } else {
                    "running"
                };
                self.call(
                    name,
                    json!({"threadId":thread_id,"singleThread":false,"granularity":"instruction"}),
                    deadline,
                    cancel,
                )?
            }
        };
        Ok(json!({"snapshot":self.snapshot(),"result":data}))
    }
    fn inspect(
        &mut self,
        query: Query,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        fn page(offset: usize, limit: usize) -> Result<()> {
            if offset > 100000 || !(1..=64).contains(&limit) {
                return Err(Error::new("debugger_limit", "offset<=100000, limit1..64"));
            }
            Ok(())
        }
        let (command, args) = match query {
            Query::Threads => ("threads", json!({})),
            Query::Modules { offset, limit } => {
                page(offset, limit)?;
                self.require_capability("supportsModulesRequest")?;
                let mut body = self.call(
                    "modules",
                    json!({"startModule":0,"moduleCount":2048}),
                    deadline,
                    cancel,
                )?;
                let rows = body["modules"]
                    .as_array_mut()
                    .ok_or_else(|| Error::new("debugger_protocol", "modules array missing"))?;
                if rows.len() > 2048 {
                    return Err(Error::new("debugger_limit", "module inventory exceeds2048"));
                }
                let total = rows.len();
                let items: Vec<_> = rows.iter().skip(offset).take(limit).cloned().collect();
                return Ok(
                    json!({"modules":items,"total":total,"offset":offset,"limit":limit,
                    "next_offset":(offset.saturating_add(limit)<total).then_some(offset.saturating_add(limit)),
                    "identity_verified":false,"note":"Backend module IDs/load headers are observations; content/static mapping verification is separate."}),
                );
            }
            Query::Stack {
                thread_id,
                offset,
                limit,
            } => {
                page(offset, limit)?;
                (
                    "stackTrace",
                    json!({"threadId":thread_id,"startFrame":offset,"levels":limit}),
                )
            }
            Query::Scopes { frame_id } => ("scopes", json!({"frameId":frame_id})),
            Query::Variables {
                reference,
                offset,
                limit,
            } => {
                page(offset, limit)?;
                (
                    "variables",
                    json!({"variablesReference":reference,"start":offset,"count":limit,"format":{"hex":true}}),
                )
            }
            Query::Memory {
                reference,
                offset,
                count,
            } => {
                self.require_capability("supportsReadMemoryRequest")?;
                if reference.len() > 256 || !(1..=4096).contains(&count) {
                    return Err(Error::new(
                        "debugger_limit",
                        "memory count1..4096/reference<=256bytes",
                    ));
                }
                (
                    "readMemory",
                    json!({"memoryReference":reference,"offset":offset,"count":count}),
                )
            }
        };
        self.call(command, args, deadline, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn execution_is_separate_and_denied_by_default() {
        let mut service = Service::default();
        let identity = Identity {
            project_id: "p".into(),
            revision: "0x1".into(),
            artifact: "a".into(),
            artifact_sha256: "none".into(),
            mapping_sha256: "none".into(),
        };
        let error = service
            .execute(
                identity,
                Request::Poll {
                    session_id: "none".into(),
                    wait_ms: 0,
                },
                1000,
                &|| false,
            )
            .unwrap_err();
        assert_eq!(error.code, "execution_denied");
    }
    #[test]
    fn operations_have_typed_bounds_and_no_arbitrary_commands() {
        assert!(serde_json::from_value::<Request>(
            json!({"action":"evaluate","expression":"system(1)"})
        )
        .is_err());
        assert!(serde_json::from_value::<Request>(
            json!({"action":"launch","program":"x","initCommands":["script x"]})
        )
        .is_err());
    }
}
