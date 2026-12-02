//! Bounded owned local subprocess client for RPC and both supported MCP eras.
use crate::{Contract, Error, Negotiation, Result, Scope, LEGACY_MCP, MODERN_MCP};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rpc,
    ModernMcp,
    LegacyMcp,
}
pub struct Configuration {
    pub executable: PathBuf,
    pub project: PathBuf,
    pub writable: bool,
    pub analysis_extension: Option<PathBuf>,
    pub mode: Mode,
    pub timeout: Duration,
    pub negotiation: Negotiation,
}
impl Configuration {
    pub fn new(executable: impl Into<PathBuf>, project: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            project: project.into(),
            writable: false,
            analysis_extension: None,
            mode: Mode::ModernMcp,
            timeout: Duration::from_secs(10),
            negotiation: Negotiation {
                api_versions: vec![crate::API_VERSION],
                required_features: vec!["scoped-operations".into()],
            },
        }
    }
}
pub struct Client {
    child: Child,
    input: Option<SyncSender<Vec<u8>>>,
    output: Option<Receiver<Result<Value>>>,
    threads: Vec<JoinHandle<()>>,
    sequence: u64,
    mode: Mode,
    timeout: Duration,
    closed: bool,
    pub contract: Option<Contract>,
}
impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}
impl Client {
    pub fn spawn(executable: &Path, project: &Path, writable: bool, mode: Mode) -> Result<Self> {
        let mut c = Configuration::new(executable, project);
        c.writable = writable;
        c.mode = mode;
        Self::connect(c)
    }
    pub fn connect(configuration: Configuration) -> Result<Self> {
        if configuration.timeout.is_zero()
            || configuration.timeout > Duration::from_secs(60)
            || configuration.negotiation.api_versions.is_empty()
            || configuration.negotiation.api_versions.len() > 16
        {
            return Err(Error::new(
                "client_configuration",
                "invalid finite timeout or API versions",
            ));
        }
        let mut command = Command::new(&configuration.executable);
        command
            .arg("serve")
            .arg(&configuration.project)
            .args([
                "--protocol",
                if configuration.mode == Mode::Rpc {
                    "rpc"
                } else {
                    "mcp"
                },
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if configuration.writable {
            command.arg("--write");
        }
        if let Some(path) = &configuration.analysis_extension {
            command.arg("--analysis-extension").arg(path);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command
            .spawn()
            .map_err(|e| Error::new("client_spawn", e.to_string()))?;
        let mut this = Self {
            child,
            input: None,
            output: None,
            threads: vec![],
            sequence: 0,
            mode: configuration.mode,
            timeout: configuration.timeout,
            closed: false,
            contract: None,
        };
        let stdout = this
            .child
            .stdout
            .take()
            .ok_or_else(|| Error::new("client_io", "stdout missing"))?;
        let mut stdin = this
            .child
            .stdin
            .take()
            .ok_or_else(|| Error::new("client_io", "stdin missing"))?;
        let (tx, rx) = mpsc::sync_channel::<Result<Value>>(8);
        let (input, commands) = mpsc::sync_channel::<Vec<u8>>(1);
        this.input = Some(input);
        this.output = Some(rx);
        let failure = tx.clone();
        this.threads.push(
            thread::Builder::new()
                .name("lithosphere-sdk-input".into())
                .spawn(move || {
                    while let Ok(bytes) = commands.recv() {
                        if let Err(e) = stdin.write_all(&bytes).and_then(|_| stdin.flush()) {
                            let _ = failure.send(Err(Error::new("client_io", e.to_string())));
                            return;
                        }
                    }
                })
                .map_err(|e| Error::new("client_thread", e.to_string()))?,
        );
        this.threads.push(
            thread::Builder::new()
                .name("lithosphere-sdk-output".into())
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        let mut line = vec![];
                        let result =
                            match reader.by_ref().take(2097154).read_until(b'\n', &mut line) {
                                Ok(0) => break,
                                Ok(_) => {
                                    if line.len() > 2097153 || !line.ends_with(b"\n") {
                                        Err(Error::new(
                                            "client_output_limit",
                                            "response exceeds2MiB or lacks newline",
                                        ))
                                    } else {
                                        serde_json::from_slice(&line)
                                            .map_err(|e| Error::new("client_json", e.to_string()))
                                    }
                                }
                                Err(e) => Err(Error::new("client_io", e.to_string())),
                            };
                        let failed = result.is_err();
                        if tx.send(result).is_err() || failed {
                            break;
                        }
                    }
                })
                .map_err(|e| Error::new("client_thread", e.to_string()))?,
        );
        match this.mode {
            Mode::ModernMcp => {
                let d = this.request("server/discover", json!({}))?;
                if !d["supportedVersions"]
                    .as_array()
                    .is_some_and(|v| v.contains(&json!(MODERN_MCP)))
                {
                    return Err(Error::new("protocol_version", "modern MCP unavailable"));
                }
            }
            Mode::LegacyMcp => {
                let d=this.request("initialize",json!({"protocolVersion":LEGACY_MCP,"capabilities":{},"clientInfo":{"name":"lithosphere-sdk","version":env!("CARGO_PKG_VERSION")}}))?;
                if d["protocolVersion"] != LEGACY_MCP {
                    return Err(Error::new("protocol_version", "legacy MCP unavailable"));
                }
                this.notify("notifications/initialized", json!({}))?;
            }
            Mode::Rpc => {}
        }
        let data = this.call(
            "service.contract",
            serde_json::to_value(&configuration.negotiation)
                .map_err(|e| Error::new("client_json", e.to_string()))?,
        )?;
        let contract: Contract =
            serde_json::from_value(data).map_err(|e| Error::new("api_contract", e.to_string()))?;
        contract.validate(&configuration.negotiation)?;
        this.contract = Some(contract);
        Ok(this)
    }
    fn send(&mut self, message: Value) -> Result<()> {
        let mut bytes =
            serde_json::to_vec(&message).map_err(|e| Error::new("client_json", e.to_string()))?;
        if bytes.len() > 1048575 {
            return Err(Error::new("client_input_limit", "request exceeds1MiB"));
        }
        bytes.push(b'\n');
        self.input
            .as_ref()
            .ok_or_else(|| Error::new("client_closed", "client closed"))?
            .try_send(bytes)
            .map_err(|e| Error::new("client_io", e.to_string()))
    }
    pub fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        self.send(json!({"jsonrpc":"2.0","method":method,"params":params}))
    }
    pub fn request(&mut self, method: &str, mut params: Value) -> Result<Value> {
        if !params.is_object() {
            return Err(Error::new(
                "client_arguments",
                "request parameters must be an object",
            ));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::new("client_id", "request ids exhausted"))?;
        let id = format!("sdk-{}", self.sequence);
        if self.mode == Mode::ModernMcp {
            params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":MODERN_MCP,"io.modelcontextprotocol/clientInfo":{"name":"lithosphere-sdk","version":env!("CARGO_PKG_VERSION")},"io.modelcontextprotocol/clientCapabilities":{}});
        }
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + self.timeout;
        for _ in 0..32 {
            let result = self
                .output
                .as_ref()
                .ok_or_else(|| Error::new("client_closed", "client closed"))?
                .recv_timeout(deadline.saturating_duration_since(Instant::now()));
            let response = match result {
                Ok(r) => r?,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.notify("notifications/cancelled", json!({"requestId":id}));
                    self.close();
                    return Err(Error::new("client_timeout", "response deadline exhausted"));
                }
                Err(_) => return Err(Error::new("client_closed", "service output closed")),
            };
            if response["id"] != id {
                continue;
            }
            if response["jsonrpc"] != "2.0"
                || response.get("result").is_some() == response.get("error").is_some()
            {
                return Err(Error::new("client_protocol", "malformed JSON-RPC response"));
            }
            if let Some(error) = response.get("error") {
                return Err(Error::new(
                    error["data"]["code"].as_str().unwrap_or("remote_error"),
                    error["message"].as_str().unwrap_or("remote service error"),
                ));
            }
            return response
                .get("result")
                .cloned()
                .ok_or_else(|| Error::new("client_protocol", "response omitted result"));
        }
        Err(Error::new("client_protocol", "too many unmatched messages"))
    }
    pub fn call(&mut self, operation: &str, arguments: Value) -> Result<Value> {
        if self.mode == Mode::Rpc {
            return self.request(operation, arguments);
        }
        let result = self.request(
            "tools/call",
            json!({"name":operation,"arguments":arguments}),
        )?;
        if result["isError"] == true {
            let e = &result["structuredContent"]["error"];
            return Err(Error::new(
                e["code"].as_str().unwrap_or("remote_error"),
                e["message"].as_str().unwrap_or("remote operation failed"),
            ));
        }
        result
            .get("structuredContent")
            .cloned()
            .ok_or_else(|| Error::new("client_protocol", "tool omitted structuredContent"))
    }
    pub fn scope(&mut self, artifact: Option<&str>) -> Result<Scope> {
        let p = self.call("project.info", json!({}))?;
        let scope = Scope {
            project_id: p["project_id"].as_str().unwrap_or("").into(),
            revision: p["revision"].as_str().unwrap_or("").into(),
            artifact: artifact
                .or_else(|| p["artifacts"][0]["id"].as_str())
                .unwrap_or("")
                .into(),
        };
        if scope.project_id.is_empty() || scope.revision.is_empty() || scope.artifact.is_empty() {
            return Err(Error::new(
                "client_scope",
                "project has no valid scoped artifact",
            ));
        }
        Ok(scope)
    }
    pub fn scoped<T: Serialize>(
        &mut self,
        operation: &str,
        scope: &Scope,
        options: T,
    ) -> Result<Value> {
        self.call(
            operation,
            json!({"scope":scope,"options":options,"max_ms":5000,"max_output_bytes":262144}),
        )
    }
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        drop(self.input.take());
        // The leader remains unreaped until its own group is signalled; it
        // anchors that group identity even if a descendant holds stdout open.
        #[cfg(unix)]
        {
            let _ = Command::new("/bin/kill")
                .args(["-KILL", "--", &format!("-{}", self.child.id())])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.output.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
