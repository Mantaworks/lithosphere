//! Small bounded Rust subprocess client; uses the same scoped application types.
use crate::{agent::Scope, agent_transport};
use lithosphere_engine::{Error, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    io::{BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rpc,
    ModernMcp,
    LegacyMcp,
}
pub struct Client {
    child: Child,
    input: Option<ChildStdin>,
    output: Option<mpsc::Receiver<Result<Value>>>,
    reader: Option<JoinHandle<()>>,
    sequence: u64,
    mode: Mode,
    pub timeout: Duration,
}
impl Client {
    pub fn spawn(executable: &Path, project: &Path, writable: bool, mode: Mode) -> Result<Self> {
        let mut command = Command::new(executable);
        command
            .arg("serve")
            .arg(project)
            .arg("--protocol")
            .arg(if mode == Mode::Rpc { "rpc" } else { "mcp" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if writable {
            command.arg("--write");
        }
        let mut child = command
            .spawn()
            .map_err(|e| Error::new("client_spawn", e.to_string()))?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| Error::new("client_pipe", "stdin missing"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("client_pipe", "stdout missing"))?;
        let (send, receive) = mpsc::sync_channel(32);
        let reader = thread::Builder::new()
            .name("lithosphere-client".into())
            .spawn(move || {
                let mut stream = BufReader::new(stdout);
                loop {
                    let item = match agent_transport::line(&mut stream, 2 * 1024 * 1024) {
                        Ok(Some(Ok(bytes))) => serde_json::from_slice(&bytes)
                            .map_err(|e| Error::new("client_json", e.to_string())),
                        Ok(Some(Err(()))) => {
                            Err(Error::new("client_output_limit", "response exceeds2MiB"))
                        }
                        Ok(None) => break,
                        Err(e) => Err(Error::new("client_read", e.to_string())),
                    };
                    let failed = item.is_err();
                    if send.send(item).is_err() || failed {
                        break;
                    }
                }
            });
        let reader = match reader {
            Ok(reader) => reader,
            Err(error) => {
                drop(input);
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::new("client_thread", error.to_string()));
            }
        };
        let mut this = Self {
            child,
            input: Some(input),
            output: Some(receive),
            reader: Some(reader),
            sequence: 0,
            mode,
            timeout: Duration::from_secs(10),
        };
        match mode {
            Mode::ModernMcp => {
                let response = this.request("server/discover", json!({}))?;
                if !response["supportedVersions"]
                    .as_array()
                    .is_some_and(|v| v.contains(&json!("2026-07-28")))
                {
                    return Err(Error::new("protocol_version", "modern MCP unavailable"));
                }
            }
            Mode::LegacyMcp => {
                let response=this.request("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"lithosphere-rust","version":"0.1.0"}}))?;
                if response["protocolVersion"] != "2025-11-25" {
                    return Err(Error::new(
                        "protocol_version",
                        "unsupported negotiated MCP version",
                    ));
                }
                this.notify("notifications/initialized", json!({}))?;
            }
            Mode::Rpc => (),
        }
        Ok(this)
    }
    fn send(&mut self, value: &Value) -> Result<()> {
        let mut bytes =
            serde_json::to_vec(value).map_err(|e| Error::new("client_json", e.to_string()))?;
        bytes.push(b'\n');
        if bytes.len() > 1048576 {
            return Err(Error::new("client_input_limit", "request exceeds1MiB"));
        }
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| Error::new("client_closed", "client is closed"))?;
        input
            .write_all(&bytes)
            .and_then(|_| input.flush())
            .map_err(|e| Error::new("client_write", e.to_string()))
    }
    pub fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        self.send(&json!({"jsonrpc":"2.0","method":method,"params":params}))
    }
    pub fn request(&mut self, method: &str, mut params: Value) -> Result<Value> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::new("client_id", "request ids exhausted"))?;
        let id = format!("rust-{}", self.sequence);
        if self.mode == Mode::ModernMcp {
            params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"lithosphere-rust","version":"0.1.0"}});
        }
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let response = self
                .output
                .as_ref()
                .ok_or_else(|| Error::new("client_closed", "client is closed"))?
                .recv_timeout(deadline.saturating_duration_since(Instant::now()));
            let response = match response {
                Ok(v) => v?,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.notify("notifications/cancelled", json!({"requestId":id}))?;
                    return Err(Error::new("client_timeout", "response deadline exhausted"));
                }
                Err(_) => return Err(Error::new("client_closed", "server closed its output")),
            };
            if response["id"] != id {
                continue;
            }
            if let Some(error) = response.get("error") {
                return Err(Error::new("remote_error", error.to_string()));
            }
            return response
                .get("result")
                .cloned()
                .ok_or_else(|| Error::new("client_response", "response lacks a result"));
        }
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
            return Err(Error::new(
                "remote_error",
                result["structuredContent"]["error"].to_string(),
            ));
        }
        result
            .get("structuredContent")
            .cloned()
            .ok_or_else(|| Error::new("client_response", "tool lacks structured content"))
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
        self.input.take();
        let start = Instant::now();
        loop {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            if start.elapsed() > Duration::from_secs(3) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.output.take();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}
