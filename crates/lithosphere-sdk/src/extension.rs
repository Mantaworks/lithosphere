//! Versioned, byte-oriented isolated-process analysis extension contract.
use crate::{Error, Result, Scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
pub const PROTOCOL: &str = "lithosphere-extension-v1";
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub protocol: String,
    pub version: u32,
    pub id: String,
    pub capabilities: Vec<String>,
    pub limitations: Vec<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub scope: Scope,
    pub artifact_sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub space: String,
    pub address: String,
    pub hex: String,
    pub sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Describe {
        protocol: String,
        versions: Vec<u32>,
    },
    Analyze {
        protocol: String,
        version: u32,
        source: Source,
        window: Window,
    },
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub offset: usize,
    pub hex: String,
    pub label: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Analysis {
    pub protocol: String,
    pub version: u32,
    pub plugin_id: String,
    pub artifact_sha256: String,
    pub window_sha256: String,
    pub observations: Vec<Observation>,
    pub limitations: Vec<String>,
    pub unsupported_fields: Vec<String>,
}
enum Event {
    Bytes(bool, Vec<u8>),
    Closed(bool),
    Failed,
}
struct Owned {
    child: Child,
    events: Option<Receiver<Event>>,
    threads: Vec<JoinHandle<()>>,
    reaped: bool,
}
impl Drop for Owned {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.reaped {
            let _ = Command::new("/bin/kill")
                .args(["-KILL", "--", &format!("-{}", self.child.id())])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.events.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
pub fn exchange(
    executable: &Path,
    request: &Value,
    time_ms: u64,
    output_limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    if !(1..=10000).contains(&time_ms) || !(1024..=1048576).contains(&output_limit) {
        return Err(Error::new(
            "extension_limit",
            "invalid finite time/output limits",
        ));
    }
    if cancelled() {
        return Err(Error::new("cancelled", "extension cancelled before spawn"));
    }
    let mut input =
        serde_json::to_vec(request).map_err(|e| Error::new("extension_protocol", e.to_string()))?;
    if input.len() > 1048575 {
        return Err(Error::new("extension_limit", "extension input exceeds1MiB"));
    }
    input.push(b'\n');
    let mut command = Command::new(executable);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let child = command
        .spawn()
        .map_err(|e| Error::new("extension_start", e.to_string()))?;
    let mut owned = Owned {
        child,
        events: None,
        threads: vec![],
        reaped: false,
    };
    let mut stdin = owned
        .child
        .stdin
        .take()
        .ok_or_else(|| Error::new("extension_io", "missing stdin"))?;
    let stdout = owned
        .child
        .stdout
        .take()
        .ok_or_else(|| Error::new("extension_io", "missing stdout"))?;
    let stderr = owned
        .child
        .stderr
        .take()
        .ok_or_else(|| Error::new("extension_io", "missing stderr"))?;
    let (tx, rx) = mpsc::sync_channel(4);
    owned.events = Some(rx);
    let failed = tx.clone();
    owned.threads.push(
        thread::Builder::new()
            .name("lithosphere-extension-input".into())
            .spawn(move || {
                if stdin.write_all(&input).and_then(|_| stdin.flush()).is_err() {
                    let _ = failed.send(Event::Failed);
                }
            })
            .map_err(|e| Error::new("extension_io", e.to_string()))?,
    );
    for (mut stream, is_out) in [
        (Box::new(stdout) as Box<dyn Read + Send>, true),
        (Box::new(stderr) as Box<dyn Read + Send>, false),
    ] {
        let tx = tx.clone();
        owned.threads.push(
            thread::Builder::new()
                .name("lithosphere-extension-output".into())
                .spawn(move || {
                    let mut buffer = [0; 4096];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => {
                                let _ = tx.send(Event::Closed(is_out));
                                return;
                            }
                            Ok(n) => {
                                if tx.send(Event::Bytes(is_out, buffer[..n].to_vec())).is_err() {
                                    return;
                                }
                            }
                            Err(_) => {
                                let _ = tx.send(Event::Failed);
                                return;
                            }
                        }
                    }
                })
                .map_err(|e| Error::new("extension_io", e.to_string()))?,
        );
    }
    drop(tx);
    let start = Instant::now();
    let (mut out, mut err) = (vec![], vec![]);
    let (mut out_closed, mut err_closed) = (false, false);
    loop {
        if cancelled() {
            return Err(Error::new(
                "cancelled",
                "active isolated extension cancelled",
            ));
        }
        if start.elapsed() >= Duration::from_millis(time_ms) {
            return Err(Error::new(
                "extension_timeout",
                "isolated extension deadline exhausted",
            ));
        }
        if out_closed && err_closed {
            if let Some(status) = owned
                .child
                .try_wait()
                .map_err(|e| Error::new("extension_io", e.to_string()))?
            {
                owned.reaped = true;
                if !status.success() {
                    return Err(Error::new(
                        "extension_process",
                        format!(
                            "extension exited {status}: {}",
                            String::from_utf8_lossy(&err)
                        ),
                    ));
                }
                if !out.ends_with(b"\n") || out[..out.len() - 1].contains(&b'\n') {
                    return Err(Error::new(
                        "extension_protocol",
                        "expected exactly one newline-terminated JSON response",
                    ));
                }
                return serde_json::from_slice(&out)
                    .map_err(|e| Error::new("extension_protocol", e.to_string()));
            }
        }
        match owned
            .events
            .as_ref()
            .ok_or_else(|| Error::new("extension_io", "missing event stream"))?
            .recv_timeout(Duration::from_millis(5))
        {
            Ok(Event::Bytes(true, b)) => out.extend(b),
            Ok(Event::Bytes(false, b)) => err.extend(b),
            Ok(Event::Closed(true)) => out_closed = true,
            Ok(Event::Closed(false)) => err_closed = true,
            Ok(Event::Failed) => return Err(Error::new("extension_io", "extension pipe failed")),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                out_closed = true;
                err_closed = true;
            }
        }
        if out.len() > output_limit || err.len() > 65536 {
            return Err(Error::new(
                "extension_limit",
                "extension output/diagnostic budget exhausted",
            ));
        }
    }
}
