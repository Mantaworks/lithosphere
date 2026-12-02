//! One request in flight; bounded frames and callback queue. Drop owns only this helper.
use crate::{io, Cancellation, Error, Result};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
pub(super) struct Transport {
    child: Child,
    input: ChildStdin,
    receive: Receiver<Result<Value>>,
    private_cache: std::path::PathBuf,
}
impl Transport {
    pub fn spawn(
        adapter: &Path,
        probe: bool,
        endpoint: Option<std::net::SocketAddr>,
        token_file: Option<&Path>,
    ) -> Result<Self> {
        if endpoint.is_some_and(|e| !e.ip().is_loopback()) {
            return Err(io("instrumentation endpoint must be loopback"));
        }
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io)?
            .as_nanos();
        let private_cache = std::env::temp_dir().join(format!(
            "lithosphere-frida-{}-{nanos:x}-{serial:x}",
            std::process::id()
        ));
        std::fs::create_dir(&private_cache).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&private_cache, std::fs::Permissions::from_mode(0o700))
                .map_err(io)?;
        }
        let private_cache = private_cache.canonicalize().map_err(io)?;
        let mut command = Command::new(adapter);
        command.env("XDG_CACHE_HOME", &private_cache);
        command
            .env_remove("LITHOSPHERE_FRIDA_ENDPOINT")
            .env_remove("LITHOSPHERE_FRIDA_TOKEN_FILE");
        if let Some(endpoint) = endpoint {
            if !endpoint.ip().is_loopback() {
                return Err(io("instrumentation endpoint must be loopback"));
            }
            command.env("LITHOSPHERE_FRIDA_ENDPOINT", endpoint.to_string());
        }
        if let Some(token) = token_file {
            command.env("LITHOSPHERE_FRIDA_TOKEN_FILE", token);
        }
        if probe {
            command.arg("--probe");
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&private_cache);
                return Err(io(e));
            }
        };
        let input = child.stdin.take().ok_or_else(|| io("missing stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io("missing stdout"))?;
        let (send, receive) = mpsc::sync_channel(2);
        if let Err(e) = thread::Builder::new()
            .name("lithosphere-hooks".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut bytes = Vec::new();
                    let result = (&mut reader)
                        .take(524289)
                        .read_until(b'\n', &mut bytes)
                        .map_err(io)
                        .and_then(|n| {
                            if n == 0 || n > 524288 || !bytes.ends_with(b"\n") {
                                return Err(io("invalid helper frame or EOF"));
                            }
                            serde_json::from_slice(&bytes).map_err(io)
                        });
                    let failed = result.is_err();
                    if send.try_send(result).is_err() || failed {
                        break;
                    }
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&private_cache);
            return Err(io(e));
        }
        Ok(Self {
            child,
            input,
            receive,
            private_cache,
        })
    }
    pub fn send(&mut self, message: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(message).map_err(io)?;
        if bytes.len() > 4095 {
            return Err(io("helper request exceeds 4095 bytes"));
        }
        bytes.push(b'\n');
        self.input.write_all(&bytes).map_err(io)?;
        self.input.flush().map_err(io)
    }
    pub fn receive(&self, deadline: Instant, cancel: &dyn Cancellation) -> Result<Value> {
        loop {
            cancel.check()?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::new(
                    "instrumentation_timeout",
                    "helper deadline exceeded",
                ));
            }
            match self
                .receive
                .recv_timeout(left.min(Duration::from_millis(20)))
            {
                Ok(v) => {
                    return v.and_then(|v| {
                        if let Some(e) = v.get("error") {
                            Err(Error::new("instrumentation_backend", e))
                        } else {
                            Ok(v)
                        }
                    })
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(io("helper reader closed")),
            }
        }
    }
    pub fn finish(&mut self, deadline: Instant, cancel: &dyn Cancellation) -> Result<()> {
        while Instant::now() < deadline {
            cancel.check()?;
            if let Some(status) = self.child.try_wait().map_err(io)? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io(format!("helper exited {status}")))
                };
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(Error::new(
            "instrumentation_timeout",
            "helper did not finish unload/detach before deadline",
        ))
    }
}
impl Drop for Transport {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Frida's native helper may daemonize before a stalled attach. Its cache
        // is private to this exact client; never kill by a global process name.
        #[cfg(unix)]
        {
            if let Ok(output) = Command::new("ps").args(["-axo", "pid=,comm="]).output() {
                if output.stdout.len() <= 2 * 1024 * 1024 {
                    let prefix = format!("{}/", self.private_cache.display());
                    for line in String::from_utf8_lossy(&output.stdout).lines() {
                        let line = line.trim();
                        let Some((pid, path)) = line.split_once(char::is_whitespace) else {
                            continue;
                        };
                        let path = path.trim();
                        if path.starts_with(&prefix)
                            && path.ends_with("/frida-helper")
                            && pid.parse::<u32>().is_ok_and(|p| p > 1)
                        {
                            let _ = Command::new("kill")
                                .args(["-KILL", pid])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.private_cache);
    }
}
