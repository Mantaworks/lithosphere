//! Finite owned command collection. Never controls unrelated processes.
use crate::{Error, Result};
use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
pub(crate) enum Event {
    Bytes(bool, Vec<u8>),
    Closed(bool),
    Error,
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn actual_owned_output_timeout_cancellation_and_limit_are_finite() {
        let path = Path::new("/bin/sh");
        let (exit, out, err) = collect(
            path,
            &["-c", "printf native; printf boundary >&2"],
            1000,
            1024,
            &|| false,
        )
        .unwrap();
        assert_eq!(
            (exit, out.as_str(), err.as_str()),
            (0, "native", "boundary")
        );
        assert_eq!(
            collect(path, &["-c", "exec sleep 10"], 20, 1024, &|| false)
                .unwrap_err()
                .code,
            "replay_backend_timeout"
        );
        let start = Instant::now();
        assert_eq!(
            collect(path, &["-c", "exec sleep 10"], 1000, 1024, &|| start
                .elapsed()
                > Duration::from_millis(20))
            .unwrap_err()
            .code,
            "cancelled"
        );
        assert_eq!(
            collect(
                path,
                &["-c", "while :; do printf 0123456789; done"],
                1000,
                1024,
                &|| false
            )
            .unwrap_err()
            .code,
            "replay_backend_output_limit"
        );
    }
    #[test]
    fn exited_leader_with_open_descendant_pipe_cannot_hang_cleanup() {
        let start = Instant::now();
        let e = collect(
            Path::new("/bin/sh"),
            &["-c", "sleep 10 & exit 0"],
            30,
            1024,
            &|| false,
        )
        .unwrap_err();
        assert_eq!(e.code, "replay_backend_timeout");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
pub(crate) struct Owned {
    child: Child,
    events: Option<Receiver<Event>>,
    threads: Vec<JoinHandle<()>>,
    reaped: bool,
}
impl Owned {
    pub(crate) fn spawn(
        path: &Path,
        args: &[&str],
        environment: &[(String, String)],
        interactive: bool,
    ) -> Result<Self> {
        let mut command = Command::new(path);
        command
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(if interactive {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in environment {
            command.env(key, value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command
            .spawn()
            .map_err(|e| Error::new("replay_backend_start", e.to_string()))?;
        let mut owned = Self {
            child,
            events: None,
            threads: vec![],
            reaped: false,
        };
        let stdout = owned
            .child
            .stdout
            .take()
            .ok_or_else(|| Error::new("replay_backend_io", "missing stdout"))?;
        let stderr = owned
            .child
            .stderr
            .take()
            .ok_or_else(|| Error::new("replay_backend_io", "missing stderr"))?;
        let (tx, rx) = mpsc::sync_channel(4);
        owned.events = Some(rx);
        for (mut stream, out) in [
            (Box::new(stdout) as Box<dyn Read + Send>, true),
            (Box::new(stderr) as Box<dyn Read + Send>, false),
        ] {
            let tx = tx.clone();
            let thread = thread::Builder::new()
                .name("lithosphere-rr-reader".into())
                .spawn(move || {
                    let mut bytes = [0; 4096];
                    loop {
                        match stream.read(&mut bytes) {
                            Ok(0) => {
                                let _ = tx.send(Event::Closed(out));
                                return;
                            }
                            Ok(n) => {
                                if tx.send(Event::Bytes(out, bytes[..n].to_vec())).is_err() {
                                    return;
                                }
                            }
                            Err(_) => {
                                let _ = tx.send(Event::Error);
                                return;
                            }
                        }
                    }
                })
                .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
            owned.threads.push(thread);
        }
        Ok(owned)
    }
    pub(crate) fn take_input(&mut self) -> Result<std::process::ChildStdin> {
        self.child
            .stdin
            .take()
            .ok_or_else(|| Error::new("replay_backend_io", "missing interactive stdin"))
    }
    pub(crate) fn own_thread(&mut self, thread: JoinHandle<()>) {
        self.threads.push(thread);
    }
    pub(crate) fn event(&self) -> Result<Option<Event>> {
        match self
            .events
            .as_ref()
            .ok_or_else(|| Error::new("replay_backend_io", "closed backend output"))?
            .recv_timeout(Duration::from_millis(5))
        {
            Ok(event) => Ok(Some(event)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(Error::new(
                "replay_backend_eof",
                "backend output disconnected",
            )),
        }
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // The group was created by this exact child at spawn. No PID scans,
            // process-name matching, or signal to a reused exited process group.
            if !self.reaped {
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", "--", &format!("-{}", self.child.id())])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.events.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
#[cfg(test)]
pub(crate) fn collect(
    path: &Path,
    args: &[&str],
    time_ms: u64,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(i32, String, String)> {
    collect_with_environment(path, args, time_ms, limit, cancelled, &[])
}
pub(crate) fn collect_with_environment(
    path: &Path,
    args: &[&str],
    time_ms: u64,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
    environment: &[(String, String)],
) -> Result<(i32, String, String)> {
    if cancelled() {
        return Err(Error::new("cancelled", "rr command cancelled before spawn"));
    }
    let mut owned = Owned::spawn(path, args, environment, false)?;
    let start = Instant::now();
    let (mut out, mut err) = (vec![], vec![]);
    let (mut out_closed, mut err_closed) = (false, false);
    loop {
        if cancelled() {
            return Err(Error::new("cancelled", "rr command cancelled"));
        }
        if start.elapsed() >= Duration::from_millis(time_ms) {
            return Err(Error::new(
                "replay_backend_timeout",
                "rr backend command deadline exhausted",
            ));
        }
        if out_closed && err_closed {
            if let Some(status) = owned
                .child
                .try_wait()
                .map_err(|e| Error::new("replay_backend_io", e.to_string()))?
            {
                owned.reaped = true;
                return Ok((
                    status.code().unwrap_or(-1),
                    String::from_utf8(out)
                        .map_err(|e| Error::new("replay_backend_encoding", e.to_string()))?,
                    String::from_utf8(err)
                        .map_err(|e| Error::new("replay_backend_encoding", e.to_string()))?,
                ));
            }
        }
        match owned
            .events
            .as_ref()
            .ok_or_else(|| Error::new("replay_backend_io", "closed backend output"))?
            .recv_timeout(Duration::from_millis(5))
        {
            Ok(Event::Bytes(true, bytes)) => out.extend(bytes),
            Ok(Event::Bytes(false, bytes)) => err.extend(bytes),
            Ok(Event::Closed(true)) => out_closed = true,
            Ok(Event::Closed(false)) => err_closed = true,
            Ok(Event::Error) => {
                return Err(Error::new(
                    "replay_backend_io",
                    "backend output reader failed",
                ))
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                out_closed = true;
                err_closed = true;
            }
        }
        if out.len().saturating_add(err.len()) > limit {
            return Err(Error::new(
                "replay_backend_output_limit",
                "rr command exceeded its finite output budget",
            ));
        }
    }
}
