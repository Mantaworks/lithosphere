//! Bounded DAP stdio, independent of the decompiler and the window system.
use crate::{Cancellation, Error, Result};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

const MAX_MESSAGE: usize = 1_048_576;
const MAX_HEADER: usize = 8192;
const MAX_QUEUE: usize = 128;

fn io_error(error: impl std::fmt::Display) -> Error {
    Error::new("debugger_transport", error.to_string())
}

/// A length is trusted only after bounded, duplicate-free ASCII headers.
pub(super) fn read_message(reader: &mut impl BufRead) -> Result<Value> {
    let mut length = None;
    let mut used = 0;
    for count in 0..16 {
        let mut line = Vec::new();
        let n = (&mut *reader)
            .take((MAX_HEADER + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(io_error)?;
        used += n;
        if n == 0 {
            return Err(Error::new("debugger_eof", "adapter closed stdout"));
        }
        if used > MAX_HEADER || !line.ends_with(b"\n") {
            return Err(Error::new("debugger_protocol", "DAP header limit"));
        }
        if line == b"\r\n" || line == b"\n" {
            let size =
                length.ok_or_else(|| Error::new("debugger_protocol", "missing Content-Length"))?;
            if !(1..=MAX_MESSAGE).contains(&size) {
                return Err(Error::new("debugger_protocol", "DAP body limit"));
            }
            let mut body = vec![0; size];
            reader.read_exact(&mut body).map_err(io_error)?;
            return serde_json::from_slice(&body).map_err(io_error);
        }
        let text = std::str::from_utf8(&line).map_err(io_error)?;
        if !text.is_ascii() || count == 15 {
            return Err(Error::new("debugger_protocol", "invalid DAP headers"));
        }
        let (name, value) = text
            .trim_end()
            .split_once(':')
            .ok_or_else(|| Error::new("debugger_protocol", "malformed DAP header"))?;
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() {
                return Err(Error::new("debugger_protocol", "duplicate Content-Length"));
            }
            length = Some(value.trim().parse::<usize>().map_err(io_error)?);
        }
    }
    Err(Error::new("debugger_protocol", "DAP header count"))
}

pub(super) struct Transport {
    child: Child,
    input: ChildStdin,
    messages: Receiver<Result<Value>>,
    sequence: u64,
    closed: bool,
    pub terminate_debuggee: bool,
}
impl Transport {
    pub fn spawn(adapter: &Path) -> Result<Self> {
        let mut command = Command::new(adapter);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(io_error)?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io_error("no adapter stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io_error("no adapter stdout"))?;
        let (sender, messages) = mpsc::sync_channel(MAX_QUEUE);
        // A saturated queue closes this pipe rather than growing without limit.
        // Drop/failed requests terminate the owned adapter and its descendants.
        if let Err(error) = thread::Builder::new()
            .name("lithosphere-dap".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let message = read_message(&mut reader);
                    let failed = message.is_err();
                    if sender.try_send(message).is_err() || failed {
                        break;
                    }
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io_error(error));
        }
        Ok(Self {
            child,
            input,
            messages,
            sequence: 0,
            closed: false,
            terminate_debuggee: true,
        })
    }
    pub fn send(&mut self, command: &str, arguments: Value) -> Result<u64> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io_error("DAP sequence exhausted"))?;
        self.write(
            &json!({"seq":self.sequence,"type":"request","command":command,"arguments":arguments}),
        )?;
        Ok(self.sequence)
    }
    fn write(&mut self, message: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(message).map_err(io_error)?;
        if bytes.len() > 16384 {
            return Err(Error::new("debugger_protocol", "DAP request limit"));
        }
        write!(self.input, "Content-Length: {}\r\n\r\n", bytes.len()).map_err(io_error)?;
        self.input.write_all(&bytes).map_err(io_error)?;
        self.input.flush().map_err(io_error)
    }
    pub fn receive(&mut self, deadline: Instant, cancel: &dyn Cancellation) -> Result<Value> {
        loop {
            cancel.check()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(
                    "debugger_timeout",
                    "adapter operation deadline exceeded",
                ));
            }
            match self
                .messages
                .recv_timeout(remaining.min(Duration::from_millis(20)))
            {
                Ok(message) => {
                    let message = message?;
                    if message["type"] == "request" {
                        // No reverse terminal/shell execution or source loading.
                        self.sequence += 1;
                        self.write(&json!({"seq":self.sequence,"type":"response",
                            "request_seq":message["seq"],"command":message["command"],
                            "success":false,"message":"client does not execute reverse requests"}))?;
                        continue;
                    }
                    return Ok(message);
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io_error("adapter reader closed"))
                }
            }
        }
    }
    pub fn try_receive(&self) -> Result<Option<Value>> {
        match self.messages.try_recv() {
            Ok(message) => message.map(Some),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err(io_error("adapter reader closed")),
        }
    }
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        // Snapshot actual descendants while the parent is alive. debugserver on
        // macOS deliberately creates a different process group; killing only
        // the adapter group leaves it behind after a failed launch.
        #[cfg(unix)]
        let descendants = descendants(self.child.id());
        let _ = self.send(
            "disconnect",
            json!({"terminateDebuggee":self.terminate_debuggee}),
        );
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        #[cfg(unix)]
        for (pid, parent) in descendants.into_iter().rev() {
            // Revalidate parentage immediately before signalling to avoid using
            // a stale global PID inventory. No name-based process killing.
            if parent_of(pid) == Some(parent) {
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Drop for Transport {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(unix)]
fn parent_of(pid: u32) -> Option<u32> {
    let output = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "ppid="])
        .output()
        .ok()?;
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}
#[cfg(unix)]
fn descendants(root: u32) -> Vec<(u32, u32)> {
    // ps reports process relationships only. Never inspect user command lines,
    // environment, or unrelated memory. The result is bounded before parsing.
    let Ok(output) = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid="])
        .output()
    else {
        return vec![];
    };
    if output.stdout.len() > MAX_MESSAGE {
        return vec![];
    }
    let pairs: Vec<(u32, u32)> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
        })
        .collect();
    let mut result = vec![];
    let mut parents = vec![root];
    for _ in 0..16 {
        let next: Vec<_> = pairs
            .iter()
            .filter(|(pid, parent)| parents.contains(parent) && *pid != root)
            .copied()
            .collect();
        if next.is_empty() || result.len() + next.len() > MAX_QUEUE {
            break;
        }
        parents = next.iter().map(|(pid, _)| *pid).collect();
        result.extend(next);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn bounded_protocol_headers_and_bodies() {
        let value =
            read_message(&mut Cursor::new(b"Content-Length: 2\r\n\r\n{}".as_slice())).unwrap();
        assert_eq!(value, json!({}));
        for bad in [
            b"Content-Length: 2\nContent-Length: 2\n\n{}".as_slice(),
            b"Content-Length: 1048577\n\n",
            b"Other: 2\n\n",
            b"Content-Length: 2\n\n{",
        ] {
            assert!(read_message(&mut Cursor::new(bad)).is_err());
        }
        assert!(read_message(&mut Cursor::new(vec![b'x'; MAX_HEADER + 1])).is_err());
    }
}
