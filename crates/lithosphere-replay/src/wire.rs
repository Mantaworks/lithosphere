//! Fixed typed JSON-lines boundary, usable through an operator-owned SSH wrapper.
use crate::{
    process::{Event, Owned},
    service::{Call, Request, Service},
    Error, Result,
};
use serde_json::{json, Value};
use std::{
    io::{BufRead, Read, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
pub struct Client {
    process: Option<Owned>,
    input: Option<SyncSender<Vec<u8>>>,
    failed: Arc<AtomicBool>,
    buffer: Vec<u8>,
    stderr: Vec<u8>,
    sequence: u64,
    total: usize,
}
impl Drop for Client {
    fn drop(&mut self) {
        drop(self.input.take());
        drop(self.process.take());
    }
}
impl Client {
    pub fn spawn(path: &Path) -> Result<Self> {
        let mut process = Owned::spawn(path, &[], &[], true)?;
        let mut stdin = process.take_input()?;
        let (input, receive) = mpsc::sync_channel::<Vec<u8>>(1);
        let failed = Arc::new(AtomicBool::new(false));
        let signal = failed.clone();
        process.own_thread(
            thread::Builder::new()
                .name("lithosphere-replay-wire-input".into())
                .spawn(move || {
                    while let Ok(bytes) = receive.recv() {
                        if stdin.write_all(&bytes).and_then(|_| stdin.flush()).is_err() {
                            signal.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                })
                .map_err(|e| Error::new("replay_backend_io", e.to_string()))?,
        );
        Ok(Self {
            process: Some(process),
            input: Some(input),
            failed,
            buffer: vec![],
            stderr: vec![],
            sequence: 0,
            total: 0,
        })
    }
    pub fn call(
        &mut self,
        request: Request,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value> {
        if !(1..=10000).contains(&time_ms) {
            return Err(Error::new(
                "replay_time_limit",
                "request time must be1..10000ms",
            ));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::new("replay_protocol", "helper token exhausted"))?;
        let token = self.sequence;
        let mut bytes = serde_json::to_vec(&Call {
            schema_version: 1,
            token,
            time_ms,
            request,
        })
        .map_err(|e| Error::new("replay_protocol", e.to_string()))?;
        if bytes.len() > 1048576 {
            return Err(Error::new(
                "replay_protocol_limit",
                "helper request exceeds1MiB",
            ));
        }
        bytes.push(b'\n');
        self.input
            .as_ref()
            .ok_or_else(|| Error::new("replay_closed", "helper is closed"))?
            .try_send(bytes)
            .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
        let deadline = Instant::now() + Duration::from_millis(time_ms.saturating_add(1000));
        loop {
            if cancelled() || Instant::now() >= deadline || self.failed.load(Ordering::SeqCst) {
                drop(self.input.take());
                drop(self.process.take());
                return Err(Error::new(if cancelled(){"cancelled"}else{"replay_backend_timeout"},"owned replay helper cancelled, disconnected or exceeded its finite transport deadline"));
            }
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let mut answer: Value = serde_json::from_slice(&self.buffer[..end])
                    .map_err(|e| Error::new("replay_protocol", e.to_string()))?;
                self.buffer.drain(..=end);
                if answer["schema_version"] != 1 || answer["token"].as_u64() != Some(token) {
                    return Err(Error::new(
                        "replay_protocol",
                        "helper response version/token differs",
                    ));
                }
                if answer["status"] == "error" {
                    return Err(Error::new(
                        "replay_remote",
                        format!(
                            "{}: {}",
                            answer["error"]["code"].as_str().unwrap_or("unknown"),
                            answer["error"]["message"]
                                .as_str()
                                .unwrap_or("native helper failed")
                        ),
                    ));
                }
                if answer["status"] != "ok" {
                    return Err(Error::new(
                        "replay_protocol",
                        "helper response lacks explicit status",
                    ));
                }
                return Ok(answer["data"].take());
            }
            match self
                .process
                .as_ref()
                .ok_or_else(|| Error::new("replay_closed", "helper is closed"))?
                .event()?
            {
                Some(Event::Bytes(true, bytes)) => {
                    self.total = self.total.saturating_add(bytes.len());
                    self.buffer.extend(bytes);
                }
                Some(Event::Bytes(false, bytes)) => self.stderr.extend(bytes),
                Some(Event::Closed(true)) => {
                    return Err(Error::new(
                        "replay_backend_eof",
                        format!(
                            "helper output closed: {}",
                            String::from_utf8_lossy(&self.stderr)
                        ),
                    ))
                }
                Some(Event::Error) => {
                    return Err(Error::new(
                        "replay_backend_io",
                        "helper output reader failed",
                    ))
                }
                Some(Event::Closed(false)) | None => {}
            }
            if self.buffer.len() > 1048576 || self.stderr.len() > 65536 || self.total > 67108864 {
                return Err(Error::new(
                    "replay_protocol_limit",
                    "helper line/diagnostic/session budget exhausted",
                ));
            }
        }
    }
}
pub fn serve(mut service: Service) -> Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = cancelled.clone();
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
    // Read EOF concurrently so disconnect cancels the owner's active rr command.
    let _reader = thread::Builder::new()
        .name("lithosphere-replay-requests".into())
        .spawn(move || {
            let mut input = std::io::stdin().lock();
            loop {
                let mut line = vec![];
                match input.by_ref().take(1048578).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.len() > 1048577 || !line.ends_with(b"\n") {
                            break;
                        }
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
            signal.store(true, Ordering::SeqCst);
        })
        .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
    let mut output = std::io::stdout().lock();
    let mut previous = 0;
    for _ in 0..4096 {
        let line = match rx.recv_timeout(Duration::from_secs(600)) {
            Ok(line) => line,
            Err(_) => break,
        };
        let call: Call = serde_json::from_slice(&line)
            .map_err(|e| Error::new("replay_protocol", e.to_string()))?;
        if call.schema_version != 1 || call.token <= previous {
            return Err(Error::new(
                "replay_protocol",
                "request version/token is invalid",
            ));
        }
        previous = call.token;
        let data = service.call(call.request, call.time_ms, &|| {
            cancelled.load(Ordering::SeqCst)
        });
        let answer = match data {
            Ok(data) => json!({"schema_version":1,"token":call.token,"status":"ok","data":data}),
            Err(error) => {
                json!({"schema_version":1,"token":call.token,"status":"error","error":error})
            }
        };
        let bytes = serde_json::to_vec(&answer)
            .map_err(|e| Error::new("replay_protocol", e.to_string()))?;
        if bytes.len() > 1048576 {
            return Err(Error::new("replay_protocol_limit", "response exceeds1MiB"));
        }
        output
            .write_all(&bytes)
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.flush())
            .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
    }
    Ok(())
}
