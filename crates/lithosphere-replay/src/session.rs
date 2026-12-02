//! Typed historical rr operations over bounded owned GDB/MI stdio.
//! No arbitrary console commands, expression evaluation, target launch fallback,
//! automatic privilege elevation, or live-process attachment is exposed.
use crate::{
    capabilities,
    mi::{self, Kind, Record, Value},
    process::{Event, Owned},
    recording::{self, Identity, Limits, Manifest},
    Configuration, Error, Result,
};
use serde::Serialize;
use std::{
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

struct Answer {
    reply: Record,
    records: Vec<Record>,
}
struct Transport {
    process: Option<Owned>,
    input: Option<SyncSender<Vec<u8>>>,
    write_failed: Arc<AtomicBool>,
    buffer: Vec<u8>,
    consumed: usize,
    sequence: u64,
    total_bytes: usize,
    stderr: Vec<u8>,
}
impl Drop for Transport {
    fn drop(&mut self) {
        drop(self.input.take());
        drop(self.process.take());
    }
}
impl Transport {
    fn start(c: &Configuration, trace: &Path) -> Result<Self> {
        let path = trace
            .to_str()
            .ok_or_else(|| Error::new("replay_configuration", "trace path is not UTF-8"))?;
        let gdb = c
            .gdb
            .to_str()
            .ok_or_else(|| Error::new("replay_configuration", "GDB path is not UTF-8"))?;
        let mut args = vec![
            "replay".into(),
            "-q".into(),
            "-d".into(),
            gdb.into(),
            "-o".into(),
            "--interpreter=mi2".into(),
            "-o".into(),
            "-nx".into(),
            "-o".into(),
            "-nh".into(),
            "-o".into(),
            "--iex=set auto-load off".into(),
            "-o".into(),
            "--iex=set debuginfod enabled off".into(),
        ];
        // A relocatable operator-provided GDB may have its own adjacent data.
        if let Some(parent) = c.gdb.parent().and_then(Path::parent) {
            let data = parent.join("share/gdb");
            if data.is_dir() {
                let data = data.to_str().ok_or_else(|| {
                    Error::new("replay_configuration", "GDB data path is not UTF-8")
                })?;
                args.extend(["-o".into(), format!("--data-directory={data}")]);
            }
        }
        args.push(path.into());
        let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
        let mut process = Owned::spawn(&c.rr, &refs, &c.environment()?, true)?;
        let mut stdin = process.take_input()?;
        let (input, receiver) = mpsc::sync_channel::<Vec<u8>>(1);
        let failed = Arc::new(AtomicBool::new(false));
        let signal = failed.clone();
        let writer = thread::Builder::new()
            .name("lithosphere-rr-input".into())
            .spawn(move || {
                while let Ok(bytes) = receiver.recv() {
                    if stdin.write_all(&bytes).and_then(|_| stdin.flush()).is_err() {
                        signal.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            })
            .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
        process.own_thread(writer);
        Ok(Self {
            process: Some(process),
            input: Some(input),
            write_failed: failed,
            buffer: vec![],
            consumed: 0,
            sequence: 0,
            total_bytes: 0,
            stderr: vec![],
        })
    }
    fn next(&mut self, deadline: Instant, cancelled: &dyn Fn() -> bool) -> Result<Record> {
        loop {
            if cancelled() {
                return Err(Error::new("cancelled", "historical rr operation cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    "replay_backend_timeout",
                    "historical rr operation deadline exhausted",
                ));
            }
            if self.write_failed.load(Ordering::SeqCst) {
                return Err(Error::new("replay_backend_io", "MI command input closed"));
            }
            if let Some(end) = self.buffer[self.consumed..]
                .iter()
                .position(|b| *b == b'\n')
            {
                let record = mi::parse(&self.buffer[self.consumed..self.consumed + end])?;
                self.consumed += end + 1;
                if self.consumed >= 65536 {
                    self.buffer.drain(..self.consumed);
                    self.consumed = 0;
                }
                return Ok(record);
            }
            match self
                .process
                .as_ref()
                .ok_or_else(|| Error::new("replay_closed", "historical rr session is closed"))?
                .event()?
            {
                Some(Event::Bytes(true, bytes)) => {
                    self.total_bytes = self.total_bytes.saturating_add(bytes.len());
                    self.buffer.extend(bytes);
                }
                Some(Event::Bytes(false, bytes)) => self.stderr.extend(bytes),
                Some(Event::Closed(true)) => {
                    return Err(Error::new("replay_backend_eof", "rr/GDB closed MI output"))
                }
                Some(Event::Error) => {
                    return Err(Error::new(
                        "replay_backend_io",
                        "rr/GDB output reader failed",
                    ))
                }
                Some(Event::Closed(false)) | None => {}
            }
            if self.buffer.len().saturating_sub(self.consumed) > 1048576
                || self.total_bytes > 67108864
                || self.stderr.len() > 65536
            {
                return Err(Error::new(
                    "replay_backend_output_limit",
                    "historical MI line/session/diagnostic output budget exhausted",
                ));
            }
        }
    }
    fn ready(&mut self, deadline: Instant, cancelled: &dyn Fn() -> bool) -> Result<()> {
        for _ in 0..4096 {
            if self.next(deadline, cancelled)?.kind == Kind::Prompt {
                return Ok(());
            }
        }
        Err(Error::new(
            "replay_backend_output_limit",
            "MI startup record budget exhausted",
        ))
    }
    fn command(
        &mut self,
        command: &str,
        moving: bool,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Answer> {
        if command.len() > 65500 || command.contains(['\n', '\r', '\0']) {
            return Err(Error::new("replay_command", "invalid internal MI command"));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::new("replay_command", "MI command token budget exhausted"))?;
        let token = self.sequence;
        self.input
            .as_ref()
            .ok_or_else(|| Error::new("replay_closed", "MI input is closed"))?
            .try_send(format!("{token}{command}\n").into_bytes())
            .map_err(|e| Error::new("replay_backend_io", e.to_string()))?;
        let mut records = vec![];
        let mut reply = None;
        let mut stopped = false;
        let mut bytes = 0usize;
        for _ in 0..4096 {
            let record = self.next(deadline, cancelled).map_err(|error| {
                let observed = serde_json::to_string(&records).unwrap_or_default();
                Error::new(
                    error.code,
                    format!(
                        "{}; MI operation {command}; records={}; stderr={}",
                        error.message,
                        observed.chars().take(4096).collect::<String>(),
                        String::from_utf8_lossy(&self.stderr)
                            .chars()
                            .take(2048)
                            .collect::<String>()
                    ),
                )
            })?;
            bytes = bytes.saturating_add(
                serde_json::to_vec(&record)
                    .map_err(|e| Error::new("replay_format", e.to_string()))?
                    .len(),
            );
            if bytes > 1048576 {
                return Err(Error::new(
                    "replay_backend_output_limit",
                    "MI operation record budget exhausted",
                ));
            }
            if record.kind == Kind::Result {
                if record.token != Some(token) || reply.is_some() {
                    return Err(Error::new(
                        "replay_mi_protocol",
                        "unexpected or duplicate MI reply token",
                    ));
                }
                if record.class.as_deref() == Some("error") {
                    let text = record
                        .field("msg")
                        .and_then(Value::text)
                        .unwrap_or("MI backend rejected the operation");
                    return Err(Error::new(
                        "replay_backend_command",
                        text.chars().take(1024).collect::<String>(),
                    ));
                }
                if !matches!(
                    record.class.as_deref(),
                    Some("done" | "running" | "connected" | "exit")
                ) {
                    return Err(Error::new(
                        "replay_mi_protocol",
                        "unrecognized MI result class",
                    ));
                }
                reply = Some(record.clone());
            }
            if record.kind == Kind::Exec && record.class.as_deref() == Some("stopped") {
                stopped = true;
            }
            records.push(record);
            if reply.is_some() && (!moving || stopped) {
                return Ok(Answer {
                    reply: reply
                        .ok_or_else(|| Error::new("replay_mi_protocol", "MI result vanished"))?,
                    records,
                });
            }
        }
        Err(Error::new(
            "replay_backend_output_limit",
            "MI operation record count exhausted",
        ))
    }
}
fn deadline(time_ms: u64) -> Result<Instant> {
    if !(1..=10000).contains(&time_ms) {
        return Err(Error::new(
            "replay_time_limit",
            "historical operation time must be1..10000ms",
        ));
    }
    Ok(Instant::now() + Duration::from_millis(time_ms))
}
fn console(text: &str) -> Result<String> {
    Ok(format!(
        "-interpreter-exec console {}",
        serde_json::to_string(text).map_err(|e| Error::new("replay_format", e.to_string()))?
    ))
}
fn position(answer: &Answer, prefix: &str) -> Result<u64> {
    let mut value = None;
    for record in &answer.records {
        if record.kind == Kind::Console {
            if let Some(text) = record.stream.as_ref().and_then(|s| s.strip_prefix(prefix)) {
                if value.is_some() {
                    return Err(Error::new(
                        "replay_mi_protocol",
                        "ambiguous historical position",
                    ));
                }
                value = Some(text.trim().parse::<u64>().map_err(|_| {
                    Error::new("replay_mi_protocol", "invalid historical position")
                })?);
            }
        }
    }
    value.ok_or_else(|| {
        Error::new(
            "replay_not_historical",
            "rr position command did not establish a historical target",
        )
    })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Cursor {
    pub generation: u64,
    pub event: u64,
    pub ticks: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub historical: bool,
    pub recording_sha256: String,
    pub source: recording::Source,
    pub cursor: Cursor,
    pub frame: Value,
    pub diagnostics: String,
}
pub struct Session {
    transport: Option<Transport>,
    generation: u64,
    recording_sha256: String,
    identity: Identity,
}
impl Session {
    pub fn open(
        c: &Configuration,
        trace: &Path,
        manifest: &Manifest,
        expected: &Identity,
        limits: &Limits,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        if std::env::consts::OS != "linux" {
            return Err(Error::new(
                "replay_host",
                "native rr sessions require a supported Linux backend",
            ));
        }
        let until = deadline(time_ms)?;
        recording::verify(trace, manifest, expected, limits, cancelled)?;
        let cap = capabilities::inspect(Some(c), cancelled)?;
        if cap["installation_candidate"] != true {
            return Err(Error::new(
                "replay_unavailable",
                "rr tools or usable performance-counter facilities are unavailable",
            ));
        }
        if cap["rr"]["executable_sha256"] != expected.backend.executable_sha256 {
            return Err(Error::new(
                "recording_incompatible",
                "recording backend executable identity differs",
            ));
        }
        let mut transport = Transport::start(c, trace)?;
        transport.ready(until, cancelled)?;
        // This must succeed before any move/seek. Never fall back to a local GDB run.
        let answer = transport.command(&console("when")?, false, until, cancelled)?;
        let _ = position(&answer, "Current event: ")?;
        Ok(Self {
            transport: Some(transport),
            generation: 0,
            recording_sha256: manifest.sha256.clone(),
            identity: expected.clone(),
        })
    }
    pub fn close(&mut self) {
        drop(self.transport.take());
    }
    fn operation<T>(
        &mut self,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
        run: impl FnOnce(&mut Transport, Instant, &dyn Fn() -> bool) -> Result<T>,
    ) -> Result<T> {
        let until = deadline(time_ms)?;
        let result = run(
            self.transport.as_mut().ok_or_else(|| {
                Error::new(
                    "replay_closed",
                    "open a recording before inspecting historical state",
                )
            })?,
            until,
            cancelled,
        );
        if result.is_err() {
            self.close();
        }
        result
    }
    pub fn snapshot(&mut self, time_ms: u64, cancelled: &dyn Fn() -> bool) -> Result<Snapshot> {
        let generation = self.generation;
        let (cursor, frame, diagnostics) = self.operation(time_ms, cancelled, |t, until, c| {
            let event = position(
                &t.command(&console("when")?, false, until, c)?,
                "Current event: ",
            )?;
            let ticks = position(
                &t.command(&console("when-ticks")?, false, until, c)?,
                "Current tick: ",
            )?;
            let answer = t.command("-stack-info-frame", false, until, c)?;
            let frame = answer.reply.field("frame")?.clone();
            Ok((
                Cursor {
                    generation,
                    event,
                    ticks,
                },
                frame,
                String::from_utf8_lossy(&t.stderr).into_owned(),
            ))
        })?;
        Ok(Snapshot {
            historical: true,
            recording_sha256: self.recording_sha256.clone(),
            source: self.identity.source.clone(),
            cursor,
            frame,
            diagnostics,
        })
    }
    fn move_command(
        &mut self,
        command: String,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::new("replay_generation", "historical generation exhausted"))?;
        self.operation(time_ms, cancelled, |t, until, c| {
            t.command(&command, true, until, c)?;
            Ok(())
        })
    }
    pub fn continue_to_stop(
        &mut self,
        reverse: bool,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        self.move_command(
            if reverse {
                "-exec-continue --reverse"
            } else {
                "-exec-continue"
            }
            .into(),
            time_ms,
            cancelled,
        )
    }
    pub fn step_instruction(
        &mut self,
        reverse: bool,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        self.move_command(
            if reverse {
                "-exec-step-instruction --reverse"
            } else {
                "-exec-step-instruction"
            }
            .into(),
            time_ms,
            cancelled,
        )
    }
    pub fn seek_event(
        &mut self,
        event: u64,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        if event == 0 {
            return Err(Error::new(
                "replay_event",
                "historical event must be positive",
            ));
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::new("replay_generation", "historical generation exhausted"))?;
        self.operation(time_ms, cancelled, |t, until, c| {
            // rr 5.7 GdbServer::target_event_reached uses frame.time > target;
            // `run N` means after N. Our API names the observed current event.
            t.command(&console(&format!("run {}", event - 1))?, true, until, c)?;
            let actual = position(
                &t.command(&console("when")?, false, until, c)?,
                "Current event: ",
            )?;
            if actual != event {
                return Err(Error::new(
                    "replay_seek_inexact",
                    format!("requested historical event {event}, rr reached {actual}"),
                ));
            }
            Ok(())
        })
    }
    pub fn read_memory(
        &mut self,
        address: u64,
        length: usize,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>> {
        if !(1..=4096).contains(&length) || address.checked_add(length as u64).is_none() {
            return Err(Error::new(
                "replay_memory",
                "historical read needs1..4096 bytes without address overflow",
            ));
        }
        self.operation(time_ms, cancelled, |t, until, c| {
            let answer = t.command(
                &format!("-data-read-memory-bytes 0x{address:x} {length}"),
                false,
                until,
                c,
            )?;
            let Value::Values(rows) = answer.reply.field("memory")? else {
                return Err(Error::new(
                    "replay_mi_protocol",
                    "memory reply lacks typed ranges",
                ));
            };
            if rows.len() != 1 {
                return Err(Error::new(
                    "replay_mi_protocol",
                    "memory reply does not cover one exact requested range",
                ));
            }
            let start = rows[0].field("begin")?.text()?;
            let start = u64::from_str_radix(
                start
                    .strip_prefix("0x")
                    .ok_or_else(|| Error::new("replay_mi_protocol", "invalid memory address"))?,
                16,
            )
            .map_err(|e| Error::new("replay_mi_protocol", e.to_string()))?;
            let hex = rows[0].field("contents")?.text()?;
            if start != address
                || hex.len() != length * 2
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Error::new(
                    "replay_mi_protocol",
                    "historical memory range/length differs from request",
                ));
            }
            (0..hex.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&hex[i..i + 2], 16)
                        .map_err(|e| Error::new("replay_mi_protocol", e.to_string()))
                })
                .collect()
        })
    }
    pub fn watch_memory(
        &mut self,
        address: u64,
        width: u8,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value> {
        let ty = match width {
            8 => "unsigned char",
            16 => "unsigned short",
            32 => "unsigned int",
            64 => "unsigned long long",
            _ => {
                return Err(Error::new(
                    "replay_watch",
                    "watch width must be8,16,32or64 bits",
                ))
            }
        };
        let expression = serde_json::to_string(&format!("*({ty}*)0x{address:x}"))
            .map_err(|e| Error::new("replay_format", e.to_string()))?;
        self.operation(time_ms, cancelled, |t, until, c| {
            let answer = t.command(&format!("-break-watch {expression}"), false, until, c)?;
            Ok(Value::Tuple(answer.reply.fields))
        })
    }
}
