//! Optional operator-selected local SMT solver, fixed commands and bounded owned I/O.
use lithosphere_engine::{
    symbolic::{
        terms::{Term, Terms},
        Solve, Solver,
    },
    Address, Error, Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

enum Event {
    Out(Vec<u8>),
    Err(Vec<u8>),
    Closed(bool),
    WriteError(String),
}
struct Process {
    child: Child,
    send: Option<SyncSender<Vec<u8>>>,
    receive: Option<Receiver<Event>>,
    threads: Vec<JoinHandle<()>>,
    output: Vec<u8>,
    errors: Vec<u8>,
    consumed: usize,
    out_closed: bool,
    err_closed: bool,
}
impl Process {
    fn spawn(path: &PathBuf, args: &[&str]) -> Result<Self> {
        let mut child = Command::new(path)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::new("solver_start", e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::new("solver_io", "missing solver stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::new("solver_io", "missing solver stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::new("solver_io", "missing solver stderr"))?;
        let (tx, receive) = mpsc::sync_channel(4);
        let (send, commands) = mpsc::sync_channel::<Vec<u8>>(2);
        let mut threads = vec![];
        for (mut stream, is_out) in [
            (Box::new(stdout) as Box<dyn Read + Send>, true),
            (Box::new(stderr) as Box<dyn Read + Send>, false),
        ] {
            let tx = tx.clone();
            threads.push(thread::spawn(move || {
                let mut buffer = [0; 4096];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx
                                .send(if is_out {
                                    Event::Out(buffer[..n].to_vec())
                                } else {
                                    Event::Err(buffer[..n].to_vec())
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = tx.send(Event::Closed(is_out));
            }));
        }
        threads.push(thread::spawn(move || {
            let mut stdin = stdin;
            while let Ok(bytes) = commands.recv() {
                if let Err(error) = stdin.write_all(&bytes).and_then(|_| stdin.flush()) {
                    let _ = tx.send(Event::WriteError(error.to_string()));
                    break;
                }
            }
        }));
        Ok(Self {
            child,
            send: Some(send),
            receive: Some(receive),
            threads,
            output: vec![],
            errors: vec![],
            consumed: 0,
            out_closed: false,
            err_closed: false,
        })
    }
    fn send(&self, text: String) -> Result<()> {
        if text.len() > 525312 {
            return Err(Error::new(
                "solver_input_limit",
                "solver input exceeds bounded SMT text",
            ));
        }
        self.send
            .as_ref()
            .ok_or_else(|| Error::new("solver_io", "solver input closed"))?
            .try_send(text.into_bytes())
            .map_err(|e| Error::new("solver_io", e.to_string()))
    }
    fn pump(&mut self) -> Result<()> {
        match self
            .receive
            .as_ref()
            .ok_or_else(|| Error::new("solver_io", "solver output closed"))?
            .recv_timeout(Duration::from_millis(5))
        {
            Ok(Event::Out(bytes)) => self.output.extend(bytes),
            Ok(Event::Err(bytes)) => self.errors.extend(bytes),
            Ok(Event::WriteError(error)) => return Err(Error::new("solver_io", error)),
            Ok(Event::Closed(true)) => self.out_closed = true,
            Ok(Event::Closed(false)) => self.err_closed = true,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                self.out_closed = true;
                self.err_closed = true;
            }
        }
        if self.output.len() > 1048576 || self.errors.len() > 65536 {
            return Err(Error::new(
                "solver_output_limit",
                "solver output exceeded1MiB/64KiB bounds",
            ));
        }
        Ok(())
    }
    fn line(&mut self, deadline: Instant, cancelled: &dyn Fn() -> bool) -> Result<Option<String>> {
        loop {
            if cancelled() {
                return Err(Error::new("cancelled", "solver request cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    "solver_timeout",
                    "solver process deadline exhausted",
                ));
            }
            if let Some(end) = self.output[self.consumed..]
                .iter()
                .position(|b| *b == b'\n')
            {
                let line = std::str::from_utf8(&self.output[self.consumed..self.consumed + end])
                    .map_err(|e| Error::new("solver_output", e.to_string()))?
                    .trim()
                    .to_string();
                self.consumed += end + 1;
                if !line.is_empty() {
                    return Ok(Some(line));
                }
            } else {
                if self.out_closed {
                    if self.consumed >= self.output.len() {
                        return Ok(None);
                    }
                    if !self.output[self.consumed..].contains(&b'\n') {
                        let line = std::str::from_utf8(&self.output[self.consumed..])
                            .map_err(|e| Error::new("solver_output", e.to_string()))?
                            .trim()
                            .to_owned();
                        self.consumed = self.output.len();
                        return Ok((!line.is_empty()).then_some(line));
                    }
                } else {
                    self.pump()?;
                }
            }
        }
    }
    fn remaining(&mut self, deadline: Instant, cancelled: &dyn Fn() -> bool) -> Result<String> {
        let mut text = String::new();
        while let Some(line) = self.line(deadline, cancelled)? {
            text.push_str(&line);
            text.push('\n');
        }
        loop {
            if cancelled() {
                return Err(Error::new("cancelled", "solver request cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    "solver_timeout",
                    "solver cleanup deadline exhausted",
                ));
            }
            if self.err_closed {
                if let Some(status) = self
                    .child
                    .try_wait()
                    .map_err(|e| Error::new("solver_io", e.to_string()))?
                {
                    if !status.success() || !self.errors.is_empty() {
                        return Err(Error::new(
                            "solver_output",
                            "solver exited abnormally or wrote diagnostics",
                        ));
                    }
                    return Ok(text);
                }
            }
            self.pump()?;
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        drop(self.send.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.receive.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[derive(Default)]
pub struct Z3 {
    path: Option<PathBuf>,
    identity: Option<Value>,
    pub last_child_pid: Option<u32>,
}
impl Z3 {
    pub fn configured(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            ..Default::default()
        }
    }
    pub fn capabilities(&mut self, cancelled: &dyn Fn() -> bool) -> Result<Value> {
        if let Some(identity) = &self.identity {
            return Ok(identity.clone());
        }
        let Some(path) = self.path.as_ref() else {
            return Ok(
                json!({"available":false,"optional":true,"backend":"none","reason":"No operator-selected SMT solver"}),
            );
        };
        let path = path
            .canonicalize()
            .map_err(|e| Error::new("solver_configuration", e.to_string()))?;
        let metadata = std::fs::metadata(&path)
            .map_err(|e| Error::new("solver_configuration", e.to_string()))?;
        if !metadata.is_file() || metadata.len() > 67108864 {
            return Err(Error::new(
                "solver_configuration",
                "solver must be a bounded local executable",
            ));
        }
        let mut process = Process::spawn(&path, &["-version"])?;
        self.last_child_pid = Some(process.child.id());
        drop(process.send.take());
        let version = process.remaining(Instant::now() + Duration::from_secs(2), cancelled)?;
        if !version.starts_with("Z3 version ") || version.len() > 256 {
            return Err(Error::new(
                "solver_configuration",
                "selected backend did not identify as Z3",
            ));
        }
        let digest = format!(
            "{:x}",
            Sha256::digest(
                std::fs::read(&path)
                    .map_err(|e| Error::new("solver_configuration", e.to_string()))?
            )
        );
        let identity = json!({"available":true,"optional":true,"backend":"z3_stdio","version":version.trim(),"executable_sha256":digest,
            "arbitrary_smt_input":false,"memory_limit_mb":128,"output_limit_bytes":1048576});
        self.identity = Some(identity.clone());
        self.path = Some(path);
        Ok(identity)
    }
    fn check_inner(
        &mut self,
        terms: &Terms,
        constraints: &[Term],
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Solve> {
        if !(1..=10000).contains(&time_ms) {
            return Err(Error::new("solver_budget", "solver time must be1..10000ms"));
        }
        if cancelled() {
            return Ok(Solve::Cancelled);
        }
        if !self.capabilities(cancelled)?["available"]
            .as_bool()
            .unwrap_or(false)
        {
            return Ok(Solve::Unavailable);
        }
        if cancelled() {
            return Ok(Solve::Cancelled);
        }
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| Error::new("solver_configuration", "configured solver disappeared"))?;
        let mut process = Process::spawn(path, &["-in", "-smt2", "-memory:128"])?;
        self.last_child_pid = Some(process.child.id());
        let deadline = Instant::now() + Duration::from_millis(time_ms.saturating_add(250));
        process.send(format!("(set-option :produce-models true)\n(set-option :timeout {time_ms})\n(set-option :smt.random_seed 0)\n{}(check-sat)\n",terms.smt_assertions(constraints)?))?;
        let status = process
            .line(deadline, cancelled)?
            .ok_or_else(|| Error::new("solver_output", "solver exited without status"))?;
        match status.as_str() {
            "unsat" => {
                process.send("(exit)\n".into())?;
                let tail = process.remaining(deadline, cancelled)?;
                if !tail.trim().is_empty() {
                    return Err(Error::new("solver_output", "unexpected output after unsat"));
                }
                Ok(Solve::Unsat)
            }
            "sat" => {
                if terms.symbols().is_empty() {
                    process.send("(exit)\n".into())?;
                    let tail = process.remaining(deadline, cancelled)?;
                    if !tail.trim().is_empty() {
                        return Err(Error::new("solver_output", "unexpected output after sat"));
                    }
                    return Ok(Solve::Sat {
                        values: BTreeMap::new(),
                    });
                }
                let names = terms
                    .symbols()
                    .keys()
                    .map(|i| format!("s{i}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                process.send(format!("(get-value ({names}))\n(exit)\n"))?;
                let model = process.remaining(deadline, cancelled)?;
                Ok(Solve::Sat {
                    values: parse_model(&model, terms.symbols())?,
                })
            }
            "unknown" => {
                process.send("(get-info :reason-unknown)\n(exit)\n".into())?;
                let reason = process.remaining(deadline, cancelled)?;
                if reason.contains("timeout") {
                    Ok(Solve::Timeout)
                } else {
                    Ok(Solve::Unknown {
                        reason: reason.chars().take(512).collect(),
                    })
                }
            }
            "timeout" => Ok(Solve::Timeout),
            _ => Err(Error::new(
                "solver_output",
                format!(
                    "Solver rejected generated constraints: {}",
                    status.chars().take(256).collect::<String>()
                ),
            )),
        }
    }
}
impl Solver for Z3 {
    fn check(
        &mut self,
        terms: &Terms,
        constraints: &[Term],
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Solve> {
        match self.check_inner(terms, constraints, time_ms, cancelled) {
            Err(error) if error.code == "solver_timeout" => Ok(Solve::Timeout),
            Err(error) if error.code == "cancelled" => Ok(Solve::Cancelled),
            other => other,
        }
    }
    fn identity(&self) -> Value {
        self.identity.clone().unwrap_or_else(||json!({"available":false,"configured":self.path.is_some(),"optional":true,"backend":"z3_stdio","probed":false}))
    }
}

#[derive(Debug)]
enum Sexp {
    Atom(String),
    List(Vec<Sexp>),
}
fn parse_model(text: &str, symbols: &BTreeMap<usize, u8>) -> Result<BTreeMap<usize, Address>> {
    if text.len() > 1048576 {
        return Err(Error::new("solver_output_limit", "model text too large"));
    }
    let tokens = text
        .replace('(', " ( ")
        .replace(')', " ) ")
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if tokens.len() > 65536 {
        return Err(Error::new(
            "solver_output_limit",
            "model token budget exceeded",
        ));
    }
    fn parse(tokens: &[String], at: &mut usize, depth: usize) -> Result<Sexp> {
        if depth > 32 {
            return Err(Error::new("solver_output_limit", "model nesting too deep"));
        }
        let token = tokens
            .get(*at)
            .ok_or_else(|| Error::new("solver_model", "incomplete model"))?;
        *at += 1;
        if token == "(" {
            let mut children = vec![];
            while tokens.get(*at).is_some_and(|t| t != ")") {
                children.push(parse(tokens, at, depth + 1)?);
            }
            if tokens.get(*at).is_none() {
                return Err(Error::new("solver_model", "unclosed model"));
            }
            *at += 1;
            Ok(Sexp::List(children))
        } else if token == ")" {
            Err(Error::new("solver_model", "unexpected closing model"))
        } else {
            Ok(Sexp::Atom(token.clone()))
        }
    }
    let mut at = 0;
    let root = parse(&tokens, &mut at, 0)?;
    if at != tokens.len() {
        return Err(Error::new("solver_model", "extra output after model"));
    }
    let Sexp::List(rows) = root else {
        return Err(Error::new("solver_model", "model needs bindings"));
    };
    let mut values = BTreeMap::new();
    for row in rows {
        let Sexp::List(pair) = row else {
            return Err(Error::new("solver_model", "invalid model row"));
        };
        if pair.len() != 2 {
            return Err(Error::new("solver_model", "model row arity differs"));
        }
        let Sexp::Atom(name) = &pair[0] else {
            return Err(Error::new("solver_model", "missing symbolic name"));
        };
        let index = name
            .strip_prefix('s')
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(|| Error::new("solver_model", "unexpected symbolic name"))?;
        let width = *symbols
            .get(&index)
            .ok_or_else(|| Error::new("solver_model", "model returned an undeclared symbol"))?;
        let (number, encoded_width) = match &pair[1] {
            Sexp::Atom(value) if value.starts_with("#x") => (
                u64::from_str_radix(&value[2..], 16)
                    .map_err(|e| Error::new("solver_model", e.to_string()))?,
                (value.len() - 2) * 4,
            ),
            Sexp::Atom(value) if value.starts_with("#b") => (
                u64::from_str_radix(&value[2..], 2)
                    .map_err(|e| Error::new("solver_model", e.to_string()))?,
                value.len() - 2,
            ),
            Sexp::List(parts) if parts.len() == 3 => {
                let [Sexp::Atom(marker), Sexp::Atom(number), Sexp::Atom(bits)] = parts.as_slice()
                else {
                    return Err(Error::new("solver_model", "invalid decimal BV model"));
                };
                if marker != "_" {
                    return Err(Error::new("solver_model", "invalid BV marker"));
                }
                (
                    number
                        .strip_prefix("bv")
                        .and_then(|n| n.parse::<u64>().ok())
                        .ok_or_else(|| Error::new("solver_model", "invalid BV value"))?,
                    bits.parse::<usize>()
                        .map_err(|e| Error::new("solver_model", e.to_string()))?,
                )
            }
            _ => return Err(Error::new("solver_model", "model is not a BV value")),
        };
        if encoded_width != usize::from(width)
            || number & !lithosphere_engine::ir::mask(width) != 0
            || values.insert(index, Address(number)).is_some()
        {
            return Err(Error::new(
                "solver_model",
                "duplicate symbol or BV width/value mismatch",
            ));
        }
    }
    if values.len() != symbols.len() {
        return Err(Error::new(
            "solver_model",
            "model omitted a requested input",
        ));
    }
    Ok(values)
}
