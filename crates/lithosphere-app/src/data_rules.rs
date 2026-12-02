//! A finite, killable YARA worker shared by CLI, agents and the native workbench.
use crate::{review::Cancellation, Inspection, Query};
use lithosphere_engine::{
    data::{self, rules},
    Address, Error, Location, ReadSpan, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const WORKER_ARG: &str = "--lithosphere-yara-worker-v1";
const MAX_HEADER: usize = rules::MAX_SOURCE * 6 + 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    source: String,
    data_length: Option<usize>,
    timeout_ms: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Response {
    Ok { report: rules::Report },
    Error { code: String, message: String },
}

/// Call before parsing application arguments or initializing GPUI. The worker
/// reads only its bounded stdin; includes and filesystem scans are disabled.
pub fn worker_entrypoint() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != WORKER_ARG) {
        return None;
    }
    if args.next().is_some() {
        return Some(2);
    }
    let outcome = (|| -> Result<rules::Report> {
        let mut input = std::io::stdin().lock();
        let mut prefix = [0u8; 4];
        input.read_exact(&mut prefix).map_err(io_error)?;
        let size = u32::from_le_bytes(prefix) as usize;
        if size > MAX_HEADER {
            return Err(Error::new("rules_limit", "worker header exceeds limit"));
        }
        let mut header = vec![0; size];
        input.read_exact(&mut header).map_err(io_error)?;
        let request: Request = serde_json::from_slice(&header)
            .map_err(|e| Error::new("rules_worker", e.to_string()))?;
        validate(&request.source, request.timeout_ms)?;
        let mut bytes = if let Some(length) = request.data_length {
            if length as u64 > data::MAX_RANGE_BYTES {
                return Err(Error::new("rules_limit", "worker scan buffer exceeds64MiB"));
            }
            Some(vec![0; length])
        } else {
            None
        };
        if let Some(bytes) = bytes.as_mut() {
            input.read_exact(bytes).map_err(io_error)?;
        }
        // The parent closes stdin. Reject trailing data rather than accepting a
        // second unbounded request in a supposedly finite child process.
        let mut extra = [0];
        if input.read(&mut extra).map_err(io_error)? != 0 {
            return Err(Error::new("rules_worker", "trailing worker input"));
        }
        rules::evaluate(
            &request.source,
            bytes.as_deref(),
            Duration::from_millis(request.timeout_ms),
        )
    })();
    let response = match outcome {
        Ok(report) => Response::Ok { report },
        Err(e) => Response::Error {
            code: e.code.into(),
            message: e.message,
        },
    };
    let result = serde_json::to_writer(std::io::stdout().lock(), &response);
    Some(if result.is_ok() { 0 } else { 1 })
}

fn io_error(error: std::io::Error) -> Error {
    Error::new("rules_worker", error.to_string())
}
fn validate(source: &str, timeout_ms: u64) -> Result<()> {
    rules::validate_source(source)?;
    if !(1..=10000).contains(&timeout_ms) {
        return Err(Error::new(
            "rules_limit",
            "rule operation deadline must be1..10000ms",
        ));
    }
    Ok(())
}

struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn isolated(
    request: Request,
    bytes: Option<&[u8]>,
    cancel: &Cancellation,
    deadline: Instant,
) -> Result<rules::Report> {
    let header =
        serde_json::to_vec(&request).map_err(|e| Error::new("rules_worker", e.to_string()))?;
    if header.len() > MAX_HEADER {
        return Err(Error::new("rules_limit", "worker header exceeds limit"));
    }
    cancel.check()?;
    let mut worker = Worker(
        Command::new(std::env::current_exe().map_err(io_error)?)
            .arg(WORKER_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(io_error)?,
    );
    let mut input = worker
        .0
        .stdin
        .take()
        .ok_or_else(|| Error::new("rules_worker", "missing worker stdin"))?;
    let output = worker
        .0
        .stdout
        .take()
        .ok_or_else(|| Error::new("rules_worker", "missing worker stdout"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let (status, write_result, read_result) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<()> {
            input.write_all(&(header.len() as u32).to_le_bytes())?;
            input.write_all(&header)?;
            if let Some(bytes) = bytes {
                input.write_all(bytes)?;
            }
            Ok(())
        });
        let reader = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut result = Vec::new();
            let status = output
                .take((rules::MAX_OUTPUT + 65537) as u64)
                .read_to_end(&mut result);
            let _ = tx.send(status.is_err() || result.len() > rules::MAX_OUTPUT + 65536);
            status?;
            Ok(result)
        });
        let status = loop {
            if let Err(e) = cancel.check() {
                break Err(e);
            }
            if Instant::now() >= deadline {
                break Err(Error::new(
                    "rules_timeout",
                    "rule compilation/scanning deadline exhausted",
                ));
            }
            if rx.try_recv().is_ok_and(|over| over) {
                break Err(Error::new("rules_limit", "worker output exceeds limit"));
            }
            match worker.0.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => break Err(io_error(e)),
            }
        };
        if status.is_err() {
            let _ = worker.0.kill();
            let _ = worker.0.wait();
        }
        (status, writer.join(), reader.join())
    });
    let status = status?;
    if !status.success() {
        return Err(Error::new(
            "rules_worker",
            format!("isolated rule worker exited with {status}"),
        ));
    }
    let output = read_result
        .map_err(|_| Error::new("rules_worker", "worker reader panicked"))?
        .map_err(io_error)?;
    let response: Response =
        serde_json::from_slice(&output).map_err(|e| Error::new("rules_worker", e.to_string()))?;
    match response {
        Response::Ok { report } => {
            write_result
                .map_err(|_| Error::new("rules_worker", "worker writer panicked"))?
                .map_err(io_error)?;
            Ok(report)
        }
        Response::Error { code, message } => Err(Error::new(
            match code.as_str() {
                "rules_limit" => "rules_limit",
                "rules_compile" => "rules_compile",
                "rules_timeout" => "rules_timeout",
                "rules_scan" => "rules_scan",
                "rules_output" => "rules_output",
                _ => "rules_worker",
            },
            message,
        )),
    }
}

#[derive(Debug, Serialize)]
pub struct MatchEvidence {
    pub rule: String,
    pub namespace: String,
    pub pattern: String,
    pub private: bool,
    pub kind: String,
    pub range: data::Range,
    pub relative_offset: Address,
    pub xor_key: Option<u8>,
    pub preview_hex: String,
    pub preview_spans: Vec<ReadSpan>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub source_range: Option<data::Range>,
    pub result: rules::Report,
    pub matches: Vec<MatchEvidence>,
}
impl Inspection {
    pub fn data_rules(
        &self,
        range: Option<&data::Range>,
        source: &str,
        timeout_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Report> {
        validate(source, timeout_ms)?;
        cancel.check()?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut bytes = range.map(|_| Vec::new());
        if let Some(range) = range {
            range.bounded(data::MAX_RANGE_BYTES)?;
            let data = bytes.as_mut().unwrap();
            data.reserve(range.length as usize);
            let mut offset = 0;
            while offset < range.length {
                cancel.check()?;
                if Instant::now() >= deadline {
                    return Err(Error::new("rules_timeout", "rule input deadline exhausted"));
                }
                let length = (range.length - offset)
                    .min(65536)
                    .min(self.image().max_read_bytes() as u64);
                if length == 0 {
                    return Err(Error::new("rules_limit", "image read budget is zero"));
                }
                data.extend(
                    data::read(
                        self.image(),
                        &data::Range {
                            at: Location {
                                space: range.at.space.clone(),
                                address: Address(range.at.address.0 + offset),
                            },
                            length,
                        },
                        &|| cancel.check().is_err(),
                    )?
                    .0,
                );
                offset += length;
            }
        }
        let result = isolated(
            Request {
                source: source.into(),
                data_length: bytes.as_ref().map(Vec::len),
                timeout_ms,
            },
            bytes.as_deref(),
            cancel,
            deadline,
        )?;
        cancel.check()?;
        let mut matches = Vec::new();
        if let (Some(range), Some(rules)) = (range, &result.matched_rules) {
            for rule in rules {
                for m in &rule.matches {
                    cancel.check()?;
                    let at =
                        Location {
                            space: range.at.space.clone(),
                            address: Address(
                                range.at.address.0.checked_add(m.offset as u64).ok_or_else(
                                    || Error::new("rules_output", "match address overflow"),
                                )?,
                            ),
                        };
                    let length = m.length.min(64).min(self.image().max_read_bytes());
                    let (preview, spans) = if length == 0 {
                        (vec![], vec![])
                    } else {
                        data::read(
                            self.image(),
                            &data::Range {
                                at: at.clone(),
                                length: length as u64,
                            },
                            &|| cancel.check().is_err(),
                        )?
                    };
                    matches.push(MatchEvidence {
                        rule: rule.rule.name.clone(),
                        namespace: rule.rule.namespace.clone(),
                        pattern: m.pattern.clone(),
                        private: m.private,
                        kind: m.kind.clone(),
                        range: data::Range {
                            at,
                            length: m.length as u64,
                        },
                        relative_offset: Address(m.offset as u64),
                        xor_key: m.xor_key,
                        preview_hex: preview.iter().map(|b| format!("{b:02x}")).collect(),
                        preview_spans: spans,
                    });
                }
            }
        }
        cancel.check()?;
        if Instant::now() >= deadline {
            return Err(Error::new(
                "rules_timeout",
                "rule result deadline exhausted",
            ));
        }
        Ok(Report {
            artifact_sha256: self.image().info.artifact_sha256.clone(),
            source_range: range.cloned(),
            result,
            matches,
        })
    }
}

/// Paging limits returned byte evidence; rule truth/counts always use the full
/// completed scan. No scan cap is presented as a successful negative result.
pub fn page(report: &Report, query: &Query) -> Result<serde_json::Value> {
    let rows = report.matches.iter().filter(|m| {
        query.filter.as_ref().is_none_or(|f| {
            format!(
                "{} {} {} {}",
                m.rule, m.pattern, m.range.at.address, m.preview_hex
            )
            .to_lowercase()
            .contains(&f.to_lowercase())
        })
    });
    let matches = crate::page(rows, query)?;
    let matched_rules = report.result.matched_rules.as_ref().map(|rules| {
        rules
            .iter()
            .map(|r| serde_json::json!({"rule":r.rule,"match_count":r.matches.len()}))
            .collect::<Vec<_>>()
    });
    let r = &report.result;
    Ok(
        serde_json::json!({"artifact_sha256":report.artifact_sha256,"source_range":report.source_range,
        "engine":r.engine,"engine_version":r.engine_version,"profile":r.profile,"source_sha256":r.source_sha256,
        "enabled_modules":r.enabled_modules,"imports":r.imports,"definitions":r.definitions,"warnings":r.warnings,
        "matched_rules":matched_rules,"scanned_bytes":r.scanned_bytes,"complete":r.complete,
        "interpretation_only":r.interpretation_only,"page":matches}),
    )
}
