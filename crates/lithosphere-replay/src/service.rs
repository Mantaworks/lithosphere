//! Operator-configured native helper. Agent requests never choose backend paths.
use crate::{
    capabilities, process,
    recording::{self, Backend, Identity, Limits, Manifest, Module, Source},
    session::Session,
    Configuration, Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Capabilities {},
    Capture {
        recording: String,
        source: Source,
        modules: Vec<Module>,
        trace_format: u32,
    },
    Record {
        recording: String,
        target: String,
        arguments: Vec<String>,
        source: Source,
        byte_limit: u64,
    },
    Open {
        recording: String,
        manifest: Box<Manifest>,
        source: Source,
    },
    Snapshot {},
    Continue {
        reverse: bool,
    },
    Step {
        reverse: bool,
    },
    Seek {
        event: u64,
    },
    Read {
        address: u64,
        length: usize,
    },
    Watch {
        address: u64,
        width: u8,
    },
    Close {},
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub schema_version: u32,
    pub token: u64,
    pub time_ms: u64,
    pub request: Request,
}

pub struct Service {
    configuration: Configuration,
    store: PathBuf,
    targets: PathBuf,
    execute: bool,
    active: Option<Session>,
    recorded: bool,
    replayed: bool,
}
pub fn identifier(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::new(
            "replay_recording_id",
            "recording/target needs1..64 ASCII letters,digits,hyphens or underscores",
        ));
    }
    Ok(())
}
fn elapsed(start: Instant, time_ms: u64) -> Result<u64> {
    let remaining = time_ms.saturating_sub(start.elapsed().as_millis() as u64);
    if remaining == 0 {
        Err(Error::new(
            "replay_backend_timeout",
            "aggregate historical request deadline exhausted",
        ))
    } else {
        Ok(remaining)
    }
}
fn bounded_size(root: &Path, limit: u64) -> Result<u64> {
    let mut pending = vec![(root.to_path_buf(), 0)];
    let mut bytes = 0u64;
    let mut entries = 0;
    while let Some((path, depth)) = pending.pop() {
        if depth > 8 {
            return Err(Error::new(
                "recording_disk_limit",
                "recording depth budget exhausted",
            ));
        }
        for entry in
            std::fs::read_dir(path).map_err(|e| Error::new("recording_io", e.to_string()))?
        {
            let entry = entry.map_err(|e| Error::new("recording_io", e.to_string()))?;
            entries += 1;
            if entries > 4096 {
                return Err(Error::new(
                    "recording_disk_limit",
                    "recording entry budget exhausted",
                ));
            }
            let meta = entry
                .path()
                .symlink_metadata()
                .map_err(|e| Error::new("recording_io", e.to_string()))?;
            if meta.is_dir() {
                pending.push((entry.path(), depth + 1));
            } else {
                bytes = bytes.saturating_add(meta.len());
            }
            if bytes > limit {
                return Err(Error::new(
                    "recording_disk_limit",
                    "recording byte budget exhausted",
                ));
            }
        }
    }
    Ok(bytes)
}
struct Pending {
    path: PathBuf,
    keep: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
impl Service {
    pub fn new(
        configuration: Configuration,
        store: PathBuf,
        targets: PathBuf,
        execute: bool,
    ) -> Result<Self> {
        let store = store
            .canonicalize()
            .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
        let targets = targets
            .canonicalize()
            .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
        if !store.is_dir() || !targets.is_dir() {
            return Err(Error::new(
                "replay_configuration",
                "operator store and target roots must be existing directories",
            ));
        }
        Ok(Self {
            configuration,
            store,
            targets,
            execute,
            active: None,
            recorded: false,
            replayed: false,
        })
    }
    fn trace(&self, id: &str) -> Result<PathBuf> {
        identifier(id)?;
        let root = self.store.join(id);
        let meta = root
            .symlink_metadata()
            .map_err(|e| Error::new("recording_missing", e.to_string()))?;
        if !meta.is_dir() {
            return Err(Error::new(
                "recording_path",
                "recording container must be a real directory",
            ));
        }
        Ok(root.join("trace"))
    }
    fn backend(&self, cancelled: &dyn Fn() -> bool) -> Result<Backend> {
        let cap = capabilities::inspect(Some(&self.configuration), cancelled)?;
        if cap["installation_candidate"] != true {
            return Err(Error::new(
                "replay_unavailable",
                "configured Linux rr backend lacks usable facilities",
            ));
        }
        Ok(Backend {
            version: cap["rr"]["version"]
                .as_str()
                .ok_or_else(|| Error::new("replay_backend_version", "missing rr version"))?
                .into(),
            executable_sha256: cap["rr"]["executable_sha256"]
                .as_str()
                .ok_or_else(|| {
                    Error::new("replay_backend_version", "missing rr executable identity")
                })?
                .into(),
            trace_format: 0,
        })
    }
    fn active(&mut self) -> Result<&mut Session> {
        self.active
            .as_mut()
            .ok_or_else(|| Error::new("replay_closed", "open a retained recording first"))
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
        let start = Instant::now();
        let stop = || cancelled() || start.elapsed() >= Duration::from_millis(time_ms);
        if stop() {
            self.active = None;
            return Err(Error::new(
                "cancelled",
                "historical request cancelled before execution",
            ));
        }
        if matches!(request, Request::Capabilities {}) {
            let mut cap = capabilities::inspect(Some(&self.configuration), &stop)?;
            cap["execute_granted"] = json!(self.execute);
            cap["available"] = json!(cap["installation_candidate"] == true && self.execute);
            cap["availability_scope"]=json!("typed native Linux rr recording/replay adapter; actual observations are per session");
            cap["recording_verified"] = json!(self.recorded);
            cap["replay_verified"] = json!(self.replayed);
            cap["historical_timeline"] = json!(self.active.is_some());
            return Ok(cap);
        }
        if matches!(request, Request::Close {}) {
            self.active = None;
            return Ok(json!({"closed":true,"historical":true}));
        }
        if !self.execute {
            return Err(Error::new(
                "execution_denied",
                "operator must explicitly grant native recording/replay execution",
            ));
        }
        let result = match request {
            Request::Capture {
                recording,
                source,
                modules,
                trace_format,
            } => {
                let mut backend = self.backend(&stop)?;
                backend.trace_format = trace_format;
                let m = recording::capture(
                    &self.trace(&recording)?,
                    Identity {
                        source,
                        backend,
                        modules,
                    },
                    &Limits {
                        time_ms: elapsed(start, time_ms)?,
                        ..Limits::default()
                    },
                    &stop,
                )?;
                Ok(
                    json!({"recording":recording,"manifest":m,"historical":false,"integrity_only":true}),
                )
            }
            request @ Request::Record { .. } => {
                self.record(request, elapsed(start, time_ms)?, &stop)
            }
            Request::Open {
                recording,
                manifest,
                source,
            } => {
                self.active = None;
                if manifest.identity.source != source {
                    return Err(Error::new(
                        "recording_incompatible",
                        "recorded project/revision/artifact differs from the scoped source",
                    ));
                }
                let trace = self.trace(&recording)?;
                self.active = Some(Session::open(
                    &self.configuration,
                    &trace,
                    &manifest,
                    &manifest.identity,
                    &Limits::default(),
                    elapsed(start, time_ms)?,
                    &stop,
                )?);
                let snapshot = self.active()?.snapshot(elapsed(start, time_ms)?, &stop)?;
                self.replayed = true;
                Ok(json!(snapshot))
            }
            Request::Snapshot {} => Ok(json!(self
                .active()?
                .snapshot(elapsed(start, time_ms)?, &stop)?)),
            Request::Continue { reverse } => {
                self.active()?
                    .continue_to_stop(reverse, elapsed(start, time_ms)?, &stop)?;
                Ok(json!(self
                    .active()?
                    .snapshot(elapsed(start, time_ms)?, &stop)?))
            }
            Request::Step { reverse } => {
                self.active()?
                    .step_instruction(reverse, elapsed(start, time_ms)?, &stop)?;
                Ok(json!(self
                    .active()?
                    .snapshot(elapsed(start, time_ms)?, &stop)?))
            }
            Request::Seek { event } => {
                self.active()?
                    .seek_event(event, elapsed(start, time_ms)?, &stop)?;
                Ok(json!(self
                    .active()?
                    .snapshot(elapsed(start, time_ms)?, &stop)?))
            }
            Request::Read { address, length } => {
                let bytes =
                    self.active()?
                        .read_memory(address, length, elapsed(start, time_ms)?, &stop)?;
                Ok(
                    json!({"historical":true,"address":address,"hex":bytes.iter().map(|b|format!("{b:02x}")).collect::<String>(),"snapshot":self.active()?.snapshot(elapsed(start,time_ms)?,&stop)?}),
                )
            }
            Request::Watch { address, width } => Ok(json!(self.active()?.watch_memory(
                address,
                width,
                elapsed(start, time_ms)?,
                &stop
            )?)),
            Request::Close {} | Request::Capabilities {} => unreachable!(),
        };
        if result.is_err() {
            self.active = None;
        }
        result
    }
    fn record(
        &mut self,
        request: Request,
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value> {
        let Request::Record {
            recording: id,
            target,
            arguments,
            source,
            byte_limit,
        } = request
        else {
            return Err(Error::new(
                "replay_protocol",
                "internal record operation mismatch",
            ));
        };
        identifier(&id)?;
        identifier(&target)?;
        if !(4096..=134217728).contains(&byte_limit)
            || arguments.len() > 64
            || arguments.iter().any(|a| a.len() > 4096 || a.contains('\0'))
        {
            return Err(Error::new(
                "recording_limit",
                "invalid bounded recording bytes or arguments",
            ));
        }
        self.active = None;
        let start = Instant::now();
        let mut backend = self.backend(cancelled)?;
        let target = self.targets.join(target);
        let meta = target
            .symlink_metadata()
            .map_err(|e| Error::new("recording_target", e.to_string()))?;
        if !meta.is_file() || meta.len() > 67108864 {
            return Err(Error::new(
                "recording_target",
                "registered target must be a bounded regular file",
            ));
        }
        let bytes =
            std::fs::read(&target).map_err(|e| Error::new("recording_target", e.to_string()))?;
        if format!("{:x}", Sha256::digest(&bytes)) != source.artifact_sha256 {
            return Err(Error::new(
                "recording_target_identity",
                "registered target bytes differ from the scoped static artifact",
            ));
        }
        let path = self.store.join(&id);
        std::fs::create_dir(&path).map_err(|e| Error::new("recording_exists", e.to_string()))?;
        let mut pending = Pending {
            path: path.clone(),
            keep: false,
        };
        let trace = path.join("trace");
        let failure = RefCell::new(None);
        let watch = || {
            if cancelled() {
                return true;
            }
            match bounded_size(&path, byte_limit) {
                Ok(_) => false,
                Err(e) => {
                    *failure.borrow_mut() = Some(e);
                    true
                }
            }
        };
        let mut env = self.configuration.environment()?;
        env.push(("_RR_TRACE_DIR".into(), path.to_string_lossy().into_owned()));
        let mut args = vec![
            "record".to_owned(),
            "-o".into(),
            trace.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(),
        ];
        args.extend_from_slice(&arguments);
        let recording = process::collect_with_environment(
            &self.configuration.rr,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            elapsed(start, time_ms)?,
            2097152,
            &watch,
            &env,
        );
        if let Some(error) = failure.borrow_mut().take() {
            return Err(error);
        }
        let (exit, stdout, stderr) = recording?;
        // A recorded failure may signal/nonzero; finalized rr data and pack must
        // still succeed. Never turn an arbitrary failed launch into a recording.
        let (exit_pack, _, pack_errors) = process::collect_with_environment(
            &self.configuration.rr,
            &[
                "pack",
                trace
                    .to_str()
                    .ok_or_else(|| Error::new("recording_path", "non UTF-8 trace"))?,
            ],
            elapsed(start, time_ms)?,
            2097152,
            &watch,
            &env,
        )?;
        if let Some(error) = failure.borrow_mut().take() {
            return Err(error);
        }
        if exit_pack != 0 {
            return Err(Error::new(
                "recording_pack",
                pack_errors.chars().take(2048).collect::<String>(),
            ));
        }
        let header = std::fs::read(trace.join("version"))
            .map_err(|e| Error::new("recording_incomplete", e.to_string()))?;
        backend.trace_format =
            std::str::from_utf8(header.split(|b| *b == b'\n').next().unwrap_or_default())
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::new("recording_format", "no finalized rr trace format"))?;
        let mut modules = vec![];
        for entry in
            std::fs::read_dir(&trace).map_err(|e| Error::new("recording_io", e.to_string()))?
        {
            let entry = entry.map_err(|e| Error::new("recording_io", e.to_string()))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::new("recording_path", "non UTF-8 module"))?;
            if name.starts_with("mmap_") {
                let meta = entry
                    .path()
                    .symlink_metadata()
                    .map_err(|e| Error::new("recording_io", e.to_string()))?;
                if !meta.is_file() || meta.len() > byte_limit {
                    return Err(Error::new(
                        "recording_module_identity",
                        "packed dependency must be a bounded regular file",
                    ));
                }
                let data = std::fs::read(entry.path())
                    .map_err(|e| Error::new("recording_io", e.to_string()))?;
                modules.push(Module {
                    recording_file: name,
                    artifact_sha256: format!("{:x}", Sha256::digest(data)),
                    build_id: None,
                });
            }
        }
        modules.sort_by(|a, b| a.recording_file.cmp(&b.recording_file));
        let manifest = recording::capture(
            &trace,
            Identity {
                source,
                backend,
                modules,
            },
            &Limits {
                bytes: byte_limit,
                time_ms: elapsed(start, time_ms)?,
                ..Limits::default()
            },
            cancelled,
        )?;
        pending.keep = true;
        self.recorded = true;
        Ok(
            json!({"recording":id,"manifest":manifest,"target_exit":exit,"stdout":stdout,"diagnostics":stderr+&pack_errors,"recording_verified":true,"replay_verified":false,"historical":false}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_protocol_rejects_extra_commands_on_empty_actions() {
        for action in ["snapshot", "close", "capabilities"] {
            assert!(serde_json::from_value::<Request>(
                json!({"action":action,"command":"shell true"})
            )
            .is_err());
            assert!(serde_json::from_value::<Request>(json!({"action":action})).is_ok());
        }
    }
}
