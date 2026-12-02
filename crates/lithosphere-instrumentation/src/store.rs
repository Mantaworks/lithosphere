//! Immutable-analysis sidecar. Runtime recordings never edit project facts or CFGs.
use crate::{
    io, Error, Identity, ReadRequest, Recording, Result, MAX_RECORDING_BYTES, MAX_RETAINED,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_RECORDINGS: usize = 16;
#[derive(Clone)]
pub struct Store {
    root: PathBuf,
}
fn valid_id(id: &str) -> Result<()> {
    if !(8..=80).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(Error::new(
            "instrumentation_recording",
            "invalid recording id",
        ));
    }
    Ok(())
}
impl Store {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
    pub fn for_project(project: &Path) -> Self {
        let mut name = project.as_os_str().to_os_string();
        name.push(".observations");
        Self::new(PathBuf::from(name))
    }
    fn directory(&self, create: bool) -> Result<bool> {
        if create && !self.root.exists() {
            match fs::create_dir(&self.root) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                            .map_err(io)?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io(e)),
            }
        }
        match fs::symlink_metadata(&self.root) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(true),
            Ok(_) => Err(io("recordings directory must be a real directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io(e)),
        }
    }
    fn ids(&self) -> Result<Vec<String>> {
        if !self.directory(false)? {
            return Ok(vec![]);
        }
        let mut ids = vec![];
        // Bound traversal too; unrelated junk must not turn a query into a scan.
        for (count, item) in fs::read_dir(&self.root).map_err(io)?.take(65).enumerate() {
            if count == 64 {
                return Err(io("recording directory entry limit"));
            }
            let item = item.map_err(io)?;
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                return Err(io("non-UTF8 recording entry"));
            };
            if name == ".lock" || name.ends_with(".tmp") {
                continue;
            }
            let Some(id) = name.strip_suffix(".json") else {
                return Err(io("unexpected recording entry"));
            };
            valid_id(id)?;
            if !item.file_type().map_err(io)?.is_file() {
                return Err(io("recording must be a regular file"));
            }
            ids.push(id.to_owned());
            if ids.len() > MAX_RECORDINGS {
                return Err(io("recording count exceeds 16"));
            }
        }
        ids.sort();
        Ok(ids)
    }
    pub fn save(&self, recording: &Recording) -> Result<()> {
        valid_id(&recording.id)?;
        let bytes = serde_json::to_vec(recording).map_err(io)?;
        if bytes.len() > MAX_RECORDING_BYTES || recording.events.len() > MAX_RETAINED {
            return Err(io("recording byte/event limit"));
        }
        self.directory(true)?;
        let lock_path = self.root.join(".lock");
        if fs::symlink_metadata(&lock_path)
            .is_ok_and(|m| !m.is_file() || m.file_type().is_symlink())
        {
            return Err(io("invalid recording lock"));
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(io)?;
        lock.try_lock()
            .map_err(|e| Error::new("instrumentation_store_busy", e))?;
        let ids = self.ids()?;
        if !ids.contains(&recording.id) && ids.len() >= MAX_RECORDINGS {
            return Err(io(
                "16 retained recordings; archive an existing recording before starting another",
            ));
        }
        let destination = self.root.join(format!("{}.json", recording.id));
        let temporary = self
            .root
            .join(format!("{}-{}.tmp", recording.id, std::process::id()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(io)?;
        let result = (|| {
            file.write_all(&bytes).map_err(io)?;
            file.sync_all().map_err(io)?;
            fs::rename(&temporary, destination).map_err(io)?;
            File::open(&self.root).map_err(io)?.sync_all().map_err(io)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
    pub fn load(&self, id: &str) -> Result<Recording> {
        valid_id(id)?;
        if !self.directory(false)? {
            return Err(io("recording missing"));
        }
        let path = self.root.join(format!("{id}.json"));
        let meta = fs::symlink_metadata(&path).map_err(io)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > MAX_RECORDING_BYTES as u64
        {
            return Err(io("recording is not a bounded regular file"));
        }
        let mut bytes = vec![];
        File::open(path)
            .map_err(io)?
            .take((MAX_RECORDING_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() > MAX_RECORDING_BYTES {
            return Err(io("recording grew beyond byte limit"));
        }
        let record: Recording = serde_json::from_slice(&bytes).map_err(io)?;
        if record.schema_version != 1
            || record.id != id
            || record.events.len() > MAX_RETAINED
            || record.options.retained_limit > MAX_RETAINED
            || record.module.regions.len() > 4096
            || record
                .events
                .iter()
                .any(|e| e.arguments.len() > 8 || e.trace.len() > 16)
        {
            return Err(io("invalid recording schema or limits"));
        }
        // A bounded file can still contain one enormous text field. Revalidate
        // persisted native words and labels before any UI lays them out.
        let hex = |value: &str| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
        let text = |value: &str, max: usize| value.len() <= max && !value.contains('\0');
        let frame = |f: &crate::Frame| {
            crate::number(&f.runtime).is_ok()
                && f.static_address
                    .as_ref()
                    .is_none_or(|s| crate::number(s).is_ok())
        };
        if !text(&record.identity.project_id, 128)
            || !text(&record.identity.artifact, 128)
            || crate::number(&record.identity.revision).is_err()
            || !hex(&record.identity.artifact_sha256)
            || !hex(&record.identity.mapping_sha256)
            || !hex(&record.module.header_sha256)
            || !text(&record.module.architecture, 32)
            || !text(&record.module.path.to_string_lossy(), 4096)
            || !text(&record.options.module_file.to_string_lossy(), 4096)
            || record.options.hooks.len() > 16
            || record.options.hooks.iter().any(|h| {
                !text(&h.id, 64) || crate::number(&h.address).is_err() || h.argument_count > 8
            })
            || !matches!(
                record.state.as_str(),
                "recording" | "stopped" | "detached" | "interrupted" | "expired"
            )
            || serde_json::to_vec(&record.backend).map_err(io)?.len() > 16384
            || record
                .module
                .regions
                .iter()
                .any(|r| !text(&r.permissions, 8) || r.start.checked_add(r.size).is_none())
            || record.events.iter().any(|e| {
                !text(&e.hook, 64)
                    || !frame(&e.location)
                    || !frame(&e.caller)
                    || e.arguments.iter().any(|a| crate::number(a).is_err())
                    || crate::number(&e.return_value).is_err()
                    || e.trace.iter().any(|f| !frame(f))
                    || e.trace_error.as_ref().is_some_and(|s| !text(s, 128))
            })
        {
            return Err(io("invalid persisted native words, labels or identity"));
        }
        Ok(record)
    }
    pub fn inspect(
        &self,
        current: &Identity,
        request: ReadRequest,
        live: Option<&str>,
    ) -> Result<Value> {
        match request {
            ReadRequest::List { offset, limit } => {
                if limit == 0 || limit > 64 || offset > MAX_RECORDINGS {
                    return Err(io("recording page limit"));
                }
                let ids = self.ids()?;
                let mut rows = vec![];
                for id in ids.iter().skip(offset).take(limit) {
                    let r = self.load(id)?;
                    rows.push(summary(&r, current, live));
                }
                Ok(json!({"records":rows,"total":ids.len(),"offset":offset,"limit":limit}))
            }
            ReadRequest::Inspect {
                recording_id,
                offset,
                limit,
                thread_id,
                hook,
            } => {
                if limit == 0
                    || limit > 64
                    || offset > MAX_RETAINED
                    || hook.as_ref().is_some_and(|h| h.len() > 64)
                {
                    return Err(io("event page/filter limit"));
                }
                let r = self.load(&recording_id)?;
                let events: Vec<_> = r
                    .events
                    .iter()
                    .filter(|e| {
                        thread_id.is_none_or(|t| e.thread_id == t)
                            && hook.as_ref().is_none_or(|h| h == &e.hook)
                    })
                    .collect();
                Ok(
                    json!({"recording":summary(&r,current,live),"module":r.module,"options":r.options,
                    "backend":r.backend,"events":events.iter().skip(offset).take(limit).collect::<Vec<_>>(),
                    "filtered_total":events.len(),"offset":offset,"limit":limit,
                    "content_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(&r).map_err(io)?))}),
                )
            }
        }
    }
}
pub fn summary(record: &Recording, current: &Identity, live: Option<&str>) -> Value {
    let live = live == Some(record.id.as_str());
    let abandoned = record.state == "recording" && !live;
    json!({"id":record.id,"identity":record.identity,"identity_matches":&record.identity==current,
        "state":if abandoned {"interrupted"} else {&record.state},"live":live,"pid":record.pid,
        "started_ms":record.started_ms,"finished_ms":record.finished_ms,"counts":record.counts,
        "retained":record.events.len(),"retained_dropped":record.retained_dropped,
        "loss_unknown":record.loss_unknown||abandoned,"observations_only":true,
        "absence_proves_unreachable":false})
}
