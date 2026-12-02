//! Bounded dependency manifests for stopped, packed rr directories.
//! Integrity is not replay evidence: rr must validate and execute the recording.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub project_id: String,
    pub revision: String,
    pub artifact: String,
    pub artifact_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    pub version: String,
    pub executable_sha256: String,
    pub trace_format: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub recording_file: String,
    pub artifact_sha256: String,
    pub build_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub source: Source,
    pub backend: Backend,
    pub modules: Vec<Module>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub identity: Identity,
    pub files: Vec<Entry>,
    pub entries: usize,
    pub total_bytes: u64,
    pub sha256: String,
    pub semantic_replay_verified: bool,
}
#[derive(Debug, Clone)]
pub struct Limits {
    pub bytes: u64,
    pub entries: usize,
    pub depth: usize,
    pub time_ms: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 134217728,
            entries: 4096,
            depth: 8,
            time_ms: 2000,
        }
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        if self.bytes == 0
            || self.bytes > 1073741824
            || self.entries == 0
            || self.entries > 16384
            || self.depth == 0
            || self.depth > 16
            || self.time_ms == 0
            || self.time_ms > 10000
        {
            return Err(Error::new(
                "recording_limit",
                "invalid bounded recording byte/entry/depth/time limits",
            ));
        }
        Ok(())
    }
}
fn hash(value: &impl Serialize) -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(value).map_err(|e| Error::new("recording_format", e.to_string()))?
        )
    ))
}
fn hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn relative(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 1024
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Error::new(
            "recording_path",
            "recording files need bounded relative normal paths",
        ));
    }
    Ok(path.into())
}
fn validate_identity(identity: &Identity) -> Result<()> {
    let s = &identity.source;
    let b = &identity.backend;
    if [&s.project_id, &s.revision, &s.artifact]
        .iter()
        .any(|v| v.is_empty() || v.len() > 256 || v.contains('\0'))
        || !hex(&s.artifact_sha256)
        || !hex(&b.executable_sha256)
        || b.version.is_empty()
        || b.version.len() > 256
        || !(1..=4096).contains(&b.trace_format)
        || identity.modules.is_empty()
        || identity.modules.len() > 128
    {
        return Err(Error::new(
            "recording_identity",
            "invalid source/backend/module identity",
        ));
    }
    let mut paths = std::collections::BTreeSet::new();
    for m in &identity.modules {
        relative(&m.recording_file)?;
        if !paths.insert(&m.recording_file)
            || !hex(&m.artifact_sha256)
            || m.build_id.as_ref().is_some_and(|v| {
                v.is_empty() || v.len() > 256 || !v.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(Error::new(
                "recording_identity",
                "duplicate module or invalid exact module identity",
            ));
        }
    }
    if !identity
        .modules
        .iter()
        .any(|m| m.artifact_sha256 == s.artifact_sha256)
    {
        return Err(Error::new(
            "recording_identity",
            "the bound source artifact is absent from declared recording modules",
        ));
    }
    Ok(())
}

/// Anchor every path component to an open directory descriptor. No symlink in
/// a mutable parent chain can redirect a read outside that recording directory.
#[cfg(unix)]
fn open_at(root: &File, path: &Path, directory: bool) -> Result<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    let mut parent = root
        .try_clone()
        .map_err(|e| Error::new("recording_io", e.to_string()))?;
    let parts = path.components().collect::<Vec<_>>();
    for (i, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err(Error::new("recording_path", "non-normal path component"));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| Error::new("recording_path", "NUL path component"))?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if i + 1 < parts.len() || directory {
                libc::O_DIRECTORY
            } else {
                0
            };
        // SAFETY: parent owns a live fd, name is NUL-terminated, flags omit
        // O_CREAT (no mode vararg), and ownership of each returned fd is unique.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(Error::new(
                "recording_path",
                "missing or inaccessible file, symlink, or changed recording directory",
            ));
        }
        parent = unsafe { File::from_raw_fd(fd) };
    }
    Ok(parent)
}
#[cfg(not(unix))]
fn open_at(_: &File, _: &Path, _: bool) -> Result<File> {
    Err(Error::new(
        "recording_host",
        "rr recording integrity requires the supported Unix backend",
    ))
}

struct Scanner<'a> {
    root: &'a Path,
    descriptor: File,
    limits: &'a Limits,
    cancelled: &'a dyn Fn() -> bool,
    start: Instant,
    entries: usize,
    bytes: u64,
    files: Vec<Entry>,
}
impl Scanner<'_> {
    fn check(&self) -> Result<()> {
        if (self.cancelled)() {
            return Err(Error::new("cancelled", "recording scan cancelled"));
        }
        if self.start.elapsed() >= Duration::from_millis(self.limits.time_ms) {
            return Err(Error::new(
                "recording_time_limit",
                "recording scan deadline exhausted",
            ));
        }
        Ok(())
    }
    fn scan(&mut self, relative: &Path, depth: usize) -> Result<()> {
        self.check()?;
        if depth > self.limits.depth {
            return Err(Error::new(
                "recording_depth_limit",
                "recording nesting limit exceeded",
            ));
        }
        if !relative.as_os_str().is_empty() {
            let _ = open_at(&self.descriptor, relative, true)?;
        }
        let entries = std::fs::read_dir(self.root.join(relative))
            .map_err(|e| Error::new("recording_io", e.to_string()))?;
        for entry in entries {
            self.check()?;
            self.entries += 1;
            if self.entries > self.limits.entries {
                return Err(Error::new(
                    "recording_entry_limit",
                    "recording file/directory entry budget exhausted",
                ));
            }
            let entry = entry.map_err(|e| Error::new("recording_io", e.to_string()))?;
            let path = relative.join(entry.file_name());
            let name = path
                .to_str()
                .ok_or_else(|| Error::new("recording_path", "recording path is not UTF-8"))?;
            let _ = crate::recording::relative(name)?;
            let meta = entry
                .file_type()
                .map_err(|e| Error::new("recording_io", e.to_string()))?;
            if meta.is_dir() {
                self.scan(&path, depth + 1)?;
                continue;
            }
            if !meta.is_file() {
                return Err(Error::new("recording_path","recording must contain only regular files and directories; pack external dependencies first"));
            }
            let mut file = open_at(&self.descriptor, &path, false)?;
            let before = file
                .metadata()
                .map_err(|e| Error::new("recording_io", e.to_string()))?;
            if !before.is_file() {
                return Err(Error::new(
                    "recording_path",
                    "recording entry changed file type",
                ));
            }
            self.bytes = self
                .bytes
                .checked_add(before.len())
                .filter(|b| *b <= self.limits.bytes)
                .ok_or_else(|| {
                    Error::new("recording_disk_limit", "recording byte budget exhausted")
                })?;
            let mut digest = Sha256::new();
            let mut n = 0u64;
            let mut buffer = [0u8; 65536];
            loop {
                self.check()?;
                let count = file
                    .read(&mut buffer)
                    .map_err(|e| Error::new("recording_io", e.to_string()))?;
                if count == 0 {
                    break;
                }
                n += count as u64;
                if n > before.len() {
                    return Err(Error::new(
                        "recording_changed",
                        "recording grew while being sealed",
                    ));
                }
                digest.update(&buffer[..count]);
            }
            let after = file
                .metadata()
                .map_err(|e| Error::new("recording_io", e.to_string()))?;
            if n != before.len()
                || after.len() != before.len()
                || after.modified().ok() != before.modified().ok()
            {
                return Err(Error::new(
                    "recording_changed",
                    "stop all recording writers before sealing dependencies",
                ));
            }
            self.files.push(Entry {
                path: name.into(),
                bytes: n,
                sha256: format!("{:x}", digest.finalize()),
            });
        }
        Ok(())
    }
}

/// Captures byte integrity only. The caller must stop recording and finish
/// `rr pack` first; this function neither parses Cap'n Proto nor invents events.
pub fn capture(
    root: &Path,
    identity: Identity,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
) -> Result<Manifest> {
    limits.validate()?;
    validate_identity(&identity)?;
    let meta = std::fs::symlink_metadata(root)
        .map_err(|e| Error::new("recording_missing", e.to_string()))?;
    if !meta.is_dir() {
        return Err(Error::new(
            "recording_path",
            "recording root must be a real directory",
        ));
    }
    let root = root
        .canonicalize()
        .map_err(|e| Error::new("recording_io", e.to_string()))?;
    let descriptor = File::open(&root).map_err(|e| Error::new("recording_io", e.to_string()))?;
    let mut scanner = Scanner {
        root: &root,
        descriptor,
        limits,
        cancelled,
        start: Instant::now(),
        entries: 0,
        bytes: 0,
        files: vec![],
    };
    scanner.scan(Path::new(""), 0)?;
    scanner.files.sort_by(|a, b| a.path.cmp(&b.path));
    for module in &identity.modules {
        let file = scanner
            .files
            .iter()
            .find(|f| f.path == module.recording_file)
            .ok_or_else(|| {
                Error::new(
                    "recording_missing_module",
                    "a required recorded module file is missing",
                )
            })?;
        if file.sha256 != module.artifact_sha256 {
            return Err(Error::new(
                "recording_module_identity",
                "recorded module bytes differ from the bound original artifact",
            ));
        }
    }
    let version = scanner
        .files
        .iter()
        .find(|f| f.path == "version")
        .ok_or_else(|| {
            Error::new(
                "recording_incomplete",
                "no finalized rr version/header file",
            )
        })?;
    if version.bytes > 1048576 {
        return Err(Error::new(
            "recording_format",
            "rr version/header exceeds1MiB",
        ));
    }
    let mut header = vec![];
    open_at(&scanner.descriptor, Path::new("version"), false)?
        .take(32)
        .read_to_end(&mut header)
        .map_err(|e| Error::new("recording_io", e.to_string()))?;
    let end = header
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| Error::new("recording_format", "rr format version line is missing"))?;
    let format = std::str::from_utf8(&header[..end])
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or_else(|| Error::new("recording_format", "invalid rr format version line"))?;
    if format != identity.backend.trace_format {
        return Err(Error::new(
            "recording_incompatible",
            "rr trace format differs from the selected backend's declared format",
        ));
    }
    let digest = hash(&(
        1u32,
        &identity,
        &scanner.files,
        scanner.entries,
        scanner.bytes,
    ))?;
    Ok(Manifest {
        schema_version: 1,
        identity,
        files: scanner.files,
        entries: scanner.entries,
        total_bytes: scanner.bytes,
        sha256: digest,
        semantic_replay_verified: false,
    })
}

pub fn verify(
    root: &Path,
    manifest: &Manifest,
    expected: &Identity,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    if manifest.schema_version != 1
        || manifest.semantic_replay_verified
        || &manifest.identity != expected
    {
        return Err(Error::new("recording_incompatible","source/revision/backend/modules/schema differs, or integrity data falsely claims semantic replay"));
    }
    if manifest.files.len() > limits.entries || manifest.total_bytes > limits.bytes {
        return Err(Error::new(
            "recording_disk_limit",
            "manifest exceeds explicit recording bounds",
        ));
    }
    let actual = capture(root, expected.clone(), limits, cancelled)?;
    if &actual != manifest {
        return Err(Error::new(
            "recording_integrity",
            "recording byte dependencies changed or manifest was altered",
        ));
    }
    Ok(())
}
