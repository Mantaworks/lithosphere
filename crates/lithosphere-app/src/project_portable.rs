//! Portable native project snapshots and selected annotation/type interchange.
//! Runtime tools remain explicit reproduction requirements, never invented data.
use super::{Batch, Edit, Project, ProjectInfo, SCHEMA};
use lithosphere_engine::{Address, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
const MAX_BYTES: u64 = 134217728;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity {
    pub id: String,
    pub sha256: String,
    pub bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub project_id: String,
    pub revision: Address,
    pub artifacts: Vec<ArtifactIdentity>,
    pub facts_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    pub project_schema: u32,
    pub identity: Identity,
    pub files: Vec<Dependency>,
    pub reproduction_requirements: Vec<Value>,
    pub limitations: Vec<String>,
    pub unsupported_fields: Vec<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interchange {
    pub format: String,
    pub version: u32,
    pub source_project: String,
    pub source_revision: Address,
    pub artifact_sha256: String,
    pub annotations: Vec<Edit>,
    pub limitations: Vec<String>,
    pub unsupported_fields: Vec<String>,
}
struct Pending {
    path: PathBuf,
    complete: bool,
}
impl Pending {
    fn create(path: &Path) -> Result<Self> {
        fs::create_dir(path).map_err(|e| Error::new("bundle_destination", e.to_string()))?;
        Ok(Self {
            path: path.into(),
            complete: false,
        })
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.complete {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
fn io(e: std::io::Error) -> Error {
    Error::new("bundle_io", e.to_string())
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| Error::new("bundle_format", e.to_string()))
}
fn identity(info: &ProjectInfo) -> Result<Identity> {
    Ok(Identity {
        project_id: info.identity.clone(),
        revision: info.revision,
        artifacts: info
            .artifacts
            .iter()
            .map(|a| ArtifactIdentity {
                id: a.id.clone(),
                sha256: a.sha256.clone(),
                bytes: a.byte_count,
            })
            .collect(),
        facts_sha256: hash(&encoded(&info.facts)?),
    })
}
fn validate_project(project: &Project, info: &ProjectInfo) -> Result<()> {
    let mut total = 0u64;
    let mut query = project
        .connection
        .prepare("SELECT id,sha256,bytes FROM artifacts ORDER BY id LIMIT 1001")
        .map_err(super::sql)?;
    let rows = query
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(super::sql)?;
    for (index, row) in rows.enumerate() {
        let (id, sha, bytes) = row.map_err(super::sql)?;
        total = total.saturating_add(bytes.len() as u64);
        if index >= 1000
            || total > MAX_BYTES
            || hash(&bytes) != sha
            || !info
                .artifacts
                .iter()
                .any(|a| a.id == id && a.sha256 == sha && a.byte_count == bytes.len() as u64)
        {
            return Err(Error::new(
                "bundle_identity",
                "original artifact bytes differ from their declared identities",
            ));
        }
    }
    for fact in &info.facts {
        fact.validate()?;
        if !info.artifacts.iter().any(|a| a.id == fact.key.artifact) {
            return Err(Error::new(
                "bundle_identity",
                "analyst assertion refers to a missing artifact",
            ));
        }
    }
    Ok(())
}
fn valid_path(text: &str) -> Result<PathBuf> {
    let p = Path::new(text);
    if text.is_empty()
        || text.len() > 256
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
        || !(text == "project.litho"
            || (p.components().count() == 1 && text.ends_with(".json"))
            || (text.starts_with("observations/")
                && p.components().count() == 2
                && text.ends_with(".json")))
    {
        return Err(Error::new("bundle_path", "invalid bundle dependency path"));
    }
    Ok(p.into())
}
fn read_file(root: &Path, path: &str, max: u64) -> Result<Vec<u8>> {
    let relative = valid_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    let mut directory = options.open(root).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        };
        let components = relative.components().collect::<Vec<_>>();
        for (i, component) in components.iter().enumerate() {
            let name = std::ffi::CString::new(component.as_os_str().as_bytes())
                .map_err(|e| Error::new("bundle_path", e.to_string()))?;
            let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
            if i + 1 < components.len() {
                flags |= libc::O_DIRECTORY;
            }
            let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(Error::new(
                    "bundle_missing_dependency",
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            directory = unsafe { File::from_raw_fd(fd) };
        }
    }
    #[cfg(not(unix))]
    {
        let mut full = root.to_path_buf();
        for c in relative.components() {
            full.push(c.as_os_str());
            if fs::symlink_metadata(&full)
                .map_err(io)?
                .file_type()
                .is_symlink()
            {
                return Err(Error::new("bundle_path", "symlink bundle dependency"));
            }
        }
        directory = File::open(full).map_err(io)?;
    }
    let metadata = directory.metadata().map_err(io)?;
    if !metadata.is_file() || metadata.len() > max {
        return Err(Error::new(
            "bundle_limit",
            "dependency must be a bounded regular file",
        ));
    }
    let mut bytes = vec![];
    directory
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > max || bytes.len() as u64 != metadata.len() {
        return Err(Error::new(
            "bundle_changed",
            "bundle dependency changed or exceeded its bound",
        ));
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(io)
}
pub fn export(project: &Project, source_path: &Path, destination: &Path) -> Result<Manifest> {
    let pages: u64 = project
        .connection
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .map_err(super::sql)?;
    let size: u64 = project
        .connection
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .map_err(super::sql)?;
    if pages.saturating_mul(size) > MAX_BYTES {
        return Err(Error::new(
            "bundle_limit",
            "native project snapshot exceeds128MiB",
        ));
    }
    let mut pending = Pending::create(destination)?;
    let snapshot = destination.join("project.litho");
    project.backup(&snapshot)?;
    // Read identities and dependencies from the committed backup, not a live
    // connection that another writer may advance after backup creation.
    let copy = Project::open(&snapshot)?;
    let info = copy.info()?;
    validate_project(&copy, &info)?;
    let source_identity = identity(&info)?;
    let mut requirements = vec![];
    let mut q = copy
        .connection
        .prepare("SELECT key,spec,payload FROM analysis WHERE valid=1 ORDER BY key LIMIT 4097")
        .map_err(super::sql)?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(super::sql)?;
    for (index, row) in rows.enumerate() {
        if index >= 4096 {
            return Err(Error::new(
                "bundle_limit",
                "bundle analysis dependency budget exceeded",
            ));
        }
        let (key, spec, payload) = row.map_err(super::sql)?;
        let spec: Value =
            serde_json::from_str(&spec).map_err(|e| Error::new("bundle_format", e.to_string()))?;
        let payload: Value = serde_json::from_str(&payload)
            .map_err(|e| Error::new("bundle_format", e.to_string()))?;
        match spec["configuration"]["kind"].as_str(){Some("rr_investigation")=>requirements.push(json!({"kind":"rr_recording","analysis":key,"recording":payload["binding"]["recording"],"manifest_sha256":payload["binding"]["manifest"]["sha256"],"backend":payload["binding"]["manifest"]["identity"]["backend"],"included":false,"required_for":"historical execution reproduction"})),Some("symbolic_investigation")=>requirements.push(json!({"kind":"symbolic_solver","analysis":key,"solver":payload["result"]["solver"],"included":false,"required_for":"symbolic reproduction"})),_=>{}}
    }
    drop(q);
    drop(copy);
    let bytes = read_file(destination, "project.litho", MAX_BYTES)?;
    let mut total = bytes.len() as u64;
    let mut files = vec![Dependency {
        path: "project.litho".into(),
        bytes: total,
        sha256: hash(&bytes),
    }];
    let mut observation_path = source_path.as_os_str().to_os_string();
    observation_path.push(".observations");
    let observations = PathBuf::from(observation_path);
    if observations.exists() {
        if !fs::symlink_metadata(&observations).map_err(io)?.is_dir() {
            return Err(Error::new(
                "bundle_path",
                "observations must be a real directory",
            ));
        }
        let mut entries = fs::read_dir(&observations)
            .map_err(io)?
            .take(1025)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(io)?;
        entries.sort_by_key(|e| e.file_name());
        if entries.len() > 1024 {
            return Err(Error::new(
                "bundle_limit",
                "observation dependency entry budget exceeded",
            ));
        }
        for entry in entries {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::new("bundle_path", "non UTF-8 observation dependency"))?;
            if name == ".lock" {
                continue;
            }
            if !name.ends_with(".json") || files.len() >= 1024 {
                return Err(Error::new(
                    "bundle_limit",
                    "unknown or excessive observation dependencies",
                ));
            }
            let temporary = destination.join("observations");
            if !temporary.exists() {
                fs::create_dir(&temporary).map_err(io)?;
            }
            let data = read_file(&observations, &name, MAX_BYTES.saturating_sub(total))?;
            total = total.saturating_add(data.len() as u64);
            if total > MAX_BYTES {
                return Err(Error::new(
                    "bundle_limit",
                    "bundle dependencies exceed128MiB",
                ));
            }
            write_new(&temporary.join(&name), &data)?;
            files.push(Dependency {
                path: format!("observations/{name}"),
                bytes: data.len() as u64,
                sha256: hash(&data),
            });
        }
    }
    let manifest=Manifest{format:"lithosphere-evidence-bundle".into(),version:1,project_schema:SCHEMA,identity:source_identity,files,reproduction_requirements:requirements,limitations:vec!["Native project preserves original bytes, identities, history, analyst types/annotations, debug attachments and saved analysis payloads.".into(),"Historical payload inspection is portable; execution reproduction still requires the explicitly listed matching runtime backend/tool identities.".into()],unsupported_fields:vec![]};
    let data = encoded(&manifest)?;
    if data.len() > 1048576 {
        return Err(Error::new("bundle_limit", "bundle manifest exceeds1MiB"));
    }
    write_new(&destination.join("manifest.json"), &data)?;
    pending.complete = true;
    Ok(manifest)
}
pub fn import(bundle: &Path, destination: &Path) -> Result<Value> {
    let root = bundle.canonicalize().map_err(io)?;
    if !fs::symlink_metadata(bundle).map_err(io)?.is_dir() {
        return Err(Error::new(
            "bundle_path",
            "bundle root must be a real directory",
        ));
    }
    let bytes = read_file(&root, "manifest.json", 1048576)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| Error::new("bundle_format", e.to_string()))?;
    if manifest.format != "lithosphere-evidence-bundle"
        || manifest.version != 1
        || !(1..=SCHEMA).contains(&manifest.project_schema)
        || manifest.files.is_empty()
        || manifest.files.len() > 1024
        || !manifest.unsupported_fields.is_empty()
    {
        return Err(Error::new(
            "bundle_version",
            "unsupported bundle/schema/fields/dependency count",
        ));
    }
    let mut pending = Pending::create(destination)?;
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for file in &manifest.files {
        valid_path(&file.path)?;
        if file.path != "project.litho" && !file.path.starts_with("observations/") {
            return Err(Error::new(
                "bundle_path",
                "unsupported bundle dependency role",
            ));
        }
        if !names.insert(file.path.clone()) || file.bytes > MAX_BYTES.saturating_sub(total) {
            return Err(Error::new(
                "bundle_limit",
                "duplicate or excessive dependencies",
            ));
        }
        let data = read_file(&root, &file.path, MAX_BYTES.saturating_sub(total))?;
        total = total.saturating_add(data.len() as u64);
        if data.len() as u64 != file.bytes || hash(&data) != file.sha256 {
            return Err(Error::new(
                "bundle_identity",
                "bundle dependency bytes differ from manifest",
            ));
        }
        let path = if let Some(name) = file.path.strip_prefix("observations/") {
            let directory = destination.join("project.litho.observations");
            if !directory.exists() {
                fs::create_dir(&directory).map_err(io)?;
            }
            directory.join(name)
        } else {
            destination.join("project.litho")
        };
        write_new(&path, &data)?;
    }
    if !names.contains("project.litho") {
        return Err(Error::new(
            "bundle_missing_dependency",
            "native project dependency missing",
        ));
    }
    let project = destination.join("project.litho");
    let ro =
        rusqlite::Connection::open_with_flags(&project, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(super::sql)?;
    let schema = super::identify(&ro)?;
    drop(ro);
    if schema != manifest.project_schema {
        return Err(Error::new(
            "bundle_identity",
            "declared project schema differs from dependency",
        ));
    }
    let migrated = if schema < SCHEMA {
        Project::migrate(&project, &destination.join("original-schema.litho"))?;
        true
    } else {
        false
    };
    let imported = Project::open(&project)?;
    let info = imported.info()?;
    validate_project(&imported, &info)?;
    if identity(&info)? != manifest.identity {
        return Err(Error::new(
            "bundle_identity",
            "imported project/artifacts/facts differ from manifest",
        ));
    }
    drop(imported);
    pending.complete = true;
    Ok(
        json!({"project":project,"identity":manifest.identity,"migrated":migrated,"source_schema":schema,"schema":SCHEMA,"reproduction_requirements":manifest.reproduction_requirements,"limitations":manifest.limitations,"unsupported_fields":manifest.unsupported_fields}),
    )
}
pub fn interchange_export(
    project: &Project,
    artifact: &str,
    destination: &Path,
) -> Result<Interchange> {
    let info = project.info()?;
    let source = info
        .artifacts
        .iter()
        .find(|a| a.id == artifact)
        .ok_or_else(|| Error::new("artifact_scope", "artifact missing"))?;
    let interchange=Interchange{format:"lithosphere-annotations".into(),version:1,source_project:info.identity.clone(),source_revision:info.revision,artifact_sha256:source.sha256.clone(),annotations:info.facts.into_iter().filter(|e|e.key.artifact==artifact).collect(),limitations:vec!["Selected interchange carries analyst assertions/types only; use a native bundle for inference, debug data, history, patches and investigations.".into()],unsupported_fields:vec![]};
    let bytes = encoded(&interchange)?;
    if bytes.len() > 1048576 {
        return Err(Error::new(
            "interchange_limit",
            "selected annotations exceed1MiB",
        ));
    }
    write_new(destination, &bytes)?;
    Ok(interchange)
}
pub fn interchange_import(
    project: &mut Project,
    artifact: &str,
    revision: Address,
    interchange: Interchange,
    author: &str,
) -> Result<Value> {
    if interchange.source_project.trim().is_empty()
        || interchange.source_project.len() > 256
        || interchange.source_project.contains('\0')
    {
        return Err(Error::new(
            "interchange_identity",
            "source project identity must be nonempty and bounded",
        ));
    }
    if interchange.format != "lithosphere-annotations" || interchange.version != 1 {
        return Err(Error::new(
            "interchange_version",
            "unsupported annotation interchange",
        ));
    }
    if !interchange.unsupported_fields.is_empty() {
        return Err(Error::new(
            "interchange_unsupported",
            format!("unsupported fields: {:?}", interchange.unsupported_fields),
        ));
    }
    let info = project.info()?;
    if info.revision != revision {
        return Err(Error::new(
            "revision_conflict",
            "interchange target revision changed",
        ));
    }
    let target = info
        .artifacts
        .iter()
        .find(|a| a.id == artifact)
        .ok_or_else(|| Error::new("artifact_scope", "artifact missing"))?;
    if target.sha256 != interchange.artifact_sha256 {
        return Err(Error::new(
            "interchange_identity",
            "annotation artifact bytes differ",
        ));
    }
    if interchange.annotations.len() > 20000 {
        return Err(Error::new("interchange_limit", "too many annotations"));
    }
    let mut edits = interchange.annotations;
    for edit in &mut edits {
        edit.key.artifact = artifact.into();
        edit.validate()?;
        if let Some(previous) = info.facts.iter().find(|e| e.key == edit.key) {
            if previous.value != edit.value {
                return Err(Error::new(
                    "interchange_conflict",
                    "existing analyst assertion differs; resolve it explicitly",
                ));
            }
        }
    }
    let commit = project.commit(
        revision,
        &Batch {
            author: author.into(),
            label: format!(
                "Import annotations from {} at {}",
                interchange.source_project, interchange.source_revision
            ),
            edits,
            evidence: vec![],
        },
    )?;
    Ok(
        json!({"commit":commit,"source_project":interchange.source_project,"source_revision":interchange.source_revision,"artifact_sha256":interchange.artifact_sha256,"limitations":interchange.limitations,"unsupported_fields":interchange.unsupported_fields}),
    )
}
