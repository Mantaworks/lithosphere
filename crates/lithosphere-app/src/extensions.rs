//! Operator-selected isolated byte-analysis passes. Results are evidence, not edits.
use crate::{agent::Scope, review::Cancellation, Inspection};
use lithosphere_engine::{Error, Location, Result};
use lithosphere_sdk::extension::{self, Analysis, Manifest, Request, Source, Window, PROTOCOL};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, time::Instant};
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub at: Location,
    pub byte_count: usize,
}
#[derive(Default)]
pub struct Service {
    path: Option<PathBuf>,
}
fn error(e: lithosphere_sdk::Error) -> Error {
    let code = match e.code.as_str() {
        "cancelled" => "cancelled",
        "extension_timeout" => "extension_timeout",
        "extension_start" => "extension_start",
        "extension_process" => "extension_process",
        "extension_limit" => "extension_limit",
        "extension_protocol" => "extension_protocol",
        _ => "extension_io",
    };
    Error::new(code, e.message)
}
fn remaining(start: Instant, max_ms: u64) -> Result<u64> {
    let left = max_ms.saturating_sub(start.elapsed().as_millis() as u64);
    if left == 0 {
        Err(Error::new(
            "extension_timeout",
            "aggregate extension request deadline exhausted",
        ))
    } else {
        Ok(left)
    }
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn messages(values: &[String]) -> bool {
    values.len() <= 32 && values.iter().all(|v| v.len() <= 1024 && !v.contains('\0'))
}
impl Service {
    pub fn configured(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn executable(&self) -> Result<(PathBuf, String)> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| {
                Error::new(
                    "extension_unavailable",
                    "operator has not selected an analysis extension",
                )
            })?
            .canonicalize()
            .map_err(|e| Error::new("extension_start", e.to_string()))?;
        let metadata = path
            .metadata()
            .map_err(|e| Error::new("extension_start", e.to_string()))?;
        if !metadata.is_file() || metadata.len() > 16777216 {
            return Err(Error::new(
                "extension_limit",
                "extension executable must be a regular file of at most16MiB",
            ));
        }
        let data =
            std::fs::read(&path).map_err(|e| Error::new("extension_start", e.to_string()))?;
        Ok((path, digest(&data)))
    }
    fn describe(
        &self,
        max_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Manifest, PathBuf, String)> {
        let (path, sha) = self.executable()?;
        let request = serde_json::to_value(Request::Describe {
            protocol: PROTOCOL.into(),
            versions: vec![1],
        })
        .map_err(|e| Error::new("extension_protocol", e.to_string()))?;
        let value =
            extension::exchange(&path, &request, max_ms, 65536, cancelled).map_err(error)?;
        let manifest: Manifest = serde_json::from_value(value)
            .map_err(|e| Error::new("extension_protocol", e.to_string()))?;
        if manifest.protocol != PROTOCOL
            || manifest.version != 1
            || manifest.id.is_empty()
            || manifest.id.len() > 64
            || !manifest
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || manifest.capabilities != ["analysis_pass"]
            || !messages(&manifest.limitations)
        {
            return Err(Error::new(
                "extension_protocol",
                "incompatible/invalid isolated analysis-pass declaration",
            ));
        }
        if self.executable()?.1 != sha {
            return Err(Error::new(
                "extension_identity",
                "extension executable changed during declaration",
            ));
        }
        Ok((manifest, path, sha))
    }
    pub fn inspect(&self, max_ms: u64, cancel: &Cancellation) -> Result<Value> {
        if self.path.is_none() {
            return Ok(
                json!({"available":false,"protocol":PROTOCOL,"reason":"operator extension not configured","target_execution":false}),
            );
        }
        let (manifest, _, sha) = self.describe(max_ms, &|| cancel.check().is_err())?;
        Ok(
            json!({"available":true,"manifest":manifest,"executable_sha256":sha,"implementation_verified":false,"declaration_only":true,"isolation":"owned process; not a filesystem or network sandbox","target_execution":false}),
        )
    }
    pub fn run(
        &self,
        scope: &Scope,
        inspection: &Inspection,
        input: Input,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !(1..=4096).contains(&input.byte_count) {
            return Err(Error::new(
                "extension_limit",
                "analysis extension byte window must be1..4096",
            ));
        }
        let start = Instant::now();
        let stop = || cancel.check().is_err();
        let (manifest, path, sha) = self.describe(remaining(start, max_ms)?, &stop)?;
        let original = inspection.read_memory(&input.at, input.byte_count)?;
        let bytes = (0..original.hex.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&original.hex[i..i + 2], 16)
                    .map_err(|e| Error::new("extension_protocol", e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        let window_sha = digest(&bytes);
        let artifact_sha = inspection.source_artifact_sha256();
        let request = Request::Analyze {
            protocol: PROTOCOL.into(),
            version: 1,
            source: Source {
                scope: lithosphere_sdk::Scope {
                    project_id: scope.project_id.clone(),
                    revision: scope.revision.to_string(),
                    artifact: scope.artifact.clone(),
                },
                artifact_sha256: artifact_sha.into(),
            },
            window: Window {
                space: input.at.space.clone(),
                address: input.at.address.to_string(),
                hex: original.hex.clone(),
                sha256: window_sha.clone(),
            },
        };
        let result = extension::exchange(
            &path,
            &serde_json::to_value(request)
                .map_err(|e| Error::new("extension_protocol", e.to_string()))?,
            remaining(start, max_ms)?,
            262144,
            &stop,
        )
        .map_err(error)?;
        let result: Analysis = serde_json::from_value(result)
            .map_err(|e| Error::new("extension_protocol", e.to_string()))?;
        if result.protocol != PROTOCOL
            || result.version != 1
            || result.plugin_id != manifest.id
            || result.artifact_sha256 != artifact_sha
            || result.window_sha256 != window_sha
            || result.observations.len() > 512
            || !messages(&result.limitations)
            || !messages(&result.unsupported_fields)
        {
            return Err(Error::new(
                "extension_protocol",
                "analysis result identity/version/budget differs from request",
            ));
        }
        for row in &result.observations {
            cancel.check()?;
            let length = row.hex.len() / 2;
            let end = row
                .offset
                .checked_add(length)
                .ok_or_else(|| Error::new("extension_result", "observation offset overflow"))?;
            if row.hex.is_empty()
                || row.hex.len() % 2 != 0
                || row.hex.len() > 128
                || !row.hex.bytes().all(|b| b.is_ascii_hexdigit())
                || end > bytes.len()
                || row.hex.to_ascii_lowercase() != original.hex[row.offset * 2..end * 2]
                || row.label.is_empty()
                || row.label.len() > 256
                || row.label.contains('\0')
            {
                return Err(Error::new("extension_result","plugin observation must identify exact original bytes within the scoped window"));
            }
        }
        if self.executable()?.1 != sha {
            return Err(Error::new(
                "extension_identity",
                "extension executable changed during analysis",
            ));
        }
        Ok(
            json!({"source":scope,"artifact_sha256":artifact_sha,"window":{"at":input.at,"hex":original.hex,"sha256":window_sha},"extension":{"manifest":manifest,"executable_sha256":sha,"isolation":"owned process; not a security sandbox"},"result":result,"byte_claims_verified":true,"semantic_claims_verified":false,"analyst_facts_changed":false,"target_executed":false}),
        )
    }
}
