//! Shared historical investigations. Recorded observations never become live state.
use crate::{
    agent::Scope,
    project::{AnalysisSpec, Project, ENGINE},
    review::Cancellation,
    Inspection,
};
use lithosphere_engine::{Address, Error, Location, Result};
use lithosphere_replay::{
    recording::{Manifest, Module, Source},
    service::Request,
    wire::Client,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, time::Instant};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Capture {
        recording: String,
        #[schemars(with = "Vec<serde_json::Value>")]
        modules: Vec<Module>,
        trace_format: u32,
    },
    Record {
        recording: String,
        target: String,
        arguments: Vec<String>,
        byte_limit: u64,
    },
    Open {
        recording: String,
        #[schemars(with = "serde_json::Value")]
        manifest: Box<Manifest>,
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
        address: Address,
        length: usize,
    },
    Watch {
        address: Address,
        width: u8,
    },
    Close {},
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Navigation {
    pub at: Location,
    pub runtime: Address,
    pub byte_count: usize,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Save {
    pub label: String,
    pub navigation: Navigation,
    pub address: Address,
    pub length: usize,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reproduce {
    pub key: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    recording: String,
    manifest: Manifest,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    schema_version: u32,
    source: Source,
    binding: Binding,
    event: u64,
    ticks: u64,
    pc: String,
    address: Address,
    hex: String,
    navigation: Navigation,
    static_hex: String,
    label: String,
}
#[derive(Default)]
pub struct Service {
    helper: Option<PathBuf>,
    execute: bool,
    client: Option<Client>,
    binding: Option<Binding>,
}

fn error(e: lithosphere_replay::Error) -> Error {
    Error::new("replay_backend", format!("{}: {}", e.code, e.message))
}
fn serial(value: &impl Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|e| Error::new("replay_format", e.to_string()))
}
fn remaining(start: Instant, max_ms: u64) -> Result<u64> {
    let left = max_ms.saturating_sub(start.elapsed().as_millis() as u64);
    if left == 0 {
        Err(Error::new(
            "replay_timeout",
            "historical request aggregate deadline exhausted",
        ))
    } else {
        Ok(left)
    }
}
fn source(scope: &Scope, inspection: &Inspection) -> Result<Source> {
    if inspection.patch_state_sha256().is_some() {
        return Err(Error::new(
            "recording_patched_artifact",
            "bind a separately imported exact executed artifact; active patch overlays cannot identify a recording",
        ));
    }
    Ok(Source {
        project_id: scope.project_id.clone(),
        revision: scope.revision.to_string(),
        artifact: scope.artifact.clone(),
        artifact_sha256: inspection.source_artifact_sha256().into(),
    })
}
fn pc(snapshot: &Value) -> Result<String> {
    let fields = snapshot["frame"]["value"]
        .as_array()
        .ok_or_else(|| Error::new("replay_protocol", "historical snapshot has no typed frame"))?;
    let values = fields.iter().filter(|v| v[0] == "addr").collect::<Vec<_>>();
    if values.len() != 1 {
        return Err(Error::new(
            "replay_protocol",
            "historical frame PC is missing or ambiguous",
        ));
    }
    Ok(values[0][1]["value"]
        .as_str()
        .ok_or_else(|| Error::new("replay_protocol", "historical PC is not text"))?
        .into())
}
impl Service {
    pub fn configured(helper: PathBuf, execute: bool) -> Self {
        Self {
            helper: Some(helper),
            execute,
            ..Self::default()
        }
    }
    pub fn enabled(&self) -> bool {
        self.execute && self.helper.is_some()
    }
    pub fn configured_backend(&self) -> bool {
        self.helper.is_some()
    }
    fn call(&mut self, request: Request, max_ms: u64, cancel: &Cancellation) -> Result<Value> {
        cancel.check()?;
        if !matches!(request, Request::Capabilities {} | Request::Close {}) && !self.enabled() {
            return Err(Error::new(
                "execution_denied",
                "native rr recording/replay needs explicit operator --execute and --replay-helper",
            ));
        }
        if self.client.is_none() {
            let path = self.helper.as_ref().ok_or_else(|| {
                Error::new(
                    "replay_unavailable",
                    "operator has not configured a native replay helper",
                )
            })?;
            self.client = Some(Client::spawn(path).map_err(error)?);
        }
        let result = self
            .client
            .as_mut()
            .ok_or_else(|| Error::new("replay_closed", "helper unavailable"))?
            .call(request, max_ms, &|| cancel.check().is_err())
            .map_err(error);
        if result.is_err() {
            self.client = None;
            self.binding = None;
        }
        result
    }
    pub fn capabilities(&mut self, max_ms: u64, cancel: &Cancellation) -> Result<Value> {
        let mut cap = self.call(Request::Capabilities {}, max_ms, cancel)?;
        cap["backend_execute_granted"] = cap["execute_granted"].clone();
        cap["execute_granted"] = json!(self.enabled());
        cap["available"] = json!(cap["available"] == true && self.enabled());
        Ok(cap)
    }
    fn bound(&self, source: &Source) -> Result<&Binding> {
        let binding = self.binding.as_ref().ok_or_else(|| {
            Error::new(
                "replay_missing",
                "open a recording bound to this project first",
            )
        })?;
        if &binding.manifest.identity.source != source {
            return Err(Error::new(
                "replay_stale",
                "recording source differs from the current project/artifact/revision",
            ));
        }
        Ok(binding)
    }
    pub fn execute(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        input: Input,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        let source = source(scope, inspection)?;
        let request = match input {
            Input::Capture {
                recording,
                modules,
                trace_format,
            } => Request::Capture {
                recording,
                source: source.clone(),
                modules,
                trace_format,
            },
            Input::Record {
                recording,
                target,
                arguments,
                byte_limit,
            } => Request::Record {
                recording,
                target,
                arguments,
                source: source.clone(),
                byte_limit,
            },
            Input::Open {
                recording,
                manifest,
            } => {
                if manifest.identity.source != source {
                    return Err(Error::new(
                        "replay_stale",
                        "recording source differs from scoped static artifact/revision",
                    ));
                }
                self.binding = Some(Binding {
                    recording: recording.clone(),
                    manifest: (*manifest).clone(),
                });
                Request::Open {
                    recording,
                    manifest,
                    source: source.clone(),
                }
            }
            Input::Close {} => {
                self.binding = None;
                if self.client.is_none() {
                    return Ok(json!({"closed":true}));
                }
                Request::Close {}
            }
            action => {
                self.bound(&source)?;
                match action {
                    Input::Snapshot {} => Request::Snapshot {},
                    Input::Continue { reverse } => Request::Continue { reverse },
                    Input::Step { reverse } => Request::Step { reverse },
                    Input::Seek { event } => Request::Seek { event },
                    Input::Read { address, length } => Request::Read {
                        address: address.0,
                        length,
                    },
                    Input::Watch { address, width } => Request::Watch {
                        address: address.0,
                        width,
                    },
                    _ => unreachable!(),
                }
            }
        };
        let result = self.call(request, max_ms, cancel)?;
        if let Some(manifest) = result.get("manifest") {
            let manifest: Manifest = serde_json::from_value(manifest.clone())
                .map_err(|e| Error::new("replay_protocol", e.to_string()))?;
            if manifest.identity.source != source {
                return Err(Error::new(
                    "replay_stale",
                    "backend manifest source differs",
                ));
            }
            let recording = result["recording"]
                .as_str()
                .ok_or_else(|| Error::new("replay_protocol", "backend omitted recording identity"))?
                .into();
            self.binding = Some(Binding {
                recording,
                manifest,
            });
        }
        Ok(result)
    }
    pub fn navigate(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        options: Navigation,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        let start = Instant::now();
        let source = source(scope, inspection)?;
        self.bound(&source)?;
        if !(2..=64).contains(&options.byte_count) {
            return Err(Error::new(
                "replay_mapping",
                "static/runtime byte comparison requires2..64 bytes",
            ));
        }
        let snapshot = self.call(Request::Snapshot {}, remaining(start, max_ms)?, cancel)?;
        let runtime = lithosphere_engine::parse_address(&pc(&snapshot)?)
            .map_err(|e| Error::new("replay_mapping", e))?;
        if options.runtime.0 != runtime {
            return Err(Error::new(
                "replay_mapping",
                "mapping must name the currently observed historical PC",
            ));
        }
        let static_bytes = inspection.read_memory(&options.at, options.byte_count)?;
        let observed = self.call(
            Request::Read {
                address: runtime,
                length: options.byte_count,
            },
            remaining(start, max_ms)?,
            cancel,
        )?;
        if observed["hex"] != static_bytes.hex {
            return Err(Error::new(
                "replay_mapping_mismatch",
                "historical code bytes differ from the declared static location",
            ));
        }
        let instructions =
            inspection.disassemble(Some(options.at.clone()), None, options.byte_count, 1)?;
        Ok(
            json!({"historical":true,"live":false,"source":source,"snapshot":snapshot,"location":options.at,"runtime":options.runtime,"static_hex":static_bytes.hex,"instructions":instructions,"mapping_origin":"caller-declared location, exact historical/static bytes verified","module_identity_verified":true}),
        )
    }
    pub fn save(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        project: &mut Project,
        options: Save,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if options.label.trim().is_empty()
            || options.label.len() > 128
            || options.label.contains('\0')
        {
            return Err(Error::new(
                "replay_label",
                "provide a nonempty label of at most128bytes",
            ));
        }
        let start = Instant::now();
        let source = source(scope, inspection)?;
        let binding = self.bound(&source)?.clone();
        let navigation = self.navigate(
            scope,
            inspection,
            options.navigation.clone(),
            remaining(start, max_ms)?,
            cancel,
        )?;
        let before = self.call(
            Request::Read {
                address: options.address.0,
                length: options.length,
            },
            remaining(start, max_ms)?,
            cancel,
        )?;
        let snapshot = &before["snapshot"];
        let event = snapshot["cursor"]["event"]
            .as_u64()
            .ok_or_else(|| Error::new("replay_protocol", "missing historical event"))?;
        let ticks = snapshot["cursor"]["ticks"]
            .as_u64()
            .ok_or_else(|| Error::new("replay_protocol", "missing historical tick"))?;
        let saved = Saved {
            schema_version: 1,
            source,
            binding,
            event,
            ticks,
            pc: pc(snapshot)?,
            address: options.address,
            hex: before["hex"]
                .as_str()
                .ok_or_else(|| Error::new("replay_protocol", "missing historical bytes"))?
                .into(),
            navigation: options.navigation.clone(),
            static_hex: navigation["static_hex"]
                .as_str()
                .ok_or_else(|| Error::new("replay_protocol", "missing static bytes"))?
                .into(),
            label: options.label,
        };
        self.replay_saved(scope, inspection, &saved, remaining(start, max_ms)?, cancel)?;
        let payload = serial(&saved)?;
        let bytes =
            serde_json::to_vec(&payload).map_err(|e| Error::new("replay_format", e.to_string()))?;
        if bytes.len() > 524288 {
            return Err(Error::new(
                "replay_save_limit",
                "saved historical investigation exceeds512KiB",
            ));
        }
        let spec = AnalysisSpec {
            artifact: scope.artifact.clone(),
            engine: ENGINE.into(),
            entry: saved.navigation.at.clone(),
            dependencies: vec![],
            configuration: json!({"kind":"rr_investigation","version":lithosphere_replay::VERSION,"source":scope,"payload_sha256":format!("{:x}",Sha256::digest(bytes))}),
        };
        cancel.check()?;
        let key = project.put_analysis(scope.revision, &spec, &payload)?;
        Ok(
            json!({"analysis_key":key,"reproduced_before_save":true,"historical":true,"event":event,"label":saved.label,"recording_sha256":saved.binding.manifest.sha256}),
        )
    }
    fn replay_saved(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        saved: &Saved,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        let start = Instant::now();
        let source = source(scope, inspection)?;
        if saved.schema_version != 1
            || saved.source != source
            || saved.binding.manifest.identity.source != source
        {
            return Err(Error::new(
                "replay_stale",
                "saved recording source differs from current scoped static revision",
            ));
        }
        self.call(
            Request::Open {
                recording: saved.binding.recording.clone(),
                manifest: Box::new(saved.binding.manifest.clone()),
                source,
            },
            remaining(start, max_ms)?,
            cancel,
        )?;
        self.binding = Some(saved.binding.clone());
        self.call(
            Request::Seek { event: saved.event },
            remaining(start, max_ms)?,
            cancel,
        )?;
        let observed = self.call(
            Request::Read {
                address: saved.address.0,
                length: saved.hex.len() / 2,
            },
            remaining(start, max_ms)?,
            cancel,
        )?;
        if observed["hex"] != saved.hex
            || observed["snapshot"]["cursor"]["event"] != saved.event
            || observed["snapshot"]["cursor"]["ticks"] != saved.ticks
            || pc(&observed["snapshot"])? != saved.pc
        {
            return Err(Error::new(
                "replay_reproduction_mismatch",
                "historical event/tick/PC/memory did not reproduce exactly; an event alone may not identify an arbitrary instruction within that event",
            ));
        }
        let navigation = self.navigate(
            scope,
            inspection,
            saved.navigation.clone(),
            remaining(start, max_ms)?,
            cancel,
        )?;
        if navigation["static_hex"] != saved.static_hex {
            return Err(Error::new(
                "replay_reproduction_mismatch",
                "recorded static navigation bytes changed",
            ));
        }
        Ok(
            json!({"reproduced":true,"historical":true,"live":false,"source":saved.source,"recording_sha256":saved.binding.manifest.sha256,"observed":observed,"navigation":navigation,"label":saved.label}),
        )
    }
    pub fn reproduce(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        project: &Project,
        options: Reproduce,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if options.key.is_empty() || options.key.len() > 128 {
            return Err(Error::new("replay_key", "invalid saved investigation key"));
        }
        let record = project
            .analysis(&options.key)?
            .ok_or_else(|| Error::new("analysis_missing", "historical investigation not found"))?;
        if !record.valid
            || record.spec.artifact != scope.artifact
            || record.spec.configuration["kind"] != "rr_investigation"
            || record.spec.configuration["version"] != lithosphere_replay::VERSION
        {
            return Err(Error::new(
                "replay_stale",
                "saved investigation dependencies or format changed",
            ));
        }
        let bytes = serde_json::to_vec(&record.payload)
            .map_err(|e| Error::new("replay_format", e.to_string()))?;
        if record.spec.configuration["payload_sha256"] != format!("{:x}", Sha256::digest(bytes)) {
            return Err(Error::new(
                "replay_integrity",
                "saved investigation payload differs from its identity",
            ));
        }
        let saved: Saved = serde_json::from_value(record.payload)
            .map_err(|e| Error::new("replay_format", e.to_string()))?;
        self.replay_saved(scope, inspection, &saved, max_ms, cancel)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unit_actions_reject_extra_commands_and_backend_paths() {
        for action in ["snapshot", "close"] {
            assert!(serde_json::from_value::<Input>(
                json!({"action":action,"command":"shell true"})
            )
            .is_err());
            assert!(serde_json::from_value::<Input>(json!({"action":action})).is_ok());
        }
        assert!(serde_json::from_value::<Input>(
            json!({"action":"continue","reverse":true,"rr":"/bin/sh"})
        )
        .is_err());
    }
    #[test]
    fn helper_configuration_does_not_grant_execution_or_spawn_on_denial() {
        let mut service =
            Service::configured(PathBuf::from("/unavailable/operator-only-helper"), false);
        assert!(!service.enabled());
        assert_eq!(
            service
                .call(Request::Snapshot {}, 1000, &Cancellation::default())
                .unwrap_err()
                .code,
            "execution_denied"
        );
        assert!(service.client.is_none());
    }
}
