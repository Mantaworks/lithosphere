//! Shared concrete-analysis sessions. No execution capability or native target is used.
use crate::{agent::Scope, review::Cancellation, Inspection};
use lithosphere_engine::{
    emulation::{self as core, Snapshot, Stub},
    interpreter::MachineState,
    Address, Error, Location, Result,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub at: Location,
    pub byte_count: usize,
    pub instruction_count: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub entry: Location,
    pub windows: Vec<Window>,
    pub initial: MachineState,
    #[serde(default)]
    pub limits: core::Limits,
    #[serde(default)]
    pub stubs: Vec<Stub>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Start {
        input: Box<Input>,
    },
    Run {
        count: usize,
    },
    Inspect {
        address: Address,
        length: usize,
    },
    Snapshot,
    Restore {
        snapshot: Box<Snapshot>,
    },
    Allocate {
        address: Address,
        length: usize,
        writable: bool,
    },
    Close,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub at: Location,
    pub byte_count: usize,
    pub byte_sha256: String,
    pub instructions: usize,
    pub unsupported: usize,
}
struct Active {
    scope: Scope,
    input: Input,
    dependencies: Vec<Dependency>,
    session: core::Session,
}
#[derive(Default)]
pub struct Service {
    active: Option<Active>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveOptions {
    pub address: Address,
    pub length: usize,
    pub label: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayOptions {
    pub key: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Output {
    address_space: String,
    address: Address,
    hex: String,
    sha256: String,
    utf8: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    schema_version: u32,
    version: String,
    source: Scope,
    input: Input,
    dependencies: Vec<Dependency>,
    final_snapshot: Snapshot,
    label: String,
    output: Output,
}
fn same_scope(left: &Scope, right: &Scope) -> bool {
    left.project_id == right.project_id
        && left.artifact == right.artifact
        && left.revision == right.revision
}
fn observable(mut snapshot: Snapshot) -> Snapshot {
    // Wall time is diagnostic, not a deterministic machine observation.
    snapshot.elapsed_us = 0;
    snapshot
}
fn read_output(
    state: &MachineState,
    address: Address,
    length: usize,
    cancel: &Cancellation,
) -> Result<Output> {
    if !(1..=4096).contains(&length) {
        return Err(Error::new(
            "emulation_read",
            "memory view must be1..4096 bytes",
        ));
    }
    let mut bytes = Vec::with_capacity(length);
    for offset in 0..length {
        cancel.check()?;
        let at = address
            .0
            .checked_add(offset as u64)
            .ok_or_else(|| Error::new("memory_fault", "memory view overflows"))?;
        bytes.push(state.load(at, 8)?.value.0 as u8);
    }
    Ok(Output {
        address_space: "emulated_private_memory".into(),
        address,
        hex: bytes.iter().map(|b| format!("{b:02x}")).collect(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        utf8: std::str::from_utf8(&bytes).ok().map(str::to_owned),
    })
}
fn reproduce(
    scope: &Scope,
    inspection: &Inspection,
    input: Input,
    max_ms: u64,
    cancel: &Cancellation,
) -> Result<Active> {
    let start = Instant::now();
    let mut active = prepare(scope, inspection, input, cancel)?;
    active.session.run(active.input.limits.instructions, &|| {
        cancel.check().is_err() || start.elapsed() >= Duration::from_millis(max_ms)
    })?;
    if active.session.snapshot().stop != core::Stop::Returned {
        return Err(Error::new(
            "emulation_incomplete",
            "Only a completed bounded return can establish a reproducible derivation; inspect its stop or increase explicit limits",
        ));
    }
    Ok(active)
}
fn value<T: Serialize>(data: T) -> Result<Value> {
    serde_json::to_value(data).map_err(|e| Error::new("emulation_format", e.to_string()))
}
fn prepare(
    scope: &Scope,
    inspection: &Inspection,
    input: Input,
    cancel: &Cancellation,
) -> Result<Active> {
    cancel.check()?;
    let total = input
        .windows
        .iter()
        .try_fold(0usize, |n, w| n.checked_add(w.byte_count));
    let instructions = input
        .windows
        .iter()
        .try_fold(0usize, |n, w| n.checked_add(w.instruction_count));
    let state_bytes = serde_json::to_vec(&input.initial)
        .map_err(|e| Error::new("emulation_input", e.to_string()))?
        .len();
    if input.windows.is_empty()
        || input.windows.len() > 16
        || total.is_none_or(|n| n > 65536)
        || instructions.is_none_or(|n| n > 4096)
        || input.limits.memory_bytes > 65536
        || state_bytes > 262144
        || input.windows.iter().any(|w| {
            w.byte_count == 0
                || w.byte_count > 16384
                || w.instruction_count == 0
                || w.instruction_count > 1024
        })
    {
        return Err(Error::new(
            "emulation_input",
            "1..16 code windows, at most64KiB/4096 decoded instructions,64KiB private memory and256KiB encoded initial state",
        ));
    }
    let mut code = vec![];
    let mut dependencies = vec![];
    for window in &input.windows {
        cancel.check()?;
        let (bytes, _) = lithosphere_engine::data::read(
            inspection.image(),
            &lithosphere_engine::data::Range {
                at: window.at.clone(),
                length: window.byte_count as u64,
            },
            &|| cancel.check().is_err(),
        )?;
        let lifted = inspection.lift(
            Some(window.at.clone()),
            None,
            window.byte_count,
            window.instruction_count,
        )?;
        dependencies.push(Dependency {
            at: window.at.clone(),
            byte_count: window.byte_count,
            byte_sha256: format!("{:x}", Sha256::digest(&bytes)),
            instructions: lifted.len(),
            unsupported: lifted.iter().filter(|i| i.unsupported.is_some()).count(),
        });
        code.extend(lifted);
    }
    let session = core::Session::new(
        code,
        input.entry.clone(),
        input.initial.clone(),
        input.limits.clone(),
        input.stubs.clone(),
    )?;
    cancel.check()?;
    Ok(Active {
        scope: scope.clone(),
        input,
        dependencies,
        session,
    })
}
fn summary(active: &Active) -> Result<Value> {
    let snapshot = active.session.snapshot();
    let count = snapshot.trace.len();
    Ok(
        json!({"version":core::VERSION,"native_target_execution":false,"host_syscalls":false,
        "scope":active.scope,"plan_sha256":snapshot.plan_sha256,"at":snapshot.at,"stop":snapshot.stop,
        "steps":snapshot.steps,"elapsed_us":snapshot.elapsed_us,"limits":active.input.limits,
        "registers":snapshot.state.registers,"flags":snapshot.state.flags,"context":snapshot.state.context,
        "memory":snapshot.state.memory.iter().map(|m|json!({"at":m.start,"length":m.bytes.len(),"writable":m.writable})).collect::<Vec<_>>(),
        "dependencies":active.dependencies,"environment_stubs":active.input.stubs,"system_environment":active.input.initial.system,
        "trace":snapshot.trace.iter().skip(count.saturating_sub(32)).collect::<Vec<_>>(),
        "omitted_trace":snapshot.omitted_trace+count.saturating_sub(32),"code_mutation_supported":false}),
    )
}
impl Service {
    pub fn save(
        &self,
        scope: &Scope,
        inspection: &Inspection,
        project: &mut crate::project::Project,
        options: SaveOptions,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !(1..=10000).contains(&max_ms)
            || options.label.trim().is_empty()
            || options.label.len() > 128
            || options.label.contains('\0')
        {
            return Err(Error::new(
                "emulation_derivation",
                "A bounded deadline and nonempty label of at most128 bytes are required",
            ));
        }
        let active = self
            .active
            .as_ref()
            .ok_or_else(|| Error::new("emulation_missing", "No concrete session to save"))?;
        if !same_scope(&active.scope, scope) {
            return Err(Error::new(
                "emulation_stale",
                "Concrete session has a different project/artifact/revision",
            ));
        }
        let current = observable(active.session.snapshot());
        if current.stop != core::Stop::Returned {
            return Err(Error::new(
                "emulation_incomplete",
                "Only completed concrete execution can be attached as a derivation",
            ));
        }
        // Caller-supplied snapshots are data, not proof of execution. Recompute
        // from the recorded initial state before making a durable provenance claim.
        let verified = reproduce(scope, inspection, active.input.clone(), max_ms, cancel)?;
        let fresh = observable(verified.session.snapshot());
        if value(&current)? != value(&fresh)? || active.dependencies != verified.dependencies {
            return Err(Error::new(
                "emulation_derivation_mismatch",
                "Current state does not reproduce from its recorded initial inputs and source dependencies",
            ));
        }
        let output = read_output(&fresh.state, options.address, options.length, cancel)?;
        let saved = Saved {
            schema_version: 1,
            version: core::VERSION.into(),
            source: scope.clone(),
            input: active.input.clone(),
            dependencies: verified.dependencies,
            final_snapshot: fresh,
            label: options.label,
            output: output.clone(),
        };
        let payload = value(&saved)?;
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| Error::new("emulation_derivation", e.to_string()))?;
        if encoded.len() > 524288 {
            return Err(Error::new(
                "emulation_derivation_limit",
                "Derivation exceeds512KiB; use a smaller concrete memory model",
            ));
        }
        let input_hash = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&saved.input)
                    .map_err(|e| Error::new("emulation_derivation", e.to_string()))?
            )
        );
        let spec = crate::project::AnalysisSpec {
            artifact: scope.artifact.clone(),
            engine: crate::project::ENGINE.into(),
            entry: active.input.entry.clone(),
            dependencies: vec![],
            configuration: json!({"kind":"emulation_derivation","version":core::VERSION,"source":scope,"input_sha256":input_hash,"plan_sha256":current.plan_sha256,
                "output_address":options.address,"output_length":options.length,"label":saved.label}),
        };
        cancel.check()?;
        let key = project.put_analysis(scope.revision, &spec, &payload)?;
        Ok(
            json!({"analysis_key":key,"source":scope,"output":output,"label":saved.label,"reproduced_before_save":true,"project_revision":scope.revision}),
        )
    }
    pub fn replay(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        project: &crate::project::Project,
        options: ReplayOptions,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !(1..=10000).contains(&max_ms)
            || options.key.len() != 64
            || !options.key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::new(
                "emulation_replay",
                "Invalid replay key or request deadline",
            ));
        }
        let record = project.analysis(&options.key)?.ok_or_else(|| {
            Error::new(
                "analysis_missing",
                "Derivation is not attached to this project",
            )
        })?;
        if !record.valid
            || record.spec.artifact != scope.artifact
            || record.spec.configuration["kind"] != "emulation_derivation"
            || record.spec.configuration["version"] != core::VERSION
        {
            return Err(Error::new(
                "emulation_stale",
                "Saved derivation has changed dependencies, engine or artifact",
            ));
        }
        let saved: Saved = serde_json::from_value(record.payload)
            .map_err(|e| Error::new("emulation_derivation", e.to_string()))?;
        if saved.schema_version != 1
            || saved.version != core::VERSION
            || saved.source.project_id != scope.project_id
            || saved.source.artifact != scope.artifact
        {
            return Err(Error::new(
                "emulation_stale",
                "Derivation source identity/version differs from the current project",
            ));
        }
        let active = reproduce(scope, inspection, saved.input, max_ms, cancel)?;
        let snapshot = observable(active.session.snapshot());
        if value(&snapshot)? != value(&saved.final_snapshot)?
            || active.dependencies != saved.dependencies
        {
            return Err(Error::new(
                "emulation_replay_mismatch",
                "Saved machine state, trace or source dependencies did not reproduce",
            ));
        }
        let output = read_output(
            &snapshot.state,
            saved.output.address,
            saved.output.hex.len() / 2,
            cancel,
        )?;
        if output != saved.output {
            return Err(Error::new(
                "emulation_replay_mismatch",
                "Saved derived bytes did not reproduce",
            ));
        }
        let result = json!({"analysis_key":options.key,"reproduced":true,"source":saved.source,"current":scope,"output":output,"steps":snapshot.steps,"plan_sha256":snapshot.plan_sha256,"environment_stubs":active.input.stubs});
        self.active = Some(active);
        Ok(result)
    }
    pub fn execute(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        request: Request,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !(1..=10000).contains(&max_ms) {
            return Err(Error::new(
                "emulation_limit",
                "request deadline must be1..10000ms",
            ));
        }
        cancel.check()?;
        if let Request::Start { input } = request {
            let active = prepare(scope, inspection, *input, cancel)?;
            let result = summary(&active)?;
            self.active = Some(active);
            return Ok(result);
        }
        if matches!(request, Request::Close) {
            self.active = None;
            return Ok(json!({"closed":true}));
        }
        let active = self.active.as_mut().ok_or_else(|| {
            Error::new(
                "emulation_missing",
                "Start an explicit concrete session first",
            )
        })?;
        if active.scope.project_id != scope.project_id
            || active.scope.artifact != scope.artifact
            || active.scope.revision != scope.revision
        {
            return Err(Error::new(
                "emulation_stale",
                "Concrete session belongs to a different project, artifact or revision; restart explicitly",
            ));
        }
        match request {
            Request::Run { count } => {
                let started = Instant::now();
                active.session.run(count, &|| {
                    cancel.check().is_err() || started.elapsed() >= Duration::from_millis(max_ms)
                })?;
                let mut result = summary(active)?;
                result["request_deadline_exhausted"] =
                    json!(started.elapsed() >= Duration::from_millis(max_ms));
                Ok(result)
            }
            Request::Snapshot => value(active.session.snapshot()),
            Request::Restore { snapshot } => {
                active.session.restore(*snapshot)?;
                summary(active)
            }
            Request::Allocate {
                address,
                length,
                writable,
            } => {
                active.session.allocate(address, length, writable)?;
                active.input.initial = active.session.snapshot().state;
                summary(active)
            }
            Request::Inspect { address, length } => {
                if !(1..=4096).contains(&length) {
                    return Err(Error::new(
                        "emulation_read",
                        "memory view must be1..4096 bytes",
                    ));
                }
                let state = active.session.snapshot().state;
                let mut bytes = Vec::with_capacity(length);
                for offset in 0..length {
                    cancel.check()?;
                    let at = address
                        .0
                        .checked_add(offset as u64)
                        .ok_or_else(|| Error::new("memory_fault", "memory view overflows"))?;
                    bytes.push(state.load(at, 8)?.value.0 as u8);
                }
                Ok(
                    json!({"at":address,"length":length,"hex":bytes.iter().map(|b|format!("{b:02x}")).collect::<String>(),"sha256":format!("{:x}",Sha256::digest(&bytes)),"utf8":std::str::from_utf8(&bytes).ok(),"emulated_private_memory":true,"plan_sha256":active.session.snapshot().plan_sha256}),
                )
            }
            Request::Start { .. } | Request::Close => Err(Error::new(
                "emulation_request",
                "Request was not routed to its lifecycle handler",
            )),
        }
    }
}
