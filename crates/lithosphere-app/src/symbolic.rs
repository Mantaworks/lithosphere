//! Shared bounded symbolic investigations and verified durable derivations.
use crate::{
    agent::Scope,
    emulation::{Dependency, Window},
    project::{AnalysisSpec, Project, ENGINE},
    review::Cancellation,
    symbolic_solver::Z3,
    Inspection,
};
use lithosphere_engine::{
    symbolic::{self as core, Question},
    Error, Result,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub question: Question,
    pub windows: Vec<Window>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveOptions {
    pub label: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReproduceOptions {
    pub key: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: String,
    source: Scope,
    input: Input,
    dependencies: Vec<Dependency>,
    original: Value,
    result: Value,
    label: String,
}
#[derive(Default)]
pub struct Service {
    solver_path: Option<PathBuf>,
    active: Option<Saved>,
}
fn value<T: Serialize>(v: T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::new("symbolic_format", e.to_string()))
}
fn same_scope(a: &Scope, b: &Scope) -> bool {
    a.project_id == b.project_id && a.artifact == b.artifact && a.revision == b.revision
}
fn deterministic(mut report: Value) -> Value {
    report["solver_elapsed_us"] = json!(0);
    report
}
fn definitive(report: &Value) -> bool {
    matches!(
        report["outcome"].as_str(),
        Some("witness" | "bounded_proof")
    )
}
impl Service {
    pub fn configured(path: PathBuf) -> Self {
        Self {
            solver_path: Some(path),
            active: None,
        }
    }
    fn solver(&self) -> Z3 {
        self.solver_path
            .as_ref()
            .map_or_else(Z3::default, |p| Z3::configured(p.clone()))
    }
    pub fn capabilities(&self, cancel: &Cancellation) -> Result<Value> {
        self.solver().capabilities(&|| cancel.check().is_err())
    }
    fn analyze(
        &self,
        scope: &Scope,
        inspection: &Inspection,
        input: Input,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Saved> {
        cancel.check()?;
        let start = Instant::now();
        let total = input
            .windows
            .iter()
            .try_fold(0usize, |n, w| n.checked_add(w.byte_count));
        let count = input
            .windows
            .iter()
            .try_fold(0usize, |n, w| n.checked_add(w.instruction_count));
        let encoded =
            serde_json::to_vec(&input).map_err(|e| Error::new("symbolic_input", e.to_string()))?;
        if input.windows.is_empty()
            || input.windows.len() > 16
            || total.is_none_or(|n| n > 65536)
            || count.is_none_or(|n| n > 4096)
            || encoded.len() > 262144
            || input.question.limits.time_ms > max_ms
            || input.windows.iter().any(|w| {
                w.byte_count == 0
                    || w.byte_count > 16384
                    || w.instruction_count == 0
                    || w.instruction_count > 1024
            })
        {
            return Err(Error::new(
                "symbolic_input",
                "1..16 code windows, at most64KiB/4096 instructions,256KiB input, and exploration time within request deadline required",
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
        let original = json!(code
            .iter()
            .map(|i| json!({"at":i.location,"hex":i.bytes,"assembly":i.assembly}))
            .collect::<Vec<_>>());
        let mut solver = self.solver();
        // Re-probe once per investigation/reproduction. A previous request's
        // executable identity is never silently reused after an operator update.
        solver.capabilities(&|| {
            cancel.check().is_err() || start.elapsed() >= Duration::from_millis(max_ms)
        })?;
        let report = core::explore(code, input.question.clone(), &mut solver, &|| {
            cancel.check().is_err() || start.elapsed() >= Duration::from_millis(max_ms)
        })?;
        cancel.check()?;
        Ok(Saved {
            version: core::VERSION.into(),
            source: scope.clone(),
            input,
            dependencies,
            original,
            result: value(report)?,
            label: String::new(),
        })
    }
    pub fn explore(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        input: Input,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        self.active = None;
        let active = self.analyze(scope, inspection, input, max_ms, cancel)?;
        let result = json!({"source":scope,"original":active.original,"dependencies":active.dependencies,"result":active.result,"native_target_execution":false,"host_syscalls":false});
        self.active = Some(active);
        Ok(result)
    }
    pub fn save(
        &mut self,
        scope: &Scope,
        inspection: &Inspection,
        project: &mut Project,
        options: SaveOptions,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if options.label.is_empty() || options.label.len() > 128 || options.label.contains('\0') {
            return Err(Error::new("symbolic_label", "label must be1..128 bytes"));
        }
        let active = self.active.as_ref().ok_or_else(|| {
            Error::new(
                "symbolic_missing",
                "Explore a symbolic question before saving",
            )
        })?;
        if !same_scope(&active.source, scope) {
            return Err(Error::new(
                "symbolic_stale",
                "active question has different project/artifact/revision",
            ));
        }
        if !definitive(&active.result) {
            return Err(Error::new(
                "symbolic_incomplete",
                "only a replayed witness or completed bounded proof can be saved as a verified derivation",
            ));
        }
        let mut fresh = self.analyze(scope, inspection, active.input.clone(), max_ms, cancel)?;
        if deterministic(fresh.result.clone()) != deterministic(active.result.clone())
            || fresh.dependencies != active.dependencies
            || fresh.original != active.original
        {
            return Err(Error::new(
                "symbolic_reproduction_mismatch",
                "symbolic result, solver identity, source bytes or concrete witness did not reproduce before save",
            ));
        }
        fresh.result = deterministic(fresh.result);
        fresh.label = options.label;
        let payload = value(&fresh)?;
        if serde_json::to_vec(&payload)
            .map_err(|e| Error::new("symbolic_format", e.to_string()))?
            .len()
            > 524288
        {
            return Err(Error::new(
                "symbolic_derivation_limit",
                "saved symbolic investigation exceeds512KiB",
            ));
        }
        let spec = AnalysisSpec {
            artifact: scope.artifact.clone(),
            engine: ENGINE.into(),
            entry: fresh.input.question.entry.clone(),
            dependencies: vec![],
            configuration: json!({"kind":"symbolic_investigation","version":core::VERSION,"source":scope,"plan_sha256":fresh.result["plan_sha256"],"solver":fresh.result["solver"],"label":fresh.label}),
        };
        cancel.check()?;
        let key = project.put_analysis(scope.revision, &spec, &payload)?;
        self.active = Some(fresh);
        Ok(
            json!({"analysis_key":key,"reproduced_before_save":true,"source":scope,"project_revision":scope.revision}),
        )
    }
    pub fn reproduce(
        &self,
        scope: &Scope,
        inspection: &Inspection,
        project: &Project,
        options: ReproduceOptions,
        max_ms: u64,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if options.key.len() != 64 || !options.key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new("symbolic_key", "invalid investigation key"));
        }
        let record = project.analysis(&options.key)?.ok_or_else(|| {
            Error::new("analysis_missing", "symbolic investigation is not attached")
        })?;
        if !record.valid
            || record.spec.artifact != scope.artifact
            || record.spec.configuration["kind"] != "symbolic_investigation"
            || record.spec.configuration["version"] != core::VERSION
        {
            return Err(Error::new(
                "symbolic_stale",
                "saved source, engine or artifact changed",
            ));
        }
        let saved: Saved = serde_json::from_value(record.payload)
            .map_err(|e| Error::new("symbolic_format", e.to_string()))?;
        if saved.version != core::VERSION
            || saved.source.project_id != scope.project_id
            || saved.source.artifact != scope.artifact
            || !definitive(&saved.result)
        {
            return Err(Error::new(
                "symbolic_stale",
                "saved investigation identity/version/outcome differs",
            ));
        }
        let fresh = self.analyze(scope, inspection, saved.input, max_ms, cancel)?;
        if deterministic(fresh.result.clone()) != saved.result
            || fresh.dependencies != saved.dependencies
            || fresh.original != saved.original
        {
            return Err(Error::new(
                "symbolic_reproduction_mismatch",
                "solver, native-IR result, bytes, assumptions or concrete replay differs",
            ));
        }
        Ok(
            json!({"analysis_key":options.key,"reproduced":true,"source":saved.source,"current":scope,"original":fresh.original,"dependencies":fresh.dependencies,"result":fresh.result}),
        )
    }
}
