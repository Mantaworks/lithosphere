//! Stateless native SSA dependency operations shared by CLI/agent consumers.
use crate::{agent::FunctionOptions, review::Cancellation, Inspection, Query};
use lithosphere_engine::{
    high::Value,
    slicing::{self, Direction, Graph, Point},
    ssa, Address, Error, Result,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

fn yes() -> bool {
    true
}
fn bits() -> u8 {
    64
}
fn limit() -> usize {
    100
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalysisOptions {
    pub function: FunctionOptions,
    #[serde(default)]
    pub bindings: BTreeMap<lithosphere_engine::ir::Register, Address>,
    #[serde(default = "yes")]
    pub include_control: bool,
    #[serde(default = "bits")]
    pub return_bits: u8,
    #[serde(default)]
    pub limits: slicing::Limits,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogOptions {
    pub analysis: AnalysisOptions,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "limit")]
    pub limit: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SliceOptions {
    pub analysis: AnalysisOptions,
    pub graph_sha256: String,
    pub direction: Direction,
    pub sources: Vec<Point>,
    #[serde(default)]
    pub sinks: Vec<Point>,
}
struct Prepared {
    function: ssa::Function,
    graph: Graph,
    original: Json,
    code_sha256: String,
}
fn prepare(
    inspection: &Inspection,
    options: &AnalysisOptions,
    cancelled: &dyn Fn() -> bool,
) -> Result<Prepared> {
    if !(1..=16384).contains(&options.function.byte_limit)
        || !(1..=1024).contains(&options.function.instruction_limit)
        || !(1..=64).contains(&options.return_bits)
    {
        return Err(Error::new(
            "slice_function",
            "function byte1..16384, instruction1..1024 and return width1..64 limits required",
        ));
    }
    let instructions = inspection.lift(
        Some(options.function.at.clone()),
        None,
        options.function.byte_limit,
        options.function.instruction_limit,
    )?;
    let original = instructions
        .iter()
        .map(|i| json!({"at":i.location,"hex":i.bytes,"assembly":i.assembly}))
        .collect::<Vec<_>>();
    let identity = instructions
        .iter()
        .map(|i| (&i.location, &i.bytes))
        .collect::<Vec<_>>();
    let code_sha256 = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&identity)
                .map_err(|e| Error::new("slice_identity", e.to_string()))?
        )
    );
    let function =
        inspection.analyze_ssa_instructions(&instructions, options.return_bits, cancelled)?;
    let graph = Graph::build(
        &function,
        options.bindings.clone(),
        options.include_control,
        &options.limits,
        cancelled,
    )?;
    Ok(Prepared {
        function,
        graph,
        original: json!(original),
        code_sha256,
    })
}
pub fn catalog(
    inspection: &Inspection,
    options: CatalogOptions,
    max_ms: u64,
    cancel: &Cancellation,
) -> Result<Json> {
    let started = Instant::now();
    let expired = || cancel.check().is_err() || started.elapsed() >= Duration::from_millis(max_ms);
    let prepared = prepare(inspection, &options.analysis, &expired)?;
    if options.limit == 0 || options.limit > 200 {
        return Err(Error::new(
            "page_limit",
            "slice catalog limit must be1..200",
        ));
    }
    let page = crate::page(
        prepared.graph.records.values(),
        &Query {
            offset: options.offset,
            limit: options.limit,
            filter: None,
        },
    )?;
    let mut entries = vec![];
    for node in &prepared.function.nodes {
        let register = match node.value {
            Value::Argument { index } => prepared
                .function
                .parameters
                .iter()
                .find(|p| p.index == index)
                .map(|p| p.register),
            Value::EntryRegister { register } => Some(register),
            _ => None,
        };
        if let Some(register) = register {
            entries.push(
                json!({"point":Point::Value{node:node.id},"register":register,"width":node.width}),
            );
        }
    }
    let returns = prepared
        .function
        .terminators
        .iter()
        .enumerate()
        .filter_map(|(block, t)| {
            matches!(t, ssa::Terminator::Return { .. }).then_some(Point::Return { block })
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"version":slicing::VERSION,"graph_sha256":prepared.graph.sha256,"code_sha256":prepared.code_sha256,
        "entry":prepared.function.entry,"architecture":prepared.function.architecture,"abi":prepared.function.abi,
        "stop":prepared.graph.stop,"bindings":prepared.graph.bindings,"include_control":prepared.graph.include_control,
        "records":page,"entry_inputs":entries,"return_points":returns,"original_instructions":prepared.original,
        "native_execution":false,"request_deadline_exhausted":started.elapsed()>=Duration::from_millis(max_ms)}),
    )
}
pub fn query(
    inspection: &Inspection,
    options: SliceOptions,
    max_ms: u64,
    cancel: &Cancellation,
) -> Result<Json> {
    let started = Instant::now();
    let expired = || cancel.check().is_err() || started.elapsed() >= Duration::from_millis(max_ms);
    let prepared = prepare(inspection, &options.analysis, &expired)?;
    if options.graph_sha256 != prepared.graph.sha256 {
        return Err(Error::new(
            "slice_graph_changed",
            "Inspect this function with the same bindings/control settings before using its dependency point IDs",
        ));
    }
    let result = prepared.graph.query(
        &options.sources,
        &options.sinks,
        options.direction,
        &options.analysis.limits,
        &expired,
    )?;
    Ok(
        json!({"slice":result,"code_sha256":prepared.code_sha256,"entry":prepared.function.entry,
        "original_instructions":prepared.original,"native_execution":false,"request_deadline_exhausted":started.elapsed()>=Duration::from_millis(max_ms)}),
    )
}
