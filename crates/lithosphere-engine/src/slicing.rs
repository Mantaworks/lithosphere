//! Bounded conservative value/control/memory dependencies over native SSA.
//! Alias refinements are conditional on the explicitly reported entry bindings.
use crate::{
    high::{Source, Value},
    interpreter::{evaluate, MachineState},
    ir::{Bits, Expr, Register},
    memory, ssa, Address, Error, Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

pub const VERSION: &str = "lithosphere-native-slices-v1";
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Point {
    Value { node: usize },
    Memory { version: usize },
    Read { node: usize, version: usize },
    Control { block: usize },
    Return { block: usize },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Backward,
    Forward,
    Between,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub nodes: usize,
    pub edges: usize,
    pub time_ms: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            nodes: 4096,
            edges: 32768,
            time_ms: 1000,
        }
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        if !(1..=32768).contains(&self.nodes)
            || !(1..=131072).contains(&self.edges)
            || !(1..=10000).contains(&self.time_ms)
        {
            return Err(Error::new(
                "slice_limit",
                "nodes1..32768, edges1..131072 and time1..10000ms required",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Alias {
    Disjoint,
    CoversRead,
    MayOverlap,
}
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub point: Point,
    pub inputs: Vec<Point>,
    pub sources: Vec<Source>,
    pub alias: Option<Alias>,
    pub opaque: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    Complete,
    NodeBudget,
    EdgeBudget,
    TimeBudget,
    Cancelled,
    OpaqueBoundary,
}
pub struct Graph {
    pub version: &'static str,
    pub sha256: String,
    pub records: BTreeMap<Point, Record>,
    pub stop: Stop,
    pub bindings: BTreeMap<Register, Address>,
    pub include_control: bool,
}
#[derive(Debug, Serialize)]
pub struct Slice {
    pub version: &'static str,
    pub graph_sha256: String,
    pub direction: Direction,
    pub complete: bool,
    pub stop: Stop,
    pub records: Vec<Record>,
    pub frontier: Vec<Point>,
    pub may_depend: Option<bool>,
    pub bindings: BTreeMap<Register, Address>,
    pub assumptions: Vec<&'static str>,
}
fn v(node: usize) -> Point {
    Point::Value { node }
}
fn m(version: usize) -> Point {
    Point::Memory { version }
}
struct Builder<'a> {
    function: &'a ssa::Function,
    bindings: &'a BTreeMap<Register, Address>,
    control: bool,
    constants: BTreeMap<usize, Option<Bits>>,
}
impl Builder<'_> {
    fn constant(&mut self, id: usize, depth: usize) -> Option<Bits> {
        if depth > 64 {
            return None;
        }
        if let Some(value) = self.constants.get(&id) {
            return *value;
        }
        // A provisional unknown breaks loop-phi cycles rather than guessing a value.
        self.constants.insert(id, None);
        let node = self.function.nodes.get(id)?;
        let value = match &node.value {
            Value::Constant { value } => Bits::new(node.width, value.0).ok(),
            Value::EntryRegister { register } => self
                .bindings
                .get(register)
                .and_then(|n| Bits::new(node.width, n.0).ok()),
            Value::Argument { index } => self
                .function
                .parameters
                .iter()
                .find(|p| p.index == *index)
                .and_then(|p| self.bindings.get(&p.register))
                .and_then(|n| Bits::new(node.width, n.0).ok()),
            Value::Binary { op, left, right } => {
                let left = self.constant(*left, depth + 1)?;
                let right = self.constant(*right, depth + 1)?;
                evaluate(
                    &Expr::binary(
                        *op,
                        Expr::constant(left.width, left.value.0),
                        Expr::constant(right.width, right.value.0),
                    ),
                    &MachineState::default(),
                    &BTreeMap::new(),
                )
                .ok()
            }
            Value::Unary { op, input } => {
                let input = self.constant(*input, depth + 1)?;
                evaluate(
                    &Expr::unary(*op, node.width, Expr::constant(input.width, input.value.0)),
                    &MachineState::default(),
                    &BTreeMap::new(),
                )
                .ok()
            }
            Value::Phi { inputs, .. } => {
                let values = inputs
                    .iter()
                    .map(|p| self.constant(p.value, depth + 1))
                    .collect::<Option<Vec<_>>>()?;
                values
                    .first()
                    .copied()
                    .filter(|first| values.iter().all(|v| v == first))
            }
            _ => None,
        };
        self.constants.insert(id, value);
        value
    }
    fn alias(&mut self, load: usize, store_address: usize, store_width: u8) -> Alias {
        let Some(node) = self.function.nodes.get(load) else {
            return Alias::MayOverlap;
        };
        let Value::Load { address, .. } = node.value else {
            return Alias::MayOverlap;
        };
        let width = node.width;
        let Some(read) = self.constant(address, 0).map(|v| v.value.0) else {
            return Alias::MayOverlap;
        };
        let Some(write) = self.constant(store_address, 0).map(|v| v.value.0) else {
            return Alias::MayOverlap;
        };
        let Some(read_end) = read.checked_add(u64::from(width) / 8) else {
            return Alias::MayOverlap;
        };
        let Some(write_end) = write.checked_add(u64::from(store_width) / 8) else {
            return Alias::MayOverlap;
        };
        if read_end <= write || write_end <= read {
            Alias::Disjoint
        } else if write <= read && write_end >= read_end {
            Alias::CoversRead
        } else {
            Alias::MayOverlap
        }
    }
    fn record(&mut self, point: Point) -> Result<Record> {
        let mut inputs = vec![];
        let mut sources = vec![];
        let mut alias = None;
        let mut opaque = false;
        match point {
            Point::Value { node: id } => {
                let node = self
                    .function
                    .nodes
                    .get(id)
                    .ok_or_else(|| Error::new("slice_point", "Missing SSA value"))?;
                inputs.extend(node.value.inputs().into_iter().map(v));
                sources = node.sources.clone();
                match &node.value {
                    Value::Load { version, .. } => inputs.push(Point::Read {
                        node: id,
                        version: *version,
                    }),
                    Value::SystemRegister { version, .. }
                    | Value::AtomicOld { version }
                    | Value::ContextRead { version, .. }
                    | Value::Float { version, .. }
                    | Value::FloatIntrinsic { version, .. }
                    | Value::Divide { version, .. }
                    | Value::CallRegister { version, .. } => {
                        if self.function.memory.is_some() {
                            inputs.push(m(*version));
                        } else {
                            opaque = true;
                        }
                    }
                    Value::Unknown { .. } => opaque = true,
                    _ => {}
                }
                if self.control {
                    if let Some(block) = self.function.value_blocks.get(id).copied().flatten() {
                        inputs.push(Point::Control { block });
                    }
                }
            }
            Point::Memory { version } | Point::Read { version, .. } => {
                let graph = self
                    .function
                    .memory
                    .as_ref()
                    .ok_or_else(|| Error::new("slice_point", "Function has no memory SSA"))?;
                let effect = &graph
                    .versions
                    .get(version)
                    .ok_or_else(|| Error::new("slice_point", "Missing memory version"))?
                    .effect;
                let previous = |previous| match point {
                    Point::Read { node, .. } => Point::Read {
                        node,
                        version: previous,
                    },
                    _ => m(previous),
                };
                match effect {
                    memory::Kind::Entry => {}
                    memory::Kind::Phi { inputs: incoming } => {
                        inputs.extend(incoming.iter().map(|p| previous(p.version)))
                    }
                    memory::Kind::Store {
                        previous: before,
                        address,
                        width,
                        value,
                        source,
                    } => {
                        sources.push(source.clone());
                        if let Point::Read { node, .. } = point {
                            let relation = self.alias(node, *address, *width);
                            alias = Some(relation);
                            if relation != Alias::Disjoint {
                                inputs.extend([v(*address), v(*value)]);
                            }
                            if relation != Alias::CoversRead {
                                inputs.push(previous(*before));
                            }
                        } else {
                            inputs.extend([m(*before), v(*address), v(*value)]);
                        }
                    }
                    memory::Kind::Call {
                        previous: before,
                        target,
                        registers,
                        source,
                        ..
                    } => {
                        inputs.push(previous(*before));
                        inputs.push(v(*target));
                        inputs.extend(registers.values().map(|id| v(*id)));
                        sources.push(source.clone());
                        opaque = true;
                    }
                    memory::Kind::Context {
                        previous: before,
                        write,
                        source,
                    } => {
                        inputs.push(previous(*before));
                        inputs.extend(write.inputs().into_iter().map(v));
                        sources.push(source.clone());
                        if matches!(
                            write,
                            memory::ContextWrite::Syscall { .. }
                                | memory::ContextWrite::Trap { .. }
                        ) {
                            opaque = true;
                        }
                    }
                }
                if self.control {
                    if let Some(block) = graph.versions[version].block {
                        inputs.push(Point::Control { block });
                    }
                }
            }
            Point::Control { block } => {
                let current = self
                    .function
                    .graph
                    .blocks
                    .get(block)
                    .ok_or_else(|| Error::new("slice_point", "Missing block"))?;
                for predecessor in &current.predecessors {
                    inputs.push(Point::Control {
                        block: *predecessor,
                    });
                    match self.function.terminators.get(*predecessor) {
                        Some(ssa::Terminator::Branch { condition, .. }) => {
                            inputs.push(v(*condition))
                        }
                        Some(ssa::Terminator::Dispatch { value, .. }) => inputs.push(v(*value)),
                        _ => {}
                    }
                }
            }
            Point::Return { block } => {
                match self.function.terminators.get(block) {
                    Some(ssa::Terminator::Return { value }) => inputs.push(v(*value)),
                    _ => return Err(Error::new("slice_point", "Block has no scalar return")),
                }
                if self.control {
                    inputs.push(Point::Control { block });
                }
            }
        }
        inputs.sort();
        inputs.dedup();
        Ok(Record {
            point,
            inputs,
            sources,
            alias,
            opaque,
        })
    }
}

impl Graph {
    pub fn build(
        function: &ssa::Function,
        bindings: BTreeMap<Register, Address>,
        include_control: bool,
        limits: &Limits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        limits.validate()?;
        if bindings
            .keys()
            .any(|r| !function.architecture.registers().contains(r))
        {
            return Err(Error::new(
                "slice_bindings",
                "Entry binding uses a different physical register bank",
            ));
        }
        let started = Instant::now();
        let mut records = BTreeMap::new();
        let mut pending = VecDeque::new();
        pending.extend((0..function.nodes.len()).map(v));
        if let Some(memory) = &function.memory {
            pending.extend((0..memory.versions.len()).map(m));
        }
        pending.extend(
            function
                .terminators
                .iter()
                .enumerate()
                .filter_map(|(block, t)| {
                    matches!(t, ssa::Terminator::Return { .. }).then_some(Point::Return { block })
                }),
        );
        if include_control {
            pending.extend((0..function.graph.blocks.len()).map(|block| Point::Control { block }));
        }
        let mut builder = Builder {
            function,
            bindings: &bindings,
            control: include_control,
            constants: BTreeMap::new(),
        };
        let mut edges = 0usize;
        let mut stop = Stop::Complete;
        while let Some(point) = pending.pop_front() {
            if records.contains_key(&point) {
                continue;
            }
            if cancelled() {
                stop = Stop::Cancelled;
                break;
            }
            if started.elapsed().as_millis() >= u128::from(limits.time_ms) {
                stop = Stop::TimeBudget;
                break;
            }
            if records.len() >= limits.nodes {
                stop = Stop::NodeBudget;
                break;
            }
            let record = builder.record(point)?;
            if edges + record.inputs.len() > limits.edges {
                stop = Stop::EdgeBudget;
                break;
            }
            edges += record.inputs.len();
            pending.extend(record.inputs.iter().copied());
            records.insert(point, record);
        }
        let ordered = records.values().collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&(
            VERSION,
            function.architecture,
            &function.entry,
            &function.nodes,
            &function.memory,
            &function.graph.blocks,
            &function.value_blocks,
            &function.terminators,
            &bindings,
            include_control,
            &ordered,
        ))
        .map_err(|e| Error::new("slice_identity", e.to_string()))?;
        let sha256 = format!("{:x}", Sha256::digest(bytes));
        Ok(Self {
            version: VERSION,
            sha256,
            records,
            stop,
            bindings,
            include_control,
        })
    }
    pub fn query(
        &self,
        sources: &[Point],
        sinks: &[Point],
        direction: Direction,
        limits: &Limits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Slice> {
        limits.validate()?;
        if sources.is_empty()
            || sources.len() > 64
            || sinks.len() > 64
            || (direction == Direction::Between && sinks.is_empty())
        {
            return Err(Error::new(
                "slice_seeds",
                "Supply1..64 source points and1..64 sinks for a between query",
            ));
        }
        if self.stop == Stop::Complete
            && sources
                .iter()
                .chain(sinks)
                .any(|p| !self.records.contains_key(p))
        {
            return Err(Error::new(
                "slice_point",
                "Selected point is outside this graph identity",
            ));
        }
        let started = Instant::now();
        let mut reverse: BTreeMap<Point, Vec<Point>> = BTreeMap::new();
        for record in self.records.values() {
            for input in &record.inputs {
                reverse.entry(*input).or_default().push(record.point);
            }
        }
        let mut visited = 0usize;
        let mut edges = 0usize;
        let mut reason = self.stop.clone();
        let mut frontier = BTreeSet::new();
        let mut walk = |seeds: &[Point], forward: bool| -> BTreeSet<Point> {
            let mut found = BTreeSet::new();
            let mut pending: VecDeque<_> = seeds.iter().copied().collect();
            while let Some(point) = pending.pop_front() {
                if found.contains(&point) {
                    continue;
                }
                if cancelled() {
                    reason = Stop::Cancelled;
                    frontier.insert(point);
                    break;
                }
                if started.elapsed().as_millis() >= u128::from(limits.time_ms) {
                    reason = Stop::TimeBudget;
                    frontier.insert(point);
                    break;
                }
                if visited >= limits.nodes {
                    reason = Stop::NodeBudget;
                    frontier.insert(point);
                    break;
                }
                let Some(record) = self.records.get(&point) else {
                    frontier.insert(point);
                    continue;
                };
                visited += 1;
                found.insert(point);
                let inputs = if forward {
                    reverse.get(&point).map(Vec::as_slice).unwrap_or(&[])
                } else {
                    &record.inputs
                };
                if edges + inputs.len() > limits.edges {
                    reason = Stop::EdgeBudget;
                    frontier.insert(point);
                    break;
                }
                edges += inputs.len();
                pending.extend(inputs.iter().copied());
            }
            frontier.extend(pending);
            found
        };
        let mut may_depend = None;
        let selected = match direction {
            Direction::Backward => walk(sources, false),
            Direction::Forward => walk(sources, true),
            Direction::Between => {
                let forward = walk(sources, true);
                let backward = walk(sinks, false);
                let path = sinks.iter().any(|p| forward.contains(p));
                let opaque = backward.iter().any(|p| self.records[p].opaque);
                if path {
                    may_depend = Some(true);
                } else if reason == Stop::Complete && frontier.is_empty() && !opaque {
                    may_depend = Some(false);
                }
                if opaque && reason == Stop::Complete {
                    reason = Stop::OpaqueBoundary;
                }
                forward.intersection(&backward).copied().collect()
            }
        };
        let opaque = selected.iter().any(|p| self.records[p].opaque);
        if opaque && reason == Stop::Complete {
            reason = Stop::OpaqueBoundary;
        }
        let complete = reason == Stop::Complete && frontier.is_empty();
        Ok(Slice{version:VERSION,graph_sha256:self.sha256.clone(),direction,complete,stop:reason,
            records:selected.iter().filter_map(|p|self.records.get(p).cloned()).collect(),frontier:frontier.into_iter().take(64).collect(),may_depend,
            bindings:self.bindings.clone(),assumptions:vec!["Dependencies are conservative within this represented native function, not proof that a path executes or is safe.",
                "Memory is one flat logical space. Explicit entry bindings condition all alias refinements; unresolved addresses may overlap.",
                "Context effects use conservative ordered state. Unknown values/calls remain opaque boundaries.",
                if self.include_control{"Reaching control predecessors and branch conditions are included conservatively."}else{"Data dependencies only; control reachability is excluded."}]})
    }
}
