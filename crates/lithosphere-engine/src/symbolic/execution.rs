//! Path-local native IR state, checked fixed private memory, and finite DFS.
//! No native target, host environment, external lifter, or external executor.
use super::{
    terms::{Term, Terms},
    Solve, Solver,
};
use crate::{
    emulation::{self, Stub},
    interpreter::MachineState,
    ir::{
        self, Binary, Control, Expr, Flag, LiftedInstruction, Operation, Register, RegisterSlice,
        Unary,
    },
    Address, Error, Location, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

pub const VERSION: &str = "lithosphere-symbolic-ir-v1";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Limits {
    pub states: usize,
    pub instructions: usize,
    pub terms: usize,
    pub memory_bytes: usize,
    pub state_memory_bytes: usize,
    pub time_ms: u64,
    pub solver_time_ms: u64,
    pub solver_query_ms: u64,
    pub call_depth: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            states: 128,
            instructions: 20000,
            terms: 8192,
            memory_bytes: 65536,
            state_memory_bytes: 4194304,
            time_ms: 2000,
            solver_time_ms: 1000,
            solver_query_ms: 100,
            call_depth: 32,
        }
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        if !(1..=256).contains(&self.states)
            || !(1..=1_000_000).contains(&self.instructions)
            || !(1..=65536).contains(&self.terms)
            || !(1..=65536).contains(&self.memory_bytes)
            || !(4096..=16777216).contains(&self.state_memory_bytes)
            || !(1..=10000).contains(&self.time_ms)
            || !(1..=10000).contains(&self.solver_time_ms)
            || !(1..=10000).contains(&self.solver_query_ms)
            || !(1..=64).contains(&self.call_depth)
        {
            return Err(Error::new("symbolic_limit","invalid finite symbolic state/instruction/term/private-memory/storage/time/solver/depth limits"));
        }
        Ok(())
    }
    fn concrete(&self) -> emulation::Limits {
        emulation::Limits {
            instructions: self.instructions,
            time_ms: self.time_ms,
            memory_bytes: self.memory_bytes,
            call_depth: self.call_depth,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InputLocation {
    Register { register: Register, width: u8 },
    Memory { address: Address, width: u8 },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Input {
    pub name: String,
    pub location: InputLocation,
    pub lower: Address,
    pub upper: Address,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Question {
    pub entry: Location,
    pub target: Location,
    pub initial: MachineState,
    pub inputs: Vec<Input>,
    #[serde(default)]
    pub stubs: Vec<Stub>,
    #[serde(default)]
    pub limits: Limits,
}
#[derive(Clone)]
struct State {
    at: Address,
    registers: BTreeMap<Register, Term>,
    flags: BTreeMap<Flag, Option<Term>>,
    memory: BTreeMap<u64, Term>,
    constraints: Vec<Term>,
    temps: BTreeMap<u16, Term>,
    returns: Vec<Address>,
    steps: usize,
}
impl State {
    fn storage(&self) -> usize {
        512 + self.registers.len() * 64
            + self.flags.len() * 64
            + self.memory.len() * 64
            + self.constraints.len() * 16
            + self.temps.len() * 64
            + self.returns.len() * 16
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub version: String,
    pub plan_sha256: String,
    pub outcome: String,
    pub reason: Option<String>,
    pub target: Location,
    pub states_created: usize,
    pub instructions: usize,
    pub solver_queries: usize,
    pub solver_elapsed_us: u64,
    pub terms: usize,
    pub terminated_paths: usize,
    pub infeasible_paths: usize,
    pub unknown_paths: usize,
    pub unknown_reasons: Vec<Value>,
    pub frontier: Vec<Value>,
    pub witness: Option<Value>,
    pub constraints_smt2: Option<String>,
    pub solver: Value,
    pub assumptions: Value,
    pub slice_pruning: Value,
}
struct Engine<'a> {
    question: &'a Question,
    code: BTreeMap<u64, LiftedInstruction>,
    terms: Terms,
    solver: &'a mut dyn Solver,
    cancelled: &'a dyn Fn() -> bool,
    start: Instant,
    created: usize,
    steps: usize,
    queries: usize,
    solver_us: u64,
    terminated: usize,
    infeasible: usize,
    unknown: usize,
    reasons: Vec<Value>,
    current_at: Address,
}
impl Engine<'_> {
    fn budget(&self) -> Result<()> {
        if (self.cancelled)() {
            return Err(Error::new("cancelled", "symbolic exploration cancelled"));
        }
        if self.start.elapsed() >= Duration::from_millis(self.question.limits.time_ms) {
            return Err(Error::new(
                "symbolic_time_budget",
                "aggregate exploration time exhausted",
            ));
        }
        Ok(())
    }
    fn fork(&mut self) -> Result<()> {
        self.budget()?;
        if self.created >= self.question.limits.states {
            return Err(Error::new(
                "symbolic_state_budget",
                "total path state budget exhausted",
            ));
        }
        self.created += 1;
        Ok(())
    }
    fn solve(&mut self, state: &State) -> Result<Option<BTreeMap<usize, Address>>> {
        self.budget()?;
        let l = &self.question.limits;
        let remaining = l
            .solver_time_ms
            .saturating_sub(self.solver_us.div_ceil(1000));
        let wall = l
            .time_ms
            .saturating_sub(self.start.elapsed().as_millis() as u64);
        let allowance = remaining.min(wall).min(l.solver_query_ms);
        if allowance == 0 {
            return Err(Error::new(
                "symbolic_solver_budget",
                "aggregate solver time exhausted",
            ));
        }
        self.queries += 1;
        let began = Instant::now();
        let result = self
            .solver
            .check(&self.terms, &state.constraints, allowance, self.cancelled);
        self.solver_us = self
            .solver_us
            .saturating_add(began.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        match result? {
            Solve::Sat { values } => Ok(Some(values)),
            Solve::Unsat => {
                self.infeasible += 1;
                Ok(None)
            }
            Solve::Timeout => Err(Error::new(
                "symbolic_solver_timeout",
                "a required solver query timed out",
            )),
            Solve::Cancelled => Err(Error::new("cancelled", "solver cancelled")),
            Solve::Unavailable => Err(Error::new(
                "symbolic_solver_unavailable",
                "no optional operator-selected solver available",
            )),
            Solve::Unknown { reason } => Err(Error::new("symbolic_solver_unknown", reason)),
        }
    }
    fn unknown(&mut self, at: Address, error: Error) {
        self.unknown += 1;
        if self.reasons.len() < 32 {
            self.reasons
                .push(json!({"at":at,"code":error.code,"reason":error.message}));
        }
    }
    fn constant_address(&self, term: Term) -> Result<u64> {
        if self.terms.width(term)? != 64 {
            return Err(Error::new("invalid_ir", "address must be64 bits"));
        }
        self.terms
            .constant_value(term)
            .map(|b| b.value.0)
            .ok_or_else(|| {
                Error::new(
                    "symbolic_address",
                    "symbolic memory/control address requires an explicit bounded address model",
                )
            })
    }
    fn load(&mut self, state: &State, address: u64, width: u8) -> Result<Term> {
        let positions = self
            .question
            .initial
            .memory_positions(address, width, false)?;
        let mut result = None;
        for (region, offset) in positions.into_iter().rev() {
            let at = self.question.initial.memory[region].start.0 + offset as u64;
            let byte = match state.memory.get(&at) {
                Some(t) => *t,
                None => self.terms.constant(
                    8,
                    u64::from(self.question.initial.memory[region].bytes[offset]),
                )?,
            };
            result = Some(match result {
                Some(high) => self.terms.concat(high, byte)?,
                None => byte,
            });
        }
        result.ok_or_else(|| Error::new("invalid_ir", "empty load"))
    }
    fn store(&mut self, state: &mut State, address: u64, width: u8, value: Term) -> Result<()> {
        if self.terms.width(value)? != width {
            return Err(Error::new("invalid_ir", "store value width differs"));
        }
        let positions = self
            .question
            .initial
            .memory_positions(address, width, true)?;
        for (i, (region, offset)) in positions.into_iter().enumerate() {
            let at = self.question.initial.memory[region].start.0 + offset as u64;
            state
                .memory
                .insert(at, self.terms.extract(value, (i * 8) as u8, 8)?);
        }
        Ok(())
    }
    fn expr(&mut self, state: &State, expr: &Expr, depth: usize) -> Result<Term> {
        if depth > 64 {
            return Err(Error::new(
                "invalid_ir",
                "symbolic expression recursion exceeds64",
            ));
        }
        self.budget()?;
        match expr{
            Expr::Constant{bits}=>self.terms.constant(bits.width,bits.value.0),
            Expr::Register{slice}=>{slice.validate()?;let value=*state.registers.get(&slice.register).ok_or_else(||Error::new("undefined_register","no supplied register value"))?;self.terms.extract(value,slice.offset,slice.width)},
            Expr::Flag{flag}=>state.flags.get(flag).copied().flatten().ok_or_else(||Error::new("undefined_flag","missing or architecturally undefined flag")),
            Expr::Temp{id}=>state.temps.get(id).copied().ok_or_else(||Error::new("invalid_ir","missing instruction temporary")),
            Expr::Binary{op,left,right}=>{let a=self.expr(state,left,depth+1)?;let b=self.expr(state,right,depth+1)?;self.terms.binary(*op,a,b)},
            Expr::Unary{op,width,value}=>{let value=self.expr(state,value,depth+1)?;self.terms.unary(*op,*width,value)},
            Expr::Load{address,width}=>{let address=self.expr(state,address,depth+1)?;let address=self.constant_address(address)?;self.load(state,address,*width)},
            _=>Err(Error::new("symbolic_unsupported","this symbolic profile supports scalar integer BV expressions; vector/FP/division context is explicit unknown")),
        }
    }
    fn write_register(
        &mut self,
        state: &mut State,
        slice: RegisterSlice,
        value: Term,
    ) -> Result<()> {
        slice.validate()?;
        if self.terms.width(value)? != slice.width {
            return Err(Error::new("invalid_ir", "register write width differs"));
        }
        let next = if slice.width >= 32 {
            self.terms.unary(Unary::ZeroExtend, 64, value)?
        } else {
            let old = *state.registers.get(&slice.register).ok_or_else(|| {
                Error::new(
                    "undefined_register",
                    "partial write needs preserved register bits",
                )
            })?;
            let mask = self
                .terms
                .constant(64, !(ir::mask(slice.width) << slice.offset))?;
            let old = self.terms.binary(Binary::And, old, mask)?;
            let value = self.terms.unary(Unary::ZeroExtend, 64, value)?;
            let shift = self.terms.constant(64, u64::from(slice.offset))?;
            let value = self.terms.binary(Binary::Shl, value, shift)?;
            self.terms.binary(Binary::Or, old, value)?
        };
        state.registers.insert(slice.register, next);
        Ok(())
    }
    fn operation(&mut self, state: &mut State, op: &Operation) -> Result<()> {
        match op {
            Operation::Bind { id, value } => {
                let value = self.expr(state, value, 0)?;
                if state.temps.insert(*id, value).is_some() {
                    return Err(Error::new("invalid_ir", "duplicate temporary"));
                }
            }
            Operation::WriteRegister { slice, value } => {
                let value = self.expr(state, value, 0)?;
                self.write_register(state, *slice, value)?;
            }
            Operation::WriteFlag { flag, value } => {
                let value = value.as_ref().map(|v| self.expr(state, v, 0)).transpose()?;
                if value.is_some_and(|v| self.terms.width(v).ok() != Some(1)) {
                    return Err(Error::new("invalid_ir", "flag width differs"));
                }
                state.flags.insert(*flag, value);
            }
            Operation::Store {
                address,
                width,
                value,
            } => {
                let address = self.expr(state, address, 0)?;
                let address = self.constant_address(address)?;
                let value = self.expr(state, value, 0)?;
                self.store(state, address, *width, value)?;
            }
            Operation::Fence { .. } => {}
            _ => {
                return Err(Error::new(
                    "symbolic_unsupported",
                    "unsupported symbolic effect or environment boundary; no invented behavior",
                ))
            }
        }
        Ok(())
    }
    fn operations(&mut self, state: State, ops: &[Operation], depth: usize) -> Result<Vec<State>> {
        if depth > 32 || ops.len() > 10000 {
            return Err(Error::new(
                "invalid_ir",
                "symbolic operation nesting/count limit",
            ));
        }
        let mut states = vec![state];
        for op in ops {
            self.budget()?;
            let mut next = vec![];
            for mut state in states {
                let result = (|| -> Result<Vec<State>> {
                    if let Operation::Conditional {
                        condition,
                        then_ops,
                        else_ops,
                    } = op
                    {
                        let condition = self.expr(&state, condition, 0)?;
                        if self.terms.width(condition)? != 1 {
                            return Err(Error::new("invalid_ir", "condition width differs"));
                        }
                        if let Some(value) = self.terms.constant_value(condition) {
                            return self.operations(
                                state,
                                if value.value.0 != 0 {
                                    then_ops
                                } else {
                                    else_ops
                                },
                                depth + 1,
                            );
                        }
                        self.fork()?;
                        let mut no = state.clone();
                        state.constraints.push(condition);
                        let inverse = self.terms.unary(Unary::Not, 1, condition)?;
                        no.constraints.push(inverse);
                        let mut result = vec![];
                        for (s, ops) in [(state, then_ops), (no, else_ops)] {
                            if self.solve(&s)?.is_some() {
                                result.extend(self.operations(s, ops, depth + 1)?);
                            }
                        }
                        Ok(result)
                    } else {
                        self.operation(&mut state, op)?;
                        Ok(vec![state])
                    }
                })();
                match result {
                    Ok(children) => next.extend(children),
                    Err(error) if global_stop(&error) => return Err(error),
                    Err(error) => self.unknown(self.current_operation_address(), error),
                }
            }
            if next.iter().map(State::storage).sum::<usize>()
                > self.question.limits.state_memory_bytes
            {
                return Err(Error::new(
                    "symbolic_storage_budget",
                    "live symbolic state storage exhausted",
                ));
            }
            states = next;
        }
        Ok(states)
    }
    // The caller installs the instruction location before evaluating effects.
    fn current_operation_address(&self) -> Address {
        self.current_at
    }
}

fn global_stop(error: &Error) -> bool {
    error.code == "cancelled"
        || error.code.starts_with("symbolic_")
            && (error.code.ends_with("budget") || error.code.starts_with("symbolic_solver_"))
}

/// Run a finite reachability question. A proof is conditional on the exact supplied
/// fixed-memory/environment model and requires an empty, fully resolved frontier.
pub fn explore(
    code: Vec<LiftedInstruction>,
    question: Question,
    solver: &mut dyn Solver,
    cancelled: &dyn Fn() -> bool,
) -> Result<Report> {
    question.limits.validate()?;
    if question.inputs.len() > 32 || question.entry.space != question.target.space {
        return Err(Error::new(
            "symbolic_input",
            "at most32 symbolic inputs and one code space",
        ));
    }
    let memory: usize = question.initial.memory.iter().map(|m| m.bytes.len()).sum();
    if memory > question.limits.memory_bytes {
        return Err(Error::new(
            "symbolic_limit",
            "initial private memory exceeds budget",
        ));
    }
    // Reuse the accepted concrete plan validation, including code immutability,
    // architecture/register banks, duplicate extents, and bounded named summaries.
    let _validation = emulation::Session::new(
        code.clone(),
        question.entry.clone(),
        question.initial.clone(),
        question.limits.concrete(),
        question.stubs.clone(),
    )?;
    if !code.iter().any(|i| i.location == question.target) {
        return Err(Error::new(
            "symbolic_target",
            "target must identify an original instruction boundary",
        ));
    }
    let encoded = serde_json::to_vec(&(VERSION, &code, &question))
        .map_err(|e| Error::new("symbolic_identity", e.to_string()))?;
    if encoded.len() > 2097152 {
        return Err(Error::new(
            "symbolic_limit",
            "encoded symbolic plan exceeds2MiB",
        ));
    }
    let identity = format!("{:x}", Sha256::digest(&encoded));
    let architecture = code[0].architecture;
    let mut instructions = code
        .iter()
        .cloned()
        .map(|i| (i.location.address.0, i))
        .collect::<BTreeMap<_, _>>();
    for stub in &question.stubs {
        instructions.insert(
            stub.target.0,
            stub.instruction(architecture, &question.entry.space)?,
        );
    }
    let mut engine = Engine {
        question: &question,
        code: instructions,
        terms: Terms::new(question.limits.terms)?,
        solver,
        cancelled,
        start: Instant::now(),
        created: 1,
        steps: 0,
        queries: 0,
        solver_us: 0,
        terminated: 0,
        infeasible: 0,
        unknown: 0,
        reasons: vec![],
        current_at: question.entry.address,
    };
    let mut state = State {
        at: question.entry.address,
        registers: BTreeMap::new(),
        flags: BTreeMap::new(),
        memory: BTreeMap::new(),
        constraints: vec![],
        temps: BTreeMap::new(),
        returns: vec![],
        steps: 0,
    };
    for (r, v) in &question.initial.registers {
        state.registers.insert(*r, engine.terms.constant(64, v.0)?);
    }
    for (f, v) in &question.initial.flags {
        state.flags.insert(
            *f,
            v.map(|v| engine.terms.constant(1, u64::from(v)))
                .transpose()?,
        );
    }
    let mut occupied = BTreeSet::new();
    let mut names = BTreeSet::new();
    let read_slice = register_read_slice(engine.code.values());
    let mut pruned = BTreeMap::new();
    for (index, input) in question.inputs.iter().enumerate() {
        if input.name.is_empty()
            || input.name.len() > 64
            || input.name.contains('\0')
            || !names.insert(&input.name)
        {
            return Err(Error::new(
                "symbolic_input",
                "inputs need bounded unique names",
            ));
        }
        let width = match input.location {
            InputLocation::Register { width, .. } | InputLocation::Memory { width, .. } => width,
        };
        ir::width_valid(width)?;
        if input.lower.0 > input.upper.0 || input.upper.0 & !ir::mask(width) != 0 {
            return Err(Error::new(
                "symbolic_input",
                "input domain outside its unsigned BV width",
            ));
        }
        let unused = matches!(input.location,InputLocation::Register{register,..}if read_slice.as_ref().is_some_and(|used|!used.contains(&register)));
        let value = if unused {
            pruned.insert(index, input.lower);
            engine.terms.constant(width, input.lower.0)?
        } else {
            engine.terms.symbol(index, width)?
        };
        match input.location {
            InputLocation::Register { register, width } => {
                if !occupied.insert(format!("register:{register:?}")) {
                    return Err(Error::new("symbolic_input", "overlapping register inputs"));
                }
                let old = *state.registers.get(&register).ok_or_else(|| {
                    Error::new(
                        "symbolic_input",
                        "symbolic register needs explicit initial preserved bits",
                    )
                })?;
                let value = if width == 64 {
                    value
                } else {
                    let high = engine.terms.extract(old, width, 64 - width)?;
                    engine.terms.concat(high, value)?
                };
                state.registers.insert(register, value);
            }
            InputLocation::Memory { address, width } => {
                let positions = question.initial.memory_positions(address.0, width, false)?;
                for (i, (r, o)) in positions.into_iter().enumerate() {
                    let at = question.initial.memory[r].start.0 + o as u64;
                    if !occupied.insert(format!("memory:{at}"))
                        || code.iter().any(|c| {
                            (c.location.address.0..c.location.address.0 + c.bytes.len() as u64 / 2)
                                .contains(&at)
                        })
                    {
                        return Err(Error::new(
                            "symbolic_input",
                            "overlapping input or symbolic immutable code bytes",
                        ));
                    }
                    state
                        .memory
                        .insert(at, engine.terms.extract(value, (i * 8) as u8, 8)?);
                }
            }
        }
        let low = engine.terms.constant(width, input.lower.0)?;
        let high = engine.terms.constant(width, input.upper.0)?;
        let below = engine.terms.binary(Binary::Ult, value, low)?;
        let above = engine.terms.binary(Binary::Ult, high, value)?;
        let lower = engine.terms.unary(Unary::Not, 1, below)?;
        let upper = engine.terms.unary(Unary::Not, 1, above)?;
        state.constraints.extend([lower, upper]);
    }
    let mut pending = vec![state];
    let mut outcome = "bounded_proof".to_string();
    let mut reason = None;
    let mut witness = None;
    let mut smt = None;
    let result = (|| -> Result<()> {
        while let Some(mut state) = pending.pop() {
            engine.budget()?;
            engine.current_at = state.at;
            if pending.iter().map(State::storage).sum::<usize>() + state.storage()
                > question.limits.state_memory_bytes
            {
                return Err(Error::new(
                    "symbolic_storage_budget",
                    "live state storage exhausted",
                ));
            }
            let Some(mut model) = engine.solve(&state)? else {
                continue;
            };
            model.extend(pruned.iter().map(|(i, v)| (*i, *v)));
            if state.at == question.target.address {
                let concrete = replay(&code, &question, &model, state.steps, &|| {
                    cancelled()
                        || engine.start.elapsed() >= Duration::from_millis(question.limits.time_ms)
                });
                engine.budget()?;
                let concrete = concrete?;
                smt = Some(engine.terms.smt_assertions(&state.constraints)?);
                witness = Some(
                    json!({"values":model,"input_names":question.inputs.iter().map(|i|&i.name).collect::<Vec<_>>(),"concrete_replay":concrete}),
                );
                outcome = "witness".into();
                break;
            }
            if engine.steps >= question.limits.instructions {
                return Err(Error::new(
                    "symbolic_instruction_budget",
                    "aggregate instruction budget exhausted",
                ));
            }
            let Some(instruction) = engine.code.get(&state.at.0).cloned() else {
                engine.unknown(
                    state.at,
                    Error::new(
                        "symbolic_code_escape",
                        "control left the supplied code and summaries",
                    ),
                );
                continue;
            };
            if let Some(reason) = instruction.unsupported {
                engine.unknown(state.at, Error::new("unsupported_semantics", reason));
                continue;
            }
            if matches!(instruction.control, Some(Control::Call { .. }))
                && state.returns.len() >= question.limits.call_depth
            {
                return Err(Error::new("symbolic_depth_budget", "call depth exhausted"));
            }
            engine.steps += 1;
            state.steps += 1;
            state.temps.clear();
            let children = engine.operations(state, &instruction.operations, 0)?;
            for mut child in children {
                let result = (|| -> Result<Vec<State>> {
                    let target = match instruction
                        .control
                        .as_ref()
                        .ok_or_else(|| Error::new("invalid_ir", "instruction lacks control"))?
                    {
                        Control::Next { target } => *target,
                        Control::Branch {
                            condition,
                            taken,
                            fallthrough,
                        } => {
                            let c = engine.expr(&child, condition, 0)?;
                            if engine.terms.width(c)? != 1 {
                                return Err(Error::new(
                                    "invalid_ir",
                                    "branch condition width differs",
                                ));
                            }
                            if let Some(value) = engine.terms.constant_value(c) {
                                if value.value.0 != 0 {
                                    *taken
                                } else {
                                    *fallthrough
                                }
                            } else {
                                engine.fork()?;
                                let mut no = child.clone();
                                no.at = *fallthrough;
                                let inverse = engine.terms.unary(Unary::Not, 1, c)?;
                                no.constraints.push(inverse);
                                child.at = *taken;
                                child.constraints.push(c);
                                return Ok(vec![no, child]);
                            }
                        }
                        Control::Jump { target }
                        | Control::Call { target, .. }
                        | Control::Return { target } => {
                            let target = engine.expr(&child, target, 0)?;
                            Address(engine.constant_address(target)?)
                        }
                    };
                    if !crate::interpreter::canonical(target.0) {
                        return Err(Error::new("control_fault", "noncanonical control target"));
                    }
                    match instruction.control.as_ref() {
                        Some(Control::Call { return_to, .. }) => child.returns.push(*return_to),
                        Some(Control::Return { .. }) => {
                            if let Some(expected) = child.returns.pop() {
                                if expected != target {
                                    return Err(Error::new(
                                        "symbolic_return",
                                        "return differs from call continuation",
                                    ));
                                }
                            } else {
                                engine.terminated += 1;
                                return Ok(vec![]);
                            }
                        }
                        _ => {}
                    }
                    child.at = target;
                    Ok(vec![child])
                })();
                match result {
                    Ok(children) => pending.extend(children),
                    Err(error) if global_stop(&error) => return Err(error),
                    Err(error) => engine.unknown(instruction.location.address, error),
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        outcome = if error.code == "cancelled" {
            "cancelled"
        } else if error.code.ends_with("budget") || error.code == "symbolic_solver_timeout" {
            "exhausted"
        } else {
            "unknown"
        }
        .into();
        reason = Some(format!("{}: {}", error.code, error.message));
    } else if witness.is_none() && engine.unknown > 0 {
        outcome = "unknown".into();
        reason = Some("one or more paths have unresolved effects; no negative conclusion".into());
    }
    let frontier=pending.iter().take(16).map(|s|json!({"at":s.at,"steps":s.steps,"constraints":s.constraints,"registers":s.registers,"memory_overrides":s.memory.len(),"call_depth":s.returns.len()})).collect();
    Ok(Report {
        version: VERSION.into(),
        plan_sha256: identity,
        outcome,
        reason,
        target: question.target.clone(),
        states_created: engine.created,
        instructions: engine.steps,
        solver_queries: engine.queries,
        solver_elapsed_us: engine.solver_us,
        terms: engine.terms.node_count(),
        terminated_paths: engine.terminated,
        infeasible_paths: engine.infeasible,
        unknown_paths: engine.unknown,
        unknown_reasons: engine.reasons,
        frontier,
        witness,
        constraints_smt2: smt,
        solver: engine.solver.identity(),
        assumptions: json!({"inputs":question.inputs,"initial":question.initial,"environment_stubs":question.stubs,"private_memory_only":true,"immutable_code":true,"unmodeled_environment":"unknown","proof_scope":"exact supplied native-IR code, fixed private memory, input domains and explicit summaries; no whole-program or host safety claim","limits":question.limits}),
        slice_pruning: json!({"applied":!pruned.is_empty(),"removed_symbol_indices":pruned.keys().collect::<Vec<_>>(),"representatives":pruned,"mechanism":"conservative native-IR register read slice across every supplied instruction and summary, including memory addresses, partial-register preservation and control","reason":"only inputs with no possible read in this complete supported window may be replaced by their domain lower bound; unsupported effects disable pruning"}),
    })
}

fn register_read_slice<'a>(
    code: impl Iterator<Item = &'a LiftedInstruction>,
) -> Option<BTreeSet<Register>> {
    fn expr(e: &Expr, used: &mut BTreeSet<Register>) -> Option<()> {
        match e {
            Expr::Register { slice } => {
                used.insert(slice.register);
            }
            Expr::Binary { left, right, .. } => {
                expr(left, used)?;
                expr(right, used)?;
            }
            Expr::Unary { value, .. } | Expr::Load { address: value, .. } => expr(value, used)?,
            Expr::Constant { .. } | Expr::Flag { .. } | Expr::Temp { .. } => {}
            _ => return None,
        }
        Some(())
    }
    fn ops(operations: &[Operation], used: &mut BTreeSet<Register>, depth: usize) -> Option<()> {
        if depth > 32 {
            return None;
        }
        for op in operations {
            match op {
                Operation::Bind { value, .. } => expr(value, used)?,
                Operation::WriteRegister { slice, value } => {
                    if slice.width < 32 {
                        used.insert(slice.register);
                    }
                    expr(value, used)?;
                }
                Operation::WriteFlag { value, .. } => {
                    if let Some(value) = value {
                        expr(value, used)?;
                    }
                }
                Operation::Store { address, value, .. } => {
                    expr(address, used)?;
                    expr(value, used)?;
                }
                Operation::Conditional {
                    condition,
                    then_ops,
                    else_ops,
                } => {
                    expr(condition, used)?;
                    ops(then_ops, used, depth + 1)?;
                    ops(else_ops, used, depth + 1)?;
                }
                Operation::Fence { .. } => {}
                _ => return None,
            }
        }
        Some(())
    }
    let mut used = BTreeSet::new();
    for instruction in code {
        if instruction.unsupported.is_some() {
            return None;
        }
        ops(&instruction.operations, &mut used, 0)?;
        match instruction.control.as_ref()? {
            Control::Next { .. } => {}
            Control::Branch { condition, .. } => expr(condition, &mut used)?,
            Control::Jump { target }
            | Control::Call { target, .. }
            | Control::Return { target } => expr(target, &mut used)?,
        }
    }
    Some(used)
}

fn replay(
    code: &[LiftedInstruction],
    q: &Question,
    model: &BTreeMap<usize, Address>,
    steps: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    let mut state = q.initial.clone();
    for (index, input) in q.inputs.iter().enumerate() {
        let value = *model
            .get(&index)
            .ok_or_else(|| Error::new("symbolic_replay", "model omitted an input"))?;
        if value < input.lower || value > input.upper {
            return Err(Error::new(
                "symbolic_replay",
                "witness violates input domain",
            ));
        }
        match input.location {
            InputLocation::Register { register, width } => {
                let old = state
                    .registers
                    .get_mut(&register)
                    .ok_or_else(|| Error::new("symbolic_replay", "missing register"))?;
                old.0 = (old.0 & !ir::mask(width)) | value.0;
            }
            InputLocation::Memory { address, width } => {
                let positions = state.memory_positions(address.0, width, false)?;
                for (i, (r, o)) in positions.into_iter().enumerate() {
                    state.memory[r].bytes[o] = (value.0 >> (i * 8)) as u8;
                }
            }
        }
    }
    let mut session = emulation::Session::new(
        code.to_vec(),
        q.entry.clone(),
        state.clone(),
        q.limits.concrete(),
        q.stubs.clone(),
    )?;
    let began = Instant::now();
    let mut snapshot = session.snapshot();
    for _ in 0..steps {
        if cancelled() || began.elapsed() >= Duration::from_millis(q.limits.time_ms) {
            return Err(Error::new(
                "symbolic_replay",
                "concrete witness replay cancelled or timed out",
            ));
        }
        snapshot = session.run(1, cancelled)?;
        if !matches!(
            snapshot.stop,
            emulation::Stop::Paused | emulation::Stop::Ready
        ) {
            return Err(Error::new(
                "symbolic_replay",
                format!(
                    "concrete witness stopped before target: {:?}",
                    snapshot.stop
                ),
            ));
        }
    }
    if snapshot.at != q.target {
        return Err(Error::new(
            "symbolic_replay",
            "concrete replay did not reach the queried original instruction",
        ));
    }
    Ok(
        json!({"reached":snapshot.at,"before_target_instruction":true,"steps":snapshot.steps,"initial":state,"registers":snapshot.state.registers,"flags":snapshot.state.flags,"memory":snapshot.state.memory,"trace":snapshot.trace,"omitted_trace":snapshot.omitted_trace,"native_target_execution":false}),
    )
}
