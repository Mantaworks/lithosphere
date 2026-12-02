//! Dominance-frontier phi placement and dominator-tree renaming for scalar machine storage.
use crate::{
    cfg,
    high::{Builder, Node, Parameter, PhiInput, Source, Value, Values},
    ir::*,
    Error, Location, Result,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Storage {
    Register(Register),
    Flag(Flag),
}
impl Storage {
    fn width(self) -> u8 {
        match self {
            Self::Register(_) => 64,
            Self::Flag(_) => 1,
        }
    }
}
pub(crate) const REGISTERS: [Register; 16] = [
    Register::Rax,
    Register::Rcx,
    Register::Rdx,
    Register::Rbx,
    Register::Rsp,
    Register::Rbp,
    Register::Rsi,
    Register::Rdi,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];
const FLAGS: [Flag; 6] = [Flag::Cf, Flag::Pf, Flag::Af, Flag::Zf, Flag::Sf, Flag::Of];
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DispatchTarget {
    pub address: crate::Address,
    pub block: usize,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Terminator {
    TailTransfer {
        state: ReturnState,
        targets: Vec<crate::Location>,
    },
    Dispatch {
        value: usize,
        targets: Vec<DispatchTarget>,
    },
    Goto {
        target: usize,
    },
    Branch {
        condition: usize,
        taken: usize,
        fallthrough: usize,
    },
    Return {
        value: usize,
    },
}
impl Terminator {
    fn inputs(&self) -> Vec<usize> {
        match self {
            Self::TailTransfer { state, .. } => state.inputs(),
            Self::Dispatch { value, .. } => vec![*value],
            Self::Branch { condition, .. } => vec![*condition],
            Self::Return { value } => vec![*value],
            _ => vec![],
        }
    }
    fn remap(&self, map: &BTreeMap<usize, usize>) -> Self {
        match self {
            Self::TailTransfer { state, targets } => Self::TailTransfer {
                state: state.remap(map),
                targets: targets.clone(),
            },
            Self::Dispatch { value, targets } => Self::Dispatch {
                value: map[value],
                targets: targets.clone(),
            },
            Self::Branch {
                condition,
                taken,
                fallthrough,
            } => Self::Branch {
                condition: map[condition],
                taken: *taken,
                fallthrough: *fallthrough,
            },
            Self::Return { value } => Self::Return { value: map[value] },
            x => x.clone(),
        }
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct ReturnState {
    pub target: usize,
    pub registers: BTreeMap<Register, usize>,
}
impl ReturnState {
    fn inputs(&self) -> Vec<usize> {
        std::iter::once(self.target)
            .chain(self.registers.values().copied())
            .collect()
    }
    fn remap(&self, map: &BTreeMap<usize, usize>) -> Self {
        Self {
            target: map[&self.target],
            registers: self.registers.iter().map(|(&r, id)| (r, map[id])).collect(),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Function {
    #[serde(skip_serializing_if = "crate::architecture::Architecture::is_x86")]
    pub architecture: crate::architecture::Architecture,
    pub instruction_locations: Vec<Location>,
    pub calls: bool,
    pub stack_frame: Option<crate::stack::Frame>,
    pub machine_state: bool,
    pub return_states: Vec<Option<ReturnState>>,
    pub memory: Option<crate::memory::Graph>,
    pub effects: Vec<Vec<crate::memory::Effect>>,
    pub structure: Vec<crate::structure::Statement>,
    pub abi: &'static str,
    pub entry: Location,
    pub return_width: u8,
    pub parameters: Vec<Parameter>,
    pub graph: cfg::Graph,
    pub nodes: Vec<Node>,
    pub value_blocks: Vec<Option<usize>>,
    pub bodies: Vec<Vec<usize>>,
    pub terminators: Vec<Terminator>,
    pub c_source: String,
    pub pseudocode: String,
}
fn definitions(ops: &[Operation], written: &mut BTreeSet<Storage>) {
    for op in ops {
        match op {
            Operation::Syscall { .. } => {
                written.extend(REGISTERS.into_iter().map(Storage::Register));
                written.extend(FLAGS.into_iter().map(Storage::Flag));
            }
            Operation::WriteRegister { slice, .. } => {
                written.insert(Storage::Register(slice.register));
            }
            Operation::WriteFlag { flag, .. } => {
                written.insert(Storage::Flag(*flag));
            }
            Operation::Conditional {
                then_ops, else_ops, ..
            } => {
                definitions(then_ops, written);
                definitions(else_ops, written);
            }
            _ => {}
        }
    }
}
struct Renamer<'a> {
    architecture: crate::architecture::Architecture,
    allow_calls: bool,
    return_states: Vec<Option<ReturnState>>,
    effects: Vec<Vec<crate::memory::Effect>>,
    graph: &'a cfg::Graph,
    instructions: &'a [LiftedInstruction],
    builder: Builder,
    written: Vec<BTreeSet<Storage>>,
    phis: BTreeMap<(usize, Storage), usize>,
    stacks: BTreeMap<Storage, Vec<usize>>,
    bodies: Vec<Vec<usize>>,
    terminators: Vec<Option<Terminator>>,
    origins: Vec<Option<usize>>,
    return_width: u8,
}
impl Renamer<'_> {
    fn values(&self) -> Values {
        Values {
            memory: None,
            registers: self
                .architecture
                .registers()
                .iter()
                .copied()
                .map(|r| (r, *self.stacks[&Storage::Register(r)].last().unwrap()))
                .collect(),
            flags: FLAGS
                .into_iter()
                .map(|f| (f, *self.stacks[&Storage::Flag(f)].last().unwrap()))
                .collect(),
            temps: BTreeMap::new(),
        }
    }
    fn block(&mut self, id: usize, children: &[Vec<usize>]) -> Result<()> {
        let phis: Vec<_> = self
            .phis
            .iter()
            .filter_map(|(&(block, var), &value)| (block == id).then_some((var, value)))
            .collect();
        let mut pushed = vec![];
        for (var, value) in phis {
            self.stacks.get_mut(&var).unwrap().push(value);
            pushed.push(var);
        }
        let mut values = self.values();
        if let Some(memory) = &mut self.builder.memory {
            memory.events.clear();
            memory.block = Some(id);
            values.memory = Some(memory.graph.block_inputs[id]);
        }
        self.builder.interned.clear();
        let before = self.builder.nodes.len();
        let block = &self.graph.blocks[id];
        for &n in &block.instructions {
            let instruction = &self.instructions[n];
            self.builder.source = Some(Source {
                location: instruction.location.clone(),
                operation: 0,
            });
            values.temps.clear();
            if matches!(instruction.control, Some(Control::Return { .. })) {
                if !self.architecture.is_return(&instruction.bytes) {
                    return Err(Error::new(
                        "unsupported_decompilation",
                        "only ordinary near-return ABI boundaries are supported",
                    ));
                }
                if !self.builder.allow_stack {
                    continue;
                }
            }
            self.builder
                .operations(&instruction.operations, &mut values, 0)?;
            if let Some(Control::Call { target, return_to }) = &instruction.control {
                if !self.allow_calls {
                    return Err(Error::new(
                        "unsupported_decompilation",
                        "call requires program reconstruction",
                    ));
                }
                let target = self.builder.expr(target, &values, 0)?;
                let source = self
                    .builder
                    .source
                    .clone()
                    .ok_or_else(|| Error::new("invalid_ssa", "call has no origin"))?;
                let memory = self
                    .builder
                    .memory
                    .as_mut()
                    .ok_or_else(|| Error::new("invalid_ssa", "call needs memory"))?;
                let version = memory.call(
                    values.memory.unwrap(),
                    target,
                    *return_to,
                    values.registers.clone(),
                    source,
                )?;
                values.memory = Some(version);
                for &register in self.architecture.registers() {
                    let id = self
                        .builder
                        .intern(64, Value::CallRegister { version, register })?;
                    values.registers.insert(register, id);
                }
                for flag in FLAGS {
                    let id = self.builder.intern(
                        1,
                        Value::Unknown {
                            reason: format!("call-crossing {flag:?}"),
                        },
                    )?;
                    values.flags.insert(flag, id);
                }
            }
        }
        let last = &self.instructions[*block.instructions.last().unwrap()];
        let by_address: BTreeMap<_, _> = self
            .graph
            .blocks
            .iter()
            .map(|b| (b.start.address.0, b.id))
            .collect();
        let term = match last.control.as_ref().unwrap() {
            Control::Jump { .. } | Control::Call { .. }
                if self
                    .graph
                    .tail_transfers
                    .iter()
                    .any(|proof| proof.source == last.location) =>
            {
                if !self.allow_calls || !self.builder.allow_stack {
                    return Err(Error::new(
                        "program_required",
                        "tail transfer needs full program machine state",
                    ));
                }
                let proof = self
                    .graph
                    .tail_transfers
                    .iter()
                    .find(|proof| proof.source == last.location)
                    .ok_or_else(|| Error::new("invalid_ssa", "tail proof source disappeared"))?;
                Terminator::TailTransfer {
                    state: ReturnState {
                        target: self.builder.expr(&proof.original, &values, 0)?,
                        registers: values.registers.clone(),
                    },
                    targets: proof
                        .targets
                        .iter()
                        .map(|boundary| boundary.entry.clone())
                        .collect(),
                }
            }
            Control::Call { return_to, .. } if self.allow_calls => Terminator::Goto {
                target: by_address[&return_to.0],
            },
            Control::Next { target } => Terminator::Goto {
                target: by_address[&target.0],
            },
            Control::Jump {
                target: Expr::Constant { bits },
                ..
            } => Terminator::Goto {
                target: by_address[&bits.value.0],
            },
            Control::Jump { target } => {
                let addresses = if let Some(proof) = self
                    .graph
                    .computed_targets
                    .iter()
                    .find(|p| p.source == last.location && p.in_window)
                {
                    vec![proof.target.address]
                } else if let Some(set) = self
                    .graph
                    .computed_target_sets
                    .iter()
                    .find(|p| p.source == last.location && p.all_in_window)
                {
                    set.targets.iter().map(|target| target.address).collect()
                } else {
                    return Err(Error::new(
                        "unresolved_control_flow",
                        "computed jump lacks a complete in-window target set",
                    ));
                };
                let targets = addresses
                    .into_iter()
                    .map(|address| {
                        Ok(DispatchTarget {
                            address,
                            block: *by_address.get(&address.0).ok_or_else(|| {
                                Error::new("invalid_ssa", "computed target is not a block entry")
                            })?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Terminator::Dispatch {
                    value: self.builder.expr(target, &values, 0)?,
                    targets,
                }
            }
            Control::Branch {
                condition,
                taken,
                fallthrough,
            } => Terminator::Branch {
                condition: self.builder.expr(condition, &values, 0)?,
                taken: by_address[&taken.0],
                fallthrough: by_address[&fallthrough.0],
            },
            Control::Return { .. } => Terminator::Return {
                value: self.builder.unary(
                    Unary::Truncate,
                    self.return_width,
                    values.registers[&self.architecture.result()],
                )?,
            },
            _ => {
                return Err(Error::new(
                    "unsupported_decompilation",
                    "unresolved scalar block terminator",
                ))
            }
        };
        if self.builder.allow_stack {
            if let Some(Control::Return { target }) = &last.control {
                let target = self.builder.expr(target, &values, 0)?;
                self.return_states[id] = Some(ReturnState {
                    target,
                    registers: values.registers.clone(),
                });
            }
        }
        let after = self.builder.nodes.len();
        if let Some(memory) = &mut self.builder.memory {
            self.effects[id] = memory.events.clone();
            memory.finish_block(id, values.memory.unwrap(), &block.successors);
        }
        self.bodies[id] = (before..after).collect();
        self.origins.resize(after, Some(id));
        self.terminators[id] = Some(term);
        for &var in &self.written[id] {
            let value = match var {
                Storage::Register(r) => values.registers[&r],
                Storage::Flag(f) => values.flags[&f],
            };
            self.stacks.get_mut(&var).unwrap().push(value);
            pushed.push(var);
        }
        for &to in &block.successors {
            for (&(successor, var), &phi) in &self.phis {
                if successor != to {
                    continue;
                }
                let input = PhiInput {
                    predecessor: Some(id),
                    value: *self.stacks[&var].last().unwrap(),
                };
                let Value::Phi { inputs, .. } = &mut self.builder.nodes[phi].value else {
                    unreachable!()
                };
                inputs.push(input);
            }
        }
        for &child in &children[id] {
            self.block(child, children)?;
        }
        for var in pushed.into_iter().rev() {
            self.stacks.get_mut(&var).unwrap().pop();
        }
        Ok(())
    }
}
struct RecoveryContext<'a> {
    profile: Option<crate::abi::Profile>,
    image: Option<&'a crate::Image>,
    boundaries: Option<&'a crate::transfer::Boundaries>,
    cancel: &'a dyn Fn() -> bool,
}
fn local_context() -> RecoveryContext<'static> {
    RecoveryContext {
        profile: None,
        image: None,
        boundaries: None,
        cancel: &|| false,
    }
}
pub fn recover(instructions: &[LiftedInstruction], return_width: u8) -> Result<Function> {
    recover_modes(
        instructions,
        return_width,
        &[RecoveryMode::Scalar],
        false,
        local_context(),
    )
}
pub fn recover_for_profile(
    instructions: &[LiftedInstruction],
    return_width: u8,
    mode: RecoveryMode,
    profile: crate::abi::Profile,
) -> Result<Function> {
    let mut context = local_context();
    context.profile = Some(profile);
    recover_modes(instructions, return_width, &[mode], false, context)
}
pub fn recover_memory(instructions: &[LiftedInstruction], return_width: u8) -> Result<Function> {
    recover_modes(
        instructions,
        return_width,
        &[RecoveryMode::Memory],
        false,
        local_context(),
    )
}
pub fn recover_machine(instructions: &[LiftedInstruction], return_width: u8) -> Result<Function> {
    recover_modes(
        instructions,
        return_width,
        &[RecoveryMode::Machine],
        false,
        local_context(),
    )
}
pub(crate) fn recover_calls(instructions: &[LiftedInstruction]) -> Result<Function> {
    recover_modes(
        instructions,
        64,
        &[RecoveryMode::Machine],
        true,
        local_context(),
    )
}
/// State requirements are explicit; image evidence never supplies runtime memory.
#[derive(Clone, Copy)]
pub enum RecoveryMode {
    Scalar,
    Memory,
    Machine,
}
pub fn recover_in_image(
    image: &crate::Image,
    instructions: &[LiftedInstruction],
    return_width: u8,
    mode: RecoveryMode,
    cancel: &dyn Fn() -> bool,
) -> Result<Function> {
    recover_image_modes(image, instructions, return_width, &[mode], cancel)
}

/// Try increasingly complete state models using the same validated control flow.
pub fn recover_adaptive_in_image(
    image: &crate::Image,
    instructions: &[LiftedInstruction],
    return_width: u8,
    cancel: &dyn Fn() -> bool,
) -> Result<Function> {
    recover_image_modes(
        image,
        instructions,
        return_width,
        &[
            RecoveryMode::Scalar,
            RecoveryMode::Memory,
            RecoveryMode::Machine,
        ],
        cancel,
    )
}

fn recover_image_modes(
    image: &crate::Image,
    instructions: &[LiftedInstruction],
    return_width: u8,
    modes: &[RecoveryMode],
    cancel: &dyn Fn() -> bool,
) -> Result<Function> {
    let first = instructions
        .first()
        .ok_or_else(|| Error::new("empty_ir", "no function instructions"))?;
    let boundaries = crate::transfer::Boundaries::from_image(
        image,
        &first.location.space,
        [crate::transfer::Boundary {
            entry: first.location.clone(),
            authority: crate::transfer::Authority::ExplicitEntry,
        }],
        cancel,
    )?;
    let boundaries = boundaries.prepare(Some(image), cancel)?;
    recover_modes(
        instructions,
        return_width,
        modes,
        false,
        RecoveryContext {
            profile: None,
            image: Some(image),
            boundaries: Some(&boundaries),
            cancel,
        },
    )
}
/// Recover one program unit using independently declared function boundaries.
pub fn recover_program_unit(
    image: Option<&crate::Image>,
    instructions: &[LiftedInstruction],
    boundaries: &crate::transfer::Boundaries,
    cancel: &dyn Fn() -> bool,
) -> Result<Function> {
    let boundaries = boundaries.prepare(image, cancel)?;
    recover_prepared_program_unit(image, instructions, &boundaries, cancel)
}
pub(crate) fn recover_prepared_program_unit(
    image: Option<&crate::Image>,
    instructions: &[LiftedInstruction],
    boundaries: &crate::transfer::Boundaries,
    cancel: &dyn Fn() -> bool,
) -> Result<Function> {
    recover_modes(
        instructions,
        64,
        &[RecoveryMode::Machine],
        true,
        RecoveryContext {
            profile: None,
            image,
            boundaries: Some(boundaries),
            cancel,
        },
    )
}
fn recover_modes(
    instructions: &[LiftedInstruction],
    return_width: u8,
    modes: &[RecoveryMode],
    allow_calls: bool,
    context: RecoveryContext<'_>,
) -> Result<Function> {
    if !matches!(return_width, 32 | 64) {
        return Err(Error::new("return_width", "return width must be32 or64"));
    }
    let architecture = crate::architecture::of(instructions)?;
    let profile = context.profile.map(Ok).unwrap_or_else(|| {
        context
            .image
            .map(crate::abi::Profile::for_image)
            .unwrap_or_else(|| Ok(crate::abi::Profile::for_architecture(architecture)))
    })?;
    if profile.architecture() != architecture {
        return Err(Error::new(
            "unsupported_abi",
            "ABI and instruction architecture differ",
        ));
    }
    let graph = cfg::recover_context(
        instructions,
        allow_calls,
        context.image,
        context.boundaries,
        context.cancel,
    )?;
    let (&last, earlier) = modes.split_last().expect("at least one recovery mode");
    let recover = |mode| {
        recover_graph(
            instructions,
            return_width,
            mode,
            allow_calls,
            profile,
            &graph,
        )
    };
    for &mode in earlier {
        match recover(mode) {
            Err(error) if error.code == "unsupported_decompilation" => {
                if (context.cancel)() {
                    return Err(Error::new("cancelled", "SSA recovery cancelled"));
                }
            }
            result => return result,
        }
    }
    recover(last)
}

fn recover_graph(
    instructions: &[LiftedInstruction],
    return_width: u8,
    mode: RecoveryMode,
    allow_calls: bool,
    profile: crate::abi::Profile,
    graph: &cfg::Graph,
) -> Result<Function> {
    let architecture = profile.architecture();
    let with_memory = !matches!(mode, RecoveryMode::Scalar);
    let machine_state = matches!(mode, RecoveryMode::Machine);
    let count = graph.blocks.len();
    let mut builder = Builder {
        allow_stack: machine_state,
        runtime: allow_calls,
        memory: with_memory.then(|| crate::memory::Builder::new(count, graph.entry)),
        nodes: vec![],
        interned: BTreeMap::new(),
        source: None,
    };
    let mut stacks = BTreeMap::new();
    for &r in architecture.registers() {
        let value = if machine_state {
            Value::EntryRegister { register: r }
        } else if let Some(index) = profile.arguments().iter().position(|&a| a == r) {
            Value::Argument { index }
        } else {
            Value::Unknown {
                reason: format!("entry {r:?}"),
            }
        };
        stacks.insert(Storage::Register(r), vec![builder.intern(64, value)?]);
    }
    for f in FLAGS {
        stacks.insert(
            Storage::Flag(f),
            vec![builder.intern(
                1,
                Value::Unknown {
                    reason: format!("entry {f:?}"),
                },
            )?],
        );
    }
    let mut origins = vec![None; builder.nodes.len()];
    let mut written = vec![BTreeSet::new(); count];
    for block in &graph.blocks {
        for &n in &block.instructions {
            if matches!(instructions[n].control, Some(Control::Call { .. })) && allow_calls {
                written[block.id].extend(
                    architecture
                        .registers()
                        .iter()
                        .copied()
                        .map(Storage::Register),
                );
                written[block.id].extend(FLAGS.into_iter().map(Storage::Flag));
            }
            if !matches!(instructions[n].control, Some(Control::Return { .. })) {
                definitions(&instructions[n].operations, &mut written[block.id]);
            }
        }
    }
    let mut phis = BTreeMap::new();
    for &var in stacks.keys() {
        let defsites: BTreeSet<_> = (0..count).filter(|&b| written[b].contains(&var)).collect();
        let mut work: VecDeque<_> = defsites.iter().copied().collect();
        let mut placed = BTreeSet::new();
        while let Some(from) = work.pop_front() {
            for &to in &graph.dominance_frontiers[from] {
                if placed.insert(to) {
                    builder.source = Some(Source {
                        location: graph.blocks[to].start.clone(),
                        operation: 0,
                    });
                    let inputs = if to == graph.entry {
                        vec![PhiInput {
                            predecessor: None,
                            value: stacks[&var][0],
                        }]
                    } else {
                        vec![]
                    };
                    let id = builder.intern(
                        var.width(),
                        Value::Phi {
                            block: to,
                            variable: format!("{var:?}"),
                            inputs,
                        },
                    )?;
                    origins.push(Some(to));
                    phis.insert((to, var), id);
                    if !defsites.contains(&to) {
                        work.push_back(to);
                    }
                }
            }
        }
    }
    let mut children = vec![vec![]; count];
    for (child, parent) in graph.immediate_dominators.iter().enumerate() {
        if let Some(parent) = parent {
            children[*parent].push(child);
        }
    }
    let mut renamer = Renamer {
        architecture,
        allow_calls,
        return_states: (0..count).map(|_| None).collect(),
        effects: vec![vec![]; count],
        graph,
        instructions,
        builder,
        written,
        phis,
        stacks,
        bodies: vec![vec![]; count],
        terminators: vec![None; count],
        origins,
        return_width,
    };
    renamer.block(graph.entry, &children)?;
    let terms: Vec<_> = renamer
        .terminators
        .into_iter()
        .map(|t| t.ok_or_else(|| Error::new("invalid_ssa", "unvisited dominator-tree block")))
        .collect::<Result<_>>()?;
    let mut used = BTreeSet::new();
    let mut todo: Vec<_> = terms.iter().flat_map(Terminator::inputs).collect();
    todo.extend(
        renamer
            .return_states
            .iter()
            .flatten()
            .flat_map(ReturnState::inputs),
    );
    if let Some(memory) = &renamer.builder.memory {
        todo.extend(memory.graph.value_roots());
        todo.extend(
            renamer
                .builder
                .nodes
                .iter()
                .filter(|n| crate::memory::may_trap(n))
                .map(|n| n.id),
        );
    }
    while let Some(id) = todo.pop() {
        if used.insert(id) {
            if let Value::Unknown { reason } = &renamer.builder.nodes[id].value {
                return Err(Error::new(
                    "unsupported_decompilation",
                    format!("live SSA value depends on unknown {reason}"),
                ));
            }
            todo.extend(renamer.builder.nodes[id].value.inputs());
        }
    }
    let map: BTreeMap<_, _> = used
        .iter()
        .enumerate()
        .map(|(new, &old)| (old, new))
        .collect();
    let nodes: Vec<_> = used
        .iter()
        .map(|old| {
            let n = &renamer.builder.nodes[*old];
            Node {
                id: map[old],
                width: n.width,
                value: n.value.remap(&map),
                sources: n.sources.clone(),
            }
        })
        .collect();
    let parameters = (0..nodes
        .iter()
        .filter_map(|n| {
            if let Value::Argument { index } = n.value {
                Some(index + 1)
            } else {
                None
            }
        })
        .max()
        .unwrap_or(0))
        .map(|index| Parameter {
            index,
            register: profile.arguments()[index],
            width: 64,
        })
        .collect();
    let value_blocks = used.iter().map(|id| renamer.origins[*id]).collect();
    let bodies: Vec<Vec<usize>> = renamer
        .bodies
        .iter()
        .map(|body| body.iter().filter_map(|id| map.get(id).copied()).collect())
        .collect();
    let memory = renamer.builder.memory.take().map(|mut m| {
        m.graph.remap(&map);
        m.graph
    });
    let effects = if memory.is_some() {
        renamer
            .effects
            .iter()
            .map(|b| crate::memory::remap_effects(b, &map))
            .collect()
    } else {
        bodies
            .iter()
            .map(|b| {
                b.iter()
                    .map(|&id| crate::memory::Effect::Value { id })
                    .collect()
            })
            .collect()
    };
    let mut function = Function {
        architecture,
        instruction_locations: instructions.iter().map(|i| i.location.clone()).collect(),
        calls: allow_calls,
        stack_frame: None,
        machine_state,
        return_states: renamer
            .return_states
            .iter()
            .map(|s| s.as_ref().map(|s| s.remap(&map)))
            .collect(),
        memory,
        effects,
        structure: vec![],
        abi: profile.name(),
        entry: instructions[0].location.clone(),
        return_width,
        parameters,
        graph: graph.clone(),
        nodes,
        value_blocks,
        bodies,
        terminators: terms.iter().map(|t| t.remap(&map)).collect(),
        c_source: String::new(),
        pseudocode: String::new(),
    };
    verify(&function)?;
    if machine_state {
        function.stack_frame = Some(crate::stack::inspect(&function)?);
    }
    Ok(function)
}
pub fn verify(f: &Function) -> Result<()> {
    if !matches!(f.return_width, 32 | 64) {
        return Err(Error::new(
            "invalid_ssa",
            "declared return width must be 32 or 64",
        ));
    }
    let profile = crate::abi::Profile::from_name(f.abi)?;
    if profile.architecture() != f.architecture
        || f.parameters
            .iter()
            .enumerate()
            .any(|(i, p)| p.index != i || profile.arguments().get(i) != Some(&p.register))
    {
        return Err(Error::new(
            "invalid_ssa",
            "ABI and architecture/parameter bindings differ",
        ));
    }
    cfg::verify(&f.graph)?;
    let count = f.graph.blocks.len();
    if f.return_states.len() != count
        || (f.machine_state && f.memory.is_none())
        || f.effects.len() != count
        || f.value_blocks.len() != f.nodes.len()
        || f.bodies.len() != count
        || f.terminators.len() != count
        || f.parameters.len() > profile.arguments().len()
    {
        return Err(Error::new("invalid_ssa", "SSA dimensions differ"));
    }
    let dominates = |value: usize, block: Option<usize>| -> bool {
        if value >= f.nodes.len() {
            return false;
        }
        match (f.value_blocks[value], block) {
            (None, _) => true,
            (Some(a), Some(b)) => f.graph.dominators[b].contains(&a),
            _ => false,
        }
    };
    let mut body_values = BTreeSet::new();
    for (block, body) in f.bodies.iter().enumerate() {
        if body.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::new(
                "invalid_ssa",
                "ordinary values are not in definition order",
            ));
        }
        for &value in body {
            if value >= f.nodes.len()
                || f.value_blocks[value] != Some(block)
                || matches!(f.nodes[value].value, Value::Phi { .. })
                || !body_values.insert(value)
            {
                return Err(Error::new(
                    "invalid_ssa",
                    "value has incorrect/duplicate block placement",
                ));
            }
        }
    }
    for (id, node) in f.nodes.iter().enumerate() {
        if let Value::EntryRegister { register }
        | Value::CallRegister { register, .. }
        | Value::SystemRegister { register, .. } = &node.value
        {
            if !f.architecture.registers().contains(register) {
                return Err(Error::new(
                    "invalid_ssa",
                    "register value is outside the active architecture bank",
                ));
            }
        }
        if node.id != id
            || !(1..=64).contains(&node.width)
            || f.value_blocks[id].is_some_and(|b| b >= count)
        {
            return Err(Error::new(
                "invalid_ssa",
                "value identity/width/block invalid",
            ));
        }
        if let Value::Phi { block, inputs, .. } = &node.value {
            if *block >= count || f.value_blocks[id] != Some(*block) {
                return Err(Error::new("invalid_ssa", "phi has incorrect block"));
            }
            let mut expected: BTreeSet<_> = f.graph.blocks[*block]
                .predecessors
                .iter()
                .copied()
                .map(Some)
                .collect();
            if *block == f.graph.entry {
                expected.insert(None);
            }
            let actual: BTreeSet<_> = inputs.iter().map(|p| p.predecessor).collect();
            if actual != expected || actual.len() != inputs.len() {
                return Err(Error::new(
                    "invalid_ssa",
                    "phi predecessor set is incomplete or duplicated",
                ));
            }
            for p in inputs {
                if !dominates(p.value, p.predecessor) || f.nodes[p.value].width != node.width {
                    return Err(Error::new(
                        "invalid_ssa",
                        "phi edge value width/dominance violated",
                    ));
                }
            }
        } else {
            let block = f.value_blocks[id];
            for input in node.value.inputs() {
                if !dominates(input, block)
                    || (f.value_blocks[input] == block
                        && !matches!(f.nodes[input].value, Value::Phi { .. })
                        && input >= id)
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "ordinary value use is not dominated by its definition",
                    ));
                }
            }
            if block.is_some() && !body_values.contains(&id) {
                return Err(Error::new(
                    "invalid_ssa",
                    "non-phi value absent from its block",
                ));
            }
        }
        let width = |n: usize| f.nodes[n].width;
        match &node.value {
            Value::SystemRegister { version, .. } => {
                if !f.calls
                    || !f.machine_state
                    || node.width != 64
                    || f.value_blocks[id].is_none()
                    || !matches!(
                        f.memory
                            .as_ref()
                            .and_then(|m| m.versions.get(*version))
                            .map(|v| &v.effect),
                        Some(crate::memory::Kind::Context {
                            write: crate::memory::ContextWrite::Syscall { .. },
                            ..
                        })
                    )
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "system output requires ordered system effect",
                    ));
                }
            }
            Value::AtomicOld { version } => {
                let write = f.memory.as_ref().and_then(|m| m.versions.get(*version));
                if !f.calls
                    || !f.machine_state
                    || f.value_blocks[id].is_none()
                    || !matches!(write.map(|v|&v.effect),Some(crate::memory::Kind::Context {write:crate::memory::ContextWrite::Atomic {operand,..},..}) if width(*operand)==node.width)
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "atomic output requires its ordered effect",
                    ));
                }
            }
            Value::ContextRead { read, .. } => {
                if !f.machine_state
                    || !f.calls
                    || f.memory.is_none()
                    || f.value_blocks[id].is_none()
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "context read requires ordered program state",
                    ));
                }
                read.validate(node.width)?;
            }
            Value::Float {
                format,
                output,
                left,
                right,
                mxcsr,
                ..
            } => {
                if !f.machine_state
                    || !f.calls
                    || f.memory.is_none()
                    || f.value_blocks[id].is_none()
                    || width(*left) != format.width()
                    || width(*right) != format.width()
                    || width(*mxcsr) != 32
                    || node.width != output.width(*format)
                {
                    return Err(Error::new("invalid_ssa", "FP width/runtime mismatch"));
                }
            }
            Value::FloatIntrinsic {
                function,
                output,
                left,
                right,
                mxcsr,
                ..
            } => {
                function.validate()?;
                if !f.machine_state
                    || !f.calls
                    || f.memory.is_none()
                    || f.value_blocks[id].is_none()
                    || width(*left) != function.input_width()
                    || width(*right) != function.input_width()
                    || width(*mxcsr) != 32
                    || node.width != function.width(*output)
                {
                    return Err(Error::new("invalid_ssa", "FP width/runtime mismatch"));
                }
            }
            Value::CallRegister { .. }
                if node.width != 64
                    || !f.calls
                    || !f.machine_state
                    || f.value_blocks[id].is_none() =>
            {
                return Err(Error::new(
                    "invalid_ssa",
                    "call output needs machine program context",
                ));
            }
            Value::EntryRegister { .. }
                if node.width != 64 || !f.machine_state || f.value_blocks[id].is_some() =>
            {
                return Err(Error::new(
                    "invalid_ssa",
                    "entry register needs machine-state mode",
                ))
            }
            Value::Load { address, .. }
                if !matches!(node.width, 8 | 16 | 32 | 64)
                    || f.nodes[*address].width != 64
                    || f.memory.is_none() =>
            {
                return Err(Error::new("invalid_ssa", "load width/context mismatch"))
            }
            Value::Divide {
                high, low, divisor, ..
            } if width(*high) != node.width
                || width(*low) != node.width
                || width(*divisor) != node.width
                || !f.calls
                || f.memory.is_none()
                || f.value_blocks[id].is_none() =>
            {
                return Err(Error::new("invalid_ssa", "divide width/runtime mismatch"))
            }
            Value::Unknown { .. } => return Err(Error::new("invalid_ssa", "live unknown value")),
            Value::Argument { index }
                if *index >= f.parameters.len()
                    || node.width != 64
                    || f.value_blocks[id].is_some() =>
            {
                return Err(Error::new("invalid_ssa", "invalid SSA argument"))
            }
            Value::Binary { op, left, right }
                if width(*left) != width(*right)
                    || node.width
                        != if matches!(
                            op,
                            Binary::Eq | Binary::Ult | Binary::Slt | Binary::SignedMultiplyOverflow
                        ) {
                            1
                        } else {
                            width(*left)
                        } =>
            {
                return Err(Error::new("invalid_ssa", "binary width mismatch"))
            }
            Value::Unary { op, input } => {
                let w = width(*input);
                let valid = match op {
                    Unary::Not
                    | Unary::PopulationCount
                    | Unary::LeadingZeros
                    | Unary::TrailingZeros => node.width == w,
                    Unary::ByteSwap => node.width == w && w.is_multiple_of(8),
                    Unary::Parity => node.width == 1,
                    Unary::Truncate => node.width <= w,
                    Unary::ZeroExtend | Unary::SignExtend => node.width >= w,
                };
                if !valid {
                    return Err(Error::new("invalid_ssa", "unary width mismatch"));
                }
            }
            Value::Select {
                condition,
                when_true,
                when_false,
            } if width(*condition) != 1
                || node.width != width(*when_true)
                || node.width != width(*when_false) =>
            {
                return Err(Error::new("invalid_ssa", "select width mismatch"))
            }
            _ => {}
        }
    }
    for (block, term) in f.terminators.iter().enumerate() {
        match (&f.return_states[block], term, f.machine_state) {
            (Some(state), Terminator::Return { .. }, true) => {
                if state.registers.keys().copied().collect::<BTreeSet<_>>()
                    != f.architecture.registers().iter().copied().collect()
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "machine return lacks GPR outputs",
                    ));
                }
                for input in state.inputs() {
                    if !dominates(input, Some(block)) || f.nodes[input].width != 64 {
                        return Err(Error::new(
                            "invalid_ssa",
                            "machine return width/dominance differs",
                        ));
                    }
                }
            }
            (None, Terminator::Return { .. }, true) | (Some(_), _, _) => {
                return Err(Error::new(
                    "invalid_ssa",
                    "machine return state is misplaced or missing",
                ))
            }
            _ => {}
        }
        for input in term.inputs() {
            if !dominates(input, Some(block)) {
                return Err(Error::new(
                    "invalid_ssa",
                    "terminator value lacks dominance",
                ));
            }
        }
        let successors: BTreeSet<_> = match term {
            Terminator::TailTransfer { state, targets } => {
                if !f.calls
                    || !f.machine_state
                    || targets.is_empty()
                    || targets.len() > 256
                    || state.registers.keys().copied().collect::<BTreeSet<_>>()
                        != f.architecture.registers().iter().copied().collect()
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "tail transfer requires bounded targets and full program GPR state",
                    ));
                }
                for input in state.inputs() {
                    if !dominates(input, Some(block)) || f.nodes[input].width != 64 {
                        return Err(Error::new(
                            "invalid_ssa",
                            "tail transfer width/dominance differs",
                        ));
                    }
                }
                let source = f.graph.blocks[block]
                    .instructions
                    .last()
                    .and_then(|&n| f.instruction_locations.get(n))
                    .ok_or_else(|| Error::new("invalid_ssa", "tail source is absent"))?;
                let proof = f
                    .graph
                    .tail_transfers
                    .iter()
                    .find(|p| p.source == *source)
                    .ok_or_else(|| Error::new("invalid_ssa", "tail target evidence is absent"))?;
                if *targets
                    != proof
                        .targets
                        .iter()
                        .map(|b| b.entry.clone())
                        .collect::<Vec<_>>()
                    || targets.iter().any(|t| t.space != f.entry.space)
                    || targets
                        .iter()
                        .map(|t| t.address)
                        .collect::<BTreeSet<_>>()
                        .len()
                        != targets.len()
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "tail targets differ from declared-boundary evidence",
                    ));
                }
                BTreeSet::new()
            }
            Terminator::Dispatch { value, targets } => {
                let source = f.graph.blocks[block]
                    .instructions
                    .last()
                    .and_then(|&index| f.instruction_locations.get(index))
                    .ok_or_else(|| {
                        Error::new("invalid_ssa", "computed dispatch has no original source")
                    })?;
                let expected: BTreeSet<_> = if let Some(proof) = f
                    .graph
                    .computed_targets
                    .iter()
                    .find(|proof| proof.source == *source && proof.in_window)
                {
                    BTreeSet::from([proof.target.address])
                } else if let Some(set) = f
                    .graph
                    .computed_target_sets
                    .iter()
                    .find(|set| set.source == *source && set.all_in_window)
                {
                    set.targets.iter().map(|target| target.address).collect()
                } else {
                    return Err(Error::new(
                        "invalid_ssa",
                        "computed dispatch lost its target evidence",
                    ));
                };
                if targets
                    .iter()
                    .map(|target| target.address)
                    .collect::<BTreeSet<_>>()
                    != expected
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "computed dispatch changed the evidenced edge set",
                    ));
                }
                if f.nodes[*value].width != 64
                    || targets.is_empty()
                    || targets.len() > 256
                    || targets.iter().any(|t| {
                        f.graph
                            .blocks
                            .get(t.block)
                            .is_none_or(|b| b.start.address != t.address)
                    })
                    || targets
                        .iter()
                        .map(|t| t.address)
                        .collect::<BTreeSet<_>>()
                        .len()
                        != targets.len()
                {
                    return Err(Error::new(
                        "invalid_ssa",
                        "invalid computed dispatch mapping",
                    ));
                }
                targets.iter().map(|t| t.block).collect()
            }
            Terminator::Goto { target } => BTreeSet::from([*target]),
            Terminator::Branch {
                condition,
                taken,
                fallthrough,
            } => {
                if f.nodes[*condition].width != 1 {
                    return Err(Error::new("invalid_ssa", "condition is not boolean"));
                }
                BTreeSet::from([*taken, *fallthrough])
            }
            Terminator::Return { value } => {
                if f.nodes[*value].width != f.return_width {
                    return Err(Error::new("invalid_ssa", "return width mismatch"));
                }
                BTreeSet::new()
            }
        };
        if successors != f.graph.blocks[block].successors.iter().copied().collect() {
            return Err(Error::new("invalid_ssa", "SSA/CFG edges differ"));
        }
    }
    crate::memory::verify(f)?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Execution {
    #[serde(skip_serializing_if = "crate::context::State::is_empty")]
    pub context: crate::context::State,
    pub registers: Option<BTreeMap<Register, crate::Address>>,
    pub next: Option<crate::Address>,
    pub memory: Vec<crate::interpreter::Memory>,
    pub stop: &'static str,
    pub returned: Option<Bits>,
    pub blocks_executed: usize,
    pub next_block: Option<usize>,
}
fn value(id: usize, values: &[Option<Bits>]) -> Result<Bits> {
    values.get(id).copied().flatten().ok_or_else(|| {
        Error::new(
            "invalid_ssa",
            "SSA value used before execution of its definition",
        )
    })
}
fn evaluate_node(
    node: &Node,
    values: &[Option<Bits>],
    arguments: &[u64],
    memory: &crate::interpreter::MachineState,
    atomic_results: &BTreeMap<usize, Bits>,
) -> Result<Bits> {
    let expr = match &node.value {
        Value::SystemRegister { register, .. } => {
            return memory.register(RegisterSlice::full(*register))
        }
        Value::AtomicOld { version } => {
            return atomic_results.get(version).copied().ok_or_else(|| {
                Error::new("invalid_memory_ssa", "atomic output precedes its effect")
            })
        }
        Value::ContextRead { read, .. } => return read.evaluate(&memory.context, node.width),
        Value::Float {
            format,
            operation,
            output,
            left,
            right,
            mxcsr,
            ..
        } => {
            return crate::context::evaluate_float(
                *format,
                *operation,
                *output,
                value(*left, values)?,
                value(*right, values)?,
                value(*mxcsr, values)?,
            );
        }
        Value::FloatIntrinsic {
            function,
            output,
            left,
            right,
            mxcsr,
            ..
        } => {
            return crate::context::evaluate_intrinsic(
                *function,
                *output,
                value(*left, values)?,
                value(*right, values)?,
                value(*mxcsr, values)?,
            );
        }
        Value::Divide {
            high,
            low,
            divisor,
            signed,
            remainder,
            ..
        } => {
            return crate::interpreter::divide(
                value(*high, values)?,
                value(*low, values)?,
                value(*divisor, values)?,
                *signed,
                *remainder,
            )
        }
        Value::EntryRegister { register } | Value::CallRegister { register, .. } => {
            return memory.register(RegisterSlice::full(*register))
        }
        Value::Load { address, .. } => {
            return memory.load(value(*address, values)?.value.0, node.width)
        }
        Value::Constant { value } => Expr::constant(node.width, value.0),
        Value::Argument { index } => Expr::constant(
            node.width,
            *arguments.get(*index).ok_or_else(|| {
                Error::new("argument_required", "missing System V integer argument")
            })?,
        ),
        Value::Binary { op, left, right } => {
            let a = value(*left, values)?;
            let b = value(*right, values)?;
            Expr::binary(
                *op,
                Expr::constant(a.width, a.value.0),
                Expr::constant(b.width, b.value.0),
            )
        }
        Value::Unary { op, input } => {
            let v = value(*input, values)?;
            Expr::unary(*op, node.width, Expr::constant(v.width, v.value.0))
        }
        Value::Select {
            condition,
            when_true,
            when_false,
        } => {
            return value(
                if value(*condition, values)?.value.0 != 0 {
                    *when_true
                } else {
                    *when_false
                },
                values,
            )
        }
        _ => {
            return Err(Error::new(
                "invalid_ssa",
                "phi/unknown cannot be evaluated as an ordinary node",
            ))
        }
    };
    crate::interpreter::evaluate(&expr, &Default::default(), &BTreeMap::new())
}
pub fn execute(function: &Function, arguments: &[u64], budget: usize) -> Result<Execution> {
    if function.memory.is_some() {
        return Err(Error::new(
            "memory_required",
            "memory SSA execution needs explicit private memory",
        ));
    }
    execute_with_memory(function, arguments, vec![], budget)
}
pub fn execute_with_memory(
    function: &Function,
    arguments: &[u64],
    memory: Vec<crate::interpreter::Memory>,
    budget: usize,
) -> Result<Execution> {
    if function.machine_state {
        return Err(Error::new(
            "machine_state_required",
            "stack reconstruction needs full supplied GPR state",
        ));
    }
    let mut memory = crate::interpreter::MachineState {
        memory,
        ..Default::default()
    };
    execute_state(function, arguments, &mut memory, budget, &mut NoCalls)
}
pub fn execute_machine(
    function: &Function,
    mut state: crate::interpreter::MachineState,
    budget: usize,
) -> Result<Execution> {
    if !function.machine_state {
        return Err(Error::new(
            "invalid_ssa",
            "function does not use machine-state inputs",
        ));
    }
    execute_state(function, &[], &mut state, budget, &mut NoCalls)
}
pub(crate) trait CallExecutor {
    fn call(
        &mut self,
        target: u64,
        return_to: u64,
        state: &mut crate::interpreter::MachineState,
    ) -> Result<()>;
    fn block(&mut self) -> Result<()>;
}
struct NoCalls;
impl CallExecutor for NoCalls {
    fn call(&mut self, _: u64, _: u64, _: &mut crate::interpreter::MachineState) -> Result<()> {
        Err(Error::new(
            "program_required",
            "call execution requires a reconstructed program",
        ))
    }
    fn block(&mut self) -> Result<()> {
        Ok(())
    }
}
pub(crate) fn execute_state(
    function: &Function,
    arguments: &[u64],
    memory: &mut crate::interpreter::MachineState,
    budget: usize,
    runtime: &mut dyn CallExecutor,
) -> Result<Execution> {
    memory.validate()?;
    verify(function)?;
    if budget == 0 || budget > 100_000 {
        return Err(Error::new(
            "block_limit",
            "SSA block budget must be 1..100000",
        ));
    }
    if arguments.len() < function.parameters.len()
        || arguments.len()
            > crate::abi::Profile::from_name(function.abi)?
                .arguments()
                .len()
    {
        return Err(Error::new(
            "argument_required",
            "supply all recovered integer arguments within the selected ABI register limit",
        ));
    }
    let mut atomic_results = BTreeMap::new();
    let mut values = vec![None; function.nodes.len()];
    let mut phis = vec![vec![]; function.graph.blocks.len()];
    for node in &function.nodes {
        if let Value::Phi { block, .. } = node.value {
            phis[block].push(node.id);
        } else if function.value_blocks[node.id].is_none() {
            values[node.id] = Some(evaluate_node(
                node,
                &values,
                arguments,
                memory,
                &atomic_results,
            )?);
        }
    }
    let mut at = function.graph.entry;
    let mut previous = None;
    for n in 0..budget {
        runtime.block()?;
        let assignments: Vec<_> = phis[at]
            .iter()
            .map(|&id| {
                let Value::Phi { inputs, .. } = &function.nodes[id].value else {
                    unreachable!()
                };
                let input = inputs
                    .iter()
                    .find(|p| p.predecessor == previous)
                    .ok_or_else(|| Error::new("invalid_ssa", "no phi operand for executed edge"))?;
                Ok((id, value(input.value, &values)?))
            })
            .collect::<Result<_>>()?;
        // Read every incoming value before replacing any phi destination.
        for (id, v) in assignments {
            values[id] = Some(v);
        }
        for effect in &function.effects[at] {
            match effect {
                crate::memory::Effect::Context { version } => {
                    let graph = function
                        .memory
                        .as_ref()
                        .ok_or_else(|| Error::new("invalid_memory_ssa", "context graph missing"))?;
                    let crate::memory::Kind::Context { write, .. } =
                        &graph.versions[*version].effect
                    else {
                        return Err(Error::new("invalid_memory_ssa", "invalid context event"));
                    };
                    match write {
                        crate::memory::ContextWrite::Syscall {
                            continuation,
                            registers,
                        } => {
                            for (register, id) in registers {
                                memory.registers.insert(
                                    *register,
                                    crate::Address(value(*id, &values)?.value.0),
                                );
                            }
                            memory.syscall(*continuation)?;
                        }
                        crate::memory::ContextWrite::Trap { class } => {
                            return Err(Error::new(
                                "processor_trap",
                                format!("{class:?}: explicit user-mode/environment boundary"),
                            ))
                        }
                        crate::memory::ContextWrite::Atomic {
                            operation,
                            address,
                            operand,
                            expected,
                        } => {
                            let old = memory.atomic(
                                *operation,
                                value(*address, &values)?.value.0,
                                value(*operand, &values)?,
                                value(*expected, &values)?,
                            )?;
                            atomic_results.insert(*version, old);
                        }
                        crate::memory::ContextWrite::Fence { .. } => {}
                        crate::memory::ContextWrite::Transfer {
                            register,
                            address,
                            store,
                            aligned,
                        } => memory.transfer_vector(
                            *register,
                            value(*address, &values)?.value.0,
                            *store,
                            *aligned,
                        )?,
                        crate::memory::ContextWrite::PackedMemory {
                            operation,
                            lane_width,
                            destination,
                            address,
                        } => memory.packed_memory(
                            *destination,
                            *operation,
                            *lane_width,
                            value(*address, &values)?.value.0,
                        )?,
                        crate::memory::ContextWrite::ShiftMemory {
                            operation,
                            lane_width,
                            register,
                            address,
                        } => memory.shift_memory(
                            *register,
                            *operation,
                            *lane_width,
                            value(*address, &values)?.value.0,
                        )?,
                        crate::memory::ContextWrite::ShiftDynamic {
                            operation,
                            lane_width,
                            register,
                            count,
                        } => memory.context.shift_vector(
                            *register,
                            *operation,
                            *lane_width,
                            value(*count, &values)?.value.0.min(64) as u8,
                        )?,
                        crate::memory::ContextWrite::Shift {
                            operation,
                            lane_width,
                            register,
                            count,
                        } => memory.context.shift_vector(
                            *register,
                            *operation,
                            *lane_width,
                            *count,
                        )?,
                        crate::memory::ContextWrite::Neon {
                            operation,
                            vector_bits,
                            lane_width,
                            destination,
                            sources,
                        } => memory.context.neon(
                            *operation,
                            *vector_bits,
                            *lane_width,
                            *destination,
                            sources,
                        )?,
                        crate::memory::ContextWrite::Packed {
                            operation,
                            lane_width,
                            destination,
                            source,
                        } => {
                            memory.context.packed_vector(
                                *destination,
                                *source,
                                *operation,
                                *lane_width,
                            )?;
                        }
                        crate::memory::ContextWrite::Copy {
                            destination,
                            source,
                            destination_offset,
                            source_offset,
                            width,
                        } => {
                            memory.context.copy_vector(
                                *destination,
                                *source,
                                *destination_offset,
                                *source_offset,
                                *width,
                            )?;
                        }
                        crate::memory::ContextWrite::Vector {
                            register,
                            offset,
                            value: id,
                        } => {
                            memory
                                .context
                                .vectors
                                .entry(*register)
                                .or_default()
                                .write(*offset, value(*id, &values)?)?;
                        }
                        crate::memory::ContextWrite::Zero {
                            register,
                            start,
                            end,
                        } => {
                            if start == end {
                                continue;
                            }
                            memory
                                .context
                                .vectors
                                .entry(*register)
                                .or_default()
                                .zero(*start..*end)?;
                        }
                        crate::memory::ContextWrite::Mxcsr { value: id } => {
                            memory.context.write_mxcsr(value(*id, &values)?)?
                        }
                    }
                }
                crate::memory::Effect::Call { version } => {
                    let graph = function
                        .memory
                        .as_ref()
                        .ok_or_else(|| Error::new("invalid_memory_ssa", "call context missing"))?;
                    let crate::memory::Kind::Call {
                        target,
                        return_to,
                        registers,
                        ..
                    } = &graph.versions[*version].effect
                    else {
                        return Err(Error::new("invalid_memory_ssa", "invalid call event"));
                    };
                    let target = value(*target, &values)?.value.0;
                    memory.registers = registers
                        .iter()
                        .map(|(&r, &id)| Ok((r, value(id, &values)?.value)))
                        .collect::<Result<_>>()?;
                    runtime.call(target, return_to.0, memory)?;
                }
                crate::memory::Effect::Value { id } => {
                    values[*id] = Some(evaluate_node(
                        &function.nodes[*id],
                        &values,
                        arguments,
                        memory,
                        &atomic_results,
                    )?)
                }
                crate::memory::Effect::Store { version } => {
                    let graph = function
                        .memory
                        .as_ref()
                        .ok_or_else(|| Error::new("invalid_memory_ssa", "store context missing"))?;
                    let crate::memory::Kind::Store {
                        address,
                        width,
                        value: id,
                        ..
                    } = graph.versions[*version].effect
                    else {
                        return Err(Error::new("invalid_memory_ssa", "invalid store event"));
                    };
                    memory.store(value(address, &values)?.value.0, width, value(id, &values)?)?;
                }
            }
        }
        let target = match function.terminators[at] {
            Terminator::TailTransfer {
                ref state,
                ref targets,
            } => {
                let target = value(state.target, &values)?.value;
                if !targets.iter().any(|t| t.address == target) {
                    return Err(Error::new(
                        "unresolved_control_flow",
                        "tail target is outside the declared set",
                    ));
                }
                let registers: BTreeMap<_, _> = state
                    .registers
                    .iter()
                    .map(|(&r, &id)| Ok((r, value(id, &values)?.value)))
                    .collect::<Result<_>>()?;
                memory.registers = registers.clone();
                return Ok(Execution {
                    context: memory.context.clone(),
                    registers: Some(registers),
                    next: Some(target),
                    memory: std::mem::take(&mut memory.memory),
                    stop: "tail_transfer",
                    returned: None,
                    blocks_executed: n + 1,
                    next_block: None,
                });
            }
            Terminator::Dispatch {
                value: id,
                ref targets,
            } => {
                let address = value(id, &values)?.value;
                targets
                    .iter()
                    .find(|t| t.address == address)
                    .map(|t| t.block)
                    .ok_or_else(|| {
                        Error::new(
                            "unresolved_control_flow",
                            format!("computed target {address} is outside proven edges"),
                        )
                    })?
            }
            Terminator::Goto { target } => target,
            Terminator::Branch {
                condition,
                taken,
                fallthrough,
            } => {
                if value(condition, &values)?.value.0 != 0 {
                    taken
                } else {
                    fallthrough
                }
            }
            Terminator::Return { value: id } => {
                let (next, registers) = if let Some(state) = &function.return_states[at] {
                    let registers: BTreeMap<_, _> = state
                        .registers
                        .iter()
                        .map(|(&r, &id)| Ok((r, value(id, &values)?.value)))
                        .collect::<Result<_>>()?;
                    memory.registers = registers.clone();
                    (Some(value(state.target, &values)?.value), Some(registers))
                } else {
                    (None, None)
                };
                return Ok(Execution {
                    context: memory.context.clone(),
                    next,
                    registers,
                    memory: memory.memory.clone(),
                    stop: "returned",
                    returned: Some(value(id, &values)?),
                    blocks_executed: n + 1,
                    next_block: None,
                });
            }
        };
        previous = Some(at);
        at = target;
    }
    Ok(Execution {
        context: memory.context.clone(),
        next: None,
        registers: None,
        memory: memory.memory.clone(),
        stop: "block_budget",
        returned: None,
        blocks_executed: budget,
        next_block: Some(at),
    })
}
