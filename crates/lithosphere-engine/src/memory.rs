//! Conservative ordered memory/context SSA. State versions are never integers.
use crate::{
    high::{Node, Source, Value},
    ir::Register,
    ssa, Address, Error, Result,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize)]
pub struct Input {
    pub predecessor: Option<usize>,
    pub version: usize,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContextWrite {
    Neon {
        operation: crate::neon::Operation,
        vector_bits: u16,
        lane_width: u8,
        destination: crate::vector::Register,
        sources: Vec<crate::vector::Register>,
    },
    Syscall {
        continuation: Address,
        registers: BTreeMap<Register, usize>,
    },
    Trap {
        class: crate::system::Trap,
    },
    Atomic {
        operation: crate::atomic::Operation,
        address: usize,
        operand: usize,
        expected: usize,
    },
    Fence {
        ordering: crate::atomic::Fence,
    },
    PackedMemory {
        operation: crate::vector::PackedOperation,
        lane_width: u8,
        destination: crate::vector::Register,
        address: usize,
    },
    ShiftDynamic {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        count: usize,
    },
    ShiftMemory {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        address: usize,
    },

    Transfer {
        register: crate::vector::Register,
        address: usize,
        store: bool,
        aligned: bool,
    },
    Shift {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        count: u8,
    },
    Packed {
        operation: crate::vector::PackedOperation,
        lane_width: u8,
        destination: crate::vector::Register,
        source: crate::vector::Register,
    },
    Copy {
        destination: crate::vector::Register,
        source: crate::vector::Register,
        destination_offset: u16,
        source_offset: u16,
        width: u16,
    },
    Vector {
        register: crate::vector::Register,
        offset: u16,
        value: usize,
    },
    Zero {
        register: crate::vector::Register,
        start: u16,
        end: u16,
    },
    Mxcsr {
        value: usize,
    },
}
impl ContextWrite {
    pub(crate) fn inputs(&self) -> Vec<usize> {
        match self {
            Self::Syscall { registers, .. } => registers.values().copied().collect(),
            Self::Trap { .. } => vec![],
            Self::Atomic {
                address,
                operand,
                expected,
                ..
            } => vec![*address, *operand, *expected],
            Self::Fence { .. } => vec![],
            Self::Transfer { address, .. }
            | Self::PackedMemory { address, .. }
            | Self::ShiftMemory { address, .. } => vec![*address],
            Self::ShiftDynamic { count, .. } => vec![*count],
            Self::Vector { value, .. } | Self::Mxcsr { value } => vec![*value],
            Self::Neon { .. }
            | Self::Shift { .. }
            | Self::Packed { .. }
            | Self::Zero { .. }
            | Self::Copy { .. } => {
                vec![]
            }
        }
    }
    fn remap(&mut self, map: &BTreeMap<usize, usize>) {
        match self {
            Self::Syscall { registers, .. } => {
                for id in registers.values_mut() {
                    *id = map[id];
                }
            }
            Self::Trap { .. } => {}
            Self::Atomic {
                address,
                operand,
                expected,
                ..
            } => {
                *address = map[address];
                *operand = map[operand];
                *expected = map[expected];
            }
            Self::Fence { .. } => {}
            Self::Transfer { address, .. }
            | Self::PackedMemory { address, .. }
            | Self::ShiftMemory { address, .. } => *address = map[address],
            Self::ShiftDynamic { count, .. } => *count = map[count],
            Self::Vector { value, .. } | Self::Mxcsr { value } => *value = map[value],
            Self::Neon { .. }
            | Self::Shift { .. }
            | Self::Packed { .. }
            | Self::Zero { .. }
            | Self::Copy { .. } => (),
        }
    }
    fn validate(&self, nodes: &[Node]) -> Result<()> {
        match self {
            Self::Neon {
                operation,
                vector_bits,
                lane_width,
                sources,
                ..
            } => crate::neon::validate(*operation, *vector_bits, *lane_width, sources.len()),
            Self::Trap { .. } => Ok(()),
            Self::Syscall { registers, .. } => {
                if registers.len() == 16
                    && registers
                        .values()
                        .all(|&id| nodes.get(id).is_some_and(|n| n.width == 64))
                {
                    Ok(())
                } else {
                    Err(Error::new(
                        "invalid_memory_ssa",
                        "system boundary needs full GPR input snapshot",
                    ))
                }
            }
            Self::Fence { .. } => Ok(()),
            Self::Atomic {
                address,
                operand,
                expected,
                ..
            } => {
                validate_address(nodes, *address)?;
                let width = nodes
                    .get(*operand)
                    .ok_or_else(|| Error::new("invalid_memory_ssa", "missing atomic input"))?
                    .width;
                crate::atomic::validate(width)?;
                if nodes.get(*expected).is_some_and(|n| n.width == width) {
                    Ok(())
                } else {
                    Err(Error::new(
                        "invalid_memory_ssa",
                        "atomic operand width mismatch",
                    ))
                }
            }
            Self::ShiftDynamic {
                operation,
                lane_width,
                count,
                ..
            } => {
                crate::vector::validate_shift(*operation, *lane_width)?;
                if nodes.get(*count).is_some_and(|n| n.width == 64) {
                    Ok(())
                } else {
                    Err(Error::new(
                        "invalid_memory_ssa",
                        "packed count requires64bits",
                    ))
                }
            }
            Self::ShiftMemory {
                operation,
                lane_width,
                address,
                ..
            } => {
                crate::vector::validate_shift(*operation, *lane_width)?;
                validate_address(nodes, *address)
            }
            Self::PackedMemory {
                operation,
                lane_width,
                address,
                ..
            } => {
                crate::vector::validate_packed_operation(*operation, *lane_width)?;
                validate_address(nodes, *address)
            }
            Self::Transfer { address, .. } => {
                if nodes.get(*address).is_some_and(|n| n.width == 64) {
                    Ok(())
                } else {
                    Err(Error::new(
                        "invalid_memory_ssa",
                        "vector transfer requires64-bit address",
                    ))
                }
            }
            Self::Shift {
                operation,
                lane_width,
                ..
            } => crate::vector::validate_shift(*operation, *lane_width),
            Self::Packed {
                operation,
                lane_width,
                ..
            } => crate::vector::validate_packed_operation(*operation, *lane_width),
            Self::Copy {
                destination_offset,
                source_offset,
                width,
                ..
            } => crate::vector::validate_copy(*destination_offset, *source_offset, *width),
            Self::Vector { offset, value, .. } => {
                let node = nodes.get(*value).ok_or_else(|| {
                    Error::new("invalid_memory_ssa", "missing vector write value")
                })?;
                crate::vector::validate_slice(*offset, node.width)
            }
            Self::Zero { start, end, .. } => crate::vector::validate_range(&(*start..*end)),
            Self::Mxcsr { value } if nodes.get(*value).is_some_and(|node| node.width == 32) => {
                Ok(())
            }
            Self::Mxcsr { .. } => Err(Error::new(
                "invalid_memory_ssa",
                "MXCSR write must be 32 bits",
            )),
        }
    }
}
fn validate_address(nodes: &[Node], address: usize) -> Result<()> {
    if nodes.get(address).is_some_and(|n| n.width == 64) {
        Ok(())
    } else {
        Err(Error::new(
            "invalid_memory_ssa",
            "vector memory requires64-bit address",
        ))
    }
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    Context {
        previous: usize,
        write: ContextWrite,
        source: Source,
    },
    Call {
        previous: usize,
        target: usize,
        return_to: Address,
        registers: BTreeMap<Register, usize>,
        source: Source,
    },
    Entry,
    Phi {
        inputs: Vec<Input>,
    },
    Store {
        previous: usize,
        address: usize,
        width: u8,
        value: usize,
        source: Source,
    },
}
#[derive(Debug, Clone, Serialize)]
pub struct Version {
    pub id: usize,
    pub block: Option<usize>,
    pub effect: Kind,
}
#[derive(Debug, Clone, Serialize)]
pub struct Graph {
    pub versions: Vec<Version>,
    pub block_inputs: Vec<usize>,
    pub block_outputs: Vec<usize>,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Effect {
    Context { version: usize },
    Value { id: usize },
    Store { version: usize },
    Call { version: usize },
}
pub(crate) struct Builder {
    pub graph: Graph,
    pub events: Vec<Effect>,
    pub block: Option<usize>,
}
impl Builder {
    pub fn context(
        &mut self,
        previous: usize,
        write: ContextWrite,
        source: Source,
    ) -> Result<usize> {
        if self.graph.versions.len() >= 16_384 {
            return Err(Error::new(
                "analysis_limit",
                "state version budget exceeded",
            ));
        }
        let id = self.graph.versions.len();
        self.graph.versions.push(Version {
            id,
            block: self.block,
            effect: Kind::Context {
                previous,
                write,
                source,
            },
        });
        self.events.push(Effect::Context { version: id });
        Ok(id)
    }
    pub fn call(
        &mut self,
        previous: usize,
        target: usize,
        return_to: Address,
        registers: BTreeMap<Register, usize>,
        source: Source,
    ) -> Result<usize> {
        if self.graph.versions.len() >= 16_384 {
            return Err(Error::new(
                "analysis_limit",
                "memory version budget exceeded",
            ));
        }
        let id = self.graph.versions.len();
        self.graph.versions.push(Version {
            id,
            block: self.block,
            effect: Kind::Call {
                previous,
                target,
                return_to,
                registers,
                source,
            },
        });
        self.events.push(Effect::Call { version: id });
        Ok(id)
    }
    pub fn new(blocks: usize, entry: usize) -> Self {
        let mut versions = vec![Version {
            id: 0,
            block: None,
            effect: Kind::Entry,
        }];
        for block in 0..blocks {
            versions.push(Version {
                id: versions.len(),
                block: Some(block),
                effect: Kind::Phi {
                    inputs: if block == entry {
                        vec![Input {
                            predecessor: None,
                            version: 0,
                        }]
                    } else {
                        vec![]
                    },
                },
            });
        }
        Self {
            graph: Graph {
                versions,
                block_inputs: (1..=blocks).collect(),
                block_outputs: vec![0; blocks],
            },
            events: vec![],
            block: None,
        }
    }
    pub fn store(
        &mut self,
        previous: usize,
        address: usize,
        width: u8,
        value: usize,
        source: Source,
    ) -> Result<usize> {
        if self.graph.versions.len() >= 16_384 {
            return Err(Error::new(
                "analysis_limit",
                "memory version budget exceeded",
            ));
        }
        let id = self.graph.versions.len();
        self.graph.versions.push(Version {
            id,
            block: self.block,
            effect: Kind::Store {
                previous,
                address,
                width,
                value,
                source,
            },
        });
        self.events.push(Effect::Store { version: id });
        Ok(id)
    }
    pub fn finish_block(&mut self, block: usize, version: usize, successors: &[usize]) {
        self.graph.block_outputs[block] = version;
        for &to in successors {
            let input = self.graph.block_inputs[to];
            let Kind::Phi { inputs } = &mut self.graph.versions[input].effect else {
                unreachable!()
            };
            inputs.push(Input {
                predecessor: Some(block),
                version,
            });
        }
    }
}
impl Graph {
    pub(crate) fn value_roots(&self) -> Vec<usize> {
        self.versions
            .iter()
            .flat_map(|v| match &v.effect {
                Kind::Context { write, .. } => write.inputs(),
                Kind::Store { address, value, .. } => vec![*address, *value],
                Kind::Call {
                    target, registers, ..
                } => std::iter::once(*target)
                    .chain(registers.values().copied())
                    .collect(),
                _ => vec![],
            })
            .collect()
    }
    pub(crate) fn remap(&mut self, map: &BTreeMap<usize, usize>) {
        for v in &mut self.versions {
            if let Kind::Context { write, .. } = &mut v.effect {
                write.remap(map);
            }
            if let Kind::Call {
                target, registers, ..
            } = &mut v.effect
            {
                *target = map[target];
                for id in registers.values_mut() {
                    *id = map[id];
                }
            }
            if let Kind::Store { address, value, .. } = &mut v.effect {
                *address = map[address];
                *value = map[value];
            }
        }
    }
}
pub fn verify(function: &ssa::Function) -> Result<()> {
    let Some(memory) = &function.memory else {
        for (body, effects) in function.bodies.iter().zip(&function.effects) {
            let expected: Vec<_> = body.iter().map(|&id| Effect::Value { id }).collect();
            if &expected != effects {
                return Err(Error::new(
                    "invalid_memory_ssa",
                    "scalar effect order differs from value order",
                ));
            }
        }
        return Ok(());
    };
    let blocks = function.graph.blocks.len();
    let values = &function.nodes;
    if memory.block_inputs.len() != blocks
        || memory.block_outputs.len() != blocks
        || function.effects.len() != blocks
        || memory.versions.len() > 16_384
    {
        return Err(Error::new(
            "invalid_memory_ssa",
            "memory graph dimensions/budgets differ",
        ));
    }
    let dominates = |version: usize, at: Option<usize>| -> bool {
        let Some(v) = memory.versions.get(version) else {
            return false;
        };
        match (v.block, at) {
            (None, _) => true,
            (Some(a), Some(b)) => function.graph.dominators[b].contains(&a),
            _ => false,
        }
    };
    for (id, version) in memory.versions.iter().enumerate() {
        if version.id != id || version.block.is_some_and(|b| b >= blocks) {
            return Err(Error::new(
                "invalid_memory_ssa",
                "version identity/block invalid",
            ));
        }
        match &version.effect {
            Kind::Context {
                previous, write, ..
            } => {
                if !function.machine_state
                    || !function.calls
                    || !dominates(*previous, version.block)
                {
                    return Err(Error::new(
                        "invalid_memory_ssa",
                        "context write lacks program state/dominance",
                    ));
                }
                write.validate(values)?;
            }
            Kind::Call {
                previous,
                target,
                registers,
                ..
            } => {
                if !function.machine_state
                    || !function.calls
                    || registers.len() != function.architecture.registers().len()
                    || registers
                        .keys()
                        .any(|r| !function.architecture.registers().contains(r))
                    || std::iter::once(target)
                        .chain(registers.values())
                        .any(|&id| id >= values.len() || values[id].width != 64)
                    || !dominates(*previous, version.block)
                {
                    return Err(Error::new(
                        "invalid_memory_ssa",
                        "call inputs/context invalid",
                    ));
                }
            }
            Kind::Entry if id != 0 || version.block.is_some() => {
                return Err(Error::new("invalid_memory_ssa", "unexpected memory entry"))
            }
            Kind::Phi { inputs } => {
                let block = version
                    .block
                    .ok_or_else(|| Error::new("invalid_memory_ssa", "memory phi lacks block"))?;
                if memory.block_inputs[block] != id {
                    return Err(Error::new(
                        "invalid_memory_ssa",
                        "memory phi is not the block input",
                    ));
                }
                let mut expected: BTreeSet<_> = function.graph.blocks[block]
                    .predecessors
                    .iter()
                    .copied()
                    .map(Some)
                    .collect();
                if block == function.graph.entry {
                    expected.insert(None);
                }
                let actual: BTreeSet<_> = inputs.iter().map(|p| p.predecessor).collect();
                if actual != expected || actual.len() != inputs.len() {
                    return Err(Error::new(
                        "invalid_memory_ssa",
                        "memory phi predecessors differ",
                    ));
                }
                for input in inputs {
                    if !dominates(input.version, input.predecessor)
                        || input.version != input.predecessor.map_or(0, |p| memory.block_outputs[p])
                    {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "memory edge version/dominance differs",
                        ));
                    }
                }
            }
            Kind::Store {
                previous,
                address,
                width,
                value,
                ..
            } if !matches!(width, 8 | 16 | 32 | 64)
                || *address >= values.len()
                || *value >= values.len()
                || values[*address].width != 64
                || values[*value].width != *width
                || !dominates(*previous, version.block) =>
            {
                return Err(Error::new(
                    "invalid_memory_ssa",
                    "store width/value/version mismatch",
                ));
            }
            _ => {}
        }
    }
    let mut stores = BTreeSet::new();
    for block in 0..blocks {
        let mut current = memory.block_inputs[block];
        if current >= memory.versions.len()
            || memory.versions[current].block != Some(block)
            || !matches!(memory.versions[current].effect, Kind::Phi { .. })
        {
            return Err(Error::new(
                "invalid_memory_ssa",
                "invalid incoming memory version",
            ));
        }
        let mut seen_values = BTreeSet::new();
        let ordered_values: Vec<_> = function.effects[block]
            .iter()
            .filter_map(|effect| {
                if let Effect::Value { id } = effect {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        if ordered_values != function.bodies[block]
            || ordered_values.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::new(
                "invalid_memory_ssa",
                "ordered values differ from canonical body order",
            ));
        }
        let defined = |value: usize, seen: &BTreeSet<usize>| -> bool {
            if value >= values.len() {
                return false;
            }
            match function.value_blocks[value] {
                None => true,
                Some(b) if b == block => {
                    matches!(values[value].value, Value::Phi { .. }) || seen.contains(&value)
                }
                Some(b) => function.graph.dominators[block].contains(&b),
            }
        };
        for effect in &function.effects[block] {
            match effect {
                Effect::Value { id } => {
                    if *id >= values.len()
                        || function.value_blocks[*id] != Some(block)
                        || seen_values.contains(id)
                        || values[*id]
                            .value
                            .inputs()
                            .iter()
                            .any(|&input| !defined(input, &seen_values))
                    {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "invalid or reordered value effect",
                        ));
                    }
                    if let Value::Load { address, version } = values[*id].value {
                        if version != current || !defined(address, &seen_values) {
                            return Err(Error::new(
                                "invalid_memory_ssa",
                                "load moved across its address/store dependencies",
                            ));
                        }
                    }
                    if let Value::Divide { version, .. }
                    | Value::Float { version, .. }
                    | Value::FloatIntrinsic { version, .. }
                    | Value::AtomicOld { version }
                    | Value::SystemRegister { version, .. }
                    | Value::ContextRead { version, .. } = values[*id].value
                    {
                        if version != current {
                            return Err(Error::new(
                                "invalid_memory_ssa",
                                "trapping/context value moved across its ordering anchor",
                            ));
                        }
                    }
                    if let Value::CallRegister { version, .. } = values[*id].value {
                        if version != current
                            || !matches!(memory.versions[version].effect, Kind::Call { .. })
                        {
                            return Err(Error::new(
                                "invalid_memory_ssa",
                                "call output moved across its effect",
                            ));
                        }
                    }
                    seen_values.insert(*id);
                }
                Effect::Context { version } => {
                    let v = memory.versions.get(*version).ok_or_else(|| {
                        Error::new("invalid_memory_ssa", "missing ordered context write")
                    })?;
                    let Kind::Context {
                        previous, write, ..
                    } = &v.effect
                    else {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "non-context used as context write",
                        ));
                    };
                    if v.block != Some(block)
                        || *previous != current
                        || write
                            .inputs()
                            .iter()
                            .any(|&value| !defined(value, &seen_values))
                        || !stores.insert(*version)
                    {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "context write reordered or duplicated",
                        ));
                    }
                    current = *version;
                }
                Effect::Call { version } => {
                    let Some(v) = memory.versions.get(*version) else {
                        return Err(Error::new("invalid_memory_ssa", "missing ordered call"));
                    };
                    let Kind::Call {
                        previous,
                        target,
                        registers,
                        ..
                    } = &v.effect
                    else {
                        return Err(Error::new("invalid_memory_ssa", "non-call used as call"));
                    };
                    if v.block != Some(block)
                        || *previous != current
                        || !defined(*target, &seen_values)
                        || registers.values().any(|&id| !defined(id, &seen_values))
                        || !stores.insert(*version)
                    {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "call reordered or duplicated",
                        ));
                    }
                    current = *version;
                }
                Effect::Store { version } => {
                    let Some(v) = memory.versions.get(*version) else {
                        return Err(Error::new("invalid_memory_ssa", "missing ordered store"));
                    };
                    let Kind::Store {
                        previous,
                        address,
                        value,
                        ..
                    } = v.effect
                    else {
                        return Err(Error::new("invalid_memory_ssa", "non-store used as store"));
                    };
                    if v.block != Some(block)
                        || previous != current
                        || !defined(address, &seen_values)
                        || !defined(value, &seen_values)
                        || !stores.insert(*version)
                    {
                        return Err(Error::new(
                            "invalid_memory_ssa",
                            "store reordered or duplicated",
                        ));
                    }
                    current = *version;
                }
            }
        }
        if current != memory.block_outputs[block]
            || seen_values != function.bodies[block].iter().copied().collect()
        {
            return Err(Error::new(
                "invalid_memory_ssa",
                "block output/effect set differs",
            ));
        }
    }
    if stores.len()
        != memory
            .versions
            .iter()
            .filter(|v| {
                matches!(
                    v.effect,
                    Kind::Store { .. } | Kind::Call { .. } | Kind::Context { .. }
                )
            })
            .count()
    {
        return Err(Error::new(
            "invalid_memory_ssa",
            "store disappeared from ordered effects",
        ));
    }
    Ok(())
}
pub(crate) fn remap_effects(effects: &[Effect], map: &BTreeMap<usize, usize>) -> Vec<Effect> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Context { version } => Some(Effect::Context { version: *version }),
            Effect::Value { id } => map.get(id).map(|&id| Effect::Value { id }),
            Effect::Store { version } => Some(Effect::Store { version: *version }),
            Effect::Call { version } => Some(Effect::Call { version: *version }),
        })
        .collect()
}
pub(crate) fn is_load(node: &Node) -> bool {
    matches!(node.value, Value::Load { .. })
}

/// Values whose observable faults must survive dead result elimination.
pub(crate) fn may_trap(node: &Node) -> bool {
    is_load(node)
        || matches!(
            node.value,
            Value::Divide { .. }
                | Value::ContextRead { .. }
                | Value::Float { .. }
                | Value::FloatIntrinsic { .. }
                | Value::AtomicOld { .. }
                | Value::SystemRegister { .. }
        )
}
