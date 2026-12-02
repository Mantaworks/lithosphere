//! Evidence for entry-RSP-relative storage; it never changes aliasing or emitted effects.
use crate::{
    high::{Node, Source, Value},
    ir::{Binary, Register, Unary},
    memory, ssa,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Serialize)]
pub struct Slot {
    pub offset: String,
    pub width: u8,
    pub reads: Vec<Source>,
    pub writes: Vec<Source>,
    pub saved_register_pattern: Option<Register>,
}
#[derive(Debug, Serialize)]
pub struct Frame {
    pub relative_to: &'static str,
    pub slots: Vec<Slot>,
    pub unresolved_stack_accesses: usize,
    pub caveat: &'static str,
}
fn offset(id: usize, nodes: &[Node], active: &mut BTreeSet<usize>, depth: usize) -> Option<i64> {
    if depth > 64 || !active.insert(id) {
        return None;
    }
    let result = match &nodes[id].value {
        Value::EntryRegister {
            register: Register::Rsp | Register::Sp,
        } => Some(0),
        Value::Binary { op, left, right } if matches!(op, Binary::Add | Binary::Sub) => {
            let constant = |n: usize| {
                if let Value::Constant { value } = nodes[n].value {
                    Some(value.0 as i64)
                } else {
                    None
                }
            };
            if let Some(c) = constant(*right) {
                let base = offset(*left, nodes, active, depth + 1);
                base.and_then(|b| {
                    if *op == Binary::Add {
                        b.checked_add(c)
                    } else {
                        b.checked_sub(c)
                    }
                })
            } else if *op == Binary::Add {
                constant(*left)
                    .and_then(|c| offset(*right, nodes, active, depth + 1)?.checked_add(c))
            } else {
                None
            }
        }
        Value::Unary {
            op: Unary::ZeroExtend | Unary::Truncate,
            input,
        } if nodes[id].width == 64 && nodes[*input].width == 64 => {
            offset(*input, nodes, active, depth + 1)
        }
        Value::Phi { inputs, .. } => {
            let values: Vec<_> = inputs
                .iter()
                .filter(|p| p.value != id)
                .map(|p| offset(p.value, nodes, active, depth + 1))
                .collect();
            values
                .first()
                .copied()
                .flatten()
                .filter(|first| values.iter().all(|v| v == &Some(*first)))
        }
        _ => None,
    };
    active.remove(&id);
    result
}
fn references_stack(id: usize, nodes: &[Node]) -> bool {
    let mut seen = BTreeSet::new();
    let mut todo = vec![id];
    while let Some(n) = todo.pop() {
        if seen.insert(n) {
            if matches!(
                nodes[n].value,
                Value::EntryRegister {
                    register: Register::Rsp | Register::Sp
                }
            ) {
                return true;
            }
            todo.extend(nodes[n].value.inputs());
        }
    }
    false
}
pub fn inspect(function: &ssa::Function) -> crate::Result<Frame> {
    ssa::verify(function)?;
    let mut slots: BTreeMap<(i64, u8), Slot> = BTreeMap::new();
    let mut unresolved = 0;
    let mut record =
        |address: usize, width: u8, sources: Vec<Source>, write: bool, saved: Option<Register>| {
            if let Some(at) = offset(address, &function.nodes, &mut BTreeSet::new(), 0) {
                let slot = slots.entry((at, width)).or_insert_with(|| Slot {
                    offset: at.to_string(),
                    width,
                    reads: vec![],
                    writes: vec![],
                    saved_register_pattern: None,
                });
                if write {
                    slot.writes.extend(sources);
                    if saved.is_some() {
                        slot.saved_register_pattern = saved;
                    }
                } else {
                    slot.reads.extend(sources);
                }
            } else if references_stack(address, &function.nodes) {
                unresolved += 1;
            }
        };
    for node in &function.nodes {
        if let Value::Load { address, .. } = node.value {
            record(address, node.width, node.sources.clone(), false, None);
        }
    }
    if let Some(memory) = &function.memory {
        for version in &memory.versions {
            if let memory::Kind::Context {
                write:
                    memory::ContextWrite::Atomic {
                        address, operand, ..
                    },
                source,
                ..
            } = &version.effect
            {
                record(
                    *address,
                    function.nodes[*operand].width,
                    vec![source.clone()],
                    true,
                    None,
                );
            }

            if let memory::Kind::Context {
                write:
                    memory::ContextWrite::PackedMemory { address, .. }
                    | memory::ContextWrite::ShiftMemory { address, .. },
                source,
                ..
            } = &version.effect
            {
                record(*address, 128, vec![source.clone()], false, None);
            }
            if let memory::Kind::Context {
                write: memory::ContextWrite::Transfer { address, store, .. },
                source,
                ..
            } = &version.effect
            {
                record(*address, 128, vec![source.clone()], *store, None);
            }
            if let memory::Kind::Store {
                address,
                width,
                value,
                source,
                ..
            } = &version.effect
            {
                let saved = if let Value::EntryRegister { register } = function.nodes[*value].value
                {
                    Some(register)
                } else {
                    None
                };
                record(*address, *width, vec![source.clone()], true, saved);
            }
        }
    }
    Ok(Frame{relative_to:if function.architecture.is_x86(){"entry_rsp"}else{"entry_sp"},slots:slots.into_values().collect(),unresolved_stack_accesses:unresolved,caveat:"Save/restore patterns are evidence, not a proof of independent locals; pointer aliases remain conservative"})
}
