//! Conditional tail contracts and conservative machine-frame evidence.
use super::*;

#[derive(Clone, Debug, Serialize)]
pub struct TailFrame {
    pub stack_pointer_offset: Option<String>,
    pub preserved_registers: Vec<Register>,
    pub unproven_registers: Vec<Register>,
    pub return_slot: &'static str,
    pub compatible: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct TailCandidate {
    pub target: Location,
    pub summary_available: bool,
    pub arguments: Vec<CallArgument>,
    pub return_claims: Vec<Claim>,
}
#[derive(Clone, Debug, Serialize)]
pub struct TailTransfer {
    pub source: Source,
    pub frame: TailFrame,
    pub candidates: Vec<TailCandidate>,
}
pub(super) fn targets(f: &ssa::Function) -> impl Iterator<Item = &Location> {
    f.terminators.iter().flat_map(|term| match term {
        ssa::Terminator::TailTransfer { targets, .. } => targets.as_slice(),
        _ => &[],
    })
}

fn identity(
    f: &ssa::Function,
    id: usize,
    register: Register,
    active: &mut BTreeSet<usize>,
    depth: usize,
    probe: &mut dyn FnMut() -> bool,
) -> bool {
    if depth > 64 || !probe() || !active.insert(id) || f.nodes[id].width != 64 {
        return false;
    }
    let result = match &f.nodes[id].value {
        Value::EntryRegister { register: r } => *r == register,
        Value::Unary {
            op: Unary::Truncate | Unary::ZeroExtend,
            input,
        } if f.nodes[*input].width == 64 => identity(f, *input, register, active, depth + 1, probe),
        Value::Phi { inputs, .. } => {
            let mut count = 0;
            let valid = inputs.iter().filter(|p| p.value != id).all(|p| {
                count += 1;
                identity(f, p.value, register, active, depth + 1, probe)
            });
            count > 0 && valid
        }
        Value::Select {
            when_true,
            when_false,
            ..
        } => {
            identity(f, *when_true, register, active, depth + 1, probe)
                && identity(f, *when_false, register, active, depth + 1, probe)
        }
        Value::Load { address, version } => stored_value(
            f,
            *version,
            (*address, 64),
            &mut BTreeSet::new(),
            0,
            probe,
            &mut BTreeMap::new(),
        )
        .is_some_and(|value| identity(f, value, register, active, depth + 1, probe)),
        _ => false,
    };
    active.remove(&id);
    result
}

// Prove the original entry return slot is untouched on every incoming memory
// path. An independent pointer may alias it; a call may write through one.
fn slot_untouched(
    f: &ssa::Function,
    version: usize,
    active: &mut BTreeSet<usize>,
    depth: usize,
    probe: &mut dyn FnMut() -> bool,
) -> bool {
    if depth > 64 || !probe() || !active.insert(version) {
        return false;
    }
    let result = match f
        .memory
        .as_ref()
        .and_then(|m| m.versions.get(version))
        .map(|v| &v.effect)
    {
        Some(memory::Kind::Entry) => true,
        Some(memory::Kind::Context {
            previous,
            write:
                memory::ContextWrite::Transfer {
                    address,
                    store: true,
                    ..
                },
            ..
        }) => plain_affine(f, *address, 0, &mut BTreeSet::new(), probe)
            .filter(|(r, _)| *r == f.architecture.stack_pointer())
            .is_some_and(|(_, offset)| {
                (offset >= 8 || offset.checked_add(16).is_some_and(|end| end <= 0))
                    && slot_untouched(f, *previous, active, depth + 1, probe)
            }),
        Some(memory::Kind::Context {
            write:
                memory::ContextWrite::Atomic { .. }
                | memory::ContextWrite::Fence { .. }
                | memory::ContextWrite::Syscall { .. }
                | memory::ContextWrite::Trap { .. },
            ..
        }) => false,
        Some(memory::Kind::Context { previous, .. }) => {
            slot_untouched(f, *previous, active, depth + 1, probe)
        }
        Some(memory::Kind::Phi { inputs }) => {
            !inputs.is_empty()
                && inputs
                    .iter()
                    .all(|p| slot_untouched(f, p.version, active, depth + 1, probe))
        }
        Some(memory::Kind::Store {
            previous,
            address,
            width,
            ..
        }) => plain_affine(f, *address, 0, &mut BTreeSet::new(), probe)
            .filter(|(r, _)| *r == f.architecture.stack_pointer())
            .is_some_and(|(_, offset)| {
                (offset >= 8
                    || offset
                        .checked_add((i64::from(*width) + 7) / 8)
                        .is_some_and(|end| end <= 0))
                    && slot_untouched(f, *previous, active, depth + 1, probe)
            }),
        _ => false,
    };
    active.remove(&version);
    result
}
pub(super) fn frames(f: &ssa::Function, work: &mut Work<'_>) -> Result<BTreeMap<usize, TailFrame>> {
    let mut out = BTreeMap::new();
    for (block, term) in f.terminators.iter().enumerate() {
        let ssa::Terminator::TailTransfer { state, .. } = term else {
            continue;
        };
        if !work.step()? {
            break;
        }
        let mut probe = || work.step().unwrap_or(false);
        let offset = plain_affine(
            f,
            state.registers[&f.architecture.stack_pointer()],
            0,
            &mut BTreeSet::new(),
            &mut probe,
        )
        .filter(|(r, _)| *r == f.architecture.stack_pointer())
        .map(|(_, offset)| offset);
        let (preserved_registers, unproven_registers): (Vec<_>, Vec<_>) = profile(f)
            .preserved()
            .iter()
            .copied()
            .filter(|r| *r != f.architecture.stack_pointer())
            .partition(|r| {
                identity(
                    f,
                    state.registers[r],
                    *r,
                    &mut BTreeSet::new(),
                    0,
                    &mut probe,
                )
            });
        let slot = if !f.architecture.is_x86() {
            state.registers.get(&Register::X30).is_some_and(|&n| {
                identity(f, n, Register::X30, &mut BTreeSet::new(), 0, &mut probe)
            })
        } else {
            f.memory.as_ref().is_some_and(|m| {
                slot_untouched(
                    f,
                    m.block_outputs[block],
                    &mut BTreeSet::new(),
                    0,
                    &mut probe,
                )
            })
        };
        out.insert(
            block,
            TailFrame {
                stack_pointer_offset: offset.map(|n| n.to_string()),
                compatible: offset == Some(0) && unproven_registers.is_empty() && slot,
                preserved_registers,
                unproven_registers,
                return_slot: if slot {
                    "proven_unchanged"
                } else {
                    "not_proven"
                },
            },
        );
    }
    Ok(out)
}
fn result_type<'a>(s: &Signature, catalogs: &'a BTreeMap<String, Catalog>) -> Option<&'a TypeId> {
    let c = catalog(catalogs, &s.ty)?;
    match &c.resolve(&s.ty).ok()?.kind {
        Kind::Function { result, .. } => Some(result),
        _ => None,
    }
}
fn is_void(catalogs: &BTreeMap<String, Catalog>, ty: &str) -> bool {
    catalog(catalogs, ty)
        .and_then(|c| c.resolve(ty).ok())
        .is_some_and(|t| matches!(t.kind, Kind::Void))
}
pub(super) fn return_contracts(
    functions: &[&ssa::Function],
    signatures: &[Vec<Signature>],
    catalogs: &BTreeMap<String, Catalog>,
    entries: &BTreeMap<(String, Address), usize>,
    frames: &[BTreeMap<usize, TailFrame>],
    work: &mut Work<'_>,
) -> Result<Vec<BTreeSet<Claim>>> {
    let mut out = vec![BTreeSet::new(); functions.len()];
    for (i, ss) in signatures.iter().enumerate() {
        for s in ss {
            if let Some(ty) = result_type(s, catalogs) {
                out[i].insert(claim(ty, s.authority.clone(), "declared return contract"));
            }
        }
    }
    let mut changed = true;
    while changed && work.complete {
        changed = false;
        for (i, f) in functions.iter().enumerate() {
            // A void declaration can intentionally discard the target's result.
            let selected = signatures[i]
                .iter()
                .rev()
                .find(|s| s.authority == Authority::Analyst)
                .or_else(|| signatures[i].first());
            if selected
                .and_then(|s| result_type(s, catalogs))
                .is_some_and(|ty| is_void(catalogs, ty))
            {
                continue;
            }
            for (block, term) in f.terminators.iter().enumerate() {
                if !frames[i].get(&block).is_some_and(|f| f.compatible) {
                    continue;
                }
                let ssa::Terminator::TailTransfer { targets, .. } = term else {
                    continue;
                };
                for target in targets {
                    if !work.step()? {
                        return Ok(out);
                    }
                    let Some(&j) = entries.get(&address_key(target)) else {
                        continue;
                    };
                    for c in out[j].clone() {
                        if !work.step()? {
                            return Ok(out);
                        }
                        changed |=
                            out[i].insert(claim(&c.ty, c.authority, "tail target return contract"));
                    }
                }
            }
        }
    }
    Ok(out)
}
pub(super) struct Context<'a> {
    pub entries: &'a BTreeMap<(String, Address), usize>,
    pub needed: &'a [BTreeMap<Register, u8>],
    pub signatures: &'a [Vec<Signature>],
    pub returns: &'a [BTreeSet<Claim>],
    pub catalogs: &'a BTreeMap<String, Catalog>,
}
pub(super) fn inspect(
    f: &ssa::Function,
    context: &Context<'_>,
    frames: &BTreeMap<usize, TailFrame>,
    claims: &mut [BTreeSet<Claim>],
    conflicts: &mut Vec<Conflict>,
    work: &mut Work<'_>,
) -> Result<Vec<TailTransfer>> {
    let mut out = vec![];
    for (block, term) in f.terminators.iter().enumerate() {
        let ssa::Terminator::TailTransfer { state, targets } = term else {
            continue;
        };
        let Some(frame) = frames.get(&block) else {
            continue;
        };
        let source = Source {
            location: f.instruction_locations[*f.graph.blocks[block].instructions.last().unwrap()]
                .clone(),
            operation: 0,
        };
        let mut candidates = vec![];
        for target in targets {
            if !work.step()? {
                break;
            }
            let j = context.entries.get(&address_key(target)).copied();
            let regs: Vec<_> = j.map_or_else(
                || profile(f).arguments().to_vec(),
                |j| context.needed[j].keys().copied().collect(),
            );
            let mut arguments = vec![];
            for register in regs {
                let value = state.registers[&register];
                let mut argument_claims = BTreeSet::new();
                if let Some(j) = j {
                    for s in &context.signatures[j] {
                        for binding in &s.bindings {
                            if !work.step()? {
                                break;
                            }
                            if binding.pieces.iter().any(|p| p.register == register) {
                                let c = claim(
                                    &binding.ty,
                                    s.authority.clone(),
                                    "tail target parameter contract",
                                );
                                claims[value].insert(c.clone());
                                argument_claims.insert(c);
                            }
                        }
                    }
                }
                arguments.push(CallArgument {
                    register,
                    value,
                    claims: argument_claims.into_iter().collect(),
                });
            }
            let return_claims: Vec<_> =
                j.map_or_else(Vec::new, |j| context.returns[j].iter().cloned().collect());
            // Retain both contracts. This is a review conflict, never a rewrite
            // of machine state or an inferred cast to make types agree.
            if frame.compatible {
                if let Some(&i) = context.entries.get(&address_key(&f.entry)) {
                    for s in &context.signatures[i] {
                        let Some(own) = result_type(s, context.catalogs) else {
                            continue;
                        };
                        if is_void(context.catalogs, own) {
                            continue;
                        }
                        for c in &return_claims {
                            if !work.step()? {
                                break;
                            }
                            if let (Some(left), Some(right)) = (
                                catalog(context.catalogs, own),
                                catalog(context.catalogs, &c.ty),
                            ) {
                                if !compatible(left, own, right, &c.ty, &mut BTreeSet::new(), 0) {
                                    conflicts.push(Conflict { code: "tail_return_contract_disagreement".into(), entry: f.entry.clone(), register: Some(f.architecture.result()), declarations: vec![own.clone(), c.ty.clone()], message: format!("tail target {} has an incompatible declared return contract; both claims are retained", target.address), action: "Review caller and target declarations against the mapped transfer; canonical machine output is unchanged".into() });
                                }
                            }
                        }
                    }
                }
            }
            candidates.push(TailCandidate {
                target: target.clone(),
                summary_available: j.is_some(),
                arguments,
                return_claims,
            });
        }
        out.push(TailTransfer {
            source,
            frame: frame.clone(),
            candidates,
        });
    }
    Ok(out)
}
