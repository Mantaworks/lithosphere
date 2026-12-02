//! Small proven branch domains, derived from effects rather than assembly text.
use super::*;

#[derive(Clone, Debug, Serialize)]
pub struct GuardProof {
    pub comparison: Location,
    pub branch: Location,
    pub successor: Location,
    pub taken: bool,
    pub slice: RegisterSlice,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_extended_at: Option<Location>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spill_reload: Option<SpillReload>,
    pub values: Vec<Address>,
    pub condition: Expr,
    pub method: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct SpillReload {
    pub copy: Location,
    pub store: Location,
    pub reload: Location,
    pub destination: Register,
}
type Slice = (Register, u8, u8);
type Domain = Option<BTreeSet<u64>>; // None is unconstrained; an empty set is impossible.
fn key(slice: RegisterSlice) -> Slice {
    (slice.register, slice.width, slice.offset)
}
fn expand(
    expr: &Expr,
    temps: &BTreeMap<u16, Expr>,
    flags: &BTreeMap<Flag, Expr>,
    work: &mut Work<'_>,
    nodes: &mut usize,
    depth: usize,
) -> Result<Option<Expr>> {
    work.step()?;
    *nodes += 1;
    if *nodes > 256 || depth > 16 {
        return Ok(None);
    }
    Ok(Some(match expr {
        Expr::Temp { id } => {
            let Some(value) = temps.get(id) else {
                return Ok(None);
            };
            return expand(
                value,
                &BTreeMap::new(),
                &BTreeMap::new(),
                work,
                nodes,
                depth + 1,
            );
        }
        Expr::Flag { flag } => {
            let Some(value) = flags.get(flag) else {
                return Ok(None);
            };
            return expand(
                value,
                &BTreeMap::new(),
                &BTreeMap::new(),
                work,
                nodes,
                depth + 1,
            );
        }
        Expr::Load { .. }
        | Expr::Divide { .. }
        | Expr::Vector { .. }
        | Expr::Mxcsr
        | Expr::Float { .. }
        | Expr::FloatIntrinsic { .. } => return Ok(None),
        Expr::Constant { .. } | Expr::Register { .. } => expr.clone(),
        Expr::Unary { op, width, value } => {
            let Some(value) = expand(value, temps, flags, work, nodes, depth + 1)? else {
                return Ok(None);
            };
            Expr::unary(*op, *width, value)
        }
        Expr::Binary { op, left, right } => {
            let Some(left) = expand(left, temps, flags, work, nodes, depth + 1)? else {
                return Ok(None);
            };
            let Some(right) = expand(right, temps, flags, work, nodes, depth + 1)? else {
                return Ok(None);
            };
            Expr::binary(*op, left, right)
        }
    }))
}
fn slices(expr: &Expr, found: &mut BTreeMap<Slice, RegisterSlice>) {
    match expr {
        Expr::Register { slice } if slice.offset == 0 && matches!(slice.width, 32 | 64) => {
            found.insert(key(*slice), *slice);
        }
        Expr::Unary { value, .. } => slices(value, found),
        Expr::Binary { left, right, .. } => {
            slices(left, found);
            slices(right, found);
        }
        _ => (),
    }
}
fn constant(expr: &Expr, width: u8) -> Option<u64> {
    match expr {
        Expr::Constant { bits } if bits.width == width => Some(bits.value.0 & mask(width)),
        _ => None,
    }
}
fn is_slice(expr: &Expr, slice: RegisterSlice) -> bool {
    matches!(expr,Expr::Register{slice:other} if key(*other)==key(slice))
}
fn boolean(expr: &Expr) -> bool {
    match expr {
        Expr::Constant { bits } => bits.width == 1,
        Expr::Unary { width, .. } => *width == 1,
        Expr::Binary { op, left, right } => {
            matches!(op, Binary::Eq | Binary::Ult | Binary::Slt)
                || (matches!(op, Binary::And | Binary::Or | Binary::Xor)
                    && boolean(left)
                    && boolean(right))
        }
        _ => false,
    }
}
fn interval(low: u64, high: u64, work: &mut Work<'_>) -> Result<Domain> {
    if high < low {
        return Ok(Some(BTreeSet::new()));
    }
    if high - low >= MAX_VALUES as u64 {
        return Ok(None);
    }
    let mut values = BTreeSet::new();
    for v in low..=high {
        work.step()?;
        values.insert(v);
    }
    Ok(Some(values))
}
fn join(a: Domain, b: Domain, intersect: bool) -> Domain {
    if intersect {
        match (a, b) {
            (None, b) | (b, None) => b,
            (Some(a), Some(b)) => Some(a.intersection(&b).copied().collect()),
        }
    } else {
        match (a, b) {
            (Some(mut a), Some(b)) => {
                a.extend(b);
                (a.len() <= MAX_VALUES).then_some(a)
            }
            _ => None,
        }
    }
}
fn domain(expr: &Expr, truth: bool, slice: RegisterSlice, work: &mut Work<'_>) -> Result<Domain> {
    work.step()?;
    let max = mask(slice.width);
    match expr {
        Expr::Constant { bits } if bits.width == 1 => Ok(if (bits.value.0 != 0) == truth {
            None
        } else {
            Some(BTreeSet::new())
        }),
        Expr::Unary {
            op: Unary::Not,
            width: 1,
            value,
        } => domain(value, !truth, slice, work),
        Expr::Binary { op, left, right }
            if matches!(op, Binary::Or | Binary::And) && boolean(left) && boolean(right) =>
        {
            let a = domain(left, truth, slice, work)?;
            let b = domain(right, truth, slice, work)?;
            Ok(join(a, b, (*op == Binary::And) == truth))
        }
        Expr::Binary {
            op: Binary::Ult,
            left,
            right,
        } if is_slice(left, slice) => {
            let Some(k) = constant(right, slice.width) else {
                return Ok(None);
            };
            if truth {
                if k == 0 {
                    Ok(Some(BTreeSet::new()))
                } else {
                    interval(0, k - 1, work)
                }
            } else {
                interval(k, max, work)
            }
        }
        Expr::Binary {
            op: Binary::Ult,
            left,
            right,
        } if is_slice(right, slice) => {
            let Some(k) = constant(left, slice.width) else {
                return Ok(None);
            };
            if truth {
                if k == max {
                    Ok(Some(BTreeSet::new()))
                } else {
                    interval(k + 1, max, work)
                }
            } else {
                interval(0, k, work)
            }
        }
        Expr::Binary {
            op: Binary::Eq,
            left,
            right,
        } => {
            let equal = |variable: &Expr, value: &Expr| -> Option<u64> {
                let k = constant(value, slice.width)?;
                if is_slice(variable, slice) {
                    return Some(k);
                }
                // Modular x-k == 0 is exactly x == k, including unsigned wrap.
                if k == 0 {
                    if let Expr::Binary {
                        op: Binary::Sub,
                        left,
                        right,
                    } = variable
                    {
                        if is_slice(left, slice) {
                            return constant(right, slice.width);
                        }
                    }
                }
                None
            };
            let Some(k) = equal(left, right).or_else(|| equal(right, left)) else {
                return Ok(None);
            };
            if truth {
                Ok(Some(BTreeSet::from([k])))
            } else {
                let a = if k == 0 {
                    Some(BTreeSet::new())
                } else {
                    interval(0, k - 1, work)?
                };
                let b = if k == max {
                    Some(BTreeSet::new())
                } else {
                    interval(k + 1, max, work)?
                };
                Ok(join(a, b, false))
            }
        }
        _ => Ok(None),
    }
}

/// Adjacent flag-producing effects constrain their unmodified inputs or a proven reload.
/// A second known incoming edge invalidates the constraint on the next pass.
pub(super) fn entries(
    instructions: &[LiftedInstruction],
    incoming: &BTreeMap<Address, BTreeSet<Address>>,
    work: &mut Work<'_>,
) -> Result<BTreeMap<Address, Vec<GuardProof>>> {
    let mut result = BTreeMap::new();
    let mut total = 0;
    for (index, pair) in instructions.windows(2).enumerate() {
        work.step()?;
        let (comparison, branch) = (&pair[0], &pair[1]);
        if comparison.unsupported.is_some()
            || branch.unsupported.is_some()
            || !branch.operations.is_empty()
        {
            continue;
        }
        if !unique_fallthrough(comparison, branch, incoming) {
            continue;
        }
        let Some(Control::Branch {
            condition,
            taken,
            fallthrough,
        }) = &branch.control
        else {
            continue;
        };
        if taken == fallthrough {
            continue;
        }
        let mut temps = BTreeMap::new();
        let mut flags = BTreeMap::new();
        let mut overwritten = None;
        let mut valid = true;
        for op in &comparison.operations {
            match op {
                Operation::Bind { id, value } if overwritten.is_none() => {
                    if let Some(value) = expand(value, &temps, &flags, work, &mut 0, 0)? {
                        temps.insert(*id, value);
                    } else {
                        valid = false;
                        break;
                    }
                }
                Operation::WriteRegister {
                    slice,
                    value: Expr::Temp { id },
                } if overwritten.is_none()
                    && comparison.architecture.is_x86()
                    && slice.width == 32
                    && slice.offset == 0
                    && slice.zero_upper
                    && !matches!(slice.register, Register::Rsp | Register::Rbp)
                    && matches!(temps.get(id), Some(Expr::Binary { op: Binary::Sub, left, right })
                            if is_slice(left, *slice) && constant(right, 32).is_some()) =>
                {
                    overwritten = Some(*slice);
                }
                Operation::WriteFlag { flag, value }
                    if overwritten.is_none() || !value.as_ref().is_some_and(reads_register) =>
                {
                    flags.remove(flag);
                    if let Some(value) = value
                        .as_ref()
                        .map(|v| expand(v, &temps, &flags, work, &mut 0, 0))
                        .transpose()?
                        .flatten()
                    {
                        flags.insert(*flag, value);
                    }
                }
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid {
            continue;
        }
        let Some(condition) = expand(condition, &temps, &flags, work, &mut 0, 0)? else {
            continue;
        };
        let mut found = BTreeMap::new();
        slices(&condition, &mut found);
        for (target, truth) in [(*taken, true), (*fallthrough, false)] {
            if target == instructions[0].location.address
                || !incoming.get(&target).is_some_and(|sources| {
                    sources.len() == 1 && sources.contains(&branch.location.address)
                })
            {
                continue;
            }
            for &slice in found.values() {
                let spill_reload = if let Some(written) = overwritten {
                    if key(written) != key(slice) || target != *fallthrough {
                        continue;
                    }
                    let Some(proof) = spill_reload(instructions, index, target, slice, incoming)
                    else {
                        continue;
                    };
                    Some(proof)
                } else {
                    None
                };
                let Some(values) = domain(&condition, truth, slice, work)? else {
                    continue;
                };
                if values.is_empty() {
                    continue;
                }
                total += values.len();
                if total > 8192 {
                    return Err(Error::new(
                        "analysis_limit",
                        "guard report exceeds8192 finite values",
                    ));
                }
                let zero_extended_at = index
                    .checked_sub(1)
                    .filter(|_| slice.width == 32 && overwritten.is_none())
                    .map(|previous| &instructions[previous])
                    .filter(|previous| unique_fallthrough(previous, comparison, incoming))
                    .filter(|previous| zero_extends(previous, slice.register))
                    .map(|previous| previous.location.clone());
                result.entry(target).or_insert_with(Vec::new).push(GuardProof {
                    comparison: comparison.location.clone(),
                    branch: branch.location.clone(),
                    successor: Location { space: branch.location.space.clone(), address: target },
                    taken: truth,
                    slice,
                    zero_extended_at,
                    spill_reload,
                    values: values.into_iter().map(Address).collect(),
                    condition: condition.clone(),
                    method: "exact adjacent lifted predicate; finite complete slice domain at a unique known incoming edge",
                });
            }
        }
    }
    Ok(result)
}

// Temporaries and previously expanded flags hold their value from before the
// register write. Direct register reads following that write are different.
fn reads_register(expr: &Expr) -> bool {
    match expr {
        Expr::Register { .. } => true,
        Expr::Unary { value, .. } => reads_register(value),
        Expr::Binary { left, right, .. } => reads_register(left) || reads_register(right),
        _ => false,
    }
}

fn frame_slot(expr: &Expr) -> Option<(Register, u64)> {
    let Expr::Binary {
        op: Binary::Add,
        left,
        right,
    } = expr
    else {
        return None;
    };
    for (base, offset) in [(left, right), (right, left)] {
        if let Expr::Register { slice } = **base {
            if slice.width == 64
                && slice.offset == 0
                && matches!(slice.register, Register::Rbp | Register::Rsp)
            {
                return Some((slice.register, constant(offset, 64)?));
            }
        }
    }
    None
}

fn spill_reload(
    instructions: &[LiftedInstruction],
    comparison: usize,
    target: Address,
    compared: RegisterSlice,
    incoming: &BTreeMap<Address, BTreeSet<Address>>,
) -> Option<SpillReload> {
    let start = comparison.checked_sub(2)?;
    let [copy, store, comparison, branch, reload] = instructions.get(start..start + 5)? else {
        return None;
    };
    if [copy, store, reload]
        .iter()
        .any(|i| i.unsupported.is_some())
        || reload.location.address != target
        || branch
            .location
            .address
            .0
            .checked_add((branch.bytes.len() / 2) as u64)
            != Some(target.0)
        || !unique_fallthrough(copy, store, incoming)
        || !unique_fallthrough(store, comparison, incoming)
        || !matches!(reload.control, Some(Control::Next { .. }))
    {
        return None;
    }
    let [Operation::WriteRegister {
        slice: copied,
        value,
    }] = copy.operations.as_slice()
    else {
        return None;
    };
    if !is_slice(value, compared)
        || copied.width != 32
        || copied.offset != 0
        || !copied.zero_upper
        || matches!(copied.register, Register::Rbp | Register::Rsp)
    {
        return None;
    }
    let [Operation::Store {
        address,
        width: 64,
        value: saved,
    }] = store.operations.as_slice()
    else {
        return None;
    };
    if !matches!(saved, Expr::Register { slice } if slice.register == copied.register && slice.width == 64 && slice.offset == 0)
    {
        return None;
    }
    let [Operation::WriteRegister {
        slice: destination,
        value: Expr::Load {
            address: loaded,
            width: 64,
        },
    }] = reload.operations.as_slice()
    else {
        return None;
    };
    if destination.width != 64
        || destination.offset != 0
        || frame_slot(address)? != frame_slot(loaded)?
    {
        return None;
    }
    Some(SpillReload {
        copy: copy.location.clone(),
        store: store.location.clone(),
        reload: reload.location.clone(),
        destination: destination.register,
    })
}

fn unique_fallthrough(
    from: &LiftedInstruction,
    to: &LiftedInstruction,
    incoming: &BTreeMap<Address, BTreeSet<Address>>,
) -> bool {
    let address = from.location.address;
    matches!(from.control, Some(Control::Next { target })
        if target == to.location.address
            && address.0.checked_add((from.bytes.len() / 2) as u64) == Some(target.0)
            && incoming.get(&target).is_some_and(|sources| sources.len() == 1 && sources.contains(&address)))
}

fn zero_extends(instruction: &LiftedInstruction, register: Register) -> bool {
    if instruction.unsupported.is_some()
        || !instruction.operations.iter().all(|op| {
            matches!(
                op,
                Operation::Bind { .. }
                    | Operation::WriteFlag { .. }
                    | Operation::WriteRegister { .. }
            )
        })
    {
        return false;
    }
    instruction
        .operations
        .iter()
        .rev()
        .find_map(|op| match op {
            Operation::WriteRegister { slice, .. } if slice.register == register => Some(*slice),
            _ => None,
        })
        .is_some_and(|slice| slice.width == 32 && slice.offset == 0 && slice.zero_upper)
}
