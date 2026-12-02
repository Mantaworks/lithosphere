//! Bounded finite-target proofs over machine effects and explicit immutable-image context.
use crate::{interpreter, ir::*, Address, Error, Location, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
mod flow;
mod preservation;
pub use preservation::{CallPreservation, LeafInstruction, LeafProof, LeafRejection};
mod guards;
mod image;
pub use flow::FlowEvidence;
pub use guards::GuardProof;
pub(crate) use image::validate_code;
pub use image::{ImageEvidence, ReadEvidence, ReadRejection};
#[derive(Clone, Debug, Serialize)]
pub struct Proof {
    pub source: Location,
    pub original: Expr,
    pub target: Location,
    pub block_entry: Location,
    pub in_window: bool,
    pub method: &'static str,
}
#[derive(Clone, Debug, Serialize)]
pub struct TargetSetProof {
    pub source: Location,
    pub original: Expr,
    pub targets: Vec<Location>,
    pub block_entry: Location,
    pub all_in_window: bool,
    pub coverage: &'static str,
    pub method: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Unresolved {
    pub source: Location,
    pub original: Expr,
    pub reason: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Resolution {
    pub leaf_proofs: Vec<LeafProof>,
    pub call_preservations: Vec<CallPreservation>,
    pub leaf_rejections: Vec<LeafRejection>,
    pub omitted_leaf_requests: usize,
    pub flow_evidence: Option<FlowEvidence>,
    pub guards: Vec<GuardProof>,
    pub image_evidence: Option<ImageEvidence>,
    pub proofs: Vec<Proof>,
    pub target_sets: Vec<TargetSetProof>,
    pub unresolved: Vec<Unresolved>,
    pub passes: usize,
    pub work_items: usize,
    pub assumptions: Vec<&'static str>,
    #[serde(skip_serializing)]
    pub instructions: Vec<LiftedInstruction>,
}
const MAX_VALUES: usize = 256;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Value {
    width: u8,
    values: Option<Vec<u64>>,
}
impl Value {
    fn unknown(width: u8) -> Self {
        Self {
            width,
            values: None,
        }
    }
    fn from(bits: Bits) -> Self {
        Self {
            width: bits.width,
            values: Some(vec![bits.value.0]),
        }
    }
    fn finite(width: u8, values: impl IntoIterator<Item = u64>) -> Self {
        let mut unique = BTreeSet::new();
        for value in values {
            unique.insert(value & mask(width));
            if unique.len() > MAX_VALUES {
                return Self::unknown(width);
            }
        }
        if unique.is_empty() {
            Self::unknown(width)
        } else {
            Self {
                width,
                values: Some(unique.into_iter().collect()),
            }
        }
    }
    fn one(&self) -> Option<u64> {
        self.values
            .as_ref()
            .filter(|values| values.len() == 1)
            .map(|values| values[0])
    }
    fn enumerable(&self) -> Option<Vec<u64>> {
        self.values
            .clone()
            .or_else(|| (self.width <= 8).then(|| (0..1u64 << self.width).collect()))
    }
    fn sample(&self) -> Expr {
        Expr::constant(self.width, self.one().unwrap_or(0))
    }
}
#[derive(Clone, Default, PartialEq, Eq)]
struct State {
    registers: BTreeMap<Register, Value>,
    slices: BTreeMap<(Register, u8, u8), Value>,
    flags: BTreeMap<Flag, Value>,
}
struct Work<'a> {
    cancel: &'a dyn Fn() -> bool,
    items: usize,
    image: Option<image::ImageMemory<'a>>,
    source: Option<Location>,
    leaf_cache: BTreeMap<Address, Option<std::sync::Arc<LeafProof>>>,
    leaf_rejections: Vec<LeafRejection>,
    omitted_leaf_requests: usize,
}
impl<'a> Work<'a> {
    fn new(cancel: &'a dyn Fn() -> bool, image: Option<image::ImageMemory<'a>>) -> Self {
        Self {
            cancel,
            items: 0,
            image,
            source: None,
            leaf_cache: BTreeMap::new(),
            leaf_rejections: vec![],
            omitted_leaf_requests: 0,
        }
    }
    fn step(&mut self) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new("cancelled", "control recovery cancelled"));
        }
        self.items += 1;
        if self.items > 1_000_000 {
            return Err(Error::new(
                "analysis_limit",
                "control recovery exceeds1,000,000 work items",
            ));
        }
        Ok(())
    }
}
fn submasks(bits: u64, work: &mut Work<'_>) -> Result<Option<Vec<u64>>> {
    if bits.count_ones() > 8 {
        return Ok(None);
    }
    let mut values = vec![0];
    for bit in 0..64 {
        if bits & (1u64 << bit) != 0 {
            let n = values.len();
            for i in 0..n {
                work.step()?;
                values.push(values[i] | 1u64 << bit);
            }
        }
    }
    Ok(Some(values))
}
fn binary(op: Binary, left: Value, right: Value, work: &mut Work<'_>) -> Result<Value> {
    let checked = interpreter::evaluate(
        &Expr::binary(op, left.sample(), right.sample()),
        &Default::default(),
        &BTreeMap::new(),
    )?;
    if let (Some(a), Some(b)) = (left.enumerable(), right.enumerable()) {
        let mut out = BTreeSet::new();
        for x in a {
            for &y in &b {
                work.step()?;
                let v = interpreter::evaluate(
                    &Expr::binary(
                        op,
                        Expr::constant(left.width, x),
                        Expr::constant(right.width, y),
                    ),
                    &Default::default(),
                    &BTreeMap::new(),
                )?;
                out.insert(v.value.0);
                if out.len() > MAX_VALUES {
                    return Ok(Value::unknown(checked.width));
                }
            }
        }
        return Ok(Value::finite(checked.width, out));
    }
    if matches!(op, Binary::And | Binary::Or) {
        let known = left.values.as_ref().or(right.values.as_ref());
        if let Some(known) = known {
            let mut out = BTreeSet::new();
            for &value in known {
                let varied = if op == Binary::And {
                    value
                } else {
                    !value & mask(checked.width)
                };
                let Some(values) = submasks(varied, work)? else {
                    return Ok(Value::unknown(checked.width));
                };
                for candidate in values {
                    out.insert(if op == Binary::And {
                        candidate
                    } else {
                        value | candidate
                    });
                    if out.len() > MAX_VALUES {
                        return Ok(Value::unknown(checked.width));
                    }
                }
            }
            return Ok(Value::finite(checked.width, out));
        }
    }
    Ok(Value::unknown(checked.width))
}
fn expression(
    expr: &Expr,
    state: &State,
    temps: &BTreeMap<u16, Value>,
    work: &mut Work<'_>,
    depth: usize,
) -> Result<Value> {
    work.step()?;
    if depth > 64 {
        return Err(Error::new(
            "invalid_ir",
            "control expression exceeds64 levels",
        ));
    }
    match expr {
        Expr::Vector { offset, width, .. } => {
            crate::vector::validate_slice(*offset, *width)?;
            Ok(Value::unknown(*width))
        }
        Expr::Mxcsr => Ok(Value::unknown(32)),
        Expr::Float {
            format,
            output,
            left,
            right,
            mxcsr,
            ..
        } => {
            let left = expression(left, state, temps, work, depth + 1)?;
            let right = expression(right, state, temps, work, depth + 1)?;
            let mxcsr = expression(mxcsr, state, temps, work, depth + 1)?;
            if left.width != format.width() || right.width != format.width() || mxcsr.width != 32 {
                return Err(Error::new("invalid_ir", "control FP operand widths differ"));
            }
            Ok(Value::unknown(output.width(*format)))
        }
        Expr::FloatIntrinsic {
            function,
            output,
            left,
            right,
            mxcsr,
            ..
        } => {
            function.validate()?;
            let left = expression(left, state, temps, work, depth + 1)?;
            let right = expression(right, state, temps, work, depth + 1)?;
            let mxcsr = expression(mxcsr, state, temps, work, depth + 1)?;
            if left.width != function.input_width()
                || right.width != function.input_width()
                || mxcsr.width != 32
            {
                return Err(Error::new("invalid_ir", "control FP operand widths differ"));
            }
            Ok(Value::unknown(function.width(*output)))
        }
        Expr::Divide {
            high, low, divisor, ..
        } => {
            let high = expression(high, state, temps, work, depth + 1)?;
            let low = expression(low, state, temps, work, depth + 1)?;
            let divisor = expression(divisor, state, temps, work, depth + 1)?;
            if high.width != low.width || high.width != divisor.width {
                return Err(Error::new("invalid_ir", "control divide widths differ"));
            }
            // No finite target proof through a trapping operation in this unit.
            Ok(Value::unknown(high.width))
        }
        Expr::Constant { bits } => Ok(Value::from(Bits::new(bits.width, bits.value.0)?)),
        Expr::Register { slice } => {
            slice.validate()?;
            if let Some(value) = state
                .slices
                .get(&(slice.register, slice.width, slice.offset))
            {
                return Ok(value.clone());
            }
            Ok(state
                .registers
                .get(&slice.register)
                .and_then(|v| v.values.as_ref())
                .map_or_else(
                    || Value::unknown(slice.width),
                    |values| Value::finite(slice.width, values.iter().map(|v| v >> slice.offset)),
                ))
        }
        Expr::Flag { flag } => Ok(state.flags.get(flag).cloned().unwrap_or(Value::unknown(1))),
        Expr::Temp { id } => temps
            .get(id)
            .cloned()
            .ok_or_else(|| Error::new("invalid_ir", "control temporary used before definition")),
        Expr::Load { address, width } => {
            let address = expression(address, state, temps, work, depth + 1)?;
            if address.width != 64 || !matches!(width, 8 | 16 | 32 | 64) {
                return Err(Error::new(
                    "invalid_ir",
                    "invalid control memory expression",
                ));
            }
            if let (Some(values), Some(source)) = (address.values, work.source.clone()) {
                let mut loaded = vec![];
                let mut complete = true;
                for address in values {
                    work.step()?;
                    match work
                        .image
                        .as_mut()
                        .map(|image| image.read(address, *width, &source))
                        .transpose()?
                        .flatten()
                    {
                        Some(value) => loaded.push(value),
                        None => complete = false,
                    }
                }
                if complete {
                    return Ok(Value::finite(*width, loaded));
                }
            }
            Ok(Value::unknown(*width))
        }
        Expr::Unary { op, width, value } => {
            let value = expression(value, state, temps, work, depth + 1)?;
            let checked = interpreter::evaluate(
                &Expr::unary(*op, *width, value.sample()),
                &Default::default(),
                &BTreeMap::new(),
            )?;
            if let Some(values) = value.enumerable() {
                let mut out = vec![];
                for v in values {
                    work.step()?;
                    out.push(
                        interpreter::evaluate(
                            &Expr::unary(*op, *width, Expr::constant(value.width, v)),
                            &Default::default(),
                            &BTreeMap::new(),
                        )?
                        .value
                        .0,
                    );
                }
                Ok(Value::finite(checked.width, out))
            } else if *op == Unary::Truncate && *width <= 8 {
                Ok(Value::finite(*width, 0..1u64 << width))
            } else {
                Ok(Value::unknown(checked.width))
            }
        }
        Expr::Binary { op, left, right } => binary(
            *op,
            expression(left, state, temps, work, depth + 1)?,
            expression(right, state, temps, work, depth + 1)?,
            work,
        ),
    }
}
fn merge_values<K: Ord + Copy>(
    left: &BTreeMap<K, Value>,
    right: &BTreeMap<K, Value>,
) -> BTreeMap<K, Value> {
    left.iter()
        .filter_map(|(&key, value)| {
            right
                .get(&key)
                .filter(|other| value.width == other.width)
                .map(|other| {
                    let joined = match (&value.values, &other.values) {
                        (Some(a), Some(b)) => {
                            Value::finite(value.width, a.iter().chain(b).copied())
                        }
                        _ => Value::unknown(value.width),
                    };
                    (key, joined)
                })
        })
        .collect()
}
fn effects(
    ops: &[Operation],
    state: &mut State,
    temps: &mut BTreeMap<u16, Value>,
    work: &mut Work<'_>,
    depth: usize,
) -> Result<()> {
    if depth > 8 || ops.len() > 256 {
        return Err(Error::new(
            "invalid_ir",
            "control effect nesting/count exceeds interpreter bounds",
        ));
    }
    for op in ops {
        work.step()?;
        match op {
            Operation::Syscall { .. } => *state = State::default(),
            Operation::Trap { .. } => *state = State::default(),
            Operation::Atomic {
                address,
                operand,
                expected,
                result,
                ..
            } => {
                if expression(address, state, temps, work, 0)?.width != 64 {
                    return Err(Error::new("invalid_ir", "atomic address width"));
                }
                let width = expression(operand, state, temps, work, 0)?.width;
                crate::atomic::validate(width)?;
                if expression(expected, state, temps, work, 0)?.width != width {
                    return Err(Error::new("invalid_ir", "atomic widths differ"));
                }
                temps.insert(*result, Value::unknown(width));
            }
            Operation::Fence { .. } => {}
            Operation::TransferVector { address, .. } => {
                if expression(address, state, temps, work, 0)?.width != 64 {
                    return Err(Error::new(
                        "invalid_ir",
                        "vector transfer requires64-bit address",
                    ));
                }
            }
            Operation::PackedVectorMemory {
                operation,
                lane_width,
                address,
                ..
            } => {
                crate::vector::validate_packed_operation(*operation, *lane_width)?;
                if expression(address, state, temps, work, 0)?.width != 64 {
                    return Err(Error::new("invalid_ir", "vector address requires64bits"));
                }
            }
            Operation::ShiftVectorMemory {
                operation,
                lane_width,
                address,
                ..
            } => {
                crate::vector::validate_shift(*operation, *lane_width)?;
                if expression(address, state, temps, work, 0)?.width != 64 {
                    return Err(Error::new("invalid_ir", "vector address requires64bits"));
                }
            }
            Operation::ShiftVectorDynamic {
                operation,
                lane_width,
                count,
                ..
            } => {
                crate::vector::validate_shift(*operation, *lane_width)?;
                if expression(count, state, temps, work, 0)?.width != 64 {
                    return Err(Error::new("invalid_ir", "packed count requires64bits"));
                }
            }
            Operation::ShiftVector {
                operation,
                lane_width,
                ..
            } => crate::vector::validate_shift(*operation, *lane_width)?,
            Operation::Neon {
                operation,
                vector_bits,
                lane_width,
                sources,
                ..
            } => crate::neon::validate(*operation, *vector_bits, *lane_width, sources.len())?,
            Operation::PackedVector {
                operation,
                lane_width,
                ..
            } => crate::vector::validate_packed_operation(*operation, *lane_width)?,
            Operation::CopyVector {
                destination_offset,
                source_offset,
                width,
                ..
            } => {
                crate::vector::validate_copy(*destination_offset, *source_offset, *width)?;
            }
            Operation::WriteVector { offset, value, .. } => {
                let value = expression(value, state, temps, work, 0)?;
                crate::vector::validate_slice(*offset, value.width)?;
            }
            Operation::ZeroVector { start, end, .. } => {
                crate::vector::validate_range(&(*start..*end))?;
            }
            Operation::WriteMxcsr { value } => {
                if expression(value, state, temps, work, 0)?.width != 32 {
                    return Err(Error::new(
                        "invalid_ir",
                        "control MXCSR write is not 32 bits",
                    ));
                }
            }
            Operation::Bind { id, value } => {
                let value = expression(value, state, temps, work, 0)?;
                if temps.insert(*id, value).is_some() {
                    return Err(Error::new("invalid_ir", "duplicate control temporary"));
                }
            }
            Operation::WriteRegister { slice, value } => {
                slice.validate()?;
                let value = expression(value, state, temps, work, 0)?;
                state
                    .slices
                    .retain(|(register, _, _), _| *register != slice.register);
                if value.width != slice.width {
                    return Err(Error::new("invalid_ir", "control register width mismatch"));
                }
                let result = if slice.width >= 32 {
                    Value {
                        width: 64,
                        values: value.values,
                    }
                } else if let (Some(old), Some(values)) = (
                    state
                        .registers
                        .get(&slice.register)
                        .and_then(|v| v.values.as_ref()),
                    value.values,
                ) {
                    let mut combined = BTreeSet::new();
                    for &old in old {
                        for &value in &values {
                            work.step()?;
                            combined.insert(
                                (old & !(mask(slice.width) << slice.offset))
                                    | ((value & mask(slice.width)) << slice.offset),
                            );
                            if combined.len() > MAX_VALUES {
                                break;
                            }
                        }
                        if combined.len() > MAX_VALUES {
                            break;
                        }
                    }
                    Value::finite(64, combined)
                } else {
                    Value::unknown(64)
                };
                state.registers.insert(slice.register, result);
            }
            Operation::WriteFlag { flag, value } => {
                let value = value
                    .as_ref()
                    .map(|expr| expression(expr, state, temps, work, 0))
                    .transpose()?
                    .unwrap_or(Value::unknown(1));
                if value.width != 1 {
                    return Err(Error::new("invalid_ir", "control flag is not boolean"));
                }
                state.flags.insert(*flag, value);
            }
            Operation::Store {
                address,
                width,
                value,
            } => {
                let address = expression(address, state, temps, work, 0)?;
                let value = expression(value, state, temps, work, 0)?;
                if address.width != 64
                    || value.width != *width
                    || !matches!(width, 8 | 16 | 32 | 64)
                {
                    return Err(Error::new("invalid_ir", "invalid control store expression"));
                }
            }
            Operation::Conditional {
                condition,
                then_ops,
                else_ops,
            } => {
                let condition = expression(condition, state, temps, work, 0)?;
                if condition.width != 1 {
                    return Err(Error::new("invalid_ir", "control condition is not boolean"));
                }
                match condition.one() {
                    Some(value) => effects(
                        if value != 0 { then_ops } else { else_ops },
                        state,
                        temps,
                        work,
                        depth + 1,
                    )?,
                    None => {
                        let mut other = state.clone();
                        let mut other_temps = temps.clone();
                        effects(then_ops, state, temps, work, depth + 1)?;
                        effects(else_ops, &mut other, &mut other_temps, work, depth + 1)?;
                        state.registers = merge_values(&state.registers, &other.registers);
                        state.slices = merge_values(&state.slices, &other.slices);
                        state.flags = merge_values(&state.flags, &other.flags);
                        *temps = merge_values(temps, &other_temps);
                    }
                }
            }
        }
    }
    Ok(())
}
fn bounded_structure(instructions: &[LiftedInstruction], work: &mut Work<'_>) -> Result<()> {
    let mut expressions = vec![];
    for instruction in instructions {
        let mut blocks = vec![(&instruction.operations[..], 0usize)];
        while let Some((ops, depth)) = blocks.pop() {
            if depth > 8 || ops.len() > 256 {
                return Err(Error::new(
                    "invalid_ir",
                    "instruction effect depth/count exceeds bounds",
                ));
            }
            for op in ops {
                work.step()?;
                match op {
                    Operation::Syscall { .. } | Operation::Trap { .. } => {}
                    Operation::Bind { value, .. }
                    | Operation::WriteRegister { value, .. }
                    | Operation::WriteVector { value, .. }
                    | Operation::WriteMxcsr { value } => expressions.push((value, 0)),
                    Operation::ShiftVector {
                        operation,
                        lane_width,
                        ..
                    } => crate::vector::validate_shift(*operation, *lane_width)?,
                    Operation::Neon { .. }
                    | Operation::PackedVector { .. }
                    | Operation::ZeroVector { .. }
                    | Operation::CopyVector { .. } => (),
                    Operation::TransferVector { address, .. }
                    | Operation::PackedVectorMemory { address, .. }
                    | Operation::ShiftVectorMemory { address, .. } => {
                        expressions.push((address, 0))
                    }
                    Operation::ShiftVectorDynamic { count, .. } => expressions.push((count, 0)),
                    Operation::Store { address, value, .. } => {
                        expressions.push((address, 0));
                        expressions.push((value, 0));
                    }
                    Operation::WriteFlag { value, .. } => {
                        if let Some(value) = value {
                            expressions.push((value, 0));
                        }
                    }
                    Operation::Atomic {
                        address,
                        operand,
                        expected,
                        ..
                    } => {
                        expressions.extend([(address, 0), (operand, 0), (expected, 0)]);
                    }
                    Operation::Fence { .. } => {}
                    Operation::Conditional {
                        condition,
                        then_ops,
                        else_ops,
                    } => {
                        expressions.push((condition, 0));
                        blocks.push((then_ops, depth + 1));
                        blocks.push((else_ops, depth + 1));
                    }
                }
            }
        }
        match &instruction.control {
            Some(
                Control::Jump { target }
                | Control::Call { target, .. }
                | Control::Return { target },
            ) => expressions.push((target, 0)),
            Some(Control::Branch { condition, .. }) => expressions.push((condition, 0)),
            _ => (),
        }
        while let Some((expression, depth)) = expressions.pop() {
            work.step()?;
            if depth > 64 {
                return Err(Error::new(
                    "invalid_ir",
                    "instruction expression exceeds64 levels",
                ));
            }
            match expression {
                Expr::FloatIntrinsic {
                    left, right, mxcsr, ..
                }
                | Expr::Float {
                    left, right, mxcsr, ..
                } => {
                    expressions.push((left, depth + 1));
                    expressions.push((right, depth + 1));
                    expressions.push((mxcsr, depth + 1));
                }
                Expr::Divide {
                    high, low, divisor, ..
                } => {
                    expressions.push((high, depth + 1));
                    expressions.push((low, depth + 1));
                    expressions.push((divisor, depth + 1));
                }
                Expr::Binary { left, right, .. } => {
                    expressions.push((left, depth + 1));
                    expressions.push((right, depth + 1));
                }
                Expr::Unary { value, .. } => expressions.push((value, depth + 1)),
                Expr::Load { address, .. } => expressions.push((address, depth + 1)),
                _ => (),
            }
        }
    }
    Ok(())
}
/// Prove finite normal targets inside conservative blocks. The retained instruction
/// copy is unchanged, including faulting target expressions. CFG consumes evidence directly.
pub fn constants(
    instructions: &[LiftedInstruction],
    cancel: &dyn Fn() -> bool,
) -> Result<Resolution> {
    resolve(instructions, None, cancel)
}
/// Resolve from the supplied image without replacing loads or other machine effects.
pub fn in_image(
    image: &crate::Image,
    instructions: &[LiftedInstruction],
    cancel: &dyn Fn() -> bool,
) -> Result<Resolution> {
    resolve(instructions, Some(image), cancel)
}
fn resolve(
    instructions: &[LiftedInstruction],
    image: Option<&crate::Image>,
    cancel: &dyn Fn() -> bool,
) -> Result<Resolution> {
    if instructions.is_empty() || instructions.len() > 4096 {
        return Err(Error::new(
            "analysis_limit",
            "control recovery requires1..4096 instructions",
        ));
    }
    let first = &instructions[0];
    let space = &first.location.space;
    let mut index = BTreeMap::new();
    let mut boundaries = BTreeSet::from([first.location.address]);
    let mut incoming: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    let mut end = None;
    for (n, instruction) in instructions.iter().enumerate() {
        if instruction.location.space != *space
            || index.insert(instruction.location.address, n).is_some()
            || instruction.bytes.is_empty()
            || instruction.bytes.len() % 2 != 0
            || end.is_some_and(|end| instruction.location.address.0 < end)
        {
            return Err(Error::new(
                "invalid_ir",
                "control input must have sorted, nonoverlapping, same-space instructions",
            ));
        }
        end = instruction
            .location
            .address
            .0
            .checked_add((instruction.bytes.len() / 2) as u64);
        if end.is_none() {
            return Err(Error::new("invalid_ir", "instruction address overflow"));
        }
        if n > 0 && !matches!(instructions[n - 1].control, Some(Control::Next { .. })) {
            boundaries.insert(instruction.location.address);
        }
        if n > 0
            && instructions[n - 1]
                .location
                .address
                .0
                .checked_add((instructions[n - 1].bytes.len() / 2) as u64)
                != Some(instruction.location.address.0)
        {
            boundaries.insert(instruction.location.address);
        }
        match &instruction.control {
            Some(Control::Next { target }) => {
                incoming
                    .entry(*target)
                    .or_default()
                    .insert(instruction.location.address);
            }
            Some(Control::Branch {
                taken, fallthrough, ..
            }) => {
                boundaries.insert(*taken);
                boundaries.insert(*fallthrough);
                incoming
                    .entry(*taken)
                    .or_default()
                    .insert(instruction.location.address);
                incoming
                    .entry(*fallthrough)
                    .or_default()
                    .insert(instruction.location.address);
            }
            Some(Control::Jump {
                target: Expr::Constant { bits },
            }) if bits.width == 64 => {
                boundaries.insert(bits.value);
                incoming
                    .entry(bits.value)
                    .or_default()
                    .insert(instruction.location.address);
            }
            Some(Control::Call { return_to, target }) => {
                boundaries.insert(*return_to);
                incoming
                    .entry(*return_to)
                    .or_default()
                    .insert(instruction.location.address);
                if let Expr::Constant { bits } = target {
                    if bits.width == 64 {
                        boundaries.insert(bits.value);
                        incoming
                            .entry(bits.value)
                            .or_default()
                            .insert(instruction.location.address);
                    }
                }
            }
            _ => (),
        }
    }
    let mut work = Work::new(cancel, None);
    if image.is_some() && space != "virtual" {
        return Err(Error::new(
            "unsupported_control_image",
            "image target recovery requires virtual instruction addresses",
        ));
    }
    work.image = image
        .map(|image| image::ImageMemory::new(image, &mut work))
        .transpose()?;
    bounded_structure(instructions, &mut work)?;
    let mut passes = 0;
    let (mut proofs, mut target_sets, mut unresolved, mut guard_proofs) = loop {
        passes += 1;
        if passes > 4097 {
            return Err(Error::new(
                "analysis_limit",
                "constant control boundary worklist did not converge",
            ));
        }
        let mut state = State::default();
        let guards = guards::entries(instructions, &incoming, &mut work)?;
        let mut entry = &first.location;
        let mut proofs = vec![];
        let mut target_sets = vec![];
        let mut target_count = 0usize;
        let mut unresolved = vec![];
        let mut added = false;
        for instruction in instructions {
            work.step()?;
            work.source = Some(instruction.location.clone());
            if boundaries.contains(&instruction.location.address) {
                state = State::default();
                entry = &instruction.location;
                if let Some(guards) = guards.get(&instruction.location.address) {
                    for guard in guards {
                        if guard.spill_reload.is_some() {
                            continue; // Original compared bits no longer reside in their register.
                        }
                        let values = guard.values.iter().map(|v| v.0);
                        if guard.slice.width == 64 || guard.zero_extended_at.is_some() {
                            state
                                .registers
                                .insert(guard.slice.register, Value::finite(64, values));
                        } else {
                            state.slices.insert(
                                (guard.slice.register, guard.slice.width, guard.slice.offset),
                                Value::finite(guard.slice.width, values),
                            );
                        }
                    }
                }
            }
            if instruction.unsupported.is_some() {
                state = State::default();
                continue;
            }
            let mut temps = BTreeMap::new();
            effects(
                &instruction.operations,
                &mut state,
                &mut temps,
                &mut work,
                0,
            )?;
            if let Some(guards) = guards.get(&instruction.location.address) {
                for guard in guards {
                    if let Some(reload) = &guard.spill_reload {
                        state.registers.insert(
                            reload.destination,
                            Value::finite(64, guard.values.iter().map(|v| v.0)),
                        );
                    }
                }
            }
            if let Some(Control::Jump { target } | Control::Call { target, .. }) =
                &instruction.control
            {
                if !matches!(target, Expr::Constant { .. }) {
                    let value = expression(target, &state, &temps, &mut work, 0)?;
                    if value.width != 64 {
                        return Err(Error::new(
                            "invalid_ir",
                            "computed control target is not64 bits",
                        ));
                    }
                    if let Some(values) = value.values {
                        target_count += values.len();
                        if target_count > 8192 {
                            return Err(Error::new(
                                "analysis_limit",
                                "computed target report exceeds8192 candidates",
                            ));
                        }
                        let targets: Vec<_> = values
                            .into_iter()
                            .map(|value| Location {
                                space: space.clone(),
                                address: Address(value),
                            })
                            .collect();
                        for target in &targets {
                            if index.contains_key(&target.address) {
                                added |= boundaries.insert(target.address);
                                added |= incoming
                                    .entry(target.address)
                                    .or_default()
                                    .insert(instruction.location.address);
                            }
                        }
                        if targets.len() == 1 {
                            let location = targets.into_iter().next().unwrap();
                            let in_window = index.contains_key(&location.address);
                            proofs.push(Proof{source:instruction.location.clone(),original:target.clone(),target:location,block_entry:entry.clone(),in_window,method:if image.is_some() {"constant machine effects with explicit readonly-image assumptions and byte evidence"} else {"constant machine effects within a conservative basic block; no memory values read"}});
                        } else {
                            target_sets.push(TargetSetProof{source:instruction.location.clone(),original:target.clone(),coverage:"complete_overapproximation_of_normal_targets",all_in_window:targets.iter().all(|t|index.contains_key(&t.address)),targets,block_entry:entry.clone(),method:if image.is_some() {"bounded finite bitvector effects with explicit readonly-image assumptions and byte evidence"} else {"bounded finite bitvector effects under conservative block entries; no memory values read"}});
                        }
                    } else {
                        unresolved.push(Unresolved{source:instruction.location.clone(),original:target.clone(),reason:"computed target depends on unknown input, memory, or boundary context"});
                    }
                }
            }
            if !matches!(instruction.control, Some(Control::Next { .. })) {
                state = State::default();
            }
        }
        if !added {
            break (
                proofs,
                target_sets,
                unresolved,
                guards.into_values().flatten().collect::<Vec<_>>(),
            );
        }
    };
    // Entry-rooted propagation is accepted only after its complete reachable
    // jump graph closes and every incoming abstract state reaches a fixpoint.
    // A provisional subset or unresolved jump must not justify a join fact.
    let mut flow_evidence = None;
    let mut leaf_proofs = vec![];
    let mut call_preservations = vec![];
    if !unresolved.is_empty() {
        if let Some(result) = flow::recover(instructions, &index, &mut work)? {
            if result
                .proofs
                .iter()
                .any(|proof| unresolved.iter().any(|u| u.source == proof.source))
                || result
                    .target_sets
                    .iter()
                    .any(|proof| unresolved.iter().any(|u| u.source == proof.source))
            {
                proofs = result.proofs;
                target_sets = result.target_sets;
                unresolved = result.unresolved;
                guard_proofs.clear(); // This flow proof uses no guard-entry assumptions.
                flow_evidence = Some(result.evidence);
                leaf_proofs = result.leaf_proofs;
                call_preservations = result.call_preservations;
            }
        }
    }
    if cancel() {
        return Err(Error::new("cancelled", "control recovery cancelled"));
    }
    // Effects have been structurally evaluated under the same depth/count bounds
    // as the interpreter before cloning the internally lifted instruction graph.
    let recovered = instructions.to_vec();
    Ok(Resolution{leaf_proofs,call_preservations,leaf_rejections:work.leaf_rejections,omitted_leaf_requests:work.omitted_leaf_requests,flow_evidence,guards:guard_proofs,image_evidence:work.image.map(image::ImageMemory::finish),proofs,target_sets,unresolved,passes,work_items:work.items,instructions:recovered,assumptions:vec!["local block proofs reset context at entries/joins except separately proven guard slices; entry-rooted join proofs instead require an explicit closed reachable-graph fixpoint","entry-rooted flow joins all reached predecessors and widens growing facts; calls clobber flags/RSP and every GPR fact without an independent complete image-backed nonwrite proof across all finite candidates; unresolved jumps reject provisional facts","newly proven in-window jump/call entries and incoming edges are included before proofs are accepted","unbounded input/memory-dependent edges remain unresolved; this is not a complete target-set proof for arbitrary indirect control flow","targets outside this window are reported, not treated as valid in-window CFG edges","finite sets cover normal outcomes under recorded entry/image assumptions; individual candidates may be unreachable","target evaluation and load faults remain in original instructions, SSA and emitted C; proof targets do not replace expressions"]})
}
