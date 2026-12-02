//! Bounded interpreter over explicit private machine memory; never executes target code.
use crate::{ir::*, Address, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Memory {
    pub start: Address,
    pub bytes: Vec<u8>,
    pub writable: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MachineState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<crate::system::Environment>,
    #[serde(default, skip_serializing_if = "crate::context::State::is_empty")]
    pub context: crate::context::State,
    #[serde(default)]
    pub registers: BTreeMap<Register, Address>,
    #[serde(default)]
    pub flags: BTreeMap<Flag, Option<bool>>,
    #[serde(default)]
    pub memory: Vec<Memory>,
}
impl MachineState {
    pub fn validate(&self) -> Result<()> {
        self.context.validate()?;
        if self.memory.len() > 256
            || self
                .memory
                .iter()
                .try_fold(0usize, |n, m| n.checked_add(m.bytes.len()))
                .is_none_or(|n| n > 1024 * 1024)
        {
            return Err(Error::new(
                "memory_limit",
                "at most 256 regions and 1 MiB of interpreter memory",
            ));
        }
        let mut regions: Vec<_> = self.memory.iter().collect();
        regions.sort_by_key(|m| m.start.0);
        let mut end = 0;
        for m in regions {
            let next = m
                .start
                .0
                .checked_add(m.bytes.len() as u64)
                .ok_or_else(|| Error::new("memory_range", "memory extent overflows"))?;
            if m.bytes.is_empty()
                || m.start.0 < end
                || !canonical(m.start.0)
                || !canonical(next - 1)
            {
                return Err(Error::new(
                    "memory_range",
                    "memory regions must be nonempty, disjoint, and 48-bit canonical",
                ));
            }
            end = next;
        }
        Ok(())
    }
    pub fn register(&self, slice: RegisterSlice) -> Result<Bits> {
        slice.validate()?;
        let value = self.registers.get(&slice.register).ok_or_else(|| {
            Error::new(
                "undefined_register",
                format!("{:?} has no supplied value", slice.register),
            )
        })?;
        Bits::new(slice.width, value.0 >> slice.offset)
    }
    fn write_register(&mut self, slice: RegisterSlice, value: Bits) -> Result<()> {
        slice.validate()?;
        if value.width != slice.width {
            return Err(Error::new("invalid_ir", "register write width mismatch"));
        }
        let v = if slice.width >= 32 {
            value.value.0
        } else {
            let old = self
                .registers
                .get(&slice.register)
                .ok_or_else(|| {
                    Error::new(
                        "undefined_register",
                        "partial write needs the preserved register bits",
                    )
                })?
                .0;
            (old & !(mask(slice.width) << slice.offset)) | (value.value.0 << slice.offset)
        };
        self.registers.insert(slice.register, Address(v));
        Ok(())
    }
    pub(crate) fn memory_positions(
        &self,
        address: u64,
        width: u8,
        write: bool,
    ) -> Result<Vec<(usize, usize)>> {
        if !matches!(width, 8 | 16 | 32 | 64) {
            return Err(Error::new("invalid_ir", "memory width must be 8,16,32,64"));
        }
        let mut positions = vec![];
        for i in 0..width / 8 {
            let at = address
                .checked_add(i as u64)
                .filter(|&x| canonical(x))
                .ok_or_else(|| {
                    Error::new("memory_fault", "noncanonical or overflowing memory access")
                })?;
            let (region, offset) = self
                .memory
                .iter()
                .enumerate()
                .find_map(|(n, m)| {
                    at.checked_sub(m.start.0)
                        .filter(|&off| off < (m.bytes.len() as u64))
                        .map(|off| (n, off as usize))
                })
                .ok_or_else(|| {
                    Error::new(
                        "memory_fault",
                        format!("unmapped interpreter address {at:#x}"),
                    )
                })?;
            if write && !self.memory[region].writable {
                return Err(Error::new(
                    "memory_fault",
                    "write to read-only interpreter memory",
                ));
            }
            positions.push((region, offset));
        }
        Ok(positions)
    }
    /// One legacy128 memory effect: validate the whole range before committing.
    pub(crate) fn transfer_vector(
        &mut self,
        register: crate::vector::Register,
        address: u64,
        store: bool,
        aligned: bool,
    ) -> Result<()> {
        let positions = self.vector_positions(address, store, aligned)?;
        if store {
            // Both scalar halves are snapshots, not independently retiring stores.
            let low = self.context.read_vector(register, 0, 64)?.value.0;
            let high = self.context.read_vector(register, 64, 64)?.value.0;
            for (index, (region, offset)) in positions.into_iter().enumerate() {
                let value = if index < 8 { low } else { high };
                self.memory[region].bytes[offset] = (value >> ((index % 8) * 8)) as u8;
            }
        } else {
            let mut words = [0u64; 2];
            for (index, (region, offset)) in positions.into_iter().enumerate() {
                words[index / 8] |=
                    u64::from(self.memory[region].bytes[offset]) << ((index % 8) * 8);
            }
            let mut value = self
                .context
                .vectors
                .get(&register)
                .cloned()
                .unwrap_or_default();
            value.write(0, Bits::new(64, words[0])?)?;
            value.write(64, Bits::new(64, words[1])?)?;
            self.context.vectors.insert(register, value);
        }
        Ok(())
    }
    fn vector_positions(
        &self,
        address: u64,
        store: bool,
        aligned: bool,
    ) -> Result<Vec<(usize, usize)>> {
        if aligned && address & 15 != 0 {
            return Err(Error::new(
                "alignment_fault",
                "legacy aligned128 memory requires16-byte alignment",
            ));
        }
        let mut positions = self.memory_positions(address, 64, store)?;
        let high = address
            .checked_add(8)
            .ok_or_else(|| Error::new("memory_fault", "vector address overflows"))?;
        positions.extend(self.memory_positions(high, 64, store)?);
        Ok(positions)
    }
    pub(crate) fn load_vector128(&self, address: u64) -> Result<crate::vector::Storage> {
        let positions = self.vector_positions(address, false, true)?;
        let mut words = [0u64; 2];
        for (index, (region, offset)) in positions.into_iter().enumerate() {
            words[index / 8] |= u64::from(self.memory[region].bytes[offset]) << ((index % 8) * 8);
        }
        let mut value = crate::vector::Storage::default();
        value.write(0, Bits::new(64, words[0])?)?;
        value.write(64, Bits::new(64, words[1])?)?;
        Ok(value)
    }
    pub(crate) fn packed_memory(
        &mut self,
        destination: crate::vector::Register,
        operation: crate::vector::PackedOperation,
        lane_width: u8,
        address: u64,
    ) -> Result<()> {
        crate::vector::validate_packed_operation(operation, lane_width)?;
        let right = self.load_vector128(address)?;
        let left = self
            .context
            .vectors
            .get(&destination)
            .cloned()
            .unwrap_or_default();
        let result = left.packed128(&right, operation, lane_width, false)?;
        self.context.vectors.insert(destination, result);
        Ok(())
    }
    pub(crate) fn shift_memory(
        &mut self,
        register: crate::vector::Register,
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        address: u64,
    ) -> Result<()> {
        crate::vector::validate_shift(operation, lane_width)?;
        let source = self.load_vector128(address)?;
        // The complete m128 is checked/read; only low64 determines the count.
        let count = source.read(0, 64)?.value.0;
        self.context
            .shift_vector(register, operation, lane_width, count.min(64) as u8)
    }
    pub fn load(&self, address: u64, width: u8) -> Result<Bits> {
        let mut value = 0;
        for (i, (region, offset)) in self
            .memory_positions(address, width, false)?
            .into_iter()
            .enumerate()
        {
            value |= (self.memory[region].bytes[offset] as u64) << (8 * i);
        }
        Bits::new(width, value)
    }
    pub fn store(&mut self, address: u64, width: u8, value: Bits) -> Result<()> {
        if width != value.width {
            return Err(Error::new("invalid_ir", "store width mismatch"));
        }
        let positions = self.memory_positions(address, width, true)?;
        for (i, (region, offset)) in positions.into_iter().enumerate() {
            self.memory[region].bytes[offset] = (value.value.0 >> (8 * i)) as u8;
        }
        Ok(())
    }
}
pub(crate) fn canonical(a: u64) -> bool {
    a <= 0x0000_7fff_ffff_ffff || a >= 0xffff_8000_0000_0000
}

pub fn evaluate(expr: &Expr, state: &MachineState, temps: &BTreeMap<u16, Bits>) -> Result<Bits> {
    evaluate_depth(expr, state, temps, 0)
}
fn evaluate_depth(
    expr: &Expr,
    state: &MachineState,
    temps: &BTreeMap<u16, Bits>,
    depth: usize,
) -> Result<Bits> {
    if depth > 64 {
        return Err(Error::new("invalid_ir", "expression depth exceeds 64"));
    }
    let eval = |e: &Expr| evaluate_depth(e, state, temps, depth + 1);
    match expr {
        Expr::Vector {
            register,
            offset,
            width,
        } => state.context.read_vector(*register, *offset, *width),
        Expr::Mxcsr => state.context.read_mxcsr(),
        Expr::Float {
            format,
            operation,
            output,
            left,
            right,
            mxcsr,
        } => crate::context::evaluate_float(
            *format,
            *operation,
            *output,
            eval(left)?,
            eval(right)?,
            eval(mxcsr)?,
        ),
        Expr::FloatIntrinsic {
            function,
            output,
            left,
            right,
            mxcsr,
        } => crate::context::evaluate_intrinsic(
            *function,
            *output,
            eval(left)?,
            eval(right)?,
            eval(mxcsr)?,
        ),
        Expr::Divide {
            high,
            low,
            divisor,
            signed,
            remainder,
        } => divide(eval(high)?, eval(low)?, eval(divisor)?, *signed, *remainder),
        Expr::Constant { bits } => Bits::new(bits.width, bits.value.0),
        Expr::Register { slice } => state.register(*slice),
        Expr::Flag { flag } => Bits::new(
            1,
            state
                .flags
                .get(flag)
                .copied()
                .flatten()
                .ok_or_else(|| Error::new("undefined_flag", format!("{flag:?} is undefined")))?
                as u64,
        ),
        Expr::Temp { id } => temps
            .get(id)
            .copied()
            .ok_or_else(|| Error::new("invalid_ir", "temporary used before definition")),
        Expr::Load { address, width } => {
            let a = eval(address)?;
            if a.width != 64 {
                return Err(Error::new("invalid_ir", "memory pointer must be 64 bits"));
            }
            state.load(a.value.0, *width)
        }
        Expr::Unary { op, width, value } => {
            width_valid(*width)?;
            let v = eval(value)?;
            let n = match op {
                Unary::Not if *width == v.width => !v.value.0,
                Unary::Parity if *width == 1 => {
                    (v.value.0 as u8).count_ones().is_multiple_of(2) as u64
                }
                Unary::PopulationCount if *width == v.width => v.value.0.count_ones() as u64,
                Unary::LeadingZeros if *width == v.width => {
                    u64::from(v.value.0.leading_zeros()) - u64::from(64 - v.width)
                }
                Unary::TrailingZeros if *width == v.width => {
                    u64::from(v.value.0.trailing_zeros()).min(u64::from(v.width))
                }
                Unary::ByteSwap if *width == v.width && v.width.is_multiple_of(8) => {
                    v.value.0.swap_bytes() >> (64 - v.width)
                }
                Unary::ZeroExtend if *width >= v.width => v.value.0,
                Unary::SignExtend if *width >= v.width => v.signed() as u64,
                Unary::Truncate if *width <= v.width => v.value.0,
                _ => return Err(Error::new("invalid_ir", "invalid unary width")),
            };
            Bits::new(*width, n)
        }
        Expr::Binary { op, left, right } => {
            let a = eval(left)?;
            let b = eval(right)?;
            if a.width != b.width {
                return Err(Error::new("invalid_ir", "binary operand widths differ"));
            }
            let x = a.value.0;
            let y = b.value.0;
            let value = match op {
                Binary::Add => x.wrapping_add(y),
                Binary::Sub => x.wrapping_sub(y),
                Binary::Mul => x.wrapping_mul(y),
                Binary::UnsignedMultiplyHigh => ((x as u128 * y as u128) >> a.width) as u64,
                Binary::SignedMultiplyHigh => ((a.signed() * b.signed()) >> a.width) as u64,
                Binary::SignedMultiplyOverflow => {
                    (a.signed() * b.signed() != Bits::new(a.width, x.wrapping_mul(y))?.signed())
                        as u64
                }
                Binary::And => x & y,
                Binary::Or => x | y,
                Binary::Xor => x ^ y,
                Binary::Shl => {
                    if y >= a.width as u64 {
                        0
                    } else {
                        x << y
                    }
                }
                Binary::Shr => {
                    if y >= a.width as u64 {
                        0
                    } else {
                        x >> y
                    }
                }
                Binary::Sar => (a.signed() >> y.min(127)) as u64,
                Binary::Eq => (x == y) as u64,
                Binary::Ult => (x < y) as u64,
                Binary::Slt => (a.signed() < b.signed()) as u64,
            };
            Bits::new(
                if matches!(
                    op,
                    Binary::Eq | Binary::Ult | Binary::Slt | Binary::SignedMultiplyOverflow
                ) {
                    1
                } else {
                    a.width
                },
                value,
            )
        }
    }
}

/// Exact double-width division; host overflow is never used to represent #DE.
pub(crate) fn divide(
    high: Bits,
    low: Bits,
    divisor: Bits,
    signed: bool,
    remainder: bool,
) -> Result<Bits> {
    let width = high.width;
    width_valid(width)?;
    if low.width != width || divisor.width != width {
        return Err(Error::new("invalid_ir", "divide operand widths differ"));
    }
    let high = Bits::new(width, high.value.0)?;
    let low = Bits::new(width, low.value.0)?;
    let divisor = Bits::new(width, divisor.value.0)?;
    if divisor.value.0 == 0 {
        return Err(Error::new("divide_error", "integer divisor is zero"));
    }
    let numerator = ((high.value.0 as u128) << width) | low.value.0 as u128;
    let result = if signed {
        let numerator = if width == 64 {
            numerator as i128
        } else if high.value.0 & (1 << (width - 1)) != 0 {
            numerator as i128 - (1i128 << (2 * width))
        } else {
            numerator as i128
        };
        let divisor = divisor.signed();
        let quotient = numerator
            .checked_div(divisor)
            .ok_or_else(|| Error::new("divide_error", "integer quotient exceeds destination"))?;
        let limit = 1i128 << (width - 1);
        if quotient < -limit || quotient >= limit {
            return Err(Error::new(
                "divide_error",
                "integer quotient exceeds destination",
            ));
        }
        (if remainder {
            numerator % divisor
        } else {
            quotient
        }) as u64
    } else {
        let divisor = divisor.value.0 as u128;
        let quotient = numerator / divisor;
        if quotient > mask(width) as u128 {
            return Err(Error::new(
                "divide_error",
                "integer quotient exceeds destination",
            ));
        }
        (if remainder {
            numerator % divisor
        } else {
            quotient
        }) as u64
    };
    Bits::new(width, result)
}
fn operations(
    ops: &[Operation],
    state: &mut MachineState,
    temps: &mut BTreeMap<u16, Bits>,
    depth: usize,
) -> Result<()> {
    if depth > 8 || ops.len() > 256 {
        return Err(Error::new("invalid_ir", "instruction effect limit"));
    }
    for op in ops {
        match op {
            Operation::TransferVector {
                register,
                address,
                store,
                aligned,
            } => {
                let address = evaluate(address, state, temps)?;
                if address.width != 64 {
                    return Err(Error::new(
                        "invalid_ir",
                        "vector memory address must be64bits",
                    ));
                }
                state.transfer_vector(*register, address.value.0, *store, *aligned)?;
            }
            Operation::PackedVectorMemory {
                operation,
                lane_width,
                destination,
                address,
            } => {
                let address = evaluate(address, state, temps)?;
                if address.width != 64 {
                    return Err(Error::new(
                        "invalid_ir",
                        "vector memory address must be64bits",
                    ));
                }
                state.packed_memory(*destination, *operation, *lane_width, address.value.0)?;
            }
            Operation::ShiftVectorMemory {
                operation,
                lane_width,
                register,
                address,
            } => {
                let address = evaluate(address, state, temps)?;
                if address.width != 64 {
                    return Err(Error::new(
                        "invalid_ir",
                        "vector memory address must be64bits",
                    ));
                }
                state.shift_memory(*register, *operation, *lane_width, address.value.0)?;
            }
            Operation::ShiftVectorDynamic {
                operation,
                lane_width,
                register,
                count,
            } => {
                let count = evaluate(count, state, temps)?;
                if count.width != 64 {
                    return Err(Error::new("invalid_ir", "packed count must be64bits"));
                }
                state.context.shift_vector(
                    *register,
                    *operation,
                    *lane_width,
                    count.value.0.min(64) as u8,
                )?;
            }
            Operation::ShiftVector {
                operation,
                lane_width,
                register,
                count,
            } => state
                .context
                .shift_vector(*register, *operation, *lane_width, *count)?,
            Operation::Neon {
                operation,
                vector_bits,
                lane_width,
                destination,
                sources,
            } => {
                state
                    .context
                    .neon(*operation, *vector_bits, *lane_width, *destination, sources)?
            }
            Operation::PackedVector {
                operation,
                lane_width,
                destination,
                source,
            } => {
                state
                    .context
                    .packed_vector(*destination, *source, *operation, *lane_width)?;
            }
            Operation::CopyVector {
                destination,
                source,
                destination_offset,
                source_offset,
                width,
            } => {
                state.context.copy_vector(
                    *destination,
                    *source,
                    *destination_offset,
                    *source_offset,
                    *width,
                )?;
            }
            Operation::WriteVector {
                register,
                offset,
                value,
            } => {
                let value = evaluate(value, state, temps)?;
                state
                    .context
                    .vectors
                    .entry(*register)
                    .or_default()
                    .write(*offset, value)?;
            }
            Operation::ZeroVector {
                register,
                start,
                end,
            } => {
                crate::vector::validate_range(&(*start..*end))?;
                if start == end {
                    continue;
                }
                state
                    .context
                    .vectors
                    .entry(*register)
                    .or_default()
                    .zero(*start..*end)?;
            }
            Operation::WriteMxcsr { value } => {
                let value = evaluate(value, state, temps)?;
                state.context.write_mxcsr(value)?;
            }
            Operation::Bind { id, value } => {
                let v = evaluate(value, state, temps)?;
                if temps.insert(*id, v).is_some() {
                    return Err(Error::new("invalid_ir", "duplicate temporary definition"));
                }
            }
            Operation::WriteRegister { slice, value } => {
                let v = evaluate(value, state, temps)?;
                state.write_register(*slice, v)?;
            }
            Operation::Store {
                address,
                width,
                value,
            } => {
                let a = evaluate(address, state, temps)?;
                if a.width != 64 {
                    return Err(Error::new("invalid_ir", "store pointer must be 64 bits"));
                }
                let v = evaluate(value, state, temps)?;
                state.store(a.value.0, *width, v)?;
            }
            Operation::WriteFlag { flag, value } => {
                let v = value
                    .as_ref()
                    .map(|e| evaluate(e, state, temps))
                    .transpose()?;
                if v.is_some_and(|x| x.width != 1) {
                    return Err(Error::new("invalid_ir", "flag expression must be boolean"));
                }
                state.flags.insert(*flag, v.map(|x| x.value.0 != 0));
            }
            Operation::Syscall { continuation } => state.syscall(*continuation)?,
            Operation::Trap { class } => {
                return Err(Error::new(
                    "processor_trap",
                    format!("{class:?}: explicit user-mode/environment boundary"),
                ))
            }
            Operation::Atomic {
                operation,
                address,
                operand,
                expected,
                result,
            } => {
                if temps.contains_key(result) {
                    return Err(Error::new("invalid_ir", "duplicate atomic temporary"));
                }
                let address = evaluate(address, state, temps)?;
                let operand = evaluate(operand, state, temps)?;
                let expected = evaluate(expected, state, temps)?;
                if address.width != 64 {
                    return Err(Error::new("invalid_ir", "atomic address must be64 bits"));
                }
                let old = state.atomic(*operation, address.value.0, operand, expected)?;
                temps.insert(*result, old);
            }
            Operation::Fence { .. } => {}
            Operation::Conditional {
                condition,
                then_ops,
                else_ops,
            } => {
                let v = evaluate(condition, state, temps)?;
                if v.width != 1 {
                    return Err(Error::new("invalid_ir", "condition must be boolean"));
                }
                operations(
                    if v.value.0 != 0 { then_ops } else { else_ops },
                    state,
                    temps,
                    depth + 1,
                )?;
            }
        }
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Step {
    Next { target: Address },
    Call { target: Address, return_to: Address },
    Return { target: Address },
}
pub fn step(instruction: &LiftedInstruction, state: &mut MachineState) -> Result<Step> {
    state.validate()?;
    if let Some(reason) = &instruction.unsupported {
        return Err(Error::new("unsupported_semantics", reason.clone()));
    }
    let mut staged = state.clone();
    let mut temps = BTreeMap::new();
    operations(&instruction.operations, &mut staged, &mut temps, 0)?;
    let eval = |e: &Expr| -> Result<Address> {
        let v = evaluate(e, &staged, &temps)?;
        if v.width != 64 {
            return Err(Error::new("invalid_ir", "control target must be 64 bits"));
        }
        Ok(v.value)
    };
    let event = match instruction
        .control
        .as_ref()
        .ok_or_else(|| Error::new("invalid_ir", "missing control transfer"))?
    {
        Control::Next { target } => Step::Next { target: *target },
        Control::Jump { target } => Step::Next {
            target: eval(target)?,
        },
        Control::Branch {
            condition,
            taken,
            fallthrough,
        } => {
            let c = evaluate(condition, &staged, &temps)?;
            if c.width != 1 {
                return Err(Error::new("invalid_ir", "branch condition must be boolean"));
            }
            Step::Next {
                target: if c.value.0 != 0 { *taken } else { *fallthrough },
            }
        }
        Control::Call { target, return_to } => Step::Call {
            target: eval(target)?,
            return_to: *return_to,
        },
        Control::Return { target } => Step::Return {
            target: eval(target)?,
        },
    };
    let target = match &event {
        Step::Next { target } | Step::Call { target, .. } | Step::Return { target } => target,
    };
    if !canonical(target.0) {
        return Err(Error::new(
            "control_fault",
            "noncanonical 48-bit control target",
        ));
    }
    *state = staged;
    Ok(event)
}
#[derive(Debug, Serialize)]
pub struct Execution {
    pub state: MachineState,
    pub steps: usize,
    pub stop: String,
    pub next: Address,
    pub calls: Vec<Address>,
}
pub fn execute(
    instructions: &[LiftedInstruction],
    mut state: MachineState,
    budget: usize,
) -> Result<Execution> {
    if budget == 0 || budget > 100_000 {
        return Err(Error::new("step_limit", "steps must be 1..100000"));
    }
    state.validate()?;
    let first = instructions
        .first()
        .ok_or_else(|| Error::new("empty_ir", "no instructions"))?;
    if instructions
        .iter()
        .any(|i| i.location.space != first.location.space)
    {
        return Err(Error::new("invalid_ir", "mixed code address spaces"));
    }
    let code: BTreeMap<_, _> = instructions
        .iter()
        .map(|i| (i.location.address.0, i))
        .collect();
    if code.len() != instructions.len() {
        return Err(Error::new("invalid_ir", "duplicate instruction location"));
    }
    let mut at = first.location.address;
    let mut calls = vec![];
    let mut depth = 0usize;
    for n in 0..budget {
        let Some(instruction) = code.get(&at.0) else {
            return Ok(Execution {
                state,
                steps: n,
                stop: "escaped_code_window".into(),
                next: at,
                calls,
            });
        };
        match step(instruction, &mut state)? {
            Step::Next { target } => at = target,
            Step::Call { target, .. } => {
                calls.push(target);
                at = target;
                if !code.contains_key(&at.0) {
                    return Ok(Execution {
                        state,
                        steps: n + 1,
                        stop: "external_call".into(),
                        next: at,
                        calls,
                    });
                }
                depth += 1;
            }
            Step::Return { target } => {
                at = target;
                if depth == 0 {
                    return Ok(Execution {
                        state,
                        steps: n + 1,
                        stop: "returned".into(),
                        next: at,
                        calls,
                    });
                }
                depth -= 1;
            }
        }
    }
    Ok(Execution {
        state,
        steps: budget,
        stop: "step_budget".into(),
        next: at,
        calls,
    })
}
