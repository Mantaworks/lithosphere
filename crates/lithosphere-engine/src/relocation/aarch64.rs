use super::*;
use yaxpeax_arm::armv8::a64::Operand;
#[derive(Clone, Copy)]
enum Kind {
    Control { bits: u32, shift: u32 },
    Address { page: bool },
    Literal,
}
fn word(instruction: &InstructionView) -> Result<u32> {
    let bytes = crate::patch::bytes(&instruction.bytes)?;
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| {
        Error::new(
            "relocation_alignment",
            "AArch64 relocation requires complete4-byte instructions",
        )
    })?))
}
fn kind(word: u32) -> Option<Kind> {
    if word & 0x7c000000 == 0x14000000 {
        Some(Kind::Control { bits: 26, shift: 0 })
    } else if word & 0xff000010 == 0x54000000 || word & 0x7e000000 == 0x34000000 {
        Some(Kind::Control { bits: 19, shift: 5 })
    } else if word & 0x7e000000 == 0x36000000 {
        Some(Kind::Control { bits: 14, shift: 5 })
    } else if word & 0x1f000000 == 0x10000000 {
        Some(Kind::Address {
            page: word >> 31 != 0,
        })
    } else if word & 0x3b000000 == 0x18000000 {
        Some(Kind::Literal)
    } else {
        None
    }
}
fn signed(value: u32, bits: u32) -> i64 {
    ((value as i64) << (64 - bits)) >> (64 - bits)
}
fn address(base: u64, offset: i64) -> Result<u64> {
    u64::try_from(base as i128 + offset as i128).map_err(|_| {
        Error::new(
            "relocation_range",
            "PC-relative source target wraps the64-bit address space",
        )
    })
}
fn old_target(word: u32, kind: Kind, pc: u64) -> Result<u64> {
    match kind {
        Kind::Control { bits, shift } => {
            address(pc, signed((word >> shift) & ((1 << bits) - 1), bits) * 4)
        }
        Kind::Literal => address(pc, signed((word >> 5) & 0x7ffff, 19) * 4),
        Kind::Address { page } => {
            let value = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2);
            address(
                if page { pc & !4095 } else { pc },
                signed(value, 21) * if page { 4096 } else { 1 },
            )
        }
    }
}
fn field(target: u64, pc: u64, bits: u32, scale: i128) -> Result<u32> {
    let delta = target as i128 - pc as i128;
    if delta % scale != 0
        || delta / scale < -(1i128 << (bits - 1))
        || delta / scale >= (1i128 << (bits - 1))
    {
        return Err(Error::new("relocation_range","AArch64 PC-relative target is outside its aligned signed encoding range; no implicit scratch-register veneer"));
    }
    Ok((delta / scale) as u32 & ((1u32 << bits) - 1))
}
fn rewrite(word: u32, kind: Kind, pc: u64, target: u64) -> Result<u32> {
    match kind {
        Kind::Control { bits, shift } => {
            let mask = ((1u32 << bits) - 1) << shift;
            Ok((word & !mask) | (field(target, pc, bits, 4)? << shift))
        }
        Kind::Literal => Ok((word & !0x00ffffe0) | (field(target, pc, 19, 4)? << 5)),
        Kind::Address { page } => {
            let value = field(
                target,
                if page { pc & !4095 } else { pc },
                21,
                if page { 4096 } else { 1 },
            )?;
            Ok((word & !0x60ffffe0) | ((value & 3) << 29) | ((value >> 2) << 5))
        }
    }
}
pub(super) fn pc_data(instruction: &InstructionView) -> Result<Option<(&'static str, u64)>> {
    let w = word(instruction)?;
    let result = match kind(w) {
        Some(Kind::Address { page }) => Some((
            if page {
                "pc_relative_page"
            } else {
                "pc_relative_address"
            },
            old_target(w, Kind::Address { page }, instruction.location.address.0)?,
        )),
        Some(Kind::Literal) => Some((
            "pc_relative_data",
            old_target(w, Kind::Literal, instruction.location.address.0)?,
        )),
        _ => None,
    };
    if let Some((_, target)) = result {
        let offset = instruction
            .arm
            .as_ref()
            .and_then(|i| {
                i.operands.iter().find_map(|o| {
                    if let Operand::PCOffset(value) = o {
                        Some(*value)
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| {
                Error::new(
                    "relocation_decode",
                    "PC-relative data decoder operand missing",
                )
            })?;
        let base = if matches!(kind(w), Some(Kind::Address { page: true })) {
            instruction.location.address.0 & !4095
        } else {
            instruction.location.address.0
        };
        if address(base, offset)? != target {
            return Err(Error::new(
                "relocation_decode",
                "independent AArch64 decoder and encoded data target disagree",
            ));
        }
    }
    Ok(result)
}
pub(super) fn check_operands(old: &InstructionView, new: &InstructionView) -> Result<()> {
    let old = old
        .arm
        .as_ref()
        .ok_or_else(|| Error::new("relocation_decode", "AArch64 source missing"))?;
    let new = new
        .arm
        .as_ref()
        .ok_or_else(|| Error::new("relocation_decode", "AArch64 output missing"))?;
    if old.opcode != new.opcode
        || old
            .operands
            .iter()
            .zip(&new.operands)
            .any(|(a, b)| !matches!((a, b), (Operand::PCOffset(_), Operand::PCOffset(_))) && a != b)
    {
        return Err(Error::new(
            "relocation_effect",
            "AArch64 opcode or non-PC operand changed",
        ));
    }
    Ok(())
}
pub(super) fn encode(
    request: &Request,
    instructions: &[InstructionView],
    continuation: bool,
    source_offsets: &BTreeMap<u64, usize>,
    cancel: &dyn Fn() -> bool,
) -> Result<Encoded> {
    request
        .destination
        .address
        .0
        .checked_add((instructions.len() + usize::from(continuation)) as u64 * 4)
        .ok_or_else(|| Error::new("relocation_range", "AArch64 destination span overflows"))?;
    if !request.destination.address.0.is_multiple_of(4) {
        return Err(Error::new(
            "relocation_alignment",
            "AArch64 destination must be4-byte aligned",
        ));
    }
    let mut bytes = vec![];
    let mut offsets = vec![];
    for (id, old) in instructions.iter().enumerate() {
        check(cancel)?;
        let original = word(old)?;
        let pc = request
            .destination
            .address
            .0
            .checked_add(id as u64 * 4)
            .ok_or_else(|| Error::new("relocation_range", "relocated AArch64 PC overflows"))?;
        let output = if let Some(kind) = kind(original) {
            let target = old_target(original, kind, old.location.address.0)?;
            let destination = if matches!(kind, Kind::Control { .. }) {
                if old.encoded_target.as_ref().map(|v| v.address.0) != Some(target) {
                    return Err(Error::new(
                        "relocation_decode",
                        "AArch64 branch decoder and encoded target disagree",
                    ));
                }
                internal_target(request, target, source_offsets)?.map_or(target, |index| {
                    request.destination.address.0 + index as u64 * 4
                })
            } else {
                target
            };
            rewrite(original, kind, pc, destination)?
        } else {
            if old
                .arm
                .as_ref()
                .is_some_and(|i| i.operands.iter().any(|o| matches!(o, Operand::PCOffset(_))))
                || old.encoded_target.is_some()
            {
                return Err(Error::new(
                    "relocation_pc_effect",
                    "unmodeled AArch64 PC-relative operand cannot be copied unchanged",
                ));
            }
            original
        };
        offsets.push(bytes.len());
        bytes.extend_from_slice(&output.to_le_bytes());
    }
    let tail = if continuation {
        let offset = bytes.len();
        let pc = request
            .destination
            .address
            .0
            .checked_add(offset as u64)
            .ok_or_else(|| Error::new("relocation_range", "AArch64 continuation PC overflows"))?;
        let output = rewrite(
            0x14000000,
            Kind::Control { bits: 26, shift: 0 },
            pc,
            request.source.address.0 + request.byte_count as u64,
        )?;
        bytes.extend_from_slice(&output.to_le_bytes());
        Some(offset)
    } else {
        None
    };
    Ok(Encoded {
        bytes,
        offsets,
        continuation: tail,
    })
}
