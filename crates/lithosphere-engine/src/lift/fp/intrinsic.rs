//! Finite P11 comparison/conversion cohort, legacy encodings only.
use super::*;
use crate::context::{FloatIntrinsic, FloatValueType};
pub(super) fn supports(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Comiss
            | Comisd
            | Ucomiss
            | Ucomisd
            | Cvtsi2ss
            | Cvtsi2sd
            | Cvtss2si
            | Cvtsd2si
            | Cvttss2si
            | Cvttsd2si
            | Cvtss2sd
            | Cvtsd2ss
    )
}
fn source(i: &Instruction, width: u8, vector: bool) -> LiftResult<Expr> {
    if i.op1_kind() == OpKind::Memory {
        if i.memory_size().size() != usize::from(width / 8) {
            return Err("FP intrinsic memory width mismatch".into());
        }
        return Ok(Expr::load(address(i)?, width));
    }
    if i.op1_kind() != OpKind::Register {
        return Err("FP intrinsic source must be register or memory".into());
    }
    if vector {
        Ok(vector_read(xmm(i.op1_register())?, width))
    } else {
        let reg = slice(i.op1_register())?;
        if reg.width != width {
            return Err("FP conversion integer source width mismatch".into());
        }
        Ok(Expr::Register { slice: reg })
    }
}
pub(super) fn lower(i: &Instruction) -> LiftResult<Vec<Operation>> {
    use FloatValueType::*;
    use Mnemonic::*;
    let m = i.mnemonic();
    let comparison = matches!(m, Comiss | Comisd | Ucomiss | Ucomisd);
    let int_to_float = matches!(m, Cvtsi2ss | Cvtsi2sd);
    let float_to_int = matches!(m, Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si);
    let function = if comparison {
        FloatIntrinsic::Compare {
            format: if matches!(m, Comiss | Ucomiss) {
                FloatFormat::Binary32
            } else {
                FloatFormat::Binary64
            },
            signaling: matches!(m, Comiss | Comisd),
        }
    } else {
        let (source, destination) = if int_to_float {
            let w = operand_width(i, 1)?;
            if !matches!(w, 32 | 64) {
                return Err("FP conversion needs signed32/64 source".into());
            }
            (
                if w == 32 { Signed32 } else { Signed64 },
                if m == Cvtsi2ss { Binary32 } else { Binary64 },
            )
        } else if float_to_int {
            let reg = slice(i.op0_register())?;
            if !matches!(reg.width, 32 | 64) {
                return Err("FP conversion needs signed32/64 destination".into());
            }
            (
                if matches!(m, Cvtss2si | Cvttss2si) {
                    Binary32
                } else {
                    Binary64
                },
                if reg.width == 32 { Signed32 } else { Signed64 },
            )
        } else if m == Cvtss2sd {
            (Binary32, Binary64)
        } else {
            (Binary64, Binary32)
        };
        FloatIntrinsic::Convert {
            source,
            destination,
            truncate: matches!(m, Cvttss2si | Cvttsd2si),
        }
    };
    if i.op0_kind() != OpKind::Register {
        return Err("FP intrinsic destination must be a register".into());
    }
    let width = function.input_width();
    let input = source(i, width, !int_to_float)?;
    let mut ops = if comparison {
        vec![
            bind(1, input),
            bind(0, vector_read(xmm(i.op0_register())?, width)),
        ]
    } else {
        vec![bind(0, input), bind(1, k(width, 0))]
    };
    let expression = |output| Expr::FloatIntrinsic {
        function,
        output,
        left: Box::new(t(0)),
        right: Box::new(t(1)),
        mxcsr: Box::new(t(2)),
    };
    ops.extend([
        bind(2, Expr::Mxcsr),
        bind(3, expression(FloatOutput::Bits)),
        bind(4, expression(FloatOutput::Mxcsr)),
    ]);
    if comparison {
        for (f, bit) in [(Flag::Cf, 0), (Flag::Pf, 2), (Flag::Zf, 6)] {
            ops.push(flag_write(
                f,
                Expr::unary(Unary::Truncate, 1, b(Binary::Shr, t(3), k(8, bit))),
            ));
        }
        for f in [Flag::Af, Flag::Sf, Flag::Of] {
            ops.push(flag_write(f, k(1, 0)));
        }
    } else if float_to_int {
        ops.push(write(i, 0, function.width(FloatOutput::Bits), t(3))?);
    } else {
        ops.push(Operation::WriteVector {
            register: xmm(i.op0_register())?,
            offset: 0,
            value: t(3),
        });
    }
    ops.push(Operation::WriteMxcsr { value: t(4) });
    Ok(ops)
}
