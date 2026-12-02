//! Legacy SSE/SSE2 scalar FP and its register/memory transport.
use super::*;
use crate::{
    context::{FloatFormat, FloatOperation, FloatOutput},
    vector,
};
mod intrinsic;

pub(super) fn xmm(r: XReg) -> LiftResult<vector::Register> {
    let index = (r as u32)
        .checked_sub(XReg::XMM0 as u32)
        .filter(|&index| index < 16)
        .ok_or_else(|| format!("expected a legacy XMM0..15 register, got {r:?}"))?;
    vector::Register::new(index as u8).map_err(|error| error.to_string())
}
fn vector_read(r: vector::Register, width: u8) -> Expr {
    Expr::Vector {
        register: r,
        offset: 0,
        width,
    }
}
fn copy(destination: vector::Register, source: vector::Register, width: u16) -> Operation {
    Operation::CopyVector {
        destination,
        source,
        destination_offset: 0,
        source_offset: 0,
        width,
    }
}
fn zero(register: vector::Register, start: u16) -> Operation {
    Operation::ZeroVector {
        register,
        start,
        end: 128,
    }
}
pub(super) fn allows_repeat(i: &Instruction) -> bool {
    if intrinsic::supports(i.mnemonic()) {
        return true;
    }
    matches!(
        i.mnemonic(),
        Mnemonic::Addss
            | Mnemonic::Subss
            | Mnemonic::Mulss
            | Mnemonic::Divss
            | Mnemonic::Addsd
            | Mnemonic::Subsd
            | Mnemonic::Mulsd
            | Mnemonic::Divsd
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movq
    )
}
pub(super) fn effects(i: &Instruction) -> Option<LiftResult<Vec<Operation>>> {
    if intrinsic::supports(i.mnemonic()) {
        return Some(lower(i));
    }
    use Mnemonic::*;
    if !matches!(
        i.mnemonic(),
        Addss
            | Subss
            | Mulss
            | Divss
            | Addsd
            | Subsd
            | Mulsd
            | Divsd
            | Movss
            | Movsd
            | Movd
            | Movq
            | Movaps
            | Movapd
            | Movups
            | Movupd
            | Movdqa
            | Movdqu
            | Xorps
            | Xorpd
            | Pxor
            | Ldmxcsr
            | Stmxcsr
    ) {
        return None;
    }
    Some(lower(i))
}
fn lower(i: &Instruction) -> LiftResult<Vec<Operation>> {
    use Mnemonic::*;
    if i.encoding() != iced_x86::EncodingKind::Legacy {
        return Err("only legacy SSE/SSE2 encodings are modeled in this slice".into());
    }
    if matches!(i.mnemonic(), Ldmxcsr | Stmxcsr) {
        if i.op_count() != 1 || i.op0_kind() != OpKind::Memory || i.memory_size().size() != 4 {
            return Err("MXCSR transfer requires m32".into());
        }
        return Ok(vec![if i.mnemonic() == Ldmxcsr {
            Operation::WriteMxcsr {
                value: Expr::load(address(i)?, 32),
            }
        } else {
            Operation::Store {
                address: address(i)?,
                width: 32,
                value: Expr::Mxcsr,
            }
        }]);
    }
    if i.op_count() != 2 {
        return Err("legacy SSE/SSE2 operation requires two operands".into());
    }
    if intrinsic::supports(i.mnemonic()) {
        return intrinsic::lower(i);
    }
    let destination = if i.op0_kind() == OpKind::Register {
        xmm(i.op0_register()).ok()
    } else {
        None
    };
    let source = if i.op1_kind() == OpKind::Register {
        xmm(i.op1_register()).ok()
    } else {
        None
    };
    if matches!(i.mnemonic(), Xorps | Xorpd | Pxor) {
        let destination = destination.ok_or("self-zeroing requires an XMM destination")?;
        if source != Some(destination) {
            return Err("non-self packed xor semantics are pending".into());
        }
        return Ok(vec![zero(destination, 0)]);
    }
    if matches!(
        i.mnemonic(),
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
    ) {
        if let (Some(destination), Some(source)) = (destination, source) {
            return Ok(vec![copy(destination, source, 128)]);
        }
        if i.memory_size().size() != 16 {
            return Err("legacy packed transfer requires m128".into());
        }
        let (register, store) = if let Some(register) = destination {
            if i.op1_kind() != OpKind::Memory {
                return Err("packed load needs memory".into());
            }
            (register, false)
        } else if let Some(register) = source {
            if i.op0_kind() != OpKind::Memory {
                return Err("packed store needs memory".into());
            }
            (register, true)
        } else {
            return Err("packed transfer needs an XMM register".into());
        };
        return Ok(vec![Operation::TransferVector {
            register,
            address: address(i)?,
            store,
            aligned: matches!(i.mnemonic(), Movaps | Movapd | Movdqa),
        }]);
    }
    if matches!(i.mnemonic(), Movd | Movq | Movss | Movsd) {
        let width = if matches!(i.mnemonic(), Movd | Movss) {
            32
        } else {
            64
        };
        let scalar_float = matches!(i.mnemonic(), Movss | Movsd);
        if let Some(destination) = destination {
            let mut ops = if let Some(source) = source {
                vec![copy(destination, source, u16::from(width))]
            } else {
                if scalar_float && i.op1_kind() != OpKind::Memory {
                    return Err("scalar FP move needs an XMM or memory source".into());
                }
                if i.op1_kind() == OpKind::Memory
                    && i.memory_size().size() != usize::from(width / 8)
                {
                    return Err("scalar vector load width mismatch".into());
                }
                vec![
                    bind(0, read(i, 1, width)?),
                    Operation::WriteVector {
                        register: destination,
                        offset: 0,
                        value: t(0),
                    },
                ]
            };
            if !scalar_float || i.op1_kind() == OpKind::Memory {
                ops.push(zero(destination, u16::from(width)));
            }
            return Ok(ops);
        }
        let source =
            source.ok_or("MMX and non-vector scalar moves are not modeled by SSE transport")?;
        if scalar_float && i.op0_kind() != OpKind::Memory {
            return Err("scalar FP store needs a memory destination".into());
        }
        if i.op0_kind() == OpKind::Memory && i.memory_size().size() != usize::from(width / 8) {
            return Err("scalar vector store width mismatch".into());
        }
        return Ok(vec![
            bind(0, vector_read(source, width)),
            write(i, 0, width, t(0))?,
        ]);
    }
    let destination = destination.ok_or("scalar FP arithmetic needs an XMM destination")?;
    let format = if matches!(i.mnemonic(), Addss | Subss | Mulss | Divss) {
        FloatFormat::Binary32
    } else {
        FloatFormat::Binary64
    };
    let width = format.width();
    let rhs = if let Some(source) = source {
        vector_read(source, width)
    } else {
        if i.op1_kind() != OpKind::Memory || i.memory_size().size() != usize::from(width / 8) {
            return Err("scalar FP source width/kind mismatch".into());
        }
        Expr::load(address(i)?, width)
    };
    let operation = match i.mnemonic() {
        Addss | Addsd => FloatOperation::Add,
        Subss | Subsd => FloatOperation::Subtract,
        Mulss | Mulsd => FloatOperation::Multiply,
        Divss | Divsd => FloatOperation::Divide,
        _ => return Err("unknown scalar FP arithmetic".into()),
    };
    let expression = |output| Expr::Float {
        format,
        operation,
        output,
        left: Box::new(t(0)),
        right: Box::new(t(1)),
        mxcsr: Box::new(t(2)),
    };
    // Snapshot all inputs and both results before changing destination/status.
    Ok(vec![
        bind(1, rhs),
        bind(0, vector_read(destination, width)),
        bind(2, Expr::Mxcsr),
        bind(3, expression(FloatOutput::Bits)),
        bind(4, expression(FloatOutput::Mxcsr)),
        Operation::WriteVector {
            register: destination,
            offset: 0,
            value: t(3),
        },
        Operation::WriteMxcsr { value: t(4) },
    ])
}
