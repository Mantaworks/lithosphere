//! Legacy XMM packed logic, wrapping lanes, and immediate/vector/memory counts.
use super::*;
use crate::vector::PackedOperation;
pub(super) fn effects(i: &Instruction) -> Option<LiftResult<Vec<Operation>>> {
    use Mnemonic::*;
    if i.mnemonic() == Pshufd {
        return Some((|| {
            if i.encoding() != iced_x86::EncodingKind::Legacy
                || i.op_count() != 3
                || i.op0_kind() != OpKind::Register
                || !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
                || i.op2_kind() != OpKind::Immediate8
            {
                return Err("PSHUFD requires legacy XMM,XMM/m128,imm8".into());
            }
            let destination = super::fp::xmm(i.op0_register())?;
            let operation = PackedOperation::ShuffleDwords {
                control: i.immediate8(),
            };
            Ok(vec![if i.op1_kind() == OpKind::Memory {
                Operation::PackedVectorMemory {
                    operation,
                    lane_width: 32,
                    destination,
                    address: address(i)?,
                }
            } else {
                Operation::PackedVector {
                    operation,
                    lane_width: 32,
                    destination,
                    source: super::fp::xmm(i.op1_register())?,
                }
            }])
        })());
    }
    let shift = match i.mnemonic() {
        Psllw => Some((crate::vector::ShiftOperation::Left, 16)),
        Pslld => Some((crate::vector::ShiftOperation::Left, 32)),
        Psllq => Some((crate::vector::ShiftOperation::Left, 64)),
        Psrlw => Some((crate::vector::ShiftOperation::LogicalRight, 16)),
        Psrld => Some((crate::vector::ShiftOperation::LogicalRight, 32)),
        Psrlq => Some((crate::vector::ShiftOperation::LogicalRight, 64)),
        Psraw => Some((crate::vector::ShiftOperation::ArithmeticRight, 16)),
        Psrad => Some((crate::vector::ShiftOperation::ArithmeticRight, 32)),
        _ => None,
    };
    if let Some((operation, lane_width)) = shift {
        return Some((|| {
            if i.encoding() != iced_x86::EncodingKind::Legacy
                || i.op_count() != 2
                || i.op0_kind() != OpKind::Register
            {
                return Err("packed shifts require legacy XMM destination".into());
            }
            let register = super::fp::xmm(i.op0_register())?;
            if i.op1_kind() == OpKind::Memory {
                return Ok(vec![Operation::ShiftVectorMemory {
                    operation,
                    lane_width,
                    register,
                    address: address(i)?,
                }]);
            }
            if i.op1_kind() == OpKind::Register {
                let source = super::fp::xmm(i.op1_register())?;
                return Ok(vec![Operation::ShiftVectorDynamic {
                    operation,
                    lane_width,
                    register,
                    count: Expr::Vector {
                        register: source,
                        offset: 0,
                        width: 64,
                    },
                }]);
            }
            if i.op1_kind() != OpKind::Immediate8 {
                return Err("packed count requiresXMM/m128/imm8".into());
            }
            Ok(vec![Operation::ShiftVector {
                operation,
                lane_width,
                register: super::fp::xmm(i.op0_register())?,
                count: i.immediate8(),
            }])
        })());
    }
    let (operation, lane_width) = match i.mnemonic() {
        Pshufb => (PackedOperation::ShuffleBytes, 8),
        Packuswb => (PackedOperation::PackSignedWordsToUnsignedBytes, 16),
        Psadbw => (PackedOperation::SumAbsoluteByteDifferences, 8),
        Pand | Andps | Andpd => (PackedOperation::And, 8),
        Pandn | Andnps | Andnpd => (PackedOperation::AndNot, 8),
        Por | Orps | Orpd => (PackedOperation::Or, 8),
        Pxor | Xorps | Xorpd => {
            // Preserve the accepted self-zero lowering and canonical exports.
            if i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && i.op0_register() == i.op1_register()
            {
                return None;
            }
            (PackedOperation::Xor, 8)
        }
        Paddsb => (PackedOperation::SignedSaturatingAdd, 8),
        Paddsw => (PackedOperation::SignedSaturatingAdd, 16),
        Paddusb => (PackedOperation::UnsignedSaturatingAdd, 8),
        Paddusw => (PackedOperation::UnsignedSaturatingAdd, 16),
        Psubsb => (PackedOperation::SignedSaturatingSubtract, 8),
        Psubsw => (PackedOperation::SignedSaturatingSubtract, 16),
        Psubusb => (PackedOperation::UnsignedSaturatingSubtract, 8),
        Psubusw => (PackedOperation::UnsignedSaturatingSubtract, 16),
        Paddb => (PackedOperation::Add, 8),
        Paddw => (PackedOperation::Add, 16),
        Paddd => (PackedOperation::Add, 32),
        Paddq => (PackedOperation::Add, 64),
        Psubb => (PackedOperation::Subtract, 8),
        Psubw => (PackedOperation::Subtract, 16),
        Psubd => (PackedOperation::Subtract, 32),
        Psubq => (PackedOperation::Subtract, 64),
        _ => return None,
    };
    Some((|| {
        if i.encoding() != iced_x86::EncodingKind::Legacy
            || i.op_count() != 2
            || i.op0_kind() != OpKind::Register
            || !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
        {
            return Err(
                "packed effect requires legacy128 XMM destination and XMM/m128 source; VEX/EVEX pending"
                    .into(),
            );
        }
        if i.op1_kind() == OpKind::Memory {
            return Ok(vec![Operation::PackedVectorMemory {
                operation,
                lane_width,
                destination: super::fp::xmm(i.op0_register())?,
                address: address(i)?,
            }]);
        }
        Ok(vec![Operation::PackedVector {
            operation,
            lane_width,
            destination: super::fp::xmm(i.op0_register())?,
            source: super::fp::xmm(i.op1_register())?,
        }])
    })())
}
