use super::*;
pub(super) fn supports(i: &Instruction) -> bool {
    matches!(
        i.mnemonic(),
        Mnemonic::Xchg
            | Mnemonic::Xadd
            | Mnemonic::Cmpxchg
            | Mnemonic::Lfence
            | Mnemonic::Sfence
            | Mnemonic::Mfence
    )
}
pub(super) fn effects(i: &Instruction) -> LiftResult<Vec<Operation>> {
    use crate::atomic::{Fence, Operation as A};
    use Mnemonic::*;
    if matches!(i.mnemonic(), Lfence | Sfence | Mfence) {
        if i.has_lock_prefix() || i.op_count() != 0 {
            return Err("invalid fence encoding".into());
        }
        return Ok(vec![Operation::Fence {
            ordering: match i.mnemonic() {
                Lfence => Fence::Load,
                Sfence => Fence::Store,
                _ => Fence::Full,
            },
        }]);
    }
    if i.op0_kind() != OpKind::Memory || i.op1_kind() != OpKind::Register || i.op_count() != 2 {
        return Err("this atomic slice requires memory destination and GPR source".into());
    }
    if i.mnemonic() != Xchg && !i.has_lock_prefix() {
        return Err("unlocked XADD/CMPXCHG require a separate non-atomic effect contract".into());
    }
    let width = operand_width(i, 1)?;
    let register = slice(i.op1_register())?;
    let accumulator = RegisterSlice {
        register: Register::Rax,
        width,
        offset: 0,
        zero_upper: width == 32,
    };
    let operation = match i.mnemonic() {
        Xchg => A::Exchange,
        Xadd => A::Add,
        _ => A::CompareExchange,
    };
    let mut ops = vec![
        bind(9, address(i)?),
        bind(7, read(i, 1, width)?),
        bind(
            8,
            if operation == A::CompareExchange {
                Expr::Register { slice: accumulator }
            } else {
                k(width, 0)
            },
        ),
        Operation::Atomic {
            operation,
            address: t(9),
            operand: t(7),
            expected: t(8),
            result: 3,
        },
    ];
    match operation {
        A::Exchange => ops.push(Operation::WriteRegister {
            slice: register,
            value: t(3),
        }),
        A::Add => {
            ops.extend([
                bind(0, t(3)),
                bind(1, t(7)),
                bind(2, b(Binary::Add, t(0), t(1))),
            ]);
            ops.extend(arithmetic_flags(width, false, false));
            ops.push(Operation::WriteRegister {
                slice: register,
                value: t(3),
            });
        }
        A::CompareExchange => {
            ops.extend([
                bind(0, t(8)),
                bind(1, t(3)),
                bind(2, b(Binary::Sub, t(0), t(1))),
            ]);
            ops.extend(arithmetic_flags(width, true, false));
            ops.push(Operation::Conditional {
                condition: b(Binary::Eq, t(0), t(1)),
                then_ops: vec![],
                else_ops: vec![Operation::WriteRegister {
                    slice: accumulator,
                    value: t(3),
                }],
            });
        }
    }
    Ok(ops)
}
