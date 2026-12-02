//! Intel093US2B SHLD/SHRD4-640..645. Undefined word results stay unsupported.
use super::*;

pub(super) fn effects(i: &Instruction) -> LiftResult<Vec<Operation>> {
    let width = operand_width(i, 0)?;
    if !matches!(width, 16 | 32 | 64) || i.op_count() != 3 {
        return Err("unsupported double-precision shift width or operand count".into());
    }
    if width == 16 && (i.op2_kind() != OpKind::Immediate8 || i.immediate8() & 31 > 16) {
        return Err(
            "16-bit variable/out-of-range SHLD/SHRD needs undefined-destination semantics".into(),
        );
    }
    let left = i.mnemonic() == Mnemonic::Shld;
    let mut ops = vec![
        bind(0, read(i, 0, width)?),
        bind(3, read(i, 1, width)?),
        bind(
            1,
            b(
                Binary::And,
                Expr::unary(Unary::ZeroExtend, width, read(i, 2, 8)?),
                k(width, if width == 64 { 63 } else { 31 }),
            ),
        ),
    ];
    // Total IR shifts also cover masked count zero without a host width shift.
    let result = b(
        Binary::Or,
        b(if left { Binary::Shl } else { Binary::Shr }, t(0), t(1)),
        b(
            if left { Binary::Shr } else { Binary::Shl },
            t(3),
            b(Binary::Sub, k(width, u64::from(width)), t(1)),
        ),
    );
    ops.push(bind(2, result));
    ops.push(write(i, 0, width, t(2))?);
    let mut changed = common_flags(width);
    changed.push(Operation::WriteFlag {
        flag: Flag::Af,
        value: None,
    });
    changed.push(flag_write(
        Flag::Cf,
        Expr::unary(
            Unary::Truncate,
            1,
            b(
                Binary::Shr,
                t(0),
                if left {
                    b(Binary::Sub, k(width, u64::from(width)), t(1))
                } else {
                    b(Binary::Sub, t(1), k(width, 1))
                },
            ),
        ),
    ));
    changed.push(Operation::Conditional {
        condition: b(Binary::Eq, t(1), k(width, 1)),
        then_ops: vec![flag_write(
            Flag::Of,
            b(Binary::Xor, top(t(0), width), top(t(2), width)),
        )],
        else_ops: vec![Operation::WriteFlag {
            flag: Flag::Of,
            value: None,
        }],
    });
    ops.push(Operation::Conditional {
        condition: invert(b(Binary::Eq, t(1), k(width, 0))),
        then_ops: changed,
        else_ops: vec![],
    });
    Ok(ops)
}
