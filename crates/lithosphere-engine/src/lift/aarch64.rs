//! A64 effects owned in Rust. NZCV uses the IR sign/zero/carry/overflow bits.
use super::*;
use yaxpeax_arm::armv8::a64::{Opcode as A, Operand as O, ShiftStyle as H, SizeCode as S};
mod neon;
fn width(size: S) -> u8 {
    match size {
        S::X => 64,
        S::W => 32,
    }
}
fn register(n: u16) -> LiftResult<Register> {
    crate::architecture::ARM_REGISTERS
        .get(n as usize)
        .copied()
        .ok_or_else(|| "invalid A64 GPR index".into())
}
fn reg(size: S, n: u16, sp: bool) -> LiftResult<Expr> {
    let w = width(size);
    if n == 31 && !sp {
        return Ok(k(w, 0));
    }
    Ok(Expr::Register {
        slice: RegisterSlice {
            register: register(n)?,
            width: w,
            offset: 0,
            zero_upper: w == 32,
        },
    })
}
fn destination(op: O, value: Expr) -> LiftResult<Operation> {
    let (size, n, sp) = match op {
        O::Register(s, n) => (s, n, false),
        O::RegisterOrSP(s, n) => (s, n, true),
        _ => return Err("A64 destination is not a scalar GPR".into()),
    };
    let w = width(size);
    if n == 31 && !sp {
        return Ok(bind(90, value));
    }
    Ok(Operation::WriteRegister {
        slice: RegisterSlice {
            register: register(n)?,
            width: w,
            offset: 0,
            zero_upper: w == 32,
        },
        value,
    })
}
fn operand_width(op: O) -> LiftResult<u8> {
    match op {
        O::Register(s, _) | O::RegisterOrSP(s, _) => Ok(width(s)),
        _ => Err("A64 scalar register width required".into()),
    }
}
fn shift(value: Expr, style: H, amount: u8, w: u8) -> LiftResult<Expr> {
    let narrow = match style {
        H::UXTB | H::SXTB => 8,
        H::UXTH | H::SXTH => 16,
        H::UXTW | H::SXTW => 32,
        _ => w,
    };
    let signed = matches!(style, H::SXTB | H::SXTH | H::SXTW | H::SXTX);
    let value = if narrow < w {
        Expr::unary(
            if signed {
                Unary::SignExtend
            } else {
                Unary::ZeroExtend
            },
            w,
            Expr::unary(Unary::Truncate, narrow, value),
        )
    } else {
        value
    };
    if amount >= w {
        return Err("A64 shift amount is outside the encoded register width".into());
    }
    Ok(match style {
        H::LSL | H::UXTB | H::UXTH | H::UXTW | H::UXTX | H::SXTB | H::SXTH | H::SXTW | H::SXTX => {
            b(Binary::Shl, value, k(w, amount as u64))
        }
        H::LSR => b(Binary::Shr, value, k(w, amount as u64)),
        H::ASR => b(Binary::Sar, value, k(w, amount as u64)),
        H::ROR => b(
            Binary::Or,
            b(Binary::Shr, value.clone(), k(w, amount as u64)),
            b(Binary::Shl, value, k(w, (w - amount) as u64)),
        ),
    })
}
fn read(op: O, w: u8) -> LiftResult<Expr> {
    Ok(match op {
        O::Register(s, n) => {
            if width(s) != w {
                return Err("A64 register width mismatch".into());
            }
            reg(s, n, false)?
        }
        O::RegisterOrSP(s, n) => {
            if width(s) != w {
                return Err("A64 SP register width mismatch".into());
            }
            reg(s, n, true)?
        }
        O::Immediate(v) => k(w, v as u64),
        O::Imm64(v) => k(w, v),
        O::Imm16(v) => k(w, v as u64),
        O::ImmShift(v, n) => {
            if n >= w {
                return Err("A64 shifted immediate exceeds register width".into());
            }
            k(w, (v as u64) << n)
        }
        O::RegShift(h, n, s, r) => {
            let rw = width(s);
            let mut v = reg(s, r, false)?;
            if rw < w {
                v = Expr::unary(
                    if matches!(h, H::SXTW) {
                        Unary::SignExtend
                    } else {
                        Unary::ZeroExtend
                    },
                    w,
                    v,
                );
            } else if rw > w {
                v = Expr::unary(Unary::Truncate, w, v);
            }
            shift(v, h, n, w)?
        }
        _ => return Err("unsupported A64 scalar operand".into()),
    })
}
fn condition(c: u8) -> LiftResult<Expr> {
    if c > 15 {
        return Err("invalid A64 condition".into());
    }
    let base = match c >> 1 {
        0 => flag(Flag::Zf),
        1 => flag(Flag::Cf),
        2 => flag(Flag::Sf),
        3 => flag(Flag::Of),
        4 => b(Binary::And, flag(Flag::Cf), invert(flag(Flag::Zf))),
        5 => b(Binary::Eq, flag(Flag::Sf), flag(Flag::Of)),
        6 => b(
            Binary::And,
            invert(flag(Flag::Zf)),
            b(Binary::Eq, flag(Flag::Sf), flag(Flag::Of)),
        ),
        _ => k(1, 1),
    };
    Ok(if c & 1 != 0 && c != 15 {
        invert(base)
    } else {
        base
    })
}
fn flags(ops: &mut Vec<Operation>, w: u8, subtract: Option<bool>) {
    ops.push(flag_write(Flag::Sf, top(t(2), w)));
    ops.push(flag_write(Flag::Zf, b(Binary::Eq, t(2), k(w, 0))));
    let (c, v) = if let Some(sub) = subtract {
        let c = if sub {
            invert(b(Binary::Ult, t(0), t(1)))
        } else {
            b(Binary::Ult, t(2), t(0))
        };
        let relation = b(Binary::Xor, t(0), t(1));
        let relation = if sub {
            relation
        } else {
            Expr::unary(Unary::Not, w, relation)
        };
        let v = top(b(Binary::And, relation, b(Binary::Xor, t(0), t(2))), w);
        (c, v)
    } else {
        (k(1, 0), k(1, 0))
    };
    ops.push(flag_write(Flag::Cf, c));
    ops.push(flag_write(Flag::Of, v));
}
fn address(op: O, pc: u64) -> LiftResult<(Expr, Option<(u16, Expr)>)> {
    Ok(match op {
        O::RegPreIndex(n, off, write) => {
            let a = b(Binary::Add, reg(S::X, n, true)?, k(64, off as u64));
            (a, write.then(|| (n, t(0))))
        }
        O::RegPostIndex(n, off) => (
            reg(S::X, n, true)?,
            Some((n, b(Binary::Add, t(0), k(64, off as u64)))),
        ),
        O::RegRegOffset(n, r, s, h, amount) => {
            let mut index = reg(s, r, false)?;
            if width(s) < 64 {
                index = Expr::unary(
                    if matches!(h, H::SXTW) {
                        Unary::SignExtend
                    } else {
                        Unary::ZeroExtend
                    },
                    64,
                    index,
                );
            }
            let index = shift(index, h, amount, 64)?;
            (b(Binary::Add, reg(S::X, n, true)?, index), None)
        }
        O::PCOffset(off) => (k(64, pc.wrapping_add(off as u64)), None),
        _ => return Err("unsupported A64 memory address mode".into()),
    })
}
pub(super) fn effects(view: &InstructionView) -> LiftResult<(Vec<Operation>, Control)> {
    let i = view.arm.as_ref().ok_or("missing native A64 instruction")?;
    if let Some(requirement) = crate::protection::instruction(view) {
        return Err(format!(
            "{}: {}; {}",
            requirement.feature, requirement.machine_effect, requirement.environment
        ));
    }
    let p = i.operands;
    let pc = view.location.address.0;
    let next = pc
        .checked_add(4)
        .ok_or("A64 instruction address overflow")?;
    if let Some(ops) = neon::effects(view)? {
        return Ok((
            ops,
            Control::Next {
                target: Address(next),
            },
        ));
    }
    let mut ops = vec![];
    let mut control = Control::Next {
        target: Address(next),
    };
    match i.opcode {
        A::ADD
        | A::ADDS
        | A::SUB
        | A::SUBS
        | A::AND
        | A::ANDS
        | A::BIC
        | A::BICS
        | A::ORR
        | A::ORN
        | A::EOR
        | A::EON => {
            let w = operand_width(p[0])?;
            let a = read(p[1], w)?;
            let mut rhs = read(p[2], w)?;
            if matches!(i.opcode, A::BIC | A::BICS | A::ORN | A::EON) {
                rhs = Expr::unary(Unary::Not, w, rhs);
            }
            let op = match i.opcode {
                A::ADD | A::ADDS => Binary::Add,
                A::SUB | A::SUBS => Binary::Sub,
                A::AND | A::ANDS | A::BIC | A::BICS => Binary::And,
                A::ORR | A::ORN => Binary::Or,
                _ => Binary::Xor,
            };
            ops.extend([bind(0, a), bind(1, rhs), bind(2, b(op, t(0), t(1)))]);
            if matches!(i.opcode, A::ADDS | A::SUBS | A::ANDS | A::BICS) {
                flags(
                    &mut ops,
                    w,
                    if matches!(i.opcode, A::ADDS | A::SUBS) {
                        Some(i.opcode == A::SUBS)
                    } else {
                        None
                    },
                );
            }
            ops.push(destination(p[0], t(2))?);
        }
        A::MOVZ | A::MOVN | A::MOVK => {
            let w = operand_width(p[0])?;
            let immediate = read(p[1], w)?;
            let value = if i.opcode == A::MOVN {
                Expr::unary(Unary::Not, w, immediate)
            } else if i.opcode == A::MOVK {
                let shift = if let O::ImmShift(_, n) = p[1] { n } else { 0 };
                b(
                    Binary::Or,
                    b(Binary::And, read(p[0], w)?, k(w, !(0xffffu64 << shift))),
                    immediate,
                )
            } else {
                immediate
            };
            ops.push(destination(p[0], value)?);
        }
        A::MADD | A::MSUB | A::UMULH | A::SMULH => {
            let w = operand_width(p[0])?;
            let product = b(
                match i.opcode {
                    A::UMULH => Binary::UnsignedMultiplyHigh,
                    A::SMULH => Binary::SignedMultiplyHigh,
                    _ => Binary::Mul,
                },
                read(p[1], w)?,
                read(p[2], w)?,
            );
            let value = if matches!(i.opcode, A::MADD | A::MSUB) {
                b(
                    if i.opcode == A::MSUB {
                        Binary::Sub
                    } else {
                        Binary::Add
                    },
                    read(p[3], w)?,
                    product,
                )
            } else {
                product
            };
            ops.push(destination(p[0], value)?);
        }
        A::LSLV | A::LSRV | A::ASRV | A::RORV => {
            let w = operand_width(p[0])?;
            ops.extend([
                bind(0, read(p[1], w)?),
                bind(1, b(Binary::And, read(p[2], w)?, k(w, (w - 1) as u64))),
            ]);
            let value = match i.opcode {
                A::LSLV => b(Binary::Shl, t(0), t(1)),
                A::LSRV => b(Binary::Shr, t(0), t(1)),
                A::ASRV => b(Binary::Sar, t(0), t(1)),
                _ => b(
                    Binary::Or,
                    b(Binary::Shr, t(0), t(1)),
                    b(Binary::Shl, t(0), b(Binary::Sub, k(w, w as u64), t(1))),
                ),
            };
            ops.push(destination(p[0], value)?);
        }
        A::UMADDL | A::UMSUBL | A::SMADDL | A::SMSUBL => {
            let signed = matches!(i.opcode, A::SMADDL | A::SMSUBL);
            let extend = if signed {
                Unary::SignExtend
            } else {
                Unary::ZeroExtend
            };
            let a = Expr::unary(extend, 64, read(p[1], 32)?);
            let b_ = Expr::unary(extend, 64, read(p[2], 32)?);
            let value = b(
                if matches!(i.opcode, A::UMSUBL | A::SMSUBL) {
                    Binary::Sub
                } else {
                    Binary::Add
                },
                read(p[3], 64)?,
                b(Binary::Mul, a, b_),
            );
            ops.push(destination(p[0], value)?);
        }
        A::EXTR => {
            let w = operand_width(p[0])?;
            let O::Immediate(amount) = p[3] else {
                return Err("A64 EXTR immediate missing".into());
            };
            if amount >= w as u32 {
                return Err("A64 EXTR shift exceeds register width".into());
            }
            ops.extend([bind(0, read(p[1], w)?), bind(1, read(p[2], w)?)]);
            let value = if amount == 0 {
                t(1)
            } else {
                b(
                    Binary::Or,
                    b(Binary::Shr, t(1), k(w, amount as u64)),
                    b(Binary::Shl, t(0), k(w, w as u64 - amount as u64)),
                )
            };
            ops.push(destination(p[0], value)?);
        }
        A::UBFM | A::SBFM | A::BFM => {
            let w = operand_width(p[0])?;
            let (O::Immediate(r), O::Immediate(s)) = (p[2], p[3]) else {
                return Err("A64 bitfield immediate missing".into());
            };
            if r >= w as u32 || s >= w as u32 {
                return Err("A64 bitfield bounds exceed register width".into());
            }
            let (count, offset, value) = if r <= s {
                let n = (s - r + 1) as u8;
                (n, 0, b(Binary::Shr, read(p[1], w)?, k(w, r as u64)))
            } else {
                ((s + 1) as u8, w - r as u8, read(p[1], w)?)
            };
            let extracted = Expr::unary(Unary::Truncate, count, value);
            let field = b(
                Binary::Shl,
                Expr::unary(Unary::ZeroExtend, w, extracted),
                k(w, offset as u64),
            );
            let value = if i.opcode == A::BFM {
                let mask = crate::ir::mask(count) << offset;
                b(
                    Binary::Or,
                    b(Binary::And, read(p[0], w)?, k(w, !mask)),
                    field,
                )
            } else if i.opcode == A::SBFM {
                Expr::unary(
                    Unary::SignExtend,
                    w,
                    Expr::unary(Unary::Truncate, count + offset, field),
                )
            } else {
                field
            };
            ops.push(destination(p[0], value)?);
        }
        A::CLZ => {
            let w = operand_width(p[0])?;
            ops.push(destination(
                p[0],
                Expr::unary(Unary::LeadingZeros, w, read(p[1], w)?),
            )?);
        }
        A::ADR | A::ADRP => {
            let O::PCOffset(off) = p[1] else {
                return Err("A64 ADR operand missing".into());
            };
            let base = if i.opcode == A::ADRP { pc & !4095 } else { pc };
            ops.push(destination(p[0], k(64, base.wrapping_add(off as u64)))?);
        }
        A::CSEL | A::CSINC | A::CSINV | A::CSNEG => {
            let w = operand_width(p[0])?;
            let O::ConditionCode(c) = p[3] else {
                return Err("A64 select condition missing".into());
            };
            let other = read(p[2], w)?;
            let other = match i.opcode {
                A::CSINC => b(Binary::Add, other, k(w, 1)),
                A::CSINV => Expr::unary(Unary::Not, w, other),
                A::CSNEG => b(Binary::Sub, k(w, 0), other),
                _ => other,
            };
            ops.push(Operation::Conditional {
                condition: condition(c)?,
                then_ops: vec![destination(p[0], read(p[1], w)?)?],
                else_ops: vec![destination(p[0], other)?],
            });
        }
        A::LDR
        | A::LDUR
        | A::LDRB
        | A::LDURB
        | A::LDRH
        | A::LDURH
        | A::LDRSB
        | A::LDURSB
        | A::LDRSH
        | A::LDURSH
        | A::LDRSW
        | A::LDURSW
        | A::STR
        | A::STUR
        | A::STRB
        | A::STURB
        | A::STRH
        | A::STURH => {
            let w = operand_width(p[0])?;
            let bits = match i.opcode {
                A::LDRB | A::LDURB | A::LDRSB | A::LDURSB | A::STRB | A::STURB => 8,
                A::LDRH | A::LDURH | A::LDRSH | A::LDURSH | A::STRH | A::STURH => 16,
                A::LDRSW | A::LDURSW => 32,
                _ => w,
            };
            let signed = matches!(
                i.opcode,
                A::LDRSB | A::LDURSB | A::LDRSH | A::LDURSH | A::LDRSW | A::LDURSW
            );
            let store = matches!(
                i.opcode,
                A::STR | A::STUR | A::STRB | A::STURB | A::STRH | A::STURH
            );
            let (a, writeback) = address(p[1], pc)?;
            if let Some((base, _)) = &writeback {
                if let O::Register(_, n) = p[0] {
                    if *base != 31 && *base == n {
                        return Err("A64 writeback overlap is constrained unpredictable".into());
                    }
                }
            }
            ops.push(bind(0, a));
            if store {
                ops.push(Operation::Store {
                    address: t(0),
                    width: bits,
                    value: if bits < w {
                        Expr::unary(Unary::Truncate, bits, read(p[0], w)?)
                    } else {
                        read(p[0], w)?
                    },
                });
            } else {
                ops.push(bind(1, Expr::load(t(0), bits)));
                let value = if bits < w {
                    Expr::unary(
                        if signed {
                            Unary::SignExtend
                        } else {
                            Unary::ZeroExtend
                        },
                        w,
                        t(1),
                    )
                } else {
                    t(1)
                };
                ops.push(destination(p[0], value)?);
            }
            if let Some((base, value)) = writeback {
                ops.push(destination(O::RegisterOrSP(S::X, base), value)?);
            }
        }
        A::STP | A::LDP => {
            let w = operand_width(p[0])?;
            if operand_width(p[1])? != w {
                return Err("A64 pair register widths differ".into());
            }
            let (addr, writeback) = address(p[2], pc)?;
            let (O::Register(_, left), O::Register(_, right)) = (p[0], p[1]) else {
                return Err("unsupported A64 non-GPR pair transport".into());
            };
            if i.opcode == A::LDP && left == right {
                return Err(
                    "A64 pair load destination overlap is constrained unpredictable".into(),
                );
            }
            if writeback
                .as_ref()
                .is_some_and(|(base, _)| *base != 31 && (*base == left || *base == right))
            {
                return Err("A64 pair writeback overlap is constrained unpredictable".into());
            }
            ops.push(bind(0, addr));
            let second = b(Binary::Add, t(0), k(64, u64::from(w / 8)));
            if i.opcode == A::STP {
                ops.extend([
                    bind(10, read(p[0], w)?),
                    bind(11, read(p[1], w)?),
                    Operation::Store {
                        address: t(0),
                        width: w,
                        value: t(10),
                    },
                    Operation::Store {
                        address: second,
                        width: w,
                        value: t(11),
                    },
                ]);
            } else {
                ops.extend([
                    bind(10, Expr::load(t(0), w)),
                    bind(11, Expr::load(second, w)),
                    destination(p[0], t(10))?,
                    destination(p[1], t(11))?,
                ]);
            }
            if let Some((base, value)) = writeback {
                ops.push(destination(O::RegisterOrSP(S::X, base), value)?);
            }
        }
        A::B | A::BL => {
            let target = view
                .encoded_target
                .as_ref()
                .ok_or("A64 branch target missing")?
                .address;
            if i.opcode == A::BL {
                ops.push(destination(O::Register(S::X, 30), k(64, next))?);
                control = Control::Call {
                    target: k(64, target.0),
                    return_to: Address(next),
                };
            } else {
                control = Control::Jump {
                    target: k(64, target.0),
                };
            }
        }
        A::BR | A::BLR | A::RET => {
            let target = read(p[0], 64)?;
            ops.push(bind(0, target));
            control = match i.opcode {
                A::BLR => {
                    ops.push(destination(O::Register(S::X, 30), k(64, next))?);
                    Control::Call {
                        target: t(0),
                        return_to: Address(next),
                    }
                }
                A::RET => Control::Return { target: t(0) },
                _ => Control::Jump { target: t(0) },
            };
        }
        A::Bcc(c) => {
            control = Control::Branch {
                condition: condition(c)?,
                taken: view
                    .encoded_target
                    .as_ref()
                    .ok_or("A64 conditional target missing")?
                    .address,
                fallthrough: Address(next),
            };
        }
        A::CBZ | A::CBNZ | A::TBZ | A::TBNZ => {
            let w = operand_width(p[0])?;
            let mut value = read(p[0], w)?;
            if matches!(i.opcode, A::TBZ | A::TBNZ) {
                let O::Imm16(bit) = p[1] else {
                    return Err("A64 testbit index missing".into());
                };
                if bit >= u16::from(w) {
                    return Err("A64 testbit outside register width".into());
                }
                value = b(Binary::And, value, k(w, 1u64 << bit));
            }
            let zero = b(Binary::Eq, value, k(w, 0));
            control = Control::Branch {
                condition: if matches!(i.opcode, A::CBNZ | A::TBNZ) {
                    invert(zero)
                } else {
                    zero
                },
                taken: view
                    .encoded_target
                    .as_ref()
                    .ok_or("A64 test target missing")?
                    .address,
                fallthrough: Address(next),
            };
        }
        A::BRK => ops.push(Operation::Trap {
            class: crate::system::Trap::Breakpoint,
        }),
        A::HLT => ops.push(Operation::Trap {
            class: crate::system::Trap::PrivilegedInstruction,
        }),
        A::UDF => ops.push(Operation::Trap {
            class: crate::system::Trap::UndefinedInstruction,
        }),
        _ => {
            if view.bytes != "1f2003d5" {
                return Err(format!("A64 {:?} effects are not implemented; environment/control extensions remain explicit",i.opcode));
            }
        }
    }
    Ok((ops, control))
}
