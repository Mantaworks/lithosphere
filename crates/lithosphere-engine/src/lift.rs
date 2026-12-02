//! x86-64 scalar semantics lowered into explicit width-aware machine effects.
//! See docs/SEMANTICS.md for the ISA edition and deliberately unsupported effects.
use crate::{ir::*, Address, InstructionView};
use iced_x86::{ConditionCode, FlowControl, Instruction, Mnemonic, OpKind, Register as XReg};
mod aarch64;
mod atomic;
mod double_shift;
mod fp;
mod packed;

type LiftResult<T> = std::result::Result<T, String>;
fn b(op: Binary, a: Expr, c: Expr) -> Expr {
    Expr::binary(op, a, c)
}
fn k(width: u8, value: u64) -> Expr {
    Expr::constant(width, value)
}
fn t(id: u16) -> Expr {
    Expr::temp(id)
}
fn invert(e: Expr) -> Expr {
    Expr::unary(Unary::Not, 1, e)
}
fn flag(f: Flag) -> Expr {
    Expr::Flag { flag: f }
}
fn top(e: Expr, width: u8) -> Expr {
    Expr::unary(
        Unary::Truncate,
        1,
        b(Binary::Shr, e, k(width, (width - 1) as u64)),
    )
}
fn flag_write(flag: Flag, value: Expr) -> Operation {
    Operation::WriteFlag {
        flag,
        value: Some(value),
    }
}
fn bind(id: u16, value: Expr) -> Operation {
    Operation::Bind { id, value }
}
fn slice(r: XReg) -> LiftResult<RegisterSlice> {
    let register = match r.full_register() {
        XReg::RAX => Register::Rax,
        XReg::RCX => Register::Rcx,
        XReg::RDX => Register::Rdx,
        XReg::RBX => Register::Rbx,
        XReg::RSP => Register::Rsp,
        XReg::RBP => Register::Rbp,
        XReg::RSI => Register::Rsi,
        XReg::RDI => Register::Rdi,
        XReg::R8 => Register::R8,
        XReg::R9 => Register::R9,
        XReg::R10 => Register::R10,
        XReg::R11 => Register::R11,
        XReg::R12 => Register::R12,
        XReg::R13 => Register::R13,
        XReg::R14 => Register::R14,
        XReg::R15 => Register::R15,
        _ => return Err(format!("unsupported register {r:?}")),
    };
    let width = (r.size() * 8) as u8;
    Ok(RegisterSlice {
        register,
        width,
        offset: if matches!(r, XReg::AH | XReg::BH | XReg::CH | XReg::DH) {
            8
        } else {
            0
        },
        zero_upper: width == 32,
    })
}
fn operand_width(i: &Instruction, operand: u32) -> LiftResult<u8> {
    let size = match i.op_kind(operand) {
        OpKind::Register => i.op_register(operand).size(),
        OpKind::Memory => i.memory_size().size(),
        _ => return Err("operand has no intrinsic storage width".into()),
    };
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err("only scalar 8/16/32/64-bit storage is supported".into());
    }
    Ok((size * 8) as u8)
}
fn address(i: &Instruction) -> LiftResult<Expr> {
    if matches!(i.segment_prefix(), XReg::FS | XReg::GS) {
        return Err("FS/GS segment bases are unsupported".into());
    }
    if i.is_ip_rel_memory_operand() {
        return Ok(k(64, i.ip_rel_memory_address()));
    }
    let mut result = k(64, i.memory_displacement64());
    if i.memory_base() != XReg::None {
        let s = slice(i.memory_base())?;
        if s.width != 64 {
            return Err("32-bit address-size override is unsupported".into());
        }
        result = b(Binary::Add, result, Expr::Register { slice: s });
    }
    if i.memory_index() != XReg::None {
        let s = slice(i.memory_index())?;
        if s.width != 64 {
            return Err("non-64-bit address index is unsupported".into());
        }
        result = b(
            Binary::Add,
            result,
            b(
                Binary::Mul,
                Expr::Register { slice: s },
                k(64, i.memory_index_scale() as u64),
            ),
        );
    }
    Ok(result)
}
fn read(i: &Instruction, operand: u32, width: u8) -> LiftResult<Expr> {
    match i.op_kind(operand) {
        OpKind::Register => {
            let s = slice(i.op_register(operand))?;
            if s.width != width {
                return Err("register operand width mismatch".into());
            }
            Ok(Expr::Register { slice: s })
        }
        OpKind::Memory => Ok(Expr::load(address(i)?, width)),
        OpKind::NearBranch64 => Ok(k(64, i.near_branch64())),
        _ => i
            .try_immediate(operand)
            .map(|value| k(width, value))
            .map_err(|_| "unsupported operand kind".into()),
    }
}
fn write(i: &Instruction, operand: u32, width: u8, value: Expr) -> LiftResult<Operation> {
    match i.op_kind(operand) {
        OpKind::Register => {
            let s = slice(i.op_register(operand))?;
            if s.width != width {
                return Err("destination width mismatch".into());
            }
            Ok(Operation::WriteRegister { slice: s, value })
        }
        OpKind::Memory => Ok(Operation::Store {
            address: address(i)?,
            width,
            value,
        }),
        _ => Err("unsupported write destination".into()),
    }
}
fn common_flags(width: u8) -> Vec<Operation> {
    vec![
        flag_write(Flag::Zf, b(Binary::Eq, t(2), k(width, 0))),
        flag_write(Flag::Sf, top(t(2), width)),
        flag_write(Flag::Pf, Expr::unary(Unary::Parity, 1, t(2))),
    ]
}
fn arithmetic_flags(width: u8, subtract: bool, preserve_cf: bool) -> Vec<Operation> {
    let mut ops = common_flags(width);
    if !preserve_cf {
        ops.push(flag_write(
            Flag::Cf,
            if subtract {
                b(Binary::Ult, t(0), t(1))
            } else {
                b(Binary::Ult, t(2), t(0))
            },
        ));
    }
    let signs = b(Binary::Xor, t(0), t(1));
    let of = b(
        Binary::And,
        if subtract {
            signs
        } else {
            Expr::unary(Unary::Not, width, signs)
        },
        b(Binary::Xor, t(0), t(2)),
    );
    ops.push(flag_write(Flag::Of, top(of, width)));
    ops.push(flag_write(
        Flag::Af,
        Expr::unary(
            Unary::Truncate,
            1,
            b(
                Binary::Shr,
                b(Binary::Xor, b(Binary::Xor, t(0), t(1)), t(2)),
                k(width, 4),
            ),
        ),
    ));
    ops
}
fn condition(c: ConditionCode) -> LiftResult<Expr> {
    use ConditionCode::*;
    let c = match c {
        o => flag(Flag::Of),
        no => invert(flag(Flag::Of)),
        b => flag(Flag::Cf),
        ae => invert(flag(Flag::Cf)),
        e => flag(Flag::Zf),
        ne => invert(flag(Flag::Zf)),
        be => self::b(Binary::Or, flag(Flag::Cf), flag(Flag::Zf)),
        a => invert(self::b(Binary::Or, flag(Flag::Cf), flag(Flag::Zf))),
        s => flag(Flag::Sf),
        ns => invert(flag(Flag::Sf)),
        p => flag(Flag::Pf),
        np => invert(flag(Flag::Pf)),
        l => self::b(Binary::Xor, flag(Flag::Sf), flag(Flag::Of)),
        ge => invert(self::b(Binary::Xor, flag(Flag::Sf), flag(Flag::Of))),
        le => self::b(
            Binary::Or,
            flag(Flag::Zf),
            self::b(Binary::Xor, flag(Flag::Sf), flag(Flag::Of)),
        ),
        g => invert(self::b(
            Binary::Or,
            flag(Flag::Zf),
            self::b(Binary::Xor, flag(Flag::Sf), flag(Flag::Of)),
        )),
        None => return Err("missing supported condition code".into()),
    };
    Ok(c)
}
pub fn lift(view: &InstructionView) -> LiftedInstruction {
    let mut out = LiftedInstruction {
        architecture: view.architecture,
        location: view.location.clone(),
        bytes: view.bytes.clone(),
        assembly: view.text.clone(),
        operations: vec![],
        control: None,
        unsupported: None,
    };
    match effects(view) {
        Ok((ops, control)) => {
            out.operations = ops;
            out.control = Some(control);
        }
        Err(reason) => out.unsupported = Some(reason),
    }
    out
}
fn effects(view: &InstructionView) -> LiftResult<(Vec<Operation>, Control)> {
    if !view.valid {
        return Err("invalid or truncated instruction".into());
    }
    if view.overlaps_unapplied_relocation {
        return Err("instruction overlaps an unapplied relocation".into());
    }
    if view.architecture == crate::architecture::Architecture::Aarch64 {
        return aarch64::effects(view);
    }
    let i = view.native();
    if i.has_lock_prefix() && !atomic::supports(i) {
        return Err("atomic/LOCK effects are unsupported".into());
    }
    if (i.has_rep_prefix() || i.has_repne_prefix())
        && !fp::allows_repeat(i)
        && !matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Endbr64)
        && !(i.has_rep_prefix()
            && !i.has_repne_prefix()
            && matches!(
                i.mnemonic(),
                Mnemonic::Popcnt | Mnemonic::Lzcnt | Mnemonic::Tzcnt
            ))
    {
        return Err("REP/BND prefix effects are unsupported".into());
    }
    let mut operand_override = false;
    // Inspect only legacy/REX prefixes, never arbitrary opcode/immediate bytes.
    for pair in view.bytes.as_bytes().chunks(2) {
        let byte = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| "invalid byte identity")?,
            16,
        )
        .map_err(|_| "invalid byte identity")?;
        match byte {
            0x66 => operand_override = true,
            0x67 => return Err("32-bit address-size override is unsupported".into()),
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 | 0x40..=0x4f => {}
            _ => break,
        }
    }
    if operand_override
        && matches!(
            i.mnemonic(),
            Mnemonic::Push | Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Call | Mnemonic::Ret
        )
    {
        return Err("operand-size overrides on stack/control operations are unsupported".into());
    }
    let next = Address(i.next_ip());
    if let Some(ops) = packed::effects(i) {
        return Ok((ops?, Control::Next { target: next }));
    }
    if let Some(ops) = fp::effects(i) {
        return Ok((ops?, Control::Next { target: next }));
    }
    let mut ops = vec![];
    let mut control = Control::Next { target: next };
    use Mnemonic::*;
    match i.mnemonic() {
        m if atomic::supports(i) && (m != Xchg || i.op0_kind() == OpKind::Memory) => {
            ops = atomic::effects(i)?
        }
        Syscall => ops.push(Operation::Syscall {
            continuation: Address(i.next_ip()),
        }),
        Int3 | Ud2 | Hlt | Cli | Sti | Rdmsr | Wrmsr | Sysretq | Iretq | Int => {
            ops.push(Operation::Trap {
                class: match i.mnemonic() {
                    Int3 => crate::system::Trap::Breakpoint,
                    Ud2 => crate::system::Trap::UndefinedInstruction,
                    Int => crate::system::Trap::SoftwareInterrupt,
                    _ => crate::system::Trap::PrivilegedInstruction,
                },
            })
        }
        Nop | Endbr64 => {}
        Clc | Stc | Cmc => ops.push(flag_write(
            Flag::Cf,
            match i.mnemonic() {
                Clc => k(1, 0),
                Stc => k(1, 1),
                _ => invert(flag(Flag::Cf)),
            },
        )),
        Lahf => {
            let mut value = k(8, 2);
            for (f, bit) in [
                (Flag::Cf, 0),
                (Flag::Pf, 2),
                (Flag::Af, 4),
                (Flag::Zf, 6),
                (Flag::Sf, 7),
            ] {
                value = b(
                    Binary::Or,
                    value,
                    b(
                        Binary::Shl,
                        Expr::unary(Unary::ZeroExtend, 8, flag(f)),
                        k(8, bit),
                    ),
                );
            }
            ops.push(Operation::WriteRegister {
                slice: slice(XReg::AH)?,
                value,
            });
        }
        Sahf => {
            ops.push(bind(
                0,
                Expr::Register {
                    slice: slice(XReg::AH)?,
                },
            ));
            for (f, bit) in [
                (Flag::Cf, 0),
                (Flag::Pf, 2),
                (Flag::Af, 4),
                (Flag::Zf, 6),
                (Flag::Sf, 7),
            ] {
                ops.push(flag_write(
                    f,
                    Expr::unary(Unary::Truncate, 1, b(Binary::Shr, t(0), k(8, bit))),
                ));
            }
        }
        Mov | Movzx | Movsx | Movsxd => {
            let width = operand_width(i, 0)?;
            let source_width = if i.mnemonic() == Mov {
                width
            } else {
                operand_width(i, 1)?
            };
            let mut value = read(i, 1, source_width)?;
            if source_width != width {
                value = Expr::unary(
                    if i.mnemonic() == Movzx {
                        Unary::ZeroExtend
                    } else {
                        Unary::SignExtend
                    },
                    width,
                    value,
                );
            }
            ops.push(write(i, 0, width, value)?);
        }
        Lea => {
            let width = operand_width(i, 0)?;
            let value = if width == 64 {
                address(i)?
            } else {
                Expr::unary(Unary::Truncate, width, address(i)?)
            };
            ops.push(write(i, 0, width, value)?);
        }
        Add | Adc | Sub | Sbb | Cmp | Inc | Dec | Neg | And | Or | Xor | Test | Not => {
            let width = operand_width(i, 0)?;
            let carry = matches!(i.mnemonic(), Adc | Sbb);
            let unary = matches!(i.mnemonic(), Inc | Dec | Neg | Not);
            let left = if i.mnemonic() == Neg {
                k(width, 0)
            } else {
                read(i, 0, width)?
            };
            let right = if matches!(i.mnemonic(), Inc | Dec) {
                k(width, 1)
            } else if i.mnemonic() == Neg {
                read(i, 0, width)?
            } else if unary {
                k(width, 0)
            } else {
                read(i, 1, width)?
            };
            ops.extend([bind(0, left), bind(1, right)]);
            if carry {
                ops.push(bind(
                    3,
                    Expr::unary(Unary::ZeroExtend, width, flag(Flag::Cf)),
                ));
            }
            let op = match i.mnemonic() {
                Add | Adc | Inc => Binary::Add,
                Sub | Sbb | Cmp | Dec | Neg => Binary::Sub,
                And | Test => Binary::And,
                Or => Binary::Or,
                _ => Binary::Xor,
            };
            let value = if i.mnemonic() == Not {
                Expr::unary(Unary::Not, width, t(0))
            } else if carry {
                b(op, b(op, t(0), t(1)), t(3))
            } else {
                b(op, t(0), t(1))
            };
            ops.push(bind(2, value));
            if !matches!(i.mnemonic(), Cmp | Test) {
                ops.push(write(i, 0, width, t(2))?);
            }
            if matches!(i.mnemonic(), Add | Adc | Sub | Sbb | Cmp | Inc | Dec | Neg) {
                ops.extend(arithmetic_flags(
                    width,
                    matches!(i.mnemonic(), Sub | Sbb | Cmp | Dec | Neg),
                    carry || matches!(i.mnemonic(), Inc | Dec),
                ));
                if carry {
                    let (left, right) = if i.mnemonic() == Sbb {
                        (t(0), t(1))
                    } else {
                        (t(2), t(0))
                    };
                    ops.push(flag_write(
                        Flag::Cf,
                        b(
                            Binary::Or,
                            b(Binary::Ult, left.clone(), right.clone()),
                            b(
                                Binary::And,
                                b(Binary::Eq, left, right),
                                Expr::unary(Unary::Truncate, 1, t(3)),
                            ),
                        ),
                    ));
                }
            } else if i.mnemonic() != Not {
                ops.extend(common_flags(width));
                ops.extend([
                    flag_write(Flag::Cf, k(1, 0)),
                    flag_write(Flag::Of, k(1, 0)),
                    Operation::WriteFlag {
                        flag: Flag::Af,
                        value: None,
                    },
                ]);
            }
        }
        Cbw | Cwde | Cdqe => {
            let (source, destination) = match i.mnemonic() {
                Cbw => (XReg::AL, XReg::AX),
                Cwde => (XReg::AX, XReg::EAX),
                _ => (XReg::EAX, XReg::RAX),
            };
            let destination = slice(destination)?;
            ops.push(Operation::WriteRegister {
                slice: destination,
                value: Expr::unary(
                    Unary::SignExtend,
                    destination.width,
                    Expr::Register {
                        slice: slice(source)?,
                    },
                ),
            });
        }
        Cwd | Cdq | Cqo => {
            let (source, destination) = match i.mnemonic() {
                Cwd => (XReg::AX, XReg::DX),
                Cdq => (XReg::EAX, XReg::EDX),
                _ => (XReg::RAX, XReg::RDX),
            };
            let destination = slice(destination)?;
            ops.push(Operation::WriteRegister {
                slice: destination,
                value: b(
                    Binary::Sar,
                    Expr::Register {
                        slice: slice(source)?,
                    },
                    k(destination.width, u64::from(destination.width - 1)),
                ),
            });
        }
        Div | Idiv => {
            let width = operand_width(i, 0)?;
            let (low, high) = match width {
                8 => (XReg::AL, XReg::AH),
                16 => (XReg::AX, XReg::DX),
                32 => (XReg::EAX, XReg::EDX),
                64 => (XReg::RAX, XReg::RDX),
                _ => return Err("invalid divide operand width".into()),
            };
            let signed = i.mnemonic() == Idiv;
            // Snapshot all operands and both checked results before implicit writes.
            ops.extend([
                bind(
                    0,
                    Expr::Register {
                        slice: slice(high)?,
                    },
                ),
                bind(1, Expr::Register { slice: slice(low)? }),
                bind(2, read(i, 0, width)?),
                bind(3, Expr::divide(t(0), t(1), t(2), signed, false)),
                bind(4, Expr::divide(t(0), t(1), t(2), signed, true)),
                Operation::WriteRegister {
                    slice: slice(low)?,
                    value: t(3),
                },
                Operation::WriteRegister {
                    slice: slice(high)?,
                    value: t(4),
                },
            ]);
            for flag in [Flag::Cf, Flag::Pf, Flag::Af, Flag::Zf, Flag::Sf, Flag::Of] {
                ops.push(Operation::WriteFlag { flag, value: None });
            }
        }
        Mul | Imul if i.op_count() == 1 => {
            let width = operand_width(i, 0)?;
            let (low, high) = match width {
                8 => (XReg::AL, XReg::AH),
                16 => (XReg::AX, XReg::DX),
                32 => (XReg::EAX, XReg::EDX),
                64 => (XReg::RAX, XReg::RDX),
                _ => return Err("invalid multiply operand width".into()),
            };
            // Snapshot both operands before either implicit destination changes.
            ops.extend([
                bind(0, Expr::Register { slice: slice(low)? }),
                bind(1, read(i, 0, width)?),
                bind(2, b(Binary::Mul, t(0), t(1))),
                bind(
                    3,
                    b(
                        if i.mnemonic() == Mul {
                            Binary::UnsignedMultiplyHigh
                        } else {
                            Binary::SignedMultiplyHigh
                        },
                        t(0),
                        t(1),
                    ),
                ),
                Operation::WriteRegister {
                    slice: slice(low)?,
                    value: t(2),
                },
                Operation::WriteRegister {
                    slice: slice(high)?,
                    value: t(3),
                },
            ]);
            let overflow = if i.mnemonic() == Mul {
                invert(b(Binary::Eq, t(3), k(width, 0)))
            } else {
                b(Binary::SignedMultiplyOverflow, t(0), t(1))
            };
            ops.extend([
                flag_write(Flag::Cf, overflow.clone()),
                flag_write(Flag::Of, overflow),
            ]);
            for flag in [Flag::Sf, Flag::Zf, Flag::Af, Flag::Pf] {
                ops.push(Operation::WriteFlag { flag, value: None });
            }
        }
        Imul => {
            if !matches!(i.op_count(), 2 | 3) {
                return Err("one-operand IMUL is not implemented yet".into());
            }
            let width = operand_width(i, 0)?;
            let (left, right) = if i.op_count() == 2 {
                (read(i, 0, width)?, read(i, 1, width)?)
            } else {
                (read(i, 1, width)?, read(i, 2, width)?)
            };
            ops.extend([
                bind(0, left),
                bind(1, right),
                bind(2, b(Binary::Mul, t(0), t(1))),
            ]);
            ops.push(write(i, 0, width, t(2))?);
            let overflow = b(Binary::SignedMultiplyOverflow, t(0), t(1));
            ops.extend([
                flag_write(Flag::Cf, overflow.clone()),
                flag_write(Flag::Of, overflow),
            ]);
            for flag in [Flag::Sf, Flag::Zf, Flag::Af, Flag::Pf] {
                ops.push(Operation::WriteFlag { flag, value: None });
            }
        }
        Bswap => {
            let width = operand_width(i, 0)?;
            if !matches!(width, 32 | 64) {
                return Err("16-bit BSWAP result is undefined".into());
            }
            ops.push(write(
                i,
                0,
                width,
                Expr::unary(Unary::ByteSwap, width, read(i, 0, width)?),
            )?);
        }
        Popcnt | Lzcnt | Tzcnt => {
            let width = operand_width(i, 0)?;
            let op = match i.mnemonic() {
                Popcnt => Unary::PopulationCount,
                Lzcnt => Unary::LeadingZeros,
                _ => Unary::TrailingZeros,
            };
            ops.extend([
                bind(0, read(i, 1, width)?),
                bind(2, Expr::unary(op, width, t(0))),
            ]);
            ops.push(write(i, 0, width, t(2))?);
            ops.push(flag_write(
                Flag::Zf,
                b(
                    Binary::Eq,
                    if i.mnemonic() == Popcnt { t(0) } else { t(2) },
                    k(width, 0),
                ),
            ));
            ops.push(flag_write(
                Flag::Cf,
                if i.mnemonic() == Popcnt {
                    k(1, 0)
                } else {
                    b(Binary::Eq, t(0), k(width, 0))
                },
            ));
            for flag in [Flag::Of, Flag::Sf, Flag::Af, Flag::Pf] {
                ops.push(Operation::WriteFlag {
                    flag,
                    value: (i.mnemonic() == Popcnt).then(|| k(1, 0)),
                });
            }
        }
        Rol | Ror => {
            let width = operand_width(i, 0)?;
            let count = Expr::unary(Unary::ZeroExtend, width, read(i, 1, 8)?);
            ops.extend([
                bind(0, read(i, 0, width)?),
                bind(
                    1,
                    b(
                        Binary::And,
                        count,
                        k(width, if width == 64 { 63 } else { 31 }),
                    ),
                ),
                bind(3, b(Binary::And, t(1), k(width, u64::from(width - 1)))),
            ]);
            let left = i.mnemonic() == Rol;
            let first = b(if left { Binary::Shl } else { Binary::Shr }, t(0), t(3));
            let second = b(
                if left { Binary::Shr } else { Binary::Shl },
                t(0),
                b(Binary::Sub, k(width, width as u64), t(3)),
            );
            ops.push(bind(2, b(Binary::Or, first, second)));
            ops.push(write(i, 0, width, t(2))?);
            let cf = if left {
                Expr::unary(Unary::Truncate, 1, t(2))
            } else {
                top(t(2), width)
            };
            let of = if left {
                b(Binary::Xor, top(t(2), width), cf.clone())
            } else {
                b(
                    Binary::Xor,
                    top(t(2), width),
                    Expr::unary(
                        Unary::Truncate,
                        1,
                        b(Binary::Shr, t(2), k(width, (width - 2) as u64)),
                    ),
                )
            };
            ops.push(Operation::Conditional {
                condition: invert(b(Binary::Eq, t(1), k(width, 0))),
                then_ops: vec![
                    flag_write(Flag::Cf, cf),
                    Operation::Conditional {
                        condition: b(Binary::Eq, t(1), k(width, 1)),
                        then_ops: vec![flag_write(Flag::Of, of)],
                        else_ops: vec![Operation::WriteFlag {
                            flag: Flag::Of,
                            value: None,
                        }],
                    },
                ],
                else_ops: vec![],
            });
        }
        Shld | Shrd => ops.extend(double_shift::effects(i)?),
        Shl | Sal | Shr | Sar => {
            let width = operand_width(i, 0)?;
            let count = Expr::unary(Unary::ZeroExtend, width, read(i, 1, 8)?);
            ops.extend([
                bind(0, read(i, 0, width)?),
                bind(
                    1,
                    b(
                        Binary::And,
                        count,
                        k(width, if width == 64 { 63 } else { 31 }),
                    ),
                ),
            ]);
            let op = match i.mnemonic() {
                Shr => Binary::Shr,
                Sar => Binary::Sar,
                _ => Binary::Shl,
            };
            ops.push(bind(2, b(op, t(0), t(1))));
            ops.push(write(i, 0, width, t(2))?);
            let mut changed = common_flags(width);
            changed.push(Operation::WriteFlag {
                flag: Flag::Af,
                value: None,
            });
            let cf = Expr::unary(
                Unary::Truncate,
                1,
                if matches!(i.mnemonic(), Shl | Sal) {
                    b(
                        Binary::Shr,
                        t(0),
                        b(Binary::Sub, k(width, width as u64), t(1)),
                    )
                } else {
                    b(
                        if i.mnemonic() == Sar {
                            Binary::Sar
                        } else {
                            Binary::Shr
                        },
                        t(0),
                        b(Binary::Sub, t(1), k(width, 1)),
                    )
                },
            );
            changed.push(if i.mnemonic() == Sar {
                flag_write(Flag::Cf, cf)
            } else {
                Operation::Conditional {
                    condition: b(Binary::Ult, t(1), k(width, width as u64)),
                    then_ops: vec![flag_write(Flag::Cf, cf)],
                    else_ops: vec![Operation::WriteFlag {
                        flag: Flag::Cf,
                        value: None,
                    }],
                }
            });
            let of = match i.mnemonic() {
                Shr => top(t(0), width),
                Sar => k(1, 0),
                _ => b(Binary::Xor, top(t(2), width), flag(Flag::Cf)),
            };
            changed.push(Operation::Conditional {
                condition: b(Binary::Eq, t(1), k(width, 1)),
                then_ops: vec![flag_write(Flag::Of, of)],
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
        }
        Push => {
            if i.op0_kind() == OpKind::Register && operand_width(i, 0)? != 64 {
                return Err("16-bit stack operations are unsupported".into());
            }
            if i.op0_kind() == OpKind::Memory && operand_width(i, 0)? != 64 {
                return Err("16-bit stack operations are unsupported".into());
            }
            ops.push(bind(0, read(i, 0, 64)?));
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rsp),
                value: b(Binary::Sub, Expr::reg(Register::Rsp), k(64, 8)),
            });
            ops.push(Operation::Store {
                address: Expr::reg(Register::Rsp),
                width: 64,
                value: t(0),
            });
        }
        Pop => {
            if operand_width(i, 0)? != 64 {
                return Err("16-bit stack operations are unsupported".into());
            }
            ops.push(bind(0, Expr::load(Expr::reg(Register::Rsp), 64)));
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rsp),
                value: b(Binary::Add, Expr::reg(Register::Rsp), k(64, 8)),
            });
            ops.push(write(i, 0, 64, t(0))?);
        }
        Leave => {
            if view.bytes.starts_with("66") {
                return Err("16-bit LEAVE is unsupported".into());
            }
            ops.push(bind(0, Expr::load(Expr::reg(Register::Rbp), 64)));
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rsp),
                value: b(Binary::Add, Expr::reg(Register::Rbp), k(64, 8)),
            });
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rbp),
                value: t(0),
            });
        }
        Call => {
            if !matches!(
                i.op0_kind(),
                OpKind::NearBranch64 | OpKind::Register | OpKind::Memory
            ) {
                return Err("far calls unsupported".into());
            }
            ops.push(bind(0, read(i, 0, 64)?));
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rsp),
                value: b(Binary::Sub, Expr::reg(Register::Rsp), k(64, 8)),
            });
            ops.push(Operation::Store {
                address: Expr::reg(Register::Rsp),
                width: 64,
                value: k(64, next.0),
            });
            control = Control::Call {
                target: t(0),
                return_to: next,
            };
        }
        Ret => {
            ops.push(bind(0, Expr::load(Expr::reg(Register::Rsp), 64)));
            let extra = if i.op_count() == 0 {
                0
            } else {
                i.immediate16() as u64
            };
            ops.push(Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rsp),
                value: b(Binary::Add, Expr::reg(Register::Rsp), k(64, 8 + extra)),
            });
            control = Control::Return { target: t(0) };
        }
        Jmp => {
            control = Control::Jump {
                target: read(i, 0, 64)?,
            }
        }
        _ if i.flow_control() == FlowControl::ConditionalBranch => {
            if i.op0_kind() != OpKind::NearBranch64 {
                return Err("unsupported conditional branch form".into());
            }
            control = Control::Branch {
                condition: condition(i.condition_code())?,
                taken: Address(i.near_branch64()),
                fallthrough: next,
            };
        }
        _ if format!("{:?}", i.mnemonic()).starts_with("Set") => {
            let value = Expr::unary(Unary::ZeroExtend, 8, condition(i.condition_code())?);
            ops.push(write(i, 0, 8, value)?);
        }
        _ if format!("{:?}", i.mnemonic()).starts_with("Cmov") => {
            let width = operand_width(i, 0)?;
            ops.push(bind(0, read(i, 1, width)?));
            ops.push(Operation::Conditional {
                condition: condition(i.condition_code())?,
                then_ops: vec![write(i, 0, width, t(0))?],
                else_ops: if width == 32 {
                    vec![write(i, 0, width, read(i, 0, width)?)?]
                } else {
                    vec![]
                },
            });
        }
        _ => return Err(format!("unsupported instruction {:?}", i.mnemonic())),
    }
    Ok((ops, control))
}
