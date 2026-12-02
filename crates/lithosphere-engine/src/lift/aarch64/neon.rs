//! Integer Advanced SIMD forms used by the common optimized source corpus.
//! Every source is snapshotted before destination writes. FP arithmetic is separate.
use super::*;
use crate::{neon::Operation as N, vector::Register as VReg};
use yaxpeax_arm::armv8::a64::SIMDSizeCode as V;

fn bits(size: V) -> u16 {
    match size {
        V::B => 8,
        V::H => 16,
        V::S => 32,
        V::D => 64,
        V::Q => 128,
    }
}
fn vr(index: u16) -> LiftResult<VReg> {
    let index = u8::try_from(index).map_err(|_| "invalid A64 vector index")?;
    VReg::new(index).map_err(|e| e.to_string())
}
fn shape(op: O) -> LiftResult<(VReg, u16, u8)> {
    if let O::SIMDRegisterElements(size, index, lane) = op {
        let (active, lane) = (bits(size), bits(lane));
        if matches!(active, 64 | 128) && lane <= 64 && lane <= active {
            return Ok((vr(index)?, active, lane as u8));
        }
    }
    Err("unsupported A64 integer vector shape".into())
}
fn scalar(op: O) -> LiftResult<(VReg, u8)> {
    if let O::SIMDRegister(size, index) = op {
        if bits(size) <= 64 {
            return Ok((vr(index)?, bits(size) as u8));
        }
    }
    Err("unsupported A64 scalar vector shape".into())
}
fn vector_read(register: VReg, width: u8) -> Expr {
    Expr::Vector {
        register,
        offset: 0,
        width,
    }
}
fn zero_above(ops: &mut Vec<Operation>, register: VReg, width: u16) {
    if width < 128 {
        ops.push(Operation::ZeroVector {
            register,
            start: width,
            end: 128,
        });
    }
}
fn intrinsic(
    operation: N,
    vector_bits: u16,
    lane_width: u8,
    destination: VReg,
    sources: Vec<VReg>,
) -> LiftResult<Vec<Operation>> {
    crate::neon::validate(operation, vector_bits, lane_width, sources.len())
        .map_err(|e| e.to_string())?;
    Ok(vec![Operation::Neon {
        operation,
        vector_bits,
        lane_width,
        destination,
        sources,
    }])
}
pub(super) fn effects(view: &InstructionView) -> LiftResult<Option<Vec<Operation>>> {
    let i = view.arm.as_ref().ok_or("missing A64 instruction")?;
    let p = i.operands;
    let mut ops = Vec::new();
    match i.opcode {
        A::ADD | A::EOR if matches!(p[0], O::SIMDRegisterElements(..)) => {
            let (d, active, lane) = shape(p[0])?;
            let (a, ab, al) = shape(p[1])?;
            let (c, cb, cl) = shape(p[2])?;
            if (active, lane) != (ab, al)
                || (active, lane) != (cb, cl)
                || active == 64 && lane == 64
            {
                return Err("invalid A64 vector arithmetic shape".into());
            }
            return Ok(Some(intrinsic(
                if i.opcode == A::ADD { N::Add } else { N::Xor },
                active,
                lane,
                d,
                vec![a, c],
            )?));
        }
        A::USHLL => {
            let (d, active, width) = shape(p[0])?;
            let (source, input, lane) = shape(p[1])?;
            if active != 128 || input != 64 || width != lane * 2 || !matches!(p[2], O::Immediate(0))
            {
                return Err("bounded unsigned widening supports low64 with zero shift; other forms remain explicit".into());
            }
            return Ok(Some(intrinsic(
                N::UnsignedWidenLowZero,
                128,
                lane,
                d,
                vec![source],
            )?));
        }
        A::UADDLV => {
            let (d, width) = scalar(p[0])?;
            let (source, active, lane) = shape(p[1])?;
            if width != lane * 2 || lane == 64 || active == 64 && lane == 32 {
                return Err("invalid A64 unsigned long reduction shape".into());
            }
            return Ok(Some(intrinsic(
                N::UnsignedAddLongAcross,
                active,
                lane,
                d,
                vec![source],
            )?));
        }
        A::ADDV => {
            let (d, width) = scalar(p[0])?;
            let (a, active, lane) = shape(p[1])?;
            if width != lane || lane == 64 || active == 64 && lane == 32 {
                return Err("invalid A64 across-add shape".into());
            }
            return Ok(Some(intrinsic(N::AddAcross, active, lane, d, vec![a])?));
        }
        A::ADDP => {
            let (d, active, lane) = shape(p[0])?;
            let (a, ab, al) = shape(p[1])?;
            let (c, cb, cl) = shape(p[2])?;
            if (active, lane) != (ab, al) || (active, lane) != (cb, cl) {
                return Err("invalid A64 pairwise-add shape".into());
            }
            return Ok(Some(intrinsic(
                N::AddPairwise,
                active,
                lane,
                d,
                vec![a, c],
            )?));
        }
        A::TBL => {
            let (d, active, lane) = shape(p[0])?;
            let (index, ib, il) = shape(p[2])?;
            let O::SIMDRegisterGroup(V::Q, first, V::B, count) = p[1] else {
                return Err("unsupported A64 table group".into());
            };
            if lane != 8 || (active, lane) != (ib, il) || !(1..=4).contains(&count) || first >= 32 {
                return Err("invalid A64 table shape".into());
            }
            let mut sources = (0..count)
                .map(|n| vr((first + n as u16) % 32))
                .collect::<LiftResult<Vec<_>>>()?;
            sources.push(index);
            return Ok(Some(intrinsic(N::Table, active, 8, d, sources)?));
        }
        A::UDOT => {
            let (d, active, lane) = shape(p[0])?;
            let (a, ab, al) = shape(p[1])?;
            let (c, cb, cl) = shape(p[2])?;
            if lane != 32 || ab != active || cb != active || al != 8 || cl != 8 {
                return Err("unsupported A64 unsigned-dot shape".into());
            }
            return Ok(Some(intrinsic(
                N::UnsignedDot,
                active,
                32,
                d,
                vec![d, a, c],
            )?));
        }
        A::DUP | A::MOVI => {
            let (d, active, lane) = shape(p[0])?;
            let value = if i.opcode == A::DUP {
                let natural = operand_width(p[1])?;
                if natural < lane {
                    return Err("A64 duplicate source narrower than lane".into());
                }
                let value = read(p[1], natural)?;
                if natural == lane {
                    value
                } else {
                    Expr::unary(Unary::Truncate, lane, value)
                }
            } else {
                match p[1] {
                    O::ImmShiftMSL(value, amount) if amount < lane => {
                        k(lane, ((value as u64) << amount) | ((1u64 << amount) - 1))
                    }
                    other => read(other, lane)?,
                }
            };
            ops.push(bind(10, value));
            for offset in (0..active).step_by(lane as usize) {
                ops.push(Operation::WriteVector {
                    register: d,
                    offset,
                    value: t(10),
                });
            }
            zero_above(&mut ops, d, active);
        }
        A::FMOV => {
            // Bit transport only: these forms do not consult FPCR/FPSR.
            match (p[0], p[1]) {
                (O::Register(size, _), O::SIMDRegister(..)) => {
                    let (source, w) = scalar(p[1])?;
                    if !matches!(w, 32 | 64) || width(size) != w {
                        return Err("unsupported A64 FMOV transport width".into());
                    }
                    ops.push(destination(p[0], vector_read(source, w))?);
                }
                (O::SIMDRegister(..), source) => {
                    let (d, w) = scalar(p[0])?;
                    if !matches!(w, 32 | 64) {
                        return Err("unsupported A64 FMOV transport width".into());
                    }
                    let value = match source {
                        O::Register(size, _) => {
                            if width(size) != w {
                                return Err("unsupported A64 FMOV transport width".into());
                            }
                            read(source, w)?
                        }
                        O::SIMDRegister(..) => {
                            let (register, source_width) = scalar(source)?;
                            if source_width != w {
                                return Err("unsupported A64 FMOV transport width".into());
                            }
                            vector_read(register, w)
                        }
                        O::ImmediateDouble(immediate) => {
                            // Encoded scalar FMOV constants fit either precision exactly.
                            let raw = if w == 32 {
                                u64::from((immediate as f32).to_bits())
                            } else {
                                immediate.to_bits()
                            };
                            k(w, raw)
                        }
                        _ => return Err("unsupported A64 FMOV transport form".into()),
                    };
                    ops.push(bind(10, value));
                    ops.push(Operation::WriteVector {
                        register: d,
                        offset: 0,
                        value: t(10),
                    });
                    zero_above(&mut ops, d, w as u16);
                }
                _ => return Err("unsupported A64 FMOV transport form".into()),
            }
        }
        A::LDR | A::LDUR | A::STR | A::STUR if matches!(p[0], O::SIMDRegister(..)) => {
            let O::SIMDRegister(size, index) = p[0] else {
                unreachable!()
            };
            let width = bits(size);
            let d = vr(index)?;
            let load = matches!(i.opcode, A::LDR | A::LDUR);
            if !matches!(width, 32 | 64 | 128) {
                return Err("unsupported A64 vector memory width".into());
            }
            let (addr, writeback) = address(p[1], view.location.address.0)?;
            ops.push(bind(0, addr));
            if load {
                let chunk = width.min(64) as u8;
                ops.push(bind(1, Expr::load(t(0), chunk)));
                // Both checked reads precede the first architectural write.
                if width == 128 {
                    ops.push(bind(2, Expr::load(b(Binary::Add, t(0), k(64, 8)), 64)));
                }
                ops.push(Operation::WriteVector {
                    register: d,
                    offset: 0,
                    value: t(1),
                });
                if width == 128 {
                    ops.push(Operation::WriteVector {
                        register: d,
                        offset: 64,
                        value: t(2),
                    });
                }
                zero_above(&mut ops, d, width);
            } else if width == 128 {
                ops.push(Operation::TransferVector {
                    register: d,
                    address: t(0),
                    store: true,
                    aligned: false,
                });
            } else {
                ops.push(bind(10, vector_read(d, width as u8)));
                ops.push(Operation::Store {
                    address: t(0),
                    width: width as u8,
                    value: t(10),
                });
            }
            if let Some((base, value)) = writeback {
                ops.push(destination(O::RegisterOrSP(S::X, base), value)?);
            }
        }
        _ => return Ok(None),
    }
    Ok(Some(ops))
}
