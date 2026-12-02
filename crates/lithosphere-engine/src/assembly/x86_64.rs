use super::*;
use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register};
#[derive(Clone, Copy)]
enum Operand {
    Register(Register),
    Memory(MemoryOperand, Option<usize>),
    Immediate(i128),
}
fn fail(message: impl Into<String>) -> Error {
    Error::new("assembly_operand", message)
}
fn iced(error: impl std::fmt::Display) -> Error {
    Error::new("assembly_encoding", error.to_string())
}
fn register(text: &str) -> Option<Register> {
    let lower = text.trim().to_ascii_lowercase();
    // iced names low extended byte registers R8L..R15L; Intel syntax uses b.
    let alias = lower
        .strip_prefix('r')
        .and_then(|v| v.strip_suffix('b'))
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|n| (8..=15).contains(n))
        .map(|n| format!("r{n}l"));
    let name = alias.as_deref().unwrap_or(&lower);
    Register::values().find(|r| r.is_gpr() && format!("{r:?}").eq_ignore_ascii_case(name))
}
fn memory(
    text: &str,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Operand> {
    let text = text.trim();
    let (size, text) = if let Some((qualifier, rest)) = text.split_once('[') {
        let size = match qualifier.trim().to_ascii_lowercase().as_str() {
            "" => None,
            "byte ptr" | "byte" => Some(1),
            "word ptr" | "word" => Some(2),
            "dword ptr" | "dword" => Some(4),
            "qword ptr" | "qword" => Some(8),
            _ => return Err(fail("memory size requires byte/word/dword/qword ptr")),
        };
        (size, rest)
    } else {
        return Err(fail("missing memory bracket"));
    };
    let body = text
        .strip_suffix(']')
        .ok_or_else(|| fail("memory operand must end at its closing bracket"))?
        .trim();
    if body.is_empty() {
        return Err(fail("memory address expression is empty"));
    }
    if let Some(target_) = body.strip_prefix("rel ") {
        let target_ = target(target_, labels, pc, provisional)?;
        return Ok(Operand::Memory(
            MemoryOperand::new(
                Register::RIP,
                Register::None,
                1,
                target_ as i64,
                8,
                false,
                Register::None,
            ),
            size,
        ));
    }
    let body = body
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    let body = body.replace('-', "+-");
    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1;
    let mut displacement = 0i128;
    for term in body.split('+').filter(|s| !s.is_empty()) {
        if let Some((name, factor)) = term.split_once('*') {
            let reg = register(name)
                .filter(|r| r.is_gpr64() && *r != Register::RSP)
                .ok_or_else(|| fail("memory index must be a64-bit GPR other than rsp"))?;
            if index != Register::None {
                return Err(fail("memory has multiple index registers"));
            }
            index = reg;
            scale = u32::try_from(number(factor)?).map_err(|_| fail("invalid memory scale"))?;
            if !matches!(scale, 1 | 2 | 4 | 8) {
                return Err(fail("memory scale must be1,2,4or8"));
            }
        } else if let Some(reg) = register(term) {
            if !reg.is_gpr64() {
                return Err(fail("this profile uses64-bit memory address registers"));
            }
            if base == Register::None {
                base = reg;
            } else if index == Register::None && reg != Register::RSP {
                index = reg;
            } else {
                return Err(fail("too many memory address registers"));
            }
        } else {
            displacement = displacement
                .checked_add(number(term)?)
                .ok_or_else(|| fail("memory displacement overflows"))?;
        }
    }
    let displacement = i32::try_from(displacement).map_err(|_| {
        Error::new(
            "assembly_range",
            "base/index displacement must fit signed32bits; use [rel target] for RIP-relative data",
        )
    })? as i64;
    Ok(Operand::Memory(
        MemoryOperand::new(
            base,
            index,
            scale,
            displacement,
            if displacement == 0 {
                0
            } else if i8::try_from(displacement).is_ok() {
                1
            } else {
                8
            },
            false,
            Register::None,
        ),
        size,
    ))
}
fn operand(
    text: &str,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Operand> {
    if text.contains('[') {
        memory(text, pc, labels, provisional)
    } else if let Some(r) = register(text) {
        Ok(Operand::Register(r))
    } else {
        Ok(Operand::Immediate(number(text)?))
    }
}
fn size(op: Operand) -> Option<usize> {
    match op {
        Operand::Register(r) => Some(r.size()),
        Operand::Memory(_, width) => width,
        _ => None,
    }
}
fn width(a: Operand, b: Option<Operand>) -> Result<usize> {
    let size_a = size(a);
    let size_b = b.and_then(size);
    if size_a.is_some() && size_b.is_some() && size_a != size_b {
        return Err(fail("operand widths differ"));
    }
    size_a
        .or(size_b)
        .filter(|n| matches!(n, 1 | 2 | 4 | 8))
        .ok_or_else(|| fail("memory/immediate operations require an explicit data width"))
}
fn slot(width: usize) -> usize {
    match width {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    }
}
fn immediate(value: i128, width: usize) -> Result<u64> {
    let bits = width * 8;
    if value < -(1i128 << (bits - 1)) || value > (1i128 << bits) - 1 {
        return Err(Error::new(
            "assembly_range",
            "immediate does not fit operand width",
        ));
    }
    Ok((value as u64)
        & if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        })
}
fn unary(code: Code, a: Operand) -> Result<Instruction> {
    match a {
        Operand::Register(r) => Instruction::with1(code, r).map_err(iced),
        Operand::Memory(m, _) => Instruction::with1(code, m).map_err(iced),
        _ => Err(fail("expected register or memory operand")),
    }
}
fn pair(code: Code, a: Operand, b: Operand) -> Result<Instruction> {
    match (a, b) {
        (Operand::Register(a), Operand::Register(b)) => {
            Instruction::with2(code, a, b).map_err(iced)
        }
        (Operand::Register(a), Operand::Memory(b, _)) => {
            Instruction::with2(code, a, b).map_err(iced)
        }
        (Operand::Memory(a, _), Operand::Register(b)) => {
            Instruction::with2(code, a, b).map_err(iced)
        }
        _ => Err(fail("unsupported operand pair")),
    }
}
fn with_immediate(code: Code, a: Operand, bits: u64, width: usize) -> Result<Instruction> {
    let signed = match width {
        1 => bits as u8 as i8 as i64,
        2 => bits as u16 as i16 as i64,
        4 => bits as u32 as i32 as i64,
        _ => bits as i64,
    };
    match a {
        Operand::Register(a) => Instruction::with2(code, a, signed).map_err(iced),
        Operand::Memory(a, _) => {
            if width == 8 && (bits as i32 as i64) as u64 != bits {
                return Err(Error::new(
                    "assembly_range",
                    "64-bit memory immediate must sign-extend from32bits",
                ));
            }
            Instruction::with2(code, a, signed as i32).map_err(iced)
        }
        _ => Err(fail("immediate destination is unsupported")),
    }
}
fn encoded(instruction: &Instruction, pc: u64) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(64);
    encoder.encode(instruction, pc).map_err(iced)?;
    Ok(encoder.take_buffer())
}
fn best(candidates: Vec<Result<Instruction>>, pc: u64) -> Result<Vec<u8>> {
    let mut choices = vec![];
    let mut last = None;
    for candidate in candidates {
        match candidate.and_then(|instruction| encoded(&instruction, pc)) {
            Ok(bytes) => choices.push(bytes),
            Err(e) => last = Some(e),
        }
    }
    choices
        .into_iter()
        .min_by_key(Vec::len)
        .ok_or_else(|| last.unwrap_or_else(|| fail("no supported encoding for these operands")))
}
struct Binary {
    rm_reg: [Code; 4],
    reg_rm: [Code; 4],
    imm: [Code; 4],
    small: [Code; 4],
}
fn binary(mnemonic: &str) -> Option<Binary> {
    Some(match mnemonic {
        "add" => Binary {
            rm_reg: [
                Code::Add_rm8_r8,
                Code::Add_rm16_r16,
                Code::Add_rm32_r32,
                Code::Add_rm64_r64,
            ],
            reg_rm: [
                Code::Add_r8_rm8,
                Code::Add_r16_rm16,
                Code::Add_r32_rm32,
                Code::Add_r64_rm64,
            ],
            imm: [
                Code::Add_rm8_imm8,
                Code::Add_rm16_imm16,
                Code::Add_rm32_imm32,
                Code::Add_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Add_rm16_imm8,
                Code::Add_rm32_imm8,
                Code::Add_rm64_imm8,
            ],
        },
        "adc" => Binary {
            rm_reg: [
                Code::Adc_rm8_r8,
                Code::Adc_rm16_r16,
                Code::Adc_rm32_r32,
                Code::Adc_rm64_r64,
            ],
            reg_rm: [
                Code::Adc_r8_rm8,
                Code::Adc_r16_rm16,
                Code::Adc_r32_rm32,
                Code::Adc_r64_rm64,
            ],
            imm: [
                Code::Adc_rm8_imm8,
                Code::Adc_rm16_imm16,
                Code::Adc_rm32_imm32,
                Code::Adc_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Adc_rm16_imm8,
                Code::Adc_rm32_imm8,
                Code::Adc_rm64_imm8,
            ],
        },
        "sub" => Binary {
            rm_reg: [
                Code::Sub_rm8_r8,
                Code::Sub_rm16_r16,
                Code::Sub_rm32_r32,
                Code::Sub_rm64_r64,
            ],
            reg_rm: [
                Code::Sub_r8_rm8,
                Code::Sub_r16_rm16,
                Code::Sub_r32_rm32,
                Code::Sub_r64_rm64,
            ],
            imm: [
                Code::Sub_rm8_imm8,
                Code::Sub_rm16_imm16,
                Code::Sub_rm32_imm32,
                Code::Sub_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Sub_rm16_imm8,
                Code::Sub_rm32_imm8,
                Code::Sub_rm64_imm8,
            ],
        },
        "sbb" => Binary {
            rm_reg: [
                Code::Sbb_rm8_r8,
                Code::Sbb_rm16_r16,
                Code::Sbb_rm32_r32,
                Code::Sbb_rm64_r64,
            ],
            reg_rm: [
                Code::Sbb_r8_rm8,
                Code::Sbb_r16_rm16,
                Code::Sbb_r32_rm32,
                Code::Sbb_r64_rm64,
            ],
            imm: [
                Code::Sbb_rm8_imm8,
                Code::Sbb_rm16_imm16,
                Code::Sbb_rm32_imm32,
                Code::Sbb_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Sbb_rm16_imm8,
                Code::Sbb_rm32_imm8,
                Code::Sbb_rm64_imm8,
            ],
        },
        "and" => Binary {
            rm_reg: [
                Code::And_rm8_r8,
                Code::And_rm16_r16,
                Code::And_rm32_r32,
                Code::And_rm64_r64,
            ],
            reg_rm: [
                Code::And_r8_rm8,
                Code::And_r16_rm16,
                Code::And_r32_rm32,
                Code::And_r64_rm64,
            ],
            imm: [
                Code::And_rm8_imm8,
                Code::And_rm16_imm16,
                Code::And_rm32_imm32,
                Code::And_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::And_rm16_imm8,
                Code::And_rm32_imm8,
                Code::And_rm64_imm8,
            ],
        },
        "or" => Binary {
            rm_reg: [
                Code::Or_rm8_r8,
                Code::Or_rm16_r16,
                Code::Or_rm32_r32,
                Code::Or_rm64_r64,
            ],
            reg_rm: [
                Code::Or_r8_rm8,
                Code::Or_r16_rm16,
                Code::Or_r32_rm32,
                Code::Or_r64_rm64,
            ],
            imm: [
                Code::Or_rm8_imm8,
                Code::Or_rm16_imm16,
                Code::Or_rm32_imm32,
                Code::Or_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Or_rm16_imm8,
                Code::Or_rm32_imm8,
                Code::Or_rm64_imm8,
            ],
        },
        "xor" => Binary {
            rm_reg: [
                Code::Xor_rm8_r8,
                Code::Xor_rm16_r16,
                Code::Xor_rm32_r32,
                Code::Xor_rm64_r64,
            ],
            reg_rm: [
                Code::Xor_r8_rm8,
                Code::Xor_r16_rm16,
                Code::Xor_r32_rm32,
                Code::Xor_r64_rm64,
            ],
            imm: [
                Code::Xor_rm8_imm8,
                Code::Xor_rm16_imm16,
                Code::Xor_rm32_imm32,
                Code::Xor_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Xor_rm16_imm8,
                Code::Xor_rm32_imm8,
                Code::Xor_rm64_imm8,
            ],
        },
        "cmp" => Binary {
            rm_reg: [
                Code::Cmp_rm8_r8,
                Code::Cmp_rm16_r16,
                Code::Cmp_rm32_r32,
                Code::Cmp_rm64_r64,
            ],
            reg_rm: [
                Code::Cmp_r8_rm8,
                Code::Cmp_r16_rm16,
                Code::Cmp_r32_rm32,
                Code::Cmp_r64_rm64,
            ],
            imm: [
                Code::Cmp_rm8_imm8,
                Code::Cmp_rm16_imm16,
                Code::Cmp_rm32_imm32,
                Code::Cmp_rm64_imm32,
            ],
            small: [
                Code::INVALID,
                Code::Cmp_rm16_imm8,
                Code::Cmp_rm32_imm8,
                Code::Cmp_rm64_imm8,
            ],
        },
        "test" => Binary {
            rm_reg: [
                Code::Test_rm8_r8,
                Code::Test_rm16_r16,
                Code::Test_rm32_r32,
                Code::Test_rm64_r64,
            ],
            reg_rm: [
                Code::Test_rm8_r8,
                Code::Test_rm16_r16,
                Code::Test_rm32_r32,
                Code::Test_rm64_r64,
            ],
            imm: [
                Code::Test_rm8_imm8,
                Code::Test_rm16_imm16,
                Code::Test_rm32_imm32,
                Code::Test_rm64_imm32,
            ],
            small: [Code::INVALID, Code::INVALID, Code::INVALID, Code::INVALID],
        },
        _ => return None,
    })
}
fn accumulator(mnemonic: &str, width: usize) -> Option<Code> {
    Some(match mnemonic {
        "add" => [
            Code::Add_AL_imm8,
            Code::Add_AX_imm16,
            Code::Add_EAX_imm32,
            Code::Add_RAX_imm32,
        ][slot(width)],
        "adc" => [
            Code::Adc_AL_imm8,
            Code::Adc_AX_imm16,
            Code::Adc_EAX_imm32,
            Code::Adc_RAX_imm32,
        ][slot(width)],
        "sub" => [
            Code::Sub_AL_imm8,
            Code::Sub_AX_imm16,
            Code::Sub_EAX_imm32,
            Code::Sub_RAX_imm32,
        ][slot(width)],
        "sbb" => [
            Code::Sbb_AL_imm8,
            Code::Sbb_AX_imm16,
            Code::Sbb_EAX_imm32,
            Code::Sbb_RAX_imm32,
        ][slot(width)],
        "and" => [
            Code::And_AL_imm8,
            Code::And_AX_imm16,
            Code::And_EAX_imm32,
            Code::And_RAX_imm32,
        ][slot(width)],
        "or" => [
            Code::Or_AL_imm8,
            Code::Or_AX_imm16,
            Code::Or_EAX_imm32,
            Code::Or_RAX_imm32,
        ][slot(width)],
        "xor" => [
            Code::Xor_AL_imm8,
            Code::Xor_AX_imm16,
            Code::Xor_EAX_imm32,
            Code::Xor_RAX_imm32,
        ][slot(width)],
        "cmp" => [
            Code::Cmp_AL_imm8,
            Code::Cmp_AX_imm16,
            Code::Cmp_EAX_imm32,
            Code::Cmp_RAX_imm32,
        ][slot(width)],
        "test" => [
            Code::Test_AL_imm8,
            Code::Test_AX_imm16,
            Code::Test_EAX_imm32,
            Code::Test_RAX_imm32,
        ][slot(width)],
        _ => return None,
    })
}
fn condition(name: &str) -> Option<usize> {
    Some(match name {
        "o" => 0,
        "no" => 1,
        "b" | "c" | "nae" => 2,
        "ae" | "nb" | "nc" => 3,
        "e" | "z" => 4,
        "ne" | "nz" => 5,
        "be" | "na" => 6,
        "a" | "nbe" => 7,
        "s" => 8,
        "ns" => 9,
        "p" | "pe" => 10,
        "np" | "po" => 11,
        "l" | "nge" => 12,
        "ge" | "nl" => 13,
        "le" | "ng" => 14,
        "g" | "nle" => 15,
        _ => return None,
    })
}
fn branch(condition: usize, short: bool) -> Code {
    if short {
        [
            Code::Jo_rel8_64,
            Code::Jno_rel8_64,
            Code::Jb_rel8_64,
            Code::Jae_rel8_64,
            Code::Je_rel8_64,
            Code::Jne_rel8_64,
            Code::Jbe_rel8_64,
            Code::Ja_rel8_64,
            Code::Js_rel8_64,
            Code::Jns_rel8_64,
            Code::Jp_rel8_64,
            Code::Jnp_rel8_64,
            Code::Jl_rel8_64,
            Code::Jge_rel8_64,
            Code::Jle_rel8_64,
            Code::Jg_rel8_64,
        ][condition]
    } else {
        [
            Code::Jo_rel32_64,
            Code::Jno_rel32_64,
            Code::Jb_rel32_64,
            Code::Jae_rel32_64,
            Code::Je_rel32_64,
            Code::Jne_rel32_64,
            Code::Jbe_rel32_64,
            Code::Ja_rel32_64,
            Code::Js_rel32_64,
            Code::Jns_rel32_64,
            Code::Jp_rel32_64,
            Code::Jnp_rel32_64,
            Code::Jl_rel32_64,
            Code::Jge_rel32_64,
            Code::Jle_rel32_64,
            Code::Jg_rel32_64,
        ][condition]
    }
}
fn conditional_move(condition: usize, width: usize) -> Code {
    [
        [
            Code::Cmovo_r16_rm16,
            Code::Cmovno_r16_rm16,
            Code::Cmovb_r16_rm16,
            Code::Cmovae_r16_rm16,
            Code::Cmove_r16_rm16,
            Code::Cmovne_r16_rm16,
            Code::Cmovbe_r16_rm16,
            Code::Cmova_r16_rm16,
            Code::Cmovs_r16_rm16,
            Code::Cmovns_r16_rm16,
            Code::Cmovp_r16_rm16,
            Code::Cmovnp_r16_rm16,
            Code::Cmovl_r16_rm16,
            Code::Cmovge_r16_rm16,
            Code::Cmovle_r16_rm16,
            Code::Cmovg_r16_rm16,
        ],
        [
            Code::Cmovo_r32_rm32,
            Code::Cmovno_r32_rm32,
            Code::Cmovb_r32_rm32,
            Code::Cmovae_r32_rm32,
            Code::Cmove_r32_rm32,
            Code::Cmovne_r32_rm32,
            Code::Cmovbe_r32_rm32,
            Code::Cmova_r32_rm32,
            Code::Cmovs_r32_rm32,
            Code::Cmovns_r32_rm32,
            Code::Cmovp_r32_rm32,
            Code::Cmovnp_r32_rm32,
            Code::Cmovl_r32_rm32,
            Code::Cmovge_r32_rm32,
            Code::Cmovle_r32_rm32,
            Code::Cmovg_r32_rm32,
        ],
        [
            Code::Cmovo_r64_rm64,
            Code::Cmovno_r64_rm64,
            Code::Cmovb_r64_rm64,
            Code::Cmovae_r64_rm64,
            Code::Cmove_r64_rm64,
            Code::Cmovne_r64_rm64,
            Code::Cmovbe_r64_rm64,
            Code::Cmova_r64_rm64,
            Code::Cmovs_r64_rm64,
            Code::Cmovns_r64_rm64,
            Code::Cmovp_r64_rm64,
            Code::Cmovnp_r64_rm64,
            Code::Cmovl_r64_rm64,
            Code::Cmovge_r64_rm64,
            Code::Cmovle_r64_rm64,
            Code::Cmovg_r64_rm64,
        ],
    ][if width == 2 {
        0
    } else if width == 4 {
        1
    } else {
        2
    }][condition]
}
fn conditional_set(condition: usize) -> Code {
    [
        Code::Seto_rm8,
        Code::Setno_rm8,
        Code::Setb_rm8,
        Code::Setae_rm8,
        Code::Sete_rm8,
        Code::Setne_rm8,
        Code::Setbe_rm8,
        Code::Seta_rm8,
        Code::Sets_rm8,
        Code::Setns_rm8,
        Code::Setp_rm8,
        Code::Setnp_rm8,
        Code::Setl_rm8,
        Code::Setge_rm8,
        Code::Setle_rm8,
        Code::Setg_rm8,
    ][condition]
}
fn unary_codes(mnemonic: &str) -> Option<[Code; 4]> {
    Some(match mnemonic {
        "inc" => [
            Code::Inc_rm8,
            Code::Inc_rm16,
            Code::Inc_rm32,
            Code::Inc_rm64,
        ],
        "dec" => [
            Code::Dec_rm8,
            Code::Dec_rm16,
            Code::Dec_rm32,
            Code::Dec_rm64,
        ],
        "neg" => [
            Code::Neg_rm8,
            Code::Neg_rm16,
            Code::Neg_rm32,
            Code::Neg_rm64,
        ],
        "not" => [
            Code::Not_rm8,
            Code::Not_rm16,
            Code::Not_rm32,
            Code::Not_rm64,
        ],
        "mul" => [
            Code::Mul_rm8,
            Code::Mul_rm16,
            Code::Mul_rm32,
            Code::Mul_rm64,
        ],
        "imul" => [
            Code::Imul_rm8,
            Code::Imul_rm16,
            Code::Imul_rm32,
            Code::Imul_rm64,
        ],
        "div" => [
            Code::Div_rm8,
            Code::Div_rm16,
            Code::Div_rm32,
            Code::Div_rm64,
        ],
        "idiv" => [
            Code::Idiv_rm8,
            Code::Idiv_rm16,
            Code::Idiv_rm32,
            Code::Idiv_rm64,
        ],
        _ => return None,
    })
}
fn shift_codes(name: &str, cl: bool) -> Option<[Code; 4]> {
    let index = match name {
        "rol" => 0,
        "ror" => 1,
        "shl" | "sal" => 2,
        "shr" => 3,
        "sar" => 4,
        _ => return None,
    };
    Some(if cl {
        [
            [
                Code::Rol_rm8_CL,
                Code::Rol_rm16_CL,
                Code::Rol_rm32_CL,
                Code::Rol_rm64_CL,
            ],
            [
                Code::Ror_rm8_CL,
                Code::Ror_rm16_CL,
                Code::Ror_rm32_CL,
                Code::Ror_rm64_CL,
            ],
            [
                Code::Shl_rm8_CL,
                Code::Shl_rm16_CL,
                Code::Shl_rm32_CL,
                Code::Shl_rm64_CL,
            ],
            [
                Code::Shr_rm8_CL,
                Code::Shr_rm16_CL,
                Code::Shr_rm32_CL,
                Code::Shr_rm64_CL,
            ],
            [
                Code::Sar_rm8_CL,
                Code::Sar_rm16_CL,
                Code::Sar_rm32_CL,
                Code::Sar_rm64_CL,
            ],
        ][index]
    } else {
        [
            [
                Code::Rol_rm8_imm8,
                Code::Rol_rm16_imm8,
                Code::Rol_rm32_imm8,
                Code::Rol_rm64_imm8,
            ],
            [
                Code::Ror_rm8_imm8,
                Code::Ror_rm16_imm8,
                Code::Ror_rm32_imm8,
                Code::Ror_rm64_imm8,
            ],
            [
                Code::Shl_rm8_imm8,
                Code::Shl_rm16_imm8,
                Code::Shl_rm32_imm8,
                Code::Shl_rm64_imm8,
            ],
            [
                Code::Shr_rm8_imm8,
                Code::Shr_rm16_imm8,
                Code::Shr_rm32_imm8,
                Code::Shr_rm64_imm8,
            ],
            [
                Code::Sar_rm8_imm8,
                Code::Sar_rm16_imm8,
                Code::Sar_rm32_imm8,
                Code::Sar_rm64_imm8,
            ],
        ][index]
    })
}
pub(super) fn encode(
    s: &Statement,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Vec<u8>> {
    let name = s.mnemonic.as_str();
    let args = &s.operands;
    if args.is_empty() {
        let code = match name {
            "nop" => Code::Nopd,
            "ret" => Code::Retnq,
            "int3" => Code::Int3,
            "ud2" => Code::Ud2,
            "leave" => Code::Leaveq,
            "pushfq" => Code::Pushfq,
            "popfq" => Code::Popfq,
            "cqo" => Code::Cqo,
            "cdq" => Code::Cdq,
            "cdqe" => Code::Cdqe,
            "clc" => Code::Clc,
            "stc" => Code::Stc,
            "cmc" => Code::Cmc,
            _ => return Err(fail("unsupported zero-operand instruction")),
        };
        return encoded(&Instruction::with(code), pc);
    }
    if (name == "jmp" || name == "call" || name.starts_with('j')) && args.len() == 1 {
        let (short, text) = if let Some(text) = args[0].strip_prefix("short ") {
            (true, text)
        } else {
            (false, args[0].strip_prefix("near ").unwrap_or(&args[0]))
        };
        if (name == "jmp" || name == "call") && (text.contains('[') || register(text).is_some()) {
            let op = operand(text, pc, labels, provisional)?;
            if width(op, None)? != 8 {
                return Err(fail(
                    "indirect64-bit branch requires a64-bit register/qword memory",
                ));
            }
            return encoded(
                &unary(
                    if name == "call" {
                        Code::Call_rm64
                    } else {
                        Code::Jmp_rm64
                    },
                    op,
                )?,
                pc,
            );
        }
        let code = if name == "jmp" {
            if short {
                Code::Jmp_rel8_64
            } else {
                Code::Jmp_rel32_64
            }
        } else if name == "call" {
            if short {
                return Err(fail("call has no short encoding"));
            }
            Code::Call_rel32_64
        } else {
            branch(
                condition(&name[1..]).ok_or_else(|| fail("unsupported condition code"))?,
                short,
            )
        };
        return encoded(
            &Instruction::with_branch(code, target(text, labels, pc, provisional)?)
                .map_err(iced)?,
            pc,
        );
    }
    let ops = args
        .iter()
        .map(|v| operand(v, pc, labels, provisional))
        .collect::<Result<Vec<_>>>()?;
    if name == "ret" && ops.len() == 1 {
        let Operand::Immediate(value) = ops[0] else {
            return Err(fail("ret stack adjustment requires an immediate"));
        };
        let value = u16::try_from(value)
            .map_err(|_| fail("ret stack adjustment must fit unsigned16bits"))?;
        return encoded(
            &Instruction::with1(Code::Retnq_imm16, value as u32).map_err(iced)?,
            pc,
        );
    }
    if matches!(name, "push" | "pop") && ops.len() == 1 {
        if let Operand::Immediate(value) = ops[0] {
            if name != "push" {
                return Err(fail("pop immediate is unsupported"));
            }
            let value =
                i32::try_from(value).map_err(|_| fail("push immediate must fit signed32bits"))?;
            return best(
                vec![
                    Instruction::with1(Code::Pushq_imm8, value).map_err(iced),
                    Instruction::with1(Code::Pushq_imm32, value).map_err(iced),
                ],
                pc,
            );
        }
        let width = width(ops[0], None)?;
        let code = match (name, width, ops[0]) {
            ("push", 8, Operand::Register(_)) => Code::Push_r64,
            ("push", 2, Operand::Register(_)) => Code::Push_r16,
            ("pop", 8, Operand::Register(_)) => Code::Pop_r64,
            ("pop", 2, Operand::Register(_)) => Code::Pop_r16,
            ("push", 8, _) => Code::Push_rm64,
            ("push", 2, _) => Code::Push_rm16,
            ("pop", 8, _) => Code::Pop_rm64,
            ("pop", 2, _) => Code::Pop_rm16,
            _ => return Err(fail("push/pop support16or64-bit operands")),
        };
        return encoded(&unary(code, ops[0])?, pc);
    }
    if let Some(suffix) = name.strip_prefix("set") {
        if ops.len() != 1 || width(ops[0], None)? != 1 {
            return Err(fail("setcc requires one8-bit register/byte memory"));
        }
        return encoded(
            &unary(
                conditional_set(
                    condition(suffix).ok_or_else(|| fail("unsupported condition code"))?,
                ),
                ops[0],
            )?,
            pc,
        );
    }
    if let Some(codes) = unary_codes(name) {
        if ops.len() == 1 {
            return encoded(&unary(codes[slot(width(ops[0], None)?)], ops[0])?, pc);
        }
    }
    if name == "bswap" && ops.len() == 1 {
        let Operand::Register(reg) = ops[0] else {
            return Err(fail("bswap requires a register"));
        };
        let code = match reg.size() {
            4 => Code::Bswap_r32,
            8 => Code::Bswap_r64,
            _ => return Err(fail("bswap requires32or64-bit register")),
        };
        return encoded(&Instruction::with1(code, reg).map_err(iced)?, pc);
    }
    if ops.len() != 2 {
        return Err(fail(
            "unsupported operand count in the declared scalar profile",
        ));
    }
    let (a, b) = (ops[0], ops[1]);
    if name == "lea" {
        let (Operand::Register(reg), Operand::Memory(mem, _)) = (a, b) else {
            return Err(fail("lea requires register and address expression"));
        };
        let code = match reg.size() {
            2 => Code::Lea_r16_m,
            4 => Code::Lea_r32_m,
            8 => Code::Lea_r64_m,
            _ => return Err(fail("lea destination requires16,32or64bits")),
        };
        return encoded(&Instruction::with2(code, reg, mem).map_err(iced)?, pc);
    }
    if matches!(name, "movzx" | "movsx" | "movsxd") {
        let Operand::Register(destination) = a else {
            return Err(fail("extension destination must be a register"));
        };
        let source = size(b)
            .ok_or_else(|| fail("extension source memory requires a byte/word/dword qualifier"))?;
        let code = match (name, destination.size(), source) {
            ("movzx", 2, 1) => Code::Movzx_r16_rm8,
            ("movzx", 4, 1) => Code::Movzx_r32_rm8,
            ("movzx", 8, 1) => Code::Movzx_r64_rm8,
            ("movzx", 4, 2) => Code::Movzx_r32_rm16,
            ("movzx", 8, 2) => Code::Movzx_r64_rm16,
            ("movsx", 2, 1) => Code::Movsx_r16_rm8,
            ("movsx", 4, 1) => Code::Movsx_r32_rm8,
            ("movsx", 8, 1) => Code::Movsx_r64_rm8,
            ("movsx", 4, 2) => Code::Movsx_r32_rm16,
            ("movsx", 8, 2) => Code::Movsx_r64_rm16,
            ("movsxd", 8, 4) => Code::Movsxd_r64_rm32,
            _ => return Err(fail("unsupported extension widths")),
        };
        return encoded(&pair(code, a, b)?, pc);
    }
    if let Some(suffix) = name.strip_prefix("cmov") {
        let width = width(a, Some(b))?;
        if width == 1 || !matches!(a, Operand::Register(_)) {
            return Err(fail("cmovcc destination requires16,32or64-bit register"));
        }
        return encoded(
            &pair(
                conditional_move(
                    condition(suffix).ok_or_else(|| fail("unsupported condition code"))?,
                    width,
                ),
                a,
                b,
            )?,
            pc,
        );
    }
    if matches!(name, "imul" | "bsf" | "bsr") {
        let width = width(a, Some(b))?;
        if width == 1 || !matches!(a, Operand::Register(_)) {
            return Err(fail(
                "two-operand multiply/bit scan requires16,32or64-bit register destination",
            ));
        }
        let code = match (name, width) {
            ("imul", 2) => Code::Imul_r16_rm16,
            ("imul", 4) => Code::Imul_r32_rm32,
            ("imul", 8) => Code::Imul_r64_rm64,
            ("bsf", 2) => Code::Bsf_r16_rm16,
            ("bsf", 4) => Code::Bsf_r32_rm32,
            ("bsf", 8) => Code::Bsf_r64_rm64,
            ("bsr", 2) => Code::Bsr_r16_rm16,
            ("bsr", 4) => Code::Bsr_r32_rm32,
            ("bsr", 8) => Code::Bsr_r64_rm64,
            _ => return Err(fail("unsupported register width")),
        };
        return encoded(&pair(code, a, b)?, pc);
    }
    let cl = matches!(b, Operand::Register(Register::CL));
    if let Some(codes) = shift_codes(name, cl) {
        let width = width(a, None)?;
        let code = codes[slot(width)];
        if cl {
            return encoded(&pair(code, a, b)?, pc);
        }
        let Operand::Immediate(value) = b else {
            return Err(fail(
                "shift count requires cl or an unsigned8-bit immediate",
            ));
        };
        let value =
            u8::try_from(value).map_err(|_| fail("shift immediate must fit unsigned8bits"))?;
        return encoded(&with_immediate(code, a, value as u64, width)?, pc);
    }
    let width = width(a, Some(b))?;
    let index = slot(width);
    if name == "mov" {
        if let Operand::Immediate(value) = b {
            let bits = immediate(value, width)?;
            let mut candidates = vec![with_immediate(
                [
                    Code::Mov_rm8_imm8,
                    Code::Mov_rm16_imm16,
                    Code::Mov_rm32_imm32,
                    Code::Mov_rm64_imm32,
                ][index],
                a,
                bits,
                width,
            )];
            if let Operand::Register(reg) = a {
                candidates.push(
                    Instruction::with2(
                        [
                            Code::Mov_r8_imm8,
                            Code::Mov_r16_imm16,
                            Code::Mov_r32_imm32,
                            Code::Mov_r64_imm64,
                        ][index],
                        reg,
                        bits as i64,
                    )
                    .map_err(iced),
                );
            }
            return best(candidates, pc);
        }
        let code = if matches!(a, Operand::Register(_)) && matches!(b, Operand::Memory(..)) {
            [
                Code::Mov_r8_rm8,
                Code::Mov_r16_rm16,
                Code::Mov_r32_rm32,
                Code::Mov_r64_rm64,
            ][index]
        } else {
            [
                Code::Mov_rm8_r8,
                Code::Mov_rm16_r16,
                Code::Mov_rm32_r32,
                Code::Mov_rm64_r64,
            ][index]
        };
        return encoded(&pair(code, a, b)?, pc);
    }
    if name == "xchg" {
        return encoded(
            &pair(
                [
                    Code::Xchg_rm8_r8,
                    Code::Xchg_rm16_r16,
                    Code::Xchg_rm32_r32,
                    Code::Xchg_rm64_r64,
                ][index],
                if matches!(a, Operand::Register(_)) && matches!(b, Operand::Memory(..)) {
                    b
                } else {
                    a
                },
                if matches!(a, Operand::Register(_)) && matches!(b, Operand::Memory(..)) {
                    a
                } else {
                    b
                },
            )?,
            pc,
        );
    }
    let codes =
        binary(name).ok_or_else(|| fail("unsupported scalar mnemonic in this assembly profile"))?;
    if let Operand::Immediate(value) = b {
        let bits = immediate(value, width)?;
        let mut candidates = vec![with_immediate(codes.imm[index], a, bits, width)];
        if let Operand::Register(reg) = a {
            if [Register::AL, Register::AX, Register::EAX, Register::RAX].contains(&reg) {
                if let Some(code) = accumulator(name, width) {
                    candidates.push(with_immediate(code, a, bits, width));
                }
            }
        }
        if codes.small[index] != Code::INVALID {
            candidates.push(with_immediate(codes.small[index], a, bits, width));
        }
        return best(candidates, pc);
    }
    if matches!(a, Operand::Register(_)) && matches!(b, Operand::Memory(..)) {
        return encoded(
            &if name == "test" {
                pair(codes.rm_reg[index], b, a)?
            } else {
                pair(codes.reg_rm[index], a, b)?
            },
            pc,
        );
    }
    encoded(&pair(codes.rm_reg[index], a, b)?, pc)
}
