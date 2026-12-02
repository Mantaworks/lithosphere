//! Physical register banks and control boundaries; never alias ARM registers to x86.
use crate::{
    ir::{LiftedInstruction, Register},
    Error, Result,
};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Architecture {
    #[default]
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
}
pub const ARM_REGISTERS: [Register; 32] = [
    Register::X0,
    Register::X1,
    Register::X2,
    Register::X3,
    Register::X4,
    Register::X5,
    Register::X6,
    Register::X7,
    Register::X8,
    Register::X9,
    Register::X10,
    Register::X11,
    Register::X12,
    Register::X13,
    Register::X14,
    Register::X15,
    Register::X16,
    Register::X17,
    Register::X18,
    Register::X19,
    Register::X20,
    Register::X21,
    Register::X22,
    Register::X23,
    Register::X24,
    Register::X25,
    Register::X26,
    Register::X27,
    Register::X28,
    Register::X29,
    Register::X30,
    Register::Sp,
];
pub const ARM_ARGUMENTS: [Register; 8] = [
    Register::X0,
    Register::X1,
    Register::X2,
    Register::X3,
    Register::X4,
    Register::X5,
    Register::X6,
    Register::X7,
];
impl Architecture {
    pub fn is_x86(&self) -> bool {
        *self == Self::X86_64
    }
    pub fn registers(self) -> &'static [Register] {
        match self {
            Self::X86_64 => &crate::ssa::REGISTERS,
            Self::Aarch64 => &ARM_REGISTERS,
        }
    }
    pub fn arguments(self) -> &'static [Register] {
        match self {
            Self::X86_64 => &crate::abi::SYSV_INTEGER_ARGUMENTS,
            Self::Aarch64 => &ARM_ARGUMENTS,
        }
    }
    pub fn result(self) -> Register {
        match self {
            Self::X86_64 => Register::Rax,
            Self::Aarch64 => Register::X0,
        }
    }
    pub fn stack_pointer(self) -> Register {
        match self {
            Self::X86_64 => Register::Rsp,
            Self::Aarch64 => Register::Sp,
        }
    }
    pub fn frame_pointer(self) -> Register {
        match self {
            Self::X86_64 => Register::Rbp,
            Self::Aarch64 => Register::X29,
        }
    }
    pub fn initial_abi(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64_sysv_integer",
            Self::Aarch64 => "aarch64_aapcs64_integer",
        }
    }
    pub fn is_return(self, bytes: &str) -> bool {
        match self {
            Self::X86_64 => bytes == "c3",
            Self::Aarch64 => {
                if bytes.len() != 8 || !bytes.is_ascii() {
                    return false;
                }
                let mut b = [0; 4];
                for (i, out) in b.iter_mut().enumerate() {
                    let Ok(v) = u8::from_str_radix(&bytes[2 * i..2 * i + 2], 16) else {
                        return false;
                    };
                    *out = v;
                }
                u32::from_le_bytes(b) & 0xfffffc1f == 0xd65f0000
            }
        }
    }
    pub fn machine_declaration(self) -> std::borrow::Cow<'static, str> {
        if self.is_x86() {
            crate::memory_codegen::MACHINE_DECLARATION.into()
        } else {
            crate::memory_codegen::MACHINE_DECLARATION
                .replace("registers[16]", "registers[32]")
                .into()
        }
    }
}
pub fn of(instructions: &[LiftedInstruction]) -> Result<Architecture> {
    let first = instructions
        .first()
        .ok_or_else(|| Error::new("empty_ir", "no instructions"))?
        .architecture;
    if instructions.iter().any(|i| i.architecture != first) {
        return Err(Error::new("invalid_ir", "mixed instruction architectures"));
    }
    Ok(first)
}
