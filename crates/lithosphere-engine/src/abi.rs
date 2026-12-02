//! Explicit platform GPR contracts; references are pinned in docs/P12_REFERENCES.json
//! and docs/sysv-reference.lock.json. Instruction architecture is a separate identity.
use crate::ir::Register;
use serde::{Deserialize, Serialize};
pub const SYSV_INTEGER_ARGUMENTS: [Register; 6] = [
    Register::Rdi,
    Register::Rsi,
    Register::Rdx,
    Register::Rcx,
    Register::R8,
    Register::R9,
];
pub const SYSV_PRESERVED: [Register; 7] = [
    Register::Rbx,
    Register::Rsp,
    Register::Rbp,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];
#[derive(Debug, Serialize)]
pub struct Convention {
    pub name: &'static str,
    pub integer_arguments: &'static [Register],
    pub integer_result: Register,
    pub preserved: &'static [Register],
    pub stack_alignment: usize,
    pub return_address_bytes: usize,
    pub red_zone_bytes: usize,
    pub scope: &'static str,
}
pub const SYSV: Convention = Convention {
    name: "x86_64_sysv_integer",
    integer_arguments: &SYSV_INTEGER_ARGUMENTS,
    integer_result: Register::Rax,
    preserved: &SYSV_PRESERVED,
    stack_alignment: 16,
    return_address_bytes: 8,
    red_zone_bytes: 128,
    scope: "single 32/64-bit integer result; no vector, aggregate, varargs or APX ABI claim",
};

/// Platform identity is distinct from the physical instruction/register bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    SysvX86_64,
    DarwinX86_64,
    WindowsX64,
    Aapcs64,
    DarwinArm64,
    WindowsArm64,
}
const WINDOWS_ARGUMENTS: [Register; 4] = [Register::Rcx, Register::Rdx, Register::R8, Register::R9];
const WINDOWS_PRESERVED: [Register; 9] = [
    Register::Rbx,
    Register::Rsp,
    Register::Rbp,
    Register::Rdi,
    Register::Rsi,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];
const ARM_PRESERVED: [Register; 12] = [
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
    Register::Sp,
];
impl Profile {
    pub const ALL: [Self; 6] = [
        Self::SysvX86_64,
        Self::DarwinX86_64,
        Self::WindowsX64,
        Self::Aapcs64,
        Self::DarwinArm64,
        Self::WindowsArm64,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::SysvX86_64 => "x86_64_sysv_integer",
            Self::DarwinX86_64 => "x86_64_darwin_integer",
            Self::WindowsX64 => "x86_64_windows_integer",
            Self::Aapcs64 => "aarch64_aapcs64_integer",
            Self::DarwinArm64 => "aarch64_darwin_integer",
            Self::WindowsArm64 => "aarch64_windows_integer",
        }
    }
    pub fn from_name(name: &str) -> crate::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| {
                crate::Error::new("unsupported_abi", format!("unknown ABI profile {name}"))
            })
    }
    pub fn architecture(self) -> crate::architecture::Architecture {
        use crate::architecture::Architecture as A;
        match self {
            Self::SysvX86_64 | Self::DarwinX86_64 | Self::WindowsX64 => A::X86_64,
            _ => A::Aarch64,
        }
    }
    pub fn for_architecture(architecture: crate::architecture::Architecture) -> Self {
        if architecture.is_x86() {
            Self::SysvX86_64
        } else {
            Self::Aapcs64
        }
    }
    pub fn for_image(image: &crate::Image) -> crate::Result<Self> {
        match (image.info.architecture.as_str(), image.info.format.as_str()) {
            ("x86_64", "elf" | "raw") => Ok(Self::SysvX86_64),
            ("aarch64", "elf" | "raw") => Ok(Self::Aapcs64),
            ("x86_64", "macho") => Ok(Self::DarwinX86_64),
            ("aarch64", "macho") => Ok(Self::DarwinArm64),
            ("x86_64", "pe" | "coff") => Ok(Self::WindowsX64),
            ("aarch64", "pe" | "coff") => Ok(Self::WindowsArm64),
            _ => Err(crate::Error::new(
                "unsupported_abi",
                "no supported platform ABI for this architecture/format",
            )),
        }
    }
    pub fn arguments(self) -> &'static [Register] {
        match self {
            Self::SysvX86_64 | Self::DarwinX86_64 => &SYSV_INTEGER_ARGUMENTS,
            Self::WindowsX64 => &WINDOWS_ARGUMENTS,
            _ => &crate::architecture::ARM_ARGUMENTS,
        }
    }
    pub fn preserved(self) -> &'static [Register] {
        match self {
            Self::SysvX86_64 | Self::DarwinX86_64 => &SYSV_PRESERVED,
            Self::WindowsX64 => &WINDOWS_PRESERVED,
            _ => &ARM_PRESERVED,
        }
    }
    pub fn shadow_bytes(self) -> usize {
        if self == Self::WindowsX64 {
            32
        } else {
            0
        }
    }
    pub fn return_address_bytes(self) -> usize {
        if self.architecture().is_x86() {
            8
        } else {
            0
        }
    }
    pub fn red_zone_bytes(self) -> usize {
        if matches!(
            self,
            Self::SysvX86_64 | Self::DarwinX86_64 | Self::DarwinArm64
        ) {
            128
        } else {
            0
        }
    }
    pub fn data_layout(self) -> crate::types::DataLayout {
        let mut layout = crate::types::DataLayout::sysv_x86_64();
        layout.profile = match self {
            Self::SysvX86_64 => "x86_64_sysv_lp64",
            Self::DarwinX86_64 => "x86_64_darwin_lp64",
            Self::WindowsX64 => "x86_64_windows_llp64",
            Self::Aapcs64 => "aarch64_aapcs64_lp64",
            Self::DarwinArm64 => "aarch64_darwin_lp64",
            Self::WindowsArm64 => "aarch64_windows_llp64",
        }
        .into();
        if matches!(self, Self::WindowsX64 | Self::WindowsArm64) {
            layout.long_bytes = 4;
            layout.long_double_bytes = 8;
        }
        if self == Self::DarwinArm64 {
            layout.long_double_bytes = 8;
        }
        layout
    }
    pub fn for_layout(layout: &crate::types::DataLayout) -> crate::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.data_layout() == *layout)
            .ok_or_else(|| {
                crate::Error::new(
                    "c_type_target",
                    "unsupported or modified target data layout",
                )
            })
    }
}
