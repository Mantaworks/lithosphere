//! Width-aware machine effects. Expressions have no source-language UB.
use crate::{Address, Error, Location, Result};
use serde::{Deserialize, Serialize};

pub fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}
pub fn width_valid(width: u8) -> Result<()> {
    if (1..=64).contains(&width) {
        Ok(())
    } else {
        Err(Error::new("invalid_ir", "bit-vector width must be 1..64"))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bits {
    pub width: u8,
    pub value: Address,
}
impl Bits {
    pub fn new(width: u8, value: u64) -> Result<Self> {
        width_valid(width)?;
        Ok(Self {
            width,
            value: Address(value & mask(width)),
        })
    }
    pub fn signed(self) -> i128 {
        let value = self.value.0 as i128;
        if self.value.0 & (1u64 << (self.width - 1)) != 0 {
            value - (1i128 << self.width)
        } else {
            value
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Register {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    X0,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
    Sp,
}
impl Register {
    pub fn index(self) -> usize {
        match self {
            Self::Rax => 0,
            Self::Rcx => 1,
            Self::Rdx => 2,
            Self::Rbx => 3,
            Self::Rsp => 4,
            Self::Rbp => 5,
            Self::Rsi => 6,
            Self::Rdi => 7,
            Self::R8 => 8,
            Self::R9 => 9,
            Self::R10 => 10,
            Self::R11 => 11,
            Self::R12 => 12,
            Self::R13 => 13,
            Self::R14 => 14,
            Self::R15 => 15,
            Self::X0 => 0,
            Self::X1 => 1,
            Self::X2 => 2,
            Self::X3 => 3,
            Self::X4 => 4,
            Self::X5 => 5,
            Self::X6 => 6,
            Self::X7 => 7,
            Self::X8 => 8,
            Self::X9 => 9,
            Self::X10 => 10,
            Self::X11 => 11,
            Self::X12 => 12,
            Self::X13 => 13,
            Self::X14 => 14,
            Self::X15 => 15,
            Self::X16 => 16,
            Self::X17 => 17,
            Self::X18 => 18,
            Self::X19 => 19,
            Self::X20 => 20,
            Self::X21 => 21,
            Self::X22 => 22,
            Self::X23 => 23,
            Self::X24 => 24,
            Self::X25 => 25,
            Self::X26 => 26,
            Self::X27 => 27,
            Self::X28 => 28,
            Self::X29 => 29,
            Self::X30 => 30,
            Self::Sp => 31,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterSlice {
    pub register: Register,
    pub width: u8,
    pub offset: u8,
    pub zero_upper: bool,
}
impl RegisterSlice {
    pub fn full(register: Register) -> Self {
        Self {
            register,
            width: 64,
            offset: 0,
            zero_upper: false,
        }
    }
    pub fn validate(self) -> Result<()> {
        if !matches!(
            (self.width, self.offset),
            (8, 0) | (8, 8) | (16, 0) | (32, 0) | (64, 0)
        ) || self.zero_upper != (self.width == 32)
        {
            return Err(Error::new("invalid_ir", "invalid register slice"));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Flag {
    Cf,
    Pf,
    Af,
    Zf,
    Sf,
    Of,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Binary {
    Add,
    Sub,
    Mul,
    UnsignedMultiplyHigh,
    SignedMultiplyHigh,
    SignedMultiplyOverflow,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Eq,
    Ult,
    Slt,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unary {
    Not,
    Parity,
    PopulationCount,
    LeadingZeros,
    TrailingZeros,
    ByteSwap,
    ZeroExtend,
    SignExtend,
    Truncate,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Expr {
    Vector {
        register: crate::vector::Register,
        offset: u16,
        width: u8,
    },
    Mxcsr,
    Float {
        format: crate::context::FloatFormat,
        operation: crate::context::FloatOperation,
        output: crate::context::FloatOutput,
        left: Box<Expr>,
        right: Box<Expr>,
        mxcsr: Box<Expr>,
    },
    FloatIntrinsic {
        function: crate::context::FloatIntrinsic,
        output: crate::context::FloatOutput,
        left: Box<Expr>,
        right: Box<Expr>,
        mxcsr: Box<Expr>,
    },
    /// Checked double-width integer division. Both results can trap, even if unused.
    Divide {
        high: Box<Expr>,
        low: Box<Expr>,
        divisor: Box<Expr>,
        signed: bool,
        remainder: bool,
    },
    Constant {
        bits: Bits,
    },
    Register {
        slice: RegisterSlice,
    },
    Flag {
        flag: Flag,
    },
    Temp {
        id: u16,
    },
    Binary {
        op: Binary,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: Unary,
        width: u8,
        value: Box<Expr>,
    },
    Load {
        address: Box<Expr>,
        width: u8,
    },
}
impl Expr {
    pub fn divide(high: Self, low: Self, divisor: Self, signed: bool, remainder: bool) -> Self {
        Self::Divide {
            high: Box::new(high),
            low: Box::new(low),
            divisor: Box::new(divisor),
            signed,
            remainder,
        }
    }
    pub fn constant(width: u8, value: u64) -> Self {
        Self::Constant {
            bits: Bits::new(width, value).expect("lifter widths validated"),
        }
    }
    pub fn reg(register: Register) -> Self {
        Self::Register {
            slice: RegisterSlice::full(register),
        }
    }
    pub fn temp(id: u16) -> Self {
        Self::Temp { id }
    }
    pub fn binary(op: Binary, left: Self, right: Self) -> Self {
        Self::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        }
    }
    pub fn unary(op: Unary, width: u8, value: Self) -> Self {
        Self::Unary {
            op,
            width,
            value: Box::new(value),
        }
    }
    pub fn load(address: Self, width: u8) -> Self {
        Self::Load {
            address: Box::new(address),
            width,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    Neon {
        operation: crate::neon::Operation,
        vector_bits: u16,
        lane_width: u8,
        destination: crate::vector::Register,
        sources: Vec<crate::vector::Register>,
    },
    Syscall {
        continuation: Address,
    },
    Trap {
        class: crate::system::Trap,
    },
    Atomic {
        operation: crate::atomic::Operation,
        address: Expr,
        operand: Expr,
        expected: Expr,
        result: u16,
    },
    Fence {
        ordering: crate::atomic::Fence,
    },
    PackedVectorMemory {
        operation: crate::vector::PackedOperation,
        lane_width: u8,
        destination: crate::vector::Register,
        address: Expr,
    },
    ShiftVectorDynamic {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        count: Expr,
    },
    ShiftVectorMemory {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        address: Expr,
    },

    TransferVector {
        register: crate::vector::Register,
        address: Expr,
        store: bool,
        aligned: bool,
    },
    ShiftVector {
        operation: crate::vector::ShiftOperation,
        lane_width: u8,
        register: crate::vector::Register,
        count: u8,
    },
    PackedVector {
        operation: crate::vector::PackedOperation,
        lane_width: u8,
        destination: crate::vector::Register,
        source: crate::vector::Register,
    },
    CopyVector {
        destination: crate::vector::Register,
        source: crate::vector::Register,
        destination_offset: u16,
        source_offset: u16,
        width: u16,
    },
    WriteVector {
        register: crate::vector::Register,
        offset: u16,
        value: Expr,
    },
    ZeroVector {
        register: crate::vector::Register,
        start: u16,
        end: u16,
    },
    WriteMxcsr {
        value: Expr,
    },
    Bind {
        id: u16,
        value: Expr,
    },
    WriteRegister {
        slice: RegisterSlice,
        value: Expr,
    },
    Store {
        address: Expr,
        width: u8,
        value: Expr,
    },
    WriteFlag {
        flag: Flag,
        value: Option<Expr>,
    },
    Conditional {
        condition: Expr,
        then_ops: Vec<Operation>,
        else_ops: Vec<Operation>,
    },
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Control {
    Next {
        target: Address,
    },
    Jump {
        target: Expr,
    },
    Branch {
        condition: Expr,
        taken: Address,
        fallthrough: Address,
    },
    Call {
        target: Expr,
        return_to: Address,
    },
    Return {
        target: Expr,
    },
}
#[derive(Debug, Clone, Serialize)]
pub struct LiftedInstruction {
    #[serde(skip_serializing_if = "crate::architecture::Architecture::is_x86")]
    pub architecture: crate::architecture::Architecture,
    pub location: Location,
    pub bytes: String,
    pub assembly: String,
    pub operations: Vec<Operation>,
    pub control: Option<Control>,
    pub unsupported: Option<String>,
}
