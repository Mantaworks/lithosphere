//! Explicit vector/FP machine context, independent of the host FP environment.
use crate::{ir, vector, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
mod intrinsic;
pub use intrinsic::{evaluate_intrinsic, FloatIntrinsic, FloatValueType};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Read {
    Vector {
        register: vector::Register,
        offset: u16,
    },
    Mxcsr,
}
impl Read {
    pub fn validate(self, width: u8) -> Result<()> {
        match self {
            Self::Vector { offset, .. } => vector::validate_slice(offset, width),
            Self::Mxcsr if width == 32 => Ok(()),
            Self::Mxcsr => Err(Error::new("invalid_ir", "MXCSR read must be 32 bits")),
        }
    }
    pub fn evaluate(self, state: &State, width: u8) -> Result<ir::Bits> {
        self.validate(width)?;
        match self {
            Self::Vector { register, offset } => state.read_vector(register, offset, width),
            Self::Mxcsr => state.read_mxcsr(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct State {
    #[serde(default)]
    pub vectors: BTreeMap<vector::Register, vector::Storage>,
    #[serde(default)]
    pub mxcsr: Option<u32>,
}
impl State {
    pub fn shift_vector(
        &mut self,
        register: vector::Register,
        operation: vector::ShiftOperation,
        lane_width: u8,
        count: u8,
    ) -> Result<()> {
        let input = self.vectors.get(&register).cloned().unwrap_or_default();
        let output = input.shift128(operation, lane_width, count)?;
        self.vectors.insert(register, output);
        Ok(())
    }

    /// Snapshot both physical operands, preserving alias identity and upper bits.
    pub fn packed_vector(
        &mut self,
        destination: vector::Register,
        source: vector::Register,
        operation: vector::PackedOperation,
        lane_width: u8,
    ) -> Result<()> {
        let left = self.vectors.get(&destination).cloned().unwrap_or_default();
        let right = self.vectors.get(&source).cloned().unwrap_or_default();
        let result = left.packed128(&right, operation, lane_width, destination == source)?;
        self.vectors.insert(destination, result);
        Ok(())
    }

    pub fn copy_vector(
        &mut self,
        destination: vector::Register,
        source: vector::Register,
        destination_offset: u16,
        source_offset: u16,
        width: u16,
    ) -> Result<()> {
        let source = self.vectors.get(&source).cloned().unwrap_or_default();
        // Validate before inserting even an unknown destination on failure.
        let mut value = self.vectors.get(&destination).cloned().unwrap_or_default();
        value.copy_from(destination_offset, &source, source_offset, width)?;
        if width != 0 {
            self.vectors.insert(destination, value);
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.vectors.is_empty() && self.mxcsr.is_none()
    }
    pub fn validate(&self) -> Result<()> {
        if self.mxcsr.is_some_and(|value| value & !0xffff != 0) {
            return Err(Error::new(
                "invalid_machine_state",
                "reserved MXCSR bits are set",
            ));
        }
        Ok(())
    }
    pub fn read_vector(
        &self,
        register: vector::Register,
        offset: u16,
        width: u8,
    ) -> Result<ir::Bits> {
        self.vectors
            .get(&register)
            .ok_or_else(|| Error::new("undefined_vector", "vector register has no supplied bits"))?
            .read(offset, width)
    }
    pub fn read_mxcsr(&self) -> Result<ir::Bits> {
        ir::Bits::new(
            32,
            u64::from(self.mxcsr.ok_or_else(|| {
                Error::new("undefined_mxcsr", "MXCSR must be supplied explicitly")
            })?),
        )
    }
    pub fn write_mxcsr(&mut self, value: ir::Bits) -> Result<()> {
        if value.width != 32 {
            return Err(Error::new("invalid_ir", "MXCSR write must be 32 bits"));
        }
        if value.value.0 & !0xffff != 0 {
            return Err(Error::new(
                "floating_control_fault",
                "reserved MXCSR bits are set",
            ));
        }
        self.mxcsr = Some(value.value.0 as u32);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatFormat {
    Binary32,
    Binary64,
}
impl FloatFormat {
    pub fn width(self) -> u8 {
        match self {
            Self::Binary32 => 32,
            Self::Binary64 => 64,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatOperation {
    Add,
    Subtract,
    Multiply,
    Divide,
}
impl FloatOperation {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Subtract => 1,
            Self::Multiply => 2,
            Self::Divide => 3,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Subtract => "sub",
            Self::Multiply => "mul",
            Self::Divide => "div",
        }
    }
}
pub(crate) fn intrinsic_name(
    format: FloatFormat,
    operation: FloatOperation,
    output: FloatOutput,
) -> String {
    format!(
        "litho_{}_f{}_{}",
        operation.name(),
        format.width(),
        if output == FloatOutput::Bits {
            "bits"
        } else {
            "status"
        }
    )
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatOutput {
    Bits,
    Mxcsr,
}
impl FloatOutput {
    pub fn width(self, format: FloatFormat) -> u8 {
        match self {
            Self::Bits => format.width(),
            Self::Mxcsr => 32,
        }
    }
}

pub fn evaluate_float(
    format: FloatFormat,
    operation: FloatOperation,
    output: FloatOutput,
    left: ir::Bits,
    right: ir::Bits,
    mxcsr: ir::Bits,
) -> Result<ir::Bits> {
    if left.width != format.width() || right.width != format.width() || mxcsr.width != 32 {
        return Err(Error::new(
            "invalid_ir",
            "FP operand/control width mismatch",
        ));
    }
    if mxcsr.value.0 & !0xffff != 0 {
        return Err(Error::new(
            "floating_control_fault",
            "reserved MXCSR bits are set",
        ));
    }
    let format_kernel = match format {
        FloatFormat::Binary32 => lithosphere_float::Format::Binary32,
        FloatFormat::Binary64 => lithosphere_float::Format::Binary64,
    };
    let operation = match operation {
        FloatOperation::Add => lithosphere_float::Operation::Add,
        FloatOperation::Subtract => lithosphere_float::Operation::Subtract,
        FloatOperation::Multiply => lithosphere_float::Operation::Multiply,
        FloatOperation::Divide => lithosphere_float::Operation::Divide,
    };
    let result = lithosphere_float::evaluate_masked(
        format_kernel,
        operation,
        left.value.0,
        right.value.0,
        mxcsr.value.0 as u32,
    )
    .map_err(|error| match error {
        lithosphere_float::Error::UnmaskedExceptions => Error::new(
            "unsupported_fp_mode",
            "unmasked FP exception mode is not modeled",
        ),
        lithosphere_float::Error::ReservedMxcsrBits => {
            Error::new("floating_control_fault", "reserved MXCSR bits are set")
        }
        lithosphere_float::Error::InvalidBits => {
            Error::new("invalid_ir", "invalid FP bit pattern width")
        }
    })?;
    ir::Bits::new(
        output.width(format),
        match output {
            FloatOutput::Bits => result.bits,
            FloatOutput::Mxcsr => u64::from(result.mxcsr),
        },
    )
}
