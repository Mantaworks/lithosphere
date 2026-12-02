//! Typed comparison/conversion signatures and explicit target-state evaluation.
use super::{FloatFormat, FloatOutput};
use crate::{ir::Bits, Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatValueType {
    Signed32,
    Signed64,
    Binary32,
    Binary64,
}
impl FloatValueType {
    pub fn width(self) -> u8 {
        match self {
            Self::Signed32 | Self::Binary32 => 32,
            _ => 64,
        }
    }
    fn kernel(self) -> lithosphere_float::ValueType {
        match self {
            Self::Signed32 => lithosphere_float::ValueType::Signed32,
            Self::Signed64 => lithosphere_float::ValueType::Signed64,
            Self::Binary32 => lithosphere_float::ValueType::Binary32,
            Self::Binary64 => lithosphere_float::ValueType::Binary64,
        }
    }
    fn code(self) -> u8 {
        match self {
            Self::Signed32 => 1,
            Self::Signed64 => 2,
            Self::Binary32 => 3,
            Self::Binary64 => 4,
        }
    }
    fn is_float(self) -> bool {
        matches!(self, Self::Binary32 | Self::Binary64)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FloatIntrinsic {
    Compare {
        format: FloatFormat,
        signaling: bool,
    },
    Convert {
        source: FloatValueType,
        destination: FloatValueType,
        truncate: bool,
    },
}
impl FloatIntrinsic {
    pub fn validate(self) -> Result<()> {
        if let Self::Convert {
            source,
            destination,
            truncate,
        } = self
        {
            if source == destination
                || (!source.is_float() && !destination.is_float())
                || (truncate && (!source.is_float() || destination.is_float()))
            {
                return Err(Error::new("invalid_ir", "invalid FP conversion signature"));
            }
        }
        Ok(())
    }
    pub fn input_width(self) -> u8 {
        match self {
            Self::Compare { format, .. } => format.width(),
            Self::Convert { source, .. } => source.width(),
        }
    }
    pub fn width(self, output: FloatOutput) -> u8 {
        if output == FloatOutput::Mxcsr {
            return 32;
        }
        match self {
            Self::Compare { .. } => 8,
            Self::Convert { destination, .. } => destination.width(),
        }
    }
    pub(crate) fn codes(self) -> (u8, u8, u8) {
        match self {
            Self::Compare { format, signaling } => (
                u8::from(signaling),
                if format == FloatFormat::Binary32 {
                    3
                } else {
                    4
                },
                0,
            ),
            Self::Convert {
                source,
                destination,
                truncate,
            } => (2 + u8::from(truncate), source.code(), destination.code()),
        }
    }
    pub(crate) fn name(self, output: FloatOutput) -> String {
        let (op, source, destination) = self.codes();
        format!(
            "litho_fp_intrinsic_{op}_{source}_{destination}_{}",
            if output == FloatOutput::Bits {
                "bits"
            } else {
                "status"
            }
        )
    }
}
pub fn evaluate_intrinsic(
    function: FloatIntrinsic,
    output: FloatOutput,
    left: Bits,
    right: Bits,
    mxcsr: Bits,
) -> Result<Bits> {
    function.validate()?;
    if left.width != function.input_width()
        || right.width != function.input_width()
        || mxcsr.width != 32
    {
        return Err(Error::new(
            "invalid_ir",
            "FP intrinsic operand/control width mismatch",
        ));
    }
    let result = match function {
        FloatIntrinsic::Compare { format, signaling } => lithosphere_float::compare_masked(
            if format == FloatFormat::Binary32 {
                lithosphere_float::Format::Binary32
            } else {
                lithosphere_float::Format::Binary64
            },
            signaling,
            left.value.0,
            right.value.0,
            mxcsr.value.0 as u32,
        ),
        FloatIntrinsic::Convert {
            source,
            destination,
            truncate,
        } => {
            if right.value.0 != 0 {
                return Err(Error::new(
                    "invalid_ir",
                    "FP conversion reserved operand must be zero",
                ));
            }
            lithosphere_float::convert_masked(
                source.kernel(),
                destination.kernel(),
                left.value.0,
                truncate,
                mxcsr.value.0 as u32,
            )
        }
    }
    .map_err(|e| match e {
        lithosphere_float::Error::InvalidBits => {
            Error::new("invalid_ir", "invalid FP intrinsic operands")
        }
        lithosphere_float::Error::ReservedMxcsrBits => {
            Error::new("floating_control_fault", "reserved MXCSR bits are set")
        }
        lithosphere_float::Error::UnmaskedExceptions => Error::new(
            "unsupported_fp_mode",
            "unmasked FP exception mode is not modeled",
        ),
    })?;
    Bits::new(
        function.width(output),
        if output == FloatOutput::Bits {
            result.bits
        } else {
            u64::from(result.mxcsr)
        },
    )
}
