//! Immediate packed shifts preserve unknown copied/sign bits and upper aliases.
use super::Storage;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftOperation {
    Left,
    LogicalRight,
    ArithmeticRight,
}
impl ShiftOperation {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::LogicalRight => 1,
            Self::ArithmeticRight => 2,
        }
    }
}
pub fn validate_shift(operation: ShiftOperation, lane_width: u8) -> Result<()> {
    if matches!(lane_width, 16 | 32 | 64)
        && !(operation == ShiftOperation::ArithmeticRight && lane_width == 64)
    {
        Ok(())
    } else {
        Err(Error::new(
            "invalid_vector_operation",
            "legacy packed shift lane/profile is unsupported",
        ))
    }
}
impl Storage {
    pub(crate) fn shift128(
        &self,
        operation: ShiftOperation,
        lane_width: u8,
        count: u8,
    ) -> Result<Self> {
        validate_shift(operation, lane_width)?;
        let mut output = self.clone();
        output.zero(0..128)?;
        for base in (0..128u16).step_by(usize::from(lane_width)) {
            for bit in 0..u16::from(lane_width) {
                let from = match operation {
                    ShiftOperation::Left => bit.checked_sub(u16::from(count)),
                    ShiftOperation::LogicalRight => {
                        Some(bit + u16::from(count)).filter(|&pos| pos < u16::from(lane_width))
                    }
                    ShiftOperation::ArithmeticRight => {
                        Some((bit + u16::from(count)).min(u16::from(lane_width) - 1))
                    }
                };
                if let Some(from) = from {
                    output.copy_from(base + bit, self, base + from, 1)?;
                }
            }
        }
        Ok(output)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir;
    #[test]
    fn every_word_and_critical_shift_count_match_scalar_lane_results() {
        for operation in [
            ShiftOperation::Left,
            ShiftOperation::LogicalRight,
            ShiftOperation::ArithmeticRight,
        ] {
            for count in [0, 1, 3, 15, 16, 17, 255] {
                for word in 0..=u16::MAX {
                    let input = Storage::from_words([u64::from(word) * 0x0001000100010001; 8]);
                    let output = input.shift128(operation, 16, count).unwrap();
                    let expected = match operation {
                        ShiftOperation::Left => {
                            if count >= 16 {
                                0
                            } else {
                                word.wrapping_shl(u32::from(count))
                            }
                        }
                        ShiftOperation::LogicalRight => {
                            if count >= 16 {
                                0
                            } else {
                                word >> count
                            }
                        }
                        ShiftOperation::ArithmeticRight => ((word as i16) >> count.min(15)) as u16,
                    };
                    assert_eq!(
                        output.read(0, 64).unwrap().value.0,
                        u64::from(expected) * 0x0001000100010001
                    );
                    assert_eq!(
                        output.read(64, 64).unwrap().value.0,
                        u64::from(expected) * 0x0001000100010001
                    );
                    assert_eq!(output.read(128, 64).unwrap(), input.read(128, 64).unwrap());
                }
            }
        }
    }
    #[test]
    fn partial_shift_bits_keep_zero_fill_sign_definedness_and_exact_sources() {
        let mut input = Storage::default();
        input.write(15, ir::Bits::new(1, 1).unwrap()).unwrap();
        let logical = input.shift128(ShiftOperation::LogicalRight, 16, 3).unwrap();
        assert_eq!(logical.read(12, 4).unwrap().value.0, 1);
        assert!(logical.read(11, 1).is_err());
        let arithmetic = input
            .shift128(ShiftOperation::ArithmeticRight, 16, 255)
            .unwrap();
        assert_eq!(arithmetic.read(0, 16).unwrap().value.0, 0xffff);
        assert!(arithmetic.read(16, 1).is_err());
        for operation in [ShiftOperation::Left, ShiftOperation::LogicalRight] {
            let zero = input.shift128(operation, 64, 255).unwrap();
            assert_eq!(zero.read(0, 64).unwrap().value.0, 0);
            assert_eq!(zero.read(64, 64).unwrap().value.0, 0);
            assert!(zero.read(128, 1).is_err());
        }
        assert_eq!(input.shift128(ShiftOperation::Left, 32, 0).unwrap(), input);
    }
}
