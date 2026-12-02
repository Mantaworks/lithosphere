//! SSE comparison/conversion kernels. Arithmetic's accepted path stays separate.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Signed32,
    Signed64,
    Binary32,
    Binary64,
}
impl ValueType {
    pub fn width(self) -> u8 {
        match self {
            Self::Signed32 | Self::Binary32 => 32,
            Self::Signed64 | Self::Binary64 => 64,
        }
    }
    fn format(self) -> Option<Format> {
        match self {
            Self::Binary32 => Some(Format::Binary32),
            Self::Binary64 => Some(Format::Binary64),
            _ => None,
        }
    }
}
fn controls(mxcsr: u32) -> Result<Round, Error> {
    if mxcsr & !0xffff != 0 {
        return Err(Error::ReservedMxcsrBits);
    }
    if mxcsr & 0x1f80 != 0x1f80 {
        return Err(Error::UnmaskedExceptions);
    }
    Ok(match (mxcsr >> 13) & 3 {
        0 => Round::NearestTiesToEven,
        1 => Round::TowardNegative,
        2 => Round::TowardPositive,
        _ => Round::TowardZero,
    })
}
fn valid_bits(width: u8, bits: u64) -> Result<(), Error> {
    if width == 32 && bits >> 32 != 0 {
        Err(Error::InvalidBits)
    } else {
        Ok(())
    }
}

/// Result bits encode only EFLAGS CF/PF/ZF. OF/AF/SF are cleared by the lifter.
pub fn compare_masked(
    format: Format,
    signaling: bool,
    mut a: u64,
    mut b: u64,
    mxcsr: u32,
) -> Result<Outcome, Error> {
    valid_bits(format.width() as u8, a)?;
    valid_bits(format.width() as u8, b)?;
    controls(mxcsr)?;
    if format.nan(a) || format.nan(b) {
        return Ok(Outcome {
            bits: 0x45,
            mxcsr: mxcsr | u32::from(signaling || format.signaling(a) || format.signaling(b)),
        });
    }
    let denormal = format.denormal(a) || format.denormal(b);
    let daz = mxcsr & (1 << 6) != 0;
    if daz {
        if format.denormal(a) {
            a &= format.sign();
        }
        if format.denormal(b) {
            b &= format.sign();
        }
    }
    let both_zero = (a & !format.sign()) == 0 && (b & !format.sign()) == 0;
    let less = if both_zero {
        false
    } else if (a ^ b) & format.sign() != 0 {
        a & format.sign() != 0
    } else if a & format.sign() != 0 {
        a > b
    } else {
        a < b
    };
    Ok(Outcome {
        bits: if a == b || both_zero {
            0x40
        } else if less {
            1
        } else {
            0
        },
        mxcsr: mxcsr | if denormal && !daz { 2 } else { 0 },
    })
}
fn integer_to_float<F: Float>(value: i128, round: Round) -> (u64, Status) {
    let r = F::from_i128_r(value, round);
    (r.value.to_bits() as u64, r.status)
}
fn float_to_integer<F: Float>(bits: u64, width: u8, round: Round) -> (u64, Status) {
    let r = F::from_bits(bits as u128).to_i128_r(usize::from(width), round, &mut false);
    let mask = if width == 64 {
        u64::MAX
    } else {
        u32::MAX as u64
    };
    (
        if r.status.contains(Status::INVALID_OP) {
            1u64 << (width - 1)
        } else {
            r.value as u64 & mask
        },
        r.status,
    )
}
/// Signed32/64↔binary32/64 and binary32↔binary64, under explicit MXCSR.
/// Float-to-integer instructions signal invalid/precision, not denormal.
pub fn convert_masked(
    source: ValueType,
    destination: ValueType,
    bits: u64,
    truncate: bool,
    mxcsr: u32,
) -> Result<Outcome, Error> {
    valid_bits(source.width(), bits)?;
    let round = controls(mxcsr)?;
    let from = source.format();
    let to = destination.format();
    if source == destination
        || (from.is_none() && to.is_none())
        || (truncate && (from.is_none() || to.is_some()))
    {
        return Err(Error::InvalidBits);
    }
    if from.is_none() {
        let value = if source == ValueType::Signed32 {
            i128::from(bits as u32 as i32)
        } else {
            i128::from(bits as i64)
        };
        let (result, status) = match to.ok_or(Error::InvalidBits)? {
            Format::Binary32 => integer_to_float::<Single>(value, round),
            Format::Binary64 => integer_to_float::<Double>(value, round),
        };
        return Ok(Outcome {
            bits: result,
            mxcsr: mxcsr | exception_bits(status),
        });
    }
    let from = from.ok_or(Error::InvalidBits)?;
    let denormal = from.denormal(bits);
    let daz = mxcsr & (1 << 6) != 0;
    let value = if denormal && daz {
        bits & from.sign()
    } else {
        bits
    };
    if to.is_none() {
        let round = if truncate { Round::TowardZero } else { round };
        let (result, status) = match from {
            Format::Binary32 => float_to_integer::<Single>(value, destination.width(), round),
            Format::Binary64 => float_to_integer::<Double>(value, destination.width(), round),
        };
        return Ok(Outcome {
            bits: result,
            mxcsr: mxcsr | exception_bits(status),
        });
    }
    let to = to.ok_or(Error::InvalidBits)?;
    if from.nan(bits) {
        let payload = if from == Format::Binary32 {
            (bits & from.fraction()) << 29
        } else {
            (bits & from.fraction()) >> 29
        };
        let sign = if bits & from.sign() != 0 {
            to.sign()
        } else {
            0
        };
        return Ok(Outcome {
            bits: sign | to.exponent() | to.quiet() | payload,
            mxcsr: mxcsr | u32::from(from.signaling(bits)),
        });
    }
    let (mut result, status, tiny) = if from == Format::Binary32 {
        let r: StatusAnd<Double> = Single::from_bits(value as u128).convert_r(round, &mut false);
        (r.value.to_bits() as u64, r.status, false)
    } else {
        let input = Double::from_bits(value as u128);
        let r: StatusAnd<Single> = input.convert_r(round, &mut false);
        let unbounded: StatusAnd<IeeeFloat<ExtendedSingle>> = input.convert_r(round, &mut false);
        let tiny = unbounded.value.is_finite_non_zero()
            && unbounded.value.abs()
                < extend::<Single, IeeeFloat<ExtendedSingle>>(Single::smallest_normalized());
        let huge = unbounded.value.is_finite()
            && unbounded.value.abs()
                > extend::<Single, IeeeFloat<ExtendedSingle>>(Single::largest());
        let mut status = r.status - Status::OVERFLOW - Status::UNDERFLOW;
        if huge {
            status |= Status::OVERFLOW | Status::INEXACT;
        }
        if tiny && status.contains(Status::INEXACT) {
            status |= Status::UNDERFLOW;
        }
        (r.value.to_bits() as u64, status, tiny)
    };
    let mut flags = exception_bits(status) | if denormal && !daz { 2 } else { 0 };
    if mxcsr & (1 << 15) != 0 && tiny {
        result &= to.sign();
        flags |= 0x30;
    }
    Ok(Outcome {
        bits: result,
        mxcsr: mxcsr | flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comparisons_keep_signed_zero_nan_distinctions_and_controls() {
        assert_eq!(
            compare_masked(Format::Binary64, false, 0, 1 << 63, 0x1f80).unwrap(),
            Outcome {
                bits: 0x40,
                mxcsr: 0x1f80
            }
        );
        assert_eq!(
            compare_masked(Format::Binary32, false, 0x7fc00001, 0, 0x1f80).unwrap(),
            Outcome {
                bits: 0x45,
                mxcsr: 0x1f80
            }
        );
        assert_eq!(
            compare_masked(Format::Binary32, true, 0x7fc00001, 0, 0x1f80).unwrap(),
            Outcome {
                bits: 0x45,
                mxcsr: 0x1f81
            }
        );
        assert_eq!(
            compare_masked(Format::Binary32, false, 0x7f800001, 0, 0x1f80)
                .unwrap()
                .mxcsr,
            0x1f81
        );
        assert_eq!(
            compare_masked(Format::Binary32, false, 1, 0, 0x1fc0)
                .unwrap()
                .bits,
            0x40
        );
        assert_eq!(
            compare_masked(Format::Binary32, false, 1, 0, 0x1f80).unwrap(),
            Outcome {
                bits: 0,
                mxcsr: 0x1f82
            }
        );
    }
    #[test]
    fn conversion_indefinite_negative_zero_rounding_and_daz_are_explicit() {
        use ValueType::*;
        assert_eq!(
            convert_masked(Binary64, Signed32, 0x8000000000000000, false, 0x1f80).unwrap(),
            Outcome {
                bits: 0,
                mxcsr: 0x1f80
            }
        );
        assert_eq!(
            convert_masked(Binary32, Signed32, 0x7f800000, false, 0x1f80).unwrap(),
            Outcome {
                bits: 0x80000000,
                mxcsr: 0x1f81
            }
        );
        assert_eq!(
            convert_masked(Binary32, Signed32, 0x3fc00000, false, 0x1f80).unwrap(),
            Outcome {
                bits: 2,
                mxcsr: 0x1fa0
            }
        );
        assert_eq!(
            convert_masked(Binary32, Signed32, 0x3fc00000, true, 0x1f80)
                .unwrap()
                .bits,
            1
        );
        assert_eq!(
            convert_masked(Binary32, Binary64, 1, false, 0x1fc0).unwrap(),
            Outcome {
                bits: 0,
                mxcsr: 0x1fc0
            }
        );
        assert!(convert_masked(Signed32, Signed64, 0, false, 0x1f80).is_err());
        assert!(convert_masked(Signed32, Binary32, 0, true, 0x1f80).is_err());
    }
}
