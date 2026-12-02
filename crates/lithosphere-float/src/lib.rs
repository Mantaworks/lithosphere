//! Deterministic bit-pattern FP kernel. Native-IR/vector integration is a separate gate.
//! No host floating-point operations or process floating-point environment are used.
#![no_std]
#![forbid(unsafe_code)]

use rustc_apfloat::{
    ieee::{Double, IeeeFloat, Semantics, Single},
    Float, FloatConvert, Round, Status, StatusAnd,
};

// Keep the destination precision, extending only its exponent range. All finite
// binary32/64 add/sub/mul/div results fit this range, even from subnormal inputs.
// This models Intel's rounded, unbounded-exponent classification (SDM1 11.5.2
// and Appendix D). The bounded result is calculated separately, never rounded
// again from this value: doing so could introduce double rounding.
struct ExtendedSingle;
impl Semantics for ExtendedSingle {
    const BITS: usize = 39;
    const EXP_BITS: usize = 15;
}
struct ExtendedDouble;
impl Semantics for ExtendedDouble {
    const BITS: usize = 68;
    const EXP_BITS: usize = 15;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Binary32,
    Binary64,
}
impl Format {
    fn width(self) -> u32 {
        match self {
            Self::Binary32 => 32,
            Self::Binary64 => 64,
        }
    }
    fn exponent(self) -> u64 {
        match self {
            Self::Binary32 => 0x7f80_0000,
            Self::Binary64 => 0x7ff0_0000_0000_0000,
        }
    }
    fn fraction(self) -> u64 {
        match self {
            Self::Binary32 => 0x007f_ffff,
            Self::Binary64 => 0x000f_ffff_ffff_ffff,
        }
    }
    fn sign(self) -> u64 {
        1 << (self.width() - 1)
    }
    fn quiet(self) -> u64 {
        match self {
            Self::Binary32 => 0x0040_0000,
            Self::Binary64 => 0x0008_0000_0000_0000,
        }
    }
    fn nan(self, x: u64) -> bool {
        x & self.exponent() == self.exponent() && x & self.fraction() != 0
    }
    fn signaling(self, x: u64) -> bool {
        self.nan(x) && x & self.quiet() == 0
    }
    fn denormal(self, x: u64) -> bool {
        x & self.exponent() == 0 && x & self.fraction() != 0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Add,
    Subtract,
    Multiply,
    Divide,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidBits,
    ReservedMxcsrBits,
    UnmaskedExceptions,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub bits: u64,
    pub mxcsr: u32,
}

fn calculate<F: Float>(op: Operation, a: F, b: F, round: Round) -> StatusAnd<F> {
    match op {
        Operation::Add => a.add_r(b, round),
        Operation::Subtract => a.sub_r(b, round),
        Operation::Multiply => a.mul_r(b, round),
        Operation::Divide => a.div_r(b, round),
    }
}

fn extend<F: Float + FloatConvert<E>, E: Float>(value: F) -> E {
    let mut loses_info = false;
    let result = value.convert(&mut loses_info);
    debug_assert!(!loses_info && result.status == Status::OK);
    result.value
}

fn arithmetic<F: Float + FloatConvert<E>, E: Float>(
    op: Operation,
    a: u64,
    b: u64,
    round: Round,
) -> (u64, Status, bool) {
    let a = F::from_bits(a as u128);
    let b = F::from_bits(b as u128);
    let result = calculate(op, a, b, round);
    let unbounded = calculate::<E>(op, extend(a), extend(b), round).value;
    let tiny = unbounded.is_finite_non_zero()
        && unbounded.abs() < extend::<F, E>(F::smallest_normalized());
    let huge = unbounded.is_finite() && unbounded.abs() > extend::<F, E>(F::largest());
    // APFloat's finite-saturating overflow path omits OVERFLOW, and its default
    // tininess test follows bounded rounding. Derive these SSE flags explicitly.
    let mut status = result.status - Status::OVERFLOW - Status::UNDERFLOW;
    if huge {
        status |= Status::OVERFLOW | Status::INEXACT;
    }
    if tiny && status.contains(Status::INEXACT) {
        status |= Status::UNDERFLOW;
    }
    (result.value.to_bits() as u64, status, tiny)
}
fn exception_bits(status: Status) -> u32 {
    u32::from(status.contains(Status::INVALID_OP))
        | (u32::from(status.contains(Status::DIV_BY_ZERO)) << 2)
        | (u32::from(status.contains(Status::OVERFLOW)) << 3)
        | (u32::from(status.contains(Status::UNDERFLOW)) << 4)
        | (u32::from(status.contains(Status::INEXACT)) << 5)
}

/// SSE/SSE2 masked scalar arithmetic, under the declared DAZ-capable profile.
///
/// The complete native instruction/register/fault contract is not implied by this
/// kernel. Unmasked exception handling remains explicit until separately modeled.
pub fn evaluate_masked(
    format: Format,
    op: Operation,
    a: u64,
    b: u64,
    mxcsr: u32,
) -> Result<Outcome, Error> {
    if format == Format::Binary32 && (a >> 32 != 0 || b >> 32 != 0) {
        return Err(Error::InvalidBits);
    }
    if mxcsr & !0xffff != 0 {
        return Err(Error::ReservedMxcsrBits);
    }
    if mxcsr & 0x1f80 != 0x1f80 {
        return Err(Error::UnmaskedExceptions);
    }
    let round = match (mxcsr >> 13) & 3 {
        0 => Round::NearestTiesToEven,
        1 => Round::TowardNegative,
        2 => Round::TowardPositive,
        _ => Round::TowardZero,
    };
    // Intel SDM1 Table4-8: arithmetic propagates the first NaN, quieting it;
    // any signaling operand raises invalid even if the other NaN is selected.
    if format.nan(a) || format.nan(b) {
        let bits = (if format.nan(a) { a } else { b }) | format.quiet();
        return Ok(Outcome {
            bits,
            mxcsr: mxcsr | u32::from(format.signaling(a) || format.signaling(b)),
        });
    }
    let daz = mxcsr & (1 << 6) != 0;
    let ftz = mxcsr & (1 << 15) != 0;
    let denormal = format.denormal(a) || format.denormal(b);
    let a = if daz && format.denormal(a) {
        a & format.sign()
    } else {
        a
    };
    let b = if daz && format.denormal(b) {
        b & format.sign()
    } else {
        b
    };
    let (mut bits, status, tiny) = match format {
        Format::Binary32 => arithmetic::<Single, IeeeFloat<ExtendedSingle>>(op, a, b, round),
        Format::Binary64 => arithmetic::<Double, IeeeFloat<ExtendedDouble>>(op, a, b, round),
    };
    // SDM1 4.9.2: invalid/divide-by-zero take priority over denormal operands;
    // masked denormal can accompany the lower-priority post-computation flags.
    let preempt_denormal = status.intersects(Status::INVALID_OP | Status::DIV_BY_ZERO);
    let mut flags = exception_bits(status)
        | if denormal && !daz && !preempt_denormal {
            2
        } else {
            0
        };
    if status.contains(Status::INVALID_OP) {
        bits = format.sign() | format.exponent() | format.quiet();
    }
    if ftz && tiny {
        bits &= format.sign();
        flags |= 0x30;
    }
    Ok(Outcome {
        bits,
        mxcsr: mxcsr | flags,
    })
}

mod intrinsic;
pub use intrinsic::{compare_masked, convert_masked, ValueType};

#[cfg(test)]
mod tests {
    use super::*;
    const DEFAULT: u32 = 0x1f80;
    #[test]
    fn halfway_rounding_and_signed_zeros_are_explicit() {
        for (rc, expected) in [
            (0, 0x3f80_0000),
            (1, 0x3f80_0000),
            (2, 0x3f80_0001),
            (3, 0x3f80_0000),
        ] {
            let r = evaluate_masked(
                Format::Binary32,
                Operation::Add,
                0x3f80_0000,
                0x3380_0000,
                DEFAULT | (rc << 13),
            )
            .unwrap();
            assert_eq!(r.bits, expected);
            assert_eq!(r.mxcsr & 63, 32);
        }
        for (rc, expected) in [(0, 0), (1, 0x8000_0000), (2, 0), (3, 0)] {
            assert_eq!(
                evaluate_masked(
                    Format::Binary32,
                    Operation::Add,
                    0,
                    0x8000_0000,
                    DEFAULT | (rc << 13)
                )
                .unwrap()
                .bits,
                expected
            );
        }
        let r = evaluate_masked(
            Format::Binary64,
            Operation::Add,
            0x3ff0_0000_0000_0000,
            0x3ca0_0000_0000_0000,
            DEFAULT | 0x4000,
        )
        .unwrap();
        assert_eq!(r.bits, 0x3ff0_0000_0000_0001);
        assert_eq!(r.mxcsr & 63, 32);
    }
    #[test]
    fn nan_priority_invalid_indefinite_and_sticky_flags() {
        for op in [
            Operation::Add,
            Operation::Subtract,
            Operation::Multiply,
            Operation::Divide,
        ] {
            let r = evaluate_masked(
                Format::Binary32,
                op,
                0xffc0_1234,
                0x7f80_0042,
                DEFAULT | 0x20,
            )
            .unwrap();
            assert_eq!(r.bits, 0xffc0_1234);
            assert_eq!(r.mxcsr & 63, 0x21);
        }
        let r = evaluate_masked(Format::Binary64, Operation::Divide, 0, 0, DEFAULT).unwrap();
        assert_eq!(r.bits, 0xfff8_0000_0000_0000);
        assert_eq!(r.mxcsr & 63, 1);
        let r =
            evaluate_masked(Format::Binary32, Operation::Divide, 0x3f80_0000, 0, DEFAULT).unwrap();
        assert_eq!(r.bits, 0x7f80_0000);
        assert_eq!(r.mxcsr & 63, 4);
    }
    #[test]
    fn denormals_daz_and_ftz_are_target_state() {
        let r = evaluate_masked(
            Format::Binary32,
            Operation::Multiply,
            0x0080_0000,
            0x3f00_0000,
            DEFAULT,
        )
        .unwrap();
        assert_eq!(r.bits, 0x0040_0000);
        assert_eq!(r.mxcsr & 63, 0);
        let r = evaluate_masked(
            Format::Binary32,
            Operation::Multiply,
            0x0080_0000,
            0x3f00_0000,
            DEFAULT | 0x8000,
        )
        .unwrap();
        assert_eq!(r.bits, 0);
        assert_eq!(r.mxcsr & 63, 0x30);
        let r = evaluate_masked(
            Format::Binary64,
            Operation::Multiply,
            1,
            0x7ff0_0000_0000_0000,
            DEFAULT | 0x40,
        )
        .unwrap();
        assert_eq!(r.bits, 0xfff8_0000_0000_0000);
        assert_eq!(r.mxcsr & 63, 1);
        let r = evaluate_masked(Format::Binary32, Operation::Add, 1, 0, DEFAULT).unwrap();
        assert_eq!(r.bits, 1);
        assert_eq!(r.mxcsr & 63, 2);
    }
    #[test]
    fn sse_status_boundaries_from_native_counterexamples() {
        for (format, smallest, one_plus_ulp, maximum, two, infinity) in [
            (
                Format::Binary32,
                0x0080_0000,
                0x3f80_0001,
                0x7f7f_ffff,
                0x4000_0000,
                0x7f80_0000,
            ),
            (
                Format::Binary64,
                0x0010_0000_0000_0000,
                0x3ff0_0000_0000_0001,
                0x7fef_ffff_ffff_ffff,
                0x4000_0000_0000_0000,
                0x7ff0_0000_0000_0000,
            ),
        ] {
            // A denormal divided by zero raises ZE, suppressing the lower DE.
            let r = evaluate_masked(format, Operation::Divide, 1, 0, DEFAULT).unwrap();
            assert_eq!((r.bits, r.mxcsr & 63), (infinity, 4));
            // Overflow remains set when directed rounding saturates to finite.
            for (rc, expected) in [(0, infinity), (1, maximum), (2, infinity), (3, maximum)] {
                let r = evaluate_masked(
                    format,
                    Operation::Multiply,
                    maximum,
                    two,
                    DEFAULT | (rc << 13),
                )
                .unwrap();
                assert_eq!((r.bits, r.mxcsr & 63), (expected, 0x28));
            }
            // Rounded at destination precision with an unbounded exponent this
            // is tiny; bounded upward rounding reaches the smallest normal.
            let r = evaluate_masked(
                format,
                Operation::Divide,
                smallest,
                one_plus_ulp,
                DEFAULT | 0x4000,
            )
            .unwrap();
            assert_eq!((r.bits, r.mxcsr & 63), (smallest, 0x30));
            let r = evaluate_masked(
                format,
                Operation::Divide,
                smallest,
                one_plus_ulp,
                DEFAULT | 0xc000,
            )
            .unwrap();
            assert_eq!((r.bits, r.mxcsr & 63), (0, 0x30));
        }
    }
    #[test]
    fn invalid_control_and_width_do_not_silently_use_host_defaults() {
        assert_eq!(
            evaluate_masked(Format::Binary32, Operation::Add, 1 << 32, 0, DEFAULT),
            Err(Error::InvalidBits)
        );
        assert_eq!(
            evaluate_masked(Format::Binary64, Operation::Add, 0, 0, DEFAULT | 0x10000),
            Err(Error::ReservedMxcsrBits)
        );
        assert_eq!(
            evaluate_masked(Format::Binary64, Operation::Add, 0, 0, 0),
            Err(Error::UnmaskedExceptions)
        );
    }
}
