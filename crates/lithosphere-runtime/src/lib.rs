mod neon;
mod system;
pub use neon::lithosphere_neon_v1;
pub use system::{lithosphere_syscall_v1, lithosphere_system_bind_v1, SystemCallback};
mod atomic;
pub use atomic::{lithosphere_atomic_v1, lithosphere_fence_v1, AtomicOutcome};
// Versioned C boundary for generated-code FP intrinsics. No host FP is used.
use lithosphere_float::{evaluate_masked, Error, Format, Operation};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatOutcome {
    pub bits: u64,
    pub mxcsr: u32,
    /// 0 success, 1 invalid input, 2 reserved MXCSR, 3 unsupported unmasked mode.
    pub error: u32,
}
fn failed(error: u32) -> FloatOutcome {
    FloatOutcome {
        bits: 0,
        mxcsr: 0,
        error,
    }
}

#[no_mangle]
pub extern "C" fn lithosphere_fp_v1(
    format: u32,
    operation: u32,
    left: u64,
    right: u64,
    mxcsr: u32,
) -> FloatOutcome {
    let format = match format {
        32 => Format::Binary32,
        64 => Format::Binary64,
        _ => return failed(1),
    };
    let operation = match operation {
        0 => Operation::Add,
        1 => Operation::Subtract,
        2 => Operation::Multiply,
        3 => Operation::Divide,
        _ => return failed(1),
    };
    match evaluate_masked(format, operation, left, right, mxcsr) {
        Ok(result) => FloatOutcome {
            bits: result.bits,
            mxcsr: result.mxcsr,
            error: 0,
        },
        Err(Error::InvalidBits) => failed(1),
        Err(Error::ReservedMxcsrBits) => failed(2),
        Err(Error::UnmaskedExceptions) => failed(3),
    }
}

/// Additive comparison/conversion ABI; the arithmetic v1 selectors stay exact.
#[no_mangle]
pub extern "C" fn lithosphere_fp_intrinsic_v1(
    operation: u32,
    source: u32,
    destination: u32,
    left: u64,
    right: u64,
    mxcsr: u32,
) -> FloatOutcome {
    use lithosphere_float::{compare_masked, convert_masked, ValueType};
    let value_type = |kind| match kind {
        1 => Some(ValueType::Signed32),
        2 => Some(ValueType::Signed64),
        3 => Some(ValueType::Binary32),
        4 => Some(ValueType::Binary64),
        _ => None,
    };
    let result = match operation {
        0 | 1 if destination == 0 => {
            let format = match source {
                3 => Format::Binary32,
                4 => Format::Binary64,
                _ => return failed(1),
            };
            compare_masked(format, operation == 1, left, right, mxcsr)
        }
        2 | 3 if right == 0 => {
            let (Some(source), Some(destination)) = (value_type(source), value_type(destination))
            else {
                return failed(1);
            };
            convert_masked(source, destination, left, operation == 3, mxcsr)
        }
        _ => return failed(1),
    };
    match result {
        Ok(r) => FloatOutcome {
            bits: r.bits,
            mxcsr: r.mxcsr,
            error: 0,
        },
        Err(Error::InvalidBits) => failed(1),
        Err(Error::ReservedMxcsrBits) => failed(2),
        Err(Error::UnmaskedExceptions) => failed(3),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn abi_layout_and_selector_errors_are_explicit() {
        assert_eq!(core::mem::size_of::<FloatOutcome>(), 16);
        assert_eq!(core::mem::align_of::<FloatOutcome>(), 8);
        assert_eq!(lithosphere_fp_v1(16, 0, 0, 0, 0x1f80), failed(1));
        assert_eq!(lithosphere_fp_v1(32, 4, 0, 0, 0x1f80), failed(1));
        assert_eq!(lithosphere_fp_v1(32, 0, 1 << 32, 0, 0x1f80), failed(1));
        assert_eq!(lithosphere_fp_v1(64, 0, 0, 0, 0x10000), failed(2));
        assert_eq!(lithosphere_fp_v1(64, 0, 0, 0, 0), failed(3));
        assert_eq!(
            lithosphere_fp_v1(32, 3, 0x0080_0000, 0x3f80_0001, 0x5f80),
            FloatOutcome {
                bits: 0x0080_0000,
                mxcsr: 0x5fb0,
                error: 0
            }
        );
    }
    #[test]
    fn intrinsic_abi_validates_signature_reserved_operands_and_controls() {
        assert_eq!(
            lithosphere_fp_intrinsic_v1(0, 3, 0, 0x7fc00001, 0, 0x1f80),
            FloatOutcome {
                bits: 0x45,
                mxcsr: 0x1f80,
                error: 0
            }
        );
        assert_eq!(
            lithosphere_fp_intrinsic_v1(1, 3, 0, 0x7fc00001, 0, 0x1f80),
            FloatOutcome {
                bits: 0x45,
                mxcsr: 0x1f81,
                error: 0
            }
        );
        assert_eq!(
            lithosphere_fp_intrinsic_v1(3, 3, 1, 0x3fc00000, 0, 0x1f80),
            FloatOutcome {
                bits: 1,
                mxcsr: 0x1fa0,
                error: 0
            }
        );
        for (operation, source, destination, left, right, mxcsr, error) in [
            (4, 3, 0, 0, 0, 0x1f80, 1),
            (0, 1, 0, 0, 0, 0x1f80, 1),
            (0, 3, 4, 0, 0, 0x1f80, 1),
            (2, 1, 2, 0, 0, 0x1f80, 1),
            (2, 3, 1, 0, 1, 0x1f80, 1),
            (3, 1, 3, 0, 0, 0x1f80, 1),
            (0, 3, 0, 1 << 32, 0, 0x1f80, 1),
            (0, 3, 0, 0, 0, 0x10000, 2),
            (2, 3, 1, 0, 0, 0, 3),
        ] {
            assert_eq!(
                lithosphere_fp_intrinsic_v1(operation, source, destination, left, right, mxcsr),
                failed(error)
            );
        }
    }
}
