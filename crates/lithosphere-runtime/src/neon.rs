//! Versioned integer-lane C boundary. No host SIMD/FP or target service execution.
use lithosphere_lanes::{Bank, Error, Operation};
/// # Safety
/// Source arrays contain `source_count*2` readable u64 words. Both output arrays
/// contain two writable u64 words and must not overlap each other. Outputs may
/// overlap inputs: all inputs are snapshotted before any successful commit.
#[no_mangle]
pub unsafe extern "C" fn lithosphere_neon_v1(
    operation: u32,
    vector_bits: u32,
    lane_width: u32,
    source_count: u32,
    same_first_two: u32,
    words: *const u64,
    defined: *const u64,
    out_words: *mut u64,
    out_defined: *mut u64,
) -> u32 {
    let Ok(operation) = Operation::try_from(operation) else {
        return 1;
    };
    if vector_bits > u16::MAX as u32
        || lane_width > u8::MAX as u32
        || source_count > 5
        || same_first_two > 1
        || words.is_null()
        || defined.is_null()
        || out_words.is_null()
        || out_defined.is_null()
    {
        return 1;
    }
    let mut sources = [Bank::default(); 5];
    for (i, bank) in sources.iter_mut().take(source_count as usize).enumerate() {
        for w in 0..2 {
            bank.words[w] = unsafe { words.add(i * 2 + w).read_unaligned() };
            bank.defined[w] = unsafe { defined.add(i * 2 + w).read_unaligned() };
        }
    }
    match lithosphere_lanes::evaluate(
        operation,
        vector_bits as u16,
        lane_width as u8,
        &sources[..source_count as usize],
        same_first_two != 0,
    ) {
        Ok(output) => {
            for w in 0..2 {
                unsafe {
                    out_words.add(w).write_unaligned(output.words[w]);
                    out_defined.add(w).write_unaligned(output.defined[w]);
                }
            }
            0
        }
        Err(Error::InvalidShape) => 1,
        Err(Error::InvalidBits) => 2,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_snapshot_alias_and_error_commit_contract() {
        let mut words = [u64::MAX, 0, 1, 0];
        let known = [u64::MAX; 4];
        let mut out_known = [0; 2];
        let old = words;
        assert_eq!(
            unsafe {
                lithosphere_neon_v1(
                    0,
                    128,
                    64,
                    2,
                    0,
                    words.as_ptr(),
                    known.as_ptr(),
                    words.as_mut_ptr(),
                    out_known.as_mut_ptr(),
                )
            },
            0
        );
        assert_eq!(&words[..2], &[0, 0]);
        assert_eq!(out_known, [u64::MAX; 2]);
        assert_eq!(&words[2..], &old[2..]);
        let invalid = [1, 0, 0, 0];
        let unknown = [0; 4];
        let mut out = [99, 88];
        let before = out;
        assert_eq!(
            unsafe {
                lithosphere_neon_v1(
                    0,
                    128,
                    64,
                    2,
                    0,
                    invalid.as_ptr(),
                    unknown.as_ptr(),
                    out.as_mut_ptr(),
                    out_known.as_mut_ptr(),
                )
            },
            2
        );
        assert_eq!(out, before);
        assert_eq!(
            unsafe {
                lithosphere_neon_v1(
                    99,
                    128,
                    64,
                    2,
                    0,
                    invalid.as_ptr(),
                    known.as_ptr(),
                    out.as_mut_ptr(),
                    out_known.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(out, before);
    }
}
