//! Conservative interval bounds over partially known signed/unsigned lanes.
// Every concrete completion lies inside the interval. Only a common binary
// prefix of all possible saturated results is marked known; aliases retain x-x.
fn bounds(bits: u64, known: u64, width: u8, signed: bool) -> (i64, i64) {
    let mask = (1u64 << width) - 1;
    let sign = 1u64 << (width - 1);
    let value = bits & known & mask;
    let unknown = !known & mask;
    if signed {
        let minimum = value | (unknown & sign);
        let maximum = value | (unknown & !sign);
        let convert = |v: u64| {
            if v & sign != 0 {
                v as i64 - (1i64 << width)
            } else {
                v as i64
            }
        };
        (convert(minimum), convert(maximum))
    } else {
        (value as i64, (value | unknown) as i64)
    }
}
pub(super) fn lane(
    left: (u64, u64),
    right: (u64, u64),
    width: u8,
    signed: bool,
    subtract: bool,
    same: bool,
) -> (u64, u64) {
    let mask = (1u64 << width) - 1;
    if same && subtract {
        return (0, mask);
    }
    let (amin, amax) = bounds(left.0, left.1, width, signed);
    let (bmin, bmax) = bounds(right.0, right.1, width, signed);
    let (minimum, maximum) = if subtract {
        (amin - bmax, amax - bmin)
    } else {
        (amin + bmin, amax + bmax)
    };
    let (lo, hi) = if signed {
        (-(1i64 << (width - 1)), (1i64 << (width - 1)) - 1)
    } else {
        (0, mask as i64)
    };
    let a = minimum.clamp(lo, hi) as u64 & mask;
    let b = maximum.clamp(lo, hi) as u64 & mask;
    let mut difference = a ^ b;
    let mut unknown = 0u64;
    while difference != 0 {
        unknown = (unknown << 1) | 1;
        difference >>= 1;
    }
    let known = mask & !unknown;
    (a & known, known)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn values(width: u8, ternary: usize) -> (u64, u64, Vec<u64>) {
        let mut digits = ternary;
        let (mut bits, mut known) = (0, 0);
        for bit in 0..width {
            let digit = digits % 3;
            digits /= 3;
            if digit != 0 {
                known |= 1 << bit;
                if digit == 2 {
                    bits |= 1 << bit;
                }
            }
        }
        (
            bits,
            known,
            (0..1u64 << width)
                .filter(|v| (v ^ bits) & known == 0)
                .collect(),
        )
    }
    fn concrete(x: u64, y: u64, width: u8, signed: bool, subtract: bool) -> u64 {
        let mask = (1u64 << width) - 1;
        let sign = 1u64 << (width - 1);
        let convert = |v: u64| {
            if signed && v >= sign {
                v as i64 - (1i64 << width)
            } else {
                v as i64
            }
        };
        let value = if subtract {
            convert(x) - convert(y)
        } else {
            convert(x) + convert(y)
        };
        let (minimum, maximum) = if signed {
            (-(sign as i64), sign as i64 - 1)
        } else {
            (0, mask as i64)
        };
        value.max(minimum).min(maximum) as u64 & mask
    }
    #[test]
    fn all_small_partial_bounds_are_sound_against_every_concrete_completion() {
        for width in 1..=4 {
            for a in 0..3usize.pow(u32::from(width)) {
                for b in 0..3usize.pow(u32::from(width)) {
                    let (ab, ak, av) = values(width, a);
                    let (bb, bk, bv) = values(width, b);
                    for signed in [false, true] {
                        for subtract in [false, true] {
                            let (bits, known) =
                                lane((ab, ak), (bb, bk), width, signed, subtract, false);
                            for &x in &av {
                                for &y in &bv {
                                    assert_eq!(
                                        (concrete(x, y, width, signed, subtract) ^ bits) & known,
                                        0,
                                        "{width}/{a}/{b}/{signed}/{subtract}"
                                    );
                                }
                            }
                            if a == b {
                                let (bits, known) =
                                    lane((ab, ak), (bb, bk), width, signed, subtract, true);
                                for &x in &av {
                                    assert_eq!(
                                        (concrete(x, x, width, signed, subtract) ^ bits) & known,
                                        0
                                    );
                                }
                            }
                            assert_eq!(bits & !known, 0);
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn every_byte_operand_pair_and_word_boundaries_match_independent_scalar_clamps() {
        for signed in [false, true] {
            for subtract in [false, true] {
                for x in 0..=255 {
                    for y in 0..=255 {
                        assert_eq!(
                            lane((x, 255), (y, 255), 8, signed, subtract, false),
                            (concrete(x, y, 8, signed, subtract), 255)
                        );
                    }
                }
                for x in [
                    0, 1, 127, 128, 255, 256, 32766, 32767, 32768, 32769, 65534, 65535,
                ] {
                    for y in [
                        0, 1, 127, 128, 255, 256, 32766, 32767, 32768, 32769, 65534, 65535,
                    ] {
                        assert_eq!(
                            lane((x, 65535), (y, 65535), 16, signed, subtract, false),
                            (concrete(x, y, 16, signed, subtract), 65535)
                        );
                    }
                }
            }
        }
    }
}
