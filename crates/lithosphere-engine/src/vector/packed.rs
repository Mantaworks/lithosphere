//! Legacy packed integer effects over partially known physical storage.
use super::Storage;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackedOperation {
    ShuffleDwords { control: u8 },
    ShuffleBytes,
    SumAbsoluteByteDifferences,
    PackSignedWordsToUnsignedBytes,
    And,
    Or,
    Xor,
    AndNot,
    Add,
    Subtract,
    SignedSaturatingAdd,
    UnsignedSaturatingAdd,
    SignedSaturatingSubtract,
    UnsignedSaturatingSubtract,
}
impl PackedOperation {
    pub(crate) fn saturation(self) -> Option<(bool, bool)> {
        match self {
            Self::SignedSaturatingAdd => Some((true, false)),
            Self::UnsignedSaturatingAdd => Some((false, false)),
            Self::SignedSaturatingSubtract => Some((true, true)),
            Self::UnsignedSaturatingSubtract => Some((false, true)),
            _ => None,
        }
    }

    pub(crate) fn rearranges(self) -> bool {
        matches!(
            self,
            Self::ShuffleDwords { .. }
                | Self::SumAbsoluteByteDifferences
                | Self::PackSignedWordsToUnsignedBytes
        )
    }
    pub(crate) fn helper(self, memory: bool) -> &'static str {
        if self == Self::ShuffleBytes {
            return if memory {
                "litho_context_byte_shuffle_memory"
            } else {
                "litho_context_byte_shuffle"
            };
        }
        match (self.rearranges(), self.saturation().is_some(), memory) {
            (true, _, false) => "litho_context_rearrange",
            (true, _, true) => "litho_context_rearrange_memory",
            (_, true, false) => "litho_context_saturating",
            (_, true, true) => "litho_context_saturating_memory",
            (_, _, false) => "litho_context_packed",
            (_, _, true) => "litho_context_packed_memory",
        }
    }
    pub(crate) fn code(self) -> u16 {
        match self {
            Self::ShuffleDwords { control } => 256 + u16::from(control),
            Self::ShuffleBytes => 12,
            Self::SumAbsoluteByteDifferences => 10,
            Self::PackSignedWordsToUnsignedBytes => 11,
            Self::And => 0,
            Self::Or => 1,
            Self::Xor => 2,
            Self::AndNot => 3,
            Self::Add => 4,
            Self::Subtract => 5,
            Self::SignedSaturatingAdd => 6,
            Self::UnsignedSaturatingAdd => 7,
            Self::SignedSaturatingSubtract => 8,
            Self::UnsignedSaturatingSubtract => 9,
        }
    }
}
pub fn validate_packed(lane_width: u8) -> Result<()> {
    if matches!(lane_width, 8 | 16 | 32 | 64) {
        Ok(())
    } else {
        Err(Error::new(
            "invalid_vector_operation",
            "packed lane width must be 8,16,32 or64",
        ))
    }
}
pub fn validate_packed_operation(operation: PackedOperation, lane_width: u8) -> Result<()> {
    validate_packed(lane_width)?;
    if matches!(operation, PackedOperation::ShuffleDwords { .. }) && lane_width != 32
        || operation == PackedOperation::SumAbsoluteByteDifferences && lane_width != 8
    {
        return Err(Error::new(
            "invalid_vector_operation",
            "dword shuffle needs32-bit lanes; byte SAD needs8-bit inputs",
        ));
    }
    if operation == PackedOperation::ShuffleBytes && lane_width != 8 {
        return Err(Error::new(
            "invalid_vector_operation",
            "byte shuffle needs8-bit lanes",
        ));
    }
    if operation == PackedOperation::PackSignedWordsToUnsignedBytes && lane_width != 16 {
        return Err(Error::new(
            "invalid_vector_operation",
            "PACKUSWB requires16-bit inputs",
        ));
    }
    if operation.saturation().is_some() && !matches!(lane_width, 8 | 16) {
        Err(Error::new(
            "invalid_vector_operation",
            "legacy saturation requires8/16-bit lanes",
        ))
    } else {
        Ok(())
    }
}
fn possibilities(storage: &Storage, bit: u16) -> u8 {
    let mask = 1u64 << (bit % 64);
    let word = usize::from(bit / 64);
    if storage.defined[word].0 & mask == 0 {
        3
    } else if storage.words[word].0 & mask == 0 {
        1
    } else {
        2
    }
}
/// Independent per-bit concretization with a carry possibility set. Correlations
/// unavailable in physical masks may reduce precision, never invent a known bit.
fn lane(
    left: &Storage,
    right: &Storage,
    operation: PackedOperation,
    base: u16,
    width: u8,
    same: bool,
) -> (u64, u64) {
    let mut bits = 0;
    let mut known = 0;
    let mut carries = if operation == PackedOperation::Subtract {
        2u8
    } else {
        1
    };
    for bit in 0..width {
        let aa = possibilities(left, base + u16::from(bit));
        let bb = possibilities(right, base + u16::from(bit));
        let mut results = 0u8;
        let mut next = 0u8;
        for a in 0..2u8 {
            for b in 0..2u8 {
                if aa & (1 << a) == 0 || bb & (1 << b) == 0 || (same && a != b) {
                    continue;
                }
                if matches!(operation, PackedOperation::Add | PackedOperation::Subtract) {
                    for carry in 0..2u8 {
                        if carries & (1 << carry) != 0 {
                            let sum =
                                a + if operation == PackedOperation::Subtract {
                                    1 - b
                                } else {
                                    b
                                } + carry;
                            results |= 1 << (sum & 1);
                            next |= 1 << (sum >> 1);
                        }
                    }
                } else {
                    let result = match operation {
                        PackedOperation::And => a & b,
                        PackedOperation::Or => a | b,
                        PackedOperation::Xor => a ^ b,
                        PackedOperation::AndNot => (1 - a) & b,
                        _ => unreachable!(),
                    };
                    results |= 1 << result;
                }
            }
        }
        if results == 1 || results == 2 {
            known |= 1u64 << bit;
            if results == 2 {
                bits |= 1u64 << bit;
            }
        }
        carries = next;
    }
    (bits, known)
}
impl Storage {
    pub(crate) fn packed128(
        &self,
        source: &Self,
        operation: PackedOperation,
        lane_width: u8,
        same: bool,
    ) -> Result<Self> {
        validate_packed_operation(operation, lane_width)?;
        let mut result = self.clone();
        if operation == PackedOperation::ShuffleBytes {
            result.words[0].0 = 0;
            result.words[1].0 = 0;
            result.defined[0].0 = 0;
            result.defined[1].0 = 0;
            for byte in 0..16 {
                let control = (source.words[byte / 8].0 >> ((byte % 8) * 8)) & 255;
                let known = (source.defined[byte / 8].0 >> ((byte % 8) * 8)) & 255;
                let mut output: Option<(u64, u64)> = None;
                let mut merge = |value: u64, mask: u64| {
                    output = Some(match output {
                        None => (value & mask, mask),
                        Some((previous, k)) => {
                            let k = k & mask & !(previous ^ value);
                            (previous & k, k)
                        }
                    });
                };
                if known & 128 == 0 || control & 128 != 0 {
                    merge(0, 255);
                }
                if known & 128 == 0 || control & 128 == 0 {
                    for index in 0..16 {
                        if (index as u64 ^ control) & known & 15 == 0 {
                            merge(
                                (self.words[index / 8].0 >> ((index % 8) * 8)) & 255,
                                (self.defined[index / 8].0 >> ((index % 8) * 8)) & 255,
                            );
                        }
                    }
                }
                let (value, mask) = output.unwrap();
                result.words[byte / 8].0 |= value << ((byte % 8) * 8);
                result.defined[byte / 8].0 |= mask << ((byte % 8) * 8);
            }
            return Ok(result);
        }
        if let PackedOperation::ShuffleDwords { control } = operation {
            for destination in 0..4u16 {
                let lane = u16::from((control >> (2 * destination)) & 3);
                result.copy_from(destination * 32, source, lane * 32, 32)?;
            }
            return Ok(result);
        }
        if operation == PackedOperation::PackSignedWordsToUnsignedBytes {
            result.words[0].0 = 0;
            result.words[1].0 = 0;
            result.defined[0].0 = 0;
            result.defined[1].0 = 0;
            for (half, input) in [self, source].into_iter().enumerate() {
                for lane in 0..8 {
                    let at = (lane % 4) * 16;
                    let bits = (input.words[lane / 4].0 >> at) & 65535;
                    let known = (input.defined[lane / 4].0 >> at) & 65535;
                    let maximum = bits | (!known & 65535);
                    let low = if known & 32768 == 0 {
                        bits as i32 - 32768
                    } else if bits & 32768 != 0 {
                        bits as i32 - 65536
                    } else {
                        bits as i32
                    };
                    let high = if known & 32768 == 0 {
                        (bits | (!known & 32767)) as i32
                    } else if bits & 32768 != 0 {
                        maximum as i32 - 65536
                    } else {
                        maximum as i32
                    };
                    let low = low.clamp(0, 255) as u64;
                    let high = high.clamp(0, 255) as u64;
                    let mut different = low ^ high;
                    for shift in [1, 2, 4] {
                        different |= different >> shift;
                    }
                    let mask = !different & 255;
                    result.words[half].0 |= (low & mask) << (lane * 8);
                    result.defined[half].0 |= mask << (lane * 8);
                }
            }
            return Ok(result);
        }
        if operation == PackedOperation::SumAbsoluteByteDifferences {
            for half in 0..2 {
                let mut low = 0u64;
                let mut high = 0u64;
                if !same {
                    for byte in 0..8 {
                        let shift = byte * 8;
                        let a = (self.words[half].0 >> shift) & 255;
                        let b = (source.words[half].0 >> shift) & 255;
                        let amax = a | (!(self.defined[half].0 >> shift) & 255);
                        let bmax = b | (!(source.defined[half].0 >> shift) & 255);
                        low += a.saturating_sub(bmax).max(b.saturating_sub(amax));
                        high += amax.abs_diff(b).max(bmax.abs_diff(a));
                    }
                }
                let mut differing = low ^ high;
                for shift in [1, 2, 4, 8, 16, 32] {
                    differing |= differing >> shift;
                }
                let known = !differing;
                result.words[half].0 = low & known;
                result.defined[half].0 = known;
            }
            return Ok(result);
        }
        result.words[0].0 = 0;
        result.words[1].0 = 0;
        result.defined[0].0 = 0;
        result.defined[1].0 = 0;
        for base in (0..128u16).step_by(usize::from(lane_width)) {
            let (bits, known) = if let Some((signed, subtract)) = operation.saturation() {
                let word = usize::from(base / 64);
                let offset = base % 64;
                super::saturation::lane(
                    (self.words[word].0 >> offset, self.defined[word].0 >> offset),
                    (
                        source.words[word].0 >> offset,
                        source.defined[word].0 >> offset,
                    ),
                    lane_width,
                    signed,
                    subtract,
                    same,
                )
            } else {
                lane(self, source, operation, base, lane_width, same)
            };
            let word = usize::from(base / 64);
            let shift = base % 64;
            result.words[word].0 |= bits << shift;
            result.defined[word].0 |= known << shift;
        }
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ir, Address};
    #[test]
    fn byte_shuffle_masks_selectors_zeroes_high_bits_and_preserves_alias_snapshots() {
        let mut table = Storage::default();
        for byte in 0..16u16 {
            table
                .write(byte * 8, ir::Bits::new(8, 0x30 + byte as u64).unwrap())
                .unwrap();
        }
        table
            .write(256, ir::Bits::new(64, 0x123456789abcdef0).unwrap())
            .unwrap();
        for selector in 0..=255 {
            let mut index = Storage::default();
            for byte in 0..16 {
                index
                    .write(byte * 8, ir::Bits::new(8, selector).unwrap())
                    .unwrap();
            }
            let result = table
                .packed128(&index, PackedOperation::ShuffleBytes, 8, false)
                .unwrap();
            let expected = if selector & 128 != 0 {
                0
            } else {
                0x30 + (selector & 15)
            };
            for byte in 0..16 {
                assert_eq!(result.read(byte * 8, 8).unwrap().value.0, expected);
            }
            assert_eq!(result.read(256, 64).unwrap().value.0, 0x123456789abcdef0);
        }
        let aliased = table
            .packed128(&table, PackedOperation::ShuffleBytes, 8, true)
            .unwrap();
        for byte in 0..16 {
            assert_eq!(
                aliased.read(byte * 8, 8).unwrap().value.0,
                0x30 + byte as u64
            );
        }
        let mut reverse = table.clone();
        for byte in 0..16 {
            reverse
                .write(byte * 8, ir::Bits::new(8, 15 - byte as u64).unwrap())
                .unwrap();
        }
        let aliased = reverse
            .packed128(&reverse, PackedOperation::ShuffleBytes, 8, true)
            .unwrap();
        for byte in 0..16 {
            assert_eq!(aliased.read(byte * 8, 8).unwrap().value.0, byte as u64);
        }
        let mut index = Storage::default();
        for byte in 0..16 {
            index
                .write(byte * 8 + 7, ir::Bits::new(1, 0).unwrap())
                .unwrap();
        }
        let result = table
            .packed128(&index, PackedOperation::ShuffleBytes, 8, false)
            .unwrap();
        assert_eq!(result.read(4, 4).unwrap().value.0, 3);
        assert!(result.read(0, 8).is_err());
    }
    #[test]
    fn signed_word_pack_saturates_the_complete_input_domain_and_keeps_upper_storage() {
        let mut zero = Storage::default();
        zero.write(0, ir::Bits::new(64, 0).unwrap()).unwrap();
        zero.write(64, ir::Bits::new(64, 0).unwrap()).unwrap();
        for value in 0..=65535u64 {
            let mut input = zero.clone();
            input.write(0, ir::Bits::new(16, value).unwrap()).unwrap();
            input
                .write(384, ir::Bits::new(64, 0x123456789abcdef0).unwrap())
                .unwrap();
            let packed = input
                .packed128(
                    &zero,
                    PackedOperation::PackSignedWordsToUnsignedBytes,
                    16,
                    false,
                )
                .unwrap();
            let signed = if value < 32768 {
                value as i32
            } else {
                value as i32 - 65536
            };
            assert_eq!(
                packed.read(0, 64).unwrap().value.0,
                signed.clamp(0, 255) as u64
            );
            assert_eq!(packed.read(64, 64).unwrap().value.0, 0);
            assert_eq!(packed.read(384, 64).unwrap().value.0, 0x123456789abcdef0);
        }
        let unknown = Storage::default();
        let packed = unknown
            .packed128(
                &zero,
                PackedOperation::PackSignedWordsToUnsignedBytes,
                16,
                false,
            )
            .unwrap();
        assert!(packed.read(0, 8).is_err());
        assert_eq!(packed.read(64, 64).unwrap().value.0, 0);
    }
    #[test]
    fn dword_shuffle_snapshots_every_selector_and_preserves_unknown_and_upper_bits() {
        let mut source = Storage::default();
        for (lane, value) in [0x12345678, 0x89abcdef, 0x31415926, 0xfedcba98]
            .into_iter()
            .enumerate()
        {
            source
                .write(lane as u16 * 32, ir::Bits::new(32, value).unwrap())
                .unwrap();
        }
        source
            .write(256, ir::Bits::new(64, 0x777788889999aaaa).unwrap())
            .unwrap();
        for control in 0..=255 {
            let result = source
                .packed128(
                    &source,
                    PackedOperation::ShuffleDwords { control },
                    32,
                    true,
                )
                .unwrap();
            for lane in 0..4u16 {
                assert_eq!(
                    result.read(lane * 32, 32).unwrap(),
                    source
                        .read(u16::from((control >> (2 * lane)) & 3) * 32, 32)
                        .unwrap()
                );
            }
            assert_eq!(result.read(256, 64).unwrap().value.0, 0x777788889999aaaa);
        }
        let unknown = Storage::default();
        let result = source
            .packed128(
                &unknown,
                PackedOperation::ShuffleDwords { control: 0 },
                32,
                false,
            )
            .unwrap();
        assert!(result.read(0, 64).is_err());
        assert_eq!(result.read(256, 64).unwrap().value.0, 0x777788889999aaaa);
    }
    #[test]
    fn byte_sad_has_exact_half_reductions_and_sound_partial_intervals() {
        let operation = PackedOperation::SumAbsoluteByteDifferences;
        let mut a = Storage::default();
        let mut b = Storage::default();
        a.write(0, ir::Bits::new(64, u64::MAX).unwrap()).unwrap();
        a.write(64, ir::Bits::new(64, 0x0102030405060708).unwrap())
            .unwrap();
        a.write(128, ir::Bits::new(64, 0xfedcba9876543210).unwrap())
            .unwrap();
        b.write(0, ir::Bits::new(64, 0).unwrap()).unwrap();
        b.write(64, ir::Bits::new(64, 0).unwrap()).unwrap();
        let result = a.packed128(&b, operation, 8, false).unwrap();
        assert_eq!(result.read(0, 64).unwrap().value.0, 2040);
        assert_eq!(result.read(64, 64).unwrap().value.0, 36);
        assert_eq!(result.read(128, 64).unwrap().value.0, 0xfedcba9876543210);
        let unknown = Storage::default();
        assert_eq!(
            unknown
                .packed128(&unknown, operation, 8, true)
                .unwrap()
                .read(0, 64)
                .unwrap()
                .value
                .0,
            0
        );
        let result = unknown.packed128(&unknown, operation, 8, false).unwrap();
        assert!(result.read(0, 64).is_err());
        assert_eq!(result.read(11, 32).unwrap().value.0, 0);
        for x in 0..81 {
            for y in 0..81 {
                let a = partial(4, x);
                let b = partial(4, y);
                let result = a.packed128(&b, operation, 8, false).unwrap();
                for aa in completions(&a, 4) {
                    for bb in completions(&b, 4) {
                        // Other bytes remain unknown: choose zero for this concretization.
                        let actual = aa.abs_diff(bb);
                        assert_eq!((actual ^ result.words[0].0) & result.defined[0].0, 0);
                    }
                }
            }
        }
    }
    fn partial(width: u8, mut ternary: usize) -> Storage {
        let mut s = Storage::default();
        for bit in 0..width {
            let digit = ternary % 3;
            ternary /= 3;
            if digit != 0 {
                s.write(
                    u16::from(bit),
                    ir::Bits::new(1, (digit - 1) as u64).unwrap(),
                )
                .unwrap();
            }
        }
        s
    }
    fn completions(s: &Storage, width: u8) -> Vec<u64> {
        (0..1u64 << width)
            .filter(|v| (v ^ s.words[0].0) & s.defined[0].0 == 0)
            .collect()
    }
    #[test]
    fn all_small_partial_lanes_are_sound_against_independent_concrete_enumeration() {
        for width in 1..=4u8 {
            for a in 0..3usize.pow(u32::from(width)) {
                for b in 0..3usize.pow(u32::from(width)) {
                    let left = partial(width, a);
                    let right = partial(width, b);
                    for operation in [
                        PackedOperation::And,
                        PackedOperation::Or,
                        PackedOperation::Xor,
                        PackedOperation::AndNot,
                        PackedOperation::Add,
                        PackedOperation::Subtract,
                    ] {
                        let (bits, known) = lane(&left, &right, operation, 0, width, false);
                        for x in completions(&left, width) {
                            for y in completions(&right, width) {
                                let concrete = match operation {
                                    PackedOperation::And => x & y,
                                    PackedOperation::Or => x | y,
                                    PackedOperation::Xor => x ^ y,
                                    PackedOperation::AndNot => (!x) & y,
                                    PackedOperation::Add => x.wrapping_add(y),
                                    PackedOperation::Subtract => x.wrapping_sub(y),
                                    _ => unreachable!(),
                                } & ir::mask(width);
                                assert_eq!(
                                    (concrete ^ bits) & known,
                                    0,
                                    "{operation:?} width{width} a{a} b{b}"
                                );
                            }
                        }
                        assert_eq!(bits & !known, 0);
                    }
                }
            }
        }
    }
    #[test]
    fn self_identity_is_explicit_and_unknown_zero_payload_is_not_a_value() {
        let unknown = Storage::default();
        for operation in [
            PackedOperation::Xor,
            PackedOperation::AndNot,
            PackedOperation::Subtract,
        ] {
            assert_eq!(
                lane(&unknown, &unknown, operation, 0, 64, true),
                (0, u64::MAX)
            );
            assert_eq!(lane(&unknown, &unknown, operation, 0, 64, false), (0, 0));
        }
        assert_eq!(
            lane(&unknown, &unknown, PackedOperation::Add, 0, 64, true),
            (0, 1)
        );
        let zeros = Storage::from_words([0; 8]);
        let ones = Storage::from_words([u64::MAX; 8]);
        assert_eq!(
            lane(&unknown, &zeros, PackedOperation::And, 0, 64, false),
            (0, u64::MAX)
        );
        assert_eq!(
            lane(&unknown, &ones, PackedOperation::Or, 0, 64, false),
            (u64::MAX, u64::MAX)
        );
        assert_eq!(
            lane(&zeros, &ones, PackedOperation::AndNot, 0, 64, false),
            (u64::MAX, u64::MAX)
        );
    }
    #[test]
    fn packed_lanes_wrap_independently_and_preserve_upper_storage() {
        for width in [8, 16, 32, 64] {
            let left = Storage::from_words([u64::MAX; 8]);
            let mut right = Storage::default();
            for base in (0..128).step_by(usize::from(width)) {
                right.write(base, ir::Bits::new(width, 1).unwrap()).unwrap();
            }
            let output = left
                .packed128(&right, PackedOperation::Add, width, false)
                .unwrap();
            assert_eq!(output.words[0], Address(0));
            assert_eq!(output.words[1], Address(0));
            assert_eq!(output.words[2..], left.words[2..]);
            assert_eq!(output.defined, left.defined);
            let output = right
                .packed128(&left, PackedOperation::Subtract, width, false)
                .unwrap();
            for base in (0..128).step_by(usize::from(width)) {
                assert_eq!(output.read(base, width).unwrap().value.0, 2);
            }
        }
        assert!(validate_packed(7).is_err());
        assert!(validate_packed(128).is_err());
    }
}
