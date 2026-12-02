//! Bounded 64/128-bit integer lane kernels shared by analysis and C runtime.
//! Unknown input bits stay conservative; there is no host SIMD or floating point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[repr(u32)]
pub enum Operation {
    Add = 0,
    Xor = 1,
    AddAcross = 2,
    AddPairwise = 3,
    Table = 4,
    UnsignedDot = 5,
    UnsignedWidenLowZero = 6,
    UnsignedAddLongAcross = 7,
}
impl TryFrom<u32> for Operation {
    type Error = Error;
    fn try_from(v: u32) -> Result<Self, Error> {
        Ok(match v {
            0 => Self::Add,
            1 => Self::Xor,
            2 => Self::AddAcross,
            3 => Self::AddPairwise,
            4 => Self::Table,
            5 => Self::UnsignedDot,
            6 => Self::UnsignedWidenLowZero,
            7 => Self::UnsignedAddLongAcross,
            _ => return Err(Error::InvalidShape),
        })
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bank {
    pub words: [u64; 2],
    pub defined: [u64; 2],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidShape,
    InvalidBits,
}
impl Bank {
    pub fn zero() -> Self {
        Self {
            words: [0; 2],
            defined: [u64::MAX; 2],
        }
    }
    pub fn validate(self) -> Result<(), Error> {
        if self
            .words
            .iter()
            .zip(self.defined)
            .any(|(&v, k)| v & !k != 0)
        {
            Err(Error::InvalidBits)
        } else {
            Ok(())
        }
    }
    fn lane(self, index: usize, width: u8) -> (u64, u64) {
        let bit = index * width as usize;
        let shift = bit % 64;
        let word = bit / 64;
        let mask = mask(width);
        (
            (self.words[word] >> shift) & mask,
            (self.defined[word] >> shift) & mask,
        )
    }
    fn known(self, index: usize, width: u8) -> Option<u64> {
        let (v, k) = self.lane(index, width);
        (k == mask(width)).then_some(v)
    }
    fn put(&mut self, index: usize, width: u8, value: u64, known: u64) {
        let bit = index * width as usize;
        let shift = bit % 64;
        let word = bit / 64;
        let m = mask(width) << shift;
        self.words[word] = (self.words[word] & !m) | ((value & known & mask(width)) << shift);
        self.defined[word] = (self.defined[word] & !m) | ((known & mask(width)) << shift);
    }
}
fn mask(width: u8) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}
/// `same_first_two` asserts physical source identity. Equal unknown payloads alone
/// do not establish identity. Inputs are snapshotted before producing a result.
/// The returned upper64 bits are defined zero for64-bit operations; reductions
/// define zero above their scalar result. Architectural storage beyond128 bits
/// is outside this kernel and must be handled by its caller.
pub fn evaluate(
    operation: Operation,
    active_bits: u16,
    lane_width: u8,
    sources: &[Bank],
    same_first_two: bool,
) -> Result<Bank, Error> {
    if !matches!(active_bits, 64 | 128) || !matches!(lane_width, 8 | 16 | 32 | 64) {
        return Err(Error::InvalidShape);
    }
    let valid_count = match operation {
        Operation::Add | Operation::Xor | Operation::AddPairwise => sources.len() == 2,
        Operation::AddAcross
        | Operation::UnsignedWidenLowZero
        | Operation::UnsignedAddLongAcross => sources.len() == 1,
        Operation::Table => (2..=5).contains(&sources.len()),
        Operation::UnsignedDot => sources.len() == 3,
    };
    if !valid_count
        || matches!(operation, Operation::AddAcross) && lane_width == 64
        || matches!(operation, Operation::AddPairwise) && active_bits / (lane_width as u16) < 2
        || matches!(operation, Operation::Table) && lane_width != 8
        || matches!(operation, Operation::UnsignedDot) && lane_width != 32
        || matches!(operation, Operation::UnsignedWidenLowZero)
            && (active_bits != 128 || lane_width == 64)
        || matches!(operation, Operation::UnsignedAddLongAcross)
            && (lane_width == 64 || active_bits == 64 && lane_width == 32)
    {
        return Err(Error::InvalidShape);
    }
    for source in sources {
        source.validate()?;
    }
    if same_first_two && (sources.len() < 2 || sources[0] != sources[1]) {
        return Err(Error::InvalidBits);
    }
    let elements = active_bits as usize / lane_width as usize;
    let mut out = Bank::zero();
    match operation {
        Operation::UnsignedWidenLowZero => {
            for lane in 0..64usize / lane_width as usize {
                let (value, known) = sources[0].lane(lane, lane_width);
                let width = lane_width * 2;
                out.put(
                    lane,
                    width,
                    value,
                    known | (mask(width) & !mask(lane_width)),
                );
            }
        }
        Operation::UnsignedAddLongAcross => {
            let mut low = 0u64;
            let mut high = 0u64;
            for lane in 0..elements {
                let (value, known) = sources[0].lane(lane, lane_width);
                low += value;
                high += value | (!known & mask(lane_width));
            }
            let mut different = low ^ high;
            for shift in [1, 2, 4, 8, 16, 32] {
                different |= different >> shift;
            }
            out.put(0, lane_width * 2, low, !different);
        }
        Operation::Xor => {
            for lane in 0..elements {
                if same_first_two {
                    out.put(lane, lane_width, 0, mask(lane_width));
                } else {
                    let (a, ak) = sources[0].lane(lane, lane_width);
                    let (b, bk) = sources[1].lane(lane, lane_width);
                    out.put(lane, lane_width, a ^ b, ak & bk);
                }
            }
        }
        Operation::Add => {
            for lane in 0..elements {
                match (
                    sources[0].known(lane, lane_width),
                    sources[1].known(lane, lane_width),
                ) {
                    (Some(a), Some(b)) => {
                        out.put(lane, lane_width, a.wrapping_add(b), mask(lane_width))
                    }
                    _ => out.put(lane, lane_width, 0, 0),
                }
            }
        }
        Operation::AddAcross => {
            let mut value = Some(0u64);
            for lane in 0..elements {
                value = value
                    .zip(sources[0].known(lane, lane_width))
                    .map(|(a, b)| a.wrapping_add(b));
            }
            out.put(
                0,
                lane_width,
                value.unwrap_or(0),
                if value.is_some() { mask(lane_width) } else { 0 },
            );
        }
        Operation::AddPairwise => {
            for lane in 0..elements {
                let source = lane / (elements / 2);
                let index = (lane % (elements / 2)) * 2;
                match (
                    sources[source].known(index, lane_width),
                    sources[source].known(index + 1, lane_width),
                ) {
                    (Some(a), Some(b)) => {
                        out.put(lane, lane_width, a.wrapping_add(b), mask(lane_width))
                    }
                    _ => out.put(lane, lane_width, 0, 0),
                }
            }
        }
        Operation::Table => {
            let tables = sources.len() - 1;
            for byte in 0..active_bits as usize / 8 {
                if let Some(index) = sources[tables].known(byte, 8) {
                    let (v, k) = if index < tables as u64 * 16 {
                        sources[index as usize / 16].lane(index as usize % 16, 8)
                    } else {
                        (0, 255)
                    };
                    out.put(byte, 8, v, k);
                } else {
                    out.put(byte, 8, 0, 0);
                }
            }
        }
        Operation::UnsignedDot => {
            for lane in 0..elements {
                let mut value = sources[0].known(lane, 32);
                for byte in 0..4 {
                    value = value
                        .zip(
                            sources[1]
                                .known(lane * 4 + byte, 8)
                                .zip(sources[2].known(lane * 4 + byte, 8)),
                        )
                        .map(|(a, (b, c))| a.wrapping_add(b * c));
                }
                out.put(
                    lane,
                    32,
                    value.unwrap_or(0),
                    if value.is_some() { u32::MAX as u64 } else { 0 },
                );
            }
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsigned_widening_and_long_reduction_keep_widths_and_partial_masks() {
        let input = bytes([0, 1, 2, 3, 4, 5, 254, 255, 88, 89, 90, 91, 92, 93, 94, 95]);
        let widened = evaluate(Operation::UnsignedWidenLowZero, 128, 8, &[input], false).unwrap();
        for (index, value) in [0, 1, 2, 3, 4, 5, 254, 255].into_iter().enumerate() {
            assert_eq!(widened.known(index, 16), Some(value));
        }
        let reduced =
            evaluate(Operation::UnsignedAddLongAcross, 128, 16, &[widened], false).unwrap();
        assert_eq!(reduced.known(0, 32), Some(524));
        assert_eq!(reduced.known(1, 64), Some(0));
        let unknown = Bank::default();
        let wide = evaluate(Operation::UnsignedWidenLowZero, 128, 8, &[unknown], false).unwrap();
        assert_eq!(wide.lane(0, 16), (0, 0xff00));
        let sum = evaluate(Operation::UnsignedAddLongAcross, 128, 16, &[wide], false).unwrap();
        assert_eq!(sum.words, [0, 0]);
        assert_eq!(sum.defined[0] & 0xfffff800, 0xfffff800);
        assert!(evaluate(Operation::UnsignedWidenLowZero, 64, 8, &[input], false).is_err());
        assert!(evaluate(Operation::UnsignedAddLongAcross, 64, 32, &[input], false).is_err());
    }
    fn bytes(values: [u8; 16]) -> Bank {
        Bank {
            words: [
                u64::from_le_bytes(values[..8].try_into().unwrap()),
                u64::from_le_bytes(values[8..].try_into().unwrap()),
            ],
            defined: [u64::MAX; 2],
        }
    }
    #[test]
    fn active_width_aliases_and_unknown_bits_are_distinct() {
        let a = Bank {
            words: [0x12, 0],
            defined: [0xff, 0],
        };
        assert_eq!(
            evaluate(Operation::Xor, 128, 8, &[a, a], true).unwrap(),
            Bank::zero()
        );
        let distinct = evaluate(Operation::Xor, 128, 8, &[a, a], false).unwrap();
        assert_eq!(distinct.defined, [0xff, 0]);
        let narrow = evaluate(Operation::Add, 64, 8, &[Bank::zero(), Bank::zero()], false).unwrap();
        assert_eq!(narrow, Bank::zero());
    }
    #[test]
    fn partial_add_is_sound_under_all_small_concretizations() {
        let a = Bank {
            words: [0x54, 0],
            defined: [u64::MAX ^ 3, u64::MAX],
        };
        let b = bytes([1; 16]);
        let out = evaluate(Operation::Add, 128, 8, &[a, b], false).unwrap();
        assert_eq!(out.defined[0] & 255, 0);
        for low in 0..4 {
            let mut actual = a;
            actual.words[0] |= low;
            actual.defined = [u64::MAX; 2];
            let concrete = evaluate(Operation::Add, 128, 8, &[actual, b], false).unwrap();
            for w in 0..2 {
                assert_eq!(concrete.words[w] & out.defined[w], out.words[w]);
            }
        }
    }
    #[test]
    fn table_uses_all_tables_zero_fills_and_retains_partial_bytes() {
        let a = bytes(core::array::from_fn(|i| i as u8));
        let b = bytes(core::array::from_fn(|i| i as u8 + 16));
        let indices = bytes([0, 15, 16, 31, 32, 255, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21]);
        let out = evaluate(Operation::Table, 128, 8, &[a, b, indices], false).unwrap();
        assert_eq!(
            out,
            bytes([0, 15, 16, 31, 0, 0, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21])
        );
        let partial = Bank {
            words: [0; 2],
            defined: [0; 2],
        };
        let unknown = evaluate(Operation::Table, 64, 8, &[a, partial], false).unwrap();
        assert_eq!(unknown.defined, [0, u64::MAX]);
    }
    #[test]
    fn dot_and_reductions_keep_wrapping_width_and_scalar_zero_extension() {
        let a = bytes([255; 16]);
        let b = bytes([255; 16]);
        let acc = Bank {
            words: [u64::MAX; 2],
            defined: [u64::MAX; 2],
        };
        let out = evaluate(Operation::UnsignedDot, 64, 32, &[acc, a, b], false).unwrap();
        let v = 4u32 * 255 * 255 - 1;
        assert_eq!(out.words, [v as u64 | ((v as u64) << 32), 0]);
        let sum = evaluate(Operation::AddAcross, 128, 8, &[a], false).unwrap();
        assert_eq!(sum.words, [240, 0]);
        assert_eq!(sum.defined, [u64::MAX; 2]);
        let pair = evaluate(Operation::AddPairwise, 64, 32, &[out, out], true).unwrap();
        assert_eq!(pair.words, [(2 * v as u64) | ((2 * v as u64) << 32), 0]);
    }
    #[test]
    fn invalid_descriptors_and_false_identity_are_errors() {
        assert_eq!(
            evaluate(Operation::Add, 32, 8, &[Bank::zero(); 2], false),
            Err(Error::InvalidShape)
        );
        assert_eq!(
            evaluate(Operation::Table, 128, 16, &[Bank::zero(); 2], false),
            Err(Error::InvalidShape)
        );
        let other = bytes([1; 16]);
        assert_eq!(
            evaluate(Operation::Xor, 128, 8, &[Bank::zero(), other], true),
            Err(Error::InvalidBits)
        );
        let invalid = Bank {
            words: [1, 0],
            defined: [0, 0],
        };
        assert_eq!(
            evaluate(Operation::AddAcross, 64, 8, &[invalid], false),
            Err(Error::InvalidBits)
        );
    }
}
