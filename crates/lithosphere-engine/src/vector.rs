//! Partially defined physical vector storage. ISA/SSA integration is separate.
//! XMM/YMM/ZMM aliases share an index; writes specify preserved and zeroed ranges.
use crate::{ir, Address, Error, Result};
use serde::{Deserialize, Serialize};
use std::ops::Range;
mod packed;
mod saturation;
mod shift;
pub use packed::{validate_packed, validate_packed_operation, PackedOperation};
pub use shift::{validate_shift, ShiftOperation};

pub const STORAGE_BITS: u16 = 512;

/// Physical storage identity, independent of instruction encoding availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Register(u8);
impl Register {
    pub fn new(index: u8) -> Result<Self> {
        if index < 32 {
            Ok(Self(index))
        } else {
            Err(Error::new(
                "invalid_vector_register",
                "vector index must be 0..31",
            ))
        }
    }
    pub fn index(self) -> u8 {
        self.0
    }
}
impl TryFrom<u8> for Register {
    type Error = Error;
    fn try_from(index: u8) -> Result<Self> {
        Self::new(index)
    }
}
impl From<Register> for u8 {
    fn from(register: Register) -> Self {
        register.0
    }
}

/// Unknown bits have canonical zero payloads, never an invented known value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(try_from = "RawStorage")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Storage {
    words: [Address; 8],
    defined: [Address; 8],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct RawStorage {
    words: [Address; 8],
    defined: [Address; 8],
}
impl TryFrom<RawStorage> for Storage {
    type Error = Error;
    fn try_from(raw: RawStorage) -> Result<Self> {
        if raw
            .words
            .iter()
            .zip(raw.defined)
            .any(|(word, known)| word.0 & !known.0 != 0)
        {
            return Err(Error::new(
                "invalid_vector_storage",
                "unknown bits must have zero payloads",
            ));
        }
        Ok(Self {
            words: raw.words,
            defined: raw.defined,
        })
    }
}

pub fn validate_range(range: &Range<u16>) -> Result<()> {
    if range.start <= range.end && range.end <= STORAGE_BITS {
        Ok(())
    } else {
        Err(Error::new(
            "invalid_vector_slice",
            "vector range is outside 0..512",
        ))
    }
}

pub fn validate_slice(offset: u16, width: u8) -> Result<()> {
    ir::width_valid(width)?;
    let end = offset
        .checked_add(u16::from(width))
        .ok_or_else(|| Error::new("invalid_vector_slice", "vector range overflows"))?;
    validate_range(&(offset..end))
}
pub fn validate_copy(destination: u16, source: u16, width: u16) -> Result<()> {
    let source_end = source
        .checked_add(width)
        .ok_or_else(|| Error::new("invalid_vector_slice", "copy range overflows"))?;
    let destination_end = destination
        .checked_add(width)
        .ok_or_else(|| Error::new("invalid_vector_slice", "copy range overflows"))?;
    validate_range(&(source..source_end))?;
    validate_range(&(destination..destination_end))
}

/// Visits nonempty pieces within individual 64-bit words, in increasing order.
fn pieces(range: Range<u16>, mut visit: impl FnMut(usize, u8, u8, u16)) {
    let mut position = range.start;
    while position < range.end {
        let offset = (position % 64) as u8;
        let width = (64 - u16::from(offset)).min(range.end - position) as u8;
        visit(
            usize::from(position / 64),
            offset,
            width,
            position - range.start,
        );
        position += u16::from(width);
    }
}

impl Storage {
    pub(crate) fn bank128(&self) -> lithosphere_lanes::Bank {
        lithosphere_lanes::Bank {
            words: [self.words[0].0, self.words[1].0],
            defined: [self.defined[0].0, self.defined[1].0],
        }
    }
    pub(crate) fn replace128(&mut self, bank: lithosphere_lanes::Bank) -> Result<()> {
        bank.validate()
            .map_err(|_| Error::new("invalid_vector_storage", "invalid lane result"))?;
        for i in 0..2 {
            self.words[i] = Address(bank.words[i]);
            self.defined[i] = Address(bank.defined[i]);
        }
        Ok(())
    }
    /// Copy definedness with the payload. The caller snapshots aliased sources.
    pub fn copy_from(
        &mut self,
        destination: u16,
        source: &Self,
        offset: u16,
        width: u16,
    ) -> Result<()> {
        validate_copy(destination, offset, width)?;
        for bit in 0..width {
            let from = offset + bit;
            let to = destination + bit;
            let source_mask = 1u64 << (from % 64);
            let destination_mask = 1u64 << (to % 64);
            let source_word = usize::from(from / 64);
            let destination_word = usize::from(to / 64);
            self.words[destination_word].0 = (self.words[destination_word].0 & !destination_mask)
                | if source.words[source_word].0 & source_mask != 0 {
                    destination_mask
                } else {
                    0
                };
            self.defined[destination_word].0 = (self.defined[destination_word].0
                & !destination_mask)
                | if source.defined[source_word].0 & source_mask != 0 {
                    destination_mask
                } else {
                    0
                };
        }
        Ok(())
    }
    pub fn from_words(words: [u64; 8]) -> Self {
        Self {
            words: words.map(Address),
            defined: [Address(u64::MAX); 8],
        }
    }

    /// Read only demanded bits; unknown surrounding storage does not taint them.
    pub fn read(&self, offset: u16, width: u8) -> Result<ir::Bits> {
        ir::width_valid(width)?;
        let range = offset
            ..offset
                .checked_add(u16::from(width))
                .ok_or_else(|| Error::new("invalid_vector_slice", "vector range overflows"))?;
        validate_range(&range)?;
        let mut value = 0;
        let mut known = true;
        pieces(range, |word, bit, width, output_bit| {
            let mask = ir::mask(width);
            known &= (self.defined[word].0 >> bit) & mask == mask;
            value |= ((self.words[word].0 >> bit) & mask) << output_bit;
        });
        if !known {
            return Err(Error::new(
                "undefined_vector",
                "demanded vector bits are undefined",
            ));
        }
        ir::Bits::new(width, value)
    }

    /// Replace a scalar slice and preserve every other bit's value/definedness.
    pub fn write(&mut self, offset: u16, value: ir::Bits) -> Result<()> {
        ir::width_valid(value.width)?;
        if value.value.0 & !ir::mask(value.width) != 0 {
            return Err(Error::new(
                "invalid_vector_slice",
                "scalar payload exceeds its width",
            ));
        }
        let range = offset
            ..offset
                .checked_add(u16::from(value.width))
                .ok_or_else(|| Error::new("invalid_vector_slice", "vector range overflows"))?;
        validate_range(&range)?;
        pieces(range, |word, bit, width, input_bit| {
            let mask = ir::mask(width) << bit;
            let bits = ((value.value.0 >> input_bit) & ir::mask(width)) << bit;
            self.words[word].0 = (self.words[word].0 & !mask) | bits;
            self.defined[word].0 |= mask;
        });
        Ok(())
    }

    /// Establish architecturally zeroed bits without changing unrelated aliases.
    pub fn zero(&mut self, range: Range<u16>) -> Result<()> {
        self.clear(range, true)
    }

    /// Forget undefined outputs without manufacturing concrete zero results.
    pub fn undefine(&mut self, range: Range<u16>) -> Result<()> {
        self.clear(range, false)
    }

    fn clear(&mut self, range: Range<u16>, defined: bool) -> Result<()> {
        validate_range(&range)?;
        pieces(range, |word, bit, width, _| {
            let mask = ir::mask(width) << bit;
            self.words[word].0 &= !mask;
            self.defined[word].0 = (self.defined[word].0 & !mask) | if defined { mask } else { 0 };
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copies_preserve_unknowns_clear_old_known_bits_and_snapshot_overlaps() {
        let mut source = Storage::default();
        source
            .write(11, ir::Bits::new(64, 0xdead_beef_1234_5678).unwrap())
            .unwrap();
        source.zero(100..119).unwrap();
        for offset in [0, 1, 31, 61, 63, 64, 127, 255] {
            for destination in [0, 1, 33, 63, 64, 129, 256] {
                for width in [0, 1, 32, 64, 128, 200, 256] {
                    if offset + width > 512 || destination + width > 512 {
                        continue;
                    }
                    let mut actual = Storage::from_words([u64::MAX; 8]);
                    let before = actual.clone();
                    actual
                        .copy_from(destination, &source, offset, width)
                        .unwrap();
                    for bit in 0..512 {
                        let expected = if (destination..destination + width).contains(&bit) {
                            source.read(offset + bit - destination, 1)
                        } else {
                            before.read(bit, 1)
                        };
                        let got = actual.read(bit, 1);
                        assert_eq!(
                            got.as_ref()
                                .map(|bits| bits.value.0)
                                .map_err(|error| error.code),
                            expected
                                .as_ref()
                                .map(|bits| bits.value.0)
                                .map_err(|error| error.code)
                        );
                    }
                }
            }
        }
        let mut actual = source.clone();
        actual.copy_from(32, &source, 0, 128).unwrap();
        for bit in 0..128 {
            assert_eq!(actual.read(32 + bit, 1).ok(), source.read(bit, 1).ok());
        }
        let before = actual.clone();
        assert!(actual.copy_from(510, &source, 0, 4).is_err());
        assert_eq!(actual, before);
    }

    #[test]
    fn low_scalar_bits_do_not_require_untouched_upper_bits() {
        let mut storage = Storage::default();
        assert_eq!(storage.read(0, 32).unwrap_err().code, "undefined_vector");
        storage
            .write(0, ir::Bits::new(32, 0xdead_beef).unwrap())
            .unwrap();
        assert_eq!(storage.read(0, 32).unwrap().value.0, 0xdead_beef);
        assert!(storage.read(0, 64).is_err());
        storage.zero(32..128).unwrap();
        assert_eq!(storage.read(0, 64).unwrap().value.0, 0xdead_beef);
        assert_eq!(storage.read(64, 64).unwrap().value.0, 0);
        assert!(storage.read(128, 64).is_err());
        storage.zero(128..512).unwrap();
        for bit in (128..512).step_by(64) {
            assert_eq!(storage.read(bit, 64).unwrap().value.0, 0);
        }
    }

    #[test]
    fn every_scalar_slice_matches_independent_per_bit_storage() {
        let initial = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0xa55a_a55a_a55a_a55a,
            u64::MAX,
            0,
            0x1111_2222_3333_4444,
            0x8000_0000_0000_0001,
            0xdead_beef_1234_5678,
        ];
        for offset in 0..512 {
            for width in 1..=64u8 {
                if offset + u16::from(width) > 512 {
                    break;
                }
                let mut storage = Storage::from_words(initial);
                let value =
                    ir::Bits::new(width, 0xca35_b47f_5698_fed1 ^ u64::from(offset)).unwrap();
                storage.write(offset, value).unwrap();
                assert_eq!(storage.read(offset, width).unwrap(), value);
                for bit in 0..512u16 {
                    let expected = if (offset..offset + u16::from(width)).contains(&bit) {
                        (value.value.0 >> (bit - offset)) & 1
                    } else {
                        (initial[usize::from(bit / 64)] >> (bit % 64)) & 1
                    };
                    assert_eq!(storage.read(bit, 1).unwrap().value.0, expected);
                }
                storage.undefine(offset..offset + u16::from(width)).unwrap();
                assert!(storage.read(offset, width).is_err());
                for bit in 0..512u16 {
                    assert_eq!(
                        storage.read(bit, 1).is_ok(),
                        !(offset..offset + u16::from(width)).contains(&bit)
                    );
                }
            }
        }
    }

    #[test]
    fn cross_word_zero_and_unknown_masks_remain_distinct() {
        let mut storage = Storage::from_words([u64::MAX; 8]);
        storage.zero(61..67).unwrap();
        assert_eq!(storage.read(60, 8).unwrap().value.0, 0x81);
        storage.undefine(63..65).unwrap();
        assert_eq!(storage.read(61, 2).unwrap().value.0, 0);
        assert!(storage.read(63, 1).is_err());
        assert!(storage.read(64, 1).is_err());
        assert_eq!(storage.read(65, 2).unwrap().value.0, 0);
        storage.write(63, ir::Bits::new(2, 3).unwrap()).unwrap();
        assert_eq!(storage.read(60, 8).unwrap().value.0, 0x99);
    }

    #[test]
    fn rejected_ranges_do_not_partially_mutate_storage() {
        let mut storage = Storage::from_words([u64::MAX; 8]);
        let before = storage.clone();
        assert!(storage.write(500, ir::Bits::new(64, 0).unwrap()).is_err());
        assert!(storage
            .write(u16::MAX, ir::Bits::new(1, 0).unwrap())
            .is_err());
        assert!(storage.zero(500..513).is_err());
        let reversed = Range {
            start: 200,
            end: 100,
        };
        assert!(storage.undefine(reversed).is_err());
        assert!(storage
            .write(
                0,
                ir::Bits {
                    width: 1,
                    value: Address(2)
                }
            )
            .is_err());
        assert_eq!(storage, before);
    }

    #[test]
    fn serialization_validates_identity_and_unknown_payloads() {
        for index in 0..32u8 {
            let register = Register::new(index).unwrap();
            assert_eq!(
                serde_json::from_str::<Register>(&serde_json::to_string(&register).unwrap())
                    .unwrap(),
                register
            );
        }
        assert!(serde_json::from_str::<Register>("32").is_err());
        let mut storage = Storage::default();
        storage
            .write(61, ir::Bits::new(64, u64::MAX).unwrap())
            .unwrap();
        let json = serde_json::to_value(&storage).unwrap();
        assert_eq!(
            serde_json::from_value::<Storage>(json.clone()).unwrap(),
            storage
        );
        let mut bad = json.clone();
        bad["words"][7] = serde_json::to_value(Address(1)).unwrap();
        assert!(serde_json::from_value::<Storage>(bad).is_err());
        let mut bad = json;
        bad["invented"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<Storage>(bad).is_err());
    }
}
