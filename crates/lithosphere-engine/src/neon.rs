//! A64 integer lane effects. Snapshot every source before updating destination.
use crate::{context::State, vector::Register, Error, Result};
pub use lithosphere_lanes::Operation;
pub fn validate(
    operation: Operation,
    vector_bits: u16,
    lane_width: u8,
    sources: usize,
) -> Result<()> {
    if sources > 5 {
        return Err(Error::new("invalid_neon", "at most five vector sources"));
    }
    lithosphere_lanes::evaluate(
        operation,
        vector_bits,
        lane_width,
        &vec![Default::default(); sources],
        false,
    )
    .map(|_| ())
    .map_err(|_| Error::new("invalid_neon", "invalid integer vector operation shape"))
}
impl State {
    pub fn neon(
        &mut self,
        operation: Operation,
        vector_bits: u16,
        lane_width: u8,
        destination: Register,
        sources: &[Register],
    ) -> Result<()> {
        validate(operation, vector_bits, lane_width, sources.len())?;
        let inputs: Vec<_> = sources
            .iter()
            .map(|r| self.vectors.get(r).cloned().unwrap_or_default().bank128())
            .collect();
        let same = sources.len() >= 2 && sources[0] == sources[1];
        let output = lithosphere_lanes::evaluate(operation, vector_bits, lane_width, &inputs, same)
            .map_err(|e| Error::new("invalid_neon", format!("{e:?}")))?;
        let mut result = self.vectors.get(&destination).cloned().unwrap_or_default();
        result.replace128(output)?;
        self.vectors.insert(destination, result);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ir::Bits, vector::Storage};
    #[test]
    fn aliased_destination_snapshots_sources_and_preserves_opaque_upper_storage() {
        let a = Register::new(0).unwrap();
        let b = Register::new(1).unwrap();
        let mut left = Storage::default();
        left.write(0, Bits::new(64, u64::MAX).unwrap()).unwrap();
        left.write(64, Bits::new(64, 99).unwrap()).unwrap();
        left.write(128, Bits::new(64, 0x1234).unwrap()).unwrap();
        let mut right = Storage::default();
        right.write(0, Bits::new(64, 1).unwrap()).unwrap();
        let mut state = State::default();
        state.vectors.insert(a, left);
        state.vectors.insert(b, right);
        state.neon(Operation::Add, 64, 64, a, &[a, b]).unwrap();
        assert_eq!(state.read_vector(a, 0, 64).unwrap().value.0, 0);
        assert_eq!(state.read_vector(a, 64, 64).unwrap().value.0, 0);
        assert_eq!(state.read_vector(a, 128, 64).unwrap().value.0, 0x1234);
        assert!(state.read_vector(a, 192, 64).is_err());
        assert_eq!(state.read_vector(b, 0, 64).unwrap().value.0, 1);
    }
    #[test]
    fn self_xor_defines_unknown_bits_but_equal_unknown_distinct_sources_do_not() {
        let a = Register::new(3).unwrap();
        let b = Register::new(4).unwrap();
        let d = Register::new(5).unwrap();
        let mut state = State::default();
        state.neon(Operation::Xor, 128, 8, d, &[a, b]).unwrap();
        assert!(state.read_vector(d, 0, 64).is_err());
        state.neon(Operation::Xor, 128, 8, d, &[a, a]).unwrap();
        assert_eq!(state.read_vector(d, 0, 64).unwrap().value.0, 0);
        assert_eq!(state.read_vector(d, 64, 64).unwrap().value.0, 0);
    }
}
