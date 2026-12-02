//! Indivisible memory RMW effects. The private executor has one owned state;
//! concurrent exported users share the versioned, serialized atomic runtime.
use crate::{ir::Bits, Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Exchange,
    Add,
    CompareExchange,
}
impl Operation {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Exchange => 0,
            Self::Add => 1,
            Self::CompareExchange => 2,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fence {
    Load,
    Store,
    Full,
}
impl Fence {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Load => 0,
            Self::Store => 1,
            Self::Full => 2,
        }
    }
}
pub(crate) fn validate(width: u8) -> Result<()> {
    if matches!(width, 8 | 16 | 32 | 64) {
        Ok(())
    } else {
        Err(Error::new("invalid_ir", "atomic width must be8,16,32,64"))
    }
}
impl crate::interpreter::MachineState {
    pub(crate) fn atomic(
        &mut self,
        operation: Operation,
        address: u64,
        operand: Bits,
        expected: Bits,
    ) -> Result<Bits> {
        let positions = self.memory_positions(address, operand.width, true)?;
        let mut old = 0;
        for (i, (r, o)) in positions.iter().enumerate() {
            old |= u64::from(self.memory[*r].bytes[*o]) << (8 * i);
        }
        let old = Bits::new(operand.width, old)?;
        let next = next(operation, old, operand, expected)?;
        for (i, (r, o)) in positions.iter().enumerate() {
            self.memory[*r].bytes[*o] = (next.value.0 >> (8 * i)) as u8;
        }
        Ok(old)
    }
}
pub(crate) fn next(operation: Operation, old: Bits, operand: Bits, expected: Bits) -> Result<Bits> {
    validate(old.width)?;
    if operand.width != old.width || expected.width != old.width {
        return Err(Error::new("invalid_ir", "atomic operand widths differ"));
    }
    Bits::new(
        old.width,
        match operation {
            Operation::Exchange => operand.value.0,
            Operation::Add => old.value.0.wrapping_add(operand.value.0),
            Operation::CompareExchange => {
                if old == expected {
                    operand.value.0
                } else {
                    old.value.0
                }
            }
        },
    )
}
