//! Explicit caller-supplied returning SYSCALL environment. No host OS calls.
use crate::{interpreter::MachineState, ir::Register, Address, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Write {
    pub address: Address,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Service {
    pub result: Address,
    /// Caller-asserted complete RFLAGS snapshot at this boundary, used for R11.
    /// Missing snapshot stops execution; it is never invented from six flags.
    pub saved_rflags: Option<Address>,
    #[serde(default)]
    pub writes: Vec<Write>,
    #[serde(default)]
    pub clobbers: BTreeMap<Register, Address>,
    #[serde(default)]
    pub preserve_vector_context: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Environment {
    pub services: BTreeMap<Address, Service>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trap {
    Breakpoint,
    UndefinedInstruction,
    PrivilegedInstruction,
    SoftwareInterrupt,
}
impl Trap {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Breakpoint => 0,
            Self::UndefinedInstruction => 1,
            Self::PrivilegedInstruction => 2,
            Self::SoftwareInterrupt => 3,
        }
    }
}
impl MachineState {
    pub(crate) fn syscall(&mut self, next: Address) -> Result<()> {
        let number = *self
            .registers
            .get(&Register::Rax)
            .ok_or_else(|| Error::new("undefined_register", "SYSCALL needs RAX service number"))?;
        let service = self
            .system
            .as_ref()
            .and_then(|e| e.services.get(&number))
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    "unsupported_system_environment",
                    "SYSCALL has no supplied environment; host OS execution is forbidden",
                )
            })?;
        let flags = service.saved_rflags.ok_or_else(|| {
            Error::new(
                "unsupported_system_context",
                "SYSCALL requires an explicit full RFLAGS boundary snapshot",
            )
        })?;
        if service.writes.len() > 64
            || service.writes.iter().map(|w| w.bytes.len()).sum::<usize>() > 65536
        {
            return Err(Error::new(
                "system_limit",
                "system summary write budget exceeded",
            ));
        }
        let mut staged = self.clone();
        for write in &service.writes {
            for (i, &byte) in write.bytes.iter().enumerate() {
                let at =
                    write.address.0.checked_add(i as u64).ok_or_else(|| {
                        Error::new("memory_fault", "system write address overflow")
                    })?;
                staged.store(at, 8, crate::ir::Bits::new(8, u64::from(byte))?)?;
            }
        }
        staged.registers.insert(Register::Rax, service.result);
        staged.registers.insert(Register::Rcx, next);
        staged.registers.insert(Register::R11, flags);
        for (register, value) in service.clobbers {
            staged.registers.insert(register, value);
        }
        if !service.preserve_vector_context {
            staged.context = Default::default();
        }
        for value in staged.flags.values_mut() {
            *value = None;
        }
        *self = staged;
        Ok(())
    }
}
