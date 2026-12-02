//! Concrete, resumable execution over native machine IR. No target/host execution.
//!
//! The code image is immutable. Memory and all environment effects are explicit;
//! a stub asserts exactly its listed effects and preservation of other state.
use crate::{
    architecture::Architecture,
    interpreter::{self, MachineState, Memory, Step},
    ir::{self, Expr, LiftedInstruction, Operation, Register, RegisterSlice},
    program::ExternalSummary,
    system::Write,
    Address, Error, Location, Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Instant};

pub const VERSION: &str = "lithosphere-concrete-ir-v1";
const TRACE_LIMIT: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Limits {
    pub instructions: usize,
    pub time_ms: u64,
    pub memory_bytes: usize,
    pub call_depth: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            instructions: 100_000,
            time_ms: 1000,
            memory_bytes: 65536,
            call_depth: 64,
        }
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        if !(1..=1_000_000).contains(&self.instructions)
            || !(1..=10000).contains(&self.time_ms)
            || !(1..=1024 * 1024).contains(&self.memory_bytes)
            || !(1..=256).contains(&self.call_depth)
        {
            return Err(Error::new(
                "emulation_limit",
                "instructions1..1000000, time1..10000ms, memory1..1048576 bytes, depth1..256",
            ));
        }
        Ok(())
    }
}

/// Fixed environment summary, not recovered target behavior or a host function.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Stub {
    pub target: Address,
    pub name: String,
    #[serde(default)]
    pub registers: BTreeMap<Register, Address>,
    #[serde(default)]
    pub writes: Vec<Write>,
}
impl Stub {
    pub(crate) fn instruction(
        &self,
        architecture: Architecture,
        space: &str,
    ) -> Result<LiftedInstruction> {
        let count = self
            .writes
            .iter()
            .try_fold(0usize, |n, w| n.checked_add(w.bytes.len()));
        if self.name.is_empty()
            || self.name.len() > 128
            || self.name.contains('\0')
            || self.writes.len() > 16
            || count.is_none_or(|n| n > 192)
            || self
                .registers
                .keys()
                .any(|r| !architecture.registers().contains(r))
            || self.registers.contains_key(&if architecture.is_x86() {
                Register::Rsp
            } else {
                Register::X30
            })
        {
            return Err(Error::new("emulation_stub", "bounded named stub needs matching registers, at most16/192-byte writes and must preserve its return mechanism"));
        }
        let mut operations: Vec<_> = self
            .registers
            .iter()
            .map(|(register, value)| Operation::WriteRegister {
                slice: RegisterSlice::full(*register),
                value: Expr::constant(64, value.0),
            })
            .collect();
        for write in &self.writes {
            for (offset, byte) in write.bytes.iter().enumerate() {
                let at = write
                    .address
                    .0
                    .checked_add(offset as u64)
                    .ok_or_else(|| Error::new("emulation_stub", "stub write overflows"))?;
                operations.push(Operation::Store {
                    address: Expr::constant(64, at),
                    value: Expr::constant(8, u64::from(*byte)),
                    width: 8,
                });
            }
        }
        let profile = if architecture.is_x86() {
            crate::abi::Profile::SysvX86_64
        } else {
            crate::abi::Profile::Aapcs64
        };
        Ok(ExternalSummary {
            target: Location {
                space: space.into(),
                address: self.target,
            },
            name: self.name.clone(),
            operations,
        }
        .input_for_profile(profile)?
        .instructions
        .remove(0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Stop {
    Ready,
    Paused,
    Returned,
    InstructionBudget,
    TimeBudget,
    Cancelled,
    CallDepth,
    UnknownCall { target: Address },
    EscapedCode { target: Address },
    Fault { code: String, message: String },
}
impl Stop {
    fn runnable(&self) -> bool {
        matches!(self, Self::Ready | Self::Paused)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Trace {
    pub instruction: Location,
    pub step: usize,
    pub flow: Step,
    pub environment_stub: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Snapshot {
    pub version: String,
    pub plan_sha256: String,
    pub at: Location,
    pub state: MachineState,
    pub steps: usize,
    pub elapsed_us: u64,
    pub return_stack: Vec<Address>,
    pub stop: Stop,
    pub trace: Vec<Trace>,
    pub omitted_trace: usize,
}
struct Code {
    instruction: LiftedInstruction,
    stub: Option<String>,
}
pub struct Session {
    code: BTreeMap<u64, Code>,
    initial: MachineState,
    entry: Location,
    limits: Limits,
    stubs: Vec<Stub>,
    current: Snapshot,
}
fn bytes(state: &MachineState) -> usize {
    state.memory.iter().map(|m| m.bytes.len()).sum()
}

impl Session {
    pub fn new(
        instructions: Vec<LiftedInstruction>,
        entry: Location,
        initial: MachineState,
        limits: Limits,
        stubs: Vec<Stub>,
    ) -> Result<Self> {
        limits.validate()?;
        if instructions.is_empty()
            || instructions.len() > 4096
            || stubs.len() > 16
            || entry.space.is_empty()
            || entry.space.len() > 256
        {
            return Err(Error::new(
                "emulation_code",
                "execution needs1..4096 instructions, one code space and at most16 stubs",
            ));
        }
        let architecture = instructions[0].architecture;
        let mut code = BTreeMap::new();
        let mut extents = vec![];
        for instruction in instructions {
            if instruction.architecture != architecture
                || instruction.location.space != entry.space
                || instruction.bytes.is_empty()
                || instruction.bytes.len() > 30
                || !instruction.bytes.len().is_multiple_of(2)
                || !instruction.bytes.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Error::new(
                    "emulation_code",
                    "mixed architecture/space or invalid original instruction bytes",
                ));
            }
            let at = instruction.location.address.0;
            let end = at
                .checked_add((instruction.bytes.len() / 2) as u64)
                .filter(|&end| interpreter::canonical(at) && interpreter::canonical(end - 1))
                .ok_or_else(|| Error::new("emulation_code", "invalid code extent"))?;
            extents.push((at, end));
            if code
                .insert(
                    at,
                    Code {
                        instruction,
                        stub: None,
                    },
                )
                .is_some()
            {
                return Err(Error::new("emulation_code", "duplicate code location"));
            }
        }
        extents.sort_unstable();
        if extents.windows(2).any(|p| p[0].1 > p[1].0) || !code.contains_key(&entry.address.0) {
            return Err(Error::new(
                "emulation_code",
                "overlapping code or entry outside instruction boundaries",
            ));
        }
        for stub in &stubs {
            if !interpreter::canonical(stub.target.0)
                || extents
                    .iter()
                    .any(|&(a, b)| (a..b).contains(&stub.target.0))
                || code
                    .insert(
                        stub.target.0,
                        Code {
                            instruction: stub.instruction(architecture, &entry.space)?,
                            stub: Some(stub.name.clone()),
                        },
                    )
                    .is_some()
            {
                return Err(Error::new(
                    "emulation_stub",
                    "duplicate stub or target overlaps original code",
                ));
            }
        }
        let snapshot = Snapshot {
            version: VERSION.into(),
            plan_sha256: String::new(),
            at: entry.clone(),
            state: initial.clone(),
            steps: 0,
            elapsed_us: 0,
            return_stack: vec![],
            stop: Stop::Ready,
            trace: vec![],
            omitted_trace: 0,
        };
        let mut session = Self {
            code,
            initial,
            entry,
            limits,
            stubs,
            current: snapshot,
        };
        session.validate_state(&session.initial)?;
        session.current.plan_sha256 = session.fingerprint()?;
        Ok(session)
    }
    fn validate_state(&self, state: &MachineState) -> Result<()> {
        state.validate()?;
        let architecture = self.code[&self.entry.address.0].instruction.architecture;
        if bytes(state) > self.limits.memory_bytes
            || state
                .registers
                .keys()
                .any(|r| !architecture.registers().contains(r))
        {
            return Err(Error::new(
                "emulation_memory",
                "memory allocation limit or mismatched register bank",
            ));
        }
        if let Some(system) = &state.system {
            if system.services.len() > 32
                || system.services.values().any(|s| {
                    s.writes.len() > 64
                        || s.writes.iter().map(|w| w.bytes.len()).sum::<usize>() > 65536
                        || s.clobbers
                            .keys()
                            .any(|r| !architecture.registers().contains(r))
                })
            {
                return Err(Error::new(
                    "emulation_environment",
                    "bounded explicit syscall summaries required",
                ));
            }
        }
        // Immutable code cannot be silently overwritten through a private data map.
        for memory in &state.memory {
            for code in self.code.values().filter(|c| c.stub.is_none()) {
                let instruction = &code.instruction;
                for (offset, hex) in instruction.bytes.as_bytes().chunks_exact(2).enumerate() {
                    let at = instruction.location.address.0 + offset as u64;
                    if let Some(index) = at
                        .checked_sub(memory.start.0)
                        .filter(|&n| n < memory.bytes.len() as u64)
                    {
                        let expected = u8::from_str_radix(
                            std::str::from_utf8(hex)
                                .map_err(|e| Error::new("emulation_code", e.to_string()))?,
                            16,
                        )
                        .map_err(|e| Error::new("emulation_code", e.to_string()))?;
                        if memory.writable || memory.bytes[index as usize] != expected {
                            return Err(Error::new("emulation_code_memory", "code bytes require matching read-only data views; self-modifying execution is unsupported"));
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn fingerprint(&self) -> Result<String> {
        let code: Vec<_> = self.code.values().map(|c| &c.instruction).collect();
        let encoded = serde_json::to_vec(&(
            VERSION,
            &self.entry,
            &code,
            &self.initial,
            &self.limits,
            &self.stubs,
        ))
        .map_err(|e| Error::new("emulation_identity", e.to_string()))?;
        Ok(format!("{:x}", Sha256::digest(encoded)))
    }
    pub fn snapshot(&self) -> Snapshot {
        self.current.clone()
    }
    pub fn restore(&mut self, snapshot: Snapshot) -> Result<()> {
        if snapshot.version != VERSION
            || snapshot.plan_sha256 != self.current.plan_sha256
            || snapshot.at.space != self.entry.space
            || snapshot.steps > self.limits.instructions
            || snapshot.elapsed_us > self.limits.time_ms * 1000 + 1_000_000
            || snapshot.return_stack.len() > self.limits.call_depth
            || snapshot.trace.len() > TRACE_LIMIT
        {
            return Err(Error::new(
                "emulation_snapshot",
                "snapshot version, dependencies or limits differ",
            ));
        }
        self.validate_state(&snapshot.state)?;
        self.current = snapshot;
        Ok(())
    }
    /// Explicit zero allocation before execution. Updating inputs changes identity.
    pub fn allocate(&mut self, start: Address, length: usize, writable: bool) -> Result<()> {
        if self.current.steps != 0
            || !self.current.stop.runnable()
            || length == 0
            || bytes(&self.current.state)
                .checked_add(length)
                .is_none_or(|n| n > self.limits.memory_bytes)
        {
            return Err(Error::new(
                "emulation_allocation",
                "allocation requires unexecuted state and remaining explicit memory budget",
            ));
        }
        let mut state = self.current.state.clone();
        state.memory.push(Memory {
            start,
            bytes: vec![0; length],
            writable,
        });
        self.validate_state(&state)?;
        self.initial = state.clone();
        self.current.state = state;
        self.current.plan_sha256 = self.fingerprint()?;
        Ok(())
    }
    /// Execute at most `count` additional IR instructions. Paused state can resume;
    /// terminal faults/budgets cannot silently reset their cumulative allowance.
    pub fn run(&mut self, count: usize, cancelled: &dyn Fn() -> bool) -> Result<Snapshot> {
        if count == 0 || count > 1_000_000 {
            return Err(Error::new("emulation_limit", "run count must be1..1000000"));
        }
        if !self.current.stop.runnable() {
            return Ok(self.snapshot());
        }
        let start = Instant::now();
        let previous_us = self.current.elapsed_us;
        for _ in 0..count {
            let elapsed = previous_us
                .saturating_add(start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
            if cancelled() {
                self.current.stop = Stop::Cancelled;
                break;
            }
            if elapsed >= self.limits.time_ms * 1000 {
                self.current.stop = Stop::TimeBudget;
                break;
            }
            if self.current.steps >= self.limits.instructions {
                self.current.stop = Stop::InstructionBudget;
                break;
            }
            let Some(code) = self.code.get(&self.current.at.address.0) else {
                self.current.stop = Stop::EscapedCode {
                    target: self.current.at.address,
                };
                break;
            };
            // Reject depth overflow before retiring the call and changing its stack.
            if matches!(code.instruction.control, Some(ir::Control::Call { .. }))
                && self.current.return_stack.len() >= self.limits.call_depth
            {
                self.current.stop = Stop::CallDepth;
                break;
            }
            let flow = match interpreter::step(&code.instruction, &mut self.current.state) {
                Ok(flow) => flow,
                Err(error) => {
                    self.current.stop = Stop::Fault {
                        code: error.code.into(),
                        message: error.message,
                    };
                    break;
                }
            };
            self.current.steps += 1;
            if self.current.trace.len() == TRACE_LIMIT {
                self.current.trace.remove(0);
                self.current.omitted_trace += 1;
            }
            self.current.trace.push(Trace {
                instruction: self.current.at.clone(),
                step: self.current.steps,
                flow: flow.clone(),
                environment_stub: code.stub.clone(),
            });
            let target = match flow {
                Step::Next { target } => target,
                Step::Call { target, return_to } => {
                    self.current.return_stack.push(return_to);
                    if !self.code.contains_key(&target.0) {
                        self.current.stop = Stop::UnknownCall { target };
                    }
                    target
                }
                Step::Return { target } => {
                    if let Some(expected) = self.current.return_stack.pop() {
                        if expected != target {
                            self.current.stop = Stop::Fault {
                                code: "emulation_return".into(),
                                message: "return target differs from recorded call continuation"
                                    .into(),
                            };
                        }
                    } else {
                        self.current.stop = Stop::Returned;
                    }
                    target
                }
            };
            self.current.at.address = target;
            if !self.current.stop.runnable() {
                break;
            }
            self.current.stop = Stop::Paused;
        }
        self.current.elapsed_us = previous_us
            .saturating_add(start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        if self.current.stop.runnable() {
            if self.current.steps >= self.limits.instructions {
                self.current.stop = Stop::InstructionBudget;
            } else if self.current.elapsed_us >= self.limits.time_ms * 1000 {
                self.current.stop = Stop::TimeBudget;
            }
        }
        Ok(self.snapshot())
    }
}
