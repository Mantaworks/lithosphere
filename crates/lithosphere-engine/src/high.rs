//! First scalar reconstruction from actual native IR, with source-mapped value DAGs.
use crate::{interpreter::evaluate, ir::*, Address, Error, Location, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

type Id = usize;
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PhiInput {
    pub predecessor: Option<usize>,
    pub value: Id,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Value {
    SystemRegister {
        version: usize,
        register: Register,
    },
    AtomicOld {
        version: usize,
    },
    ContextRead {
        version: usize,
        read: crate::context::Read,
    },
    Float {
        format: crate::context::FloatFormat,
        operation: crate::context::FloatOperation,
        output: crate::context::FloatOutput,
        left: Id,
        right: Id,
        mxcsr: Id,
        version: usize,
    },
    FloatIntrinsic {
        function: crate::context::FloatIntrinsic,
        output: crate::context::FloatOutput,
        left: Id,
        right: Id,
        mxcsr: Id,
        version: usize,
    },
    Divide {
        high: Id,
        low: Id,
        divisor: Id,
        /// Ordering anchor; division does not create a memory version.
        version: usize,
        signed: bool,
        remainder: bool,
    },
    CallRegister {
        version: usize,
        register: Register,
    },
    EntryRegister {
        register: Register,
    },
    Load {
        address: Id,
        version: usize,
    },
    Phi {
        block: usize,
        variable: String,
        inputs: Vec<PhiInput>,
    },
    Constant {
        value: Address,
    },
    Argument {
        index: usize,
    },
    Unknown {
        reason: String,
    },
    Binary {
        op: Binary,
        left: Id,
        right: Id,
    },
    Unary {
        op: Unary,
        input: Id,
    },
    Select {
        condition: Id,
        when_true: Id,
        when_false: Id,
    },
}
impl Value {
    pub(crate) fn inputs(&self) -> Vec<Id> {
        match self {
            Self::FloatIntrinsic {
                left, right, mxcsr, ..
            }
            | Self::Float {
                left, right, mxcsr, ..
            } => vec![*left, *right, *mxcsr],
            Self::Divide {
                high, low, divisor, ..
            } => vec![*high, *low, *divisor],
            Self::Load { address, .. } => vec![*address],
            Self::Phi { inputs, .. } => inputs.iter().map(|p| p.value).collect(),
            Self::Binary { left, right, .. } => vec![*left, *right],
            Self::Unary { input, .. } => vec![*input],
            Self::Select {
                condition,
                when_true,
                when_false,
            } => vec![*condition, *when_true, *when_false],
            _ => vec![],
        }
    }
    pub(crate) fn remap(&self, map: &BTreeMap<Id, Id>) -> Self {
        match self {
            Self::Float {
                format,
                operation,
                output,
                left,
                right,
                mxcsr,
                version,
            } => Self::Float {
                format: *format,
                operation: *operation,
                output: *output,
                left: map[left],
                right: map[right],
                mxcsr: map[mxcsr],
                version: *version,
            },
            Self::FloatIntrinsic {
                function,
                output,
                left,
                right,
                mxcsr,
                version,
            } => Self::FloatIntrinsic {
                function: *function,
                output: *output,
                left: map[left],
                right: map[right],
                mxcsr: map[mxcsr],
                version: *version,
            },
            Self::Divide {
                high,
                low,
                divisor,
                version,
                signed,
                remainder,
            } => Self::Divide {
                high: map[high],
                low: map[low],
                divisor: map[divisor],
                version: *version,
                signed: *signed,
                remainder: *remainder,
            },
            Self::Load { address, version } => Self::Load {
                address: map[address],
                version: *version,
            },
            Self::Phi {
                block,
                variable,
                inputs,
            } => Self::Phi {
                block: *block,
                variable: variable.clone(),
                inputs: inputs
                    .iter()
                    .map(|p| PhiInput {
                        predecessor: p.predecessor,
                        value: map[&p.value],
                    })
                    .collect(),
            },
            Self::Binary { op, left, right } => Self::Binary {
                op: *op,
                left: map[left],
                right: map[right],
            },
            Self::Unary { op, input } => Self::Unary {
                op: *op,
                input: map[input],
            },
            Self::Select {
                condition,
                when_true,
                when_false,
            } => Self::Select {
                condition: map[condition],
                when_true: map[when_true],
                when_false: map[when_false],
            },
            _ => self.clone(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Source {
    pub location: Location,
    pub operation: usize,
}
#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub id: Id,
    pub width: u8,
    pub value: Value,
    pub sources: Vec<Source>,
}
#[derive(Debug, Serialize)]
pub struct Parameter {
    pub index: usize,
    pub register: Register,
    pub width: u8,
}
#[derive(Debug, Serialize)]
pub struct Function {
    pub abi: &'static str,
    pub entry: Location,
    pub return_width: u8,
    pub parameters: Vec<Parameter>,
    pub nodes: Vec<Node>,
    pub return_value: Id,
    pub instruction_locations: Vec<Location>,
    pub c_source: String,
    pub pseudocode: String,
    pub assumptions: Vec<&'static str>,
}
#[derive(Clone)]
pub(crate) struct Values {
    pub(crate) memory: Option<usize>,
    pub(crate) registers: BTreeMap<Register, Id>,
    pub(crate) flags: BTreeMap<Flag, Id>,
    pub(crate) temps: BTreeMap<u16, Id>,
}
pub(crate) struct Builder {
    pub(crate) allow_stack: bool,
    pub(crate) runtime: bool,
    pub(crate) memory: Option<crate::memory::Builder>,
    pub(crate) nodes: Vec<Node>,
    pub(crate) interned: BTreeMap<(u8, Value), Id>,
    pub(crate) source: Option<Source>,
}
impl Builder {
    pub(crate) fn intern(&mut self, width: u8, value: Value) -> Result<Id> {
        width_valid(width)?;
        let key = (width, value.clone());
        if let Some(&id) = self.interned.get(&key) {
            if let Some(source) = &self.source {
                if !self.nodes[id].sources.contains(source) {
                    self.nodes[id].sources.push(source.clone());
                }
            }
            return Ok(id);
        }
        if self.nodes.len() >= 16_384 {
            return Err(Error::new(
                "analysis_limit",
                "scalar value graph exceeded 16384 nodes",
            ));
        }
        let id = self.nodes.len();
        self.nodes.push(Node {
            id,
            width,
            value,
            sources: self.source.clone().into_iter().collect(),
        });
        self.interned.insert(key, id);
        if let Some(memory) = &mut self.memory {
            memory.events.push(crate::memory::Effect::Value { id });
        }
        Ok(id)
    }
    fn constant(&mut self, width: u8, value: u64) -> Result<Id> {
        self.intern(
            width,
            Value::Constant {
                value: Address(value & mask(width)),
            },
        )
    }
    fn constant_value(&self, id: Id) -> Option<u64> {
        if let Value::Constant { value } = self.nodes[id].value {
            Some(value.0)
        } else {
            None
        }
    }
    pub(crate) fn unary(&mut self, op: Unary, width: u8, input: Id) -> Result<Id> {
        let iw = self.nodes[input].width;
        if op != Unary::Parity
            && width == iw
            && matches!(op, Unary::ZeroExtend | Unary::SignExtend | Unary::Truncate)
        {
            return Ok(input);
        }
        if let Some(v) = self.constant_value(input) {
            let e = Expr::unary(op, width, Expr::constant(iw, v));
            let value = evaluate(&e, &Default::default(), &BTreeMap::new())?;
            return self.constant(width, value.value.0);
        }
        if let Value::Unary {
            op: Unary::ZeroExtend,
            input: inner,
        } = self.nodes[input].value
        {
            if op == Unary::Truncate {
                return self.unary(
                    if width <= self.nodes[inner].width {
                        Unary::Truncate
                    } else {
                        Unary::ZeroExtend
                    },
                    width,
                    inner,
                );
            }
        }
        self.intern(width, Value::Unary { op, input })
    }
    fn binary(&mut self, op: Binary, left: Id, right: Id) -> Result<Id> {
        let width = self.nodes[left].width;
        if self.nodes[right].width != width {
            return Err(Error::new("invalid_ir", "symbolic operand widths differ"));
        }
        let a = self.constant_value(left);
        let b = self.constant_value(right);
        if let (Some(a), Some(b)) = (a, b) {
            let e = Expr::binary(op, Expr::constant(width, a), Expr::constant(width, b));
            let v = evaluate(&e, &Default::default(), &BTreeMap::new())?;
            return self.constant(v.width, v.value.0);
        }
        if right == left && matches!(op, Binary::Xor | Binary::Sub) {
            return self.constant(width, 0);
        }
        if right == left && matches!(op, Binary::Eq | Binary::Ult | Binary::Slt) {
            return self.constant(1, u64::from(op == Binary::Eq));
        }
        if matches!(op, Binary::And) && (a == Some(0) || b == Some(0)) {
            return self.constant(width, 0);
        }
        if b == Some(0)
            && matches!(
                op,
                Binary::Add
                    | Binary::Sub
                    | Binary::Or
                    | Binary::Xor
                    | Binary::Shl
                    | Binary::Shr
                    | Binary::Sar
            )
        {
            return Ok(left);
        }
        if a == Some(0) && matches!(op, Binary::Add | Binary::Or | Binary::Xor) {
            return Ok(right);
        }
        self.intern(
            if matches!(
                op,
                Binary::Eq | Binary::Ult | Binary::Slt | Binary::SignedMultiplyOverflow
            ) {
                1
            } else {
                width
            },
            Value::Binary { op, left, right },
        )
    }
    fn select(&mut self, condition: Id, when_true: Id, when_false: Id) -> Result<Id> {
        if self.nodes[condition].width != 1
            || self.nodes[when_true].width != self.nodes[when_false].width
        {
            return Err(Error::new("invalid_ir", "symbolic select width mismatch"));
        }
        if when_true == when_false {
            return Ok(when_true);
        }
        if let Some(c) = self.constant_value(condition) {
            return Ok(if c != 0 { when_true } else { when_false });
        }
        self.intern(
            self.nodes[when_true].width,
            Value::Select {
                condition,
                when_true,
                when_false,
            },
        )
    }
    fn context_read(
        &mut self,
        values: &Values,
        read: crate::context::Read,
        width: u8,
    ) -> Result<Id> {
        if !self.runtime || self.memory.is_none() {
            return Err(Error::new(
                "program_required",
                "vector/FP reads require explicit program context",
            ));
        }
        read.validate(width)?;
        let version = values
            .memory
            .ok_or_else(|| Error::new("invalid_ir", "context read lacks ordering anchor"))?;
        self.intern(width, Value::ContextRead { version, read })
    }
    fn context_write(
        &mut self,
        values: &mut Values,
        write: crate::memory::ContextWrite,
    ) -> Result<()> {
        if !self.runtime || self.memory.is_none() {
            return Err(Error::new(
                "program_required",
                "vector/FP writes require explicit program context",
            ));
        }
        let previous = values
            .memory
            .ok_or_else(|| Error::new("invalid_ir", "context write lacks ordering anchor"))?;
        let source = self
            .source
            .clone()
            .ok_or_else(|| Error::new("invalid_ir", "context write lacks source"))?;
        let version = self
            .memory
            .as_mut()
            .unwrap()
            .context(previous, write, source)?;
        values.memory = Some(version);
        Ok(())
    }
    pub(crate) fn expr(&mut self, expr: &Expr, values: &Values, depth: usize) -> Result<Id> {
        if depth > 64 {
            return Err(Error::new(
                "analysis_limit",
                "symbolic expression depth exceeded",
            ));
        }
        match expr {
            Expr::Vector {
                register,
                offset,
                width,
            } => {
                let read = crate::context::Read::Vector {
                    register: *register,
                    offset: *offset,
                };
                self.context_read(values, read, *width)
            }
            Expr::Mxcsr => self.context_read(values, crate::context::Read::Mxcsr, 32),
            Expr::Float {
                format,
                operation,
                output,
                left,
                right,
                mxcsr,
            } => {
                if !self.runtime || self.memory.is_none() {
                    return Err(Error::new(
                        "program_required",
                        "FP requires explicit program context",
                    ));
                }
                let left = self.expr(left, values, depth + 1)?;
                let right = self.expr(right, values, depth + 1)?;
                let mxcsr = self.expr(mxcsr, values, depth + 1)?;
                if self.nodes[left].width != format.width()
                    || self.nodes[right].width != format.width()
                    || self.nodes[mxcsr].width != 32
                {
                    return Err(Error::new(
                        "invalid_ir",
                        "FP operand/control width mismatch",
                    ));
                }
                self.intern(
                    output.width(*format),
                    Value::Float {
                        format: *format,
                        operation: *operation,
                        output: *output,
                        left,
                        right,
                        mxcsr,
                        version: values
                            .memory
                            .ok_or_else(|| Error::new("invalid_ir", "FP lacks ordering anchor"))?,
                    },
                )
            }
            Expr::FloatIntrinsic {
                function,
                output,
                left,
                right,
                mxcsr,
            } => {
                if !self.runtime || self.memory.is_none() {
                    return Err(Error::new(
                        "program_required",
                        "FP requires explicit program context",
                    ));
                }
                function.validate()?;
                let left = self.expr(left, values, depth + 1)?;
                let right = self.expr(right, values, depth + 1)?;
                let mxcsr = self.expr(mxcsr, values, depth + 1)?;
                if self.nodes[left].width != function.input_width()
                    || self.nodes[right].width != function.input_width()
                    || self.nodes[mxcsr].width != 32
                {
                    return Err(Error::new(
                        "invalid_ir",
                        "FP operand/control width mismatch",
                    ));
                }
                self.intern(
                    function.width(*output),
                    Value::FloatIntrinsic {
                        function: *function,
                        output: *output,
                        left,
                        right,
                        mxcsr,
                        version: values
                            .memory
                            .ok_or_else(|| Error::new("invalid_ir", "FP lacks ordering anchor"))?,
                    },
                )
            }
            Expr::Divide {
                high,
                low,
                divisor,
                signed,
                remainder,
            } => {
                if !self.runtime || self.memory.is_none() {
                    return Err(Error::new(
                        "program_required",
                        "checked integer division requires program runtime",
                    ));
                }
                let high = self.expr(high, values, depth + 1)?;
                let low = self.expr(low, values, depth + 1)?;
                let divisor = self.expr(divisor, values, depth + 1)?;
                let width = self.nodes[high].width;
                if self.nodes[low].width != width || self.nodes[divisor].width != width {
                    return Err(Error::new("invalid_ir", "divide operand widths differ"));
                }
                // Do not constant-fold checked values: even invalid constants are runtime effects.
                self.intern(
                    width,
                    Value::Divide {
                        high,
                        low,
                        divisor,
                        version: values.memory.ok_or_else(|| {
                            Error::new("invalid_ir", "divide lacks ordering context")
                        })?,
                        signed: *signed,
                        remainder: *remainder,
                    },
                )
            }
            Expr::Constant { bits } => self.constant(bits.width, bits.value.0),
            Expr::Register { slice } => {
                slice.validate()?;
                let mut id = *values.registers.get(&slice.register).ok_or_else(|| {
                    Error::new(
                        "invalid_ir",
                        "register is outside the active architecture bank",
                    )
                })?;
                if slice.offset != 0 {
                    let shift = self.constant(64, slice.offset as u64)?;
                    id = self.binary(Binary::Shr, id, shift)?;
                }
                self.unary(Unary::Truncate, slice.width, id)
            }
            Expr::Flag { flag } => Ok(values.flags[flag]),
            Expr::Temp { id } => values.temps.get(id).copied().ok_or_else(|| {
                Error::new("invalid_ir", "symbolic temporary used before definition")
            }),
            Expr::Binary { op, left, right } => {
                let a = self.expr(left, values, depth + 1)?;
                let b = self.expr(right, values, depth + 1)?;
                self.binary(*op, a, b)
            }
            Expr::Unary { op, width, value } => {
                let v = self.expr(value, values, depth + 1)?;
                self.unary(*op, *width, v)
            }
            Expr::Load { address, width } => {
                let version = values.memory.ok_or_else(|| {
                    Error::new(
                        "unsupported_decompilation",
                        "scalar reconstruction has no memory context",
                    )
                })?;
                if !matches!(width, 8 | 16 | 32 | 64) {
                    return Err(Error::new("invalid_ir", "load width is invalid"));
                }
                let address = self.expr(address, values, depth + 1)?;
                if self.nodes[address].width != 64 {
                    return Err(Error::new("invalid_ir", "load address must be 64-bit"));
                }
                self.intern(*width, Value::Load { address, version })
            }
        }
    }
    pub(crate) fn operations(
        &mut self,
        ops: &[Operation],
        values: &mut Values,
        depth: usize,
    ) -> Result<()> {
        if depth > 8 || ops.len() > 256 {
            return Err(Error::new(
                "analysis_limit",
                "symbolic condition depth exceeded",
            ));
        }
        for (n, op) in ops.iter().enumerate() {
            if let Some(source) = &mut self.source {
                source.operation = n;
            }
            match op {
                Operation::Syscall { continuation } => {
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Syscall {
                            continuation: *continuation,
                            registers: values.registers.clone(),
                        },
                    )?;
                    for register in crate::ssa::REGISTERS {
                        let id = self.intern(
                            64,
                            Value::SystemRegister {
                                version: values.memory.unwrap(),
                                register,
                            },
                        )?;
                        values.registers.insert(register, id);
                    }
                    for (flag, id) in &mut values.flags {
                        *id = self.intern(
                            1,
                            Value::Unknown {
                                reason: format!("system boundary {flag:?}"),
                            },
                        )?;
                    }
                }
                Operation::Trap { class } => {
                    self.context_write(values, crate::memory::ContextWrite::Trap { class: *class })?
                }
                Operation::Atomic {
                    operation,
                    address,
                    operand,
                    expected,
                    result,
                } => {
                    if values.temps.contains_key(result) {
                        return Err(Error::new("invalid_ir", "duplicate atomic temporary"));
                    }
                    let address = self.expr(address, values, 0)?;
                    let operand = self.expr(operand, values, 0)?;
                    let expected = self.expr(expected, values, 0)?;
                    crate::atomic::validate(self.nodes[operand].width)?;
                    if self.nodes[address].width != 64
                        || self.nodes[operand].width != self.nodes[expected].width
                    {
                        return Err(Error::new("invalid_ir", "atomic operand widths differ"));
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Atomic {
                            operation: *operation,
                            address,
                            operand,
                            expected,
                        },
                    )?;
                    let id = self.intern(
                        self.nodes[operand].width,
                        Value::AtomicOld {
                            version: values.memory.unwrap(),
                        },
                    )?;
                    values.temps.insert(*result, id);
                }
                Operation::Fence { ordering: kind } => self.context_write(
                    values,
                    crate::memory::ContextWrite::Fence { ordering: *kind },
                )?,
                Operation::TransferVector {
                    register,
                    address,
                    store,
                    aligned,
                } => {
                    let address = self.expr(address, values, 0)?;
                    if self.nodes[address].width != 64 {
                        return Err(Error::new(
                            "invalid_ir",
                            "vector memory address must be64bits",
                        ));
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Transfer {
                            register: *register,
                            address,
                            store: *store,
                            aligned: *aligned,
                        },
                    )?;
                }
                Operation::PackedVectorMemory {
                    operation,
                    lane_width,
                    destination,
                    address,
                } => {
                    crate::vector::validate_packed_operation(*operation, *lane_width)?;
                    let address = self.expr(address, values, 0)?;
                    if self.nodes[address].width != 64 {
                        return Err(Error::new("invalid_ir", "vector address requires64bits"));
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::PackedMemory {
                            operation: *operation,
                            lane_width: *lane_width,
                            destination: *destination,
                            address,
                        },
                    )?;
                }
                Operation::ShiftVectorMemory {
                    operation,
                    lane_width,
                    register,
                    address,
                } => {
                    crate::vector::validate_shift(*operation, *lane_width)?;
                    let address = self.expr(address, values, 0)?;
                    if self.nodes[address].width != 64 {
                        return Err(Error::new("invalid_ir", "vector address requires64bits"));
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::ShiftMemory {
                            operation: *operation,
                            lane_width: *lane_width,
                            register: *register,
                            address,
                        },
                    )?;
                }
                Operation::ShiftVectorDynamic {
                    operation,
                    lane_width,
                    register,
                    count,
                } => {
                    crate::vector::validate_shift(*operation, *lane_width)?;
                    let count = self.expr(count, values, 0)?;
                    if self.nodes[count].width != 64 {
                        return Err(Error::new("invalid_ir", "packed count requires64bits"));
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::ShiftDynamic {
                            operation: *operation,
                            lane_width: *lane_width,
                            register: *register,
                            count,
                        },
                    )?;
                }
                Operation::ShiftVector {
                    operation,
                    lane_width,
                    register,
                    count,
                } => {
                    crate::vector::validate_shift(*operation, *lane_width)?;
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Shift {
                            operation: *operation,
                            lane_width: *lane_width,
                            register: *register,
                            count: *count,
                        },
                    )?;
                }
                Operation::Neon {
                    operation,
                    vector_bits,
                    lane_width,
                    destination,
                    sources,
                } => {
                    crate::neon::validate(*operation, *vector_bits, *lane_width, sources.len())?;
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Neon {
                            operation: *operation,
                            vector_bits: *vector_bits,
                            lane_width: *lane_width,
                            destination: *destination,
                            sources: sources.clone(),
                        },
                    )?;
                }
                Operation::PackedVector {
                    operation,
                    lane_width,
                    destination,
                    source,
                } => {
                    crate::vector::validate_packed_operation(*operation, *lane_width)?;
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Packed {
                            operation: *operation,
                            lane_width: *lane_width,
                            destination: *destination,
                            source: *source,
                        },
                    )?;
                }
                Operation::CopyVector {
                    destination,
                    source,
                    destination_offset,
                    source_offset,
                    width,
                } => {
                    crate::vector::validate_copy(*destination_offset, *source_offset, *width)?;
                    if *width == 0 {
                        continue;
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Copy {
                            destination: *destination,
                            source: *source,
                            destination_offset: *destination_offset,
                            source_offset: *source_offset,
                            width: *width,
                        },
                    )?;
                }
                Operation::WriteVector {
                    register,
                    offset,
                    value,
                } => {
                    let value = self.expr(value, values, 0)?;
                    crate::vector::validate_slice(*offset, self.nodes[value].width)?;
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Vector {
                            register: *register,
                            offset: *offset,
                            value,
                        },
                    )?;
                }
                Operation::ZeroVector {
                    register,
                    start,
                    end,
                } => {
                    crate::vector::validate_range(&(*start..*end))?;
                    if start == end {
                        continue;
                    }
                    self.context_write(
                        values,
                        crate::memory::ContextWrite::Zero {
                            register: *register,
                            start: *start,
                            end: *end,
                        },
                    )?;
                }
                Operation::WriteMxcsr { value } => {
                    let value = self.expr(value, values, 0)?;
                    if self.nodes[value].width != 32 {
                        return Err(Error::new("invalid_ir", "MXCSR write must be 32 bits"));
                    }
                    self.context_write(values, crate::memory::ContextWrite::Mxcsr { value })?;
                }
                Operation::Bind { id, value } => {
                    let v = self.expr(value, values, 0)?;
                    if values.temps.insert(*id, v).is_some() {
                        return Err(Error::new("invalid_ir", "duplicate symbolic temporary"));
                    }
                }
                Operation::WriteRegister { slice, value } => {
                    slice.validate()?;
                    if !values.registers.contains_key(&slice.register) {
                        return Err(Error::new(
                            "invalid_ir",
                            "register write is outside the active architecture bank",
                        ));
                    }
                    if !self.allow_stack
                        && matches!(
                            slice.register,
                            Register::Rsp
                                | Register::Rbp
                                | Register::Rbx
                                | Register::R12
                                | Register::R13
                                | Register::R14
                                | Register::R15
                                | Register::Sp
                                | Register::X18
                                | Register::X19
                                | Register::X20
                                | Register::X21
                                | Register::X22
                                | Register::X23
                                | Register::X24
                                | Register::X25
                                | Register::X26
                                | Register::X27
                                | Register::X28
                                | Register::X29
                                | Register::X30
                        )
                    {
                        return Err(Error::new(
                            "unsupported_decompilation",
                            "stack/callee-saved register recovery belongs to P05",
                        ));
                    }
                    let v = self.expr(value, values, 0)?;
                    if self.nodes[v].width != slice.width {
                        return Err(Error::new("invalid_ir", "symbolic register width mismatch"));
                    }
                    let v = self.unary(Unary::ZeroExtend, 64, v)?;
                    let result = if slice.width >= 32 {
                        v
                    } else {
                        let shift = self.constant(64, slice.offset as u64)?;
                        let v = self.binary(Binary::Shl, v, shift)?;
                        let keep = self.constant(64, !(mask(slice.width) << slice.offset))?;
                        let old =
                            self.binary(Binary::And, values.registers[&slice.register], keep)?;
                        self.binary(Binary::Or, old, v)?
                    };
                    values.registers.insert(slice.register, result);
                }
                Operation::WriteFlag { flag, value } => {
                    let id = if let Some(v) = value {
                        self.expr(v, values, 0)?
                    } else {
                        self.intern(
                            1,
                            Value::Unknown {
                                reason: format!("undefined {flag:?}"),
                            },
                        )?
                    };
                    if self.nodes[id].width != 1 {
                        return Err(Error::new("invalid_ir", "flag expression must be boolean"));
                    }
                    values.flags.insert(*flag, id);
                }
                Operation::Conditional {
                    condition,
                    then_ops,
                    else_ops,
                } => {
                    let c = self.expr(condition, values, 0)?;
                    if self.nodes[c].width != 1 {
                        return Err(Error::new("invalid_ir", "condition must be boolean"));
                    }
                    if let Some(c) = self.constant_value(c) {
                        self.operations(
                            if c != 0 { then_ops } else { else_ops },
                            values,
                            depth + 1,
                        )?;
                        continue;
                    }
                    let original_source = self.source.clone();
                    let before_nodes = self.nodes.len();
                    let mut a = values.clone();
                    let mut b = values.clone();
                    self.operations(then_ops, &mut a, depth + 1)?;
                    self.source = original_source.clone();
                    self.operations(else_ops, &mut b, depth + 1)?;
                    self.source = original_source;
                    if self.memory.is_some()
                        && (a.memory != b.memory
                            || self.nodes[before_nodes..]
                                .iter()
                                .any(crate::memory::may_trap))
                    {
                        return Err(Error::new(
                            "unsupported_decompilation",
                            "conditional trapping effects need explicit control-flow lowering",
                        ));
                    }
                    if a.temps.keys().ne(b.temps.keys()) {
                        return Err(Error::new(
                            "unsupported_decompilation",
                            "branch-local temporary definitions require SSA",
                        ));
                    }
                    for (&r, &x) in &a.registers {
                        values
                            .registers
                            .insert(r, self.select(c, x, b.registers[&r])?);
                    }
                    for (&f, &x) in &a.flags {
                        values.flags.insert(f, self.select(c, x, b.flags[&f])?);
                    }
                    for (&id, &x) in &a.temps {
                        values.temps.insert(id, self.select(c, x, b.temps[&id])?);
                    }
                }
                Operation::Store {
                    address,
                    width,
                    value,
                } => {
                    let previous = values.memory.ok_or_else(|| {
                        Error::new(
                            "unsupported_decompilation",
                            "scalar reconstruction has no store context",
                        )
                    })?;
                    let address = self.expr(address, values, 0)?;
                    let value = self.expr(value, values, 0)?;
                    if self.nodes[address].width != 64
                        || self.nodes[value].width != *width
                        || !matches!(width, 8 | 16 | 32 | 64)
                    {
                        return Err(Error::new("invalid_ir", "store widths differ"));
                    }
                    let source = self
                        .source
                        .clone()
                        .ok_or_else(|| Error::new("invalid_ir", "store source missing"))?;
                    let memory = self
                        .memory
                        .as_mut()
                        .ok_or_else(|| Error::new("invalid_ir", "store builder context missing"))?;
                    values.memory = Some(memory.store(previous, address, *width, value, source)?);
                }
            }
        }
        Ok(())
    }
}

pub fn reconstruct(instructions: &[LiftedInstruction], return_width: u8) -> Result<Function> {
    reconstruct_with_profile(
        instructions,
        return_width,
        crate::abi::Profile::for_architecture(crate::architecture::of(instructions)?),
    )
}
pub fn reconstruct_with_profile(
    instructions: &[LiftedInstruction],
    return_width: u8,
    profile: crate::abi::Profile,
) -> Result<Function> {
    if !matches!(return_width, 32 | 64) {
        return Err(Error::new(
            "return_width",
            "P03 return width must be 32 or 64",
        ));
    }
    if instructions.is_empty() || instructions.len() > 4096 {
        return Err(Error::new(
            "analysis_limit",
            "scalar function must have 1..4096 decoded instructions",
        ));
    }
    let architecture = crate::architecture::of(instructions)?;
    if profile.architecture() != architecture {
        return Err(Error::new(
            "unsupported_abi",
            "ABI and instruction architecture differ",
        ));
    }
    let mut builder = Builder {
        allow_stack: false,
        runtime: false,
        memory: None,
        nodes: vec![],
        interned: BTreeMap::new(),
        source: None,
    };
    let mut values = Values {
        memory: None,
        registers: BTreeMap::new(),
        flags: BTreeMap::new(),
        temps: BTreeMap::new(),
    };
    for &r in architecture.registers() {
        let value = if let Some(index) = profile.arguments().iter().position(|&a| a == r) {
            Value::Argument { index }
        } else {
            Value::Unknown {
                reason: format!("entry {r:?}"),
            }
        };
        values.registers.insert(r, builder.intern(64, value)?);
    }
    for f in [Flag::Cf, Flag::Pf, Flag::Af, Flag::Zf, Flag::Sf, Flag::Of] {
        values.flags.insert(
            f,
            builder.intern(
                1,
                Value::Unknown {
                    reason: format!("entry {f:?}"),
                },
            )?,
        );
    }
    let mut locations = vec![];
    let mut returned = None;
    for instruction in instructions {
        if instruction.location.space != instructions[0].location.space {
            return Err(Error::new("invalid_ir", "mixed function address spaces"));
        }
        if let Some(reason) = &instruction.unsupported {
            return Err(Error::new("unsupported_decompilation", reason.clone()));
        }
        locations.push(instruction.location.clone());
        builder.source = Some(Source {
            location: instruction.location.clone(),
            operation: 0,
        });
        if matches!(instruction.control, Some(Control::Return { .. })) {
            if !architecture.is_return(&instruction.bytes) {
                return Err(Error::new(
                    "unsupported_decompilation",
                    "only ordinary near-return ABI boundaries are supported",
                ));
            }
            returned = Some(builder.unary(
                Unary::Truncate,
                return_width,
                values.registers[&architecture.result()],
            )?);
            break;
        }
        if !matches!(instruction.control, Some(Control::Next { .. })) {
            return Err(Error::new(
                "unsupported_decompilation",
                "control-flow reconstruction belongs to P04",
            ));
        }
        values.temps.clear();
        builder.operations(&instruction.operations, &mut values, 0)?;
    }
    let root = returned.ok_or_else(|| {
        Error::new(
            "incomplete_function",
            "scalar function has no supported return inside the window",
        )
    })?;
    let mut used = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(id) = todo.pop() {
        if used.insert(id) {
            if let Value::Unknown { reason } = &builder.nodes[id].value {
                return Err(Error::new(
                    "unsupported_decompilation",
                    format!("return depends on unknown {reason}"),
                ));
            }
            todo.extend(builder.nodes[id].value.inputs());
        }
    }
    let map: BTreeMap<_, _> = used
        .iter()
        .enumerate()
        .map(|(new, &old)| (old, new))
        .collect();
    let nodes: Vec<_> = used
        .iter()
        .map(|old| {
            let n = &builder.nodes[*old];
            Node {
                id: map[old],
                width: n.width,
                value: n.value.remap(&map),
                sources: n.sources.clone(),
            }
        })
        .collect();
    let arguments: BTreeSet<_> = nodes
        .iter()
        .filter_map(|n| {
            if let Value::Argument { index } = n.value {
                Some(index)
            } else {
                None
            }
        })
        .collect();
    let parameters = (0..arguments.last().map_or(0, |n| n + 1))
        .map(|index| Parameter {
            index,
            register: profile.arguments()[index],
            width: 64,
        })
        .collect();
    let mut function = Function {
        abi: profile.name(),
        entry: instructions[0].location.clone(),
        return_width,
        parameters,
        nodes,
        return_value: map[&root],
        instruction_locations: locations,
        c_source: String::new(),
        pseudocode: String::new(),
        assumptions: vec![
            "System V integer register arguments; argument widths are conservative 64-bit values",
            "return width supplied explicitly; only its defined low bits are reconstructed",
            "leaf scalar subset: no memory, stack frames, calls or inter-instruction branches",
        ],
    };
    if !architecture.is_x86() {
        function.assumptions[0] =
            "AAPCS64 integer register arguments; argument widths are conservative64-bit values";
    }
    function.c_source = crate::codegen::emit(&function)?;
    function.pseudocode = crate::codegen::pseudocode(&function);
    Ok(function)
}

#[cfg(test)]
mod rewrite_tests;
