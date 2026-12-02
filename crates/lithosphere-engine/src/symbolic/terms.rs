//! Width-preserving pure BV DAG and SMT-LIB lowering. No host solver dependency.
use crate::{
    interpreter::{evaluate, MachineState},
    ir::{self, Binary, Bits, Expr, Unary},
    Address, Error, Result,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
pub type Term = usize;
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    Constant {
        value: Address,
    },
    Symbol {
        index: usize,
    },
    Binary {
        op: Binary,
        left: Term,
        right: Term,
    },
    Unary {
        op: Unary,
        input: Term,
    },
    Extract {
        input: Term,
        offset: u8,
    },
    Concat {
        high: Term,
        low: Term,
    },
    Select {
        condition: Term,
        when_true: Term,
        when_false: Term,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Node {
    pub width: u8,
    pub value: Kind,
}
pub struct Terms {
    nodes: Vec<Node>,
    interned: BTreeMap<Node, Term>,
    symbols: BTreeMap<usize, u8>,
    limit: usize,
}
impl Terms {
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
    pub fn symbols(&self) -> &BTreeMap<usize, u8> {
        &self.symbols
    }
    pub fn new(limit: usize) -> Result<Self> {
        if !(1..=65536).contains(&limit) {
            return Err(Error::new(
                "symbolic_term_budget",
                "term budget must be1..65536",
            ));
        }
        Ok(Self {
            nodes: vec![],
            interned: BTreeMap::new(),
            symbols: BTreeMap::new(),
            limit,
        })
    }
    fn intern(&mut self, width: u8, value: Kind) -> Result<Term> {
        ir::width_valid(width)?;
        let node = Node { width, value };
        if let Some(id) = self.interned.get(&node) {
            return Ok(*id);
        }
        if self.nodes.len() >= self.limit {
            return Err(Error::new(
                "symbolic_term_budget",
                "symbolic expression DAG budget exhausted",
            ));
        }
        let id = self.nodes.len();
        self.nodes.push(node.clone());
        self.interned.insert(node, id);
        Ok(id)
    }
    pub fn width(&self, id: Term) -> Result<u8> {
        self.nodes
            .get(id)
            .map(|n| n.width)
            .ok_or_else(|| Error::new("symbolic_term", "missing BV term"))
    }
    pub fn constant_value(&self, id: Term) -> Option<Bits> {
        let node = self.nodes.get(id)?;
        if let Kind::Constant { value } = node.value {
            Bits::new(node.width, value.0).ok()
        } else {
            None
        }
    }
    pub fn constant(&mut self, width: u8, value: u64) -> Result<Term> {
        let bits = Bits::new(width, value)?;
        self.intern(width, Kind::Constant { value: bits.value })
    }
    pub fn symbol(&mut self, index: usize, width: u8) -> Result<Term> {
        if index >= 32 || self.symbols.get(&index).is_some_and(|old| *old != width) {
            return Err(Error::new(
                "symbolic_input",
                "symbol identity/width differs or exceeds32 inputs",
            ));
        }
        let id = self.intern(width, Kind::Symbol { index })?;
        self.symbols.insert(index, width);
        Ok(id)
    }
    pub fn binary(&mut self, op: Binary, left: Term, right: Term) -> Result<Term> {
        let width = self.width(left)?;
        if self.width(right)? != width {
            return Err(Error::new(
                "symbolic_width",
                "binary BV operand widths differ",
            ));
        }
        let output = if matches!(
            op,
            Binary::Eq | Binary::Ult | Binary::Slt | Binary::SignedMultiplyOverflow
        ) {
            1
        } else {
            width
        };
        if let (Some(a), Some(b)) = (self.constant_value(left), self.constant_value(right)) {
            let value = evaluate(
                &Expr::binary(
                    op,
                    Expr::constant(a.width, a.value.0),
                    Expr::constant(b.width, b.value.0),
                ),
                &MachineState::default(),
                &BTreeMap::new(),
            )?;
            return self.constant(value.width, value.value.0);
        }
        if left == right {
            match op {
                Binary::Eq => return self.constant(1, 1),
                Binary::Ult | Binary::Slt => return self.constant(1, 0),
                Binary::Sub | Binary::Xor => return self.constant(width, 0),
                Binary::And | Binary::Or => return Ok(left),
                _ => {}
            }
        }
        self.intern(output, Kind::Binary { op, left, right })
    }
    pub fn unary(&mut self, op: Unary, width: u8, input: Term) -> Result<Term> {
        ir::width_valid(width)?;
        let old = self.width(input)?;
        let valid = match op {
            Unary::Not | Unary::PopulationCount | Unary::LeadingZeros | Unary::TrailingZeros => {
                width == old
            }
            Unary::Parity => width == 1,
            Unary::ByteSwap => width == old && width.is_multiple_of(8),
            Unary::ZeroExtend | Unary::SignExtend => width >= old,
            Unary::Truncate => width <= old,
        };
        if !valid {
            return Err(Error::new("symbolic_width", "invalid unary BV width"));
        }
        if let Some(value) = self.constant_value(input) {
            let result = evaluate(
                &Expr::unary(op, width, Expr::constant(value.width, value.value.0)),
                &MachineState::default(),
                &BTreeMap::new(),
            )?;
            return self.constant(result.width, result.value.0);
        }
        if width == old && matches!(op, Unary::ZeroExtend | Unary::SignExtend | Unary::Truncate) {
            return Ok(input);
        }
        self.intern(width, Kind::Unary { op, input })
    }
    pub fn extract(&mut self, input: Term, offset: u8, width: u8) -> Result<Term> {
        if width == 0 || u16::from(offset) + u16::from(width) > u16::from(self.width(input)?) {
            return Err(Error::new("symbolic_width", "BV extract outside input"));
        }
        if offset == 0 && self.width(input)? == width {
            return Ok(input);
        }
        if let Some(value) = self.constant_value(input) {
            return self.constant(width, value.value.0 >> offset);
        }
        self.intern(width, Kind::Extract { input, offset })
    }
    pub fn concat(&mut self, high: Term, low: Term) -> Result<Term> {
        let low_width = self.width(low)?;
        let width = self
            .width(high)?
            .checked_add(low_width)
            .filter(|w| *w <= 64)
            .ok_or_else(|| Error::new("symbolic_width", "BV concatenation exceeds64 bits"))?;
        if let (Some(a), Some(b)) = (self.constant_value(high), self.constant_value(low)) {
            return self.constant(width, (a.value.0 << low_width) | b.value.0);
        }
        self.intern(width, Kind::Concat { high, low })
    }
    pub fn select(&mut self, condition: Term, when_true: Term, when_false: Term) -> Result<Term> {
        if self.width(condition)? != 1 || self.width(when_true)? != self.width(when_false)? {
            return Err(Error::new("symbolic_width", "invalid BV select"));
        }
        if let Some(value) = self.constant_value(condition) {
            return Ok(if value.value.0 != 0 {
                when_true
            } else {
                when_false
            });
        }
        if when_true == when_false {
            return Ok(when_true);
        }
        self.intern(
            self.width(when_true)?,
            Kind::Select {
                condition,
                when_true,
                when_false,
            },
        )
    }
    fn dependencies(&self, id: Term) -> Result<Vec<Term>> {
        Ok(
            match &self
                .nodes
                .get(id)
                .ok_or_else(|| Error::new("symbolic_term", "missing BV node"))?
                .value
            {
                Kind::Binary { left, right, .. } => vec![*left, *right],
                Kind::Unary { input, .. } | Kind::Extract { input, .. } => vec![*input],
                Kind::Concat { high, low } => vec![*high, *low],
                Kind::Select {
                    condition,
                    when_true,
                    when_false,
                } => vec![*condition, *when_true, *when_false],
                _ => vec![],
            },
        )
    }
    fn reference(&self, id: Term) -> Result<String> {
        let node = self
            .nodes
            .get(id)
            .ok_or_else(|| Error::new("symbolic_term", "missing SMT node"))?;
        Ok(match node.value {
            Kind::Constant { value } => literal(node.width, value.0),
            Kind::Symbol { index } => format!("s{index}"),
            _ => format!("t{id}"),
        })
    }
    /// Only generated identifiers and typed BV operators enter this text.
    /// User labels and arbitrary SMT commands are never accepted.
    pub fn smt_assertions(&self, constraints: &[Term]) -> Result<String> {
        if constraints.len() > 4096 {
            return Err(Error::new(
                "symbolic_term_budget",
                "constraint budget exceeded",
            ));
        }
        let mut reachable = BTreeSet::new();
        let mut pending = constraints.to_vec();
        while let Some(id) = pending.pop() {
            if reachable.insert(id) {
                pending.extend(self.dependencies(id)?);
            }
        }
        let mut out = String::from("(set-logic QF_BV)\n");
        for (index, width) in &self.symbols {
            out.push_str(&format!("(declare-fun s{index} () (_ BitVec {width}))\n"));
        }
        for id in reachable {
            let node = &self.nodes[id];
            if matches!(node.value, Kind::Constant { .. } | Kind::Symbol { .. }) {
                continue;
            }
            out.push_str(&format!(
                "(define-fun t{id} () (_ BitVec {}) {})\n",
                node.width,
                self.smt_value(id)?
            ));
            if out.len() > 524288 {
                return Err(Error::new("symbolic_term_budget", "SMT text exceeds512KiB"));
            }
        }
        for id in constraints {
            if self.width(*id)? != 1 {
                return Err(Error::new(
                    "symbolic_width",
                    "path constraint must be one bit",
                ));
            }
            out.push_str(&format!("(assert (= {} #b1))\n", self.reference(*id)?));
        }
        if out.len() > 524288 {
            return Err(Error::new("symbolic_term_budget", "SMT text exceeds512KiB"));
        }
        Ok(out)
    }
    fn smt_value(&self, id: Term) -> Result<String> {
        let node = &self.nodes[id];
        let width = node.width;
        Ok(match node.value {
            Kind::Constant { .. } | Kind::Symbol { .. } => self.reference(id)?,
            Kind::Extract { input, offset } => format!(
                "((_ extract {} {}) {})",
                u16::from(offset) + u16::from(width) - 1,
                offset,
                self.reference(input)?
            ),
            Kind::Concat { high, low } => format!(
                "(concat {} {})",
                self.reference(high)?,
                self.reference(low)?
            ),
            Kind::Select {
                condition,
                when_true,
                when_false,
            } => format!(
                "(ite (= {} #b1) {} {})",
                self.reference(condition)?,
                self.reference(when_true)?,
                self.reference(when_false)?
            ),
            Kind::Binary { op, left, right } => {
                let a = self.reference(left)?;
                let b = self.reference(right)?;
                let input_width = self.width(left)?;
                match op {
                    Binary::Add
                    | Binary::Sub
                    | Binary::Mul
                    | Binary::And
                    | Binary::Or
                    | Binary::Xor
                    | Binary::Shl
                    | Binary::Shr
                    | Binary::Sar => {
                        let name = match op {
                            Binary::Add => "bvadd",
                            Binary::Sub => "bvsub",
                            Binary::Mul => "bvmul",
                            Binary::And => "bvand",
                            Binary::Or => "bvor",
                            Binary::Xor => "bvxor",
                            Binary::Shl => "bvshl",
                            Binary::Shr => "bvlshr",
                            Binary::Sar => "bvashr",
                            _ => {
                                return Err(Error::new(
                                    "symbolic_term",
                                    "invalid arithmetic operator",
                                ))
                            }
                        };
                        format!("({name} {a} {b})")
                    }
                    Binary::Eq | Binary::Ult | Binary::Slt => {
                        let name = match op {
                            Binary::Eq => "=",
                            Binary::Ult => "bvult",
                            _ => "bvslt",
                        };
                        format!("(ite ({name} {a} {b}) #b1 #b0)")
                    }
                    Binary::UnsignedMultiplyHigh
                    | Binary::SignedMultiplyHigh
                    | Binary::SignedMultiplyOverflow => {
                        let extension = if op == Binary::UnsignedMultiplyHigh {
                            "zero_extend"
                        } else {
                            "sign_extend"
                        };
                        let product=format!("(bvmul ((_ {extension} {input_width}) {a}) ((_ {extension} {input_width}) {b}))");
                        if op == Binary::SignedMultiplyOverflow {
                            format!("(ite (= {product} ((_ sign_extend {input_width}) (bvmul {a} {b}))) #b0 #b1)")
                        } else {
                            format!(
                                "((_ extract {} {input_width}) {product})",
                                u16::from(input_width) * 2 - 1
                            )
                        }
                    }
                }
            }
            Kind::Unary { op, input } => {
                let text = self.reference(input)?;
                let input_width = self.width(input)?;
                match op {
                    Unary::Not => format!("(bvnot {text})"),
                    Unary::ZeroExtend | Unary::SignExtend => format!(
                        "((_ {} {}) {text})",
                        if op == Unary::ZeroExtend {
                            "zero_extend"
                        } else {
                            "sign_extend"
                        },
                        width - input_width
                    ),
                    Unary::Truncate => format!("((_ extract {} 0) {text})", width - 1),
                    Unary::Parity => {
                        let mut parity = String::from("#b0");
                        for bit in 0..input_width.min(8) {
                            parity = format!("(bvxor {parity} ((_ extract {bit} {bit}) {text}))");
                        }
                        format!("(bvnot {parity})")
                    }
                    Unary::PopulationCount => {
                        let mut count = literal(width, 0);
                        for bit in 0..input_width {
                            let item = format!("((_ extract {bit} {bit}) {text})");
                            let item = if width == 1 {
                                item
                            } else {
                                format!("((_ zero_extend {}) {item})", width - 1)
                            };
                            count = format!("(bvadd {count} {item})");
                        }
                        count
                    }
                    Unary::LeadingZeros | Unary::TrailingZeros => {
                        let mut result = literal(width, u64::from(input_width));
                        let bits: Vec<_> = if op == Unary::LeadingZeros {
                            (0..input_width).collect()
                        } else {
                            (0..input_width).rev().collect()
                        };
                        for bit in bits {
                            let count = if op == Unary::LeadingZeros {
                                input_width - 1 - bit
                            } else {
                                bit
                            };
                            result = format!(
                                "(ite (= ((_ extract {bit} {bit}) {text}) #b1) {} {result})",
                                literal(width, u64::from(count))
                            );
                        }
                        result
                    }
                    Unary::ByteSwap => {
                        let mut result = String::new();
                        for byte in 0..input_width / 8 {
                            let item =
                                format!("((_ extract {} {}) {text})", byte * 8 + 7, byte * 8);
                            result = if result.is_empty() {
                                item
                            } else {
                                format!("(concat {result} {item})")
                            };
                        }
                        result
                    }
                }
            }
        })
    }
}
fn literal(width: u8, value: u64) -> String {
    format!("(_ bv{value} {width})")
}
