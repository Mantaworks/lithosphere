//! Bounded expression folding for pure single-block function reviews.
use crate::{
    high::Value,
    ir::{Binary, Unary},
    ssa::{Function, Terminator},
    Location,
};

struct Expr {
    text: String,
    precedence: u8,
}

impl Expr {
    fn atom(text: String) -> Self {
        Self {
            text,
            precedence: u8::MAX,
        }
    }

    fn at(self, precedence: u8) -> String {
        if self.precedence < precedence {
            format!("({})", self.text)
        } else {
            self.text
        }
    }
}

struct Fold<'a, F> {
    function: &'a Function,
    argument: F,
    locations: Vec<Location>,
    remaining: usize,
}

/// The function and its structured CFG have already been verified by the caller.
pub(super) fn render_return(
    function: &Function,
    argument: impl Fn(usize) -> String,
) -> Option<(String, Vec<Location>)> {
    if function.memory.is_some() || function.calls || function.machine_state {
        return None;
    }
    let [Terminator::Return { value }] = function.terminators.as_slice() else {
        return None;
    };
    let last = *function.graph.blocks[0].instructions.last()?;
    let mut fold = Fold {
        function,
        argument,
        locations: vec![function.instruction_locations[last].clone()],
        remaining: 25,
    };
    // The return declaration already zero-extends a narrower unsigned value.
    let result = match function.nodes[*value].value {
        Value::Unary {
            op: Unary::ZeroExtend,
            input,
        } => {
            fold.record(*value)?;
            input
        }
        _ => *value,
    };
    let text = fold.expr(result, true)?.text;
    (text.len() <= 100).then_some((text, fold.locations))
}

impl<F: Fn(usize) -> String> Fold<'_, F> {
    fn record(&mut self, id: usize) -> Option<()> {
        self.remaining = self.remaining.checked_sub(1)?;
        for source in &self.function.nodes[id].sources {
            if !self.locations.contains(&source.location) {
                self.locations.push(source.location.clone());
            }
        }
        Some(())
    }

    fn expr(&mut self, id: usize, exact: bool) -> Option<Expr> {
        self.record(id)?;
        let node = &self.function.nodes[id];
        let width = node.width;
        match node.value {
            Value::Argument { index } => Some(Expr::atom((self.argument)(index))),
            Value::Constant { value } => Some(Expr::atom(value.to_string())),
            Value::Unary {
                op: Unary::ZeroExtend | Unary::Truncate,
                input,
            } => {
                let child = self.expr(
                    input,
                    matches!(
                        node.value,
                        Value::Unary {
                            op: Unary::ZeroExtend,
                            ..
                        }
                    ),
                )?;
                Some(Expr::atom(format!("u{width}({})", child.text)))
            }
            Value::Binary { op, left, right } => {
                if op == Binary::Or {
                    if let Some((value, count, direction, nodes)) =
                        self.rotation(left, right, width)
                    {
                        for id in nodes {
                            self.record(id)?;
                        }
                        let value = self.expr(value, true)?.text;
                        let count = self.expr(count, true)?.text;
                        return Some(Expr::atom(format!(
                            "rotate_{direction}{width}({value}, {count})"
                        )));
                    }
                }
                // These operators preserve the low bits under wrapping arithmetic.
                // A cast at the consuming boundary establishes the exact bit width.
                let (symbol, precedence) = match op {
                    Binary::Or => ("|", 1),
                    Binary::Xor => ("^", 2),
                    Binary::And => ("&", 3),
                    Binary::Add => ("+", 4),
                    Binary::Sub => ("-", 4),
                    Binary::Mul => ("*", 5),
                    _ => return None,
                };
                let left = self.expr(left, false)?.at(precedence);
                let right = self.expr(right, false)?.at(precedence + 1);
                let text = format!("{left} {symbol} {right}");
                Some(if exact {
                    Expr::atom(format!("u{width}({text})"))
                } else {
                    Expr { text, precedence }
                })
            }
            _ => None,
        }
    }

    fn rotation(
        &self,
        left: usize,
        right: usize,
        width: u8,
    ) -> Option<(usize, usize, &'static str, Vec<usize>)> {
        if !matches!(width, 8 | 16 | 32 | 64) {
            return None;
        }
        let nodes = &self.function.nodes;
        let binary = |id: usize| match nodes.get(id).map(|node| &node.value) {
            Some(Value::Binary { op, left, right }) => Some((*op, *left, *right)),
            _ => None,
        };
        let constant = |id: usize, bits| matches!(nodes[id].value, Value::Constant { value } if value.0 == bits);
        for (shift, other) in [(left, right), (right, left)] {
            let (Some((op, value, masked)), Some((op_other, same, complement))) =
                (binary(shift), binary(other))
            else {
                continue;
            };
            let mut direction = match (op, op_other) {
                (Binary::Shl, Binary::Shr) => "left",
                (Binary::Shr, Binary::Shl) => "right",
                _ => continue,
            };
            if value != same || nodes[value].width != width {
                continue;
            }
            let Some((Binary::Sub, limit, base)) = binary(complement) else {
                continue;
            };
            if base != masked || !constant(limit, u64::from(width)) {
                continue;
            }
            let Some((Binary::And, mut count, mask)) = binary(masked) else {
                continue;
            };
            if !constant(mask, u64::from(width - 1)) {
                continue;
            }
            let mut sources = vec![left, right, complement, limit, masked, mask];
            if let Some((Binary::Sub, zero, argument)) = binary(count) {
                if constant(zero, 0) {
                    direction = if direction == "left" { "right" } else { "left" };
                    sources.extend([count, zero]);
                    count = argument;
                }
            }
            return Some((value, count, direction, sources));
        }
        None
    }
}
