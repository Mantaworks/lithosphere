//! Readable predicates from width-checked SSA flag formulas.
use crate::{
    high::Value,
    ir::{Binary, Unary},
    ssa::Function,
};

#[derive(Clone, Copy)]
pub(super) enum Relation {
    Equal,
    UnsignedLess,
    UnsignedGreater,
    SignedLess,
    SignedGreater,
}

impl Relation {
    pub(super) fn operator(self, inverted: bool) -> &'static str {
        match (self, inverted) {
            (Self::Equal, false) => "==",
            (Self::Equal, true) => "!=",
            (Self::UnsignedLess | Self::SignedLess, false) => "<",
            (Self::UnsignedLess | Self::SignedLess, true) => ">=",
            (Self::UnsignedGreater | Self::SignedGreater, false) => ">",
            (Self::UnsignedGreater | Self::SignedGreater, true) => "<=",
        }
    }

    pub(super) fn is_signed(self) -> bool {
        matches!(self, Self::SignedLess | Self::SignedGreater)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Comparison {
    pub left: usize,
    pub right: usize,
    pub relation: Relation,
    pub inverted: bool,
}

struct Values<'a> {
    function: &'a Function,
    aliases: &'a [usize],
}

impl Values<'_> {
    fn value(&self, id: usize) -> &Value {
        &self.function.nodes[self.aliases[id]].value
    }

    fn width(&self, id: usize) -> u8 {
        self.function.nodes[self.aliases[id]].width
    }

    fn binary(&self, id: usize, expected: Binary) -> Option<(usize, usize)> {
        match *self.value(id) {
            Value::Binary { op, left, right } if op == expected => Some((left, right)),
            _ => None,
        }
    }

    fn negation(&self, id: usize) -> Option<usize> {
        match *self.value(id) {
            Value::Unary {
                op: Unary::Not,
                input,
            } if self.width(id) == 1 => Some(input),
            _ => None,
        }
    }

    fn constant(&self, id: usize, expected: u64) -> bool {
        matches!(self.value(id), Value::Constant { value } if value.0 == expected)
    }

    fn tested_difference(&self, id: usize) -> Option<(usize, usize, usize)> {
        let (difference, zero) = self.binary(id, Binary::Eq)?;
        if !self.constant(zero, 0) {
            return None;
        }
        let (left, right) = self.binary(difference, Binary::Sub)?;
        let width = self.width(difference);
        (self.width(left) == width && self.width(right) == width && self.width(zero) == width)
            .then_some((difference, left, right))
    }

    fn msb_input(&self, id: usize, width: u8) -> Option<usize> {
        let Value::Unary {
            op: Unary::Truncate,
            input,
        } = *self.value(id)
        else {
            return None;
        };
        let (bits, shift) = self.binary(input, Binary::Shr)?;
        (self.width(id) == 1
            && self.width(bits) == width
            && self.constant(shift, u64::from(width.checked_sub(1)?)))
        .then_some(bits)
    }

    fn signed_greater(&self, left: usize, right: usize, difference: usize, flags: usize) -> bool {
        // For d = a - b, signed greater is !Z && N == V. Check the complete
        // overflow formula and the result sign; a shared comparison mnemonic
        // or a coincidentally equivalent-looking flag is insufficient.
        let width = self.width(difference);
        let proof = || {
            let (negative, overflow) = self.binary(flags, Binary::Eq)?;
            let result = self.msb_input(negative, width)?;
            let overflow_bits = self.msb_input(overflow, width)?;
            let (operand_signs, result_sign) = self.binary(overflow_bits, Binary::And)?;
            (result == difference
                && self.binary(operand_signs, Binary::Xor) == Some((left, right))
                && self.binary(result_sign, Binary::Xor) == Some((left, difference)))
            .then_some(())
        };
        proof().is_some()
    }

    fn greater(&self, id: usize) -> Option<(usize, usize, Relation)> {
        let (a, b) = self.binary(id, Binary::And)?;
        for (nonzero, other) in [(a, b), (b, a)] {
            let Some((difference, left, right)) = self
                .negation(nonzero)
                .and_then(|zero| self.tested_difference(zero))
            else {
                continue;
            };
            if self
                .negation(other)
                .and_then(|less| self.binary(less, Binary::Ult))
                == Some((left, right))
            {
                return Some((left, right, Relation::UnsignedGreater));
            }
            if self.signed_greater(left, right, difference, other) {
                return Some((left, right, Relation::SignedGreater));
            }
        }
        None
    }
}

pub(super) fn comparison(function: &Function, aliases: &[usize], id: usize) -> Option<Comparison> {
    let values = Values { function, aliases };
    if values.width(id) != 1 {
        return None;
    }
    let unwrapped = values.negation(id);
    let id = unwrapped.unwrap_or(id);
    let (left, right, relation) = match *values.value(id) {
        Value::Binary {
            op: Binary::Eq,
            left,
            right,
        } => {
            let (left, right) = values
                .tested_difference(id)
                .map_or((left, right), |(_, left, right)| (left, right));
            (left, right, Relation::Equal)
        }
        Value::Binary {
            op: Binary::Ult,
            left,
            right,
        } => (left, right, Relation::UnsignedLess),
        Value::Binary {
            op: Binary::Slt,
            left,
            right,
        } => (left, right, Relation::SignedLess),
        _ => values.greater(id)?,
    };
    Some(Comparison {
        left,
        right,
        relation,
        inverted: unwrapped.is_some(),
    })
}
