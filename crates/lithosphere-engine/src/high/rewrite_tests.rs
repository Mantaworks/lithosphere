//! Exercise the actual builder rules; instruction semantics have separate oracles.
use super::*;
fn builder() -> Builder {
    Builder {
        allow_stack: false,
        runtime: false,
        memory: None,
        nodes: vec![],
        interned: BTreeMap::new(),
        source: None,
    }
}
#[test]
fn bitvector_identity_rules_cover_every_supported_width() {
    for width in 1..=64 {
        let mut b = builder();
        let x = b.intern(width, Value::Argument { index: 0 }).unwrap();
        let zero = b.constant(width, 0).unwrap();
        for op in [
            Binary::Xor,
            Binary::Sub,
            Binary::Eq,
            Binary::Ult,
            Binary::Slt,
        ] {
            let id = b.binary(op, x, x).unwrap();
            assert_eq!(b.constant_value(id), Some(u64::from(op == Binary::Eq)));
            assert_eq!(
                b.nodes[id].width,
                if matches!(op, Binary::Eq | Binary::Ult | Binary::Slt) {
                    1
                } else {
                    width
                }
            );
        }
        for op in [
            Binary::Add,
            Binary::Sub,
            Binary::Or,
            Binary::Xor,
            Binary::Shl,
            Binary::Shr,
            Binary::Sar,
        ] {
            assert_eq!(b.binary(op, x, zero).unwrap(), x);
        }
        for op in [Binary::Add, Binary::Or, Binary::Xor] {
            assert_eq!(b.binary(op, zero, x).unwrap(), x);
        }
        for (a, c) in [(x, zero), (zero, x)] {
            let id = b.binary(Binary::And, a, c).unwrap();
            assert_eq!(b.constant_value(id), Some(0));
        }
        for op in [Unary::ZeroExtend, Unary::SignExtend, Unary::Truncate] {
            assert_eq!(b.unary(op, width, x).unwrap(), x);
        }
    }
}
#[test]
fn casts_after_zero_extension_retain_exact_width_and_source() {
    for source in 1..=64 {
        for target in 1..=64 {
            let mut b = builder();
            let x = b.intern(source, Value::Argument { index: 0 }).unwrap();
            let wide = b.unary(Unary::ZeroExtend, 64, x).unwrap();
            let id = b.unary(Unary::Truncate, target, wide).unwrap();
            assert_eq!(b.nodes[id].width, target);
            if target == source {
                assert_eq!(id, x);
            } else {
                assert!(
                    matches!(b.nodes[id].value,Value::Unary {op:Unary::Truncate,input} if target<source&&input==x)
                        || matches!(b.nodes[id].value,Value::Unary {op:Unary::ZeroExtend,input} if target>source&&input==x)
                );
            }
        }
    }
}
#[test]
fn equal_arm_and_constant_condition_folds_cannot_bypass_boolean_validation() {
    for constant in [0, 1, 255] {
        let mut b = builder();
        let condition = b.constant(8, constant).unwrap();
        let arm = b.constant(64, 7).unwrap();
        assert_eq!(
            b.select(condition, arm, arm).unwrap_err().code,
            "invalid_ir"
        );
        let mut values = Values {
            memory: None,
            registers: BTreeMap::new(),
            flags: BTreeMap::new(),
            temps: BTreeMap::new(),
        };
        assert_eq!(
            b.operations(
                &[Operation::Conditional {
                    condition: Expr::constant(8, constant),
                    then_ops: vec![],
                    else_ops: vec![]
                }],
                &mut values,
                0
            )
            .unwrap_err()
            .code,
            "invalid_ir"
        );
    }
}
#[test]
fn select_folds_preserve_typed_values_and_constant_polarity() {
    let mut b = builder();
    let yes = b.constant(32, 11).unwrap();
    let no = b.constant(32, 19).unwrap();
    let condition = b.intern(1, Value::Argument { index: 0 }).unwrap();
    assert_eq!(b.select(condition, yes, yes).unwrap(), yes);
    for value in [0, 1] {
        let c = b.constant(1, value).unwrap();
        assert_eq!(
            b.select(c, yes, no).unwrap(),
            if value == 1 { yes } else { no }
        );
    }
}
