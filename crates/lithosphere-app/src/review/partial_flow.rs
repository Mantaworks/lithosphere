use super::Cancellation;
use lithosphere_engine::{
    ir::{Binary, Control, Expr, LiftedInstruction, Unary},
    structure::MappedLine,
    Image, Location, Result,
};
use std::collections::{BTreeMap, BTreeSet};

/// Preserve reachable, source-mapped control when a strict review rejects a boundary.
/// Keep machine data effects in their original assembly and never assume a callee returns.
pub(super) fn recover(
    image: &Image,
    entry: &Location,
    lifted: &[LiftedInstruction],
    cancel: &Cancellation,
) -> Result<Vec<MappedLine>> {
    let mut names = BTreeMap::new();
    for symbol in &image.symbols {
        cancel.check()?;
        if symbol.kind == "function" && !symbol.undefined {
            if let Some(location) = &symbol.location {
                if location.space == entry.space && !symbol.name.is_empty() {
                    names
                        .entry(location.address)
                        .or_insert(symbol.name.as_str());
                }
            }
        }
    }
    if !names.contains_key(&entry.address) {
        return Ok(Vec::new());
    }
    let local: BTreeMap<_, _> = lifted
        .iter()
        .take_while(|i| i.location == *entry || !names.contains_key(&i.location.address))
        .map(|i| (i.location.address, i))
        .collect();
    let mut reached = BTreeMap::new();
    let mut pending = vec![entry.address];
    let mut labels = BTreeSet::from([entry.address]);
    while let Some(address) = pending.pop() {
        cancel.check()?;
        let Some(instruction) = local.get(&address) else {
            continue;
        };
        if reached.contains_key(&address) {
            continue;
        }
        let mut edge = |target| {
            if local.contains_key(&target) {
                pending.push(target);
                labels.insert(target);
                format!("goto {target}")
            } else {
                format!("unresolved_transfer({target})")
            }
        };
        let text = match instruction.control.as_ref() {
            Some(Control::Next { target }) => {
                let text = instruction.assembly.clone();
                if local.contains_key(target) {
                    pending.push(*target);
                    text
                } else {
                    format!("{text}; {}", edge(*target))
                }
            }
            Some(Control::Branch {
                condition,
                taken,
                fallthrough,
            }) => {
                let condition = predicate(condition)
                    .unwrap_or_else(|| format!("condition_from({:?})", instruction.assembly));
                format!(
                    "if ({condition}) {}; else {}",
                    edge(*taken),
                    edge(*fallthrough)
                )
            }
            Some(Control::Call { target, return_to }) => {
                let callee = match target {
                    Expr::Constant { bits } => match names.get(&bits.value) {
                        Some(name) => format!("{name:?} @ {}", bits.value),
                        None => bits.value.to_string(),
                    },
                    _ => format!("indirect from {:?}", instruction.assembly),
                };
                format!("call {callee}; if it returns, {}", edge(*return_to))
            }
            Some(Control::Jump {
                target: Expr::Constant { bits },
            }) => edge(bits.value),
            Some(Control::Return { .. }) => format!("return via {}", instruction.assembly),
            _ => format!("{}; unresolved_effects", instruction.assembly),
        };
        reached.insert(
            address,
            MappedLine {
                text,
                locations: vec![instruction.location.clone()],
            },
        );
    }
    let mut lines = Vec::new();
    for (address, mut line) in reached {
        if labels.contains(&address) {
            lines.push(MappedLine {
                text: format!("{address}:"),
                locations: line.locations.clone(),
            });
        }
        line.text.insert_str(0, "  ");
        lines.push(line);
    }
    Ok(lines)
}

fn predicate(expression: &Expr) -> Option<String> {
    Some(match expression {
        Expr::Constant { bits } => bits.value.to_string(),
        Expr::Register { slice } => {
            let register = format!("{:?}", slice.register).to_ascii_lowercase();
            if slice.width == 64 {
                register
            } else {
                format!("u{}({register})", slice.width)
            }
        }
        Expr::Flag { flag } => format!("{flag:?}").to_ascii_lowercase(),
        Expr::Binary { op, left, right } => {
            let operator = match op {
                Binary::And => "&",
                Binary::Or => "|",
                Binary::Xor => "^",
                Binary::Eq => "==",
                _ => return None,
            };
            format!("({} {operator} {})", predicate(left)?, predicate(right)?)
        }
        Expr::Unary {
            op: Unary::Not,
            width: 1,
            value,
        } => format!("!{}", predicate(value)?),
        _ => return None,
    })
}
