use crate::{decode, high::Value, memory::Kind, ssa::Function, Address, Image, Location};
use std::collections::BTreeMap;

fn assertion_stub(image: &Image, at: &Location) -> Option<Vec<Location>> {
    let (record, proof) = crate::image_linkage::linked_arm64_import(image, at)?;
    let binding = &image.imports[record];
    (binding.library == "/usr/lib/libSystem.B.dylib" && binding.name == "___assert_rtn")
        .then_some(proof)
}

pub(super) fn named_direct_calls(
    function: &Function,
    image: &Image,
    names: &BTreeMap<Address, &str>,
) -> BTreeMap<usize, Address> {
    if image.info.relocatable {
        return BTreeMap::new();
    }
    function
        .memory
        .iter()
        .flat_map(|m| &m.versions)
        .filter_map(|version| {
            let Kind::Call {
                target,
                source,
                return_to,
                ..
            } = &version.effect
            else {
                return None;
            };
            let Value::Constant { value } = function.nodes[*target].value else {
                return None;
            };
            if value == *return_to || !names.contains_key(&value) {
                return None;
            }
            let view = decode(image, &source.location, 4, 1)
                .ok()?
                .into_iter()
                .next()?;
            (view.valid
                && !view.overlaps_unapplied_relocation
                && view.flow_control == "Call"
                && view
                    .encoded_target
                    .is_some_and(|at| at.space == function.entry.space && at.address == value))
            .then_some((version.id, value))
        })
        .collect()
}

pub(super) fn nonreturning_calls(
    function: &Function,
    image: &Image,
    names: &BTreeMap<Address, &str>,
    direct: &BTreeMap<usize, Address>,
) -> BTreeMap<usize, Vec<Location>> {
    if image.info.format != "macho" {
        return BTreeMap::new();
    }
    direct
        .iter()
        .filter_map(|(&version, &start)| {
            let at = Location {
                space: function.entry.space.clone(),
                address: start,
            };
            let size = names
                .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded))
                .next()
                .map_or(128, |(next, _)| (next.0 - start.0).min(128));
            let instructions = decode(image, &at, size as usize, 32).ok()?;
            let mut proof = Vec::new();
            for view in instructions {
                if !view.valid || view.overlaps_unapplied_relocation {
                    break;
                }
                proof.push(view.location.clone());
                match view.flow_control.as_str() {
                    "Next" => {
                        let lifted = crate::lift::lift(&view);
                        if lifted.unsupported.is_some()
                            || !matches!(lifted.control, Some(crate::ir::Control::Next { .. }))
                        {
                            break;
                        }
                    }
                    "Call" => {
                        let target = view.encoded_target?;
                        if let Some(stub) = assertion_stub(image, &target) {
                            proof.extend(stub);
                            return Some((version, proof));
                        }
                        if !names.contains_key(&target.address) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            None
        })
        .collect()
}
