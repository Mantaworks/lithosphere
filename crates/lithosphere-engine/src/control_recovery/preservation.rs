//! Physical GPR nonwrite proofs from complete, call-free machine control flow.
use super::*;
use std::{collections::VecDeque, sync::Arc};

#[derive(Clone, Debug, Serialize)]
pub struct LeafInstruction {
    pub location: Location,
    pub hex: String,
    pub file_offset: Address,
}
#[derive(Clone, Debug, Serialize)]
pub struct LeafProof {
    pub entry: Location,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub instructions: Vec<LeafInstruction>,
    pub written_registers: BTreeSet<Register>,
    pub return_sites: usize,
    pub method: &'static str,
}
#[derive(Clone, Debug, Serialize)]
pub struct CallPreservation {
    pub source: Location,
    pub targets: Vec<Location>,
    pub preserved_registers: BTreeSet<Register>,
}
#[derive(Clone, Debug, Serialize)]
pub struct LeafRejection {
    pub entry: Location,
    pub reason: &'static str,
}
fn scan(
    work: &mut Work<'_>,
    target: Address,
) -> Result<std::result::Result<LeafProof, &'static str>> {
    let mut todo = VecDeque::from([target]);
    let mut decoded = BTreeMap::<Address, LeafInstruction>::new();
    let mut written = BTreeSet::new();
    let mut returns = 0;
    let mut bytes = 0;
    while let Some(at) = todo.pop_front() {
        work.step()?;
        if decoded.contains_key(&at) {
            continue;
        }
        if decoded.len() >= 1024 || bytes >= 4096 {
            return Ok(Err("leaf_budget"));
        }
        if decoded
            .range(..=at)
            .next_back()
            .is_some_and(|(start, i)| start.0 + i.hex.len() as u64 / 2 > at.0)
        {
            return Ok(Err("overlapping_leaf_code"));
        }
        let view = match work.image.as_ref().unwrap().code(at.0) {
            Ok(view) => view,
            Err(reason) => return Ok(Err(reason)),
        };
        let end =
            at.0.checked_add(view.length as u64)
                .ok_or_else(|| Error::new("range_overflow", "leaf instruction overflows"))?;
        if decoded
            .range(at..)
            .next()
            .is_some_and(|(next, _)| next.0 < end)
        {
            return Ok(Err("overlapping_leaf_code"));
        }
        bytes += view.length;
        if bytes > 4096 {
            return Ok(Err("leaf_budget"));
        }
        let instruction = crate::lift::lift(&view);
        if instruction.unsupported.is_some() {
            return Ok(Err("unsupported_leaf_effect"));
        }
        match &instruction.control {
            Some(Control::Next { target }) => todo.push_back(*target),
            Some(Control::Branch {
                taken, fallthrough, ..
            }) => todo.extend([*taken, *fallthrough]),
            Some(Control::Jump {
                target: Expr::Constant { bits },
            }) if bits.width == 64 => todo.push_back(bits.value),
            Some(Control::Return { .. }) => returns += 1,
            Some(Control::Call { .. }) => return Ok(Err("nonleaf_call")),
            _ => return Ok(Err("unresolved_leaf_control")),
        }
        let mut blocks = vec![(&instruction.operations[..], 0usize)];
        while let Some((ops, depth)) = blocks.pop() {
            if depth > 8 || ops.len() > 256 {
                return Ok(Err("leaf_effect_limit"));
            }
            for op in ops {
                work.step()?;
                match op {
                    Operation::Atomic { .. }
                    | Operation::Fence { .. }
                    | Operation::Syscall { .. }
                    | Operation::Trap { .. } => return Ok(Err("ordered_leaf_effect")),
                    Operation::WriteRegister { slice, .. } => {
                        written.insert(slice.register);
                    }
                    Operation::Conditional {
                        then_ops, else_ops, ..
                    } => {
                        blocks.push((then_ops, depth + 1));
                        blocks.push((else_ops, depth + 1));
                    }
                    _ => (),
                }
            }
        }
        decoded.insert(
            at,
            LeafInstruction {
                location: view.location,
                hex: view.bytes,
                file_offset: view.file_offset.unwrap(),
            },
        );
    }
    if returns == 0 {
        return Ok(Err("no_leaf_return"));
    }
    let (artifact, mapping) = work.image.as_ref().unwrap().identity();
    Ok(Ok(LeafProof {
        entry:Location {space:"virtual".into(),address:target},artifact_sha256:artifact.into(),mapping_sha256:mapping.into(),instructions:decoded.into_values().collect(),written_registers:written,return_sites:returns,
        method:"complete reachable direct-control call-free code; no supported effect writes a preserved physical GPR; normal near-return continuation remains runtime-checked",
    }))
}
fn get(work: &mut Work<'_>, target: Address) -> Result<Option<Arc<LeafProof>>> {
    work.step()?;
    if work.image.is_none() {
        return Ok(None);
    }
    if let Some(proof) = work.leaf_cache.get(&target) {
        return Ok(proof.clone());
    }
    if work.leaf_cache.len() >= 32 {
        work.omitted_leaf_requests += 1;
        return Ok(None);
    }
    let result = match scan(work, target)? {
        Ok(proof) => Some(Arc::new(proof)),
        Err(reason) => {
            work.leaf_rejections.push(LeafRejection {
                entry: Location {
                    space: "virtual".into(),
                    address: target,
                },
                reason,
            });
            None
        }
    };
    work.leaf_cache.insert(target, result.clone());
    Ok(result)
}
pub(super) fn apply(
    work: &mut Work<'_>,
    value: &Value,
    source: &Location,
    state: &mut State,
) -> Result<Option<CallPreservation>> {
    let Some(values) = &value.values else {
        *state = State::default();
        return Ok(None);
    };
    let mut written = BTreeSet::new();
    if work.image.as_ref().is_none_or(|image| image.is_x86()) {
        written.insert(Register::Rsp);
    }
    for &target in values {
        let Some(proof) = get(work, Address(target))? else {
            *state = State::default();
            return Ok(None);
        };
        written.extend(&proof.written_registers);
    }
    let preserved_registers = state
        .registers
        .keys()
        .copied()
        .chain(state.slices.keys().map(|(r, _, _)| *r))
        .filter(|r| !written.contains(r))
        .collect::<BTreeSet<_>>();
    state.registers.retain(|r, _| !written.contains(r));
    state.slices.retain(|(r, _, _), _| !written.contains(r));
    state.flags.clear();
    Ok((!preserved_registers.is_empty()).then(|| CallPreservation {
        source: source.clone(),
        targets: values
            .iter()
            .map(|v| Location {
                space: source.space.clone(),
                address: Address(*v),
            })
            .collect(),
        preserved_registers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    fn raw(bytes: Vec<u8>) -> crate::Image {
        crate::Image::from_bytes(
            bytes,
            Some(crate::RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            crate::Limits::default(),
        )
        .unwrap()
    }
    #[test]
    fn leaf_scan_cancels_mid_body_and_rejects_resource_exhaustion() {
        let mut bytes = vec![0x90; 64];
        bytes.push(0xc3);
        let image = raw(bytes);
        let calls = Cell::new(0usize);
        let cancel = || {
            let n = calls.get() + 1;
            calls.set(n);
            n > 12
        };
        let mut work = Work::new(&cancel, None);
        work.image = Some(image::ImageMemory::new(&image, &mut work).unwrap());
        assert_eq!(
            get(&mut work, Address(0x1000)).unwrap_err().code,
            "cancelled"
        );
        let mut bytes = vec![0x90; 1024];
        bytes.push(0xc3);
        let image = raw(bytes);
        let cancel = || false;
        let mut work = Work::new(&cancel, None);
        work.image = Some(image::ImageMemory::new(&image, &mut work).unwrap());
        assert!(get(&mut work, Address(0x1000)).unwrap().is_none());
        assert_eq!(work.leaf_rejections[0].reason, "leaf_budget");
    }
}
