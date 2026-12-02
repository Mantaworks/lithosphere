//! Monotone finite-value propagation from the requested machine entry.
//! Unknown registers are top; an unreached program point is bottom, never an
//! uninitialized machine register. No C undefined-behavior assumptions apply.
use super::*;
use std::collections::VecDeque;

#[derive(Clone, Debug, Serialize)]
pub struct FlowEvidence {
    pub call_sites_with_preservation: usize,
    pub entry: Location,
    pub instruction_visits: usize,
    pub reached_instructions: usize,
    pub computed_edges: usize,
    pub call_sites_clobbered: usize,
    pub widened_program_points: usize,
    pub fixed_point: bool,
    pub reachable_jump_graph_closed: bool,
}
pub(super) struct Recovery {
    pub leaf_proofs: Vec<LeafProof>,
    pub call_preservations: Vec<CallPreservation>,
    pub proofs: Vec<Proof>,
    pub target_sets: Vec<TargetSetProof>,
    pub unresolved: Vec<Unresolved>,
    pub evidence: FlowEvidence,
}
fn join(a: &State, b: &State) -> State {
    State {
        registers: merge_values(&a.registers, &b.registers),
        slices: merge_values(&a.slices, &b.slices),
        flags: merge_values(&a.flags, &b.flags),
    }
}
fn widen_map<K: Ord>(old: &BTreeMap<K, Value>, next: &mut BTreeMap<K, Value>) {
    for (key, value) in next {
        if old.get(key) != Some(value) {
            *value = Value::unknown(value.width);
        }
    }
}
fn widen(old: &State, next: &mut State) {
    // Only growing facts become top. Stable loop invariants remain available.
    widen_map(&old.registers, &mut next.registers);
    widen_map(&old.slices, &mut next.slices);
    widen_map(&old.flags, &mut next.flags);
}
pub(super) fn recover(
    instructions: &[LiftedInstruction],
    index: &BTreeMap<Address, usize>,
    work: &mut Work<'_>,
) -> Result<Option<Recovery>> {
    let first = &instructions[0].location;
    let mut inputs = vec![None; instructions.len()];
    inputs[0] = Some(State::default()); // All initial machine facts unknown.
    let mut todo = VecDeque::from([0]);
    let mut queued = BTreeSet::from([0]);
    let mut targets = BTreeMap::new();
    let mut closed = true;
    let mut visits = 0;
    let mut calls = BTreeSet::new();
    let mut preserved = BTreeMap::new();
    let mut changes = vec![0usize; instructions.len()];
    let mut widened = BTreeSet::new();
    while let Some(n) = todo.pop_front() {
        queued.remove(&n);
        work.step()?;
        visits += 1;
        let instruction = &instructions[n];
        work.source = Some(instruction.location.clone());
        if instruction.unsupported.is_some() {
            return Ok(None);
        }
        let mut state = inputs[n].as_ref().unwrap().clone();
        let mut temps = BTreeMap::new();
        effects(&instruction.operations, &mut state, &mut temps, work, 0)?;
        let mut outgoing = vec![];
        match &instruction.control {
            Some(Control::Next { target }) => outgoing.push((*target, false)),
            Some(Control::Branch {
                taken, fallthrough, ..
            }) => {
                // Both branches remain possible; no condition is simplified.
                outgoing.extend([(*taken, false), (*fallthrough, false)]);
            }
            Some(Control::Jump { target } | Control::Call { target, .. }) => {
                let value = expression(target, &state, &temps, work, 0)?;
                if value.width != 64 {
                    return Err(Error::new(
                        "invalid_ir",
                        "computed control target is not64 bits",
                    ));
                }
                if !matches!(target, Expr::Constant { .. }) {
                    targets.insert(n, value.clone());
                }
                if let Some(Control::Call { return_to, .. }) = &instruction.control {
                    calls.insert(n);
                    if let Some(proof) =
                        preservation::apply(work, &value, &instruction.location, &mut state)?
                    {
                        preserved.insert(n, proof);
                    } else {
                        preserved.remove(&n);
                    }
                    outgoing.push((*return_to, false));
                } else if let Some(values) = value.values {
                    outgoing.extend(values.into_iter().map(|v| (Address(v), true)));
                } else {
                    closed = false;
                }
            }
            Some(Control::Return { .. }) => (),
            None => return Ok(None),
        }
        for (target, external_jump_allowed) in outgoing {
            work.step()?;
            let Some(&next) = index.get(&target) else {
                if !external_jump_allowed {
                    closed = false;
                }
                continue;
            };
            let mut next_state = inputs[next]
                .as_ref()
                .map_or_else(|| state.clone(), |old| join(old, &state));
            if changes[next] >= 8 {
                if let Some(old) = &inputs[next] {
                    let before = next_state.clone();
                    widen(old, &mut next_state);
                    if next_state != before {
                        widened.insert(next);
                    }
                }
            }
            if inputs[next].as_ref() != Some(&next_state) {
                changes[next] += 1;
                inputs[next] = Some(next_state);
                if queued.insert(next) {
                    todo.push_back(next);
                }
            }
        }
    }
    if !closed {
        // An unresolved jump could add an unseen predecessor anywhere. Keep
        // the independently valid local-block proofs; discard these facts.
        return Ok(None);
    }
    let mut proofs = vec![];
    let mut target_sets = vec![];
    let mut unresolved = vec![];
    let mut edge_count = 0;
    for (n, value) in targets {
        work.step()?;
        let instruction = &instructions[n];
        let Some(Control::Jump { target } | Control::Call { target, .. }) = &instruction.control
        else {
            unreachable!()
        };
        let original = target.clone();
        let Some(values) = value.values else {
            unresolved.push(Unresolved { source: instruction.location.clone(), original: target.clone(), reason: "entry-rooted flow retains unknown call target after all predecessor states join" });
            continue;
        };
        edge_count += values.len();
        if edge_count > 8192 {
            return Err(Error::new(
                "analysis_limit",
                "computed target report exceeds8192 candidates",
            ));
        }
        let targets: Vec<_> = values
            .into_iter()
            .map(|v| Location {
                space: first.space.clone(),
                address: Address(v),
            })
            .collect();
        let method = "entry-rooted finite bitvector worklist; joined predecessors and closed reachable jump graph at fixpoint; call facts survive only complete image-backed physical-GPR nonwrite proofs";
        if targets.len() == 1 {
            let target = targets.into_iter().next().unwrap();
            proofs.push(Proof {
                source: instruction.location.clone(),
                original,
                in_window: index.contains_key(&target.address),
                target,
                block_entry: first.clone(),
                method,
            });
        } else {
            target_sets.push(TargetSetProof {
                source: instruction.location.clone(),
                original,
                all_in_window: targets.iter().all(|t| index.contains_key(&t.address)),
                targets,
                block_entry: first.clone(),
                coverage: "complete_overapproximation_of_normal_targets",
                method,
            });
        }
    }
    Ok(Some(Recovery {
        leaf_proofs: preserved
            .values()
            .flat_map(|p| p.targets.iter().map(|t| t.address))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|at| {
                work.leaf_cache
                    .get(&at)
                    .and_then(|p| p.as_ref())
                    .map(|p| p.as_ref().clone())
            })
            .collect(),
        call_preservations: preserved.values().cloned().collect(),
        proofs,
        target_sets,
        unresolved,
        evidence: FlowEvidence {
            call_sites_with_preservation: preserved.len(),
            entry: first.clone(),
            instruction_visits: visits,
            reached_instructions: inputs.iter().filter(|s| s.is_some()).count(),
            computed_edges: edge_count,
            call_sites_clobbered: calls.len(),
            widened_program_points: widened.len(),
            fixed_point: true,
            reachable_jump_graph_closed: true,
        },
    }))
}
