//! Explicit reachable control flow, dominance and natural loops for bounded functions.
use crate::{ir::*, Address, Error, Location, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize)]
pub struct Block {
    pub id: usize,
    pub start: Location,
    pub instructions: Vec<usize>,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Loop {
    pub header: usize,
    pub latches: Vec<usize>,
    pub blocks: Vec<usize>,
    pub exits: Vec<(usize, usize)>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Graph {
    pub tail_transfers: Vec<crate::transfer::Proof>,
    pub control_guards: Vec<crate::control_recovery::GuardProof>,
    pub control_image_evidence: Option<crate::control_recovery::ImageEvidence>,
    pub control_flow_evidence: Option<crate::control_recovery::FlowEvidence>,
    pub control_leaf_proofs: Vec<crate::control_recovery::LeafProof>,
    pub call_preservations: Vec<crate::control_recovery::CallPreservation>,
    pub computed_targets: Vec<crate::control_recovery::Proof>,
    pub computed_target_sets: Vec<crate::control_recovery::TargetSetProof>,
    pub entry: usize,
    pub blocks: Vec<Block>,
    pub unreachable_instructions: Vec<usize>,
    pub dominators: Vec<BTreeSet<usize>>,
    pub immediate_dominators: Vec<Option<usize>>,
    pub dominance_frontiers: Vec<BTreeSet<usize>>,
    pub loops: Vec<Loop>,
    pub irreducible_components: Vec<Vec<usize>>,
}
fn constant_target(e: &Expr) -> Result<Address> {
    if let Expr::Constant {
        bits: Bits { width: 64, value },
    } = e
    {
        Ok(*value)
    } else {
        Err(Error::new(
            "unresolved_control_flow",
            "indirect targets require later target recovery",
        ))
    }
}
fn successors(
    i: &LiftedInstruction,
    calls: bool,
    proofs: &[crate::control_recovery::Proof],
    sets: &[crate::control_recovery::TargetSetProof],
) -> Result<Vec<Address>> {
    if let Some(reason) = &i.unsupported {
        return Err(Error::new("unsupported_decompilation", reason.clone()));
    }
    match &i.control {
        Some(Control::Next { target }) => {
            let end = i
                .location
                .address
                .0
                .checked_add((i.bytes.len() / 2) as u64)
                .ok_or_else(|| Error::new("invalid_ir", "instruction range overflows"))?;
            if target.0 != end {
                return Err(Error::new(
                    "invalid_ir",
                    "fallthrough differs from instruction extent",
                ));
            }
            Ok(vec![*target])
        }
        Some(Control::Jump { target }) => {
            if let Some(proof) = proofs.iter().find(|proof| proof.source == i.location) {
                Ok(vec![proof.target.address])
            } else if let Some(set) = sets.iter().find(|set| set.source == i.location) {
                Ok(set.targets.iter().map(|target| target.address).collect())
            } else {
                Ok(vec![constant_target(target)?])
            }
        }
        Some(Control::Branch {
            taken, fallthrough, ..
        }) => {
            if taken == fallthrough {
                Ok(vec![*taken])
            } else {
                Ok(vec![*taken, *fallthrough])
            }
        }
        Some(Control::Return { .. }) => Ok(vec![]),
        Some(Control::Call { return_to, .. }) if calls => {
            if i.location.address.0.checked_add((i.bytes.len() / 2) as u64) != Some(return_to.0) {
                return Err(Error::new(
                    "invalid_ir",
                    "call return address differs from instruction extent",
                ));
            }
            Ok(vec![*return_to])
        }
        Some(Control::Call { .. }) => Err(Error::new(
            "unsupported_decompilation",
            "call/ABI recovery belongs to P05",
        )),
        None => Err(Error::new("invalid_ir", "missing instruction control")),
    }
}
pub fn recover(instructions: &[LiftedInstruction]) -> Result<Graph> {
    recover_mode(instructions, false)
}
pub fn recover_in_image(
    image: &crate::Image,
    instructions: &[LiftedInstruction],
    cancel: &dyn Fn() -> bool,
) -> Result<Graph> {
    recover_context(instructions, false, Some(image), None, cancel)
}
pub(crate) fn recover_context(
    instructions: &[LiftedInstruction],
    calls: bool,
    image: Option<&crate::Image>,
    boundaries: Option<&crate::transfer::Boundaries>,
    cancel: &dyn Fn() -> bool,
) -> Result<Graph> {
    if cancel() {
        return Err(Error::new("cancelled", "CFG recovery cancelled"));
    }
    let computed = |i: &LiftedInstruction| match &i.control {
        Some(Control::Jump { target }) => !matches!(target, Expr::Constant { .. }),
        Some(Control::Call { target, .. }) if calls => !matches!(target, Expr::Constant { .. }),
        _ => false,
    };
    let has_computed = instructions.iter().any(computed);
    // A wide byte window can include another function after this entry's
    // closed direct graph. Dead computed edges must not consume target-recovery
    // work or add proofs to a closed root. Reachable computed calls still need
    // their proof path: direct CFG construction follows only their continuation.
    let direct = if has_computed {
        recover_direct(instructions, calls, &[], &[], boundaries, image).ok()
    } else {
        None
    };
    let reachable = direct.as_ref().map(|graph| {
        graph
            .blocks
            .iter()
            .flat_map(|b| b.instructions.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|n| instructions[n].clone())
            .collect::<Vec<_>>()
    });
    let direct = direct.filter(|graph| {
        graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .all(|&n| !computed(&instructions[n]))
    });
    let graph = if let Some(graph) = direct {
        graph
    } else if has_computed {
        let candidates = reachable.as_deref().unwrap_or(instructions);
        let resolution = if let Some(image) = image {
            crate::control_recovery::in_image(image, candidates, cancel)?
        } else {
            crate::control_recovery::constants(candidates, cancel)?
        };
        let mut graph = recover_direct(
            instructions,
            calls,
            &resolution.proofs,
            &resolution.target_sets,
            boundaries,
            image,
        )?;
        graph.control_guards = resolution.guards;
        graph.computed_targets = resolution.proofs;
        graph.computed_target_sets = resolution.target_sets;
        graph.control_image_evidence = resolution.image_evidence;
        graph.control_flow_evidence = resolution.flow_evidence;
        graph.control_leaf_proofs = resolution.leaf_proofs;
        graph.call_preservations = resolution.call_preservations;
        graph
    } else {
        recover_direct(instructions, calls, &[], &[], boundaries, image)?
    };
    if let Some(image) = image {
        crate::control_recovery::validate_code(image, instructions, &graph, cancel)?;
    }
    Ok(graph)
}
fn recover_mode(instructions: &[LiftedInstruction], calls: bool) -> Result<Graph> {
    recover_context(instructions, calls, None, None, &|| false)
}

pub(crate) fn recover_direct(
    instructions: &[LiftedInstruction],
    calls: bool,
    proofs: &[crate::control_recovery::Proof],
    sets: &[crate::control_recovery::TargetSetProof],
    boundaries: Option<&crate::transfer::Boundaries>,
    image: Option<&crate::Image>,
) -> Result<Graph> {
    let first = instructions
        .first()
        .ok_or_else(|| Error::new("empty_ir", "no function instructions"))?;
    if instructions.len() > 4096 {
        return Err(Error::new(
            "analysis_limit",
            "CFG input exceeds 4096 instructions",
        ));
    }
    let mut index = BTreeMap::new();
    let mut previous_end = None;
    for (n, i) in instructions.iter().enumerate() {
        if i.location.space != first.location.space
            || index.insert(i.location.address.0, n).is_some()
        {
            return Err(Error::new(
                "invalid_ir",
                "duplicate or mixed instruction locations",
            ));
        }
        if i.bytes.is_empty() || i.bytes.len() % 2 != 0 {
            return Err(Error::new(
                "invalid_ir",
                "instruction has no complete byte extent",
            ));
        }
        if previous_end.is_some_and(|end| i.location.address.0 < end) {
            return Err(Error::new(
                "overlapping_code",
                "overlapping or unsorted instruction ranges need explicit recovery",
            ));
        }
        previous_end = i.location.address.0.checked_add((i.bytes.len() / 2) as u64);
        if previous_end.is_none() {
            return Err(Error::new("invalid_ir", "instruction extent overflows"));
        }
    }
    let mut reached = BTreeSet::new();
    let mut edges = BTreeMap::new();
    let mut todo = VecDeque::from([0]);
    let mut leaders = BTreeSet::from([0]);
    let mut tail_transfers = BTreeMap::new();
    while let Some(n) = todo.pop_front() {
        if !reached.insert(n) {
            continue;
        }
        let targets = successors(&instructions[n], calls, proofs, sets)?;
        let mut outgoing = vec![];
        let mut declared = vec![];
        if let Some(boundaries) = boundaries {
            for &target in &targets {
                if target != first.location.address {
                    if let Some(boundary) = boundaries.verified(
                        &Location {
                            space: first.location.space.clone(),
                            address: target,
                        },
                        image,
                    )? {
                        declared.push(boundary);
                    }
                }
            }
        }
        if !declared.is_empty() {
            let continuation = matches!(instructions[n].control, Some(Control::Call { .. }));
            let Some(target) = instructions[n]
                .control
                .as_ref()
                .and_then(crate::transfer::target_expression)
            else {
                return Err(Error::new("unsupported_tail_branch","conditional/fallthrough transfer across a declared function boundary requires explicit recovery"));
            };
            if !calls {
                return Err(Error::new(
                    "program_required",
                    "declared inter-function transfer requires program reconstruction",
                ));
            }
            if declared.len() != targets.len() {
                return Err(Error::new(
                    "incomplete_control_flow",
                    "mixed local/external dispatch or transfer without program context",
                ));
            }
            let candidate = declared.iter().any(|b| {
                matches!(
                    b.authority,
                    crate::transfer::Authority::EncodedCallCandidate { .. }
                )
            });
            if continuation && candidate {
                return Err(Error::new(
                    "unsupported_tail_branch",
                    "a candidate entry is insufficient to split a call continuation",
                ));
            }
            tail_transfers.insert(n,crate::transfer::Proof{source:instructions[n].location.clone(),original:target,targets:declared.into_iter().cloned().collect(),method:if continuation {"encoded call continuation enters a declared function; transfer occurs only after the call returns"} else if candidate {"complete jump targets have reached encoded-call candidate witnesses; machine state transfers without ABI/source-boundary certainty"} else {"complete jump targets are declared function entries; no call push or return is synthesized"}});
            edges.insert(n, outgoing);
            continue;
        }
        for target in targets {
            let &next = index.get(&target.0).ok_or_else(|| {
                Error::new(
                    "incomplete_control_flow",
                    format!("edge to {target} is outside instruction boundaries/window"),
                )
            })?;
            outgoing.push(next);
            todo.push_back(next);
            if !matches!(instructions[n].control, Some(Control::Next { .. })) {
                leaders.insert(next);
            }
        }
        edges.insert(n, outgoing);
    }
    // Any node with multiple incoming instruction edges begins a block.
    let mut incoming: BTreeMap<usize, usize> = BTreeMap::new();
    for targets in edges.values() {
        for &target in targets {
            *incoming.entry(target).or_default() += 1;
        }
    }
    leaders.extend(
        incoming
            .into_iter()
            .filter_map(|(n, count)| (count > 1).then_some(n)),
    );
    leaders.retain(|n| reached.contains(n));
    if leaders.len() > 512 {
        return Err(Error::new(
            "analysis_limit",
            "CFG exceeds the initial 512-block budget",
        ));
    }
    let mut blocks = vec![];
    let mut owner = BTreeMap::new();
    for leader in leaders.iter().copied() {
        let id = blocks.len();
        let mut n = leader;
        let mut body = vec![];
        loop {
            if owner.insert(n, id).is_some() {
                return Err(Error::new(
                    "invalid_cfg",
                    "instruction assigned to two blocks",
                ));
            }
            body.push(n);
            let targets = &edges[&n];
            if !matches!(instructions[n].control, Some(Control::Next { .. }))
                || targets.len() != 1
                || leaders.contains(&targets[0])
            {
                break;
            }
            n = targets[0];
        }
        blocks.push(Block {
            id,
            start: instructions[leader].location.clone(),
            instructions: body,
            predecessors: vec![],
            successors: vec![],
        });
    }
    if owner.len() != reached.len() {
        return Err(Error::new(
            "invalid_cfg",
            "reachable instruction has no basic block",
        ));
    }
    for block in &mut blocks {
        block.successors = edges[block.instructions.last().unwrap()]
            .iter()
            .map(|n| owner[n])
            .collect();
    }
    for from in 0..blocks.len() {
        for to in blocks[from].successors.clone() {
            blocks[to].predecessors.push(from);
        }
    }
    let entry = owner[&0];
    let unreachable_instructions = (0..instructions.len())
        .filter(|n| !reached.contains(n))
        .collect();
    let dominators = dominance(&blocks, entry)?;
    let immediate_dominators: Vec<_> = (0..blocks.len())
        .map(|n| {
            if n == entry {
                None
            } else {
                dominators[n]
                    .iter()
                    .filter(|&&d| d != n)
                    .max_by_key(|&&d| dominators[d].len())
                    .copied()
            }
        })
        .collect();
    let mut dominance_frontiers = vec![BTreeSet::new(); blocks.len()];
    for block in &blocks {
        // The original entry also has the implicit caller edge.
        if block.predecessors.len() < 2 && (block.id != entry || block.predecessors.is_empty()) {
            continue;
        }
        for &pred in &block.predecessors {
            let mut runner = Some(pred);
            let mut iterations = 0;
            while runner != immediate_dominators[block.id] {
                let Some(n) = runner else {
                    return Err(Error::new("invalid_cfg", "broken dominator chain"));
                };
                dominance_frontiers[n].insert(block.id);
                runner = immediate_dominators[n];
                iterations += 1;
                if iterations > blocks.len() {
                    return Err(Error::new("invalid_cfg", "dominator chain cycle"));
                }
            }
        }
    }
    let loops = natural_loops(&blocks, &dominators);
    let irreducible_components = irreducible(&blocks, entry, &dominators);
    let graph = Graph {
        tail_transfers: tail_transfers.into_values().collect(),
        control_guards: vec![],
        control_image_evidence: None,
        control_flow_evidence: None,
        control_leaf_proofs: vec![],
        call_preservations: vec![],
        computed_targets: vec![],
        computed_target_sets: vec![],
        entry,
        blocks,
        unreachable_instructions,
        dominators,
        immediate_dominators,
        dominance_frontiers,
        loops,
        irreducible_components,
    };
    verify(&graph)?;
    Ok(graph)
}
fn dominance(blocks: &[Block], entry: usize) -> Result<Vec<BTreeSet<usize>>> {
    let all: BTreeSet<_> = (0..blocks.len()).collect();
    let mut dom = vec![all; blocks.len()];
    dom[entry] = BTreeSet::from([entry]);
    for _ in 0..=blocks.len() {
        let mut changed = false;
        for block in blocks {
            if block.id == entry {
                continue;
            }
            let first = *block.predecessors.first().ok_or_else(|| {
                Error::new(
                    "invalid_cfg",
                    "reachable non-entry block has no predecessor",
                )
            })?;
            let mut next = dom[first].clone();
            for &pred in &block.predecessors[1..] {
                next = next.intersection(&dom[pred]).copied().collect();
            }
            next.insert(block.id);
            if next != dom[block.id] {
                dom[block.id] = next;
                changed = true;
            }
        }
        if !changed {
            return Ok(dom);
        }
    }
    Err(Error::new(
        "analysis_limit",
        "dominance did not converge within block budget",
    ))
}
fn natural_loops(blocks: &[Block], dom: &[BTreeSet<usize>]) -> Vec<Loop> {
    let mut headers: BTreeMap<usize, (BTreeSet<usize>, BTreeSet<usize>)> = BTreeMap::new();
    for tail in blocks {
        for &header in &tail.successors {
            if !dom[tail.id].contains(&header) {
                continue;
            }
            let (latches, body) = headers.entry(header).or_default();
            latches.insert(tail.id);
            body.insert(header);
            let mut todo = vec![tail.id];
            while let Some(n) = todo.pop() {
                if body.insert(n) {
                    todo.extend(blocks[n].predecessors.iter().copied());
                }
            }
        }
    }
    headers
        .into_iter()
        .map(|(header, (latches, body))| {
            let exits = body
                .iter()
                .flat_map(|&from| {
                    blocks[from]
                        .successors
                        .iter()
                        .filter(|to| !body.contains(to))
                        .map(move |&to| (from, to))
                })
                .collect();
            Loop {
                header,
                latches: latches.into_iter().collect(),
                blocks: body.into_iter().collect(),
                exits,
            }
        })
        .collect()
}
fn irreducible(blocks: &[Block], entry: usize, dom: &[BTreeSet<usize>]) -> Vec<Vec<usize>> {
    // Small bounded graphs: mutual reachability forms SCCs without recursive stacks.
    let reach: Vec<_> = (0..blocks.len())
        .map(|start| {
            let mut seen = BTreeSet::new();
            let mut todo = vec![start];
            while let Some(n) = todo.pop() {
                if seen.insert(n) {
                    todo.extend(blocks[n].successors.iter().copied());
                }
            }
            seen
        })
        .collect();
    let mut visited = BTreeSet::new();
    let mut result = vec![];
    for start in 0..blocks.len() {
        if visited.contains(&start) {
            continue;
        }
        let component: BTreeSet<_> = reach[start]
            .iter()
            .copied()
            .filter(|&n| reach[n].contains(&start))
            .collect();
        visited.extend(component.iter().copied());
        if component.len() == 1 && !blocks[start].successors.contains(&start) {
            continue;
        }
        let entries: BTreeSet<_> = component
            .iter()
            .copied()
            .filter(|&n| {
                n == entry
                    || blocks[n]
                        .predecessors
                        .iter()
                        .any(|p| !component.contains(p))
            })
            .collect();
        if entries.len() != 1
            || !component
                .iter()
                .all(|n| dom[*n].contains(entries.first().unwrap()))
        {
            result.push(component.into_iter().collect());
        }
    }
    result
}
pub fn verify(graph: &Graph) -> Result<()> {
    if graph.entry >= graph.blocks.len()
        || graph.dominators.len() != graph.blocks.len()
        || graph.immediate_dominators.len() != graph.blocks.len()
        || graph.dominance_frontiers.len() != graph.blocks.len()
    {
        return Err(Error::new(
            "invalid_cfg",
            "graph identity/dominance dimensions differ",
        ));
    }
    for (id, block) in graph.blocks.iter().enumerate() {
        if block.id != id
            || block.instructions.is_empty()
            || !graph.dominators[id].contains(&id)
            || !graph.dominators[id].contains(&graph.entry)
        {
            return Err(Error::new(
                "invalid_cfg",
                "block/dominance invariant failed",
            ));
        }
        let successors: BTreeSet<_> = block.successors.iter().copied().collect();
        let predecessors: BTreeSet<_> = block.predecessors.iter().copied().collect();
        if successors.len() != block.successors.len()
            || predecessors.len() != block.predecessors.len()
        {
            return Err(Error::new("invalid_cfg", "duplicate graph edges"));
        }
        for &to in &block.successors {
            if to >= graph.blocks.len() || !graph.blocks[to].predecessors.contains(&id) {
                return Err(Error::new(
                    "invalid_cfg",
                    "successor/predecessor disagreement",
                ));
            }
        }
        for &from in &block.predecessors {
            if from >= graph.blocks.len() || !graph.blocks[from].successors.contains(&id) {
                return Err(Error::new(
                    "invalid_cfg",
                    "predecessor/successor disagreement",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod transfer_tests {
    use super::*;
    use crate::{
        transfer::{Authority, Boundaries, Boundary},
        Image, Limits, RawConfig,
    };
    fn at(address: u64) -> Location {
        Location {
            space: "virtual".into(),
            address: Address(address),
        }
    }
    fn code(bytes: &[u8]) -> Vec<LiftedInstruction> {
        let image = Image::from_bytes(
            bytes.to_vec(),
            Some(RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            Limits::default(),
        )
        .unwrap();
        crate::decode(&image, &at(0x1000), bytes.len(), 1024)
            .unwrap()
            .iter()
            .map(crate::lift::lift)
            .collect()
    }
    fn boundaries(targets: &[u64]) -> Boundaries {
        Boundaries::new(
            "virtual",
            targets.iter().map(|&target| Boundary {
                entry: at(target),
                authority: Authority::ExplicitEntry,
            }),
            &|| false,
        )
        .unwrap()
    }
    #[test]
    fn only_declared_jump_entries_form_external_terminal_edges() {
        let instructions = code(&[0xe9, 11, 0, 0, 0]);
        assert_eq!(
            recover_context(&instructions, true, None, None, &|| false)
                .unwrap_err()
                .code,
            "incomplete_control_flow"
        );
        let heads = boundaries(&[0x1010]);
        let graph = recover_context(&instructions, true, None, Some(&heads), &|| false).unwrap();
        assert_eq!(graph.blocks.len(), 1);
        assert!(graph.blocks[0].successors.is_empty());
        assert_eq!(graph.tail_transfers.len(), 1);
        assert_eq!(graph.tail_transfers[0].targets[0].entry, at(0x1010));
        let mut bytes = vec![0xe9, 11, 0, 0, 0];
        bytes.extend([0x90; 11]);
        bytes.push(0xc3);
        let graph = recover_context(&code(&bytes), true, None, Some(&heads), &|| false).unwrap();
        assert_eq!(graph.blocks.len(), 1);
        assert_eq!(graph.tail_transfers.len(), 1);
        assert!(!graph.unreachable_instructions.is_empty());
    }
    #[test]
    fn boundary_context_rejects_mixed_dispatch_and_cross_space_claims() {
        let mut instructions = code(&[0xff, 0xe0]);
        instructions[0].operations.push(Operation::Conditional {
            condition: Expr::Flag { flag: Flag::Cf },
            then_ops: vec![Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rax),
                value: Expr::constant(64, 0x1010),
            }],
            else_ops: vec![Operation::WriteRegister {
                slice: RegisterSlice::full(Register::Rax),
                value: Expr::constant(64, 0x1020),
            }],
        });
        let heads = boundaries(&[0x1010, 0x1020]);
        let graph = recover_context(&instructions, true, None, Some(&heads), &|| false).unwrap();
        assert_eq!(graph.tail_transfers[0].targets.len(), 2);
        let mut local = code(&[0xc3]);
        local[0].location = at(0x1010);
        instructions.extend(local);
        let heads = boundaries(&[0x1020]);
        assert_eq!(
            recover_context(&instructions, true, None, Some(&heads), &|| false)
                .unwrap_err()
                .code,
            "incomplete_control_flow"
        );
        let invalid = Boundary {
            entry: Location {
                space: "other".into(),
                address: Address(1),
            },
            authority: Authority::ExplicitEntry,
        };
        assert!(Boundaries::new("virtual", [invalid], &|| false).is_err());
    }
}
