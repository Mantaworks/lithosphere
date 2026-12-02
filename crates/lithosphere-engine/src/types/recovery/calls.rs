//! Candidate-specific contracts for complete finite machine CALL target sets.
use super::*;

#[derive(Clone, Debug, Serialize)]
pub struct CallCandidate {
    pub target: Location,
    pub summary_available: bool,
    pub arguments: Vec<CallArgument>,
    pub return_claims: Vec<Claim>,
}
fn targets(f: &ssa::Function, target: usize, source: &Source) -> Option<Vec<Location>> {
    crate::program::call_targets(f, source, target)
        .filter(|targets| !targets.is_empty() && targets.len() <= 256)
}
pub(super) fn entries(
    f: &ssa::Function,
    target: usize,
    source: &Source,
    entries: &BTreeMap<(String, Address), usize>,
) -> Vec<Option<usize>> {
    targets(f, target, source).map_or_else(
        || vec![None],
        |targets| {
            targets
                .iter()
                .map(|at| entries.get(&address_key(at)).copied())
                .collect()
        },
    )
}
pub(super) fn requirements(
    f: &ssa::Function,
    candidates: &[Option<usize>],
    needed: &[BTreeMap<Register, u8>],
    work: &mut Work<'_>,
) -> Result<BTreeMap<Register, u8>> {
    let mut out = BTreeMap::<Register, u8>::new();
    for candidate in candidates {
        if !work.step()? {
            break;
        }
        let requirements = candidate.map_or_else(
            || {
                profile(f)
                    .arguments()
                    .iter()
                    .copied()
                    .map(|r| (r, 64))
                    .collect()
            },
            |j| needed[j].clone(),
        );
        for (register, width) in requirements {
            out.entry(register)
                .and_modify(|w| *w = (*w).max(width))
                .or_insert(width);
        }
    }
    Ok(out)
}
pub(super) struct Context<'a> {
    pub entries: &'a BTreeMap<(String, Address), usize>,
    pub needed: &'a [BTreeMap<Register, u8>],
    pub signatures: &'a [Vec<Signature>],
    pub returns: &'a [BTreeSet<Claim>],
    pub catalogs: &'a BTreeMap<String, Catalog>,
}
pub(super) fn inspect(
    f: &ssa::Function,
    context: &Context<'_>,
    claims: &mut [BTreeSet<Claim>],
    work: &mut Work<'_>,
) -> Result<Vec<Call>> {
    let mut out = vec![];
    let Some(memory) = &f.memory else {
        return Ok(out);
    };
    let mut result_nodes = BTreeMap::<usize, Vec<usize>>::new();
    for node in &f.nodes {
        if !work.step()? {
            break;
        }
        if let Value::CallRegister { version, register } = node.value {
            if register != f.architecture.result() {
                continue;
            }
            result_nodes.entry(version).or_default().push(node.id);
        }
    }
    for version in &memory.versions {
        let memory::Kind::Call {
            target,
            registers,
            source,
            ..
        } = &version.effect
        else {
            continue;
        };
        if !work.step()? {
            break;
        }
        let targets = targets(f, *target, source);
        let target_count = targets.as_ref().map_or(0, Vec::len);
        let indices = entries(f, *target, source, context.entries);
        let mut candidates = vec![];
        let mut merged = BTreeMap::<Register, CallArgument>::new();
        if let Some(targets) = &targets {
            for at in targets {
                if !work.step()? {
                    break;
                }
                let j = context.entries.get(&address_key(at)).copied();
                let regs = requirements(f, &[j], context.needed, work)?;
                let mut arguments = vec![];
                for register in regs.keys() {
                    let Some(&value) = registers.get(register) else {
                        continue;
                    };
                    let mut argument_claims = BTreeSet::new();
                    if let Some(j) = j {
                        for signature in &context.signatures[j] {
                            for binding in &signature.bindings {
                                if !work.step()? {
                                    break;
                                }
                                if binding.pieces.iter().any(|p| p.register == *register) {
                                    let c = claim(
                                        &binding.ty,
                                        signature.authority.clone(),
                                        "callee parameter contract",
                                    );
                                    claims[value].insert(c.clone());
                                    argument_claims.insert(c);
                                }
                            }
                        }
                    }
                    let aggregate = merged.entry(*register).or_insert_with(|| CallArgument {
                        register: *register,
                        value,
                        claims: vec![],
                    });
                    aggregate.claims.extend(argument_claims.iter().cloned());
                    arguments.push(CallArgument {
                        register: *register,
                        value,
                        claims: argument_claims.into_iter().collect(),
                    });
                }
                let return_claims: Vec<_> =
                    j.map_or_else(Vec::new, |j| context.returns[j].iter().cloned().collect());
                // Only scalar INTEGER/pointer results bind to RAX here. Aggregate,
                // SSE and void contracts remain candidate declarations.
                for c in &return_claims {
                    if !work.step()? {
                        break;
                    }
                    let scalar = catalog(context.catalogs, &c.ty)
                        .and_then(|cat| cat.resolve(&c.ty).ok())
                        .is_some_and(|t| {
                            matches!(
                                t.kind,
                                Kind::Boolean
                                    | Kind::Pointer { .. }
                                    | Kind::Integer { bits: 1..=64, .. }
                            )
                        });
                    if scalar {
                        for &id in result_nodes.get(&version.id).into_iter().flatten() {
                            if !work.step()? {
                                break;
                            }
                            claims[id].insert(claim(
                                &c.ty,
                                c.authority.clone(),
                                "callee candidate return contract",
                            ));
                        }
                    }
                }
                candidates.push(CallCandidate {
                    target: at.clone(),
                    summary_available: j.is_some(),
                    arguments,
                    return_claims,
                });
            }
        } else {
            for (register, _) in requirements(f, &indices, context.needed, work)? {
                if let Some(&value) = registers.get(&register) {
                    merged.insert(
                        register,
                        CallArgument {
                            register,
                            value,
                            claims: vec![],
                        },
                    );
                }
            }
        }
        for argument in merged.values_mut() {
            argument.claims = argument
                .claims
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        out.push(Call {
            source: source.clone(),
            target: targets
                .as_ref()
                .filter(|t| t.len() == 1)
                .map(|t| t[0].clone()),
            arguments: merged.into_values().collect(),
            summary_available: targets
                .as_ref()
                .is_some_and(|t| !t.is_empty() && candidates.len() == t.len())
                && candidates.iter().all(|c| c.summary_available),
            complete_targets: targets.is_some(),
            target_count,
            omitted_candidates: target_count.saturating_sub(candidates.len()),
            candidates,
        });
    }
    Ok(out)
}
