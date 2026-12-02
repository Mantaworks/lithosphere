//! Evidence-preserving type/variable recovery over the actual machine SSA.
use super::{declarations, dwarf, Authority, Catalog, Kind, Origin, Type, TypeId};
use crate::{
    high::{Source, Value},
    ir::{mask, Binary, Register, Unary},
    memory, ssa, Address, Error, Location, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
mod calls;
mod tails;
pub use calls::CallCandidate;
pub use tails::{TailCandidate, TailFrame, TailTransfer};
fn profile(f: &ssa::Function) -> crate::abi::Profile {
    crate::abi::Profile::from_name(f.abi).expect("function ABI verified before type recovery")
}
const MAX_WORK: usize = 1_000_000;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hint {
    pub entry: Location,
    pub declaration: String,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    pub ty: TypeId,
    pub authority: Authority,
    pub reason: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Signature {
    pub ty: TypeId,
    pub authority: Authority,
    pub authored: Option<String>,
    pub bindings: Vec<Binding>,
    pub binding_diagnostic: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Piece {
    pub register: Register,
    pub value_bit_offset: u16,
    pub bits: u16,
}
#[derive(Clone, Debug, Serialize)]
pub struct Binding {
    pub index: usize,
    pub name: Option<String>,
    pub ty: TypeId,
    pub storage: String,
    pub pieces: Vec<Piece>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Input {
    pub register: Register,
    pub required_bits: u8,
    pub source_name: Option<String>,
    pub inferred_type: TypeId,
    pub claims: Vec<Claim>,
    pub used_as_address: bool,
    pub signed_operations: bool,
    pub unsigned_operations: bool,
    pub evidence: Vec<Source>,
}
#[derive(Clone, Debug, Serialize)]
pub struct KnownBits {
    pub zero: Address,
    pub one: Address,
    pub unsigned_min: Address,
    pub unsigned_max: Address,
}
#[derive(Clone, Debug, Serialize)]
pub struct RecoveredValue {
    pub id: usize,
    pub width: u8,
    pub name: String,
    pub known: KnownBits,
    pub claims: Vec<Claim>,
    pub evidence: Vec<Source>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Access {
    pub value: usize,
    pub width: u8,
    pub write: bool,
    pub base_register: Option<Register>,
    pub byte_offset: Option<String>,
    pub index_scale: Option<Address>,
    pub index_value: Option<usize>,
    pub evidence: Vec<Source>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Local {
    pub name: String,
    pub byte_offset: String,
    pub width: u8,
    pub saved_register: Option<Register>,
    pub reads: Vec<Source>,
    pub writes: Vec<Source>,
}
#[derive(Clone, Debug, Serialize)]
pub struct CallArgument {
    pub register: Register,
    pub value: usize,
    pub claims: Vec<Claim>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Call {
    pub source: Source,
    pub target: Option<Location>,
    pub arguments: Vec<CallArgument>,
    pub summary_available: bool,
    pub complete_targets: bool,
    pub target_count: usize,
    pub omitted_candidates: usize,
    pub candidates: Vec<CallCandidate>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Conflict {
    pub code: String,
    pub entry: Location,
    pub register: Option<Register>,
    pub declarations: Vec<TypeId>,
    pub message: String,
    pub action: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Function {
    pub entry: Location,
    pub source_name: Option<String>,
    pub signatures: Vec<Signature>,
    pub inputs: Vec<Input>,
    pub locals: Vec<Local>,
    pub accesses: Vec<Access>,
    pub calls: Vec<Call>,
    pub tail_transfers: Vec<TailTransfer>,
    pub return_claims: Vec<Claim>,
    pub values: Vec<RecoveredValue>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Recovery {
    pub artifact_identity: String,
    pub functions: Vec<Function>,
    pub catalogs: BTreeMap<String, Catalog>,
    pub conflicts: Vec<Conflict>,
    pub complete: bool,
    pub work_items: usize,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}
struct Work<'a> {
    cancelled: &'a dyn Fn() -> bool,
    items: usize,
    complete: bool,
}
impl Work<'_> {
    fn step(&mut self) -> Result<bool> {
        if (self.cancelled)() {
            return Err(Error::new("cancelled", "type recovery cancelled"));
        }
        if self.items >= MAX_WORK {
            self.complete = false;
            return Ok(false);
        }
        self.items += 1;
        Ok(true)
    }
}
fn address_key(at: &Location) -> (String, Address) {
    (at.space.clone(), at.address)
}
fn catalog<'a>(catalogs: &'a BTreeMap<String, Catalog>, ty: &str) -> Option<&'a Catalog> {
    catalogs.values().find(|c| c.types.contains_key(ty))
}
fn claim(ty: &str, authority: Authority, reason: &str) -> Claim {
    Claim {
        ty: ty.into(),
        authority,
        reason: reason.into(),
    }
}
fn integer_chunks(
    c: &Catalog,
    ty: &str,
    seen: &mut BTreeSet<String>,
    depth: usize,
) -> Option<(u64, u64)> {
    if depth > 64 || !seen.insert(ty.into()) {
        return None;
    }
    let t = c.resolve(ty).ok()?;
    let layout = c.layout(&t.id).ok()??;
    let result = match &t.kind {
        Kind::Boolean | Kind::Integer { .. } | Kind::Pointer { .. } | Kind::Enumeration { .. }
            if layout.size.0 <= 8 =>
        {
            Some((layout.size.0, layout.size.0.next_power_of_two().min(8)))
        }
        Kind::Aggregate {
            members,
            declaration_only: false,
            ..
        } => {
            let mut align = 1;
            for m in members {
                let (_, a) = integer_chunks(c, &m.ty, seen, depth + 1)?;
                if m.byte_offset?.0 % a != 0 && m.bit_size.is_none() {
                    return None;
                }
                align = align.max(a);
            }
            Some((layout.size.0, align))
        }
        Kind::Array {
            element,
            count: Some(_),
        } => {
            let (_, align) = integer_chunks(c, element, seen, depth + 1)?;
            Some((layout.size.0, align))
        }
        _ => None,
    };
    seen.remove(ty);
    result
}
/// Only the INTEGER register class is bound here; unrepresented SSE/stack bindings stay explicit.
fn bindings(c: &Catalog, ty: &str) -> (Vec<Binding>, Option<String>) {
    let Ok(t) = c.resolve(ty) else {
        return (vec![], Some("unresolved signature".into()));
    };
    let Kind::Function {
        parameters, result, ..
    } = &t.kind
    else {
        return (
            vec![],
            Some("declaration is not a function signature".into()),
        );
    };
    let abi = crate::abi::Profile::for_layout(&c.target).expect("validated target layout");
    let arguments = abi.arguments();
    let mut register = 0usize;
    if let Ok(result) = c.resolve(result) {
        if let Kind::Aggregate { .. } = &result.kind {
            match integer_chunks(c, &result.id, &mut BTreeSet::new(), 0) {
                Some((size, _))
                    if (abi == crate::abi::Profile::WindowsX64
                        && !matches!(size, 1 | 2 | 4 | 8))
                        || (abi.architecture().is_x86() && size > 16) =>
                {
                    register = 1
                }
                Some(_) => (),
                None => {
                    return (
                        vec![],
                        Some("return classification needs a non-INTEGER ABI class".into()),
                    )
                }
            }
        }
    }
    let mut out = vec![];
    let mut diagnostic = None;
    for (index, p) in parameters.iter().enumerate() {
        let mut binding = Binding {
            index,
            name: p.name.clone(),
            ty: p.ty.clone(),
            storage: "unavailable".into(),
            pieces: vec![],
        };
        match integer_chunks(c, &p.ty, &mut BTreeSet::new(), 0) {
            Some((size, align))
                if size > 0
                    && size <= 16
                    && (abi != crate::abi::Profile::WindowsX64
                        || matches!(size, 1 | 2 | 4 | 8)) =>
            {
                if !abi.architecture().is_x86()
                    && abi != crate::abi::Profile::DarwinArm64
                    && align == 16
                {
                    register = (register + 1) & !1;
                }
                let n = size.div_ceil(8) as usize;
                if register + n <= arguments.len() {
                    binding.storage = "gpr".into();
                    for chunk in 0..n {
                        binding.pieces.push(Piece {
                            register: arguments[register + chunk],
                            value_bit_offset: (chunk * 64) as u16,
                            bits: ((size - chunk as u64 * 8).min(8) * 8) as u16,
                        });
                    }
                    register += n;
                } else {
                    binding.storage = "stack".into();
                    if !abi.architecture().is_x86() {
                        register = arguments.len();
                    }
                }
            }
            Some((size, _)) if size > 16 || abi == crate::abi::Profile::WindowsX64 => {
                if abi == crate::abi::Profile::SysvX86_64
                    || abi == crate::abi::Profile::DarwinX86_64
                {
                    binding.storage = "stack".into();
                } else {
                    binding.storage = if register < arguments.len() {
                        register += 1;
                        "indirect_gpr"
                    } else {
                        "indirect_stack"
                    }
                    .into();
                    diagnostic=Some(format!("parameter{index} is passed indirectly; source aggregate-to-pointer pieces remain unavailable"));
                }
            }
            _ => {
                diagnostic=Some(format!("parameter{index} needs an unsupported ABI class; following register bindings remain unavailable"));
                out.push(binding);
                break;
            }
        }
        out.push(binding);
    }
    (out, diagnostic)
}
fn signature(c: &Catalog, ty: TypeId, authority: Authority, authored: Option<String>) -> Signature {
    let (bindings, binding_diagnostic) = bindings(c, &ty);
    Signature {
        ty,
        authority,
        authored,
        bindings,
        binding_diagnostic,
    }
}
/// Recover bounded concepts without modifying SSA, memory order, or emitted machine reconstruction.
pub fn recover(
    artifact_identity: &str,
    functions: &[&ssa::Function],
    hints: &[Hint],
    debug: Option<&dwarf::DebugInfo>,
    cancelled: &impl Fn() -> bool,
) -> Result<Recovery> {
    if artifact_identity.is_empty()
        || artifact_identity.len() > 128
        || !artifact_identity
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::new(
            "type_recovery_identity",
            "bounded immutable artifact identity is required",
        ));
    }
    if functions.is_empty() || functions.len() > 32 || hints.len() > 256 {
        return Err(Error::new(
            "type_recovery_limit",
            "requires1..32 functions and at most256 declarations",
        ));
    }
    for function in functions {
        ssa::verify(function)?;
    }
    let unique: BTreeSet<_> = functions.iter().map(|f| address_key(&f.entry)).collect();
    if unique.len() != functions.len() {
        return Err(Error::new(
            "type_recovery_identity",
            "duplicate function entry",
        ));
    }
    let target = profile(functions[0]).data_layout();
    if functions.iter().any(|f| profile(f).data_layout() != target) {
        return Err(Error::new(
            "type_target",
            "mixed platform layouts in type recovery",
        ));
    }
    let mut work = Work {
        cancelled,
        items: 0,
        complete: true,
    };
    let mut catalogs = BTreeMap::new();
    let mut signatures = vec![vec![]; functions.len()];
    let mut source_names = vec![None; functions.len()];
    let mut diagnostics = vec![];
    let mut conflicts = vec![];
    let by_entry: BTreeMap<_, _> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| (address_key(&f.entry), i))
        .collect();
    if let Some(debug) = debug {
        catalogs.insert(debug.catalog.namespace.clone(), debug.catalog.clone());
        for (i, f) in functions.iter().enumerate() {
            if let Some(d) = debug
                .functions
                .iter()
                .find(|d| d.ranges.iter().any(|r| r.start == f.entry))
            {
                source_names[i] = d.name.clone();
                signatures[i].push(signature(
                    &debug.catalog,
                    d.signature.clone(),
                    Authority::Imported,
                    None,
                ));
            }
        }
    }
    for hint in hints {
        if !work.step()? {
            break;
        }
        let Some(&i) = by_entry.get(&address_key(&hint.entry)) else {
            continue;
        };
        let text = if hint.declaration.trim_end().ends_with(';') {
            hint.declaration.clone()
        } else {
            format!("{};", hint.declaration)
        };
        match declarations::parse(&text, profile(functions[i]).data_layout()) {
            Ok(c) => {
                let funcs: Vec<_> = c
                    .declarations
                    .iter()
                    .filter(|d| {
                        !d.typedef
                            && c.resolve(&d.ty)
                                .is_ok_and(|t| matches!(t.kind, Kind::Function { .. }))
                    })
                    .collect();
                if funcs.len() != 1 {
                    diagnostics.push(format!(
                        "{}: analyst declaration must define exactly one function signature",
                        hint.entry.address
                    ));
                    continue;
                }
                signatures[i].push(signature(
                    &c,
                    funcs[0].ty.clone(),
                    Authority::Analyst,
                    Some(hint.declaration.clone()),
                ));
                catalogs.entry(c.namespace.clone()).or_insert(c);
            }
            Err(error) => diagnostics.push(format!(
                "{}: analyst declaration retained but not applied: {error}",
                hint.entry.address
            )),
        }
    }
    let selected: Vec<_> = signatures
        .iter()
        .map(|s| {
            s.iter()
                .rev()
                .find(|s| s.authority == Authority::Analyst)
                .or_else(|| s.first())
        })
        .collect();
    let mut needed = vec![BTreeMap::<Register, u8>::new(); functions.len()];
    for (i, signature) in selected.iter().enumerate() {
        if let Some(s) = signature {
            for b in &s.bindings {
                for p in &b.pieces {
                    needed[i].insert(p.register, p.bits.min(64) as u8);
                }
            }
        }
    }
    let mut callers: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); functions.len()];
    for (i, f) in functions.iter().enumerate() {
        for target in tails::targets(f) {
            if let Some(&j) = by_entry.get(&address_key(target)) {
                callers[j].insert(i);
            }
        }
        if let Some(memory) = &f.memory {
            for v in &memory.versions {
                if let memory::Kind::Call { target, source, .. } = &v.effect {
                    for j in calls::entries(f, *target, source, &by_entry)
                        .into_iter()
                        .flatten()
                    {
                        if !work.step()? {
                            break;
                        }
                        callers[j].insert(i);
                    }
                }
            }
        }
    }
    let tail_frames = functions
        .iter()
        .map(|f| tails::frames(f, &mut work))
        .collect::<Result<Vec<_>>>()?;
    let return_claims = tails::return_contracts(
        functions,
        &signatures,
        &catalogs,
        &by_entry,
        &tail_frames,
        &mut work,
    )?;
    let mut queue: VecDeque<_> = (0..functions.len()).collect();
    let mut queued: BTreeSet<_> = (0..functions.len()).collect();
    while let Some(i) = queue.pop_front() {
        queued.remove(&i);
        if !work.step()? {
            break;
        }
        let observed = semantic_inputs(
            functions[i],
            functions,
            &by_entry,
            &needed,
            &selected,
            &catalogs,
            &mut work,
        )?;
        let mut changed = false;
        for (r, bits) in observed {
            let value = needed[i].entry(r).or_default();
            if bits > *value {
                *value = bits;
                changed = true;
            }
        }
        if changed {
            for &caller in &callers[i] {
                if queued.insert(caller) {
                    queue.push_back(caller);
                }
            }
        }
    }
    let mut inferred = Catalog::new(format!("inferred:{artifact_identity}"), target);
    let unknown = format!("{}:unknown", inferred.namespace);
    inferred.insert(Type {
        id: unknown.clone(),
        name: None,
        kind: Kind::Opaque {
            reason: "memory element type is not uniquely established by accesses".into(),
        },
        byte_size: None,
        alignment: None,
        origin: inferred_origin(vec![]),
    })?;
    let mut output = vec![];
    for (i, f) in functions.iter().enumerate() {
        if cancelled() {
            return Err(Error::new("cancelled", "type recovery cancelled"));
        }
        ssa::verify(f)?;
        let known = known_bits(f, &mut work)?;
        let mut value_claims: Vec<BTreeSet<Claim>> = vec![BTreeSet::new(); f.nodes.len()];
        for s in &signatures[i] {
            for b in &s.bindings {
                for p in &b.pieces {
                    if let Some(node) = entry_node(f, p.register) {
                        value_claims[node].insert(claim(
                            &b.ty,
                            s.authority.clone(),
                            "declared source parameter",
                        ));
                    }
                }
            }
        }
        let calls = calls::inspect(
            f,
            &calls::Context {
                entries: &by_entry,
                needed: &needed,
                signatures: &signatures,
                returns: &return_claims,
                catalogs: &catalogs,
            },
            &mut value_claims,
            &mut work,
        )?;
        let tail_transfers = tails::inspect(
            f,
            &tails::Context {
                entries: &by_entry,
                needed: &needed,
                signatures: &signatures,
                returns: &return_claims,
                catalogs: &catalogs,
            },
            &tail_frames[i],
            &mut value_claims,
            &mut conflicts,
            &mut work,
        )?;
        // Carry declarations only across representation-preserving scalar copies and phi alternatives.
        propagate_claims(f, &mut value_claims, &mut work)?;
        let accesses = accesses(f, &mut work);
        let mut inputs = vec![];
        for (&register, &required_bits) in &needed[i] {
            let Some(node) = entry_node(f, register) else {
                continue;
            };
            let used_as_address = accesses.iter().any(|a| a.base_register == Some(register));
            let (signed_operations, unsigned_operations, evidence) =
                input_uses(f, node, &mut work)?;
            let identity = format!(
                "{}:{}:{}:{:?}:{required_bits}",
                inferred.namespace, f.entry.space, f.entry.address, register
            );
            inferred.insert(Type {
                id: identity.clone(),
                name: Some(format!("entry_{register:?}").to_lowercase()),
                kind: if used_as_address {
                    Kind::Pointer {
                        target: unknown.clone(),
                    }
                } else {
                    Kind::Integer {
                        bits: u16::from(required_bits.max(1)),
                        signed: None,
                    }
                },
                byte_size: Some(Address(if used_as_address {
                    8
                } else {
                    u64::from(required_bits.max(1)).div_ceil(8)
                })),
                alignment: None,
                origin: inferred_origin(
                    f.nodes[node]
                        .sources
                        .iter()
                        .map(|s| s.location.clone())
                        .collect(),
                ),
            })?;
            let claims: Vec<_> = value_claims[node].iter().cloned().collect();
            let source_name = selected[i]
                .and_then(|s| {
                    s.bindings
                        .iter()
                        .find(|b| b.pieces.iter().any(|p| p.register == register))
                })
                .and_then(|b| b.name.clone());
            for c in &claims {
                if let Some(cat) = catalog(&catalogs, &c.ty) {
                    if let Ok(t) = cat.resolve(&c.ty) {
                        let aggregate =
                            matches!(t.kind, Kind::Aggregate { .. } | Kind::Array { .. });
                        if !aggregate
                            && cat
                                .layout(&c.ty)?
                                .is_some_and(|l| l.size.0 * 8 < u64::from(required_bits))
                        {
                            conflicts.push(Conflict{code:"observed_width_exceeds_declaration".into(),entry:f.entry.clone(),register:Some(register),declarations:vec![c.ty.clone()],message:format!("native uses and propagated contracts require{required_bits} input bits while this {} describes fewer; register extension/casts or another declaration may explain the difference",c.reason),action:"Inspect the mapped uses or correct the declaration; machine reconstruction remains unchanged".into()});
                        }
                        if used_as_address && !matches!(t.kind, Kind::Pointer { .. }) {
                            conflicts.push(Conflict{code:"address_use_requires_review".into(),entry:f.entry.clone(),register:Some(register),declarations:vec![c.ty.clone()],message:"declared input participates in a memory address; integer-address casts or a pointer declaration need review".into(),action:"Inspect address evidence and make any cast or pointer intent explicit".into()});
                        }
                    }
                }
            }
            inputs.push(Input {
                register,
                required_bits,
                source_name,
                inferred_type: identity,
                claims,
                used_as_address,
                signed_operations,
                unsigned_operations,
                evidence,
            });
        }
        for a in 0..signatures[i].len() {
            for b in a + 1..signatures[i].len() {
                let left = &signatures[i][a];
                let right = &signatures[i][b];
                if let (Some(l), Some(r)) =
                    (catalog(&catalogs, &left.ty), catalog(&catalogs, &right.ty))
                {
                    if !compatible(l, &left.ty, r, &right.ty, &mut BTreeSet::new(), 0) {
                        conflicts.push(Conflict{code:"signature_disagreement".into(),entry:f.entry.clone(),register:None,declarations:vec![left.ty.clone(),right.ty.clone()],message:"imported and analyst signatures describe incompatible types; both sources are retained".into(),action:"Review the imported signature and analyst declaration; retype or remove the assertion through revisioned edits".into()});
                    }
                }
            }
        }
        let locals = f.stack_frame.as_ref().map_or_else(Vec::new, |frame| {
            frame
                .slots
                .iter()
                .map(|s| Local {
                    name: format!(
                        "stack_{}_{}",
                        if s.offset.starts_with('-') {
                            "minus"
                        } else {
                            "plus"
                        },
                        s.offset.trim_start_matches('-')
                    ),
                    byte_offset: s.offset.clone(),
                    width: s.width,
                    saved_register: s.saved_register_pattern,
                    reads: s.reads.clone(),
                    writes: s.writes.clone(),
                })
                .collect()
        });
        let values = f
            .nodes
            .iter()
            .map(|n| RecoveredValue {
                id: n.id,
                width: n.width,
                name: format!("value_{}", n.id),
                known: known[n.id].clone(),
                claims: value_claims[n.id].iter().cloned().collect(),
                evidence: n.sources.clone(),
            })
            .collect();
        output.push(Function {
            entry: f.entry.clone(),
            source_name: source_names[i].clone(),
            signatures: signatures[i].clone(),
            inputs,
            locals,
            accesses,
            calls,
            tail_transfers,
            return_claims: return_claims[i].iter().cloned().collect(),
            values,
        });
    }
    if cancelled() {
        return Err(Error::new("cancelled", "type recovery cancelled"));
    }
    inferred.verify()?;
    catalogs.insert(inferred.namespace.clone(), inferred);
    if !work.complete {
        diagnostics
            .push("bounded propagation worklist exhausted; retained facts are partial".into());
    }
    let complete = work.complete
        && diagnostics.is_empty()
        && catalogs.values().all(|c| c.complete)
        && output.iter().all(|f| {
            f.signatures.iter().all(|s| s.binding_diagnostic.is_none())
                && f.calls.iter().all(|c| c.summary_available)
                && f.tail_transfers
                    .iter()
                    .all(|t| t.frame.compatible && t.candidates.iter().all(|c| c.summary_available))
        });
    Ok(Recovery {
        artifact_identity:artifact_identity.into(),
        functions:output,
        catalogs,
        conflicts,
        complete,
        work_items:work.items,
        diagnostics,
        limitations:vec![
            "Names value_N and stack offsets are generated storage names, not recovered source identifiers".into(),
            "Input requirements combine native uses with explicit source contracts; declared unused parameters are not claimed as observed machine reads".into(),
            "Input requirements exclude unchanged callee-saved return context; unresolved calls conservatively consume the six SysV GPR argument registers".into(),
            "Address/access shapes do not establish independent allocations, no-alias guarantees, unique structures or exact array bounds".into(),
            "INTEGER-class register binding only; stack/SSE/language-specific bindings remain explicit".into(),
            "Typed evidence never changes canonical SSA, ordered effects or regenerated C; input evidence is bounded to256 mapped uses".into(),
            "Tail candidates retain distinct contracts; a compatible machine frame is not a proof of prototype, variadic, stack-argument or non-GPR ABI compatibility".into(),
        ],
    })
}
fn inferred_origin(locations: Vec<Location>) -> Origin {
    Origin {
        authority: Authority::Inferred,
        description: "observed native SSA/storage constraint; not a unique source type".into(),
        section: None,
        offset: None,
        locations,
    }
}
fn entry_node(f: &ssa::Function, register: Register) -> Option<usize> {
    f.nodes.iter().find(|n|matches!(n.value,Value::EntryRegister{register:r} if r==register)||matches!(n.value,Value::Argument{index} if f.parameters.iter().any(|p|p.index==index&&p.register==register))).map(|n|n.id)
}
fn returns_void(signature: Option<&Signature>, catalogs: &BTreeMap<String, Catalog>) -> bool {
    signature
        .and_then(|s| {
            catalog(catalogs, &s.ty).and_then(|c| {
                c.resolve(&s.ty).ok().and_then(|t| {
                    if let Kind::Function { result, .. } = &t.kind {
                        c.resolve(result).ok()
                    } else {
                        None
                    }
                })
            })
        })
        .is_some_and(|t| matches!(t.kind, Kind::Void))
}
fn semantic_inputs(
    f: &ssa::Function,
    functions: &[&ssa::Function],
    entries: &BTreeMap<(String, Address), usize>,
    needed: &[BTreeMap<Register, u8>],
    signatures: &[Option<&Signature>],
    catalogs: &BTreeMap<String, Catalog>,
    work: &mut Work<'_>,
) -> Result<BTreeMap<Register, u8>> {
    let mut todo = vec![];
    let signature = entries
        .get(&address_key(&f.entry))
        .and_then(|&j| signatures[j]);
    let discard_return = returns_void(signature, catalogs);
    for term in &f.terminators {
        match term {
            ssa::Terminator::Dispatch { value, .. } => todo.push((*value, 64)),
            ssa::Terminator::TailTransfer { state, targets } => {
                todo.push((state.target, 64));
                for target in targets {
                    if !work.step()? {
                        break;
                    }
                    let requirements = entries.get(&address_key(target)).map_or_else(
                        || {
                            profile(f)
                                .arguments()
                                .iter()
                                .copied()
                                .map(|r| (r, 64))
                                .collect()
                        },
                        |&j| needed[j].clone(),
                    );
                    for (register, width) in requirements {
                        if let Some(&value) = state.registers.get(&register) {
                            todo.push((value, width));
                        }
                    }
                }
            }
            ssa::Terminator::Return { value } if !discard_return => {
                todo.push((*value, f.nodes[*value].width))
            }
            ssa::Terminator::Branch { condition, .. } => todo.push((*condition, 1)),
            _ => (),
        }
    }
    for node in &f.nodes {
        if matches!(
            node.value,
            Value::Divide { .. }
                | Value::Float { .. }
                | Value::FloatIntrinsic { .. }
                | Value::ContextRead { .. }
        ) {
            // Discarding results cannot discard checked errors or unknown context.
            todo.push((node.id, node.width));
        }
    }
    if let Some(memory) = &f.memory {
        for v in &memory.versions {
            match &v.effect {
                memory::Kind::Context { write, .. } => match write {
                    memory::ContextWrite::Syscall { registers, .. } => {
                        for id in registers.values() {
                            todo.push((*id, 64));
                        }
                    }
                    memory::ContextWrite::Trap { .. } => {}
                    memory::ContextWrite::Atomic {
                        address,
                        operand,
                        expected,
                        ..
                    } => {
                        todo.push((*address, 64));
                        todo.push((*operand, f.nodes[*operand].width));
                        todo.push((*expected, f.nodes[*expected].width));
                    }
                    memory::ContextWrite::Fence { .. } => {}
                    memory::ContextWrite::Vector { value, .. }
                    | memory::ContextWrite::Mxcsr { value } => {
                        todo.push((*value, f.nodes[*value].width))
                    }
                    memory::ContextWrite::Transfer { address, .. }
                    | memory::ContextWrite::PackedMemory { address, .. }
                    | memory::ContextWrite::ShiftMemory { address, .. } => {
                        todo.push((*address, 64))
                    }
                    memory::ContextWrite::ShiftDynamic { count, .. } => todo.push((*count, 64)),
                    memory::ContextWrite::Neon { .. }
                    | memory::ContextWrite::Shift { .. }
                    | memory::ContextWrite::Packed { .. }
                    | memory::ContextWrite::Zero { .. }
                    | memory::ContextWrite::Copy { .. } => (),
                },
                memory::Kind::Store {
                    address,
                    value,
                    width,
                    ..
                } => {
                    todo.push((*address, 64));
                    let saved = matches!(f.nodes[*value].value,Value::EntryRegister{register} if profile(f).preserved().contains(&register) && register!=f.architecture.stack_pointer())
                        && plain_affine(f, *address, 0, &mut BTreeSet::new(), &mut || true)
                            .is_some_and(|a| a.0 == f.architecture.stack_pointer());
                    if !saved {
                        todo.push((*value, *width));
                    }
                }
                memory::Kind::Call {
                    target,
                    registers,
                    source,
                    ..
                } => {
                    todo.push((*target, 64));
                    let candidates = calls::entries(f, *target, source, entries);
                    let regs = calls::requirements(f, &candidates, needed, work)?;
                    for (r, w) in regs {
                        if let Some(n) = registers.get(&r) {
                            todo.push((*n, w));
                        }
                    }
                }
                _ => (),
            }
        }
    }
    let mut required = vec![0; f.nodes.len()];
    let mut out = BTreeMap::<Register, u8>::new();
    while let Some((n, bits)) = todo.pop() {
        if !work.step()? {
            break;
        }
        if bits <= required[n] {
            continue;
        }
        required[n] = bits;
        match &f.nodes[n].value {
            Value::EntryRegister { register } if profile(f).arguments().contains(register) => {
                out.entry(*register)
                    .and_modify(|b| *b = (*b).max(bits))
                    .or_insert(bits);
            }
            Value::Argument { index } => {
                if let Some(p) = f.parameters.iter().find(|p| p.index == *index) {
                    out.entry(p.register)
                        .and_modify(|b| *b = (*b).max(bits))
                        .or_insert(bits);
                }
            }
            Value::CallRegister { version, register } => {
                if let Some(memory::Version {
                    effect:
                        memory::Kind::Call {
                            target,
                            registers,
                            source,
                            ..
                        },
                    ..
                }) = f.memory.as_ref().and_then(|m| m.versions.get(*version))
                {
                    for candidate in calls::entries(f, *target, source, entries) {
                        if !work.step()? {
                            break;
                        }
                        if let Some(j) = candidate {
                            // A tail-only unit has no local return states. An empty
                            // iterator cannot prove that its eventual callee preserves
                            // this register (particularly RAX).
                            let preserved=functions[j].graph.tail_transfers.is_empty()
                            && functions[j].return_states.iter().any(Option::is_some)
                            && functions[j].return_states.iter().flatten().all(|s|s.registers.get(register).is_some_and(|&n|matches!(functions[j].nodes[n].value,Value::EntryRegister{register:r} if r==*register)));
                            if preserved {
                                if let Some(n) = registers.get(register) {
                                    todo.push((*n, bits));
                                }
                            } else if *register == f.architecture.result()
                                && !returns_void(signatures[j], catalogs)
                            {
                                for (r, w) in &needed[j] {
                                    if let Some(n) = registers.get(r) {
                                        todo.push((*n, *w));
                                    }
                                }
                            } else {
                                // The scalar return-input summary does not describe
                                // another machine GPR's output dependencies.
                                for &r in profile(f).arguments() {
                                    if let Some(n) = registers.get(&r) {
                                        todo.push((*n, 64));
                                    }
                                }
                            }
                        } else {
                            for &r in profile(f).arguments() {
                                if let Some(n) = registers.get(&r) {
                                    todo.push((*n, 64));
                                }
                            }
                        }
                    }
                }
            }
            Value::Unary {
                op: Unary::Truncate | Unary::ZeroExtend | Unary::SignExtend,
                input,
            } => todo.push((
                *input,
                bits.min(f.nodes[*input].width).min(f.nodes[n].width),
            )),
            Value::Unary {
                op:
                    Unary::PopulationCount
                    | Unary::LeadingZeros
                    | Unary::TrailingZeros
                    | Unary::ByteSwap,
                input,
            } => todo.push((*input, f.nodes[*input].width)),
            Value::Binary { op, left, right }
                if matches!(op, Binary::Shl | Binary::Shr | Binary::Sar) =>
            {
                let source_width = f.nodes[*left].width;
                let needed = if let Value::Constant { value } = f.nodes[*right].value {
                    match op {
                        Binary::Shl => bits.saturating_sub(value.0.min(u64::from(bits)) as u8),
                        Binary::Shr if value.0 >= u64::from(source_width) => 0,
                        Binary::Sar if value.0 >= u64::from(source_width) => source_width,
                        _ => bits.saturating_add(value.0 as u8).min(source_width),
                    }
                } else if *op == Binary::Shl {
                    bits.min(source_width)
                } else {
                    // A variable right shift can move any source bit into a
                    // demanded low bit, even after narrowing the result.
                    source_width
                };
                todo.push((*left, needed.min(source_width)));
                // Counts determine which bits are selected; output narrowing
                // cannot narrow them. An explicit ISA mask is traced separately.
                todo.push((*right, f.nodes[*right].width));
            }
            Value::Binary { op, left, right } => {
                let w = if matches!(
                    op,
                    Binary::Eq | Binary::Slt | Binary::Ult | Binary::SignedMultiplyOverflow
                ) {
                    f.nodes[*left].width
                } else {
                    bits
                };
                let narrowed = if *op == Binary::And {
                    if let Value::Constant { value } = f.nodes[*right].value {
                        w.min((64 - (value.0 & mask(w)).leading_zeros()) as u8)
                    } else {
                        w
                    }
                } else {
                    w
                };
                todo.push((*left, narrowed));
                todo.push((*right, w));
            }
            Value::Load { address, .. } => todo.push((*address, 64)),
            Value::FloatIntrinsic {
                left, right, mxcsr, ..
            }
            | Value::Float {
                left, right, mxcsr, ..
            } => {
                for input in [left, right, mxcsr] {
                    todo.push((*input, f.nodes[*input].width));
                }
            }
            Value::Divide {
                high, low, divisor, ..
            } => {
                for input in [high, low, divisor] {
                    todo.push((*input, f.nodes[*input].width));
                }
            }
            _ => {
                for input in f.nodes[n].value.inputs() {
                    todo.push((input, bits.min(f.nodes[input].width)));
                }
            }
        }
    }
    Ok(out)
}
// Forward a load only through an exact store, or stores proven disjoint in the
// same affine address space. Different input pointers may alias, so they stop it.
// Offsets live on the 64-bit address ring. Signed interval comparisons alone
// incorrectly separate MIN and MAX offsets, which are one byte apart modulo64.
fn disjoint_offsets(a: i64, a_bytes: u64, b: i64, b_bytes: u64) -> bool {
    let delta = (b as u64).wrapping_sub(a as u64);
    a_bytes != 0 && b_bytes != 0 && delta >= a_bytes && delta.wrapping_neg() >= b_bytes
}
fn stored_value(
    f: &ssa::Function,
    version: usize,
    load: (usize, u8),
    seen: &mut BTreeSet<usize>,
    depth: usize,
    probe: &mut dyn FnMut() -> bool,
    memo: &mut BTreeMap<usize, Option<usize>>,
) -> Option<usize> {
    let (address, width) = load;
    if let Some(value) = memo.get(&version) {
        return *value;
    }
    if !probe() || depth > 64 || !seen.insert(version) {
        return None;
    }
    let result = match &f.memory.as_ref()?.versions.get(version)?.effect {
        memory::Kind::Context {
            previous,
            write:
                memory::ContextWrite::Transfer {
                    address: stored,
                    store: true,
                    ..
                },
            ..
        } => {
            let a = plain_affine(f, address, 0, &mut BTreeSet::new(), probe);
            let b = plain_affine(f, *stored, 0, &mut BTreeSet::new(), probe);
            if let (Some((ar, ao)), Some((br, bo))) = (a, b) {
                if ar == br && disjoint_offsets(ao, u64::from(width).div_ceil(8), bo, 16) {
                    stored_value(f, *previous, (address, width), seen, depth + 1, probe, memo)
                } else {
                    None
                }
            } else {
                None
            }
        }
        memory::Kind::Context {
            write:
                memory::ContextWrite::Atomic { .. }
                | memory::ContextWrite::Fence { .. }
                | memory::ContextWrite::Syscall { .. }
                | memory::ContextWrite::Trap { .. },
            ..
        } => None,
        memory::Kind::Context { previous, .. } => {
            stored_value(f, *previous, (address, width), seen, depth + 1, probe, memo)
        }
        memory::Kind::Store {
            previous,
            address: stored,
            width: bits,
            value,
            ..
        } => {
            if *stored == address && *bits == width {
                Some(*value)
            } else {
                let a = plain_affine(f, address, 0, &mut BTreeSet::new(), probe);
                let b = plain_affine(f, *stored, 0, &mut BTreeSet::new(), probe);
                if let (Some((ar, ao)), Some((br, bo))) = (a, b) {
                    if ar == br && ao == bo && *bits == width {
                        Some(*value)
                    } else if ar == br
                        && disjoint_offsets(
                            ao,
                            u64::from(width).div_ceil(8),
                            bo,
                            u64::from(*bits).div_ceil(8),
                        )
                    {
                        stored_value(f, *previous, (address, width), seen, depth + 1, probe, memo)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
        memory::Kind::Phi { inputs } => {
            let mut value = None;
            for input in inputs {
                let found = stored_value(
                    f,
                    input.version,
                    (address, width),
                    seen,
                    depth + 1,
                    probe,
                    memo,
                )?;
                if value.is_some_and(|value| value != found) {
                    return None;
                }
                value = Some(found);
            }
            value
        }
        _ => None,
    };
    seen.remove(&version);
    memo.insert(version, result);
    result
}
fn plain_affine(
    f: &ssa::Function,
    id: usize,
    depth: usize,
    seen: &mut BTreeSet<usize>,
    probe: &mut dyn FnMut() -> bool,
) -> Option<(Register, i64)> {
    affine_inner(f, id, depth, seen, false, probe)
}
fn affine(
    f: &ssa::Function,
    id: usize,
    depth: usize,
    seen: &mut BTreeSet<usize>,
    probe: &mut dyn FnMut() -> bool,
) -> Option<(Register, i64)> {
    affine_inner(f, id, depth, seen, true, probe)
}
fn affine_inner(
    f: &ssa::Function,
    id: usize,
    depth: usize,
    seen: &mut BTreeSet<usize>,
    forward_loads: bool,
    probe: &mut dyn FnMut() -> bool,
) -> Option<(Register, i64)> {
    if !probe() || depth > 64 || !seen.insert(id) {
        return None;
    }
    let result = match f.nodes[id].value {
        Value::EntryRegister { register } => Some((register, 0)),
        Value::Argument { index } => f
            .parameters
            .iter()
            .find(|p| p.index == index)
            .map(|p| (p.register, 0)),
        Value::Binary {
            op: Binary::Add | Binary::Sub,
            left,
            right,
        } => {
            if let Value::Constant { value } = f.nodes[right].value {
                affine_inner(f, left, depth + 1, seen, forward_loads, probe).and_then(|(r, o)| {
                    o.checked_add(
                        if matches!(
                            f.nodes[id].value,
                            Value::Binary {
                                op: Binary::Sub,
                                ..
                            }
                        ) {
                            (value.0 as i64).checked_neg()?
                        } else {
                            value.0 as i64
                        },
                    )
                    .map(|o| (r, o))
                })
            } else if matches!(
                f.nodes[id].value,
                Value::Binary {
                    op: Binary::Add,
                    ..
                }
            ) {
                if let Value::Constant { value } = f.nodes[left].value {
                    affine_inner(f, right, depth + 1, seen, forward_loads, probe)
                        .and_then(|(r, o)| o.checked_add(value.0 as i64).map(|o| (r, o)))
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::Unary {
            op: Unary::Truncate | Unary::ZeroExtend,
            input,
        } if f.nodes[id].width == 64 && f.nodes[input].width == 64 => {
            affine_inner(f, input, depth + 1, seen, forward_loads, probe)
        }
        Value::Load { address, version } if forward_loads => stored_value(
            f,
            version,
            (address, f.nodes[id].width),
            &mut BTreeSet::new(),
            0,
            probe,
            &mut BTreeMap::new(),
        )
        .and_then(|value| affine_inner(f, value, depth + 1, seen, true, probe)),
        _ => None,
    };
    seen.remove(&id);
    result
}
struct AddressShape {
    base: Option<(Register, i64)>,
    index: Option<(usize, u64)>,
}
fn access_shape(f: &ssa::Function, id: usize, probe: &mut dyn FnMut() -> bool) -> AddressShape {
    access_shape_inner(f, id, 0, probe)
}
fn access_shape_inner(
    f: &ssa::Function,
    id: usize,
    depth: usize,
    probe: &mut dyn FnMut() -> bool,
) -> AddressShape {
    if depth > 64 || !probe() {
        return AddressShape {
            base: None,
            index: None,
        };
    }
    let plain = affine(f, id, 0, &mut BTreeSet::new(), probe);
    if plain.is_some() {
        return AddressShape {
            base: plain,
            index: None,
        };
    }
    if let Value::Binary {
        op: Binary::Add | Binary::Sub,
        left,
        right,
    } = f.nodes[id].value
    {
        if let Value::Constant { value } = f.nodes[right].value {
            let mut shape = access_shape_inner(f, left, depth + 1, probe);
            if let Some((register, offset)) = shape.base {
                let delta = if matches!(
                    f.nodes[id].value,
                    Value::Binary {
                        op: Binary::Sub,
                        ..
                    }
                ) {
                    (value.0 as i64).checked_neg()
                } else {
                    Some(value.0 as i64)
                };
                shape.base = delta
                    .and_then(|delta| offset.checked_add(delta))
                    .map(|offset| (register, offset));
                return shape;
            }
        }
    }
    fn scale(f: &ssa::Function, id: usize) -> Option<(usize, u64)> {
        match f.nodes[id].value {
            Value::Binary {
                op: Binary::Shl,
                left,
                right,
            } => {
                if let Value::Constant { value } = f.nodes[right].value {
                    1u64.checked_shl(u32::try_from(value.0).ok()?)
                        .map(|s| (left, s))
                } else {
                    None
                }
            }
            Value::Binary {
                op: Binary::Mul,
                left,
                right,
            } => {
                if let Value::Constant { value } = f.nodes[right].value {
                    Some((left, value.0))
                } else if let Value::Constant { value } = f.nodes[left].value {
                    Some((right, value.0))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    if let Value::Binary {
        op: Binary::Add,
        left,
        right,
    } = f.nodes[id].value
    {
        for (base, index) in [(left, right), (right, left)] {
            if let (Some(base), Some(index)) = (
                affine(f, base, 0, &mut BTreeSet::new(), probe),
                scale(f, index),
            ) {
                if index.1 > 0 {
                    return AddressShape {
                        base: Some(base),
                        index: Some(index),
                    };
                }
            }
        }
    }
    AddressShape {
        base: None,
        index: None,
    }
}
fn accesses(f: &ssa::Function, work: &mut Work<'_>) -> Vec<Access> {
    let mut out = vec![];
    let mut record = |value, width, write, evidence| {
        let AddressShape { base, index } =
            access_shape(f, value, &mut || work.step().unwrap_or(false));
        out.push(Access {
            value,
            width,
            write,
            base_register: base.map(|x| x.0),
            byte_offset: base.map(|x| x.1.to_string()),
            index_scale: index.map(|x| Address(x.1)),
            index_value: index.map(|x| x.0),
            evidence,
        });
    };
    for n in &f.nodes {
        if let Value::Load { address, .. } = n.value {
            record(address, n.width, false, n.sources.clone());
        }
    }
    if let Some(memory) = &f.memory {
        for v in &memory.versions {
            if let memory::Kind::Context {
                write:
                    memory::ContextWrite::PackedMemory { address, .. }
                    | memory::ContextWrite::ShiftMemory { address, .. },
                source,
                ..
            } = &v.effect
            {
                record(*address, 128, false, vec![source.clone()]);
            }
            if let memory::Kind::Context {
                write: memory::ContextWrite::Transfer { address, store, .. },
                source,
                ..
            } = &v.effect
            {
                record(*address, 128, *store, vec![source.clone()]);
            }
            if let memory::Kind::Store {
                address,
                width,
                source,
                ..
            } = &v.effect
            {
                record(*address, *width, true, vec![source.clone()]);
            }
        }
    }
    out
}
fn input_uses(
    f: &ssa::Function,
    id: usize,
    work: &mut Work<'_>,
) -> Result<(bool, bool, Vec<Source>)> {
    let mut reverse = vec![vec![]; f.nodes.len()];
    for node in &f.nodes {
        for input in node.value.inputs() {
            reverse[input].push(node.id);
        }
    }
    let mut todo = vec![id];
    let mut seen = BTreeSet::new();
    let mut evidence = vec![];
    let mut signed = false;
    let mut unsigned = false;
    while let Some(input) = todo.pop() {
        if !work.step()? {
            break;
        }
        if !seen.insert(input) {
            continue;
        }
        for &user in &reverse[input] {
            let node = &f.nodes[user];
            match node.value {
                Value::Unary {
                    op: Unary::SignExtend,
                    ..
                }
                | Value::Binary {
                    op: Binary::Slt | Binary::Sar,
                    ..
                }
                | Value::Divide { signed: true, .. } => signed = true,
                Value::Binary {
                    op: Binary::Ult | Binary::Shr,
                    ..
                }
                | Value::Unary {
                    op: Unary::PopulationCount | Unary::LeadingZeros | Unary::TrailingZeros,
                    ..
                }
                | Value::Divide { signed: false, .. } => unsigned = true,
                _ => (),
            }
            for source in &node.sources {
                if evidence.len() < 256 && !evidence.contains(source) {
                    evidence.push(source.clone());
                }
            }
            if matches!(
                node.value,
                Value::Unary {
                    op: Unary::Truncate | Unary::ZeroExtend | Unary::SignExtend,
                    ..
                } | Value::Phi { .. }
            ) {
                todo.push(user);
            }
        }
    }
    Ok((signed, unsigned, evidence))
}
fn propagate_claims(
    f: &ssa::Function,
    claims: &mut [BTreeSet<Claim>],
    work: &mut Work<'_>,
) -> Result<()> {
    let mut reverse = vec![vec![]; f.nodes.len()];
    for n in &f.nodes {
        match &n.value {
            Value::Unary {
                input,
                op: Unary::ZeroExtend | Unary::SignExtend | Unary::Truncate,
            } if f.nodes[*input].width == n.width => reverse[*input].push(n.id),
            Value::Phi { inputs, .. } => {
                for input in inputs {
                    reverse[input.value].push(n.id)
                }
            }
            _ => (),
        }
    }
    let mut todo: VecDeque<_> = claims
        .iter()
        .enumerate()
        .filter_map(|(i, c)| (!c.is_empty()).then_some(i))
        .collect();
    let mut queued: BTreeSet<_> = todo.iter().copied().collect();
    while let Some(i) = todo.pop_front() {
        queued.remove(&i);
        if !work.step()? {
            break;
        }
        for &next in &reverse[i] {
            let values = claims[i].clone();
            let before = claims[next].len();
            claims[next].extend(values);
            if claims[next].len() > 64 {
                return Err(Error::new(
                    "type_recovery_limit",
                    "more than64 conflicting type claims on one value",
                ));
            }
            if claims[next].len() != before && queued.insert(next) {
                todo.push_back(next);
            }
        }
    }
    Ok(())
}
fn known_bits(f: &ssa::Function, work: &mut Work<'_>) -> Result<Vec<KnownBits>> {
    let mut bits = vec![(0u64, 0u64); f.nodes.len()];
    let mut reverse = vec![vec![]; f.nodes.len()];
    for n in &f.nodes {
        for i in n.value.inputs() {
            reverse[i].push(n.id);
        }
    }
    let mut todo: VecDeque<_> = (0..f.nodes.len()).collect();
    let mut queued: BTreeSet<_> = todo.iter().copied().collect();
    while let Some(i) = todo.pop_front() {
        queued.remove(&i);
        if !work.step()? {
            break;
        }
        let n = &f.nodes[i];
        let m = mask(n.width);
        let pair = match &n.value {
            Value::Constant { value } => (!value.0 & m, value.0 & m),
            Value::Binary {
                op: Binary::And,
                left,
                right,
            } => (
                bits[*left].0 | bits[*right].0,
                bits[*left].1 & bits[*right].1,
            ),
            Value::Binary {
                op: Binary::Or,
                left,
                right,
            } => (
                bits[*left].0 & bits[*right].0,
                bits[*left].1 | bits[*right].1,
            ),
            Value::Binary {
                op: Binary::Xor,
                left,
                right,
            } => (
                (bits[*left].0 & bits[*right].0) | (bits[*left].1 & bits[*right].1),
                (bits[*left].1 & bits[*right].0) | (bits[*left].0 & bits[*right].1),
            ),
            Value::Unary {
                op: Unary::Truncate,
                input,
            } => (bits[*input].0 & m, bits[*input].1 & m),
            Value::Unary {
                op: Unary::ZeroExtend,
                input,
            } => (
                bits[*input].0 | (m & !mask(f.nodes[*input].width)),
                bits[*input].1,
            ),
            Value::Unary {
                op: Unary::SignExtend,
                input,
            } => {
                let sign = 1u64 << (f.nodes[*input].width - 1);
                let upper = m & !mask(f.nodes[*input].width);
                (
                    bits[*input].0 | if bits[*input].0 & sign != 0 { upper } else { 0 },
                    bits[*input].1 | if bits[*input].1 & sign != 0 { upper } else { 0 },
                )
            }
            Value::Phi { inputs, .. } => inputs
                .iter()
                .map(|p| bits[p.value])
                .reduce(|a, b| (a.0 & b.0, a.1 & b.1))
                .unwrap_or((0, 0)),
            Value::Select {
                when_true,
                when_false,
                ..
            } => (
                bits[*when_true].0 & bits[*when_false].0,
                bits[*when_true].1 & bits[*when_false].1,
            ),
            _ => (0, 0),
        };
        let next = (bits[i].0 | pair.0 & m, bits[i].1 | pair.1 & m);
        if next.0 & next.1 != 0 {
            return Err(Error::new("invalid_type_value", "known bits contradict"));
        }
        if next != bits[i] {
            bits[i] = next;
            for &n in &reverse[i] {
                if queued.insert(n) {
                    todo.push_back(n);
                }
            }
        }
    }
    Ok(bits
        .iter()
        .zip(&f.nodes)
        .map(|(&(zero, one), n)| KnownBits {
            zero: Address(zero),
            one: Address(one),
            unsigned_min: Address(one),
            unsigned_max: Address(mask(n.width) & !zero),
        })
        .collect())
}
fn compatible(
    a: &Catalog,
    left: &str,
    b: &Catalog,
    right: &str,
    seen: &mut BTreeSet<(String, String)>,
    depth: usize,
) -> bool {
    if depth > 128 {
        return false;
    }
    if !seen.insert((left.into(), right.into())) {
        return true;
    }
    let (Ok(l), Ok(r)) = (a.resolve(left), b.resolve(right)) else {
        return false;
    };
    match (&l.kind, &r.kind) {
        (Kind::Void, Kind::Void) | (Kind::Boolean, Kind::Boolean) => true,
        (Kind::Integer { bits: x, signed: s }, Kind::Integer { bits: y, signed: t }) => {
            x == y && (s == t || s.is_none() || t.is_none())
        }
        (Kind::Float { bits: x }, Kind::Float { bits: y }) => x == y,
        (Kind::Pointer { target: x }, Kind::Pointer { target: y }) => {
            compatible(a, x, b, y, seen, depth + 1)
        }
        (
            Kind::Array {
                element: x,
                count: n,
            },
            Kind::Array {
                element: y,
                count: m,
            },
        ) => n == m && compatible(a, x, b, y, seen, depth + 1),
        (
            Kind::Aggregate {
                union: x,
                members: n,
                ..
            },
            Kind::Aggregate {
                union: y,
                members: m,
                ..
            },
        ) => {
            x == y
                && l.byte_size == r.byte_size
                && n.len() == m.len()
                && n.iter().zip(m).all(|(x, y)| {
                    x.byte_offset == y.byte_offset
                        && x.data_bit_offset == y.data_bit_offset
                        && x.bit_size == y.bit_size
                        && compatible(a, &x.ty, b, &y.ty, seen, depth + 1)
                })
        }
        (
            Kind::Function {
                result: x,
                parameters: n,
                variadic: v,
                ..
            },
            Kind::Function {
                result: y,
                parameters: m,
                variadic: w,
                ..
            },
        ) => {
            v == w
                && n.len() == m.len()
                && compatible(a, x, b, y, seen, depth + 1)
                && n.iter()
                    .zip(m)
                    .all(|(x, y)| compatible(a, &x.ty, b, &y.ty, seen, depth + 1))
        }
        _ => false,
    }
}

#[cfg(test)]
mod audit_tests;
