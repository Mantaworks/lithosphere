//! Bounded interprocedural reconstruction. Calls share checked memory and exact GPR outputs.
use crate::{
    high::Value, interpreter::MachineState, ir::*, memory, ssa, Address, Error, Location, Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSummary {
    pub target: Location,
    pub name: String,
    /// Explicit trusted machine effects. The engine adds the ordinary near return.
    pub operations: Vec<Operation>,
}
impl ExternalSummary {
    pub fn input(&self) -> Result<Input> {
        self.input_for_profile(crate::abi::Profile::SysvX86_64)
    }
    pub fn input_for_profile(&self, profile: crate::abi::Profile) -> Result<Input> {
        if self.name.is_empty() || self.name.len() > 256 || self.operations.len() > 252 {
            return Err(Error::new(
                "summary_limit",
                "summary needs a bounded name and at most 252 effects",
            ));
        }
        let digest = format!(
            "{:x}",
            Sha256::digest(
                if profile == crate::abi::Profile::SysvX86_64 {
                    serde_json::to_vec(self)
                } else {
                    serde_json::to_vec(&(profile, self))
                }
                .map_err(|e| Error::new("summary_format", e.to_string()))?
            )
        );
        let mut operations = self.operations.clone();
        if profile.architecture().is_x86() {
            operations.extend([
                Operation::Bind {
                    id: u16::MAX,
                    value: Expr::load(Expr::reg(Register::Rsp), 64),
                },
                Operation::WriteRegister {
                    slice: RegisterSlice::full(Register::Rsp),
                    value: Expr::binary(
                        Binary::Add,
                        Expr::reg(Register::Rsp),
                        Expr::constant(64, 8),
                    ),
                },
            ]);
        } else {
            operations.push(Operation::Bind {
                id: u16::MAX,
                value: Expr::reg(Register::X30),
            });
        }
        Ok(Input {
            origin: Origin::Summary {
                name: self.name.clone(),
                sha256: digest,
            },
            instructions: vec![LiftedInstruction {
                architecture: profile.architecture(),
                location: self.target.clone(),
                bytes: if profile.architecture().is_x86() {
                    "c3"
                } else {
                    "c0035fd6"
                }
                .into(),
                assembly: if profile.architecture().is_x86() {
                    "explicit external summary; near return"
                } else {
                    "explicit external summary; link-register return"
                }
                .into(),
                operations,
                control: Some(Control::Return {
                    target: Expr::temp(u16::MAX),
                }),
                unsupported: None,
            }],
        })
    }
}
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    Image,
    Summary { name: String, sha256: String },
}
pub struct Input {
    pub instructions: Vec<LiftedInstruction>,
    pub origin: Origin,
}
#[derive(Debug, Serialize)]
pub struct Unit {
    pub origin: Origin,
    pub function: ssa::Function,
    #[serde(skip_serializing)]
    pub instructions: Vec<LiftedInstruction>,
}
#[derive(Debug, Serialize)]
pub struct Unresolved {
    pub source: crate::high::Source,
    pub target: Option<Location>,
    pub reason: &'static str,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ExportRuntime {
    pub package: &'static str,
    pub symbol: &'static str,
    pub abi_version: u32,
}
#[derive(Debug, Serialize)]
pub struct Program {
    pub entry: Location,
    pub return_width: u8,
    pub status: &'static str,
    pub units: Vec<Unit>,
    pub unresolved: Vec<Unresolved>,
    pub c_source: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runtime_requirements: Vec<ExportRuntime>,
    pub assumptions: Vec<&'static str>,
}
/// The resolver supplies bounded bytes or an explicitly authored summary. It never executes a target.
pub fn recover(
    entry: Location,
    return_width: u8,
    load: impl FnMut(&Location) -> Result<Option<Input>>,
) -> Result<Program> {
    let boundaries = crate::transfer::Boundaries::new(&entry.space, [], &|| false)?;
    recover_context(entry, return_width, None, &boundaries, &|| false, load)
}
pub fn recover_in_image(
    image: &crate::Image,
    entry: Location,
    return_width: u8,
    cancel: &dyn Fn() -> bool,
    load: impl FnMut(&Location) -> Result<Option<Input>>,
) -> Result<Program> {
    let boundaries = crate::transfer::Boundaries::from_image(
        image,
        &entry.space,
        [crate::transfer::Boundary {
            entry: entry.clone(),
            authority: crate::transfer::Authority::ExplicitEntry,
        }],
        cancel,
    )?;
    recover_context(entry, return_width, Some(image), &boundaries, cancel, load)
}
pub fn recover_with_boundaries(
    entry: Location,
    return_width: u8,
    image: Option<&crate::Image>,
    boundaries: &crate::transfer::Boundaries,
    cancel: &dyn Fn() -> bool,
    load: impl FnMut(&Location) -> Result<Option<Input>>,
) -> Result<Program> {
    recover_context(entry, return_width, image, boundaries, cancel, load)
}
fn recover_context(
    entry: Location,
    return_width: u8,
    image: Option<&crate::Image>,
    boundaries: &crate::transfer::Boundaries,
    cancel: &dyn Fn() -> bool,
    mut load: impl FnMut(&Location) -> Result<Option<Input>>,
) -> Result<Program> {
    let rooted_boundaries = boundaries.with_root(entry.clone())?;
    let prepared_boundaries = rooted_boundaries.prepare(image, cancel)?;
    let boundaries = &prepared_boundaries;
    if !matches!(return_width, 32 | 64) {
        return Err(Error::new("return_width", "return width must be 32 or 64"));
    }
    let mut units = vec![];
    let mut unresolved = vec![];
    let mut todo = VecDeque::from([entry.clone()]);
    let mut seen = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut total = 0;
    while let Some(at) = todo.pop_front() {
        if cancel() {
            return Err(Error::new("cancelled", "program recovery cancelled"));
        }
        if at.space != entry.space {
            return Err(Error::new(
                "program_space",
                "program calls must retain one code address space",
            ));
        }
        if !seen.insert(at.address) {
            continue;
        }
        if seen.len() > 32 {
            return Err(Error::new(
                "analysis_limit",
                "program exceeds 32 discovered functions",
            ));
        }
        let Some(input) = load(&at)? else {
            missing.insert(at.address);
            continue;
        };
        if input.instructions.first().is_none_or(|i| i.location != at) {
            return Err(Error::new(
                "invalid_program",
                "resolved function entry differs",
            ));
        }
        let mut function = match &input.origin {
            Origin::Image => {
                ssa::recover_prepared_program_unit(image, &input.instructions, boundaries, cancel)?
            }
            Origin::Summary { .. } => ssa::recover_calls(&input.instructions)?,
        };
        for proof in &function.graph.tail_transfers {
            todo.extend(proof.targets.iter().map(|b| b.entry.clone()));
        }
        for version in &function.memory.as_ref().unwrap().versions {
            if let memory::Kind::Call { target, source, .. } = &version.effect {
                if let Some(targets) = call_targets(&function, source, *target) {
                    todo.extend(targets);
                } else {
                    unresolved.push(Unresolved {
                        source: source.clone(),
                        target: None,
                        reason: "indirect call has no statically proven target set",
                    });
                }
            }
        }
        function.structure = crate::structure::recover(&function)?;
        function.pseudocode = crate::structure::emit_program(
            &function,
            &function.structure,
            &format!("litho_fn_{:x}", at.address.0),
        )?;
        let reachable: BTreeSet<_> = function
            .graph
            .blocks
            .iter()
            .flat_map(|b| b.instructions.iter().copied())
            .collect();
        let instructions: Vec<_> = input
            .instructions
            .into_iter()
            .enumerate()
            .filter_map(|(n, i)| reachable.contains(&n).then_some(i))
            .collect();
        total += instructions.len();
        if total > 16_384 {
            return Err(Error::new(
                "analysis_limit",
                "program exceeds 16384 reachable instructions",
            ));
        }
        units.push(Unit {
            origin: input.origin,
            function,
            instructions,
        });
    }
    if !units.iter().any(|u| u.function.entry == entry) {
        return Err(Error::new(
            "function_required",
            "root function is unavailable",
        ));
    }
    for unit in &units {
        for proof in &unit.function.graph.tail_transfers {
            for boundary in &proof.targets {
                if missing.contains(&boundary.entry.address) {
                    unresolved.push(Unresolved {
                        source: crate::high::Source {
                            location: proof.source.clone(),
                            operation: 0,
                        },
                        target: Some(boundary.entry.clone()),
                        reason:
                            "declared transfer target has no bytes or supplied external summary",
                    });
                }
            }
        }
        for version in &unit.function.memory.as_ref().unwrap().versions {
            if let memory::Kind::Call { target, source, .. } = &version.effect {
                if let Some(targets) = call_targets(&unit.function, source, *target) {
                    for target in targets {
                        if missing.contains(&target.address) {
                            unresolved.push(Unresolved { source:source.clone(),target:Some(target),reason:"proven callee candidate has no bytes or supplied external summary" });
                        }
                    }
                }
            }
        }
    }
    let architecture = units[0].function.architecture;
    if units
        .iter()
        .any(|u| u.function.architecture != architecture)
    {
        return Err(Error::new("invalid_program", "mixed unit architectures"));
    }
    let mut program = Program {
        runtime_requirements: vec![],
        entry,
        return_width,
        status: if unresolved.is_empty() {
            "complete"
        } else {
            "partial"
        },
        units,
        unresolved,
        c_source: String::new(),
        assumptions: vec![
        "Encoded-call boundaries retain reached instruction witnesses and candidate authority, not source/ABI function identity",
        "x86-64 System V scalar GPR calls; explicit complete entry GPRs and private byte memory",
        "known callees return exact GPR outputs; call-crossing flags remain unknown",
        "external summaries are explicit caller-authored effects, never target-library execution",
        "unavailable runtime callees stop execution; no pure-call or no-clobber assumption",
        "finite call evidence discovers every candidate under its recorded assumptions; runtime retains actual computed targets and dispatches only supplied units",
        "ordinary near returns only; unexpected internal return targets stop with control_escape",
        "tail transfers preserve actual GPR/memory state without a synthesized push/return; ABI tail-call and signature compatibility are not inferred from boundary declarations",
    ],
    };
    if !architecture.is_x86() {
        program.assumptions[1]="AArch64 AAPCS64 scalar GPR calls; explicit complete entry GPRs and private byte memory";
        program.assumptions[6]="explicit link-register returns; unexpected internal return targets stop with control_escape";
    }
    if let Some(image) = image {
        program.assumptions[1]=match crate::abi::Profile::for_image(image)?{
            crate::abi::Profile::SysvX86_64=>program.assumptions[1],
            crate::abi::Profile::Aapcs64=>"AArch64 AAPCS64 GPR call profile; exact supplied machine outputs are preserved",
            crate::abi::Profile::DarwinX86_64=>"Darwin x86-64 GPR call profile; exact supplied machine outputs are preserved",
            crate::abi::Profile::DarwinArm64=>"Darwin arm64 GPR call profile; reserved X18 and platform layout remain distinct from generic AAPCS64",
            crate::abi::Profile::WindowsX64=>"Windows x64 GPR call profile with32-byte caller shadow space; exact machine outputs are preserved",
            crate::abi::Profile::WindowsArm64=>"Windows ARM64 GPR call profile; reserved X18 and LLP64 layout remain distinct from Darwin/AAPCS64",
        };
    }
    program.runtime_requirements = required_runtimes(&program.units);
    if program
        .runtime_requirements
        .iter()
        .any(|r| r.symbol == "lithosphere_neon_v1")
    {
        program.assumptions.push("AArch64 integer Advanced SIMD effects assume the encoded feature is enabled (including DotProd for UDOT); no feature-trap, FPCR/FPSR, SVE or platform vector-call preservation is inferred; storage above128bits remains opaque");
    }
    if program
        .runtime_requirements
        .iter()
        .any(|r| r.symbol == "lithosphere_atomic_v1")
    {
        program.assumptions.push("concurrent C export supports shared bytes only through the serialized atomic runtime; ordinary shared races, device memory and general weak-memory equivalence are outside this profile");
    }
    if program
        .runtime_requirements
        .iter()
        .any(|r| r.symbol == "lithosphere_syscall_v1")
    {
        program.assumptions.push("SYSCALL requires an explicit supplied returning environment, including an authoritative full RFLAGS boundary snapshot; no default host syscall execution, FRED transition or kernel/MMIO emulation");
    }
    verify(&program)?;
    program.c_source = emit(&program)?;
    Ok(program)
}
/// Static discovery uses complete local evidence, while call effects retain the
/// actual computed value and the existing checked machine-state call runtime.
pub(crate) fn call_targets(
    function: &ssa::Function,
    source: &crate::high::Source,
    target: usize,
) -> Option<Vec<Location>> {
    if let Value::Constant { value } = function.nodes[target].value {
        return Some(vec![Location {
            space: source.location.space.clone(),
            address: value,
        }]);
    }
    if let Some(proof) = function
        .graph
        .computed_targets
        .iter()
        .find(|p| p.source == source.location)
    {
        return Some(vec![proof.target.clone()]);
    }
    function
        .graph
        .computed_target_sets
        .iter()
        .find(|p| p.source == source.location)
        .map(|p| p.targets.clone())
}
fn required_runtimes(units: &[Unit]) -> Vec<ExportRuntime> {
    let mut result = Vec::new();
    if units
        .iter()
        .filter_map(|u| u.function.memory.as_ref())
        .flat_map(|m| &m.versions)
        .any(|v| {
            matches!(
                &v.effect,
                memory::Kind::Context {
                    write: memory::ContextWrite::Neon { .. },
                    ..
                }
            )
        })
    {
        result.push(ExportRuntime {
            package: "lithosphere-runtime",
            symbol: "lithosphere_neon_v1",
            abi_version: 1,
        });
    }
    for (intrinsic, symbol) in [
        (false, "lithosphere_fp_v1"),
        (true, "lithosphere_fp_intrinsic_v1"),
    ] {
        if units
            .iter()
            .flat_map(|unit| &unit.function.nodes)
            .any(|node| {
                if intrinsic {
                    matches!(node.value, Value::FloatIntrinsic { .. })
                } else {
                    matches!(node.value, Value::Float { .. })
                }
            })
        {
            result.push(ExportRuntime {
                package: "lithosphere-runtime",
                symbol,
                abi_version: 1,
            });
        }
    }
    for (fence, symbol) in [
        (false, "lithosphere_atomic_v1"),
        (true, "lithosphere_fence_v1"),
    ] {
        if units
            .iter()
            .filter_map(|u| u.function.memory.as_ref())
            .flat_map(|m| &m.versions)
            .any(|v| match &v.effect {
                memory::Kind::Context { write, .. } => {
                    if fence {
                        matches!(write, memory::ContextWrite::Fence { .. })
                    } else {
                        matches!(write, memory::ContextWrite::Atomic { .. })
                    }
                }
                _ => false,
            })
        {
            result.push(ExportRuntime {
                package: "lithosphere-runtime",
                symbol,
                abi_version: 1,
            });
        }
    }
    if units
        .iter()
        .filter_map(|u| u.function.memory.as_ref())
        .flat_map(|m| &m.versions)
        .any(|v| {
            matches!(
                v.effect,
                memory::Kind::Context {
                    write: memory::ContextWrite::Syscall { .. },
                    ..
                }
            )
        })
    {
        result.push(ExportRuntime {
            package: "lithosphere-runtime",
            symbol: "lithosphere_syscall_v1",
            abi_version: 1,
        });
    }
    result
}
pub fn verify(program: &Program) -> Result<()> {
    if program.runtime_requirements != required_runtimes(&program.units) {
        return Err(Error::new(
            "invalid_program",
            "FP export runtime requirements differ from executable values",
        ));
    }
    if !matches!(program.return_width, 32 | 64)
        || program.units.is_empty()
        || program.units.len() > 32
    {
        return Err(Error::new(
            "invalid_program",
            "program dimensions/return width invalid",
        ));
    }
    let mut locations = BTreeSet::new();
    for unit in &program.units {
        if !unit.function.machine_state
            || !unit.function.calls
            || unit.function.entry.space != program.entry.space
            || !locations.insert(unit.function.entry.address)
        {
            return Err(Error::new(
                "invalid_program",
                "program function identity/context invalid",
            ));
        }
        ssa::verify(&unit.function)?;
        crate::structure::verify(&unit.function, &unit.function.structure)?;
        for proof in &unit.function.graph.tail_transfers {
            let instruction = unit
                .instructions
                .iter()
                .find(|i| i.location == proof.source)
                .ok_or_else(|| {
                    Error::new("invalid_program", "tail source instruction is absent")
                })?;
            let target = instruction
                .control
                .as_ref()
                .and_then(crate::transfer::target_expression)
                .ok_or_else(|| {
                    Error::new(
                        "invalid_program",
                        "transfer source has no encoded target or continuation",
                    )
                })?;
            if serde_json::to_value(target)
                .map_err(|e| Error::new("invalid_program", e.to_string()))?
                != serde_json::to_value(&proof.original)
                    .map_err(|e| Error::new("invalid_program", e.to_string()))?
            {
                return Err(Error::new(
                    "invalid_program",
                    "tail proof changed its original expression",
                ));
            }
            for boundary in &proof.targets {
                if let Some(callee) = program
                    .units
                    .iter()
                    .find(|u| u.function.entry == boundary.entry)
                {
                    if let crate::transfer::Authority::ExternalSummary { sha256 } =
                        &boundary.authority
                    {
                        if !matches!(&callee.origin,Origin::Summary{sha256:actual,..} if actual==sha256)
                        {
                            return Err(Error::new(
                                "boundary_identity",
                                "tail summary differs from declared authority",
                            ));
                        }
                    }
                } else if program.status != "partial"
                    || !program.unresolved.iter().any(|u| {
                        u.source.location == proof.source
                            && u.target.as_ref() == Some(&boundary.entry)
                    })
                {
                    return Err(Error::new(
                        "invalid_program",
                        "missing tail unit has no explicit unresolved entry",
                    ));
                }
            }
        }
        let mut sites = BTreeSet::new();
        for version in &unit.function.memory.as_ref().unwrap().versions {
            if let memory::Kind::Call {
                target,
                return_to,
                source,
                ..
            } = &version.effect
            {
                let instruction = unit
                    .instructions
                    .iter()
                    .find(|i| i.location == source.location)
                    .ok_or_else(|| {
                        Error::new("invalid_program", "call source instruction is absent")
                    })?;
                let Some(Control::Call {
                    return_to: encoded, ..
                }) = instruction.control
                else {
                    return Err(Error::new(
                        "invalid_program",
                        "call effect has a non-call source",
                    ));
                };
                let block = version.block.unwrap();
                let successors = &unit.function.graph.blocks[block].successors;
                let local = successors.len() == 1
                    && unit.function.graph.blocks[successors[0]].start.address == *return_to;
                let transfer = successors.is_empty()
                    && unit.function.graph.tail_transfers.iter().any(|proof| {
                        proof.source == source.location
                            && proof.targets.len() == 1
                            && proof.targets[0].entry.address == *return_to
                            && !matches!(
                                proof.targets[0].authority,
                                crate::transfer::Authority::EncodedCallCandidate { .. }
                            )
                    });
                if *return_to != encoded
                    || !(local || transfer)
                    || !sites.insert(source.location.address)
                {
                    return Err(Error::new(
                        "invalid_program",
                        "call continuation/source differs from encoded control",
                    ));
                }
                if let Some(Operation::Bind {
                    id: 0,
                    value: Expr::Constant { bits },
                }) = instruction.operations.first()
                {
                    if !matches!(unit.function.nodes[*target].value, Value::Constant { value } if value == bits.value)
                    {
                        return Err(Error::new(
                            "invalid_program",
                            "direct call target differs from encoded target",
                        ));
                    }
                }
            }
        }
        if sites.len()
            != unit
                .instructions
                .iter()
                .filter(|i| matches!(i.control, Some(Control::Call { .. })))
                .count()
        {
            return Err(Error::new(
                "invalid_program",
                "encoded call disappeared from effects",
            ));
        }
    }
    if !locations.contains(&program.entry.address) {
        return Err(Error::new("invalid_program", "entry is absent"));
    }
    Ok(())
}
struct Runtime<'a> {
    program: &'a Program,
    remaining: usize,
    depth: usize,
    depth_limit: usize,
    calls: Vec<Address>,
    transfers: Vec<Address>,
}
impl Runtime<'_> {
    fn run(&mut self, mut at: u64, state: &mut MachineState) -> Result<ssa::Execution> {
        if self.depth == self.depth_limit {
            return Err(Error::new(
                "call_depth",
                "program call-depth budget exhausted",
            ));
        }
        self.depth += 1;
        let mut transferred = false;
        let result = (|| loop {
            let program = self.program;
            let unit = program
                .units
                .iter()
                .find(|u| u.function.entry.address.0 == at)
                .ok_or_else(|| {
                    Error::new(
                        if transferred {
                            "unresolved_tail_transfer"
                        } else {
                            "unresolved_call"
                        },
                        format!("no supplied function or summary for {}", Address(at)),
                    )
                })?;
            let mut result = ssa::execute_state(&unit.function, &[], state, 100_000, self)?;
            if result.stop == "tail_transfer" {
                transferred = true;
                at = result
                    .next
                    .ok_or_else(|| Error::new("invalid_program", "tail transfer has no target"))?
                    .0;
                state.memory = std::mem::take(&mut result.memory);
                self.transfers.push(Address(at));
                continue;
            }
            break Ok(result);
        })();
        self.depth -= 1;
        result
    }
}
impl ssa::CallExecutor for Runtime<'_> {
    fn call(&mut self, target: u64, return_to: u64, state: &mut MachineState) -> Result<()> {
        self.calls.push(Address(target));
        let result = self.run(target, state)?;
        if result.stop != "returned" || result.next != Some(Address(return_to)) {
            return Err(Error::new(
                "control_escape",
                "callee did not return to its encoded continuation",
            ));
        }
        // No ABI promise about flags survives a normal C call.
        state.flags.clear();
        Ok(())
    }
    fn block(&mut self) -> Result<()> {
        if self.remaining == 0 {
            return Err(Error::new(
                "block_budget",
                "shared program block budget exhausted",
            ));
        }
        self.remaining -= 1;
        Ok(())
    }
}
#[derive(Debug, Serialize)]
pub struct Execution {
    pub execution: ssa::Execution,
    pub calls: Vec<Address>,
    pub transfers: Vec<Address>,
    pub blocks_executed: usize,
}
pub fn execute(
    program: &Program,
    mut state: MachineState,
    blocks: usize,
    depth: usize,
) -> Result<Execution> {
    verify(program)?;
    if blocks == 0 || blocks > 100_000 || depth == 0 || depth > 128 {
        return Err(Error::new(
            "program_limit",
            "blocks must be 1..100000 and depth 1..128",
        ));
    }
    let mut runtime = Runtime {
        program,
        remaining: blocks,
        depth: 0,
        depth_limit: depth,
        calls: vec![],
        transfers: vec![],
    };
    let mut execution = runtime.run(program.entry.address.0, &mut state)?;
    let blocks_executed = blocks - runtime.remaining;
    execution.returned = execution
        .returned
        .map(|bits| Bits::new(program.return_width, bits.value.0))
        .transpose()?;
    execution.blocks_executed = blocks_executed;
    Ok(Execution {
        execution,
        calls: runtime.calls,
        transfers: runtime.transfers,
        blocks_executed,
    })
}
/// Independent machine-IR adapter using the same explicit external binding boundary.
pub fn execute_ir(
    program: &Program,
    state: MachineState,
    steps: usize,
) -> Result<crate::interpreter::Execution> {
    verify(program)?;
    let mut code = BTreeMap::new();
    for unit in &program.units {
        for instruction in &unit.instructions {
            if code
                .insert(instruction.location.address, instruction.clone())
                .is_some()
            {
                return Err(Error::new(
                    "overlapping_code",
                    "program function instruction ranges overlap",
                ));
            }
        }
    }
    let first = code
        .remove(&program.entry.address)
        .ok_or_else(|| Error::new("invalid_program", "entry instruction absent"))?;
    let mut instructions = vec![first];
    instructions.extend(code.into_values());
    crate::interpreter::execute(&instructions, state, steps)
}
fn emit(program: &Program) -> Result<String> {
    let mut out=format!("{}{}{}\nstruct litho_runtime {{ uint64_t blocks_left, depth_left, fault, calls, tail_target, has_tail, transfers; }};\nstatic inline void litho_invoke(struct litho_machine *, struct litho_runtime *, uint64_t, uint64_t);\n", crate::codegen::HELPERS,crate::memory_codegen::DECLARATIONS,program.units[0].function.architecture.machine_declaration());
    let uses_context = program.units.iter().any(|unit| {
        unit.function.nodes.iter().any(|node| {
            matches!(
                node.value,
                Value::ContextRead { .. } | Value::Float { .. } | Value::FloatIntrinsic { .. }
            )
        }) || unit.function.memory.as_ref().is_some_and(|graph| {
            graph
                .versions
                .iter()
                .any(|version| matches!(version.effect, memory::Kind::Context { .. }))
        })
    });
    let uses_float = program.units.iter().any(|unit| {
        unit.function
            .nodes
            .iter()
            .any(|node| matches!(node.value, Value::Float { .. }))
    });
    let required = required_runtimes(&program.units);
    if required.iter().any(|r| r.symbol == "lithosphere_atomic_v1") {
        out.push_str(crate::memory_codegen::ATOMIC_HELPERS);
    }
    if required.iter().any(|r| r.symbol == "lithosphere_fence_v1") {
        out.push_str(crate::memory_codegen::FENCE_HELPERS);
    }
    if required
        .iter()
        .any(|r| r.symbol == "lithosphere_syscall_v1")
    {
        out.push_str(crate::memory_codegen::SYSTEM_HELPERS);
    }
    if program
        .units
        .iter()
        .filter_map(|u| u.function.memory.as_ref())
        .flat_map(|m| &m.versions)
        .any(|v| {
            matches!(
                v.effect,
                memory::Kind::Context {
                    write: memory::ContextWrite::Trap { .. },
                    ..
                }
            )
        })
    {
        out.push_str(crate::memory_codegen::TRAP_HELPERS);
    }
    if uses_context {
        out.push_str(crate::memory_codegen::CONTEXT_HELPERS);
        if program
            .units
            .iter()
            .filter_map(|u| u.function.memory.as_ref())
            .flat_map(|m| &m.versions)
            .any(|v| {
                matches!(
                    &v.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::Neon { .. },
                        ..
                    }
                )
            })
        {
            out.push_str(crate::memory_codegen::NEON_HELPERS);
        }
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::Packed { .. }
                            | memory::ContextWrite::PackedMemory { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::PACKED_HELPERS);
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::Shift { .. }
                            | memory::ContextWrite::ShiftDynamic { .. }
                            | memory::ContextWrite::ShiftMemory { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::PACKED_SHIFT_HELPERS);
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::Transfer { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::VECTOR_MEMORY_HELPERS);
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::PackedMemory { .. }
                            | memory::ContextWrite::ShiftMemory { .. }
                            | memory::ContextWrite::ShiftDynamic { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::PACKED_READ_HELPERS);
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::PackedMemory { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::PACKED_MEMORY_HELPERS);
    }
    if program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::ShiftDynamic { .. }
                            | memory::ContextWrite::ShiftMemory { .. },
                        ..
                    }
                )
            })
        })
    }) {
        out.push_str(crate::memory_codegen::DYNAMIC_SHIFT_HELPERS);
    }
    let uses_rearrange = program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| match &version.effect {
                memory::Kind::Context {
                    write:
                        memory::ContextWrite::Packed { operation, .. }
                        | memory::ContextWrite::PackedMemory { operation, .. },
                    ..
                } => operation.rearranges(),
                _ => false,
            })
        })
    });
    if uses_rearrange {
        if !out.contains("static inline int litho_packed_memory_read(") {
            out.push_str(crate::memory_codegen::PACKED_READ_HELPERS);
        }
        out.push_str(crate::memory_codegen::REARRANGE_HELPERS);
    }
    let uses_byte_shuffle = program.units.iter().any(|unit| {
        unit.function.memory.as_ref().is_some_and(|graph| {
            graph.versions.iter().any(|version| {
                matches!(
                    &version.effect,
                    memory::Kind::Context {
                        write: memory::ContextWrite::Packed {
                            operation: crate::vector::PackedOperation::ShuffleBytes,
                            ..
                        } | memory::ContextWrite::PackedMemory {
                            operation: crate::vector::PackedOperation::ShuffleBytes,
                            ..
                        },
                        ..
                    }
                )
            })
        })
    });
    if uses_byte_shuffle {
        if !out.contains("static inline int litho_packed_memory_read(") {
            out.push_str(crate::memory_codegen::PACKED_READ_HELPERS);
        }
        out.push_str(crate::memory_codegen::BYTE_SHUFFLE_HELPERS);
    }
    let uses_saturation = |memory_only: bool| {
        program.units.iter().any(|unit| {
            unit.function.memory.as_ref().is_some_and(|graph| {
                graph.versions.iter().any(|version| match &version.effect {
                    memory::Kind::Context {
                        write: memory::ContextWrite::PackedMemory { operation, .. },
                        ..
                    } => operation.saturation().is_some(),
                    memory::Kind::Context {
                        write: memory::ContextWrite::Packed { operation, .. },
                        ..
                    } => !memory_only && operation.saturation().is_some(),
                    _ => false,
                })
            })
        })
    };
    if uses_saturation(false) {
        out.push_str(crate::memory_codegen::SATURATION_HELPERS);
    }
    if uses_saturation(true) {
        out.push_str(crate::memory_codegen::SATURATION_MEMORY_HELPERS);
    }
    if uses_float {
        out.push_str(crate::memory_codegen::FP_HELPERS);
        let intrinsics: BTreeSet<_> = program
            .units
            .iter()
            .flat_map(|unit| unit.function.nodes.iter())
            .filter_map(|node| {
                if let Value::Float {
                    format,
                    operation,
                    output,
                    ..
                } = node.value
                {
                    Some((format, operation, output))
                } else {
                    None
                }
            })
            .collect();
        for (format, operation, output) in intrinsics {
            let name = crate::context::intrinsic_name(format, operation, output);
            out.push_str(&format!("static inline uint64_t {name}(uint64_t left,uint64_t right,uint64_t mxcsr,uint64_t *fault) {{ return litho_float(fault,{},{},{},left,right,mxcsr); }}\n",format.width(),operation.code(),u8::from(output==crate::context::FloatOutput::Mxcsr)));
        }
    }
    let intrinsics: BTreeSet<_> = program
        .units
        .iter()
        .flat_map(|unit| &unit.function.nodes)
        .filter_map(|node| {
            if let Value::FloatIntrinsic {
                function, output, ..
            } = node.value
            {
                Some((function, output))
            } else {
                None
            }
        })
        .collect();
    if !intrinsics.is_empty() {
        out.push_str(crate::memory_codegen::FP_INTRINSIC_HELPERS);
        for (function, output) in intrinsics {
            let name = function.name(output);
            let (op, source, destination) = function.codes();
            out.push_str(&format!("static inline uint64_t {name}(uint64_t left,uint64_t right,uint64_t mxcsr,uint64_t *fault) {{ return litho_fp_intrinsic(fault,{op},{source},{destination},{},left,right,mxcsr); }}\n",u8::from(output==crate::context::FloatOutput::Mxcsr)));
        }
    }
    for unit in &program.units {
        out.push_str(&format!(
            "static uint64_t litho_fn_{:x}(struct litho_machine *, struct litho_runtime *);\n",
            unit.function.entry.address.0
        ));
    }
    for unit in &program.units {
        out.push_str(&crate::structure::emit_program(
            &unit.function,
            &unit.function.structure,
            &format!("litho_fn_{:x}", unit.function.entry.address.0),
        )?);
    }
    out.push_str("static uint64_t litho_run(struct litho_machine *ctx, struct litho_runtime *rt, uint64_t target) {\nif (!rt->depth_left) { rt->fault=2; return 0; }\nrt->depth_left--; uint64_t value=0;\nfor (;;) { rt->has_tail=0; switch(target) {\n");
    for unit in &program.units {
        let at = unit.function.entry.address.0;
        out.push_str(&format!(
            "case UINT64_C({at}): value=litho_fn_{at:x}(ctx,rt); break;\n"
        ));
    }
    out.push_str("default: rt->fault=3; break;\n} if (rt->fault || ctx->memory.fault || !rt->has_tail) break; rt->transfers++; target=rt->tail_target; } rt->depth_left++; return value;\n}\nstatic inline void litho_invoke(struct litho_machine *ctx, struct litho_runtime *rt, uint64_t target, uint64_t continuation) {\nrt->calls++; (void)litho_run(ctx,rt,target);\nif (!rt->fault && !ctx->memory.fault && ctx->return_target != continuation) rt->fault=4;\n}\nuint64_t lithosphere_program(struct litho_machine *ctx, struct litho_runtime *rt) {\nif (!ctx || !rt) return 0;\nif (!rt->blocks_left || rt->blocks_left>100000 || !rt->depth_left || rt->depth_left>128 || rt->fault) {rt->fault=5; return 0;}\n");
    if uses_context {
        out.push_str("if (!litho_context_valid(ctx,&rt->fault)) return 0;\n");
    }
    out.push_str(&format!(
        "return litho_run(ctx,rt,UINT64_C({})) & UINT64_C({});\n}}\n",
        program.entry.address.0,
        mask(program.return_width)
    ));
    if out.len() > 16 * 1024 * 1024 {
        return Err(Error::new(
            "analysis_limit",
            "program export exceeds 16 MiB",
        ));
    }
    Ok(out)
}
