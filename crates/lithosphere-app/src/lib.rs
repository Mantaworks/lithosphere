//! Shared typed operations; desktop and agent clients can call the same service.
pub mod agent;
pub mod agent_client;
pub mod agent_transport;
pub mod bookmarks;
pub mod data_review;
pub mod data_rules;
pub mod debugger;
pub mod document;
pub mod emulation;
pub mod extensions;
pub mod instrumentation;
pub mod language;
pub mod project;
pub mod recognition;
pub mod replay;
pub mod review;
pub mod review_worker;
pub mod slicing;
pub mod symbolic;
pub mod symbolic_solver;
pub mod type_review;
mod wire_schema;
use lithosphere_engine::{
    decode, Address, Error, Image, ImageInfo, Import, InstructionView, Limits, Location, RawConfig,
    ReadResult, Region, Relocation, Result, Section, Symbol,
};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub status: &'static str,
    pub artifact_sha256: String,
    pub data: T,
}
#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}
#[derive(Debug, Clone)]
pub struct Query {
    pub offset: usize,
    pub limit: usize,
    pub filter: Option<String>,
}
impl Default for Query {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 100,
            filter: None,
        }
    }
}

pub fn page<'a, T>(
    values: impl Iterator<Item = &'a T> + Clone,
    query: &Query,
) -> Result<Page<&'a T>> {
    if query.limit == 0 || query.limit > 1000 {
        return Err(Error::new(
            "page_limit",
            "page limit must be between 1 and 1000",
        ));
    }
    let total = values.clone().count();
    let items: Vec<_> = values.skip(query.offset).take(query.limit).collect();
    let next = query.offset.saturating_add(items.len());
    Ok(Page {
        items,
        total,
        offset: query.offset,
        limit: query.limit,
        next_offset: (next < total).then_some(next),
    })
}

#[derive(Serialize)]
pub struct Summary<'a> {
    pub image: &'a ImageInfo,
    pub source_artifact_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch_state_sha256: Option<&'a str>,
    pub debug_source: Option<&'a lithosphere_engine::types::pdb::Identity>,
    pub regions: usize,
    pub sections: usize,
    pub symbols: usize,
    pub relocations: usize,
    pub imports: usize,
    pub instruction_decoder: &'static str,
    pub decompiler: &'static str,
}

pub struct Inspection {
    image: Image,
    source_artifact_sha256: String,
    patch_state_sha256: Option<String>,
    pdb: Option<std::sync::Arc<lithosphere_engine::types::pdb::Report>>,
}
pub struct ProgramOptions<'a> {
    pub function_entries: &'a [Location],
    pub return_width: u8,
    pub external_symbols: &'a [String],
    pub summaries: &'a [lithosphere_engine::program::ExternalSummary],
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Decompilation {
    Program(Box<lithosphere_engine::program::Program>),
    Scalar(Box<lithosphere_engine::high::Function>),
    ControlFlow(Box<lithosphere_engine::ssa::Function>),
}
impl Inspection {
    pub fn from_image(image: Image) -> Self {
        Self {
            source_artifact_sha256: image.info.artifact_sha256.clone(),
            patch_state_sha256: None,
            image,
            pdb: None,
        }
    }
    pub fn source_artifact_sha256(&self) -> &str {
        &self.source_artifact_sha256
    }
    pub fn patch_state_sha256(&self) -> Option<&str> {
        self.patch_state_sha256.as_deref()
    }
    pub(crate) fn with_patch_identity(mut self, source: String, state: Option<String>) -> Self {
        self.source_artifact_sha256 = source;
        self.patch_state_sha256 = state;
        self
    }
    pub fn pdb(&self) -> Option<&lithosphere_engine::types::pdb::Report> {
        self.pdb.as_deref()
    }
    pub fn with_pdb(mut self, bytes: &[u8], cancel: &review::Cancellation) -> Result<Self> {
        cancel.check()?;
        let result =
            lithosphere_engine::types::pdb::import(&self.image, bytes, &|| cancel.check().is_err());
        cancel.check()?;
        let mut report = result?;
        // Debug linkage belongs to the immutable source; a checked byte view has
        // its own image hash and does not rewrite the persisted PDB attachment.
        report.identity.artifact_sha256 = self.source_artifact_sha256.clone();
        // Imported symbols are derived evidence, never a change to image bytes or
        // to analyst declarations. Deduplicate public/private aliases at one PC.
        self.image.symbols.retain(|s| !s.table.starts_with("pdb:"));
        let sizes: std::collections::BTreeMap<_, _> = report
            .debug
            .functions
            .iter()
            .flat_map(|f| {
                f.ranges.iter().map(move |r| {
                    (
                        (f.id.as_str(), r.start.space.as_str(), r.start.address),
                        r.end.0 - r.start.address.0,
                    )
                })
            })
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        for symbol in &report.symbols {
            cancel.check()?;
            if !matches!(
                symbol.kind.as_str(),
                "function" | "public_function" | "data"
            ) {
                continue;
            }
            let Some(location) = &symbol.location else {
                continue;
            };
            if !seen.insert((
                symbol.name.as_str(),
                location.space.as_str(),
                location.address,
            )) {
                continue;
            }
            let size = sizes
                .get(&(
                    symbol.id.as_str(),
                    location.space.as_str(),
                    location.address,
                ))
                .copied()
                .unwrap_or(0);
            self.image.symbols.push(Symbol {
                index: self.image.symbols.len(),
                table: format!("pdb:{}", report.identity.pdb_sha256),
                name: symbol.name.clone(),
                location: Some(location.clone()),
                size,
                kind: if symbol.kind == "data" {
                    "data"
                } else {
                    "function"
                }
                .into(),
                scope: "imported_debug".into(),
                undefined: false,
                weak: false,
                ordinal: None,
                forward_to: None,
            });
        }
        self.pdb = Some(std::sync::Arc::new(report));
        Ok(self)
    }
    pub fn protection_info(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
        cancel: &review::Cancellation,
    ) -> Result<lithosphere_engine::protection::Report> {
        cancel.check()?;
        let result =
            lithosphere_engine::protection::import(self.image(), &|| cancel.check().is_err());
        cancel.check()?;
        let mut report = result?;
        if location.is_some() || symbol.is_some() {
            let instructions = self.disassemble(location, symbol, byte_count, count)?;
            report.instructions_scanned = instructions.len();
            report.instructions = instructions
                .iter()
                .filter_map(lithosphere_engine::protection::instruction)
                .collect();
        }
        Ok(report)
    }
    pub fn unwind_info(
        &self,
        cancel: &review::Cancellation,
    ) -> Result<lithosphere_engine::unwind::Report> {
        lithosphere_engine::unwind::import(self.image(), &|| cancel.is_cancelled())
    }
    pub fn discover_functions(
        &self,
        explicit: &[Location],
        work_budget: usize,
        cancel: &review::Cancellation,
    ) -> Result<lithosphere_engine::discovery::Report> {
        cancel.check()?;
        let result = lithosphere_engine::discovery::with_budget(
            self.image(),
            explicit,
            work_budget,
            &|| cancel.check().is_err(),
        );
        cancel.check()?;
        result
    }
    pub fn control_targets(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        bytes: usize,
        count: usize,
        cancel: &review::Cancellation,
    ) -> Result<lithosphere_engine::control_recovery::Resolution> {
        cancel.check()?;
        let instructions = self.lift(location, symbol, bytes, count)?;
        lithosphere_engine::control_recovery::in_image(&self.image, &instructions, &|| {
            cancel.is_cancelled()
        })
    }
    pub fn program(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        bytes: usize,
        count: usize,
        options: ProgramOptions<'_>,
    ) -> Result<lithosphere_engine::program::Program> {
        self.program_cancellable(location, symbol, bytes, count, options, &Default::default())
    }
    pub fn program_cancellable(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        bytes: usize,
        count: usize,
        options: ProgramOptions<'_>,
        cancel: &review::Cancellation,
    ) -> Result<lithosphere_engine::program::Program> {
        use lithosphere_engine::program::{self, Input, Origin};
        use lithosphere_engine::transfer::{Authority, Boundaries, Boundary};
        cancel.check()?;
        if options.function_entries.len() > 32 {
            return Err(Error::new(
                "entry_limit",
                "at most32 explicit function entries",
            ));
        }
        let profile = lithosphere_engine::abi::Profile::for_image(&self.image)?;
        if options.summaries.len() > 32 || options.external_symbols.len() > 32 {
            return Err(Error::new("summary_limit", "at most 32 external bindings"));
        }
        let root = self.lift(location, symbol, bytes, count)?;
        let entry = root
            .first()
            .ok_or_else(|| Error::new("empty_ir", "no root instructions"))?
            .location
            .clone();
        let mut bindings = std::collections::BTreeMap::new();
        let mut extra = options
            .function_entries
            .iter()
            .map(|at| Boundary {
                entry: at.clone(),
                authority: Authority::ExplicitEntry,
            })
            .collect::<Vec<_>>();
        for summary in options.summaries {
            cancel.check()?;
            if let Origin::Summary { sha256, .. } = summary.input_for_profile(profile)?.origin {
                extra.push(Boundary {
                    entry: summary.target.clone(),
                    authority: Authority::ExternalSummary { sha256 },
                });
            }
            if summary.target.space != entry.space
                || bindings.insert(summary.target.address, summary).is_some()
            {
                return Err(Error::new(
                    "summary_identity",
                    "duplicate or mixed-space external summary",
                ));
            }
        }
        let external: std::collections::BTreeSet<_> = options
            .external_symbols
            .iter()
            .map(|name| self.image.symbol_location(name).map(|(_, at)| at.address))
            .collect::<Result<_>>()?;
        if !extra.iter().any(|b| b.entry == entry) {
            extra.insert(
                0,
                Boundary {
                    entry: entry.clone(),
                    authority: Authority::ExplicitEntry,
                },
            );
        }
        let boundaries =
            Boundaries::from_image(&self.image, &entry.space, extra, &|| cancel.is_cancelled())?;
        program::recover_with_boundaries(
            entry.clone(),
            options.return_width,
            Some(&self.image),
            &boundaries,
            &|| cancel.is_cancelled(),
            |at| {
                if let Some(summary) = bindings.get(&at.address) {
                    return summary.input_for_profile(profile).map(Some);
                }
                if external.contains(&at.address)
                    || boundaries.get(at).is_some_and(|boundary| {
                        matches!(boundary.authority, Authority::LinkedImport { .. })
                    })
                {
                    return Ok(None);
                }
                if *at == entry {
                    return Ok(Some(Input {
                        origin: Origin::Image,
                        instructions: root.clone(),
                    }));
                }
                if let Some(s) = self.image.symbols.iter().find(|s| {
                    s.location.as_ref() == Some(at) && !s.undefined && s.kind == "function"
                }) {
                    return Ok(Some(Input {
                        origin: Origin::Image,
                        instructions: self.lift(None, Some(&s.name), bytes, count)?,
                    }));
                }
                let region = self.image.regions.iter().find(|r| {
                    r.space == at.space
                        && r.permissions.contains('x')
                        && r.start.0 <= at.address.0
                        && r.end().is_ok_and(|end| at.address.0 < end)
                });
                match region {
                    Some(region) => Ok(Some(Input {
                        origin: Origin::Image,
                        instructions: self.lift(
                            Some(at.clone()),
                            None,
                            bytes.min((region.end()? - at.address.0) as usize),
                            count,
                        )?,
                    })),
                    None => Ok(None),
                }
            },
        )
    }
    pub fn decompile(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
        return_width: u8,
    ) -> Result<Decompilation> {
        let profile = lithosphere_engine::abi::Profile::for_image(&self.image)?;
        let instructions = self.lift(location, symbol, byte_count, count)?;
        match lithosphere_engine::high::reconstruct_with_profile(
            &instructions,
            return_width,
            profile,
        ) {
            Ok(function) => Ok(Decompilation::Scalar(Box::new(function))),
            Err(error)
                if matches!(error.code, "unsupported_decompilation" | "program_required") =>
            {
                match self.analyze_ssa_instructions(&instructions, return_width, &|| false) {
                    Ok(function) => Ok(Decompilation::ControlFlow(Box::new(function))),
                    Err(error)
                        if matches!(
                            error.code,
                            "program_required"
                                | "unsupported_decompilation"
                                | "incomplete_control_flow"
                                | "unsupported_tail_branch"
                        ) =>
                    {
                        let entry = instructions
                            .first()
                            .ok_or_else(|| Error::new("empty_ir", "no root instructions"))?
                            .location
                            .clone();
                        let result = self
                            .program(
                                Some(entry),
                                None,
                                byte_count,
                                count,
                                ProgramOptions {
                                    function_entries: &[],
                                    return_width,
                                    external_symbols: &[],
                                    summaries: &[],
                                },
                            )
                            .or_else(|error| {
                                self.recover_program_root(
                                    &instructions,
                                    return_width,
                                    &Default::default(),
                                    error,
                                )
                            })?;
                        Ok(Decompilation::Program(Box::new(result)))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }
    fn recover_program_root(
        &self,
        instructions: &[lithosphere_engine::ir::LiftedInstruction],
        return_width: u8,
        cancel: &review::Cancellation,
        diagnostic: Error,
    ) -> Result<lithosphere_engine::program::Program> {
        use lithosphere_engine::program::{self, Input, Origin};
        // A callee can exceed supported recovery even when the root's own
        // control flow is closed. The program still records every absent unit.
        if !matches!(
            diagnostic.code,
            "unsupported_decompilation"
                | "unsupported_tail_branch"
                | "incomplete_control_flow"
                | "unresolved_control_flow"
        ) {
            return Err(diagnostic);
        }
        cancel.check()?;
        let Some(first) = instructions.first() else {
            return Err(diagnostic);
        };
        program::recover_in_image(
            &self.image,
            first.location.clone(),
            return_width,
            &|| cancel.is_cancelled(),
            |at| {
                Ok((*at == first.location).then(|| Input {
                    instructions: instructions.to_vec(),
                    origin: Origin::Image,
                }))
            },
        )
        .map_err(|error| {
            if error.code == "cancelled" {
                error
            } else {
                diagnostic
            }
        })
    }
    fn analyze_ssa_instructions(
        &self,
        instructions: &[lithosphere_engine::ir::LiftedInstruction],
        return_width: u8,
        cancel: &dyn Fn() -> bool,
    ) -> Result<lithosphere_engine::ssa::Function> {
        let mut function = lithosphere_engine::ssa::recover_adaptive_in_image(
            &self.image,
            instructions,
            return_width,
            cancel,
        )?;
        let statements = lithosphere_engine::structure::recover(&function)?;
        let (c, pseudocode) = lithosphere_engine::structure::emit(&function, &statements)?;
        function.c_source = c;
        function.pseudocode = pseudocode;
        function.structure = statements;
        Ok(function)
    }
    pub fn analyze_ssa(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
        return_width: u8,
    ) -> Result<lithosphere_engine::ssa::Function> {
        lithosphere_engine::abi::Profile::for_image(&self.image)?;
        let instructions = self.lift(location, symbol, byte_count, count)?;
        self.analyze_ssa_instructions(&instructions, return_width, &|| false)
    }
    pub fn control_flow(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
    ) -> Result<lithosphere_engine::cfg::Graph> {
        lithosphere_engine::cfg::recover_in_image(
            &self.image,
            &self.lift(location, symbol, byte_count, count)?,
            &|| false,
        )
    }
    pub fn execute_ssa(
        &self,
        function: &lithosphere_engine::ssa::Function,
        arguments: &[u64],
        state: Option<lithosphere_engine::interpreter::MachineState>,
        budget: usize,
    ) -> Result<lithosphere_engine::ssa::Execution> {
        if function.machine_state {
            let profile = lithosphere_engine::abi::Profile::from_name(function.abi)?;
            if arguments.len() > profile.arguments().len() {
                return Err(Error::new(
                    "argument_required",
                    "integer argument count exceeds the selected ABI register limit",
                ));
            }
            let mut state = state.ok_or_else(|| {
                Error::new(
                    "machine_state_required",
                    "stack reconstruction needs private GPR and memory inputs",
                )
            })?;
            for (&register, &value) in profile.arguments().iter().zip(arguments) {
                state.registers.insert(register, Address(value));
            }
            return lithosphere_engine::ssa::execute_machine(function, state, budget);
        }
        match state {
            Some(state) => lithosphere_engine::ssa::execute_with_memory(
                function,
                arguments,
                state.memory,
                budget,
            ),
            None => lithosphere_engine::ssa::execute(function, arguments, budget),
        }
    }
    pub fn lift(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
    ) -> Result<Vec<lithosphere_engine::ir::LiftedInstruction>> {
        Ok(self
            .disassemble(location, symbol, byte_count, count)?
            .iter()
            .map(lithosphere_engine::lift::lift)
            .collect())
    }
    pub fn execute_ir(
        &self,
        instructions: &[lithosphere_engine::ir::LiftedInstruction],
        state: lithosphere_engine::interpreter::MachineState,
        steps: usize,
    ) -> Result<lithosphere_engine::interpreter::Execution> {
        lithosphere_engine::interpreter::execute(instructions, state, steps)
    }
    pub fn open(path: &Path, raw: Option<RawConfig>, limits: Limits) -> Result<Self> {
        Self::open_with_options(path, raw, Default::default(), limits)
    }
    pub fn open_with_options(
        path: &Path,
        raw: Option<RawConfig>,
        options: lithosphere_engine::LoadOptions,
        limits: Limits,
    ) -> Result<Self> {
        Ok(Self::from_image(Image::open_with_options(
            path, raw, options, limits,
        )?))
    }
    pub fn image(&self) -> &Image {
        &self.image
    }
    pub fn envelope<T>(&self, data: T) -> Envelope<T> {
        Envelope {
            schema_version: 1,
            status: "ok",
            artifact_sha256: self.image.info.artifact_sha256.clone(),
            data,
        }
    }
    pub fn summary(&self) -> Summary<'_> {
        Summary {
            image: &self.image.info,
            source_artifact_sha256: self.source_artifact_sha256(),
            patch_state_sha256: self.patch_state_sha256(),
            debug_source: self.pdb().map(|p| &p.identity),
            regions: self.image.regions.len(),
            sections: self.image.sections.len(),
            symbols: self.image.symbols.len(),
            relocations: self.image.relocations.len(),
            imports: self.image.imports.len(),
            instruction_decoder: match self.image.info.architecture.as_str() {
                "x86_64" => "x86_64",
                "aarch64" => "aarch64",
                _ => "unsupported",
            },
            decompiler: if self.image.info.architecture == "x86_64"
                && matches!(self.image.info.format.as_str(), "elf" | "raw")
            {
                "native_scalar_sysv_preview"
            } else if lithosphere_engine::abi::Profile::for_image(&self.image).is_ok() {
                "native_platform_gpr_preview"
            } else {
                "unsupported"
            },
        }
    }
    pub fn regions(&self, q: &Query) -> Result<Page<&Region>> {
        page(
            self.image
                .regions
                .iter()
                .filter(|r| q.filter.as_ref().is_none_or(|f| r.name.contains(f))),
            q,
        )
    }
    pub fn sections(&self, q: &Query) -> Result<Page<&Section>> {
        page(
            self.image
                .sections
                .iter()
                .filter(|r| q.filter.as_ref().is_none_or(|f| r.name.contains(f))),
            q,
        )
    }
    pub fn symbols(&self, q: &Query) -> Result<Page<&Symbol>> {
        page(
            self.image
                .symbols
                .iter()
                .filter(|r| q.filter.as_ref().is_none_or(|f| r.name.contains(f))),
            q,
        )
    }
    pub fn relocations(&self, q: &Query) -> Result<Page<&Relocation>> {
        page(
            self.image
                .relocations
                .iter()
                .filter(|r| q.filter.as_ref().is_none_or(|f| r.target.contains(f))),
            q,
        )
    }
    pub fn imports(&self, q: &Query) -> Result<Page<&Import>> {
        page(
            self.image.imports.iter().filter(|r| {
                q.filter
                    .as_ref()
                    .is_none_or(|f| r.name.contains(f) || r.library.contains(f))
            }),
            q,
        )
    }
    pub fn read_memory(&self, at: &Location, length: usize) -> Result<ReadResult> {
        self.image.read_memory(at, length)
    }
    pub fn read_file(&self, at: Address, length: usize) -> Result<ReadResult> {
        self.image.read_file(at, length)
    }
    pub fn disassemble(
        &self,
        location: Option<Location>,
        symbol: Option<&str>,
        byte_count: usize,
        count: usize,
    ) -> Result<Vec<InstructionView>> {
        self.image.validate_read_length(byte_count)?;
        let (location, limit) = match (location, symbol) {
            (Some(at), None) => (at, byte_count),
            (None, Some(name)) => {
                let (symbol, at) = self.image.symbol_location(name)?;
                let region = self
                    .image
                    .regions
                    .iter()
                    .find(|r| {
                        r.space == at.space
                            && r.start.0 <= at.address.0
                            && r.end().is_ok_and(|end| at.address.0 < end)
                    })
                    .ok_or_else(|| {
                        Error::new(
                            "unmapped_symbol",
                            "symbol is not backed by a mapped section or segment",
                        )
                    })?;
                let boundary = if symbol.size != 0 {
                    symbol.size.min(region.end()? - at.address.0)
                } else {
                    self.image
                        .symbols
                        .iter()
                        .filter_map(|s| s.location.as_ref())
                        .filter(|other| other.space == at.space && other.address.0 > at.address.0)
                        .map(|other| other.address.0 - at.address.0)
                        .min()
                        .unwrap_or(region.end()? - at.address.0)
                        .min(region.end()? - at.address.0)
                };
                (at, boundary.min(byte_count as u64) as usize)
            }
            _ => {
                return Err(Error::new(
                    "location_required",
                    "choose exactly one address or defined symbol",
                ));
            }
        };
        decode(&self.image, &location, limit, count)
    }
}
