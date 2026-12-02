//! Shared review data and navigation. Windows never become analysis authority.
use crate::{Inspection, ProgramOptions};
use lithosphere_engine::{
    cfg,
    ir::{Control, LiftedInstruction},
    program, ssa,
    structure::MappedLine,
    Address, Error, InstructionView, Location, Result,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

mod partial_flow;

#[derive(Debug, Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>, Option<std::time::Instant>);
impl Cancellation {
    pub fn with_timeout(timeout: std::time::Duration) -> Self {
        Self(Arc::default(), Some(std::time::Instant::now() + timeout))
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    pub fn check(&self) -> Result<()> {
        if self.0.load(Ordering::Acquire) {
            Err(Error::new("cancelled", "analysis was cancelled"))
        } else if self
            .1
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            Err(Error::new("analysis_budget", "analysis deadline exhausted"))
        } else {
            Ok(())
        }
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct FunctionEntry {
    pub location: Location,
    pub name: String,
    pub size: u64,
    pub source: &'static str,
    pub confidence: &'static str,
    pub origins: Vec<lithosphere_engine::discovery::Origin>,
    pub entry_decoded: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct StringEntry {
    pub location: Location,
    pub text: String,
    pub byte_length: usize,
}
#[derive(Debug, Clone, Serialize)]
pub struct Reference {
    pub from: Location,
    pub to: Location,
    pub function: Location,
    pub kind: &'static str,
}
#[derive(Serialize)]
#[serde(untagged)]
pub enum IncomingReference<'a> {
    Recursive(&'a Reference),
    Encoded {
        #[serde(flatten)]
        reference: lithosphere_engine::discovery::EncodedReference,
        to: &'a Location,
        evidence: &'static str,
    },
}
impl IncomingReference<'_> {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Recursive(reference) => reference.kind,
            Self::Encoded { reference, .. } => reference.kind,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct DiscoverySummary {
    pub mapping_sha256: String,
    pub heads: usize,
    pub decoded_instructions: usize,
    pub work_items: usize,
    pub unresolved_sites: usize,
    pub bounded_scan_complete: bool,
}
#[derive(Debug, Serialize)]
pub struct Index {
    pub artifact_sha256: String,
    pub functions: Vec<FunctionEntry>,
    pub code_ranges: Vec<lithosphere_engine::discovery::Range>,
    pub discovery: Option<DiscoverySummary>,
    pub strings: Vec<StringEntry>,
    pub references: Vec<Reference>,
    pub complete: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}
impl Index {
    pub fn references_to<'a>(&'a self, at: &'a Location) -> impl Iterator<Item = &'a Reference> {
        self.references.iter().filter(move |r| r.to == *at)
    }
    pub fn function_at(&self, at: &Location) -> Option<&FunctionEntry> {
        if let Some(function) = self.functions.iter().rev().find(|f| {
            f.location.space == at.space
                && f.location.address.0 <= at.address.0
                && (f.location == *at
                    || (f.size > 0 && at.address.0 - f.location.address.0 < f.size))
        }) {
            return Some(function);
        }
        let owner = self
            .code_ranges
            .iter()
            .filter(|r| {
                r.start.space == at.space
                    && r.start.address.0 <= at.address.0
                    && at.address.0 - r.start.address.0 < r.length as u64
            })
            .max_by_key(|r| r.function.address)
            .map(|r| &r.function)?;
        self.functions.iter().find(|f| f.location == *owner)
    }
}
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Analysis {
    Function { function: Box<ssa::Function> },
    Program { program: Box<program::Program> },
}
impl Analysis {
    pub fn root(&self) -> &ssa::Function {
        match self {
            Self::Function { function } => function,
            Self::Program { program } => &program.units[0].function,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct FunctionReview {
    pub entry: Location,
    pub instructions: Vec<InstructionView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protection_requirements: Vec<lithosphere_engine::protection::InstructionRequirement>,
    pub analysis: Option<Analysis>,
    pub pseudocode: Vec<MappedLine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::type_review::ReviewSignature>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub partial_control_flow: Vec<MappedLine>,
    pub diagnostic: Option<Error>,
}
impl FunctionReview {
    pub fn graph(&self) -> Option<&cfg::Graph> {
        self.analysis.as_ref().map(|a| &a.root().graph)
    }
}
impl Inspection {
    pub fn review_incoming_references<'a>(
        &self,
        index: &'a Index,
        target: &'a Location,
        cancel: &Cancellation,
    ) -> Result<(Vec<IncomingReference<'a>>, bool)> {
        let mut known = BTreeSet::new();
        let mut references: Vec<_> = index
            .references_to(target)
            .map(|reference| {
                known.insert((reference.from.address, reference.kind));
                IncomingReference::Recursive(reference)
            })
            .collect();
        let scan = lithosphere_engine::discovery::aarch64_encoded_references_to(
            self.image(),
            target,
            &|| cancel.is_cancelled(),
        )?;
        cancel.check()?;
        references.extend(scan.candidates.into_iter().filter_map(|reference| {
            known
                .insert((reference.from.address, reference.kind))
                .then_some(IncomingReference::Encoded {
                    reference,
                    to: target,
                    evidence: "encoded_section_candidate",
                })
        }));
        Ok((references, scan.truncated))
    }

    pub fn review_index(&self, cancel: &Cancellation) -> Result<Index> {
        cancel.check()?;
        let discovery =
            match self.discover_functions(&[], lithosphere_engine::discovery::MAX_WORK, cancel) {
                Ok(report) => Some(report),
                Err(error) if error.code == "unsupported_discovery" => None,
                Err(error) => return Err(error),
            };
        let (functions, code_ranges, references, summary, diagnostics, mut complete) = if let Some(
            report,
        ) =
            discovery
        {
            let summary = DiscoverySummary {
                mapping_sha256: report.mapping_sha256,
                heads: report.heads.len(),
                decoded_instructions: report.decoded_instructions,
                work_items: report.work_items,
                unresolved_sites: report
                    .edges
                    .iter()
                    .filter(|e| e.kind.starts_with("unresolved_"))
                    .count(),
                bounded_scan_complete: report.bounded_scan_complete,
            };
            let functions = report
                .heads
                .into_iter()
                .map(|head| {
                    use lithosphere_engine::discovery::Origin;
                    let source = if head
                        .origins
                        .iter()
                        .any(|o| matches!(o, Origin::DefinedSymbol { .. }))
                    {
                        "symbol"
                    } else if head.origins.contains(&Origin::ImageEntry) {
                        "entry_point"
                    } else {
                        "direct_call_candidate"
                    };
                    FunctionEntry {
                        location: head.location,
                        name: head.name,
                        size: head.declared_size,
                        source,
                        confidence: head.confidence,
                        origins: head.origins,
                        entry_decoded: head.entry_decoded,
                    }
                })
                .collect();
            let references = report
                .edges
                .into_iter()
                .filter_map(|edge| {
                    let kind = match edge.kind {
                        "call" => "call",
                        "branch" => "branch",
                        "data" => "data",
                        _ => return None,
                    };
                    Some(Reference {
                        from: edge.source,
                        to: edge.target?,
                        function: edge.function,
                        kind,
                    })
                })
                .collect();
            let mut diagnostics: Vec<_> = report
                .diagnostics
                .into_iter()
                .map(|d| format!("{}: {}: {}", d.location.address, d.code, d.message))
                .collect();
            if report.omitted_diagnostics != 0 {
                diagnostics.push(format!(
                    "{} further discovery diagnostics omitted",
                    report.omitted_diagnostics
                ));
            }
            (
                functions,
                report.decoded_ranges,
                references,
                Some(summary),
                diagnostics,
                report.bounded_scan_complete,
            )
        } else {
            // Preserve inspectable metadata on architectures whose native decoder
            // is not implemented; do not invent code or references for them.
            let mut functions = BTreeMap::new();
            for (record, symbol) in self.image().symbols.iter().enumerate() {
                cancel.check()?;
                if symbol.kind == "function" && !symbol.undefined {
                    if let Some(at) = &symbol.location {
                        functions
                            .entry((at.space.clone(), at.address))
                            .or_insert_with(|| FunctionEntry {
                                location: at.clone(),
                                name: symbol.name.clone(),
                                size: symbol.size,
                                source: "symbol",
                                confidence: "declared",
                                origins: vec![
                                    lithosphere_engine::discovery::Origin::DefinedSymbol { record },
                                ],
                                entry_decoded: false,
                            });
                    }
                }
            }
            if let Some(at) = &self.image().info.entry {
                functions
                    .entry((at.space.clone(), at.address))
                    .or_insert_with(|| FunctionEntry {
                        location: at.clone(),
                        name: "entry".into(),
                        size: 0,
                        source: "entry_point",
                        confidence: "declared",
                        origins: vec![lithosphere_engine::discovery::Origin::ImageEntry],
                        entry_decoded: false,
                    });
            }
            (functions.into_values().take(4096).collect(),vec![],vec![],None,
                vec!["Native recursive discovery unavailable for this architecture; function metadata is retained".into()],false)
        };
        let mut index = Index {
            artifact_sha256: self.image().info.artifact_sha256.clone(),
            functions,
            code_ranges,
            discovery: summary,
            strings: vec![],
            references,
            complete,
            diagnostics,
            limitations: vec![
                "NUL-terminated ASCII strings, minimum four bytes; no encoding inference",
                "Function candidates from bounded recursive entry/symbol/encoded-call traversal; unvisited executable bytes remain unclassified",
                "Completeness describes the bounded traversal/string scan, not discovery of every source function",
                "Call continuation is possible-return evidence; decoded ranges do not establish exclusive function ownership",
                "RIP-relative data and encoded control references only; indirect targets remain separate resolution work",
            ],
        };
        let mut remaining = 16 * 1024 * 1024usize;
        let mut string_ids = std::collections::BTreeSet::new();
        let sections = if self.image().sections.is_empty() {
            self.image()
                .regions
                .iter()
                .enumerate()
                .map(|(index, r)| lithosphere_engine::Section {
                    index,
                    name: r.name.clone(),
                    location: Location {
                        space: r.space.clone(),
                        address: r.start,
                    },
                    size: r.size,
                    file_offset: Some(r.file_offset),
                    file_size: r.file_size,
                    kind: "raw".into(),
                })
                .collect()
        } else {
            self.image().sections.clone()
        };
        'sections: for section in &sections {
            cancel.check()?;
            if section.file_size == 0 {
                continue;
            }
            let Some(file_offset) = section.file_offset else {
                continue;
            };
            // Non-allocated ELF sections may share virtual address zero. Only
            // index literals whose file and mapped identities actually agree.
            let mapped = self.image().regions.iter().any(|r| {
                r.space == section.location.space
                    && r.start.0 <= section.location.address.0
                    && section.location.address.0 - r.start.0 < r.file_size
                    && r.file_offset
                        .0
                        .checked_add(section.location.address.0 - r.start.0)
                        == Some(file_offset.0)
            });
            if !mapped {
                continue;
            }
            let size = section.file_size.min(remaining as u64).min(8 * 1024 * 1024) as usize;
            if size == 0 {
                complete = false;
                break;
            }
            if (size as u64) < section.file_size {
                complete = false;
            }
            let mut run = vec![];
            let mut run_start = 0u64;
            let mut overlong = false;
            for offset in (0..size).step_by(65536) {
                cancel.check()?;
                let at = Location {
                    space: section.location.space.clone(),
                    address: Address(
                        section
                            .location
                            .address
                            .0
                            .checked_add(offset as u64)
                            .ok_or_else(|| {
                                Error::new("range_overflow", "string range overflows")
                            })?,
                    ),
                };
                let length = (size - offset).min(65536);
                let (bytes, spans) = match self.image().memory_bytes(&at, length) {
                    Ok(value) => value,
                    Err(_) => {
                        complete = false;
                        continue 'sections;
                    }
                };
                if spans.first().and_then(|span| span.file_offset)
                    != Some(Address(file_offset.0 + offset as u64))
                {
                    complete = false;
                    continue 'sections;
                }
                remaining -= length;
                for (n, &byte) in bytes.iter().enumerate() {
                    if byte == 0 && run.len() >= 4 && !overlong {
                        let location = Location {
                            space: at.space.clone(),
                            address: Address(run_start),
                        };
                        if string_ids.insert((location.space.clone(), location.address)) {
                            index.strings.push(StringEntry {
                                location,
                                text: String::from_utf8_lossy(&run).into_owned(),
                                byte_length: run.len(),
                            });
                            if index.strings.len() >= 16384 {
                                complete = false;
                                break 'sections;
                            }
                        }
                    }
                    if byte.is_ascii_graphic() || byte == b' ' {
                        if run.is_empty() && !overlong {
                            run_start = at.address.0 + n as u64;
                        }
                        if run.len() < 4096 {
                            run.push(byte);
                        } else {
                            overlong = true;
                        }
                    } else {
                        run.clear();
                        overlong = false;
                    }
                }
            }
        }
        index.complete = complete;
        cancel.check()?;
        Ok(index)
    }
    pub fn review_function(
        &self,
        at: &Location,
        bytes: usize,
        count: usize,
        cancel: &Cancellation,
    ) -> Result<FunctionReview> {
        self.review_function_with_hints(at, bytes, count, &[], cancel)
    }

    fn review_window_bytes(&self, at: &Location, requested: usize) -> usize {
        let image = self.image();
        if image.info.format != "macho" {
            return requested;
        }
        let functions = image.symbols.iter().filter_map(|symbol| {
            let location = symbol.location.as_ref()?;
            (symbol.kind == "function" && !symbol.undefined && location.space == at.space)
                .then_some(location.address)
        });
        if !functions.clone().any(|address| address == at.address) {
            return requested;
        }
        let text_end = image.sections.iter().find_map(|section| {
            if section.kind != "Text" || section.location.space != at.space {
                return None;
            }
            let start = section.location.address.0;
            let end = start.checked_add(section.file_size.min(section.size))?;
            (start <= at.address.0 && at.address.0 < end).then_some(end)
        });
        let Some(text_end) = text_end else {
            return requested;
        };
        let end = functions
            .filter(|address| at.address < *address && address.0 < text_end)
            .min()
            .map_or(text_end, |address| address.0);
        requested.min(usize::try_from(end - at.address.0).unwrap_or(usize::MAX))
    }

    pub fn review_function_with_hints(
        &self,
        at: &Location,
        bytes: usize,
        count: usize,
        hints: &[lithosphere_engine::types::recovery::Hint],
        cancel: &Cancellation,
    ) -> Result<FunctionReview> {
        cancel.check()?;
        let signature = match self.source_review_signature(at, hints, cancel) {
            Ok(signature) => signature,
            Err(error) if hints.is_empty() && error.code != "cancelled" => None,
            Err(error) => return Err(error),
        };
        let return_registers = signature.as_ref().and_then(|s| s.return_registers);
        let bytes = self.review_window_bytes(at, bytes);
        let instructions = self.disassemble(Some(at.clone()), None, bytes, count)?;
        let lifted: Vec<LiftedInstruction> = instructions
            .iter()
            .map(lithosphere_engine::lift::lift)
            .collect();
        cancel.check()?;
        let reconstruct_machine = || -> Result<ssa::Function> {
            let mut function = ssa::recover_in_image(
                self.image(),
                &lifted,
                64,
                ssa::RecoveryMode::Machine,
                &|| cancel.is_cancelled(),
            )?;
            function.structure = lithosphere_engine::structure::recover(&function)?;
            Ok(function)
        };
        let reconstructed = if return_registers.is_some() {
            reconstruct_machine().and_then(|mut function| {
                (function.c_source, function.pseudocode) =
                    lithosphere_engine::structure::emit(&function, &function.structure)?;
                Ok(function)
            })
        } else {
            self.analyze_ssa_instructions(&lifted, 64, &|| cancel.is_cancelled())
        };
        let result = reconstructed
            .map(|function| Analysis::Function {
                function: Box::new(function),
            })
            .or_else(|error| {
                if !matches!(
                    error.code,
                    "unsupported_decompilation"
                        | "incomplete_control_flow"
                        | "unsupported_tail_branch"
                        | "program_required"
                ) {
                    return Err(error);
                }
                // A review only needs this entry's body. When a verified call
                // continuation crosses a declaration, retain that transfer
                // without first decoding the entire transitive call graph.
                let continuations: BTreeMap<_, _> = lifted
                    .iter()
                    .filter_map(|instruction| {
                        if let Some(Control::Call { return_to, .. }) = instruction.control {
                            Some((return_to, instruction.location.address))
                        } else {
                            None
                        }
                    })
                    .collect();
                let crossing_calls: BTreeSet<_> = self
                    .image()
                    .symbols
                    .iter()
                    .filter_map(|symbol| {
                        let target = symbol.location.as_ref()?;
                        (!symbol.undefined
                            && symbol.kind == "function"
                            && target != at
                            && target.space == at.space)
                            .then(|| continuations.get(&target.address).copied())
                            .flatten()
                    })
                    .collect();
                if !crossing_calls.is_empty() {
                    if let Ok(program) =
                        self.recover_program_root(&lifted, 64, cancel, error.clone())
                    {
                        if program.units[0]
                            .function
                            .graph
                            .tail_transfers
                            .iter()
                            .any(|proof| crossing_calls.contains(&proof.source.address))
                        {
                            return Ok(Analysis::Program {
                                program: Box::new(program),
                            });
                        }
                    }
                    cancel.check()?;
                }
                let recover_program = |bytes, count| {
                    self.program_cancellable(
                        Some(at.clone()),
                        None,
                        bytes,
                        count,
                        ProgramOptions {
                            function_entries: &[],
                            return_width: 64,
                            external_symbols: &[],
                            summaries: &[],
                        },
                        cancel,
                    )
                };
                // An exact window can already contain a complete program. Widening
                // it before recovery can add unrelated tables or consume its budget.
                let exact = recover_program(bytes, count);
                let program = match exact {
                    Ok(program) if program.status == "complete" => Ok(program),
                    Err(error) if error.code == "cancelled" => Err(error),
                    exact => {
                        let wide = (bytes < 4096 || count < 1024)
                            .then(|| recover_program(bytes.max(4096), count.max(1024)));
                        match wide {
                            Some(Ok(program)) => Ok(program),
                            Some(Err(error)) if error.code == "cancelled" => Err(error),
                            Some(Err(error)) => exact.or(Err(error)),
                            None => exact,
                        }
                    }
                }
                .or_else(|error| self.recover_program_root(&lifted, 64, cancel, error))?;
                cancel.check()?;
                Ok(Analysis::Program {
                    program: Box::new(program),
                })
            });
        cancel.check()?;
        let (analysis, diagnostic) = match result {
            Ok(analysis) => {
                let diagnostic = match &analysis {
                    Analysis::Program { program } if program.status != "complete" => {
                        Some(Error::new(
                            "partial_program",
                            format!(
                                "{} unresolved program target(s); retained reconstruction is partial",
                                program.unresolved.len()
                            ),
                        ))
                    }
                    _ => None,
                };
                (Some(analysis), diagnostic)
            }
            Err(error) => (None, Some(error)),
        };
        let mut pseudocode = analysis
            .as_ref()
            .map(|a| {
                let image_dispatch = lithosphere_engine::structure::has_image_dispatch(a.root());
                // For a stripped jump-table function, show its observed exit registers
                // even when the existing analysis and executable output use scalar SSA.
                let presentation = if image_dispatch && !a.root().machine_state {
                    match reconstruct_machine() {
                        Ok(machine) => Some(machine),
                        Err(error) if error.code == "cancelled" => return Err(error),
                        Err(_) => None,
                    }
                } else {
                    None
                };
                if !a.root().machine_state && !a.root().calls
                    || return_registers.is_some()
                    || image_dispatch
                    || lithosphere_engine::structure::has_x86_leaf_return(a.root())
                    || matches!(a, Analysis::Program { program } if program.status == "partial")
                {
                    let mut names = BTreeMap::new();
                    for symbol in &self.image().symbols {
                        cancel.check()?;
                        if !symbol.undefined && symbol.kind == "function" {
                            if let Some(location) = &symbol.location {
                                if location.space == at.space {
                                    names
                                        .entry(location.address)
                                        .or_insert(symbol.name.as_str());
                                }
                            }
                        }
                    }
                    for boundary in a
                        .root()
                        .graph
                        .tail_transfers
                        .iter()
                        .flat_map(|p| &p.targets)
                    {
                        if let lithosphere_engine::transfer::Authority::LinkedImport {
                            import_record,
                            ..
                        } = boundary.authority
                        {
                            if let Some(import) = self.image().imports.get(import_record) {
                                names
                                    .entry(boundary.entry.address)
                                    .or_insert(import.name.as_str());
                            }
                        }
                    }
                    if let Some(lines) = lithosphere_engine::structure::compact_program_lines(
                        presentation.as_ref().unwrap_or_else(|| a.root()),
                        &names,
                        self.image(),
                        lithosphere_engine::structure::ReviewTypes {
                            return_registers,
                            single_result: signature.as_ref().is_some_and(|s| s.scalar_gpr),
                            aggregate: signature.as_ref().and_then(|s| s.aggregate_result.as_ref()),
                            parameter_names: signature
                                .as_ref()
                                .map_or(&[], |s| s.parameter_names.as_slice()),
                        },
                    )? {
                        return Ok(lines);
                    }
                }
                lithosphere_engine::structure::mapped_lines(a.root(), &a.root().structure)
            })
            .transpose()?
            .unwrap_or_default();
        if let (Some(signature), false) = (&signature, pseudocode.is_empty()) {
            pseudocode.insert(
                0,
                MappedLine {
                    text: format!(
                        "// {} signature: {}",
                        signature.authority, signature.declaration
                    ),
                    locations: vec![at.clone()],
                },
            );
            if signature.aggregate && return_registers.is_none() {
                pseudocode.insert(1, MappedLine {
                    text: "// Aggregate ABI is unresolved in this view. The body shows machine storage effects.".into(),
                    locations: vec![at.clone()],
                });
            }
        }
        let partial_control_flow = if diagnostic.as_ref().is_some_and(|error| {
            error.code == "unsupported_tail_branch" && self.image().info.architecture == "aarch64"
        }) {
            partial_flow::recover(self.image(), at, &lifted, cancel)?
        } else {
            Vec::new()
        };
        let protection_requirements = instructions
            .iter()
            .filter_map(lithosphere_engine::protection::instruction)
            .collect();
        Ok(FunctionReview {
            protection_requirements,
            entry: at.clone(),
            instructions,
            analysis,
            pseudocode,
            signature,
            partial_control_flow,
            diagnostic,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Selection {
    pub location: Location,
    pub function: Option<Location>,
}
#[derive(Default)]
pub struct Navigation {
    entries: Vec<Selection>,
    cursor: Option<usize>,
}
impl Navigation {
    pub fn current(&self) -> Option<&Selection> {
        self.cursor.and_then(|n| self.entries.get(n))
    }
    pub fn visit(&mut self, selection: Selection) {
        if self.current() == Some(&selection) {
            return;
        }
        self.entries.truncate(self.cursor.map_or(0, |n| n + 1));
        self.entries.push(selection);
        if self.entries.len() > 128 {
            self.entries.remove(0);
        }
        self.cursor = Some(self.entries.len() - 1);
    }
    pub fn back(&mut self) -> Option<&Selection> {
        let n = self.cursor?;
        if n == 0 {
            return None;
        }
        self.cursor = Some(n - 1);
        self.current()
    }
    pub fn forward(&mut self) -> Option<&Selection> {
        let n = self.cursor?;
        if n + 1 >= self.entries.len() {
            return None;
        }
        self.cursor = Some(n + 1);
        self.current()
    }
    pub fn can_back(&self) -> bool {
        self.cursor.is_some_and(|n| n > 0)
    }
    pub fn can_forward(&self) -> bool {
        self.cursor.is_some_and(|n| n + 1 < self.entries.len())
    }
}
#[derive(Debug, Clone)]
pub struct Ticket {
    pub id: u64,
    pub cancellation: Cancellation,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    Idle,
    Running(u64),
    Ready(u64),
    Cancelled(u64),
    Failed(u64),
}
pub struct RequestGate {
    generation: u64,
    active: Option<Ticket>,
    pub state: JobState,
}
impl Default for RequestGate {
    fn default() -> Self {
        Self {
            generation: 0,
            active: None,
            state: JobState::Idle,
        }
    }
}
impl RequestGate {
    pub fn begin(&mut self) -> Result<Ticket> {
        self.cancel();
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::new("job_limit", "request identity exhausted"))?;
        let ticket = Ticket {
            id: self.generation,
            cancellation: Cancellation::default(),
        };
        self.active = Some(ticket.clone());
        self.state = JobState::Running(ticket.id);
        Ok(ticket)
    }
    pub fn cancel(&mut self) {
        if let Some(ticket) = self.active.take() {
            ticket.cancellation.cancel();
            self.state = JobState::Cancelled(ticket.id);
        }
    }
    /// A late completion never overwrites a newer selection or a cancellation.
    pub fn finish(&mut self, ticket: &Ticket, success: bool) -> bool {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.id != ticket.id)
            || ticket.cancellation.check().is_err()
        {
            return false;
        }
        self.active = None;
        self.state = if success {
            JobState::Ready(ticket.id)
        } else {
            JobState::Failed(ticket.id)
        };
        true
    }
}
