//! Bounded recursive decoding. Function candidates and decoded bytes are evidence,
//! not proofs of source boundaries or run-time reachability.
use crate::{Address, Error, Image, Location, Region, Result};
use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod encoded;
pub use encoded::{aarch64_encoded_references_to, EncodedReference, EncodedReferenceScan};

type Key = (String, Address);
const MAX_HEADS: usize = 4096;
const MAX_EDGES: usize = 65_536;
const MAX_RANGES: usize = 65_536;
pub const MAX_WORK: usize = 262_144;

fn key(at: &Location) -> Key {
    (at.space.clone(), at.address)
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    DefinedSymbol {
        record: usize,
    },
    ImageEntry,
    ExplicitEntry,
    DirectCall {
        source: Location,
        instruction_hex: String,
    },
}
#[derive(Debug, Serialize)]
pub struct Head {
    pub location: Location,
    pub name: String,
    pub declared_size: u64,
    pub confidence: &'static str,
    pub origins: Vec<Origin>,
    pub entry_decoded: bool,
}
#[derive(Debug, Serialize)]
pub struct Range {
    pub function: Location,
    pub start: Location,
    pub length: usize,
    pub instructions: usize,
}
#[derive(Debug, Serialize)]
pub struct Edge {
    pub function: Location,
    pub source: Location,
    pub target: Option<Location>,
    pub kind: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub location: Location,
    pub code: &'static str,
    pub message: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub heads: Vec<Head>,
    pub decoded_ranges: Vec<Range>,
    pub edges: Vec<Edge>,
    pub diagnostics: Vec<Diagnostic>,
    pub omitted_diagnostics: usize,
    pub work_items: usize,
    pub decoded_instructions: usize,
    pub bounded_scan_complete: bool,
    pub assumptions: Vec<&'static str>,
}
#[derive(Clone)]
struct Fact {
    length: usize,
    flow: FlowControl,
    target: Option<Location>,
    data: Option<Location>,
}
fn instruction_fact(image: &Image, at: &Location, bytes: &[u8]) -> Result<Fact> {
    if image.info.architecture == "aarch64" {
        if at.address.0 & 3 != 0 {
            return Err(Error::new(
                "instruction_alignment",
                "AArch64 discovery address must be four-byte aligned",
            ));
        }
        use yaxpeax_arch::{Decoder as _, U8Reader};
        use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};
        let instruction = InstDecoder::default()
            .decode(&mut U8Reader::new(&bytes[..bytes.len().min(4)]))
            .map_err(|_| Error::new("invalid_code", "incomplete or invalid AArch64 instruction"))?;
        let flow = crate::decode::aarch64::flow_control(instruction.opcode);
        let data = if matches!(instruction.opcode, Opcode::ADR | Opcode::ADRP | Opcode::LDR) {
            instruction.operands.iter().find_map(|operand| {
                if let Operand::PCOffset(offset) = operand {
                    Some(Location {
                        space: at.space.clone(),
                        address: Address(
                            (if instruction.opcode == Opcode::ADRP {
                                at.address.0 & !4095
                            } else {
                                at.address.0
                            })
                            .wrapping_add(*offset as u64),
                        ),
                    })
                } else {
                    None
                }
            })
        } else {
            None
        };
        return Ok(Fact {
            length: 4,
            flow,
            target: crate::decode::aarch64::encoded_target(&instruction, flow, at),
            data,
        });
    }
    let mut decoder = Decoder::with_ip(64, bytes, at.address.0, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return Err(Error::new(
            "invalid_code",
            "candidate does not decode to a complete x86 instruction",
        ));
    }
    let target = (0..instruction.op_count())
        .any(|n| {
            matches!(
                instruction.op_kind(n),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        })
        .then(|| Location {
            space: at.space.clone(),
            address: Address(instruction.near_branch_target()),
        });
    let data = instruction.is_ip_rel_memory_operand().then(|| Location {
        space: at.space.clone(),
        address: Address(instruction.ip_rel_memory_address()),
    });
    Ok(Fact {
        length: instruction.len(),
        flow: instruction.flow_control(),
        target,
        data,
    })
}
struct Scan<'a> {
    image: &'a Image,
    cancel: &'a dyn Fn() -> bool,
    budget: usize,
    regions: BTreeMap<Key, &'a Region>,
    relocations: BTreeMap<Key, u128>,
    heads: BTreeMap<Key, Head>,
    decoded: BTreeMap<Key, Fact>,
    visited: BTreeSet<(Key, Key)>,
    per_function: BTreeMap<Key, (usize, usize)>,
    queue: VecDeque<(Location, Location)>,
    report: Report,
}
impl Scan<'_> {
    fn check(&self) -> Result<()> {
        if (self.cancel)() {
            Err(Error::new("cancelled", "function discovery cancelled"))
        } else {
            Ok(())
        }
    }
    fn diagnostic(&mut self, at: &Location, code: &'static str, message: impl Into<String>) {
        self.report.bounded_scan_complete = false;
        if self.report.diagnostics.len() < 128 {
            self.report.diagnostics.push(Diagnostic {
                location: at.clone(),
                code,
                message: message.into(),
            });
        } else {
            self.report.omitted_diagnostics += 1;
        }
    }
    fn input(&self, at: &Location) -> Result<&[u8]> {
        let region = self
            .regions
            .range(..=key(at))
            .next_back()
            .map(|(_, r)| *r)
            .filter(|r| {
                r.space == at.space
                    && at.address.0 >= r.start.0
                    && at.address.0 - r.start.0 < r.size
            })
            .ok_or_else(|| Error::new("unmapped_code", "candidate is outside mapped input"))?;
        if !region.permissions.contains('x') {
            return Err(Error::new(
                "nonexecutable_code",
                "candidate mapping is not executable",
            ));
        }
        let offset = at.address.0 - region.start.0;
        if offset >= region.file_size {
            return Err(Error::new(
                "unbacked_code",
                "zero-filled bytes are not a discovery seed",
            ));
        }
        let length = (region.file_size - offset)
            .min(region.size - offset)
            .min(15) as usize;
        let start = region
            .file_offset
            .0
            .checked_add(offset)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| Error::new("range_overflow", "code file offset overflows"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| Error::new("range_overflow", "code file range overflows"))?;
        self.image
            .bytes
            .get(start..end)
            .ok_or_else(|| Error::new("unbacked_code", "code bytes exceed immutable input"))
    }
    fn head(&mut self, at: Location, origin: Origin, name: Option<&str>, size: u64) -> Result<()> {
        self.check()?;
        if let Err(e) = self.input(&at) {
            self.diagnostic(&at, e.code, e.message);
            return Ok(());
        }
        let k = key(&at);
        if !self.heads.contains_key(&k) && self.heads.len() == MAX_HEADS {
            self.diagnostic(&at, "discovery_head_limit", "at most4096 function heads");
            return Ok(());
        }
        let declared = !matches!(origin, Origin::DirectCall { .. });
        let head = self.heads.entry(k).or_insert_with(|| {
            self.queue.push_back((at.clone(), at.clone()));
            Head {
                location: at.clone(),
                name: name
                    .filter(|n| !n.is_empty())
                    .map_or_else(|| format!("function_{:x}", at.address.0), str::to_owned),
                declared_size: size,
                confidence: if declared { "declared" } else { "candidate" },
                origins: vec![],
                entry_decoded: false,
            }
        });
        if declared {
            head.confidence = "declared";
        }
        if matches!(origin, Origin::DefinedSymbol { .. }) && head.declared_size == 0 {
            head.declared_size = size;
            if let Some(name) = name.filter(|n| !n.is_empty()) {
                head.name = name.to_owned();
            }
        }
        if !head.origins.contains(&origin) {
            if head.origins.len() < 64 {
                head.origins.push(origin);
            } else {
                self.diagnostic(
                    &at,
                    "discovery_evidence_limit",
                    "at most64 origins per head",
                );
            }
        }
        Ok(())
    }
    fn edge(
        &mut self,
        owner: &Location,
        at: &Location,
        target: Option<Location>,
        kind: &'static str,
    ) -> bool {
        if self.report.edges.len() == MAX_EDGES {
            self.diagnostic(at, "discovery_edge_limit", "at most65536 discovery edges");
            return false;
        }
        self.report.edges.push(Edge {
            function: owner.clone(),
            source: at.clone(),
            target,
            kind,
        });
        true
    }
    fn fact(&mut self, at: &Location) -> Result<Fact> {
        if let Some(fact) = self.decoded.get(&key(at)) {
            return Ok(fact.clone());
        }
        let bytes = self.input(at)?;
        let fact = instruction_fact(self.image, at, bytes)?;
        let length = fact.length;
        let end = u128::from(at.address.0) + length as u128;
        if self
            .relocations
            .range(
                ..(
                    at.space.clone(),
                    Address(end.min(u128::from(u64::MAX)) as u64),
                ),
            )
            .next_back()
            .is_some_and(|((space, _), &reloc_end)| {
                *space == at.space && reloc_end > u128::from(at.address.0)
            })
        {
            return Err(Error::new(
                "unapplied_code_relocation",
                "instruction overlaps relocation-dependent bytes",
            ));
        }
        let overlap =
            self.decoded
                .range(..key(at))
                .next_back()
                .is_some_and(|((space, start), fact)| {
                    *space == at.space
                        && u128::from(start.0) + fact.length as u128 > u128::from(at.address.0)
                })
                || self
                    .decoded
                    .range(key(at)..)
                    .next()
                    .is_some_and(|((space, start), _)| {
                        *space == at.space && u128::from(start.0) < end
                    });
        if overlap {
            return Err(Error::new(
                "overlapping_code",
                "candidate enters an already decoded instruction interior",
            ));
        }
        self.decoded.insert(key(at), fact.clone());
        Ok(fact)
    }
    fn block(&mut self, owner: Location, start: Location) -> Result<()> {
        let mut at = start.clone();
        let mut length = 0;
        let mut instructions = 0;
        loop {
            self.check()?;
            // A declared entry already has its own work item. Following it under
            // this owner would repeatedly scan neighboring functions.
            if at != owner
                && self
                    .heads
                    .get(&key(&at))
                    .is_some_and(|head| head.confidence == "declared")
            {
                break;
            }
            if self.report.work_items >= self.budget {
                self.diagnostic(
                    &at,
                    "discovery_work_limit",
                    "recursive decoding budget exhausted",
                );
                break;
            }
            self.report.work_items += 1;
            let usage = self.per_function.entry(key(&owner)).or_default();
            if usage.0 >= 1024 || usage.1 >= 4096 {
                self.diagnostic(
                    &at,
                    "discovery_function_limit",
                    "at most1024 instructions/4096 reached bytes per head",
                );
                break;
            }
            if !self.visited.insert((key(&owner), key(&at))) {
                break;
            }
            let fact = match self.fact(&at) {
                Ok(f) => f,
                Err(e) => {
                    self.diagnostic(&at, e.code, e.message);
                    break;
                }
            };
            let usage = self.per_function.entry(key(&owner)).or_default();
            if usage.1 + fact.length > 4096 {
                self.diagnostic(
                    &at,
                    "discovery_function_limit",
                    "4096-byte per-head budget exceeded",
                );
                break;
            }
            usage.0 += 1;
            usage.1 += fact.length;
            length += fact.length;
            instructions += 1;
            if at == owner {
                self.heads.get_mut(&key(&owner)).unwrap().entry_decoded = true;
            }
            if let Some(to) = fact.data {
                if !self.edge(&owner, &at, Some(to), "data") {
                    break;
                }
            }
            let Some(next) = at
                .address
                .0
                .checked_add(fact.length as u64)
                .map(|address| Location {
                    space: at.space.clone(),
                    address: Address(address),
                })
            else {
                self.diagnostic(
                    &at,
                    "code_address_overflow",
                    "instruction continuation overflows",
                );
                break;
            };
            match fact.flow {
                FlowControl::Next => {
                    if self
                        .heads
                        .get(&key(&next))
                        .is_some_and(|head| head.confidence == "declared")
                    {
                        self.edge(&owner, &at, Some(next.clone()), "fallthrough");
                    }
                }
                FlowControl::Call => {
                    if let Some(target) = fact.target {
                        if !self.edge(&owner, &at, Some(target.clone()), "call") {
                            break;
                        }
                        // call-next is also a common PC-materialization idiom; retain
                        // its edge without inventing a distinct function boundary.
                        if target != next {
                            let instruction_hex =
                                crate::image::hex(&self.input(&at)?[..fact.length]);
                            self.head(
                                target,
                                Origin::DirectCall {
                                    source: at.clone(),
                                    instruction_hex,
                                },
                                None,
                                0,
                            )?;
                        }
                    } else {
                        self.edge(&owner, &at, None, "unresolved_call");
                        self.report.bounded_scan_complete = false;
                    }
                    if !self.edge(&owner, &at, Some(next.clone()), "possible_return") {
                        break;
                    }
                }
                FlowControl::IndirectCall => {
                    self.edge(&owner, &at, None, "unresolved_call");
                    self.report.bounded_scan_complete = false;
                    if !self.edge(&owner, &at, Some(next.clone()), "possible_return") {
                        break;
                    }
                }
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                    if let Some(target) = fact.target {
                        if !self.edge(&owner, &at, Some(target.clone()), "branch") {
                            break;
                        }
                        self.queue.push_back((owner.clone(), target));
                    } else {
                        self.edge(&owner, &at, None, "unresolved_branch");
                        self.report.bounded_scan_complete = false;
                    }
                    if fact.flow == FlowControl::UnconditionalBranch {
                        break;
                    }
                    self.edge(&owner, &at, Some(next.clone()), "fallthrough");
                }
                FlowControl::IndirectBranch => {
                    self.edge(&owner, &at, None, "unresolved_branch");
                    self.report.bounded_scan_complete = false;
                    break;
                }
                FlowControl::Return => {
                    self.edge(&owner, &at, None, "return");
                    break;
                }
                _ => {
                    self.edge(&owner, &at, None, "unsupported_transition");
                    self.report.bounded_scan_complete = false;
                    break;
                }
            }
            at = next;
        }
        if length != 0 {
            if self.report.decoded_ranges.len() < MAX_RANGES {
                self.report.decoded_ranges.push(Range {
                    function: owner,
                    start,
                    length,
                    instructions,
                });
            } else {
                self.diagnostic(
                    &start,
                    "discovery_range_limit",
                    "at most65536 decoded ranges",
                );
            }
        }
        Ok(())
    }
}

pub fn discover(image: &Image, explicit: &[Location], cancel: &dyn Fn() -> bool) -> Result<Report> {
    with_budget(image, explicit, MAX_WORK, cancel)
}
pub(crate) fn image_identity(image: &Image, cancel: &dyn Fn() -> bool) -> Result<String> {
    if cancel() {
        return Err(Error::new("cancelled", "discovery identity cancelled"));
    }
    let metadata = serde_json::to_vec(&(&image.info, &image.regions, &image.relocations))
        .map_err(|e| Error::new("image_identity", e.to_string()))?;
    if metadata.len() > 32 * 1024 * 1024 {
        return Err(Error::new(
            "discovery_limit",
            "mapping identity exceeds32MiB",
        ));
    }
    let mut hash = Sha256::new();
    for chunk in metadata.chunks(65536) {
        if cancel() {
            return Err(Error::new("cancelled", "discovery identity cancelled"));
        }
        hash.update(chunk);
    }
    Ok(format!("{:x}", hash.finalize()))
}
pub fn with_budget(
    image: &Image,
    explicit: &[Location],
    budget: usize,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    if cancel() {
        return Err(Error::new("cancelled", "function discovery cancelled"));
    }
    if !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
        || image.info.endianness != "little"
    {
        return Err(Error::new(
            "unsupported_discovery",
            "recursive discovery requires supported little-endian x86-64 or AArch64",
        ));
    }
    if explicit.len() > 32
        || budget == 0
        || budget > MAX_WORK
        || image.regions.len() > 200_000
        || image.relocations.len() > 200_000
        || image.symbols.len() > 200_000
    {
        return Err(Error::new(
            "discovery_limit",
            "at most32 explicit entries,262144 work items and200000 metadata entries",
        ));
    }
    let mapping_sha256 = image_identity(image, cancel)?;
    let mut scan=Scan { image,cancel,budget,regions:BTreeMap::new(),relocations:BTreeMap::new(),heads:BTreeMap::new(),decoded:BTreeMap::new(),visited:BTreeSet::new(),per_function:BTreeMap::new(),queue:VecDeque::new(),
        report:Report { artifact_sha256:image.info.artifact_sha256.clone(),mapping_sha256,heads:vec![],decoded_ranges:vec![],edges:vec![],diagnostics:vec![],omitted_diagnostics:0,work_items:0,decoded_instructions:0,bounded_scan_complete:true,
            assumptions:vec!["Only entry/symbol/explicit seeds and reachable encoded call candidates are explored; unvisited executable bytes remain unclassified, including possible functions and inline data",
                "Direct calls do not prove source function boundaries; call-next PC materialization is not a new head",
                "Call continuation is possible-return evidence, not a proof that the callee returns or that decoded paths execute",
                "Decoded ranges can be shared by heads; they do not establish exclusive function ownership or a contiguous function size",
                "Indirect targets remain explicit unresolved alternatives; discovery metrics are separate from target-resolution coverage"] } };
    for r in &image.regions {
        scan.check()?;
        r.end()?;
        if r.file_size > r.size
            || r.file_offset
                .0
                .checked_add(r.file_size)
                .is_none_or(|end| end > image.bytes.len() as u64)
        {
            return Err(Error::new(
                "invalid_mapping",
                "discovery mapping exceeds immutable file bytes or virtual size",
            ));
        }
        if r.size != 0 && scan.regions.insert((r.space.clone(), r.start), r).is_some() {
            return Err(Error::new(
                "overlapping_mappings",
                "duplicate discovery mapping start",
            ));
        }
    }
    let mut previous: Option<&Region> = None;
    for r in scan.regions.values() {
        scan.check()?;
        if previous.is_some_and(|p| p.space == r.space && p.start.0 + p.size > r.start.0) {
            return Err(Error::new(
                "overlapping_mappings",
                "ambiguous discovery mapping",
            ));
        }
        previous = Some(r);
    }
    let mut ranges: Vec<_> = image
        .relocations
        .iter()
        .map(|r| {
            (
                (r.location.space.clone(), r.location.address),
                if r.bits == 0 {
                    1u128 << 64
                } else {
                    u128::from(r.location.address.0) + u128::from(r.bits).div_ceil(8)
                },
            )
        })
        .collect();
    ranges.sort_unstable();
    for (start, end) in ranges {
        scan.check()?;
        if let Some((last_start, last_end)) = scan
            .relocations
            .last_key_value()
            .map(|(k, v)| (k.clone(), *v))
            .filter(|(k, v)| k.0 == start.0 && u128::from(start.1 .0) <= *v)
        {
            scan.relocations.insert(last_start, last_end.max(end));
        } else {
            scan.relocations.insert(start, end);
        }
    }
    if let Some(at) = &image.info.entry {
        scan.head(at.clone(), Origin::ImageEntry, Some("entry"), 0)?;
    }
    for (record, symbol) in image.symbols.iter().enumerate() {
        scan.check()?;
        if symbol.kind == "function" && !symbol.undefined {
            if let Some(at) = &symbol.location {
                scan.head(
                    at.clone(),
                    Origin::DefinedSymbol { record },
                    Some(&symbol.name),
                    symbol.size,
                )?;
            }
        }
    }
    for at in explicit {
        scan.head(at.clone(), Origin::ExplicitEntry, None, 0)?;
    }
    while let Some((owner, start)) = scan.queue.pop_front() {
        scan.block(owner, start)?;
        if scan.report.work_items >= budget
            || scan.report.edges.len() >= MAX_EDGES
            || scan.report.decoded_ranges.len() >= MAX_RANGES
        {
            break;
        }
    }
    scan.check()?;
    if !scan.queue.is_empty() {
        scan.report.bounded_scan_complete = false;
    }
    scan.report.decoded_instructions = scan.decoded.len();
    scan.report.heads = scan.heads.into_values().collect();
    Ok(scan.report)
}
