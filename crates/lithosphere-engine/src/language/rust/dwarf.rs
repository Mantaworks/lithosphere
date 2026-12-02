//! Bounded original DWARF decoding, independent of the editable type catalog.
use super::*;
use gimli::{AttributeValue as A, Dwarf, EndianSlice, LittleEndian, Reader as _};
use object::ObjectSection;
use std::collections::{BTreeMap, BTreeSet};
type Input<'a> = EndianSlice<'a, LittleEndian>;
pub(super) struct Output {
    pub records: Vec<Record>,
    pub complete: bool,
    pub limitations: Vec<String>,
}
#[derive(Clone)]
struct Die {
    at: u64,
    end: u64,
    unit: u64,
    tag: gimli::DwTag,
    parent: Option<u64>,
    children: Vec<u64>,
    name: Option<String>,
    linkage: Option<String>,
    ty: Option<u64>,
    inherit: Option<u64>,
    holder: Option<u64>,
    discr: Option<u64>,
    size: Option<u64>,
    align: Option<u64>,
    member: Option<u64>,
    count: Option<u64>,
    value: Option<u64>,
    address: Option<u64>,
    ranges: Vec<(u64, u64)>,
    strings: Vec<(u64, usize)>,
}
impl Default for Die {
    fn default() -> Self {
        Self {
            at: 0,
            end: 0,
            unit: 0,
            tag: gimli::DW_TAG_null,
            parent: None,
            children: vec![],
            name: None,
            linkage: None,
            ty: None,
            inherit: None,
            holder: None,
            discr: None,
            size: None,
            align: None,
            member: None,
            count: None,
            value: None,
            address: None,
            ranges: vec![],
            strings: vec![],
        }
    }
}
fn err(e: impl std::fmt::Display) -> Error {
    Error::new("language_rust_dwarf", e.to_string())
}
fn reference(v: A<Input<'_>>, unit: &gimli::Unit<Input<'_>>) -> Result<Option<u64>> {
    Ok(match v {
        A::UnitRef(o) => Some(
            o.to_debug_info_offset(&unit.header)
                .ok_or_else(|| bad("missing DWARF unit offset"))?
                .0 as u64,
        ),
        A::DebugInfoRef(o) => Some(o.0 as u64),
        A::DebugInfoRefSup(_) | A::DebugTypesRef(_) => {
            return Err(bad(
                "supplementary/type-unit Rust references require another profile",
            ))
        }
        _ => None,
    })
}
fn text(
    dwarf: &Dwarf<Input<'_>>,
    unit: &gimli::Unit<Input<'_>>,
    v: A<Input<'_>>,
    strings: &mut Vec<(u64, usize)>,
) -> Result<String> {
    let value = dwarf.attr_string(unit, v).map_err(err)?;
    let b = value.to_slice().map_err(err)?;
    if b.len() > 4095 {
        return Err(Error::new(
            "language_metadata_limit",
            "Rust debug string exceeds4095bytes",
        ));
    }
    if let A::DebugStrRef(o) = v {
        strings.push((o.0 as u64, b.len() + 1));
    }
    String::from_utf8(b.into_owned()).map_err(err)
}
struct Parsed {
    dies: BTreeMap<u64, Die>,
    info_file: u64,
    str_file: u64,
    abbrev_file: u64,
    abbrev_size: usize,
}
fn parse(image: &Image, cancel: &dyn Fn() -> bool) -> Result<Parsed> {
    let file = object::File::parse(image.object_bytes()).map_err(err)?;
    let mut total = 0usize;
    let mut offsets = BTreeMap::new();
    let sections = gimli::DwarfSections::load(|id: gimli::SectionId| -> Result<Vec<u8>> {
        check(cancel)?;
        let Some(section) = file.section_by_name(&id.name().replacen('.', "__", 1)) else {
            return Ok(vec![]);
        };
        let data = section.compressed_data().map_err(err)?;
        if data.format != object::CompressionFormat::None || section.relocations().next().is_some()
        {
            return Err(bad(
                "Rust companion must have uncompressed, fully linked DWARF sections",
            ));
        }
        total = total
            .checked_add(data.data.len())
            .ok_or_else(|| bad("debug section size overflows"))?;
        if data.data.len() > 8 * 1024 * 1024 || total > 32 * 1024 * 1024 {
            return Err(Error::new(
                "language_metadata_limit",
                "Rust DWARF exceeds8MiB/section or32MiB total",
            ));
        }
        let (off, size) = section
            .file_range()
            .ok_or_else(|| bad("Rust DWARF section is not file backed"))?;
        offsets.insert(id, (off + image.object_offset as u64, size as usize));
        Ok(data.data.to_vec())
    })?;
    let dwarf = sections.borrow(|data| EndianSlice::new(data, LittleEndian));
    let mut dies: BTreeMap<u64, Die> = BTreeMap::new();
    let mut headers = dwarf.units();
    let mut units = 0;
    while let Some(header) = headers.next().map_err(err)? {
        check(cancel)?;
        units += 1;
        if units > 256 {
            return Err(Error::new(
                "language_metadata_limit",
                "Rust DWARF exceeds256units",
            ));
        }
        if header.address_size() != 8
            || header.version() != 4
            || header.type_() != gimli::UnitType::Compilation
        {
            return Err(bad("unsupported Rust DWARF unit version/address size/type"));
        }
        let unit = dwarf.unit(header).map_err(err)?;
        let mut cursor = unit.entries();
        let mut stack = vec![];
        let mut valid = false;
        let mut unit_offset = 0;
        while let Some(entry) = cursor.next_dfs().map_err(err)? {
            check(cancel)?;
            if dies.len() >= 32768 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "Rust DWARF exceeds32768DIEs",
                ));
            }
            let depth = usize::try_from(entry.depth()).map_err(err)?;
            if depth > 128 || depth > stack.len() {
                return Err(bad("invalid/excessive Rust DWARF tree depth"));
            }
            stack.truncate(depth);
            let at = entry
                .offset()
                .to_debug_info_offset(&unit.header)
                .ok_or_else(|| bad("missing Rust DIE offset"))?
                .0 as u64;
            if depth == 0 {
                unit_offset = at;
                let language = entry.attr_value(gimli::DW_AT_language);
                if language != Some(A::Language(gimli::DW_LANG_Rust)) {
                    break;
                }
                let producer = text(
                    &dwarf,
                    &unit,
                    entry
                        .attr_value(gimli::DW_AT_producer)
                        .ok_or_else(|| bad("Rust CU lacks producer identity"))?,
                    &mut vec![],
                )?;
                if !producer.contains(PRODUCER) {
                    return Err(Error::new(
                        "language_rust_version",
                        format!("unsupported Rust producer {producer:?}; requires {PRODUCER}"),
                    ));
                }
                valid = true;
            }
            let mut d = Die {
                at,
                unit: unit_offset,
                tag: entry.tag(),
                parent: stack.last().copied(),
                ..Default::default()
            };
            for attr in entry.attrs() {
                let v = attr.value();
                match attr.name() {
                    gimli::DW_AT_name => d.name = Some(text(&dwarf, &unit, v, &mut d.strings)?),
                    gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                        d.linkage = Some(text(&dwarf, &unit, v, &mut d.strings)?)
                    }
                    gimli::DW_AT_producer => {
                        text(&dwarf, &unit, v, &mut d.strings)?;
                    }
                    gimli::DW_AT_type => d.ty = reference(v, &unit)?,
                    gimli::DW_AT_specification | gimli::DW_AT_abstract_origin => {
                        d.inherit = reference(v, &unit)?
                    }
                    gimli::DW_AT_containing_type => d.holder = reference(v, &unit)?,
                    gimli::DW_AT_discr => d.discr = reference(v, &unit)?,
                    gimli::DW_AT_byte_size => d.size = v.udata_value(),
                    gimli::DW_AT_alignment => d.align = v.udata_value(),
                    gimli::DW_AT_data_member_location => d.member = v.udata_value(),
                    gimli::DW_AT_count => d.count = v.udata_value(),
                    gimli::DW_AT_discr_value | gimli::DW_AT_const_value => {
                        d.value = v.udata_value()
                    }
                    gimli::DW_AT_location => {
                        if let A::Exprloc(expr) = v {
                            let mut ops = expr.operations(unit.encoding());
                            if let Some(gimli::Operation::Address { address }) =
                                ops.next().map_err(err)?
                            {
                                if ops.next().map_err(err)?.is_none() {
                                    d.address = Some(address);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if d.tag == gimli::DW_TAG_subprogram {
                let mut ranges = dwarf.die_ranges(&unit, entry).map_err(err)?;
                while let Some(r) = ranges.next().map_err(err)? {
                    if d.ranges.len() >= 256 {
                        return Err(bad("Rust function has too many debug ranges"));
                    }
                    d.ranges.push((r.begin, r.end));
                }
            }
            stack.push(at);
            d.end = cursor
                .next_offset()
                .to_debug_info_offset(&unit.header)
                .ok_or_else(|| bad("missing Rust DIE end"))?
                .0 as u64;
            if let Some(parent) = d.parent {
                if let Some(p) = dies.get_mut(&parent) {
                    p.children.push(at);
                }
            }
            dies.insert(at, d);
        }
        if !valid {
            continue;
        }
    }
    let info = offsets
        .get(&gimli::SectionId::DebugInfo)
        .copied()
        .ok_or_else(|| bad("missing Rust debug_info"))?;
    let strings = offsets
        .get(&gimli::SectionId::DebugStr)
        .copied()
        .ok_or_else(|| bad("missing Rust debug_str"))?;
    let abbrev = offsets
        .get(&gimli::SectionId::DebugAbbrev)
        .copied()
        .ok_or_else(|| bad("missing Rust debug_abbrev"))?;
    Ok(Parsed {
        dies,
        info_file: info.0,
        str_file: strings.0,
        abbrev_file: abbrev.0,
        abbrev_size: abbrev.1,
    })
}
struct Emitter<'a> {
    source: &'a Image,
    debug: &'a Image,
    parsed: &'a Parsed,
    reader: Reader<'a>,
    max: usize,
    text_bytes: usize,
    evidence_bytes: usize,
    records: Vec<Record>,
    complete: bool,
    issues: Vec<String>,
    symbols: BTreeMap<u64, Vec<&'a crate::Symbol>>,
}
impl Emitter<'_> {
    fn unwind(&mut self) -> Result<()> {
        let Some(section) = self
            .source
            .sections
            .iter()
            .find(|s| s.name == "__unwind_info" && s.location.space == "virtual")
        else {
            return Err(bad("Rust compact unwind metadata is missing"));
        };
        if section.file_size > 65536 {
            return Err(Error::new(
                "language_metadata_limit",
                "Rust unwind index exceeds64KiB",
            ));
        }
        let origin = section.location.address.0;
        let mut unused = vec![];
        let data = self
            .reader
            .bytes(origin, section.file_size as usize, &mut unused)?;
        let u32_at = |at: usize| -> Result<u32> {
            Ok(u32::from_le_bytes(
                data.get(
                    at..at
                        .checked_add(4)
                        .ok_or_else(|| bad("Rust unwind index overflows"))?,
                )
                .ok_or_else(|| bad("truncated Rust unwind index"))?
                .try_into()
                .unwrap(),
            ))
        };
        if u32_at(0)? != 1 {
            return Err(bad("unknown Rust compact unwind version"));
        }
        let po = u32_at(12)? as usize;
        let personalities = u32_at(16)? as usize;
        let index = u32_at(20)? as usize;
        let count = u32_at(24)? as usize;
        if personalities > 3 || count == 0 || count > 8192 {
            return Err(bad("invalid Rust personality/page count"));
        }
        let unwind = crate::unwind::import(self.source, self.reader.cancel)?;
        if !unwind.complete {
            return Err(bad("Rust target unwind index is incomplete"));
        }
        let base = self
            .source
            .info
            .load_base
            .ok_or_else(|| bad("Rust target has no load base"))?
            .0;
        for i in 0..count - 1 {
            check(self.reader.cancel)?;
            let rowoff = index
                .checked_add(i * 12)
                .ok_or_else(|| bad("Rust unwind index overflows"))?;
            let begin = u32_at(rowoff + 8)? as usize;
            let end = u32_at(rowoff + 20)? as usize;
            if end < begin
                || end > data.len()
                || !(end - begin).is_multiple_of(8)
                || (end - begin) / 8 > 8192
            {
                return Err(bad("invalid Rust LSDA index extent"));
            }
            for at in (begin..end).step_by(8) {
                let function = Reader::add(base, u64::from(u32_at(at)?))?;
                let lsda = Reader::add(base, u64::from(u32_at(at + 4)?))?;
                let Some(die) = self.parsed.dies.values().find(|d| {
                    d.tag == gimli::DW_TAG_subprogram && d.ranges.iter().any(|r| r.0 == function)
                }) else {
                    continue;
                };
                let frame = unwind
                    .ranges
                    .iter()
                    .find(|r| r.format == "macho-compact" && r.start.address.0 == function)
                    .ok_or_else(|| bad("Rust LSDA index lacks validated function range"))?;
                let p = frame.details["personality_index"].as_u64().unwrap_or(0) as usize;
                if p == 0 || p > personalities || frame.details["has_lsda"].as_bool() != Some(true)
                {
                    return Err(bad("Rust LSDA/personality flags disagree"));
                }
                let field = po
                    .checked_add((p - 1) * 4)
                    .ok_or_else(|| bad("Rust personality index overflows"))?;
                let slot = Reader::add(base, u64::from(u32_at(field)?))?;
                let mut r = self.record("unwind_function", die, &[die.at])?;
                r.at = Some(Reader::at(function));
                self.reader.bytes(origin, 28, &mut r.evidence)?;
                self.reader
                    .bytes(Reader::add(origin, field as u64)?, 4, &mut r.evidence)?;
                self.reader
                    .bytes(Reader::add(origin, at as u64)?, 8, &mut r.evidence)?;
                if let Some(file) = frame.source_file_offset {
                    let b = self.source.read_file(
                        file,
                        if frame.details["second_level_kind"].as_u64() == Some(2) {
                            8
                        } else {
                            4
                        },
                    )?;
                    r.evidence.push(Evidence {
                        source: "file_bytes".into(),
                        symbol_index: None,
                        original_symbol: None,
                        at: Some(Location {
                            space: "file".into(),
                            address: file,
                        }),
                        hex: Some(b.hex),
                    });
                }
                let target = self.reader.ptr(slot, &mut r.evidence)?;
                let known = self.symbols.get(&target).is_some_and(|symbols| {
                    symbols.iter().any(|s| {
                        s.name.strip_prefix('_').unwrap_or(&s.name) == "rust_eh_personality"
                    })
                }) || self.parsed.dies.values().any(|d| {
                    d.tag == gimli::DW_TAG_subprogram
                        && d.name.as_deref() == Some("rust_eh_personality")
                        && d.ranges.iter().any(|r| r.0 == target)
                });
                if !known {
                    return Err(bad(
                        "exception handler is not identified as pinned rust_eh_personality",
                    ));
                }
                self.reader.bytes(lsda, 4, &mut r.evidence)?;
                r.related.push(Related {
                    relation: "personality".into(),
                    name: Some("rust_eh_personality".into()),
                    at: Some(Reader::at(target)),
                });
                r.related.push(Related {
                    relation: "language_specific_data".into(),
                    name: None,
                    at: Some(Reader::at(lsda)),
                });
                r.details.insert("range_end".into(), frame.end.to_string());
                r.details.insert("encoding".into(), frame.encoding.clone());
                r.details.insert("format".into(), frame.format.clone());
                r.limitations.push("Validated frame/personality/LSDA linkage only; no CFA execution, panic payload-type reconstruction or source catch/cleanup control-flow claim".into());
                self.push(r)?;
            }
        }
        Ok(())
    }
    fn push(&mut self, r: Record) -> Result<()> {
        let n = serde_json::to_vec(&r).map_err(err)?.len();
        if self.records.len() >= self.max || self.text_bytes.saturating_add(n) > 8 * 1024 * 1024 {
            return Err(Error::new(
                "language_metadata_limit",
                "Rust record/text budget reached",
            ));
        }
        self.text_bytes += n;
        self.records.push(r);
        Ok(())
    }
    fn unsupported(&mut self, d: &Die, error: Error) -> Result<()> {
        if error.code == "cancelled" {
            return Err(error);
        }
        self.complete = false;
        if self.issues.len() < 32 {
            self.issues
                .push(format!("{}: {}", error.code, error.message));
        }
        let mut r = row("unsupported_metadata", self.name(d.at)?, None, vec![]);
        r.status = "unsupported".into();
        r.limitations
            .push(format!("{}: {}", error.code, error.message));
        r.details
            .insert("debug_info_offset".into(), format!("{:#x}", d.at));
        match self.push(r) {
            Err(e) if e.code == "language_metadata_limit" => Ok(()),
            other => other,
        }
    }
    fn get(&self, at: u64) -> Result<&Die> {
        self.parsed
            .dies
            .get(&at)
            .ok_or_else(|| bad("Rust debug reference has no DIE in the supplied companion"))
    }
    fn inherited(&self, at: u64, field: impl Fn(&Die) -> Option<u64>) -> Result<Option<u64>> {
        let mut at = at;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            if !seen.insert(at) {
                return Err(bad("cyclic Rust abstract/specification chain"));
            }
            let d = self.get(at)?;
            if let Some(v) = field(d) {
                return Ok(Some(v));
            }
            if let Some(next) = d.inherit {
                at = next;
            } else {
                return Ok(None);
            }
        }
        Err(bad("Rust abstract/specification chain exceeds32DIEs"))
    }
    fn name(&self, at: u64) -> Result<String> {
        let mut at = at;
        let mut parts = vec![];
        let mut seen = BTreeSet::new();
        for _ in 0..128 {
            if !seen.insert(at) {
                return Err(bad("cyclic Rust debug name/scope"));
            }
            let d = self.get(at)?;
            if let Some(name) = &d.name {
                parts.push(name.clone());
            } else if let Some(base) = d.inherit {
                at = base;
                continue;
            }
            if let Some(parent) = d.parent {
                let p = self.get(parent)?;
                if p.tag == gimli::DW_TAG_namespace || p.tag == gimli::DW_TAG_structure_type {
                    at = parent;
                    continue;
                }
            }
            parts.reverse();
            let name = parts.join("::");
            if name.len() > 16384 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "qualified Rust name exceeds16KiB",
                ));
            }
            return Ok(if name.is_empty() {
                format!("Rust DIE {at:#x}")
            } else {
                name
            });
        }
        Err(bad("Rust scope exceeds128DIEs"))
    }
    fn evidence(&mut self, ids: &[u64]) -> Result<Vec<Evidence>> {
        let mut spans = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut pending = ids.to_vec();
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            if seen.len() > 1024 {
                return Err(bad("Rust evidence closure exceeds1024DIEs"));
            }
            let d = self.get(at)?;
            if d.end <= d.at || d.end - d.at > 65536 {
                return Err(bad("invalid Rust DIE byte extent"));
            }
            spans.insert((
                Reader::add(self.parsed.info_file, d.at)?,
                (d.end - d.at) as usize,
            ));
            for (off, n) in &d.strings {
                spans.insert((Reader::add(self.parsed.str_file, *off)?, *n));
            }
            if let Some(inherit) = d.inherit {
                pending.push(inherit);
            }
            if let Some(parent) = d.parent {
                pending.push(parent);
            } else if d.at != d.unit {
                pending.push(d.unit);
            }
        }
        let mut result = vec![];
        for (off, len) in spans {
            self.evidence_bytes = self
                .evidence_bytes
                .checked_add(len)
                .filter(|v| *v <= 4 * 1024 * 1024)
                .ok_or_else(|| {
                    Error::new(
                        "language_metadata_limit",
                        "Rust original debug evidence exceeds4MiB",
                    )
                })?;
            let b = self.debug.read_file(crate::Address(off), len)?;
            result.push(Evidence {
                source: "dwarf_file_bytes".into(),
                symbol_index: None,
                original_symbol: None,
                at: Some(Location {
                    space: "file".into(),
                    address: crate::Address(off),
                }),
                hex: Some(b.hex),
            });
        }
        Ok(result)
    }
    fn record(&mut self, kind: &str, d: &Die, ids: &[u64]) -> Result<Record> {
        let ev = self.evidence(ids)?;
        let mut r = row(kind, self.name(d.at)?, None, ev);
        r.details.insert(
            "debug_artifact_sha256".into(),
            self.debug.info.artifact_sha256.clone(),
        );
        r.details
            .insert("debug_info_offset".into(), format!("{:#x}", d.at));
        if let Some(size) = d.size {
            r.details.insert("size".into(), size.to_string());
        }
        if let Some(align) = d.align {
            r.details.insert("alignment".into(), align.to_string());
        }
        Ok(r)
    }
    fn code(&self, at: u64) -> bool {
        self.source.regions.iter().any(|r| {
            r.space == "virtual"
                && r.permissions.contains('x')
                && at >= r.start.0
                && at - r.start.0 < r.file_size
        })
    }
    fn fields(&mut self, d: &Die, r: &mut Record) -> Result<()> {
        if d.children.len() > 256 {
            return Err(bad("Rust type child count exceeds256"));
        }
        for at in &d.children {
            let child = self.get(*at)?;
            if child.tag != gimli::DW_TAG_member {
                continue;
            }
            let offset = child
                .member
                .ok_or_else(|| bad("Rust capture/field location is not a constant byte offset"))?;
            if offset > d.size.ok_or_else(|| bad("Rust type lacks byte size"))? {
                return Err(bad("Rust field/capture offset exceeds type"));
            }
            let ty = child
                .ty
                .ok_or_else(|| bad("Rust member lacks a declared type"))?;
            r.details.insert(
                format!(
                    "field_{}_offset",
                    child.name.as_deref().unwrap_or("unnamed")
                ),
                offset.to_string(),
            );
            r.related.push(Related {
                relation: format!("field_{}", child.name.as_deref().unwrap_or("unnamed")),
                name: Some(self.name(ty)?),
                at: None,
            });
            r.evidence.extend(self.evidence(&[*at, ty])?);
        }
        Ok(())
    }
    fn environment(&mut self, d: &Die, async_env: bool) -> Result<()> {
        let mut r = self.record(
            if async_env {
                "async_state_machine"
            } else {
                "closure_environment"
            },
            d,
            &[d.at],
        )?;
        if !async_env {
            self.fields(d, &mut r)?;
            r.limitations.push("Compiler-described captures and byte offsets only; no inferred borrow/lifetime or closure ABI".into());
            return self.push(r);
        }
        let parts: Vec<_> = d
            .children
            .iter()
            .filter_map(|at| self.parsed.dies.get(at))
            .filter(|d| d.tag == gimli::DW_TAG_variant_part)
            .collect();
        if parts.len() != 1 {
            return Err(bad(
                "Rust coroutine must have one explicit debug variant part",
            ));
        }
        let part = parts[0];
        let discr = self.get(
            part.discr
                .ok_or_else(|| bad("Rust coroutine lacks an explicit discriminator"))?,
        )?;
        let offset = discr
            .member
            .ok_or_else(|| bad("Rust coroutine discriminator has no constant offset"))?;
        let ty = self.get(
            discr
                .ty
                .ok_or_else(|| bad("Rust coroutine discriminator lacks type"))?,
        )?;
        let width = ty
            .size
            .filter(|n| [1, 2, 4, 8].contains(n))
            .ok_or_else(|| bad("unsupported Rust coroutine discriminator width"))?;
        if offset
            .checked_add(width)
            .is_none_or(|end| end > d.size.unwrap_or(0))
        {
            return Err(bad("Rust coroutine discriminator exceeds environment"));
        }
        r.details
            .insert("discriminator_offset".into(), offset.to_string());
        r.details
            .insert("discriminator_bytes".into(), width.to_string());
        r.evidence
            .extend(self.evidence(&[part.at, discr.at, ty.at])?);
        let mut states = BTreeSet::new();
        for at in &part.children {
            let variant = self.get(*at)?;
            if variant.tag != gimli::DW_TAG_variant {
                continue;
            }
            let value = variant.value.ok_or_else(|| {
                bad("Rust coroutine default/niche discriminator is outside this profile")
            })?;
            if !states.insert(value) {
                return Err(bad("duplicate Rust coroutine state value"));
            }
            if variant.children.len() != 1 {
                return Err(bad("Rust coroutine state has unexpected debug shape"));
            }
            let member = self.get(variant.children[0])?;
            let target = member
                .ty
                .ok_or_else(|| bad("Rust coroutine state lacks payload type"))?;
            let payload = self.get(target)?;
            let name = payload
                .name
                .as_deref()
                .ok_or_else(|| bad("Rust coroutine state has no compiler name"))?;
            if width < 8 && value >= (1u64 << (width * 8)) {
                return Err(bad("Rust coroutine state does not fit discriminator"));
            }
            let expected = match name {
                "Unresumed" => Some(0),
                "Returned" => Some(1),
                "Panicked" => Some(2),
                other => other
                    .strip_prefix("Suspend")
                    .and_then(|s| s.parse::<u64>().ok())
                    .and_then(|n| n.checked_add(3)),
            };
            if expected != Some(value) {
                return Err(bad("unknown Rust coroutine state numbering/layout"));
            }
            if !matches!(name, "Unresumed" | "Returned" | "Panicked")
                && !name
                    .strip_prefix("Suspend")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(bad("unknown Rust coroutine state naming/layout"));
            }
            r.details.insert(format!("state_{value}"), name.into());
            r.related.push(Related {
                relation: format!("state_{value}_payload"),
                name: Some(self.name(target)?),
                at: None,
            });
            r.evidence
                .extend(self.evidence(&[variant.at, member.at, target])?);
        }
        if ![0, 1, 2].iter().all(|v| states.contains(v)) {
            return Err(bad(
                "Rust coroutine lacks initial/completed/poisoned states",
            ));
        }
        r.limitations.push("DWARF state/payload declarations, not execution of transitions or recovery of source await expressions; niche/default layouts remain unsupported".into());
        self.push(r)
    }
    fn trait_layout(&self, ty: u64) -> Result<(u64, Vec<u64>)> {
        let d = self.get(ty)?;
        if d.size != Some(16) || d.align != Some(8) {
            return Err(bad("Rust dyn pointer is not the pinned two-word layout"));
        }
        let fields: Vec<_> = d
            .children
            .iter()
            .filter_map(|at| self.parsed.dies.get(at))
            .filter(|d| d.tag == gimli::DW_TAG_member)
            .collect();
        if fields.len() != 2
            || fields[0].name.as_deref() != Some("pointer")
            || fields[0].member != Some(0)
            || fields[1].name.as_deref() != Some("vtable")
            || fields[1].member != Some(8)
        {
            return Err(bad("unknown Rust dyn pointer fields/offsets"));
        }
        let data_pointer = self.get(
            fields[0]
                .ty
                .ok_or_else(|| bad("Rust dyn data field lacks pointer type"))?,
        )?;
        if data_pointer.tag != gimli::DW_TAG_pointer_type {
            return Err(bad("Rust dyn data field is not a debug pointer"));
        }
        let pointer = self.get(
            fields[1]
                .ty
                .ok_or_else(|| bad("Rust vtable pointer lacks type"))?,
        )?;
        if pointer.tag != gimli::DW_TAG_pointer_type {
            return Err(bad("Rust vtable field is not a debug pointer"));
        }
        let array = self.get(
            pointer
                .ty
                .ok_or_else(|| bad("Rust vtable pointer lacks array type"))?,
        )?;
        if array.tag != gimli::DW_TAG_array_type {
            return Err(bad("Rust vtable prefix extent is unavailable"));
        }
        let element = self.get(
            array
                .ty
                .ok_or_else(|| bad("Rust vtable array lacks element type"))?,
        )?;
        if element.name.as_deref() != Some("usize") || element.size != Some(8) {
            return Err(bad(
                "Rust vtable elements are not pinned pointer-size words",
            ));
        }
        let ranges: Vec<_> = array
            .children
            .iter()
            .filter_map(|at| self.parsed.dies.get(at))
            .filter(|d| d.tag == gimli::DW_TAG_subrange_type)
            .collect();
        if ranges.len() != 1 {
            return Err(bad("Rust vtable prefix needs one debug subrange"));
        }
        let count = ranges[0]
            .count
            .filter(|n| (3..=256).contains(n))
            .ok_or_else(|| bad("Rust vtable prefix count is missing/oversized"))?;
        Ok((
            count,
            vec![
                ty,
                fields[0].at,
                data_pointer.at,
                fields[1].at,
                pointer.at,
                array.at,
                element.at,
                ranges[0].at,
            ],
        ))
    }
    fn static_trait(&mut self, d: &Die, ty: u64, objects: &BTreeMap<u64, u64>) -> Result<()> {
        let (count, mut ids) = self.trait_layout(ty)?;
        ids.push(d.at);
        let at = d
            .address
            .ok_or_else(|| bad("trait object has no static DW_OP_addr"))?;
        let mut r = self.record("trait_object", d, &ids)?;
        r.at = Some(Reader::at(at));
        r.details.insert("interface".into(), self.name(ty)?);
        r.details
            .insert("minimum_vtable_words".into(), count.to_string());
        let data = self.reader.ptr(at, &mut r.evidence)?;
        let table = self.reader.ptr(Reader::add(at, 8)?, &mut r.evidence)?;
        r.related.push(Related {
            relation: "data".into(),
            name: None,
            at: Some(Reader::at(data)),
        });
        r.related.push(Related {
            relation: "vtable_prefix".into(),
            name: None,
            at: Some(Reader::at(table)),
        });
        let bytes = self
            .reader
            .bytes(table, (count * 8) as usize, &mut r.evidence)?;
        let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        let (size, align) = (word(1), word(2));
        if align == 0 || !align.is_power_of_two() || !size.is_multiple_of(align) {
            return Err(bad("Rust vtable size/alignment is invalid"));
        }
        r.details.insert("concrete_size".into(), size.to_string());
        r.details
            .insert("concrete_alignment".into(), align.to_string());
        if let Some(concrete) = objects.get(&data) {
            let concrete = self.get(*concrete)?;
            if concrete.size != Some(size) || concrete.align != Some(align) {
                return Err(bad(
                    "declared static concrete type disagrees with vtable header",
                ));
            }
            r.related.push(Related {
                relation: "declared_concrete_type".into(),
                name: Some(self.name(concrete.at)?),
                at: None,
            });
            r.evidence.extend(self.evidence(&[concrete.at])?);
        } else {
            r.limitations.push("Concrete data has no uniquely matching static debug declaration; size/alignment alone cannot identify its type".into());
        }
        for i in std::iter::once(0).chain(3..count as usize) {
            let target = word(i);
            if target == 0 {
                r.details.insert(
                    format!("slot_{i}"),
                    "null (drop may be omitted; other vacant slots stay unknown)".into(),
                );
                continue;
            }
            let mut name = None;
            if let Some(symbols) = self.symbols.get(&target) {
                if symbols.len() > 32 {
                    return Err(bad("Rust slot target has too many aliases"));
                }
                for s in symbols {
                    if let Some(decoded) = symbols::inspect(self.source, s, &[RUST_SYMBOLS]) {
                        name = Some(decoded.name);
                        r.evidence.push(Evidence {
                            source: "original_symbol".into(),
                            symbol_index: Some(s.index),
                            original_symbol: Some(s.name.clone()),
                            at: s.location.clone(),
                            hex: None,
                        });
                        break;
                    }
                }
            }
            let code = self.code(target);
            r.related.push(Related {
                relation: if i == 0 {
                    "drop_in_place".into()
                } else {
                    format!("vtable_prefix_slot_{i}")
                },
                name,
                at: Some(Reader::at(target)),
            });
            if !code {
                r.limitations.push(format!(
                    "Slot{i} is not executable code; supertrait/data slot meaning is not inferred"
                ));
            }
        }
        r.limitations.push("Debug array is a minimum prefix, not the whole vtable. No inference of extra slots or method names from slot ordinal".into());
        self.push(r)
    }
}

pub(super) fn inspect(
    source: &Image,
    debug: &Image,
    max: usize,
    max_symbols: usize,
    cancel: &dyn Fn() -> bool,
) -> Result<Output> {
    let parsed = parse(debug, cancel)?;
    let mut symbols: BTreeMap<u64, Vec<&crate::Symbol>> = BTreeMap::new();
    for s in source.symbols.iter().take(max_symbols) {
        if let Some(at) = &s.location {
            if at.space == "virtual" {
                symbols.entry(at.address.0).or_default().push(s);
            }
        }
    }
    let mut e = Emitter {
        source,
        debug,
        parsed: &parsed,
        reader: Reader::new(source, cancel),
        max,
        text_bytes: 0,
        evidence_bytes: 0,
        records: vec![],
        complete: true,
        issues: vec![],
        symbols,
    };
    let result = (|| {
        let mut objects = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for d in parsed
            .dies
            .values()
            .filter(|d| d.tag == gimli::DW_TAG_variable && d.address.is_some())
        {
            if let Some(ty) = e.inherited(d.at, |d| d.ty)? {
                let at = d.address.unwrap();
                if objects.insert(at, ty).is_some_and(|old| old != ty) {
                    ambiguous.insert(at);
                }
            }
        }
        for at in ambiguous {
            objects.remove(&at);
        }
        for d in parsed.dies.values() {
            check(cancel)?;
            let result = if d.tag == gimli::DW_TAG_compile_unit {
                let mut r = e.record("compiler_unit", d, &[d.at])?;
                r.details.insert("producer".into(), PRODUCER.into());
                r.details.insert("abi".into(),"Compiler-private Rust ABI; machine fallback does not acquire C calling conventions".into());
                if e.records.is_empty() {
                    let n = parsed.abbrev_size.min(65536);
                    r.evidence.push(Evidence {
                        source: "dwarf_file_bytes".into(),
                        symbol_index: None,
                        original_symbol: None,
                        at: Some(Location {
                            space: "file".into(),
                            address: crate::Address(parsed.abbrev_file),
                        }),
                        hex: Some(debug.read_file(crate::Address(parsed.abbrev_file), n)?.hex),
                    });
                }
                e.push(r)
            } else if d.tag == gimli::DW_TAG_structure_type
                && d.name
                    .as_ref()
                    .is_some_and(|n| n.starts_with("{closure_env#"))
            {
                e.environment(d, false)
            } else if d.tag == gimli::DW_TAG_structure_type
                && d.name
                    .as_ref()
                    .is_some_and(|n| n.starts_with("{async_fn_env#"))
            {
                e.environment(d, true)
            } else if d.tag == gimli::DW_TAG_structure_type
                && d.name.as_ref().is_some_and(|n| n.starts_with("&dyn "))
            {
                let (_, ids) = e.trait_layout(d.at)?;
                let mut r = e.record("trait_interface", d, &ids)?;
                r.limitations.push("Debug-described wide pointer and minimum vtable extent only; local/frame values are not executed".into());
                e.push(r)
            } else if d.tag == gimli::DW_TAG_variable && d.address.is_some() {
                if let Some(ty) = e.inherited(d.at, |d| d.ty)? {
                    if e.get(ty)?
                        .name
                        .as_ref()
                        .is_some_and(|n| n.starts_with("&dyn "))
                    {
                        e.static_trait(d, ty, &objects)
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            } else if d.tag == gimli::DW_TAG_subprogram {
                let params: Vec<_> = d
                    .children
                    .iter()
                    .filter_map(|at| parsed.dies.get(at))
                    .filter(|c| {
                        matches!(
                            c.tag,
                            gimli::DW_TAG_template_type_parameter
                                | gimli::DW_TAG_template_value_parameter
                        )
                    })
                    .collect();
                if params.is_empty() {
                    Ok(())
                } else {
                    if params.len() > 256 {
                        return Err(bad("Rust generic parameter count exceeds256"));
                    }
                    let mut r = e.record("generic_function", d, &[d.at])?;
                    if let Some((start, end)) = d.ranges.first() {
                        if start >= end || !e.code(*start) || !e.code(end - 1) {
                            return Err(bad("Rust generic debug range is not target code"));
                        }
                        r.at = Some(Reader::at(*start));
                        r.details
                            .insert("first_range_end".into(), format!("{end:#x}"));
                    }
                    for p in params {
                        r.evidence.extend(e.evidence(&[p.at])?);
                        r.related.push(Related {
                            relation: format!(
                                "generic_parameter_{}",
                                p.name.as_deref().unwrap_or("unnamed")
                            ),
                            name: p.ty.map(|ty| e.name(ty)).transpose()?,
                            at: None,
                        });
                        if let Some(value) = p.value {
                            r.details.insert(
                                format!("constant_{}", p.name.as_deref().unwrap_or("unnamed")),
                                value.to_string(),
                            );
                        }
                    }
                    r.limitations.push("Emitted compiler generic arguments/instances, not reconstructed source constraints or a stable monomorphization ABI".into());
                    e.push(r)
                }
            } else {
                Ok(())
            };
            if let Err(error) = result {
                if matches!(error.code, "language_metadata_limit" | "cancelled") {
                    return Err(error);
                }
                e.unsupported(d, error)?;
            }
        }
        e.unwind()?;
        Ok(())
    })();
    if let Err(error) = result {
        if error.code == "cancelled" {
            return Err(error);
        }
        e.complete = false;
        e.issues.push(format!("{}: {}", error.code, error.message));
    }
    Ok(Output {
        records: e.records,
        complete: e.complete,
        limitations: e.issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parsed() -> Parsed {
        let mut dies = BTreeMap::new();
        let mut add = |at, tag, name: &str, parent| {
            dies.insert(
                at,
                Die {
                    at,
                    end: at + 1,
                    unit: 0,
                    tag,
                    name: Some(name.into()),
                    parent,
                    ..Default::default()
                },
            );
        };
        add(0, gimli::DW_TAG_compile_unit, "fixture", None);
        add(
            0x10,
            gimli::DW_TAG_structure_type,
            "{async_fn_env#0}",
            Some(0),
        );
        add(0x20, gimli::DW_TAG_variant_part, "variants", Some(0x10));
        add(0x30, gimli::DW_TAG_member, "__state", Some(0x20));
        add(0xe00, gimli::DW_TAG_base_type, "u8", Some(0));
        for (i, name) in ["Unresumed", "Returned", "Panicked", "Suspend0"]
            .iter()
            .enumerate()
        {
            let at = 0x50 + i as u64 * 0x40;
            add(at, gimli::DW_TAG_variant, "state", Some(0x20));
            add(at + 1, gimli::DW_TAG_member, "payload", Some(at));
            add(
                0x400 + i as u64 * 0x20,
                gimli::DW_TAG_structure_type,
                name,
                Some(0x10),
            );
        }
        let d = dies.get_mut(&0x10).unwrap();
        d.children = vec![0x20];
        d.size = Some(32);
        d.align = Some(8);
        let d = dies.get_mut(&0x20).unwrap();
        d.discr = Some(0x30);
        d.children = vec![0x30, 0x50, 0x90, 0xd0, 0x110];
        let d = dies.get_mut(&0x30).unwrap();
        d.ty = Some(0xe00);
        d.member = Some(24);
        dies.get_mut(&0xe00).unwrap().size = Some(1);
        for i in 0..4 {
            let at = 0x50 + i * 0x40;
            let d = dies.get_mut(&at).unwrap();
            d.value = Some(i);
            d.children = vec![at + 1];
            dies.get_mut(&(at + 1)).unwrap().ty = Some(0x400 + i * 0x20);
        }
        Parsed {
            dies,
            info_file: 0,
            str_file: 0,
            abbrev_file: 0,
            abbrev_size: 0,
        }
    }
    fn image() -> Image {
        Image::from_bytes(
            vec![0; 4096],
            Some(crate::RawConfig {
                architecture: "aarch64".into(),
                base: crate::Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            crate::Limits::default(),
        )
        .unwrap()
    }
    fn emit(parsed: &Parsed) -> Result<Vec<Record>> {
        let image = image();
        let mut e = Emitter {
            source: &image,
            debug: &image,
            parsed,
            reader: Reader::new(&image, &|| false),
            max: 20,
            text_bytes: 0,
            evidence_bytes: 0,
            records: vec![],
            complete: true,
            issues: vec![],
            symbols: BTreeMap::new(),
        };
        e.environment(parsed.dies.get(&0x10).unwrap(), true)?;
        Ok(e.records)
    }
    #[test]
    fn coroutine_descriptions_preserve_states_and_reject_incompatible_offsets_numbering_and_names()
    {
        let p = parsed();
        let r = emit(&p).unwrap();
        assert_eq!(r[0].details["state_3"], "Suspend0");
        assert_eq!(r[0].details["discriminator_offset"], "24");
        assert!(r[0].evidence.iter().all(|e| e.source == "dwarf_file_bytes"));
        for case in 0..4 {
            let mut p = parsed();
            match case {
                0 => p.dies.get_mut(&0x30).unwrap().member = Some(32),
                1 => p.dies.get_mut(&0x110).unwrap().value = Some(1),
                2 => p.dies.get_mut(&0x460).unwrap().name = Some("FutureState".into()),
                _ => p.dies.get_mut(&0x110).unwrap().value = Some(256),
            };
            assert_eq!(emit(&p).unwrap_err().code, "language_rust_layout");
        }
    }
    #[test]
    fn abstract_specification_cycles_are_bounded() {
        let image = image();
        let mut p = parsed();
        p.dies.get_mut(&0x10).unwrap().inherit = Some(0x10);
        let e = Emitter {
            source: &image,
            debug: &image,
            parsed: &p,
            reader: Reader::new(&image, &|| false),
            max: 1,
            text_bytes: 0,
            evidence_bytes: 0,
            records: vec![],
            complete: true,
            issues: vec![],
            symbols: BTreeMap::new(),
        };
        assert_eq!(
            e.inherited(0x10, |d| d.ty).unwrap_err().code,
            "language_rust_layout"
        );
    }
}
