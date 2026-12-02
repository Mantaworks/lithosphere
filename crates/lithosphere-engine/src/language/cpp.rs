//! Itanium class RTTI and conventional 64-bit vtables, with original byte anchors.
mod eh;
use super::{metadata::Reader, *};
use crate::{Address, Relocation, Symbol};
use std::collections::{BTreeMap, BTreeSet};
pub(super) const PROFILE: &str = "itanium-cxx64-v1";
pub(super) struct Output {
    pub pass: Pass,
    pub records: Vec<Record>,
    pub complete: bool,
}
struct VtableHeader {
    type_info: u64,
    offset_to_top: i64,
    evidence: Vec<Evidence>,
}
#[derive(Clone, Copy, Debug)]
enum Kind {
    Class,
    Single,
    Multiple,
}
fn kind(target: &str) -> Option<Kind> {
    let name = target
        .strip_prefix("__")
        .or_else(|| target.strip_prefix('_'))?;
    match name {
        "ZTVN10__cxxabiv117__class_type_infoE" => Some(Kind::Class),
        "ZTVN10__cxxabiv120__si_class_type_infoE" => Some(Kind::Single),
        "ZTVN10__cxxabiv121__vmi_class_type_infoE" => Some(Kind::Multiple),
        _ => None,
    }
}
fn record(kind: &str, name: String, at: u64, evidence: Vec<Evidence>) -> Record {
    let symbolic = evidence
        .iter()
        .any(|e| e.source == "declared_local_symbol_target");
    let mut row = Record {
        profile: PROFILE.into(),
        language: "c++".into(),
        kind: kind.into(),
        status: "decoded".into(),
        name,
        at: Some(Reader::at(at)),
        related: vec![],
        details: BTreeMap::new(),
        evidence,
        limitations: vec![],
    };
    if symbolic {
        row.details.insert(
            "pointer_resolution".into(),
            "declared_local_symbol_candidate".into(),
        );
        row.limitations.push("An unresolved interposable binding names a unique local definition; that declaration is shown as a candidate, not an applied runtime fixup".into());
    }
    row
}
fn normalized<'a>(image: &Image, name: &'a str) -> &'a str {
    if image.info.format == "macho" {
        name.strip_prefix('_').unwrap_or(name)
    } else {
        name
    }
}
struct Decoder<'a> {
    reader: Reader<'a>,
    records: Vec<Record>,
    max: usize,
    text_bytes: usize,
    complete: bool,
    relocs: BTreeMap<u64, &'a Relocation>,
    names: BTreeMap<u64, String>,
    kinds: BTreeMap<u64, Kind>,
    symbol_names: BTreeMap<u64, Vec<&'a Symbol>>,
    symbol_targets: BTreeMap<&'a str, BTreeSet<u64>>,
    ambiguous: BTreeSet<u64>,
}
impl Decoder<'_> {
    fn pointer(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<u64> {
        if self.ambiguous.contains(&at) {
            return Err(Error::new(
                "language_cpp_layout",
                "metadata pointer has ambiguous relocations",
            ));
        }
        if let Some(r) = self.relocs.get(&at).filter(|r| !r.is_applied()) {
            let target = normalized(self.reader.image, &r.target);
            let candidates=self.symbol_targets.get(target).ok_or_else(||Error::new("language_cpp_binding","symbolic metadata pointer has no local definition; runtime binding remains unresolved"))?;
            if r.bits != 64 || candidates.len() != 1 || r.flags.contains("authenticatedtrue") {
                return Err(Error::new(
                    "language_cpp_binding",
                    "metadata binding width, authentication or local candidates are unsupported",
                ));
            }
            let addend = r.addend.parse::<i64>().map_err(|_| {
                Error::new(
                    "language_cpp_binding",
                    "symbolic metadata addend is unsupported",
                )
            })?;
            let candidate = candidates
                .first()
                .unwrap()
                .checked_add_signed(addend)
                .ok_or_else(|| {
                    Error::new("language_cpp_binding", "symbolic metadata target overflows")
                })?;
            self.reader.raw(at, 8, e)?;
            e.push(Evidence {
                source: "declared_local_symbol_target".into(),
                symbol_index: None,
                original_symbol: Some(r.target.clone()),
                at: Some(Reader::at(at)),
                hex: None,
            });
            return Ok(candidate);
        }
        self.reader.ptr(at, e)
    }
    fn push(&mut self, row: Record) -> Result<()> {
        let cost = serde_json::to_vec(&row)
            .map_err(|e| Error::new("language_record", e.to_string()))?
            .len();
        if self.records.len() >= self.max || self.text_bytes.saturating_add(cost) > 8 * 1024 * 1024
        {
            self.complete = false;
            return Err(Error::new(
                "language_metadata_limit",
                "C++ metadata record budget reached",
            ));
        }
        self.text_bytes += cost;
        self.records.push(row);
        Ok(())
    }
    fn issue(&mut self, at: u64, code: Error) -> Result<()> {
        if code.code == "cancelled" {
            return Err(code);
        }
        self.complete = false;
        let mut row = record(
            "unsupported_metadata",
            format!("Unsupported C++ metadata at {}", Address(at)),
            at,
            vec![],
        );
        row.status = "unsupported".into();
        row.limitations.push(code.to_string());
        match self.push(row) {
            Err(e) if e.code == "language_metadata_limit" => Ok(()),
            result => result,
        }
    }
    fn type_kind(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<Kind> {
        if self.ambiguous.contains(&at) {
            return Err(Error::new(
                "language_cpp_layout",
                "RTTI field has ambiguous relocation records",
            ));
        }
        if let Some(reloc) = self.relocs.get(&at) {
            if reloc.bits == 64 && reloc.addend == "16" {
                if let Some(kind) = kind(&reloc.target) {
                    if reloc.flags.contains("authenticatedtrue") {
                        return Err(Error::new(
                            "language_cpp_layout",
                            "authenticated runtime RTTI vptr requires a separate ABI profile",
                        ));
                    }
                    self.reader.raw(at, 8, e)?;
                    e.push(Evidence {
                        source: "relocation_symbol".into(),
                        symbol_index: None,
                        original_symbol: Some(reloc.target.clone()),
                        at: Some(Reader::at(at)),
                        hex: None,
                    });
                    return Ok(kind);
                }
            }
        }
        let pointer = self.reader.ptr(at, e)?;
        if let Some(aliases) = pointer
            .checked_sub(16)
            .and_then(|base| self.symbol_names.get(&base))
        {
            for symbol in aliases.iter().take(32) {
                if let Some(kind) = kind(&symbol.name) {
                    e.push(Evidence {
                        source: "symbol_table".into(),
                        symbol_index: Some(symbol.index),
                        original_symbol: Some(symbol.name.clone()),
                        at: symbol.location.clone(),
                        hex: None,
                    });
                    return Ok(kind);
                }
            }
        }
        Err(Error::new("language_cpp_layout","RTTI vptr has no supported class/single/multiple-inheritance ABI identity within32aliases"))
    }
    fn type_name(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<(String, String, bool)> {
        let field = Reader::add(at, 8)?;
        let raw_pointer = self.pointer(field, e)?;
        let apple_arm = self.reader.image.info.format == "macho"
            && self.reader.image.info.architecture == "aarch64";
        let non_unique = apple_arm && raw_pointer >> 63 != 0;
        let pointer = if apple_arm {
            raw_pointer & !(1 << 63)
        } else {
            raw_pointer
        };
        let encoded = self.reader.string(pointer, e)?;
        if let Some(reference) = e
            .iter()
            .find(|v| {
                v.source == "declared_local_symbol_target"
                    && v.at.as_ref().is_some_and(|a| a.address.0 == field)
            })
            .and_then(|v| v.original_symbol.as_deref())
            .map(|v| normalized(self.reader.image, v))
        {
            if reference
                .strip_prefix("_ZTS")
                .is_some_and(|declared| declared != encoded)
            {
                return Err(Error::new(
                    "language_cpp_binding",
                    "local RTTI name bytes disagree with the declared coalesced name symbol",
                ));
            }
        }
        let display = symbols::cpp(&format!("_ZTS{encoded}"))
            .and_then(|s| s.strip_prefix("typeinfo name for ").map(str::to_owned))
            .ok_or_else(|| {
                Error::new(
                    "language_cpp_layout",
                    "unsupported bounded RTTI type-name grammar",
                )
            })?;
        Ok((display, encoded, non_unique))
    }
    fn type_info(&mut self, at: u64) -> Result<()> {
        let mut e = vec![];
        let k = self.type_kind(at, &mut e)?;
        let (name, encoded, non_unique) = self.type_name(at, &mut e)?;
        let mut row = record("type_info", name.clone(), at, e);
        row.details.insert("mangled_type_name".into(), encoded);
        row.details
            .insert("name_non_unique_bit".into(), non_unique.to_string());
        row.details.insert("rtti_kind".into(), format!("{k:?}"));
        self.names.insert(at, name);
        self.kinds.insert(at, k);
        self.push(row)
    }
    fn base(&mut self, derived: u64, field: u64, flags: Option<i64>) -> Result<()> {
        let mut e = vec![];
        let target = self.pointer(field, &mut e)?;
        let name = if let Some(name) = self.names.get(&target) {
            name.clone()
        } else {
            self.type_name(target, &mut e)?.0
        };
        let (offset, virtual_base, public) = if let Some(value) = flags {
            if value & 0xfc != 0 {
                return Err(Error::new(
                    "language_cpp_layout",
                    "unknown inheritance offset flags",
                ));
            }
            (value >> 8, value & 1 != 0, value & 2 != 0)
        } else {
            (0, false, true)
        };
        let owner = self
            .names
            .get(&derived)
            .cloned()
            .unwrap_or_else(|| Address(derived).to_string());
        let mut row = record("base_class", format!("{owner} → {name}"), field, e);
        row.details.insert("offset".into(), offset.to_string());
        row.details.insert(
            "offset_kind".into(),
            if virtual_base {
                "vtable_displacement_entry"
            } else {
                "subobject_bytes"
            }
            .into(),
        );
        row.details
            .insert("virtual".into(), virtual_base.to_string());
        row.details.insert("public".into(), public.to_string());
        row.related = vec![
            Related {
                relation: "derived_type_info".into(),
                name: Some(owner),
                at: Some(Reader::at(derived)),
            },
            Related {
                relation: "base_type_info".into(),
                name: Some(name),
                at: Some(Reader::at(target)),
            },
        ];
        self.push(row)
    }
    fn bases(&mut self, at: u64, k: Kind) -> Result<()> {
        match k {
            Kind::Class => Ok(()),
            Kind::Single => self.base(at, Reader::add(at, 16)?, None),
            Kind::Multiple => {
                let mut e = vec![];
                let flags = self.reader.u32(Reader::add(at, 16)?, &mut e)?;
                let count = self.reader.u32(Reader::add(at, 20)?, &mut e)?;
                if flags & !3 != 0 || count > 4096 {
                    return Err(Error::new(
                        "language_cpp_layout",
                        "unsupported multiple-inheritance flags/count",
                    ));
                }
                for index in 0..count {
                    let field = Reader::add(at, 24 + u64::from(index) * 16)?;
                    let mut flags_e = vec![];
                    let offset = self.reader.ptr(Reader::add(field, 8)?, &mut flags_e)? as i64;
                    let start = self.records.len();
                    self.base(at, field, Some(offset))?;
                    if let Some(row) = self.records.get_mut(start) {
                        row.evidence.extend(e.clone());
                        row.evidence.extend(flags_e);
                    }
                }
                Ok(())
            }
        }
    }
    fn executable(&self, at: u64) -> bool {
        self.reader.image.regions.iter().any(|r| {
            r.space == "virtual"
                && r.permissions.contains('x')
                && at >= r.start.0
                && r.end().is_ok_and(|end| at < end)
        })
    }
    fn optional_ptr(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<Option<u64>> {
        match self.pointer(at, e) {
            Ok(p) => Ok(Some(p)),
            Err(error) if matches!(error.code, "cancelled" | "language_metadata_limit") => {
                Err(error)
            }
            Err(_) => Ok(None),
        }
    }
    fn table_candidates(&mut self) -> Result<BTreeMap<u64, VtableHeader>> {
        let locations = self.relocs.keys().copied().collect::<Vec<_>>();
        let mut tables = BTreeMap::new();
        for field in locations {
            check(self.reader.cancel)?;
            // A vtable RTTI pointer is preceded by offset-to-top and followed by code.
            let Some(header) = field.checked_sub(8) else {
                continue;
            };
            let Some(point) = field.checked_add(8) else {
                continue;
            };
            let mut e = vec![];
            let Some(target) = self.optional_ptr(field, &mut e)? else {
                continue;
            };
            if !self.names.contains_key(&target) {
                continue;
            }
            let Some(offset) = self.optional_ptr(header, &mut e)? else {
                continue;
            };
            let offset = offset as i64;
            if offset > 0 {
                continue;
            }
            let code = self.optional_ptr(point, &mut e)?;
            if !code.is_some_and(|p| self.executable(p)) {
                continue;
            }
            tables.insert(
                header,
                VtableHeader {
                    type_info: target,
                    offset_to_top: offset,
                    evidence: e,
                },
            );
        }
        // Resolved static images may have no loader rebase record for each pointer.
        let symbol_tables = self
            .symbol_names
            .iter()
            .filter(|(_, names)| {
                names
                    .iter()
                    .any(|s| normalized(self.reader.image, &s.name).starts_with("_ZTV"))
            })
            .map(|(&at, _)| at)
            .collect::<Vec<_>>();
        for at in symbol_tables {
            if tables.contains_key(&at) {
                continue;
            }
            let mut e = vec![];
            if let (Some(offset), Some(target)) = (
                self.optional_ptr(at, &mut e)?,
                self.optional_ptr(Reader::add(at, 8)?, &mut e)?,
            ) {
                if self.names.contains_key(&target) && offset as i64 <= 0 {
                    tables.entry(at).or_insert(VtableHeader {
                        type_info: target,
                        offset_to_top: offset as i64,
                        evidence: e,
                    });
                } else {
                    self.issue(at,Error::new("language_cpp_layout","declared vtable has unsupported RTTI or positive offset-to-top/construction layout"))?;
                }
            } else {
                self.issue(
                    at,
                    Error::new(
                        "language_cpp_binding",
                        "declared vtable header cannot resolve its metadata fields",
                    ),
                )?;
            }
        }
        Ok(tables)
    }
    fn tables(&mut self) -> Result<()> {
        let candidates = self.table_candidates()?;
        for (&header, table) in &candidates {
            check(self.reader.cancel)?;
            let point = Reader::add(header, 16)?;
            let owner = self.names[&table.type_info].clone();
            let mut row = record("vtable", owner.clone(), point, table.evidence.clone());
            row.details
                .insert("offset_to_top".into(), table.offset_to_top.to_string());
            row.related.push(Related {
                relation: "type_info".into(),
                name: Some(owner.clone()),
                at: Some(Reader::at(table.type_info)),
            });
            self.push(row)?;
            let section = self
                .reader
                .image
                .sections
                .iter()
                .filter(|s| {
                    s.location.space == "virtual"
                        && header >= s.location.address.0
                        && s.location
                            .address
                            .0
                            .checked_add(s.size)
                            .is_some_and(|end| point <= end)
                })
                .min_by_key(|s| s.size)
                .ok_or_else(|| {
                    Error::new(
                        "language_cpp_layout",
                        "vtable has no bounded containing section",
                    )
                })?;
            let end = Reader::add(section.location.address.0, section.size)?;
            let next = candidates
                .range(point..)
                .next()
                .map_or(end, |(&h, _)| h.min(end));
            let mut at = point;
            let mut index = 0;
            while at < next && index < 256 {
                let mut e = vec![];
                let target = self
                    .optional_ptr(at, &mut e)?
                    .filter(|p| self.executable(*p));
                let Some(target) = target else {
                    break;
                };
                let mut slot = record("virtual_method", format!("{owner} slot {index}"), at, e);
                slot.details.insert("slot".into(), index.to_string());
                slot.related.push(Related {
                    relation: "vtable_address_point".into(),
                    name: Some(owner.clone()),
                    at: Some(Reader::at(point)),
                });
                slot.related.push(Related {
                    relation: "implementation".into(),
                    name: None,
                    at: Some(Reader::at(target)),
                });
                if let Some(aliases) = self.symbol_names.get(&target) {
                    for symbol in aliases.iter().take(32) {
                        let mut end = symbol.name.len().min(4096);
                        while !symbol.name.is_char_boundary(end) {
                            end -= 1;
                        }
                        let original = symbol.name[..end].to_owned();
                        slot.related.push(Related {
                            relation: "implementation_symbol".into(),
                            name: Some(
                                symbols::cpp(normalized(self.reader.image, &original))
                                    .unwrap_or_else(|| original.clone()),
                            ),
                            at: Some(Reader::at(target)),
                        });
                        slot.evidence.push(Evidence {
                            source: "symbol_table".into(),
                            symbol_index: Some(symbol.index),
                            original_symbol: Some(original),
                            at: symbol.location.clone(),
                            hex: None,
                        });
                    }
                    if aliases.len() > 32 {
                        slot.limitations.push(format!(
                            "{} aliases exist; first32symbol labels shown",
                            aliases.len()
                        ));
                    }
                }
                self.push(slot)?;
                at = Reader::add(at, 8)?;
                index += 1;
            }
            if at < next {
                self.complete = false;
                if let Some(row) = self.records.iter_mut().find(|r| {
                    r.kind == "vtable" && r.at.as_ref().is_some_and(|l| l.address.0 == point)
                }) {
                    row.status = "partial".into();
                    row.limitations.push(
                        "Slot walk stopped at a non-code/ambiguous component or256-entry budget"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
}
pub(super) fn inspect(
    image: &Image,
    max: usize,
    symbol_limit: usize,
    cancel: &dyn Fn() -> bool,
) -> Result<Output> {
    check(cancel)?;
    let mut relocs = BTreeMap::new();
    let mut roots = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    let mut symbol_names: BTreeMap<u64, Vec<&Symbol>> = BTreeMap::new();
    let mut symbol_targets: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    let mut vtable_symbols = false;
    for r in image.relocations.iter().take(100000) {
        if r.location.space == "virtual" {
            if relocs.insert(r.location.address.0, r).is_some() {
                ambiguous.insert(r.location.address.0);
            }
            if kind(&r.target).is_some() && r.addend == "16" {
                roots.insert(r.location.address.0);
            }
        }
    }
    for s in image.symbols.iter().take(symbol_limit) {
        if normalized(image, &s.name).starts_with("_ZTI") {
            if let Some(at) = s.location.as_ref().filter(|l| l.space == "virtual") {
                roots.insert(at.address.0);
            }
        }
    }
    for s in image.symbols.iter().take(symbol_limit) {
        if let Some(at) = s.location.as_ref().filter(|l| l.space == "virtual") {
            symbol_names.entry(at.address.0).or_default().push(s);
            if s.name.len() <= 4096 {
                symbol_targets
                    .entry(normalized(image, &s.name))
                    .or_default()
                    .insert(at.address.0);
            }
            vtable_symbols |= normalized(image, &s.name).starts_with("_ZTV");
        }
    }
    let exception_metadata = image
        .sections
        .iter()
        .any(|s| matches!(s.name.as_str(), "__gcc_except_tab" | ".gcc_except_table"))
        && image
            .imports
            .iter()
            .any(|s| normalized(image, &s.name) == "__gxx_personality_v0");
    let present = !roots.is_empty() || vtable_symbols || exception_metadata;
    let mut d = Decoder {
        reader: Reader::new(image, cancel),
        records: vec![],
        max,
        text_bytes: 0,
        complete: image.symbols.len() <= symbol_limit && image.relocations.len() <= 100000,
        relocs,
        names: BTreeMap::new(),
        kinds: BTreeMap::new(),
        symbol_names,
        symbol_targets,
        ambiguous,
    };
    if present {
        if image.info.bits != 64
            || image.info.endianness != "little"
            || image.info.relocatable
            || !matches!(image.info.format.as_str(), "macho" | "elf")
        {
            d.issue(
                image.info.load_base.unwrap_or_default().0,
                Error::new(
                    "language_cpp_layout",
                    "requires linked64-bit little-endian conventional Itanium C++ metadata",
                ),
            )?;
        } else {
            if roots.is_empty() && vtable_symbols {
                d.issue(image.info.load_base.unwrap_or_default().0,Error::new("language_cpp_missing_rtti","vtable symbols exist but class RTTI is missing; retain symbol/C/machine evidence"))?;
            }
            for at in roots {
                if let Err(error) = d.type_info(at) {
                    let limit = error.code == "language_metadata_limit";
                    d.issue(at, error)?;
                    if limit {
                        break;
                    }
                }
            }
            let kinds = d.kinds.clone();
            for (at, k) in kinds {
                if let Err(error) = d.bases(at, k) {
                    let limit = error.code == "language_metadata_limit";
                    d.issue(at, error)?;
                    if limit {
                        break;
                    }
                }
            }
            if let Err(error) = d.tables() {
                d.issue(image.info.load_base.unwrap_or_default().0, error)?;
            }
            if let Err(error) = d.exceptions() {
                d.issue(image.info.load_base.unwrap_or_default().0, error)?;
            }
        }
    }
    Ok(Output {pass:Pass {profile:PROFILE.into(),language:"c++".into(),status:if !d.complete {"partial"}else if !present {"not_present"}else{"complete"}.into(),records:d.records.len(),limitations:vec!["Conventional64-bit Itanium class/single/multiple-inheritance RTTI and executable vtable slots; external runtime vptrs remain symbolic relocation evidence".into(),"Apple A64 non-unique RTTI name bit interpreted only for that ABI; signed/relative runtime layouts and unknown type_info subclasses are unsupported".into(),"Virtual-base offsets are vtable displacement entries, not guessed subobject offsets; vtable slot walks stop at non-code/ambiguous components and do not prove dynamic dispatch".into(),"Itanium LSDA call-site/landing-pad/type relationships through identified C++ personalities; no CFA execution, dynamic exception specifications or implicit source-level catch reconstruction".into()]},records:d.records,complete:d.complete})
}
