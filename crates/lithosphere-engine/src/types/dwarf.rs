//! Bounded DWARF evidence import. Location bytecode is described, never evaluated.
use super::{
    Authority, Catalog, Diagnostic, Enumerator, Kind, Member, Origin, Parameter, Qualifier, Type,
    TypeId,
};
use crate::{hex, Address, Error, Image, Location, Result};
use gimli::{
    AttributeValue as Attr, DebuggingInformationEntry, Dwarf, EndianSlice, LittleEndian, Reader,
    Section, Unit,
};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

type Input<'a> = EndianSlice<'a, LittleEndian>;
const MAX_ENTRIES: usize = 32768;
const MAX_RANGES: usize = 65536;
const MAX_EXPRESSION_BYTES: usize = 4096;
const MAX_EXPRESSION_TOTAL: usize = 2 * 1024 * 1024;
const MAX_SECTION: usize = 8 * 1024 * 1024;
const MAX_TOTAL: usize = 32 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebugRange {
    pub start: Location,
    pub end: Address,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocationOperation {
    Register {
        dwarf_number: u16,
    },
    RegisterOffset {
        dwarf_number: u16,
        offset: String,
    },
    FrameOffset {
        offset: String,
    },
    CallFrameCfa,
    Address {
        address: Address,
    },
    UnsignedConstant {
        value: Address,
    },
    SignedConstant {
        value: String,
    },
    PlusConstant {
        value: Address,
    },
    Piece {
        bits: Address,
        source_bit_offset: Option<Address>,
    },
    StackValue,
    Dereference {
        bytes: u8,
        address_space: bool,
    },
    ImplicitValue {
        hex: String,
    },
    Unsupported {
        description: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageExpression {
    /// None means a single expression scoped to the containing DIE, not all PCs.
    pub range: Option<DebugRange>,
    pub hex: String,
    pub operations: Vec<LocationOperation>,
    pub operations_complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Variable {
    pub id: String,
    pub name: Option<String>,
    pub ty: TypeId,
    pub scope: String,
    pub function: Option<String>,
    pub parameter: bool,
    pub artificial: bool,
    pub locations: Vec<StorageExpression>,
    pub constant: Option<String>,
    pub origin: Origin,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Function {
    pub id: String,
    pub name: Option<String>,
    pub linkage_name: Option<String>,
    pub signature: TypeId,
    pub ranges: Vec<DebugRange>,
    pub frame_base: Vec<StorageExpression>,
    pub parameters: Vec<String>,
    pub variables: Vec<String>,
    pub declaration_only: bool,
    pub origin: Origin,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scope {
    pub id: String,
    pub parent: Option<String>,
    pub kind: String,
    pub name: Option<String>,
    pub ranges: Vec<DebugRange>,
    pub abstract_origin: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DebugInfo {
    pub artifact_sha256: String,
    pub available: bool,
    pub units: usize,
    pub entries: usize,
    pub section_bytes: usize,
    pub catalog: Catalog,
    pub functions: Vec<Function>,
    pub variables: Vec<Variable>,
    pub scopes: Vec<Scope>,
}
#[derive(Clone, Debug)]
struct Die {
    offset: u64,
    tag: gimli::DwTag,
    parent: Option<u64>,
    children: Vec<u64>,
    name: Option<String>,
    linkage: Option<String>,
    ty: Option<String>,
    inherited: Option<u64>,
    size: Option<u64>,
    alignment: Option<u64>,
    bits: Option<u64>,
    bit_offset: Option<u64>,
    data_bit_offset: Option<u64>,
    encoding: Option<gimli::DwAte>,
    member_offset: Option<u64>,
    count: Option<u64>,
    lower: Option<i64>,
    upper: Option<i64>,
    constant: Option<String>,
    declaration: bool,
    artificial: bool,
    ranges: Vec<DebugRange>,
    locations: Vec<StorageExpression>,
    frame_base: Vec<StorageExpression>,
    column_major: bool,
}
fn error(e: impl std::fmt::Display) -> Error {
    Error::new("dwarf_parse", e.to_string())
}
fn range(r: gimli::Range) -> DebugRange {
    DebugRange {
        start: Location {
            space: "virtual".into(),
            address: Address(r.begin),
        },
        end: Address(r.end),
    }
}
fn id(namespace: &str, offset: u64) -> String {
    format!("{namespace}:info:{offset:x}")
}
fn origin(offset: u64) -> Origin {
    Origin {
        authority: Authority::Imported,
        description: "DWARF .debug_info evidence".into(),
        section: Some(".debug_info".into()),
        offset: Some(Address(offset)),
        locations: vec![],
    }
}
fn udata(entry: &DebuggingInformationEntry<Input<'_>>, name: gimli::DwAt) -> Option<u64> {
    entry.attr_value(name).and_then(|v| v.udata_value())
}
fn signed(entry: &DebuggingInformationEntry<Input<'_>>, name: gimli::DwAt) -> Option<i64> {
    entry.attr_value(name).and_then(|v| v.sdata_value())
}
fn flag(entry: &DebuggingInformationEntry<Input<'_>>, name: gimli::DwAt) -> bool {
    matches!(entry.attr_value(name), Some(Attr::Flag(true)))
}
fn reference(value: Attr<Input<'_>>, unit: &Unit<Input<'_>>) -> Option<u64> {
    match value {
        Attr::UnitRef(offset) => offset
            .to_debug_info_offset(&unit.header)
            .map(|o| o.0 as u64),
        Attr::DebugInfoRef(offset) => Some(offset.0 as u64),
        _ => None,
    }
}
fn text(
    dwarf: &Dwarf<Input<'_>>,
    unit: &Unit<Input<'_>>,
    entry: &DebuggingInformationEntry<Input<'_>>,
    name: gimli::DwAt,
) -> Result<Option<String>> {
    let Some(value) = entry.attr_value(name) else {
        return Ok(None);
    };
    let data = dwarf.attr_string(unit, value).map_err(error)?;
    if data.len() > 4096 {
        return Err(Error::new("dwarf_limit", "debug string exceeds4096 bytes"));
    }
    Ok(Some(String::from_utf8_lossy(data.slice()).into_owned()))
}
#[derive(Default)]
struct Budget {
    ranges: usize,
    expressions: usize,
}
impl Budget {
    fn add_range(&mut self) -> Result<()> {
        self.ranges += 1;
        if self.ranges > MAX_RANGES {
            return Err(Error::new(
                "dwarf_limit",
                "range/location entries exceed65536",
            ));
        }
        Ok(())
    }
    fn expression(&mut self, bytes: usize) -> Result<()> {
        self.expressions = self
            .expressions
            .checked_add(bytes)
            .ok_or_else(|| Error::new("dwarf_limit", "expression budget overflow"))?;
        if bytes > MAX_EXPRESSION_BYTES || self.expressions > MAX_EXPRESSION_TOTAL {
            return Err(Error::new(
                "dwarf_limit",
                "location expression byte budget exceeded",
            ));
        }
        Ok(())
    }
}
fn expression(
    dwarf: &Dwarf<Input<'_>>,
    unit: &Unit<Input<'_>>,
    value: gimli::Expression<Input<'_>>,
    range: Option<DebugRange>,
    budget: &mut Budget,
) -> Result<StorageExpression> {
    let bytes = value.0.slice();
    budget.expression(bytes.len())?;
    let mut iter = value.operations(unit.encoding());
    let mut operations = vec![];
    let mut complete = true;
    while let Some(op) = iter.next().map_err(error)? {
        if operations.len() >= 256 {
            return Err(Error::new(
                "dwarf_limit",
                "location expression exceeds256 operations",
            ));
        }
        use gimli::Operation as Op;
        let operation = match op {
            Op::Register { register } => LocationOperation::Register {
                dwarf_number: register.0,
            },
            Op::RegisterOffset {
                register,
                offset,
                base_type,
            } if base_type.0 == 0 => LocationOperation::RegisterOffset {
                dwarf_number: register.0,
                offset: offset.to_string(),
            },
            Op::FrameOffset { offset } => LocationOperation::FrameOffset {
                offset: offset.to_string(),
            },
            Op::CallFrameCFA => LocationOperation::CallFrameCfa,
            Op::Address { address } => LocationOperation::Address {
                address: Address(address),
            },
            Op::AddressIndex { index } => LocationOperation::Address {
                address: Address(dwarf.address(unit, index).map_err(error)?),
            },
            Op::ConstantIndex { index } => LocationOperation::UnsignedConstant {
                value: Address(dwarf.address(unit, index).map_err(error)?),
            },
            Op::UnsignedConstant { value } => LocationOperation::UnsignedConstant {
                value: Address(value),
            },
            Op::SignedConstant { value } => LocationOperation::SignedConstant {
                value: value.to_string(),
            },
            Op::PlusConstant { value } => LocationOperation::PlusConstant {
                value: Address(value),
            },
            Op::Piece {
                size_in_bits,
                bit_offset,
            } => LocationOperation::Piece {
                bits: Address(size_in_bits),
                source_bit_offset: bit_offset.map(Address),
            },
            Op::StackValue => LocationOperation::StackValue,
            Op::Deref {
                size,
                space,
                base_type,
            } if base_type.0 == 0 => LocationOperation::Dereference {
                bytes: size,
                address_space: space,
            },
            Op::ImplicitValue { data } => LocationOperation::ImplicitValue {
                hex: hex(data.slice()),
            },
            other => {
                complete = false;
                let description = format!("{other:?}").chars().take(128).collect();
                LocationOperation::Unsupported { description }
            }
        };
        operations.push(operation);
    }
    Ok(StorageExpression {
        range,
        hex: hex(bytes),
        operations,
        operations_complete: complete,
    })
}
fn locations(
    dwarf: &Dwarf<Input<'_>>,
    unit: &Unit<Input<'_>>,
    value: Option<Attr<Input<'_>>>,
    budget: &mut Budget,
) -> Result<Vec<StorageExpression>> {
    let Some(value) = value else {
        return Ok(vec![]);
    };
    if let Attr::Exprloc(value) = value {
        return Ok(vec![expression(dwarf, unit, value, None, budget)?]);
    }
    let Some(mut iter) = dwarf.attr_locations(unit, value).map_err(error)? else {
        return Err(Error::new(
            "dwarf_location",
            "unrecognized location attribute form",
        ));
    };
    let mut out = vec![];
    while let Some(entry) = iter.next().map_err(error)? {
        budget.add_range()?;
        out.push(expression(
            dwarf,
            unit,
            entry.data,
            Some(range(entry.range)),
            budget,
        )?);
    }
    Ok(out)
}
/// Import types and scoped variable evidence from this artifact only. No external paths are followed.
pub fn import(image: &Image) -> Result<DebugInfo> {
    import_with_cancel(image, &|| false)
}
pub fn import_with_cancel(image: &Image, cancelled: &impl Fn() -> bool) -> Result<DebugInfo> {
    if !matches!(image.info.format.as_str(), "elf" | "macho")
        || !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
        || image.info.bits != 64
        || image.info.endianness != "little"
    {
        return Err(Error::new(
            "dwarf_target",
            "DWARF import requires a supported little-endian64-bit ELF/Mach-O target and its explicit platform layout",
        ));
    }
    let target = crate::abi::Profile::for_image(image)?.data_layout();
    let file = object::File::parse(image.object_bytes()).map_err(error)?;
    let mut namespace = format!("dwarf:{}", image.info.artifact_sha256);
    if let Some(slice) = &image.info.selected_slice {
        namespace.push(':');
        namespace.push_str(&slice.sha256);
    }
    let mut section_bytes = 0usize;
    let sections = gimli::DwarfSections::load(|section: gimli::SectionId| -> Result<Vec<u8>> {
        if cancelled() {
            return Err(Error::new("cancelled", "DWARF import cancelled"));
        }
        // object gates its GNU-name fallback on its unbounded compression feature.
        // Resolve the alias explicitly while keeping our bounded decoder.
        let legacy_name = section
            .name()
            .strip_prefix(".debug_")
            .map(|name| format!(".zdebug_{name}"));
        let Some(section) = file
            .section_by_name(section.name())
            .or_else(|| file.section_by_name(&section.name().replacen(".", "__", 1)))
            .or_else(|| {
                legacy_name
                    .as_deref()
                    .and_then(|name| file.section_by_name(name))
            })
        else {
            return Ok(vec![]);
        };
        // Address/strp relocations in ET_REL are not interpreted as final virtual addresses.
        if image.info.relocatable && section.relocations().next().is_some() {
            return Err(Error::new("dwarf_relocations","link this relocatable debug artifact before importing DWARF; unapplied metadata relocations are not final addresses"));
        }
        let data = section.compressed_data().map_err(error)?;
        let declared = usize::try_from(data.uncompressed_size).map_err(error)?;
        if declared > MAX_SECTION {
            return Err(Error::new("dwarf_limit", "DWARF section exceeds8MiB"));
        }
        section_bytes = section_bytes
            .checked_add(declared)
            .ok_or_else(|| Error::new("dwarf_limit", "section budget overflow"))?;
        if section_bytes > MAX_TOTAL.min(image.limits.max_metadata_bytes) {
            return Err(Error::new(
                "dwarf_limit",
                "total DWARF section budget exceeded",
            ));
        }
        match data.format {
            object::CompressionFormat::None => Ok(data.data.to_vec()),
            object::CompressionFormat::Zlib => {
                let mut result = Vec::new();
                flate2::read::ZlibDecoder::new(data.data)
                    .take(declared as u64 + 1)
                    .read_to_end(&mut result)
                    .map_err(error)?;
                if result.len() != declared {
                    return Err(Error::new(
                        "dwarf_compression",
                        "decompressed section differs from declared byte count",
                    ));
                }
                Ok(result)
            }
            _ => Err(Error::new(
                "dwarf_compression",
                "unsupported DWARF compression format; use an uncompressed or zlib debug artifact",
            )),
        }
    })?;
    let dwarf = sections.borrow(|section| EndianSlice::new(section, LittleEndian));
    let available = !dwarf.debug_info.reader().is_empty();
    let mut catalog = Catalog::new(namespace.clone(), target);
    let void = format!("{namespace}:void");
    let unknown = format!("{namespace}:unknown");
    catalog.insert(Type {
        id: void.clone(),
        name: Some("void".into()),
        kind: Kind::Void,
        byte_size: None,
        alignment: None,
        origin: Origin::builtin(),
    })?;
    catalog.insert(Type {
        id: unknown.clone(),
        name: None,
        kind: Kind::Opaque {
            reason: "DWARF supplies no usable type reference".into(),
        },
        byte_size: None,
        alignment: None,
        origin: Origin::builtin(),
    })?;
    let mut dies = BTreeMap::new();
    let mut budget = Budget::default();
    let mut units = 0usize;
    let mut headers = dwarf.units();
    if !dwarf.debug_types.reader().is_empty() {
        diagnostic(
            &mut catalog,
            "dwarf_type_units",
            "separate .debug_types units are not imported",
            None,
        );
    }
    while let Some(header) = headers.next().map_err(error)? {
        if cancelled() {
            return Err(Error::new("cancelled", "DWARF import cancelled"));
        }
        units += 1;
        if units > 256 {
            return Err(Error::new("dwarf_limit", "at most256 compilation units"));
        }
        if header.address_size() != 8 {
            return Err(Error::new(
                "dwarf_target",
                "DWARF address size differs from explicit64-bit target",
            ));
        }
        if !matches!(
            header.type_(),
            gimli::UnitType::Compilation | gimli::UnitType::Partial
        ) {
            diagnostic(
                &mut catalog,
                "dwarf_unit_kind",
                "split/type/supplementary units are not followed",
                None,
            );
            continue;
        }
        let unit = dwarf.unit(header).map_err(error)?;
        let mut cursor = unit.entries();
        let mut stack = vec![];
        while let Some(entry) = cursor.next_dfs().map_err(error)? {
            if cancelled() {
                return Err(Error::new("cancelled", "DWARF import cancelled"));
            }
            if dies.len() >= MAX_ENTRIES {
                return Err(Error::new("dwarf_limit", "at most32768 debug entries"));
            }
            let depth = usize::try_from(entry.depth()).map_err(error)?;
            if depth > 128 || depth > stack.len() {
                return Err(Error::new(
                    "dwarf_depth",
                    "invalid or excessive debug tree depth",
                ));
            }
            stack.truncate(depth);
            let offset = entry
                .offset()
                .to_debug_info_offset(&unit.header)
                .ok_or_else(|| Error::new("dwarf_offset", "entry has no .debug_info offset"))?
                .0 as u64;
            let parent = stack.last().copied();
            stack.push(offset);
            let mut ranges = vec![];
            if matches!(
                entry.tag(),
                gimli::DW_TAG_subprogram
                    | gimli::DW_TAG_lexical_block
                    | gimli::DW_TAG_inlined_subroutine
                    | gimli::DW_TAG_compile_unit
            ) {
                let mut iter = dwarf.die_ranges(&unit, entry).map_err(error)?;
                while let Some(r) = iter.next().map_err(error)? {
                    budget.add_range()?;
                    if r.end < r.begin {
                        return Err(Error::new("dwarf_range", "reversed debug range"));
                    }
                    if r.end != r.begin {
                        ranges.push(range(r));
                    }
                }
            }
            let ty = entry
                .attr_value(gimli::DW_AT_type)
                .map(|v| match reference(v, &unit) {
                    Some(o) => id(&namespace, o),
                    None => match v {
                        Attr::DebugTypesRef(signature) => {
                            format!("{namespace}:signature:{:x}", signature.0)
                        }
                        Attr::DebugInfoRefSup(offset) => {
                            format!("{namespace}:supplementary:{:x}", offset.0)
                        }
                        _ => format!("{namespace}:unresolved:{offset:x}"),
                    },
                });
            if ty.as_ref().is_some_and(|t| t.len() > 512) {
                return Err(Error::new(
                    "dwarf_limit",
                    "type reference identity exceeds bound",
                ));
            }
            let inherited = entry
                .attr_value(gimli::DW_AT_abstract_origin)
                .or_else(|| entry.attr_value(gimli::DW_AT_specification))
                .and_then(|v| reference(v, &unit));
            let constant = entry
                .attr_value(gimli::DW_AT_const_value)
                .and_then(|v| match v {
                    Attr::Sdata(n) => Some(n.to_string()),
                    v => v.udata_value().map(|n| n.to_string()),
                });
            let member_offset = match entry.attr_value(gimli::DW_AT_data_member_location) {
                Some(Attr::Exprloc(e)) => {
                    budget.expression(e.0.len())?;
                    let mut ops = e.operations(unit.encoding());
                    let first = ops.next().map_err(error)?;
                    if ops.next().map_err(error)?.is_none() {
                        match first {
                            Some(gimli::Operation::PlusConstant { value }) => Some(value),
                            _ => None,
                        }
                    } else {
                        None
                    }
                }
                Some(v) => v.udata_value(),
                None => None,
            };
            let die = Die {
                offset,
                tag: entry.tag(),
                parent,
                children: vec![],
                name: text(&dwarf, &unit, entry, gimli::DW_AT_name)?,
                linkage: text(&dwarf, &unit, entry, gimli::DW_AT_linkage_name)?.or(text(
                    &dwarf,
                    &unit,
                    entry,
                    gimli::DW_AT_MIPS_linkage_name,
                )?),
                ty,
                inherited,
                size: udata(entry, gimli::DW_AT_byte_size),
                alignment: udata(entry, gimli::DW_AT_alignment),
                bits: udata(entry, gimli::DW_AT_bit_size),
                bit_offset: udata(entry, gimli::DW_AT_bit_offset),
                data_bit_offset: udata(entry, gimli::DW_AT_data_bit_offset),
                encoding: match entry.attr_value(gimli::DW_AT_encoding) {
                    Some(Attr::Encoding(v)) => Some(v),
                    _ => None,
                },
                member_offset,
                count: udata(entry, gimli::DW_AT_count),
                lower: signed(entry, gimli::DW_AT_lower_bound),
                upper: signed(entry, gimli::DW_AT_upper_bound),
                constant,
                declaration: flag(entry, gimli::DW_AT_declaration),
                artificial: flag(entry, gimli::DW_AT_artificial),
                ranges,
                locations: locations(
                    &dwarf,
                    &unit,
                    entry.attr_value(gimli::DW_AT_location),
                    &mut budget,
                )?,
                frame_base: locations(
                    &dwarf,
                    &unit,
                    entry.attr_value(gimli::DW_AT_frame_base),
                    &mut budget,
                )?,
                column_major: matches!(
                    entry.attr_value(gimli::DW_AT_ordering),
                    Some(Attr::Ordering(gimli::DW_ORD_col_major))
                ) || entry.attr_value(gimli::DW_AT_byte_stride).is_some()
                    || entry.attr_value(gimli::DW_AT_bit_stride).is_some(),
            };
            if let Some(parent) = parent {
                let p: &mut Die = dies
                    .get_mut(&parent)
                    .ok_or_else(|| Error::new("dwarf_tree", "missing debug parent"))?;
                p.children.push(offset);
            }
            if dies.insert(offset, die).is_some() {
                return Err(Error::new("dwarf_offset", "duplicate debug entry offset"));
            }
        }
    }
    build(
        image,
        namespace,
        catalog,
        dies,
        void,
        unknown,
        available,
        units,
        section_bytes,
        cancelled,
    )
}
fn diagnostic(catalog: &mut Catalog, code: &str, message: &str, type_id: Option<String>) {
    catalog.complete = false;
    if catalog.diagnostics.len() < 256 {
        catalog.diagnostics.push(Diagnostic {
            code: code.into(),
            message: message.into(),
            type_id,
        });
    }
}
fn inherited<'a>(dies: &'a BTreeMap<u64, Die>, start: &'a Die) -> Result<Vec<&'a Die>> {
    let mut out = vec![];
    let mut current = Some(start);
    let mut seen = BTreeSet::new();
    while let Some(die) = current {
        if out.len() >= 64 || !seen.insert(die.offset) {
            return Err(Error::new(
                "dwarf_reference_cycle",
                "specification/origin chain cycles or exceeds64",
            ));
        }
        out.push(die);
        current = die.inherited.and_then(|o| dies.get(&o));
    }
    Ok(out)
}
fn chosen_type(chain: &[&Die], fallback: &str) -> String {
    chain
        .iter()
        .find_map(|d| d.ty.clone())
        .unwrap_or_else(|| fallback.into())
}
fn storage_size(dies: &BTreeMap<u64, Die>, namespace: &str, reference: &str) -> Option<u64> {
    let prefix = format!("{namespace}:info:");
    let mut reference = reference;
    let mut seen = BTreeSet::new();
    for _ in 0..64 {
        let offset = u64::from_str_radix(reference.strip_prefix(&prefix)?, 16).ok()?;
        if !seen.insert(offset) {
            return None;
        }
        let die = dies.get(&offset)?;
        if let Some(size) = die.size {
            return Some(size);
        }
        if !matches!(
            die.tag,
            gimli::DW_TAG_typedef
                | gimli::DW_TAG_const_type
                | gimli::DW_TAG_volatile_type
                | gimli::DW_TAG_restrict_type
        ) {
            return None;
        }
        reference = die.ty.as_deref()?;
    }
    None
}
#[allow(clippy::too_many_arguments)]
fn build(
    image: &Image,
    namespace: String,
    mut catalog: Catalog,
    dies: BTreeMap<u64, Die>,
    void: TypeId,
    unknown: TypeId,
    available: bool,
    units: usize,
    section_bytes: usize,
    cancelled: &impl Fn() -> bool,
) -> Result<DebugInfo> {
    for die in dies.values() {
        if cancelled() {
            return Err(Error::new("cancelled", "DWARF import cancelled"));
        }
        let chain = inherited(&dies, die)?;
        let name = chain.iter().find_map(|d| d.name.clone());
        let identity = id(&namespace, die.offset);
        let target = chosen_type(&chain, &unknown);
        let children: Vec<&Die> = die.children.iter().filter_map(|o| dies.get(o)).collect();
        let kind = match die.tag {
            gimli::DW_TAG_base_type => {
                let bits = die.bits.or(die.size.and_then(|s| s.checked_mul(8))).and_then(|b| u16::try_from(b).ok());
                match (die.encoding, bits) {
                    (Some(gimli::DW_ATE_boolean), _) => Kind::Boolean,
                    (Some(gimli::DW_ATE_signed | gimli::DW_ATE_signed_char), Some(bits)) => Kind::Integer { bits, signed: Some(true) },
                    (Some(gimli::DW_ATE_unsigned | gimli::DW_ATE_unsigned_char | gimli::DW_ATE_address | gimli::DW_ATE_UTF), Some(bits)) => Kind::Integer { bits, signed: Some(false) },
                    (Some(gimli::DW_ATE_float), Some(bits)) => Kind::Float { bits },
                    _ => Kind::Opaque { reason: "unsupported or incomplete DWARF base encoding".into() },
                }
            }
            gimli::DW_TAG_unspecified_type if name.as_deref() == Some("void") => Kind::Void,
            gimli::DW_TAG_unspecified_type => Kind::Opaque { reason: "DWARF unspecified type".into() },
            gimli::DW_TAG_pointer_type => Kind::Pointer { target: chosen_type(&chain, &void) },
            gimli::DW_TAG_typedef => Kind::Alias { target },
            gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => Kind::Qualified {
                target,
                qualifiers: vec![match die.tag {
                    gimli::DW_TAG_const_type => Qualifier::Const,
                    gimli::DW_TAG_volatile_type => Qualifier::Volatile,
                    gimli::DW_TAG_restrict_type => Qualifier::Restrict,
                    _ => Qualifier::Atomic,
                }],
            },
            gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
                if children.iter().any(|d| d.tag == gimli::DW_TAG_inheritance) {
                    diagnostic(&mut catalog,"dwarf_inheritance","class base-subobject layout is not represented by ordinary C members",Some(identity.clone()));
                }
                let mut members = vec![];
                for child in children.iter().filter(|d| d.tag == gimli::DW_TAG_member) {
                    let ty = chosen_type(&inherited(&dies,child)?, &unknown);
                    let bits = child.bits.map(|b| u16::try_from(b).map_err(error)).transpose()?;
                    let legacy_bit = if let (Some(offset), Some(width), Some(byte_offset)) = (child.bit_offset, child.bits, child.member_offset) {
                        let storage = child.size.or_else(|| storage_size(&dies,&namespace,&ty));
                        storage.and_then(|s| s.checked_mul(8)).and_then(|s| s.checked_sub(offset))
                            .and_then(|s| s.checked_sub(width)).and_then(|s| byte_offset.checked_mul(8).and_then(|o| o.checked_add(s)))
                    } else { None };
                    let data_bit_offset = child.data_bit_offset.or(legacy_bit);
                    let byte_offset = if child.bit_offset.is_some() && data_bit_offset.is_none() {
                        diagnostic(&mut catalog,"dwarf_bitfield","legacy bitfield offset has no complete storage layout",Some(identity.clone()));
                        None
                    } else {
                        child.member_offset.or_else(|| data_bit_offset.map(|b| b/8)).or_else(|| (die.tag == gimli::DW_TAG_union_type).then_some(0))
                    };
                    if byte_offset.is_none() {
                        diagnostic(&mut catalog,"dwarf_member_location","member position is unavailable or requires an unevaluated expression",Some(identity.clone()));
                    }
                    members.push(Member { name: child.name.clone(), ty, byte_offset: byte_offset.map(Address), data_bit_offset: data_bit_offset.map(Address), bit_size: bits });
                }
                Kind::Aggregate { union: die.tag == gimli::DW_TAG_union_type, members, declaration_only: die.declaration }
            }
            gimli::DW_TAG_array_type => {
                if die.column_major {
                    Kind::Opaque { reason: "column-major/strided DWARF arrays require an explicit indexing model".into() }
                } else {
                    let dimensions: Vec<Option<Address>> = children.iter().filter(|d| d.tag == gimli::DW_TAG_subrange_type).map(|d| {
                        d.count.or_else(|| {
                            let low = d.lower.unwrap_or(0);
                            d.upper.and_then(|high| high.checked_sub(low)).and_then(|n| n.checked_add(1)).and_then(|n| u64::try_from(n).ok())
                        }).map(Address)
                    }).collect();
                    let mut element = target;
                    for (index,count) in dimensions.iter().enumerate().skip(1).rev() {
                        let nested = format!("{identity}:dimension:{index}");
                        catalog.insert(Type { id: nested.clone(), name: None, kind: Kind::Array { element, count: *count }, byte_size: None, alignment: None, origin: origin(die.offset) })?;
                        element = nested;
                    }
                    Kind::Array { element, count: dimensions.first().copied().flatten() }
                }
            }
            gimli::DW_TAG_enumeration_type => Kind::Enumeration {
                underlying: die.ty.clone(),
                values: children.iter().filter(|d| d.tag == gimli::DW_TAG_enumerator).filter_map(|d| Some(Enumerator { name: d.name.clone()?, value: d.constant.clone()? })).collect(),
            },
            gimli::DW_TAG_subroutine_type | gimli::DW_TAG_subprogram => {
                let signature_children = chain.iter().find(|d| d.children.iter().any(|o| dies.get(o).is_some_and(|d| matches!(d.tag,gimli::DW_TAG_formal_parameter | gimli::DW_TAG_unspecified_parameters)))).map(|d| &d.children);
                let params: Vec<&Die> = signature_children.into_iter().flatten().filter_map(|o| dies.get(o)).collect();
                if params.len() > 256 { return Err(Error::new("dwarf_limit","signature exceeds256 parameters")); }
                let parameters = params.iter().filter(|d| d.tag == gimli::DW_TAG_formal_parameter).map(|d| {
                    let chain = inherited(&dies,d)?;
                    Ok(Parameter { name: chain.iter().find_map(|d| d.name.clone()), ty: chosen_type(&chain,&unknown) })
                }).collect::<Result<Vec<_>>>()?;
                Kind::Function { result: chosen_type(&chain,&void), parameters, variadic: params.iter().any(|d| d.tag == gimli::DW_TAG_unspecified_parameters), unspecified_parameters: false }
            }
            gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type | gimli::DW_TAG_ptr_to_member_type => Kind::Opaque { reason: "language reference/member-pointer semantics remain explicit unsupported metadata".into() },
            _ => continue,
        };
        if let Kind::Opaque { reason } = &kind {
            diagnostic(
                &mut catalog,
                "dwarf_opaque_type",
                reason,
                Some(identity.clone()),
            );
        }
        catalog.insert(Type {
            id: identity,
            name,
            kind,
            byte_size: die.size.map(Address),
            alignment: die.alignment.map(Address),
            origin: origin(die.offset),
        })?;
    }
    let references: BTreeSet<_> = catalog
        .types
        .values()
        .flat_map(|t| t.kind.references().into_iter().cloned())
        .collect();
    for reference in references {
        if !catalog.types.contains_key(&reference) {
            catalog.insert(Type {
                id: reference.clone(),
                name: None,
                kind: Kind::Opaque {
                    reason: "unavailable DWARF type reference (missing/supplementary/type unit)"
                        .into(),
                },
                byte_size: None,
                alignment: None,
                origin: Origin {
                    authority: Authority::Imported,
                    description: "unresolved DWARF reference".into(),
                    section: None,
                    offset: None,
                    locations: vec![],
                },
            })?;
            diagnostic(
                &mut catalog,
                "dwarf_type_reference",
                "a referenced type is unavailable in this artifact",
                Some(reference),
            );
        }
    }
    let mut functions = vec![];
    let mut variables = vec![];
    let mut scopes = vec![];
    for die in dies.values() {
        let chain = inherited(&dies, die)?;
        let identity = id(&namespace, die.offset);
        let name = chain.iter().find_map(|d| d.name.clone());
        if matches!(
            die.tag,
            gimli::DW_TAG_compile_unit
                | gimli::DW_TAG_namespace
                | gimli::DW_TAG_lexical_block
                | gimli::DW_TAG_inlined_subroutine
                | gimli::DW_TAG_subprogram
        ) {
            scopes.push(Scope {
                id: identity.clone(),
                parent: die.parent.map(|o| id(&namespace, o)),
                kind: format!("{}", die.tag),
                name: name.clone(),
                ranges: die.ranges.clone(),
                abstract_origin: die.inherited.map(|o| id(&namespace, o)),
            });
        }
        if die.tag == gimli::DW_TAG_subprogram {
            let mut src = origin(die.offset);
            src.locations = die.ranges.iter().map(|r| r.start.clone()).collect();
            functions.push(Function {
                id: identity.clone(),
                name: name.clone(),
                linkage_name: chain.iter().find_map(|d| d.linkage.clone()),
                signature: identity.clone(),
                ranges: die.ranges.clone(),
                frame_base: die.frame_base.clone(),
                parameters: vec![],
                variables: vec![],
                declaration_only: die.declaration,
                origin: src,
            });
        }
        if matches!(
            die.tag,
            gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter
        ) {
            let mut ancestor = die.parent;
            let mut function = None;
            while let Some(o) = ancestor {
                let Some(parent) = dies.get(&o) else { break };
                if parent.tag == gimli::DW_TAG_subprogram {
                    function = Some(id(&namespace, o));
                    break;
                }
                ancestor = parent.parent;
            }
            let ty = chosen_type(&chain, &unknown);
            let ty = if catalog.types.contains_key(&ty) {
                ty
            } else {
                diagnostic(
                    &mut catalog,
                    "dwarf_variable_type",
                    "variable type reference is unavailable",
                    Some(ty),
                );
                unknown.clone()
            };
            variables.push(Variable {
                id: identity,
                name,
                ty,
                scope: die
                    .parent
                    .map_or_else(|| namespace.clone(), |o| id(&namespace, o)),
                function,
                parameter: die.tag == gimli::DW_TAG_formal_parameter,
                artificial: die.artificial,
                locations: die.locations.clone(),
                constant: chain.iter().find_map(|d| d.constant.clone()),
                origin: origin(die.offset),
            });
        }
    }
    let indexes: BTreeMap<_, _> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id.clone(), i))
        .collect();
    for variable in &variables {
        if let Some(index) = variable.function.as_ref().and_then(|f| indexes.get(f)) {
            let f = &mut functions[*index];
            if variable.parameter && variable.scope == f.id {
                f.parameters.push(variable.id.clone());
            } else {
                f.variables.push(variable.id.clone());
            }
        }
    }
    catalog.verify()?;
    Ok(DebugInfo {
        artifact_sha256: image.info.artifact_sha256.clone(),
        available,
        units,
        entries: dies.len(),
        section_bytes,
        catalog,
        functions,
        variables,
        scopes,
    })
}
