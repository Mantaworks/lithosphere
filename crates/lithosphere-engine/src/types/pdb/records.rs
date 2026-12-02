//! Native PDB declarations and C13 source coordinates. Runtime storage is not
//! evaluated, and CodeView register numbers are never passed off as DWARF IDs.
use super::{addresses::Map, catalog, error, Identity};
use crate::{
    types::{self, dwarf::*, Authority, Catalog, Declaration, Kind, Origin, Type, TypeId},
    Address, Error, Image, Location, Result,
};
use ::pdb::{FallibleIterator, SymbolData as S, TypeIndex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_RECORDS: usize = 65536;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymbolEvidence {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub location: Option<Location>,
    pub ty: Option<TypeId>,
    pub module: String,
    pub record_offset: Address,
    pub details: serde_json::Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Line {
    pub module: String,
    pub file: String,
    pub checksum: String,
    pub line_start: u32,
    pub line_end: u32,
    pub column_start: Option<u32>,
    pub column_end: Option<u32>,
    pub statement: bool,
    pub location: Option<Location>,
    pub end: Option<Address>,
    pub original_section: u16,
    pub original_offset: Address,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub identity: Identity,
    pub debug: DebugInfo,
    pub symbols: Vec<SymbolEvidence>,
    pub lines: Vec<Line>,
    pub modules: BTreeMap<String, String>,
    pub complete: bool,
    pub capabilities: Vec<String>,
    pub diagnostics: Vec<String>,
    pub uninterpreted_symbol_kinds: BTreeMap<String, usize>,
}
struct Budget<'a> {
    work: usize,
    strings: usize,
    cancel: &'a dyn Fn() -> bool,
}
impl Budget<'_> {
    fn tick(&mut self) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new("cancelled", "PDB record import cancelled"));
        }
        self.work += 1;
        if self.work > MAX_RECORDS {
            return Err(Error::new("pdb_bounds", "symbol/line work exceeds65536"));
        }
        Ok(())
    }
    fn text(&mut self, bytes: &[u8]) -> Result<String> {
        if bytes.len() > 4096 {
            return Err(Error::new(
                "pdb_bounds",
                "PDB record string exceeds4096 bytes",
            ));
        }
        let value = String::from_utf8_lossy(bytes);
        self.strings += value.len();
        if self.strings > 16 * 1024 * 1024 {
            return Err(Error::new("pdb_bounds", "PDB record strings exceed16MiB"));
        }
        Ok(value.into_owned())
    }
}
struct Types<'a> {
    builder: Option<catalog::Builder<'a>>,
    missing: Catalog,
}
impl Types<'_> {
    fn catalog(&mut self) -> &mut Catalog {
        match &mut self.builder {
            Some(b) => &mut b.catalog,
            None => &mut self.missing,
        }
    }
    fn ensure(&mut self, index: TypeIndex) -> Result<TypeId> {
        if let Some(b) = &mut self.builder {
            return b.ensure(index.0, 0);
        }
        let catalog = self.catalog();
        let id = format!("{}:type:{:x}", catalog.namespace, index.0);
        if !catalog.types.contains_key(&id) {
            if catalog.types.len() >= types::MAX_TYPES {
                return Err(Error::new(
                    "pdb_bounds",
                    "missing-type references exceed8192",
                ));
            }
            catalog.types.insert(
                id.clone(),
                Type {
                    id: id.clone(),
                    name: None,
                    kind: Kind::Opaque {
                        reason: "PDB TPI stream is unavailable".into(),
                    },
                    byte_size: None,
                    alignment: None,
                    origin: origin("TPI", index.0),
                },
            );
        }
        Ok(id)
    }
}
fn origin(module: &str, index: u32) -> Origin {
    Origin {
        authority: Authority::Imported,
        description: format!("PDB symbol {module} at{index:x}"),
        section: Some(format!("pdb:{module}")),
        offset: Some(Address(index as u64)),
        locations: vec![],
    }
}
struct ScopeState {
    end: u32,
    id: String,
    function: Option<usize>,
}
struct Importer<'a, 'b> {
    image: &'a Image,
    map: Map,
    budget: Budget<'a>,
    types: Types<'b>,
    ids: BTreeMap<u32, TypeIndex>,
    report: Report,
}
impl Importer<'_, '_> {
    fn symbols(&mut self, module: &str, mut iter: ::pdb::SymbolIter<'_>) -> Result<()> {
        let mut scopes: Vec<ScopeState> = vec![];
        while let Some(symbol) = iter.next().map_err(error)? {
            self.budget.tick()?;
            let index = symbol.index().0;
            while scopes.last().is_some_and(|s| index >= s.end) {
                scopes.pop();
            }
            let id = format!(
                "{}:{module}:symbol:{index:x}",
                self.report.debug.catalog.namespace
            );
            let kind = symbol.raw_kind();
            let parsed = match symbol.parse() {
                Ok(data) => data,
                Err(::pdb::Error::UnimplementedSymbolKind(_)) => {
                    *self
                        .report
                        .uninterpreted_symbol_kinds
                        .entry(format!("0x{kind:04x}"))
                        .or_default() += 1;
                    continue;
                }
                Err(e) => return Err(error(e)),
            };
            let mut row = SymbolEvidence {
                id: id.clone(),
                name: String::new(),
                kind: String::new(),
                location: None,
                ty: None,
                module: module.into(),
                record_offset: Address(index as u64),
                details: serde_json::Value::Null,
            };
            let mut variable = None;
            let mut open_scope = None;
            match parsed {
                S::Procedure(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "function".into();
                    // *_PROC32_ID uses the IPI namespace, not TPI.
                    let ty = if matches!(kind, 0x1146 | 0x1147 | 0x1156) {
                        self.ids.get(&p.type_index.0).copied().ok_or_else(|| {
                            Error::new(
                                "pdb_type_reference",
                                "procedure IPI function ID is unavailable",
                            )
                        })?
                    } else {
                        p.type_index
                    };
                    let signature = self.types.ensure(ty)?;
                    let ranges = self.map.ranges(self.image, p.offset, p.len, true)?;
                    row.location = ranges.first().map(|r| r.start.clone());
                    row.ty = Some(signature.clone());
                    row.details = serde_json::json!({"length":p.len,"original_section":p.offset.section,"original_offset":p.offset.offset,"global":p.global});
                    let function = self.report.debug.functions.len();
                    self.report.debug.functions.push(Function {
                        id: id.clone(),
                        name: Some(row.name.clone()),
                        linkage_name: None,
                        signature,
                        ranges: ranges.clone(),
                        frame_base: vec![],
                        parameters: vec![],
                        variables: vec![],
                        declaration_only: false,
                        origin: origin(module, index),
                    });
                    open_scope = Some((p.end.0, "function", ranges, Some(function)));
                }
                S::Block(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "block".into();
                    let ranges = self.map.ranges(self.image, p.offset, p.len, true)?;
                    open_scope = Some((
                        p.end.0,
                        "block",
                        ranges,
                        scopes.last().and_then(|s| s.function),
                    ));
                }
                S::InlineSite(p) => {
                    row.kind = "inline_site".into();
                    row.details =
                        serde_json::json!({"inlinee":p.inlinee.0,"annotations":"uninterpreted"});
                    // Inline parameters belong to the inline scope, never the outer signature.
                    open_scope = Some((p.end.0, "inline_site", vec![], None));
                }
                S::Public(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = if p.function {
                        "public_function"
                    } else {
                        "public"
                    }
                    .into();
                    row.location = self.map.point(self.image, p.offset, p.code || p.function)?;
                }
                S::Data(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "data".into();
                    row.ty = Some(self.types.ensure(p.type_index)?);
                    row.location = self.map.point(self.image, p.offset, false)?;
                    variable = Some((false, false, None));
                }
                S::ThreadStorage(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "thread_local".into();
                    row.ty = Some(self.types.ensure(p.type_index)?);
                    row.details = serde_json::json!({"original_section":p.offset.section,"template_offset":p.offset.offset,"storage":"requires_thread_context"});
                    variable = Some((false, false, None));
                }
                S::Local(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "local".into();
                    row.ty = Some(self.types.ensure(p.type_index)?);
                    row.details = serde_json::json!({"optimized_out":p.flags.isoptimizedout,"storage":"not_evaluated"});
                    variable = Some((p.flags.isparam, p.flags.compgenx, None));
                }
                S::RegisterVariable(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "register_variable".into();
                    row.ty = Some(self.types.ensure(p.type_index)?);
                    row.details = serde_json::json!({"codeview_register":p.register.0,"storage":"not_evaluated"});
                    variable = Some((false, false, None));
                }
                S::RegisterRelative(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "register_relative".into();
                    row.ty = Some(self.types.ensure(p.type_index)?);
                    row.details = serde_json::json!({"codeview_register":p.register.0,"offset":p.offset,"storage":"not_evaluated"});
                    variable = Some((false, false, None));
                }
                S::Constant(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "constant".into();
                    let ty = self.types.ensure(p.type_index)?;
                    let shape = catalog::integer_shape(self.types.catalog(), &ty);
                    row.ty = Some(ty);
                    variable = Some((false, false, Some(catalog::enum_value(p.value, shape))));
                }
                S::UserDefinedType(p) => {
                    row.name = self.budget.text(p.name.as_bytes())?;
                    row.kind = "type".into();
                    let target = self.types.ensure(p.type_index)?;
                    let catalog = self.types.catalog();
                    let mut ty = target.clone();
                    if catalog
                        .types
                        .get(&target)
                        .is_some_and(|t| t.name.as_deref() != Some(row.name.as_str()))
                    {
                        if catalog.types.len() >= types::MAX_TYPES {
                            return Err(Error::new("pdb_bounds", "type aliases exceed8192"));
                        }
                        ty = id.clone();
                        let t = &catalog.types[&target];
                        catalog.types.insert(
                            ty.clone(),
                            Type {
                                id: ty.clone(),
                                name: Some(row.name.clone()),
                                kind: Kind::Alias { target },
                                byte_size: t.byte_size,
                                alignment: t.alignment,
                                origin: origin(module, index),
                            },
                        );
                    }
                    catalog.declarations.push(Declaration {
                        name: row.name.clone(),
                        ty: ty.clone(),
                        typedef: true,
                        origin: origin(module, index),
                    });
                    row.ty = Some(ty);
                }
                S::ScopeEnd
                | S::ProcedureEnd
                | S::InlineSiteEnd
                | S::ObjName(_)
                | S::CompileFlags(_)
                | S::BuildInfo(_)
                | S::ProcedureReference(_)
                | S::DataReference(_)
                | S::AnnotationReference(_)
                | S::UsingNamespace(_) => continue,
                _ => {
                    *self
                        .report
                        .uninterpreted_symbol_kinds
                        .entry(format!("0x{kind:04x}"))
                        .or_default() += 1;
                    continue;
                }
            }
            if let Some((end, kind, ranges, function)) = open_scope {
                if end <= index || scopes.len() >= 128 || scopes.last().is_some_and(|s| end > s.end)
                {
                    return Err(Error::new(
                        "pdb_scope",
                        "invalid or excessive CodeView scope nesting",
                    ));
                }
                self.report.debug.scopes.push(Scope {
                    id: id.clone(),
                    parent: scopes.last().map(|s| s.id.clone()),
                    kind: kind.into(),
                    name: (!row.name.is_empty()).then(|| row.name.clone()),
                    ranges,
                    abstract_origin: None,
                });
                scopes.push(ScopeState {
                    end,
                    id: id.clone(),
                    function,
                });
            }
            if let Some((parameter, artificial, constant)) = variable {
                let function = scopes.last().and_then(|s| s.function);
                let mut locations = vec![];
                if let Some(location) = &row.location {
                    locations.push(StorageExpression {
                        range: None,
                        hex: String::new(),
                        operations: vec![LocationOperation::Address {
                            address: location.address,
                        }],
                        operations_complete: true,
                    });
                }
                self.report.debug.variables.push(Variable {
                    id: id.clone(),
                    name: Some(row.name.clone()),
                    ty: row.ty.clone().unwrap(),
                    scope: scopes
                        .last()
                        .map_or_else(|| format!("pdb:{module}"), |s| s.id.clone()),
                    function: function.map(|f| self.report.debug.functions[f].id.clone()),
                    parameter,
                    artificial,
                    locations,
                    constant,
                    origin: origin(module, index),
                });
                if let Some(f) = function {
                    let f = &mut self.report.debug.functions[f];
                    if parameter {
                        f.parameters.push(id.clone());
                    } else {
                        f.variables.push(id.clone());
                    }
                }
            }
            self.report.symbols.push(row);
        }
        if !scopes.is_empty() {
            return Err(Error::new(
                "pdb_scope",
                "symbol stream ends before its open scopes",
            ));
        }
        Ok(())
    }
    fn lines(
        &mut self,
        module: &str,
        program: ::pdb::LineProgram<'_>,
        strings: Option<&::pdb::StringTable<'_>>,
    ) -> Result<()> {
        let mut lines = program.lines();
        while let Some(line) = lines.next().map_err(error)? {
            self.budget.tick()?;
            let file = program.get_file_info(line.file_index).map_err(error)?;
            let Some(strings) = strings else {
                return Err(Error::new(
                    "pdb_string_table",
                    "C13 lines require the missing PDB string table",
                ));
            };
            let path = strings.get(file.name).map_err(error)?;
            let name = self.budget.text(path.as_bytes())?;
            let checksum = format!("{:?}", file.checksum);
            let ranges = match line.length {
                Some(n) => self.map.ranges(self.image, line.offset, n, true)?,
                None => vec![],
            };
            let unknown_point = if line.length.is_none() {
                self.map.point(self.image, line.offset, true)?
            } else {
                None
            };
            let coordinates: Vec<_> = if ranges.is_empty() {
                vec![(unknown_point, None)]
            } else {
                ranges
                    .into_iter()
                    .map(|r| (Some(r.start), Some(r.end)))
                    .collect()
            };
            for (location, end) in coordinates {
                self.budget.tick()?;
                self.report.lines.push(Line {
                    module: module.into(),
                    file: self.budget.text(name.as_bytes())?,
                    checksum: checksum.clone(),
                    line_start: line.line_start,
                    line_end: line.line_end,
                    column_start: line.column_start,
                    column_end: line.column_end,
                    statement: line.kind == ::pdb::LineInfoKind::Statement,
                    location,
                    end,
                    original_section: line.offset.section,
                    original_offset: Address(line.offset.offset as u64),
                });
            }
        }
        Ok(())
    }
}
pub(super) fn import(image: &Image, bytes: &[u8], cancel: &dyn Fn() -> bool) -> Result<Report> {
    let (mut input, identity, msf) = super::reader(image, bytes, cancel)?;
    let map = Map::parse(&msf)?;
    let information = if msf.stream_size(2).is_some_and(|n| n > 0) {
        Some(input.type_information().map_err(error)?)
    } else {
        None
    };
    let target = crate::abi::Profile::for_image(image)?.data_layout();
    let namespace = format!(
        "pdb:{}:{}:{}",
        identity.artifact_sha256, identity.pdb_sha256, target.profile
    );
    let mut missing = Catalog::new(namespace.clone(), target.clone());
    if information.is_none() {
        missing.complete = false;
        missing.diagnostics.push(types::Diagnostic {
            code: "pdb_missing_tpi".into(),
            message: "PDB type information is missing".into(),
            type_id: None,
        });
    }
    let builder = information
        .as_ref()
        .map(|info| catalog::Builder::new(info, namespace, target, cancel))
        .transpose()?;
    let initial = missing.clone();
    let mut importer = Importer { image,map,budget:Budget{work:0,strings:0,cancel},types:Types{builder,missing},ids:BTreeMap::new(),report:Report{identity:identity.clone(),debug:DebugInfo{artifact_sha256:identity.artifact_sha256,available:true,units:0,entries:0,section_bytes:bytes.len(),catalog:initial,functions:vec![],variables:vec![],scopes:vec![]},symbols:vec![],lines:vec![],modules:BTreeMap::new(),complete:false,capabilities:vec!["matched_native_types_and_declarations".into(),"checked_omap_symbol_ranges".into(),"c13_source_lines".into()],diagnostics:vec!["CodeView runtime variable storage, inline annotations and stack/frame evaluation are not evaluated; recorded source paths are descriptive and never opened".into()],uninterpreted_symbol_kinds:BTreeMap::new()} };
    if msf.stream_size(4).is_some_and(|n| n > 0) {
        let ids = input.id_information().map_err(error)?;
        let mut iter = ids.iter();
        while let Some(id) = iter.next().map_err(error)? {
            importer.budget.tick()?;
            if !matches!(id.raw_kind(), 0x1601 | 0x1602) {
                continue;
            }
            let ty = match id.parse().map_err(error)? {
                ::pdb::IdData::Function(f) => f.function_type,
                ::pdb::IdData::MemberFunction(f) => f.function_type,
                _ => unreachable!(),
            };
            importer.ids.insert(id.index().0, ty);
        }
    }
    let strings = match input.string_table() {
        Ok(s) => Some(s),
        Err(::pdb::Error::StreamNameNotFound) => None,
        Err(e) => return Err(error(e)),
    };
    let dbi = input.debug_information().map_err(error)?;
    let mut modules = dbi.modules().map_err(error)?;
    let mut ordinal = 0;
    while let Some(module) = modules.next().map_err(error)? {
        importer.budget.tick()?;
        let name = importer.budget.text(module.module_name_bytes())?;
        let key = format!("module{ordinal}");
        importer.report.modules.insert(key.clone(), name);
        ordinal += 1;
        if let Some(info) = input.module_info(&module).map_err(error)? {
            importer.report.debug.units += 1;
            importer.symbols(&key, info.symbols().map_err(error)?)?;
            match info.line_program() {
                Ok(p) => importer.lines(&key, p, strings.as_ref())?,
                Err(::pdb::Error::UnimplementedFeature(_)) => importer
                    .report
                    .diagnostics
                    .push(format!("{key}: legacy line format is not interpreted")),
                Err(e) => return Err(error(e)),
            }
        }
    }
    importer.symbols("global", input.global_symbols().map_err(error)?.iter())?;
    importer.report.debug.entries = importer.budget.work;
    importer.report.debug.catalog = importer.types.catalog().clone();
    importer.report.debug.catalog.verify()?;
    importer.report.complete = importer.report.debug.catalog.complete
        && importer.report.uninterpreted_symbol_kinds.is_empty();
    Ok(importer.report)
}
