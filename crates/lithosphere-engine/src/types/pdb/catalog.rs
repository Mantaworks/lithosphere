//! CodeView types projected into the same imported-evidence graph as DWARF.
use super::error;
use crate::{
    types::{
        Authority, Catalog, DataLayout, Diagnostic, Enumerator, Kind, Member, Origin, Parameter,
        Qualifier, Type, TypeId,
    },
    Address, Error, Result,
};
use ::pdb::{FallibleIterator, TypeData as D, TypeIndex};
use std::collections::{BTreeMap, BTreeSet};
fn origin(index: u32) -> Origin {
    Origin {
        authority: Authority::Imported,
        description: format!("PDB TPI type index{index:x}"),
        section: Some("pdb:TPI".into()),
        offset: None,
        locations: vec![],
    }
}
fn definition(data: &D<'_>) -> Option<(Vec<u8>, bool)> {
    let key = |prefix: &str, name: ::pdb::RawString<'_>| {
        let mut key = prefix.as_bytes().to_vec();
        key.extend_from_slice(name.as_bytes());
        key
    };
    match data {
        D::Class(c) => Some((
            key(
                &format!("class:{:?}:", c.kind),
                c.unique_name.unwrap_or(c.name),
            ),
            c.properties.forward_reference(),
        )),
        D::Union(c) => Some((
            key("union:", c.unique_name.unwrap_or(c.name)),
            c.properties.forward_reference(),
        )),
        D::Enumeration(c) => Some((
            key("enum:", c.unique_name.unwrap_or(c.name)),
            c.properties.forward_reference(),
        )),
        _ => None,
    }
}
pub(super) fn integer_shape(catalog: &Catalog, id: &str) -> Option<(u16, bool)> {
    let mut at = id;
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(at) {
            return None;
        }
        match &catalog.types.get(at)?.kind {
            Kind::Integer {
                bits,
                signed: Some(signed),
            } => return Some((*bits, *signed)),
            Kind::Alias { target } | Kind::Qualified { target, .. } => at = target,
            Kind::Enumeration {
                underlying: Some(target),
                ..
            } => at = target,
            _ => return None,
        }
    }
}
pub(super) fn enum_value(value: ::pdb::Variant, shape: Option<(u16, bool)>) -> String {
    let Some((width, signed)) = shape.filter(|(w, _)| *w > 0 && *w <= 128) else {
        return value.to_string();
    };
    let raw = match value {
        ::pdb::Variant::U8(v) => v as u128,
        ::pdb::Variant::U16(v) => v as u128,
        ::pdb::Variant::U32(v) => v as u128,
        ::pdb::Variant::U64(v) => v as u128,
        ::pdb::Variant::I8(v) => v as i128 as u128,
        ::pdb::Variant::I16(v) => v as i128 as u128,
        ::pdb::Variant::I32(v) => v as i128 as u128,
        ::pdb::Variant::I64(v) => v as i128 as u128,
    };
    let bits = if width == 128 {
        raw
    } else {
        raw & ((1u128 << width) - 1)
    };
    if signed {
        let extended = if width < 128 && bits & (1u128 << (width - 1)) != 0 {
            bits | (!0u128 << width)
        } else {
            bits
        };
        (extended as i128).to_string()
    } else {
        bits.to_string()
    }
}
pub(super) struct Builder<'a> {
    finder: ::pdb::TypeFinder<'a>,
    pub catalog: Catalog,
    cancel: &'a dyn Fn() -> bool,
    work: usize,
    string_bytes: usize,
    definitions: BTreeMap<Vec<u8>, Vec<u32>>,
}
impl<'a> Builder<'a> {
    pub fn new(
        info: &'a ::pdb::TypeInformation<'_>,
        namespace: String,
        target: DataLayout,
        cancel: &'a dyn Fn() -> bool,
    ) -> Result<Self> {
        let mut finder = info.finder();
        let mut iterator = info.iter();
        let mut roots = vec![];
        let mut definitions = BTreeMap::<Vec<u8>, Vec<u32>>::new();
        while let Some(item) = iterator.next().map_err(error)? {
            if cancel() {
                return Err(Error::new("cancelled", "PDB type import cancelled"));
            }
            if roots.len() > super::super::MAX_TYPES {
                return Err(Error::new(
                    "pdb_limit",
                    "PDB type roots exceed catalog bound",
                ));
            }
            finder.update(&iterator);
            let index = item.index().0;
            match item.parse() {
                Ok(data) => {
                    if let Some((key, false)) = definition(&data) {
                        if key.len() > 4096 {
                            return Err(Error::new("pdb_limit", "PDB type name exceeds4096 bytes"));
                        }
                        definitions.entry(key).or_default().push(index);
                    }
                    if matches!(
                        data,
                        D::Class(_)
                            | D::Union(_)
                            | D::Enumeration(_)
                            | D::Pointer(_)
                            | D::Modifier(_)
                            | D::Procedure(_)
                            | D::MemberFunction(_)
                            | D::Array(_)
                            | D::Bitfield(_)
                    ) {
                        roots.push(index);
                    }
                }
                Err(::pdb::Error::UnimplementedTypeKind(_)) => roots.push(index),
                Err(e) => return Err(error(e)),
            }
        }
        let mut builder = Self {
            finder,
            catalog: Catalog::new(namespace, target),
            cancel,
            work: 0,
            string_bytes: 0,
            definitions,
        };
        for index in roots {
            builder.ensure(index, 0)?;
        }
        Ok(builder)
    }
    fn step(&mut self) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new("cancelled", "PDB type import cancelled"));
        }
        self.work += 1;
        if self.work > 65536 {
            return Err(Error::new(
                "pdb_limit",
                "PDB type work exceeds65536 records",
            ));
        }
        Ok(())
    }
    fn text(&mut self, value: &[u8]) -> Result<String> {
        self.string_bytes = self
            .string_bytes
            .checked_add(value.len().saturating_mul(3))
            .ok_or_else(|| Error::new("pdb_limit", "PDB string budget overflows"))?;
        if value.len() > 4096 || self.string_bytes > 16 * 1024 * 1024 {
            return Err(Error::new(
                "pdb_limit",
                "PDB imported names exceed their budget",
            ));
        }
        Ok(String::from_utf8_lossy(value).into_owned())
    }
    fn id(&self, index: u32) -> TypeId {
        format!("{}:type:{index:x}", self.catalog.namespace)
    }
    fn diagnostic(&mut self, id: &str, reason: impl Into<String>) {
        self.catalog.complete = false;
        self.catalog.diagnostics.push(Diagnostic {
            code: "pdb_type_unavailable".into(),
            message: reason.into(),
            type_id: Some(id.into()),
        });
    }
    fn parsed(&self, index: u32) -> Result<Option<D<'a>>> {
        match self.finder.find(TypeIndex(index)).and_then(|t| t.parse()) {
            Ok(data) => Ok(Some(data)),
            Err(::pdb::Error::UnimplementedTypeKind(_) | ::pdb::Error::TypeNotFound(_)) => Ok(None),
            Err(e) => Err(error(e)),
        }
    }
    pub fn ensure(&mut self, index: u32, depth: usize) -> Result<TypeId> {
        self.step()?;
        if depth > 128 {
            return Err(Error::new(
                "pdb_limit",
                "PDB type traversal exceeds128 levels",
            ));
        }
        let id = self.id(index);
        if self.catalog.types.contains_key(&id) {
            return Ok(id);
        }
        self.catalog.insert(Type {
            id: id.clone(),
            name: None,
            kind: Kind::Opaque {
                reason: "type graph edge under construction".into(),
            },
            byte_size: None,
            alignment: None,
            origin: origin(index),
        })?;
        let Some(data) = self.parsed(index)? else {
            self.diagnostic(&id, format!("unavailable CodeView type record{index:x}"));
            self.catalog.types.get_mut(&id).unwrap().kind = Kind::Opaque {
                reason: "CodeView type record is unavailable".into(),
            };
            return Ok(id);
        };
        let name = data.name().map(|n| self.text(n.as_bytes())).transpose()?;
        let mut size = None;
        let kind = if let Some((key, true)) = definition(&data) {
            let matches = self.definitions.get(&key).cloned().unwrap_or_default();
            if matches.len() == 1 {
                let target = self.ensure(matches[0], depth + 1)?;
                size = self.catalog.types[&target].byte_size;
                Kind::Alias { target }
            } else {
                Kind::Aggregate {
                    union: matches!(data, D::Union(_)),
                    members: vec![],
                    declaration_only: true,
                }
            }
        } else {
            match data {
                D::Primitive(p) => {
                    if let Some(indirection) = p.indirection {
                        if indirection != ::pdb::Indirection::Near64 {
                            self.diagnostic(&id, "non-native primitive pointer representation");
                            Kind::Opaque {
                                reason: format!("CodeView pointer {indirection:?}"),
                            }
                        } else {
                            size = Some(Address(8));
                            Kind::Pointer {
                                target: self.ensure(index & 255, depth + 1)?,
                            }
                        }
                    } else {
                        use ::pdb::PrimitiveKind as P;
                        let (bits, signed) = match p.kind {
                            P::Char | P::I8 => (8, Some(true)),
                            P::RChar => (8, None),
                            P::UChar | P::U8 => (8, Some(false)),
                            P::Short | P::I16 => (16, Some(true)),
                            P::UShort | P::U16 | P::WChar | P::RChar16 => (16, Some(false)),
                            P::Long | P::I32 | P::HRESULT => (32, Some(true)),
                            P::ULong | P::U32 | P::RChar32 => (32, Some(false)),
                            P::Quad | P::I64 => (64, Some(true)),
                            P::UQuad | P::U64 => (64, Some(false)),
                            P::Octa | P::I128 => (128, Some(true)),
                            P::UOcta | P::U128 => (128, Some(false)),
                            _ => (0, None),
                        };
                        if bits != 0 {
                            size = Some(Address(bits / 8));
                            Kind::Integer {
                                bits: bits as u16,
                                signed,
                            }
                        } else {
                            let bits = match p.kind {
                                P::F16 => 16,
                                P::F32 => 32,
                                P::F64 => 64,
                                P::F80 => 80,
                                P::F128 => 128,
                                _ => 0,
                            };
                            if bits != 0 {
                                size = Some(Address(bits / 8));
                                Kind::Float { bits: bits as u16 }
                            } else {
                                match p.kind {
                                    P::Void => Kind::Void,
                                    P::Bool8 | P::Bool16 | P::Bool32 | P::Bool64 => {
                                        size = Some(Address(match p.kind {
                                            P::Bool8 => 1,
                                            P::Bool16 => 2,
                                            P::Bool32 => 4,
                                            _ => 8,
                                        }));
                                        Kind::Boolean
                                    }
                                    _ => {
                                        self.diagnostic(
                                            &id,
                                            format!(
                                                "CodeView primitive {:?} remains opaque",
                                                p.kind
                                            ),
                                        );
                                        Kind::Opaque {
                                            reason: format!("CodeView primitive {:?}", p.kind),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                D::Pointer(p) => {
                    let bytes = p.attributes.size();
                    if p.attributes.pointer_mode() != ::pdb::PointerMode::Pointer || bytes != 8 {
                        size = (bytes != 0).then_some(Address(bytes as u64));
                        self.diagnostic(
                            &id,
                            "member/reference/non-native pointer ABI remains explicit",
                        );
                        Kind::Opaque {
                            reason: format!(
                                "CodeView pointer {:?}, size{bytes}",
                                p.attributes.pointer_mode()
                            ),
                        }
                    } else {
                        size = Some(Address(8));
                        Kind::Pointer {
                            target: self.ensure(p.underlying_type.0, depth + 1)?,
                        }
                    }
                }
                D::Modifier(m) => {
                    let target = self.ensure(m.underlying_type.0, depth + 1)?;
                    size = self.catalog.types[&target].byte_size;
                    let mut qualifiers = vec![];
                    if m.constant {
                        qualifiers.push(Qualifier::Const)
                    }
                    if m.volatile {
                        qualifiers.push(Qualifier::Volatile)
                    }
                    if m.unaligned {
                        self.diagnostic(&id,"CodeView unaligned modifier is retained without an invented native alignment");
                    }
                    Kind::Qualified { target, qualifiers }
                }
                D::Class(c) => {
                    size = Some(Address(c.size));
                    Kind::Aggregate {
                        union: false,
                        members: self.members(c.fields, depth + 1, &id)?,
                        declaration_only: false,
                    }
                }
                D::Union(c) => {
                    size = Some(Address(c.size));
                    Kind::Aggregate {
                        union: true,
                        members: self.members(Some(c.fields), depth + 1, &id)?,
                        declaration_only: false,
                    }
                }
                D::Enumeration(e) => {
                    let underlying = self.ensure(e.underlying_type.0, depth + 1)?;
                    size = self.catalog.types[&underlying].byte_size;
                    let fields = self.fields(Some(e.fields))?;
                    let mut values = vec![];
                    let shape = integer_shape(&self.catalog, &underlying);
                    if shape.is_none() {
                        self.diagnostic(&id,"enum underlying width/signedness is unavailable; numeric leaf is retained literally");
                    }
                    for field in fields {
                        if let D::Enumerate(value) = field {
                            values.push(Enumerator {
                                name: self.text(value.name.as_bytes())?,
                                value: enum_value(value.value, shape),
                            });
                        } else {
                            self.diagnostic(&id, "non-enumerator entry in enum field list");
                        }
                    }
                    Kind::Enumeration {
                        underlying: Some(underlying),
                        values,
                    }
                }
                D::Bitfield(b) => {
                    let target = self.ensure(b.underlying_type.0, depth + 1)?;
                    size = self.catalog.types[&target].byte_size;
                    Kind::Alias { target }
                }
                D::Array(a) => {
                    let element = self.ensure(a.element_type.0, depth + 1)?;
                    let element_size = self.catalog.layout(&element)?.map(|l| l.size.0);
                    size = a.dimensions.last().map(|n| Address(*n as u64));
                    if a.stride.is_some_and(|n| Some(n as u64) != element_size) {
                        self.diagnostic(
                            &id,
                            "strided CodeView array has no ordinary C-array projection",
                        );
                        Kind::Opaque {
                            reason: "CodeView strided array".into(),
                        }
                    } else {
                        let mut current = element;
                        let mut previous = element_size;
                        let mut outer = Kind::Array {
                            element: current.clone(),
                            count: None,
                        };
                        for (i, dimension) in a.dimensions.iter().enumerate() {
                            let count = previous.filter(|n| *n != 0).and_then(|n| {
                                (*dimension as u64)
                                    .is_multiple_of(n)
                                    .then_some(Address(*dimension as u64 / n))
                            });
                            let node = Kind::Array {
                                element: current.clone(),
                                count,
                            };
                            if i + 1 == a.dimensions.len() {
                                outer = node;
                            } else {
                                let child = format!("{id}:dimension:{i}");
                                self.catalog.insert(Type {
                                    id: child.clone(),
                                    name: None,
                                    kind: node,
                                    byte_size: Some(Address(*dimension as u64)),
                                    alignment: None,
                                    origin: origin(index),
                                })?;
                                current = child;
                            }
                            previous = Some(*dimension as u64);
                        }
                        outer
                    }
                }
                D::Procedure(p) => {
                    if p.attributes.calling_convention() != 0 || p.attributes.cxx_return_udt() {
                        self.diagnostic(&id,"non-default or C++ return calling convention needs explicit ABI expansion");
                        Kind::Opaque {
                            reason: format!(
                                "CodeView function convention{}",
                                p.attributes.calling_convention()
                            ),
                        }
                    } else {
                        let result = self.ensure(p.return_type.map_or(0, |t| t.0), depth + 1)?;
                        let mut parameters = vec![];
                        let mut variadic = false;
                        let mut unspecified = false;
                        if let Some(D::ArgumentList(args)) = self.parsed(p.argument_list.0)? {
                            for (i, arg) in args.arguments.iter().enumerate() {
                                if arg.0 == 0 && i + 1 == args.arguments.len() {
                                    variadic = true;
                                } else {
                                    parameters.push(Parameter {
                                        name: None,
                                        ty: self.ensure(arg.0, depth + 1)?,
                                    });
                                }
                            }
                        } else {
                            self.diagnostic(&id, "function argument list is unavailable");
                            unspecified = true;
                        }
                        Kind::Function {
                            result,
                            parameters,
                            variadic,
                            unspecified_parameters: unspecified,
                        }
                    }
                }
                other => {
                    self.diagnostic(
                        &id,
                        format!(
                            "CodeView type variant {:?} has no native projection",
                            std::mem::discriminant(&other)
                        ),
                    );
                    Kind::Opaque {
                        reason: "CodeView type requires an explicit extension".into(),
                    }
                }
            }
        };
        self.catalog.types.insert(
            id.clone(),
            Type {
                id: id.clone(),
                name,
                kind,
                byte_size: size,
                alignment: None,
                origin: origin(index),
            },
        );
        Ok(id)
    }
    fn fields(&mut self, first: Option<TypeIndex>) -> Result<Vec<D<'a>>> {
        let mut at = first;
        let mut seen = BTreeSet::new();
        let mut output = vec![];
        while let Some(index) = at {
            self.step()?;
            if !seen.insert(index.0) {
                return Err(Error::new(
                    "pdb_type_cycle",
                    "CodeView field-list continuation cycle",
                ));
            }
            match self.parsed(index.0)? {
                Some(D::FieldList(fields)) => {
                    for field in fields.fields {
                        self.step()?;
                        output.push(field);
                    }
                    at = fields.continuation;
                }
                _ => {
                    return Err(Error::new(
                        "pdb_type_reference",
                        "aggregate field-list reference is unavailable",
                    ))
                }
            }
        }
        Ok(output)
    }
    fn members(
        &mut self,
        fields: Option<TypeIndex>,
        depth: usize,
        id: &str,
    ) -> Result<Vec<Member>> {
        let mut output = vec![];
        for field in self.fields(fields)? {
            match field {
                D::Member(m) => {
                    let ty = self.ensure(m.field_type.0, depth)?;
                    let (bit_size, data_bit_offset) = match self.parsed(m.field_type.0)? {
                        Some(D::Bitfield(b)) => (
                            Some(b.length as u16),
                            Some(Address(
                                m.offset
                                    .checked_mul(8)
                                    .and_then(|v| v.checked_add(b.position as u64))
                                    .ok_or_else(|| {
                                        Error::new("pdb_type_range", "bit-field position overflows")
                                    })?,
                            )),
                        ),
                        _ => (None, None),
                    };
                    output.push(Member {
                        name: Some(self.text(m.name.as_bytes())?),
                        ty,
                        byte_offset: Some(Address(m.offset)),
                        data_bit_offset,
                        bit_size,
                    });
                }
                D::BaseClass(base) => output.push(Member {
                    name: None,
                    ty: self.ensure(base.base_class.0, depth)?,
                    byte_offset: Some(Address(base.offset as u64)),
                    data_bit_offset: None,
                    bit_size: None,
                }),
                D::VirtualBaseClass(base) => {
                    output.push(Member {
                        name: None,
                        ty: self.ensure(base.base_class.0, depth)?,
                        byte_offset: None,
                        data_bit_offset: None,
                        bit_size: None,
                    });
                    self.diagnostic(
                        id,
                        "virtual-base displacement requires runtime language metadata",
                    );
                }
                D::Method(_) | D::OverloadedMethod(_) | D::StaticMember(_) | D::Nested(_) => {}
                _ => self.diagnostic(id, "unprojected aggregate member metadata remains explicit"),
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enumerators_use_declared_underlying_width_and_signedness() {
        assert_eq!(
            enum_value(::pdb::Variant::U32(u32::MAX), Some((32, true))),
            "-1"
        );
        assert_eq!(
            enum_value(::pdb::Variant::I32(-1), Some((32, false))),
            "4294967295"
        );
        assert_eq!(
            enum_value(::pdb::Variant::U64(u64::MAX), Some((64, true))),
            "-1"
        );
        assert_eq!(enum_value(::pdb::Variant::U8(255), Some((8, true))), "-1");
        assert_eq!(
            enum_value(::pdb::Variant::U32(u32::MAX), None),
            "4294967295"
        );
    }
}
