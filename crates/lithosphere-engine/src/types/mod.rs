//! Artifact-namespaced type evidence. Types never rewrite machine semantics implicitly.
pub mod declarations;
pub mod dwarf;
pub mod pdb;
pub mod recovery;
use crate::{Address, Error, Location, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub type TypeId = String;
pub const MAX_TYPES: usize = 8192;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    Builtin,
    Imported,
    Inferred,
    Analyst,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Origin {
    pub authority: Authority,
    pub description: String,
    pub section: Option<String>,
    pub offset: Option<Address>,
    pub locations: Vec<Location>,
}
impl Origin {
    pub fn analyst(description: impl Into<String>) -> Self {
        Self {
            authority: Authority::Analyst,
            description: description.into(),
            section: None,
            offset: None,
            locations: vec![],
        }
    }
    pub fn builtin() -> Self {
        Self {
            authority: Authority::Builtin,
            description: "explicit target data layout".into(),
            section: None,
            offset: None,
            locations: vec![],
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataLayout {
    pub profile: String,
    pub pointer_bytes: u8,
    pub int_bytes: u8,
    pub long_bytes: u8,
    pub long_double_bytes: u8,
    pub maximum_scalar_alignment: u8,
    pub little_endian: bool,
}
impl DataLayout {
    pub fn sysv_x86_64() -> Self {
        Self {
            profile: "x86_64_sysv_lp64".into(),
            pointer_bytes: 8,
            int_bytes: 4,
            long_bytes: 8,
            long_double_bytes: 16,
            maximum_scalar_alignment: 16,
            little_endian: true,
        }
    }
    pub fn verify(&self) -> Result<()> {
        if !matches!(self.pointer_bytes, 4 | 8)
            || !matches!(self.int_bytes, 2 | 4 | 8)
            || !matches!(self.long_bytes, 4 | 8)
            || !matches!(self.long_double_bytes, 8 | 12 | 16)
            || !self.maximum_scalar_alignment.is_power_of_two()
        {
            return Err(Error::new(
                "type_target",
                "invalid explicit type data layout",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Qualifier {
    Const,
    Volatile,
    Restrict,
    Atomic,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub name: Option<String>,
    pub ty: TypeId,
    pub byte_offset: Option<Address>,
    /// Offset from the containing object in target bit order, when supplied.
    pub data_bit_offset: Option<Address>,
    pub bit_size: Option<u16>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Parameter {
    pub name: Option<String>,
    pub ty: TypeId,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Enumerator {
    pub name: String,
    pub value: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    Void,
    Boolean,
    Integer {
        bits: u16,
        signed: Option<bool>,
    },
    Float {
        bits: u16,
    },
    Pointer {
        target: TypeId,
    },
    Qualified {
        target: TypeId,
        qualifiers: Vec<Qualifier>,
    },
    Alias {
        target: TypeId,
    },
    Array {
        element: TypeId,
        count: Option<Address>,
    },
    Aggregate {
        union: bool,
        members: Vec<Member>,
        declaration_only: bool,
    },
    Enumeration {
        underlying: Option<TypeId>,
        values: Vec<Enumerator>,
    },
    Function {
        result: TypeId,
        parameters: Vec<Parameter>,
        variadic: bool,
        unspecified_parameters: bool,
    },
    Opaque {
        reason: String,
    },
}
impl Kind {
    pub fn references(&self) -> Vec<&TypeId> {
        match self {
            Self::Pointer { target } | Self::Qualified { target, .. } | Self::Alias { target } => {
                vec![target]
            }
            Self::Array { element, .. } => vec![element],
            Self::Aggregate { members, .. } => members.iter().map(|m| &m.ty).collect(),
            Self::Enumeration { underlying, .. } => underlying.iter().collect(),
            Self::Function {
                result, parameters, ..
            } => std::iter::once(result)
                .chain(parameters.iter().map(|p| &p.ty))
                .collect(),
            _ => vec![],
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Type {
    pub id: TypeId,
    pub name: Option<String>,
    pub kind: Kind,
    pub byte_size: Option<Address>,
    pub alignment: Option<Address>,
    pub origin: Origin,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Layout {
    pub size: Address,
    pub alignment: Option<Address>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    pub type_id: Option<TypeId>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Declaration {
    pub name: String,
    pub ty: TypeId,
    pub typedef: bool,
    pub origin: Origin,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Catalog {
    pub namespace: String,
    pub target: DataLayout,
    pub types: BTreeMap<TypeId, Type>,
    pub declarations: Vec<Declaration>,
    pub complete: bool,
    pub diagnostics: Vec<Diagnostic>,
}
impl Catalog {
    pub fn new(namespace: String, target: DataLayout) -> Self {
        Self {
            namespace,
            target,
            types: BTreeMap::new(),
            declarations: vec![],
            complete: true,
            diagnostics: vec![],
        }
    }
    pub fn insert(&mut self, ty: Type) -> Result<()> {
        if self.types.len() >= MAX_TYPES && !self.types.contains_key(&ty.id) {
            return Err(Error::new("type_limit", "at most8192 type nodes"));
        }
        if ty.id.is_empty() || ty.id.len() > 512 || ty.name.as_ref().is_some_and(|n| n.len() > 4096)
        {
            return Err(Error::new(
                "type_limit",
                "type identity/name exceeds its bound",
            ));
        }
        if self.types.contains_key(&ty.id) {
            return Err(Error::new("duplicate_type", "type identity already exists"));
        }
        self.types.insert(ty.id.clone(), ty);
        Ok(())
    }
    pub fn get(&self, id: &str) -> Result<&Type> {
        self.types
            .get(id)
            .ok_or_else(|| Error::new("type_reference", format!("missing type {id}")))
    }
    pub fn resolve(&self, id: &str) -> Result<&Type> {
        let mut at = id;
        let mut seen = BTreeSet::new();
        for _ in 0..128 {
            if !seen.insert(at.to_owned()) {
                return Err(Error::new("type_cycle", "alias/qualifier cycle"));
            }
            let node = self.get(at)?;
            match &node.kind {
                Kind::Alias { target } | Kind::Qualified { target, .. } => at = target,
                _ => return Ok(node),
            }
        }
        Err(Error::new("type_depth", "type reference depth exceeds128"))
    }
    pub fn layout(&self, id: &str) -> Result<Option<Layout>> {
        self.target.verify()?;
        self.layout_inner(id, &mut BTreeSet::new(), 0)
    }
    fn layout_inner(
        &self,
        id: &str,
        active: &mut BTreeSet<TypeId>,
        depth: usize,
    ) -> Result<Option<Layout>> {
        if depth > 128 {
            return Err(Error::new("type_depth", "type layout exceeds128 levels"));
        }
        if !active.insert(id.into()) {
            return Err(Error::new("type_cycle", "by-value type cycle"));
        }
        let ty = self.get(id)?;
        if let Kind::Integer { bits, .. } | Kind::Float { bits } = &ty.kind {
            if *bits == 0 || *bits > 2048 {
                return Err(Error::new("type_width", "scalar width must be1..2048 bits"));
            }
        }
        let natural = |bytes: u64| Layout {
            size: Address(bytes),
            alignment: bytes.is_power_of_two().then_some(Address(
                bytes.min(u64::from(self.target.maximum_scalar_alignment)),
            )),
        };
        let mut layout = match &ty.kind {
            Kind::Void | Kind::Function { .. } | Kind::Opaque { .. } => None,
            Kind::Boolean => Some(natural(1)),
            Kind::Integer { bits, .. } => Some(natural(u64::from(*bits).div_ceil(8))),
            Kind::Float { bits } => Some(natural(if *bits == 80 {
                u64::from(self.target.long_double_bytes)
            } else {
                u64::from(*bits).div_ceil(8)
            })),
            Kind::Pointer { .. } => Some(natural(u64::from(self.target.pointer_bytes))),
            Kind::Alias { target } | Kind::Qualified { target, .. } => {
                self.layout_inner(target, active, depth + 1)?
            }
            Kind::Enumeration { underlying, .. } => match underlying {
                Some(id) => self.layout_inner(id, active, depth + 1)?,
                None => None,
            },
            Kind::Array { element, count } => {
                match (self.layout_inner(element, active, depth + 1)?, count) {
                    (Some(element), Some(count)) => Some(Layout {
                        size: Address(element.size.0.checked_mul(count.0).ok_or_else(|| {
                            Error::new("layout_overflow", "array extent exceeds u64")
                        })?),
                        alignment: element.alignment,
                    }),
                    _ => None,
                }
            }
            Kind::Aggregate {
                members,
                declaration_only,
                ..
            } => {
                if let Some(size) = ty.byte_size.filter(|_| !*declaration_only) {
                    // Imported member positions/size are authoritative metadata. An absent
                    // alignment stays absent: packed layouts must not acquire guessed alignment.
                    for member in members {
                        if member.ty == id {
                            return Err(Error::new(
                                "type_cycle",
                                "aggregate contains itself by value",
                            ));
                        }
                    }
                    Some(Layout {
                        size,
                        alignment: ty.alignment,
                    })
                } else {
                    None
                }
            }
        };
        if let Some(size) = ty.byte_size {
            if let Kind::Integer { bits, .. } | Kind::Float { bits } = &ty.kind {
                if size.0 < u64::from(*bits).div_ceil(8) {
                    return Err(Error::new(
                        "layout_conflict",
                        "scalar storage is smaller than its value bits",
                    ));
                }
            }
            if let Some(known) = &layout {
                if !matches!(ty.kind, Kind::Aggregate { .. } | Kind::Float { .. })
                    && ((matches!(ty.kind, Kind::Integer { .. }) && size.0 < known.size.0)
                        || (!matches!(ty.kind, Kind::Integer { .. }) && known.size != size))
                {
                    return Err(Error::new(
                        "layout_conflict",
                        format!("type {id} declares size {size}, derived {}", known.size),
                    ));
                }
            }
            if !matches!(self.resolve(id)?.kind, Kind::Void | Kind::Function { .. }) {
                layout = Some(Layout {
                    size,
                    alignment: ty.alignment.or_else(|| {
                        if ty.origin.authority == Authority::Imported {
                            None
                        } else {
                            layout.as_ref().and_then(|l| l.alignment)
                        }
                    }),
                });
            }
        }
        if let Some(alignment) = ty.alignment {
            if alignment.0 == 0 || !alignment.0.is_power_of_two() {
                return Err(Error::new(
                    "layout_alignment",
                    "alignment must be a nonzero power of two",
                ));
            }
            if let Some(layout) = &mut layout {
                layout.alignment = Some(alignment);
            }
        }
        active.remove(id);
        Ok(layout)
    }
    pub fn verify(&self) -> Result<()> {
        self.target.verify()?;
        if self.types.len() > MAX_TYPES {
            return Err(Error::new("type_limit", "too many type nodes"));
        }
        let mut done = BTreeSet::new();
        for (id, ty) in &self.types {
            if *id != ty.id {
                return Err(Error::new(
                    "type_identity",
                    "catalog key differs from node id",
                ));
            }
            for reference in ty.kind.references() {
                self.get(reference)?;
            }
            let layout = self.layout(id)?;
            if let Kind::Aggregate { members, .. } = &ty.kind {
                if members.len() > 4096 {
                    return Err(Error::new("type_limit", "aggregate exceeds4096 members"));
                }
                for member in members {
                    // Following a member checks cycles even when an imported aggregate has
                    // an explicit byte size; pointer references terminate the object-size walk.
                    self.value_cycle(&member.ty, &mut BTreeSet::from([id.clone()]), &mut done, 0)?;
                    if let (Some(container), Some(offset)) = (&layout, member.byte_offset) {
                        let end = if let Some(bits) = member.bit_size {
                            let start = member
                                .data_bit_offset
                                .map_or(offset.0.checked_mul(8), |v| Some(v.0))
                                .ok_or_else(|| {
                                    Error::new("layout_overflow", "member bit offset overflow")
                                })?;
                            start
                                .checked_add(u64::from(bits))
                                .ok_or_else(|| {
                                    Error::new("layout_overflow", "bit field extent overflow")
                                })?
                                .div_ceil(8)
                        } else if let Some(field) = self.layout(&member.ty)? {
                            offset.0.checked_add(field.size.0).ok_or_else(|| {
                                Error::new("layout_overflow", "member extent overflow")
                            })?
                        } else {
                            offset.0
                        };
                        if end > container.size.0 {
                            return Err(Error::new(
                                "layout_member",
                                "member exceeds the declared aggregate size",
                            ));
                        }
                    }
                }
            }
            if let Kind::Integer { bits, .. } | Kind::Float { bits } = &ty.kind {
                if *bits == 0 || *bits > 2048 {
                    return Err(Error::new("type_width", "scalar width must be1..2048 bits"));
                }
            }
        }
        for declaration in &self.declarations {
            self.get(&declaration.ty)?;
        }
        Ok(())
    }
    fn value_cycle(
        &self,
        id: &str,
        active: &mut BTreeSet<TypeId>,
        done: &mut BTreeSet<TypeId>,
        depth: usize,
    ) -> Result<()> {
        if done.contains(id) {
            return Ok(());
        }
        if depth > 128 {
            return Err(Error::new("type_depth", "by-value nesting exceeds128"));
        }
        if !active.insert(id.into()) {
            return Err(Error::new(
                "type_cycle",
                "recursive object has no pointer indirection",
            ));
        }
        match &self.get(id)?.kind {
            Kind::Alias { target } | Kind::Qualified { target, .. } => {
                self.value_cycle(target, active, done, depth + 1)?
            }
            Kind::Array { element, .. } => self.value_cycle(element, active, done, depth + 1)?,
            Kind::Aggregate { members, .. } => {
                for member in members {
                    self.value_cycle(&member.ty, active, done, depth + 1)?;
                }
            }
            _ => (),
        }
        active.remove(id);
        done.insert(id.into());
        Ok(())
    }
}
pub fn align_up(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(Error::new("layout_alignment", "invalid alignment"));
    }
    value
        .checked_add(alignment - 1)
        .map(|n| n & !(alignment - 1))
        .ok_or_else(|| Error::new("layout_overflow", "alignment exceeds u64"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn catalog() -> Catalog {
        Catalog::new("fixture".into(), DataLayout::sysv_x86_64())
    }
    fn node(id: &str, kind: Kind, size: Option<u64>) -> Type {
        Type {
            id: id.into(),
            name: Some(id.into()),
            kind,
            byte_size: size.map(Address),
            alignment: None,
            origin: Origin::builtin(),
        }
    }
    fn member(ty: &str, offset: u64) -> Member {
        Member {
            name: None,
            ty: ty.into(),
            byte_offset: Some(Address(offset)),
            data_bit_offset: None,
            bit_size: None,
        }
    }
    #[test]
    fn recursive_pointers_are_sized_but_recursive_objects_are_rejected() {
        let mut c = catalog();
        c.insert(node(
            "node_ptr",
            Kind::Pointer {
                target: "node".into(),
            },
            None,
        ))
        .unwrap();
        c.insert(node(
            "node",
            Kind::Aggregate {
                union: false,
                members: vec![member("node_ptr", 0)],
                declaration_only: false,
            },
            Some(8),
        ))
        .unwrap();
        c.verify().unwrap();
        assert_eq!(c.layout("node_ptr").unwrap().unwrap().size, Address(8));
        c.types.get_mut("node").unwrap().kind = Kind::Aggregate {
            union: false,
            members: vec![member("node", 0)],
            declaration_only: false,
        };
        assert_eq!(c.verify().unwrap_err().code, "type_cycle");
    }
    #[test]
    fn target_layouts_preserve_padding_unknowns_and_checked_extents() {
        let mut c = catalog();
        c.insert(node(
            "u32",
            Kind::Integer {
                bits: 32,
                signed: Some(false),
            },
            None,
        ))
        .unwrap();
        c.insert(node(
            "row",
            Kind::Array {
                element: "u32".into(),
                count: Some(Address(3)),
            },
            None,
        ))
        .unwrap();
        c.insert(node(
            "matrix",
            Kind::Array {
                element: "row".into(),
                count: Some(Address(4)),
            },
            None,
        ))
        .unwrap();
        assert_eq!(
            c.layout("matrix").unwrap(),
            Some(Layout {
                size: Address(48),
                alignment: Some(Address(4))
            })
        );
        let mut imported = node(
            "padded24",
            Kind::Integer {
                bits: 24,
                signed: Some(false),
            },
            Some(4),
        );
        imported.origin.authority = Authority::Imported;
        c.insert(imported).unwrap();
        assert_eq!(
            c.layout("padded24").unwrap(),
            Some(Layout {
                size: Address(4),
                alignment: None
            })
        );
        let mut packed = node(
            "packed",
            Kind::Aggregate {
                union: false,
                members: vec![member("u32", 1)],
                declaration_only: false,
            },
            Some(5),
        );
        packed.origin.authority = Authority::Imported;
        packed.alignment = Some(Address(1));
        c.insert(packed).unwrap();
        c.verify().unwrap();
        c.insert(node("too_small", Kind::Float { bits: 64 }, Some(1)))
            .unwrap();
        assert_eq!(c.layout("too_small").unwrap_err().code, "layout_conflict");
        c.types.remove("too_small");
        c.insert(node("void", Kind::Void, None)).unwrap();
        c.insert(node(
            "void_alias",
            Kind::Alias {
                target: "void".into(),
            },
            Some(0),
        ))
        .unwrap();
        assert_eq!(c.layout("void_alias").unwrap(), None);
        c.insert(node(
            "huge",
            Kind::Array {
                element: "u32".into(),
                count: Some(Address(u64::MAX)),
            },
            None,
        ))
        .unwrap();
        assert_eq!(c.layout("huge").unwrap_err().code, "layout_overflow");
        assert_eq!(align_up(u64::MAX, 8).unwrap_err().code, "layout_overflow");
    }
    #[test]
    fn shared_aggregate_dags_do_not_expand_every_reference_path() {
        let mut c = catalog();
        c.insert(node(
            "base",
            Kind::Integer {
                bits: 8,
                signed: Some(false),
            },
            None,
        ))
        .unwrap();
        let mut previous = "base".to_owned();
        for n in 0..100 {
            let id = format!("union{n}");
            c.insert(node(
                &id,
                Kind::Aggregate {
                    union: true,
                    members: vec![member(&previous, 0), member(&previous, 0)],
                    declaration_only: false,
                },
                Some(1),
            ))
            .unwrap();
            previous = id;
        }
        c.verify().unwrap();
    }
}
