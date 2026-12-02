//! Native C declaration lowering. This module never invokes a preprocessor.
use super::*;
use lang_c::{
    ast as a,
    driver::{self, Config, Flavor},
    span::Node,
};
use sha2::{Digest, Sha256};
const PRELUDE:&str="typedef signed char int8_t;typedef unsigned char uint8_t;typedef short int16_t;typedef unsigned short uint16_t;typedef int int32_t;typedef unsigned int uint32_t;typedef long int64_t;typedef unsigned long uint64_t;typedef unsigned long size_t;typedef long intptr_t;typedef unsigned long uintptr_t;";
fn unsupported(message: impl Into<String>) -> Error {
    Error::new("c_type_unsupported", message)
}
#[derive(Clone, Copy)]
struct Integer {
    raw: u64,
    bits: u16,
    unsigned: bool,
}
impl Integer {
    fn mask(bits: u16) -> u64 {
        if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        }
    }
    fn value(self) -> i128 {
        if self.unsigned {
            self.raw as i128
        } else {
            let sign = 1u64 << (self.bits - 1);
            if self.raw & sign != 0 {
                self.raw as i128 - (1i128 << self.bits)
            } else {
                self.raw as i128
            }
        }
    }
    fn cast(self, bits: u16, unsigned: bool) -> Self {
        Self {
            raw: (self.value() as u64) & Self::mask(bits),
            bits,
            unsigned,
        }
    }
    fn promoted(self) -> Self {
        if self.bits < 32 {
            self.cast(32, false)
        } else {
            self
        }
    }
    fn signed(value: i128, bits: u16) -> Result<Self> {
        if value < -(1i128 << (bits - 1)) || value >= (1i128 << (bits - 1)) {
            return Err(Error::new(
                "c_constant_overflow",
                "signed constant operation overflows",
            ));
        }
        Ok(Self {
            raw: value as u64 & Self::mask(bits),
            bits,
            unsigned: false,
        })
    }
    fn int(value: bool) -> Self {
        Self {
            raw: u64::from(value),
            bits: 32,
            unsigned: false,
        }
    }
}
struct Lowerer {
    prelude_len: usize,
    catalog: Catalog,
    typedefs: BTreeMap<String, TypeId>,
    tags: BTreeMap<String, TypeId>,
    constants: BTreeMap<String, Integer>,
    serial: usize,
}
/// Parse up to64KiB of already-preprocessed C11 declarations in the explicit LP64 target.
pub fn parse(source: &str, target: DataLayout) -> Result<Catalog> {
    target.verify()?;
    crate::abi::Profile::for_layout(&target)?;
    bounded_source(source)?;
    let prelude = if target.long_bytes == 4 {
        PRELUDE
            .replace("typedef long ", "typedef long long ")
            .replace("typedef unsigned long ", "typedef unsigned long long ")
    } else {
        PRELUDE.to_string()
    };
    let text = format!("{prelude}\n{source}");
    let config = Config {
        cpp_command: String::new(),
        cpp_options: vec![],
        flavor: Flavor::StdC11,
    };
    let ast = driver::parse_preprocessed(&config, text).map_err(|e| {
        Error::new(
            "c_type_syntax",
            format!(
                "C declaration syntax at byte {}: {}",
                e.offset.saturating_sub(prelude.len() + 1),
                e
            ),
        )
    })?;
    let mut namespace = format!("c:{:x}", Sha256::digest(source.as_bytes()));
    if target != DataLayout::sysv_x86_64() {
        namespace.push(':');
        namespace.push_str(&target.profile);
    }
    let mut this = Lowerer {
        prelude_len: prelude.len(),
        catalog: Catalog::new(namespace, target),
        typedefs: BTreeMap::new(),
        tags: BTreeMap::new(),
        constants: BTreeMap::new(),
        serial: 0,
    };
    for external in ast.unit.0 {
        match external.node {
            a::ExternalDeclaration::Declaration(d) => this.declaration(&d.node, d.span.start)?,
            a::ExternalDeclaration::StaticAssert(assert) => this.static_assert(&assert.node)?,
            a::ExternalDeclaration::FunctionDefinition(_) => {
                return Err(unsupported("provide declarations, not function bodies"))
            }
        }
    }
    this.catalog
        .declarations
        .retain(|d| d.origin.authority != Authority::Builtin);
    this.catalog.verify()?;
    Ok(this.catalog)
}
fn bounded_source(source: &str) -> Result<()> {
    if source.len() > 65536 || source.contains('\0') {
        return Err(Error::new(
            "c_type_limit",
            "declaration text must be at most64KiB and contain no NUL",
        ));
    }
    let bytes = source.as_bytes();
    let (mut i, mut depth, mut operators, mut questions) = (0usize, 0usize, 0usize, 0usize);
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if matches!(&bytes[start..i], b"sizeof" | b"_Alignof" | b"_Atomic") {
                operators += 1;
            }
            if operators > 128 {
                return Err(Error::new(
                    "c_type_depth",
                    "expression/declarator complexity exceeds128",
                ));
            }
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = i.saturating_add(2);
                        continue;
                    }
                    if bytes[i] == quote {
                        break;
                    }
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                    i += 1;
                }
                i += 1;
            }
            b'(' | b'[' => {
                depth += 1;
                operators += 1;
            }
            b'{' => {
                depth += 1;
                operators = 0;
                questions = 0;
            }
            b')' | b']' => depth = depth.saturating_sub(1),
            b'}' => {
                depth = depth.saturating_sub(1);
                operators = 0;
                questions = 0;
            }
            b';' => {
                operators = 0;
                questions = 0;
            }
            b',' => operators = 0,
            b'?' => {
                operators += 1;
                questions += 1;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'~' | b'!' | b'&' | b'|' | b'^' | b'<' | b'>'
            | b'=' | b':' => operators += 1,
            b'#' => {
                let end = bytes[i..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(bytes.len(), |n| i + n);
                let directive = source[i + 1..end].trim_start();
                let number = directive
                    .strip_prefix("line")
                    .unwrap_or(directive)
                    .trim_start();
                if !number.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    return Err(Error::new("c_preprocessing_required","preprocess declarations explicitly; includes/macros are never followed or executed"));
                }
                i = end;
            }
            _ => (),
        }
        if depth > 128 || operators > 128 || questions > 128 {
            return Err(Error::new(
                "c_type_depth",
                "declaration/expression complexity exceeds128",
            ));
        }
        i += 1;
    }
    Ok(())
}
impl Lowerer {
    fn origin(&self, offset: usize) -> Origin {
        if offset < self.prelude_len {
            Origin::builtin()
        } else {
            let mut o = Origin::analyst("parsed C11 declaration");
            o.offset = Some(Address(offset.saturating_sub(self.prelude_len + 1) as u64));
            o
        }
    }
    fn new_type(
        &mut self,
        name: Option<String>,
        kind: Kind,
        size: Option<u64>,
        alignment: Option<u64>,
        offset: usize,
    ) -> Result<TypeId> {
        let id = format!("{}:t{}", self.catalog.namespace, self.serial);
        self.serial += 1;
        self.catalog.insert(Type {
            id: id.clone(),
            name,
            kind,
            byte_size: size.map(Address),
            alignment: alignment.map(Address),
            origin: self.origin(offset),
        })?;
        Ok(id)
    }
    fn primitive(
        &mut self,
        name: &str,
        kind: Kind,
        size: Option<u64>,
        align: Option<u64>,
    ) -> Result<TypeId> {
        let id = format!("{}:builtin:{name}", self.catalog.namespace);
        if !self.catalog.types.contains_key(&id) {
            self.catalog.insert(Type {
                id: id.clone(),
                name: Some(name.into()),
                kind,
                byte_size: size.map(Address),
                alignment: align.map(Address),
                origin: Origin::builtin(),
            })?;
        }
        Ok(id)
    }
    fn integer(&mut self, bits: u16, signed: Option<bool>) -> Result<TypeId> {
        let name = format!(
            "{}{}",
            match signed {
                Some(true) => "i",
                Some(false) => "u",
                None => "char",
            },
            bits
        );
        let bytes = u64::from(bits).div_ceil(8);
        self.primitive(
            &name,
            Kind::Integer { bits, signed },
            Some(bytes),
            Some(bytes.min(16)),
        )
    }
    fn qualified(
        &mut self,
        target: TypeId,
        qualifiers: Vec<Qualifier>,
        offset: usize,
    ) -> Result<TypeId> {
        if qualifiers.is_empty() {
            return Ok(target);
        }
        if qualifiers.contains(&Qualifier::Atomic) {
            return Err(unsupported(
                "atomic declaration layout requires its own target contract",
            ));
        }
        if qualifiers.contains(&Qualifier::Restrict)
            && !matches!(self.catalog.resolve(&target)?.kind, Kind::Pointer { .. })
        {
            return Err(Error::new(
                "c_type_constraint",
                "restrict qualifies a pointer type",
            ));
        }
        self.new_type(
            None,
            Kind::Qualified { target, qualifiers },
            None,
            None,
            offset,
        )
    }
    fn qualifiers(values: impl Iterator<Item = a::TypeQualifier>) -> Result<Vec<Qualifier>> {
        values
            .map(|q| match q {
                a::TypeQualifier::Const => Ok(Qualifier::Const),
                a::TypeQualifier::Volatile => Ok(Qualifier::Volatile),
                a::TypeQualifier::Restrict => Ok(Qualifier::Restrict),
                a::TypeQualifier::Atomic => Ok(Qualifier::Atomic),
                _ => Err(unsupported(
                    "C extension qualifier is not part of this layout profile",
                )),
            })
            .collect()
    }
    fn specs(&mut self, values: &[Node<a::DeclarationSpecifier>]) -> Result<TypeId> {
        let mut types = vec![];
        let mut qualifiers = vec![];
        for spec in values {
            match &spec.node {
                a::DeclarationSpecifier::TypeSpecifier(t) => types.push(t.clone()),
                a::DeclarationSpecifier::TypeQualifier(q) => qualifiers.push(q.node.clone()),
                a::DeclarationSpecifier::StorageClass(_) | a::DeclarationSpecifier::Function(_) => {
                }
                _ => {
                    return Err(unsupported(
                        "alignment/extension declaration specifier is not yet modelled",
                    ))
                }
            }
        }
        let base = self.base(&types)?;
        let quals = Self::qualifiers(qualifiers.into_iter())?;
        self.qualified(base, quals, values.first().map_or(0, |s| s.span.start))
    }
    fn member_specs(&mut self, values: &[Node<a::SpecifierQualifier>]) -> Result<TypeId> {
        let mut types = vec![];
        let mut qualifiers = vec![];
        for spec in values {
            match &spec.node {
                a::SpecifierQualifier::TypeSpecifier(t) => types.push(t.clone()),
                a::SpecifierQualifier::TypeQualifier(q) => qualifiers.push(q.node.clone()),
                _ => return Err(unsupported("field extension specifier")),
            }
        }
        let base = self.base(&types)?;
        let quals = Self::qualifiers(qualifiers.into_iter())?;
        self.qualified(base, quals, values.first().map_or(0, |s| s.span.start))
    }
    fn base(&mut self, types: &[Node<a::TypeSpecifier>]) -> Result<TypeId> {
        if types.is_empty() {
            return Err(Error::new(
                "c_type_constraint",
                "explicit type specifier required",
            ));
        }
        if types.len() == 1 {
            let t = &types[0];
            match &t.node {
                a::TypeSpecifier::Void => return self.primitive("void", Kind::Void, None, None),
                a::TypeSpecifier::Bool => {
                    return self.primitive("bool", Kind::Boolean, Some(1), Some(1))
                }
                a::TypeSpecifier::Struct(s) => return self.aggregate(&s.node, t.span.start),
                a::TypeSpecifier::Enum(e) => return self.enumeration(&e.node, t.span.start),
                a::TypeSpecifier::TypedefName(n) => {
                    return self.typedefs.get(&n.node.name).cloned().ok_or_else(|| {
                        Error::new("c_type_name", format!("unknown typedef {}", n.node.name))
                    })
                }
                _ => (),
            }
        }
        let (
            mut signed,
            mut unsigned,
            mut short,
            mut long,
            mut int,
            mut char,
            mut float,
            mut double,
        ) = (0, 0, 0, 0, 0, 0, 0, 0);
        for t in types {
            match t.node {
                a::TypeSpecifier::Signed => signed += 1,
                a::TypeSpecifier::Unsigned => unsigned += 1,
                a::TypeSpecifier::Short => short += 1,
                a::TypeSpecifier::Long => long += 1,
                a::TypeSpecifier::Int => int += 1,
                a::TypeSpecifier::Char => char += 1,
                a::TypeSpecifier::Float => float += 1,
                a::TypeSpecifier::Double => double += 1,
                _ => return Err(unsupported("unsupported or mixed C type specifiers")),
            }
        }
        if signed > 1
            || unsigned > 1
            || signed + unsigned > 1
            || short > 1
            || long > 2
            || int > 1
            || char > 1
            || float > 1
            || double > 1
            || short > 0 && long > 0
        {
            return Err(Error::new(
                "c_type_constraint",
                "invalid scalar type specifier combination",
            ));
        }
        if float + double > 0 {
            if signed + unsigned + short + int + char > 0
                || float + double > 1
                || float > 0 && long > 0
                || double > 0 && long > 1
            {
                return Err(Error::new(
                    "c_type_constraint",
                    "invalid floating type specifiers",
                ));
            }
            let (bits, bytes) = if float > 0 {
                (32, 4)
            } else if long > 0 {
                let bytes = self.catalog.target.long_double_bytes as u64;
                let bits = if self.catalog.target.profile.starts_with("x86_64") && bytes == 16 {
                    80
                } else {
                    bytes as u16 * 8
                };
                (bits, bytes)
            } else {
                (64, 8)
            };
            return self.primitive(
                &format!("f{bits}"),
                Kind::Float { bits },
                Some(bytes),
                Some(bytes),
            );
        }
        if char > 0 {
            if int + short + long > 0 {
                return Err(Error::new("c_type_constraint", "invalid char specifiers"));
            }
            return self.integer(
                8,
                if signed > 0 {
                    Some(true)
                } else if unsigned > 0 {
                    Some(false)
                } else {
                    None
                },
            );
        }
        self.integer(
            if short > 0 {
                16
            } else if long > 1 {
                64
            } else if long == 1 {
                self.catalog.target.long_bytes as u16 * 8
            } else {
                self.catalog.target.int_bytes as u16 * 8
            },
            Some(unsigned == 0),
        )
    }
    fn declaration(&mut self, declaration: &a::Declaration, offset: usize) -> Result<()> {
        let base = self.specs(&declaration.specifiers)?;
        let is_typedef = declaration.specifiers.iter().any(|s| {
            matches!(
                s.node,
                a::DeclarationSpecifier::StorageClass(Node {
                    node: a::StorageClassSpecifier::Typedef,
                    ..
                })
            )
        });
        for item in &declaration.declarators {
            if item.node.initializer.is_some() {
                return Err(unsupported("object initializers are not type declarations"));
            }
            let (name, mut ty) =
                self.declarator(&item.node.declarator.node, base.clone(), item.span.start, 0)?;
            let name = name.ok_or_else(|| {
                Error::new("c_type_constraint", "declaration requires an identifier")
            })?;
            if is_typedef {
                if let Some(old) = self.typedefs.get(&name) {
                    if !self.same_type(old, &ty, &mut BTreeSet::new(), 0)? {
                        return Err(Error::new(
                            "c_type_redefinition",
                            format!("conflicting typedef {name}"),
                        ));
                    }
                    ty = old.clone();
                } else {
                    ty = self.new_type(
                        Some(name.clone()),
                        Kind::Alias { target: ty },
                        None,
                        None,
                        offset,
                    )?;
                }
                self.typedefs.insert(name.clone(), ty.clone());
            }
            self.catalog.declarations.push(Declaration {
                name,
                ty,
                typedef: is_typedef,
                origin: self.origin(offset),
            });
        }
        Ok(())
    }
    fn same_type(
        &self,
        left: &str,
        right: &str,
        seen: &mut BTreeSet<(String, String)>,
        depth: usize,
    ) -> Result<bool> {
        if left == right {
            return Ok(true);
        }
        if depth > 128 {
            return Err(Error::new(
                "c_type_depth",
                "type compatibility depth exceeds128",
            ));
        }
        if !seen.insert((left.into(), right.into())) {
            return Ok(true);
        }
        let l = &self.catalog.get(left)?.kind;
        let r = &self.catalog.get(right)?.kind;
        Ok(match (l, r) {
            (Kind::Alias { target }, _) => self.same_type(target, right, seen, depth + 1)?,
            (_, Kind::Alias { target }) => self.same_type(left, target, seen, depth + 1)?,
            (Kind::Void, Kind::Void) | (Kind::Boolean, Kind::Boolean) => true,
            (Kind::Integer { bits: a, signed: b }, Kind::Integer { bits: c, signed: d }) => {
                a == c && b == d
            }
            (Kind::Float { bits: a }, Kind::Float { bits: b }) => a == b,
            (Kind::Pointer { target: a }, Kind::Pointer { target: b }) => {
                self.same_type(a, b, seen, depth + 1)?
            }
            (
                Kind::Qualified {
                    target: a,
                    qualifiers: q,
                },
                Kind::Qualified {
                    target: b,
                    qualifiers: r,
                },
            ) => {
                q.iter().all(|v| r.contains(v))
                    && r.iter().all(|v| q.contains(v))
                    && self.same_type(a, b, seen, depth + 1)?
            }
            (
                Kind::Array {
                    element: a,
                    count: x,
                },
                Kind::Array {
                    element: b,
                    count: y,
                },
            ) => x == y && self.same_type(a, b, seen, depth + 1)?,
            (
                Kind::Function {
                    result: a,
                    parameters: x,
                    variadic: v,
                    unspecified_parameters: u,
                },
                Kind::Function {
                    result: b,
                    parameters: y,
                    variadic: w,
                    unspecified_parameters: t,
                },
            ) => {
                let mut equal = v == w
                    && u == t
                    && x.len() == y.len()
                    && self.same_type(a, b, seen, depth + 1)?;
                if equal {
                    for (x, y) in x.iter().zip(y) {
                        equal &= self.same_type(&x.ty, &y.ty, seen, depth + 1)?;
                    }
                }
                equal
            }
            _ => false,
        })
    }
    fn declarator(
        &mut self,
        declarator: &a::Declarator,
        base: TypeId,
        offset: usize,
        depth: usize,
    ) -> Result<(Option<String>, TypeId)> {
        if depth > 128 {
            return Err(Error::new("c_type_depth", "declarator depth exceeds128"));
        }
        if !declarator.extensions.is_empty() {
            return Err(unsupported(
                "declarator attributes are not silently ignored",
            ));
        }
        let prefix = declarator
            .derived
            .iter()
            .take_while(|p| matches!(p.node, a::DerivedDeclarator::Pointer(_)))
            .count();
        let mut ty = base;
        for pointer in &declarator.derived[..prefix] {
            if let a::DerivedDeclarator::Pointer(quals) = &pointer.node {
                let mut values = vec![];
                for q in quals {
                    match &q.node {
                        a::PointerQualifier::TypeQualifier(q) => values.push(q.node.clone()),
                        _ => return Err(unsupported("pointer extension")),
                    }
                }
                ty = self.new_type(None, Kind::Pointer { target: ty }, None, None, offset)?;
                ty = self.qualified(ty, Self::qualifiers(values.into_iter())?, offset)?;
            }
        }
        for suffix in declarator.derived[prefix..].iter().rev() {
            ty = match &suffix.node {
                a::DerivedDeclarator::Array(array) => {
                    if !array.node.qualifiers.is_empty() {
                        return Err(unsupported(
                            "array parameter qualifiers require an adjusted parameter model",
                        ));
                    }
                    if matches!(
                        self.catalog.resolve(&ty)?.kind,
                        Kind::Void | Kind::Function { .. }
                    ) {
                        return Err(Error::new(
                            "c_type_constraint",
                            "array element is not an object type",
                        ));
                    }
                    if self.catalog.layout(&ty)?.is_none()
                        || self.contains_flexible(&ty, &mut BTreeSet::new(), 0)?
                    {
                        return Err(Error::new("c_type_constraint","array element must be a complete object without a flexible array member"));
                    }
                    let count = match &array.node.size {
                        a::ArraySize::Unknown => None,
                        a::ArraySize::VariableUnknown => {
                            return Err(unsupported("variable-length array has no fixed layout"))
                        }
                        a::ArraySize::VariableExpression(e) | a::ArraySize::StaticExpression(e) => {
                            let n = self.constant(&e.node, 0)?.value();
                            if n <= 0 || n > u64::MAX as i128 {
                                return Err(Error::new(
                                    "c_array_bound",
                                    "array bound must be a positive u64 constant",
                                ));
                            }
                            Some(Address(n as u64))
                        }
                    };
                    self.new_type(None, Kind::Array { element: ty, count }, None, None, offset)?
                }
                a::DerivedDeclarator::Function(function) => {
                    self.function(ty, &function.node, offset)?
                }
                a::DerivedDeclarator::KRFunction(names) if names.is_empty() => self.new_type(
                    None,
                    Kind::Function {
                        result: ty,
                        parameters: vec![],
                        variadic: false,
                        unspecified_parameters: true,
                    },
                    None,
                    None,
                    offset,
                )?,
                _ => {
                    return Err(unsupported(
                        "old-style/block/unsupported derived declarator",
                    ))
                }
            };
        }
        match &declarator.kind.node {
            a::DeclaratorKind::Identifier(name) => Ok((Some(name.node.name.clone()), ty)),
            a::DeclaratorKind::Abstract => Ok((None, ty)),
            a::DeclaratorKind::Declarator(inner) => {
                self.declarator(&inner.node, ty, offset, depth + 1)
            }
        }
    }
    fn function(
        &mut self,
        result: TypeId,
        function: &a::FunctionDeclarator,
        offset: usize,
    ) -> Result<TypeId> {
        if matches!(
            self.catalog.resolve(&result)?.kind,
            Kind::Array { .. } | Kind::Function { .. }
        ) {
            return Err(Error::new(
                "c_type_constraint",
                "C function cannot return an array or function",
            ));
        }
        if function.parameters.len() > 256 {
            return Err(Error::new("c_type_limit", "at most256 parameters"));
        }
        let mut parameters = vec![];
        for parameter in &function.parameters {
            if !parameter.node.extensions.is_empty() {
                return Err(unsupported("parameter extension"));
            }
            let base = self.specs(&parameter.node.specifiers)?;
            let (name, mut ty) = match &parameter.node.declarator {
                Some(d) => self.declarator(&d.node, base, d.span.start, 0)?,
                None => (None, base),
            };
            let kind = self.catalog.resolve(&ty)?.kind.clone();
            match kind {
                Kind::Void if function.parameters.len() == 1 && name.is_none() => continue,
                Kind::Void => {
                    return Err(Error::new(
                        "c_type_constraint",
                        "void is only allowed as the complete parameter list",
                    ))
                }
                Kind::Array { element, .. } => {
                    ty =
                        self.new_type(None, Kind::Pointer { target: element }, None, None, offset)?
                }
                Kind::Function { .. } => {
                    ty = self.new_type(None, Kind::Pointer { target: ty }, None, None, offset)?
                }
                _ => (),
            };
            parameters.push(Parameter { name, ty });
        }
        if parameters.is_empty() && function.ellipsis == a::Ellipsis::Some {
            return Err(Error::new(
                "c_type_constraint",
                "variadic C function requires a fixed parameter",
            ));
        }
        self.new_type(
            None,
            Kind::Function {
                result,
                parameters,
                variadic: function.ellipsis == a::Ellipsis::Some,
                unspecified_parameters: false,
            },
            None,
            None,
            offset,
        )
    }
    fn aggregate(&mut self, aggregate: &a::StructType, offset: usize) -> Result<TypeId> {
        let union = aggregate.kind.node == a::StructKind::Union;
        let tag = aggregate
            .identifier
            .as_ref()
            .map(|n| format!("{} {}", if union { "union" } else { "struct" }, n.node.name));
        let tag_key = aggregate.identifier.as_ref().map(|n| n.node.name.clone());
        let id = match tag_key.as_ref().and_then(|name| self.tags.get(name)) {
            Some(id) => {
                if self.catalog.get(id)?.name != tag {
                    return Err(Error::new(
                        "c_type_redefinition",
                        "tag reused for another type kind",
                    ));
                }
                id.clone()
            }
            None => {
                let id = self.new_type(
                    tag.clone(),
                    Kind::Aggregate {
                        union,
                        members: vec![],
                        declaration_only: true,
                    },
                    None,
                    None,
                    offset,
                )?;
                if let Some(key) = tag_key {
                    self.tags.insert(key, id.clone());
                }
                id
            }
        };
        let Some(declarations) = &aggregate.declarations else {
            return Ok(id);
        };
        if !matches!(
            self.catalog.types[&id].kind,
            Kind::Aggregate {
                declaration_only: true,
                ..
            }
        ) {
            return Err(Error::new(
                "c_type_redefinition",
                "aggregate already defined",
            ));
        }
        let mut fields = vec![];
        for declaration in declarations {
            match &declaration.node {
                a::StructDeclaration::StaticAssert(assert) => self.static_assert(&assert.node)?,
                a::StructDeclaration::Field(field) => {
                    let base = self.member_specs(&field.node.specifiers)?;
                    if field.node.declarators.is_empty() {
                        if field.node.specifiers.iter().any(|s|matches!(&s.node,a::SpecifierQualifier::TypeSpecifier(t) if matches!(&t.node,a::TypeSpecifier::Struct(s) if s.node.identifier.is_none()))) {
                            fields.push((None, base, None));
                            continue;
                        } else {
                            return Err(Error::new(
                                "c_type_constraint",
                                "field requires a declarator",
                            ));
                        }
                    }
                    for d in &field.node.declarators {
                        let (name, ty) = match &d.node.declarator {
                            Some(d) => self.declarator(&d.node, base.clone(), d.span.start, 0)?,
                            None => (None, base.clone()),
                        };
                        let bits = d
                            .node
                            .bit_width
                            .as_ref()
                            .map(|e| {
                                self.constant(&e.node, 0).and_then(|n| {
                                    u16::try_from(n.value()).map_err(|_| {
                                        Error::new("c_bitfield_width", "bit width is not u16")
                                    })
                                })
                            })
                            .transpose()?;
                        fields.push((name, ty, bits));
                    }
                }
            }
        }
        if fields.len() > 4096 {
            return Err(Error::new("c_type_limit", "at most4096 fields"));
        }
        let mut named_count = 0usize;
        for (name, ty, bits) in &fields {
            if name.is_some() {
                named_count += 1;
            } else if bits.is_none() {
                named_count += self.named_members(ty, &mut BTreeSet::new(), 0)?;
            }
        }
        if named_count == 0 {
            return Err(Error::new(
                "c_type_constraint",
                "C11 aggregate requires a named member, directly or through an anonymous aggregate",
            ));
        }
        let (mut cursor_bits, mut size_bytes, mut alignment) = (0u64, 0u64, 1u64);
        let mut members = vec![];
        let field_count = fields.len();
        for (index, (name, ty, bits)) in fields.into_iter().enumerate() {
            let resolved = self.catalog.resolve(&ty)?.kind.clone();
            if bits.is_none()
                && !union
                && matches!(resolved, Kind::Aggregate { .. })
                && self.contains_flexible(&ty, &mut BTreeSet::new(), 0)?
            {
                return Err(Error::new(
                    "c_type_constraint",
                    "a flexible-array aggregate cannot be a structure member",
                ));
            }
            if let Some(bits) = bits {
                let width = match resolved {
                    Kind::Integer { bits, .. } => bits,
                    Kind::Boolean => 1,
                    _ => {
                        return Err(Error::new(
                            "c_bitfield_type",
                            "bit field requires an integer or bool",
                        ))
                    }
                };
                if bits > width || bits == 0 && name.is_some() {
                    return Err(Error::new(
                        "c_bitfield_width",
                        "invalid named/oversized bit field",
                    ));
                }
                let layout = self.catalog.layout(&ty)?.ok_or_else(|| {
                    Error::new("c_type_incomplete", "bit field type is incomplete")
                })?;
                let align = layout
                    .alignment
                    .ok_or_else(|| unsupported("unknown bit field alignment"))?
                    .0;
                if bits == 0 {
                    if !union {
                        cursor_bits = align_up(cursor_bits.div_ceil(8), align)?
                            .checked_mul(8)
                            .ok_or_else(|| {
                                Error::new("layout_overflow", "bit field barrier overflow")
                            })?;
                        size_bytes = size_bytes.max(cursor_bits.div_ceil(8));
                    }
                    continue;
                }
                if name.is_some() {
                    alignment = alignment.max(align);
                }
                let unit_bits = layout
                    .size
                    .0
                    .checked_mul(8)
                    .ok_or_else(|| Error::new("layout_overflow", "bit field unit overflow"))?;
                let mut at = if union { 0 } else { cursor_bits };
                if at % unit_bits + u64::from(bits) > unit_bits {
                    at = align_up(at.div_ceil(8), align)?
                        .checked_mul(8)
                        .ok_or_else(|| {
                            Error::new("layout_overflow", "bit field offset overflow")
                        })?;
                }
                let end = at
                    .checked_add(u64::from(bits))
                    .ok_or_else(|| Error::new("layout_overflow", "bit field end overflow"))?;
                size_bytes = size_bytes.max(end.div_ceil(8));
                if !union {
                    cursor_bits = end;
                }
                members.push(Member {
                    name,
                    ty,
                    byte_offset: Some(Address(at / 8)),
                    data_bit_offset: Some(Address(at)),
                    bit_size: Some(bits),
                });
                continue;
            }
            let layout = match self.catalog.layout(&ty)? {
                Some(layout) => layout,
                None => match resolved {
                    Kind::Array {
                        element,
                        count: None,
                    } if !union && index + 1 == field_count && named_count > 1 => {
                        let element = self.catalog.layout(&element)?.ok_or_else(|| {
                            Error::new("c_type_incomplete", "flexible array element incomplete")
                        })?;
                        Layout {
                            size: Address(0),
                            alignment: element.alignment,
                        }
                    }
                    _ => {
                        return Err(Error::new(
                            "c_type_incomplete",
                            "field has no complete object layout",
                        ))
                    }
                },
            };
            let align = layout
                .alignment
                .ok_or_else(|| unsupported("field alignment unknown"))?
                .0;
            alignment = alignment.max(align);
            let at = if union {
                0
            } else {
                align_up(cursor_bits.div_ceil(8), align)?
            };
            let end = at
                .checked_add(layout.size.0)
                .ok_or_else(|| Error::new("layout_overflow", "field extent overflow"))?;
            size_bytes = size_bytes.max(end);
            if !union {
                cursor_bits = end
                    .checked_mul(8)
                    .ok_or_else(|| Error::new("layout_overflow", "field bit extent overflow"))?;
            }
            members.push(Member {
                name,
                ty,
                byte_offset: Some(Address(at)),
                data_bit_offset: None,
                bit_size: None,
            });
        }
        let size = align_up(size_bytes, alignment)?;
        let node = self.catalog.types.get_mut(&id).unwrap();
        node.kind = Kind::Aggregate {
            union,
            members,
            declaration_only: false,
        };
        node.byte_size = Some(Address(size));
        node.alignment = Some(Address(alignment));
        Ok(id)
    }
    fn named_members(&self, id: &str, seen: &mut BTreeSet<String>, depth: usize) -> Result<usize> {
        if depth > 128 {
            return Err(Error::new(
                "c_type_depth",
                "anonymous member nesting exceeds128",
            ));
        }
        if !seen.insert(id.into()) {
            return Ok(0);
        }
        let mut count = 0;
        if let Kind::Aggregate { members, .. } = &self.catalog.resolve(id)?.kind {
            for member in members {
                if member.name.is_some() {
                    count += 1;
                } else if member.bit_size.is_none() {
                    count += self.named_members(&member.ty, seen, depth + 1)?;
                }
            }
        }
        Ok(count)
    }
    fn contains_flexible(
        &self,
        id: &str,
        seen: &mut BTreeSet<String>,
        depth: usize,
    ) -> Result<bool> {
        if depth > 128 {
            return Err(Error::new("c_type_depth", "aggregate nesting exceeds128"));
        }
        if !seen.insert(id.into()) {
            return Ok(false);
        }
        match &self.catalog.resolve(id)?.kind {
            Kind::Array { count: None, .. } => Ok(true),
            Kind::Array { element, .. } => self.contains_flexible(element, seen, depth + 1),
            Kind::Aggregate { members, .. } => {
                for member in members {
                    if self.contains_flexible(&member.ty, seen, depth + 1)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }
    fn enumeration(&mut self, enumeration: &a::EnumType, offset: usize) -> Result<TypeId> {
        let tag = enumeration
            .identifier
            .as_ref()
            .map(|n| format!("enum {}", n.node.name));
        let tag_key = enumeration.identifier.as_ref().map(|n| n.node.name.clone());
        if enumeration.enumerators.is_empty() {
            let id = tag_key
                .and_then(|n| self.tags.get(&n).cloned())
                .ok_or_else(|| unsupported("undefined enum tag"))?;
            if !matches!(self.catalog.get(&id)?.kind, Kind::Enumeration { .. }) {
                return Err(Error::new("c_type_redefinition", "tag is not an enum"));
            }
            return Ok(id);
        }
        let underlying = self.integer(32, Some(true))?;
        let mut values = vec![];
        let mut next = 0i128;
        for e in &enumeration.enumerators {
            if !e.node.extensions.is_empty() {
                return Err(unsupported("enumerator extension"));
            }
            let value = match &e.node.expression {
                Some(e) => self.constant(&e.node, 0)?.value(),
                None => next,
            };
            let integer = Integer::signed(value, 32)?;
            let name = e.node.identifier.node.name.clone();
            if self.constants.insert(name.clone(), integer).is_some() {
                return Err(Error::new(
                    "c_type_redefinition",
                    "enumerator name already defined",
                ));
            }
            values.push(Enumerator {
                name,
                value: value.to_string(),
            });
            next = value
                .checked_add(1)
                .ok_or_else(|| Error::new("c_constant_overflow", "enum successor overflow"))?;
        }
        let id = self.new_type(
            tag.clone(),
            Kind::Enumeration {
                underlying: Some(underlying),
                values,
            },
            Some(4),
            Some(4),
            offset,
        )?;
        if let Some(key) = tag_key {
            if self.tags.insert(key, id.clone()).is_some() {
                return Err(Error::new(
                    "c_type_redefinition",
                    "enum tag already defined",
                ));
            }
        }
        Ok(id)
    }
    fn static_assert(&mut self, assert: &a::StaticAssert) -> Result<()> {
        if self.constant(&assert.expression.node, 0)?.raw == 0 {
            return Err(Error::new(
                "c_static_assert",
                "declaration static assertion failed",
            ));
        }
        Ok(())
    }
    fn type_name(&mut self, name: &a::TypeName) -> Result<TypeId> {
        let base = self.member_specs(&name.specifiers)?;
        match &name.declarator {
            Some(d) => self
                .declarator(&d.node, base, d.span.start, 0)
                .map(|(_, ty)| ty),
            None => Ok(base),
        }
    }
    fn constant(&mut self, expression: &a::Expression, depth: usize) -> Result<Integer> {
        if depth > 128 {
            return Err(Error::new(
                "c_type_depth",
                "constant expression depth exceeds128",
            ));
        }
        match expression {
            a::Expression::Identifier(id) => self
                .constants
                .get(&id.node.name)
                .copied()
                .ok_or_else(|| unsupported("only enum names are integer constants")),
            a::Expression::Constant(c) => {
                let a::Constant::Integer(n) = &c.node else {
                    return Err(unsupported("non-integer constant expression"));
                };
                if n.suffix.imaginary {
                    return Err(unsupported("imaginary constant"));
                }
                let radix = match n.base {
                    a::IntegerBase::Decimal => 10,
                    a::IntegerBase::Octal => 8,
                    a::IntegerBase::Hexadecimal => 16,
                    a::IntegerBase::Binary => 2,
                };
                let number = n
                    .number
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .trim_start_matches("0b")
                    .trim_start_matches("0B");
                let value = u128::from_str_radix(number, radix).map_err(|_| {
                    Error::new("c_constant_range", "integer literal exceeds128 bits")
                })?;
                let widths: &[u16] = if n.suffix.size == a::IntegerSize::Int
                    || n.suffix.size == a::IntegerSize::Long && self.catalog.target.long_bytes == 4
                {
                    &[32, 64]
                } else {
                    &[64]
                };
                for &bits in widths {
                    if !n.suffix.unsigned && value < (1u128 << (bits - 1)) {
                        return Ok(Integer {
                            raw: value as u64,
                            bits,
                            unsigned: false,
                        });
                    }
                    if (n.suffix.unsigned || radix != 10) && value <= (Integer::mask(bits) as u128)
                    {
                        return Ok(Integer {
                            raw: value as u64,
                            bits,
                            unsigned: true,
                        });
                    }
                }
                Err(Error::new(
                    "c_constant_range",
                    "integer literal has no supported C integer type",
                ))
            }
            a::Expression::UnaryOperator(u) => {
                let v = self.constant(&u.node.operand.node, depth + 1)?.promoted();
                match u.node.operator.node {
                    a::UnaryOperator::Plus => Ok(v),
                    a::UnaryOperator::Minus => {
                        if v.unsigned {
                            Ok(Integer {
                                raw: 0u64.wrapping_sub(v.raw) & Integer::mask(v.bits),
                                ..v
                            })
                        } else {
                            Integer::signed(-v.value(), v.bits)
                        }
                    }
                    a::UnaryOperator::Complement => Ok(Integer {
                        raw: !v.raw & Integer::mask(v.bits),
                        ..v
                    }),
                    a::UnaryOperator::Negate => Ok(Integer::int(v.raw == 0)),
                    _ => Err(unsupported(
                        "side effects/pointers are not constant integer expressions",
                    )),
                }
            }
            a::Expression::BinaryOperator(binary) => {
                let left = self.constant(&binary.node.lhs.node, depth + 1)?.promoted();
                let op = &binary.node.operator.node;
                if *op == a::BinaryOperator::LogicalAnd && left.raw == 0 {
                    return Ok(Integer::int(false));
                }
                if *op == a::BinaryOperator::LogicalOr && left.raw != 0 {
                    return Ok(Integer::int(true));
                }
                let right = self.constant(&binary.node.rhs.node, depth + 1)?.promoted();
                self.binary(left, right, op)
            }
            a::Expression::SizeOfTy(size) => {
                let ty = self.type_name(&size.node.0.node)?;
                let size = self
                    .catalog
                    .layout(&ty)?
                    .ok_or_else(|| {
                        Error::new("c_type_incomplete", "sizeof incomplete/non-object type")
                    })?
                    .size
                    .0;
                Ok(Integer {
                    raw: size,
                    bits: 64,
                    unsigned: true,
                })
            }
            a::Expression::AlignOf(align) => {
                let ty = self.type_name(&align.node.0.node)?;
                let align = self
                    .catalog
                    .layout(&ty)?
                    .and_then(|l| l.alignment)
                    .ok_or_else(|| Error::new("c_type_incomplete", "alignment is unknown"))?
                    .0;
                Ok(Integer {
                    raw: align,
                    bits: 64,
                    unsigned: true,
                })
            }
            a::Expression::Cast(cast) => {
                let ty = self.type_name(&cast.node.type_name.node)?;
                let kind = self.catalog.resolve(&ty)?.kind.clone();
                let value = self.constant(&cast.node.expression.node, depth + 1)?;
                match kind {
                    Kind::Integer { bits, signed } if bits <= 64 => {
                        Ok(value.cast(bits, signed == Some(false)))
                    }
                    Kind::Boolean => Ok(Integer {
                        raw: u64::from(value.raw != 0),
                        bits: 8,
                        unsigned: true,
                    }),
                    _ => Err(unsupported("only integer constant casts are supported")),
                }
            }
            _ => Err(unsupported(
                "unsupported constant expression; no expression is executed",
            )),
        }
    }
    fn binary(&self, left: Integer, right: Integer, op: &a::BinaryOperator) -> Result<Integer> {
        use a::BinaryOperator as B;
        if matches!(op, B::LogicalAnd | B::LogicalOr) {
            return Ok(Integer::int(if *op == B::LogicalAnd {
                left.raw != 0 && right.raw != 0
            } else {
                left.raw != 0 || right.raw != 0
            }));
        }
        if matches!(op, B::ShiftLeft | B::ShiftRight) {
            let shift = right.value();
            if shift < 0 || shift >= i128::from(left.bits) {
                return Err(Error::new(
                    "c_constant_shift",
                    "shift count outside promoted width",
                ));
            }
            let shift = shift as u32;
            if *op == B::ShiftRight {
                return if left.unsigned {
                    Ok(Integer {
                        raw: left.raw >> shift,
                        ..left
                    })
                } else {
                    Integer::signed(left.value() >> shift, left.bits)
                };
            }
            return if left.unsigned {
                Ok(Integer {
                    raw: (left.raw << shift) & Integer::mask(left.bits),
                    ..left
                })
            } else if left.value() < 0 {
                Err(Error::new(
                    "c_constant_shift",
                    "left shift of a negative signed constant",
                ))
            } else {
                Integer::signed(left.value() << shift, left.bits)
            };
        }
        let bits = left.bits.max(right.bits);
        let unsigned = if left.bits == right.bits {
            left.unsigned || right.unsigned
        } else if left.bits > right.bits {
            left.unsigned
        } else {
            right.unsigned
        };
        let l = left.cast(bits, unsigned);
        let r = right.cast(bits, unsigned);
        let lv = l.value();
        let rv = r.value();
        let comparison = match op {
            B::Less => Some(lv < rv),
            B::LessOrEqual => Some(lv <= rv),
            B::Greater => Some(lv > rv),
            B::GreaterOrEqual => Some(lv >= rv),
            B::Equals => Some(lv == rv),
            B::NotEquals => Some(lv != rv),
            _ => None,
        };
        if let Some(value) = comparison {
            return Ok(Integer::int(value));
        }
        if matches!(op, B::Divide | B::Modulo) && r.raw == 0 {
            return Err(Error::new("c_constant_divide", "constant division by zero"));
        }
        if !unsigned
            && matches!(op, B::Divide | B::Modulo)
            && lv == -(1i128 << (bits - 1))
            && rv == -1
        {
            return Err(Error::new(
                "c_constant_overflow",
                "signed quotient is not representable",
            ));
        }
        if unsigned {
            let raw = match op {
                B::Plus => l.raw.wrapping_add(r.raw),
                B::Minus => l.raw.wrapping_sub(r.raw),
                B::Multiply => l.raw.wrapping_mul(r.raw),
                B::Divide => l.raw / r.raw,
                B::Modulo => l.raw % r.raw,
                B::BitwiseAnd => l.raw & r.raw,
                B::BitwiseOr => l.raw | r.raw,
                B::BitwiseXor => l.raw ^ r.raw,
                _ => return Err(unsupported("non-constant binary operator")),
            };
            Ok(Integer {
                raw: raw & Integer::mask(bits),
                bits,
                unsigned: true,
            })
        } else {
            let value = match op {
                B::Plus => lv + rv,
                B::Minus => lv - rv,
                B::Multiply => lv * rv,
                B::Divide => lv / rv,
                B::Modulo => lv % rv,
                B::BitwiseAnd => (l.raw & r.raw) as i64 as i128,
                B::BitwiseOr => (l.raw | r.raw) as i64 as i128,
                B::BitwiseXor => (l.raw ^ r.raw) as i64 as i128,
                _ => return Err(unsupported("non-constant binary operator")),
            };
            if matches!(op, B::BitwiseAnd | B::BitwiseOr | B::BitwiseXor) {
                Ok(Integer {
                    raw: value as u64 & Integer::mask(bits),
                    bits,
                    unsigned: false,
                })
            } else {
                Integer::signed(value, bits)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parsed(source: &str) -> Catalog {
        parse(source, DataLayout::sysv_x86_64()).unwrap()
    }
    fn declared<'a>(c: &'a Catalog, name: &str) -> &'a Type {
        let id = &c.declarations.iter().find(|d| d.name == name).unwrap().ty;
        c.resolve(id).unwrap()
    }
    #[test]
    fn nested_declarators_keep_c_binding_and_parameter_adjustments() {
        let c=parsed("int *f(int value); int (*callback)(int); int matrix[2][3]; int *pointers[4]; int (*array_pointer)[4]; int (*callbacks[4])(int); int adjusted(int rows[2][3], int cb(int));");
        let Kind::Function { result, .. } = &declared(&c, "f").kind else {
            panic!()
        };
        assert!(matches!(
            c.resolve(result).unwrap().kind,
            Kind::Pointer { .. }
        ));
        let Kind::Pointer { target } = &declared(&c, "callback").kind else {
            panic!()
        };
        assert!(matches!(
            c.resolve(target).unwrap().kind,
            Kind::Function { .. }
        ));
        assert_eq!(
            c.layout(&declared(&c, "matrix").id).unwrap().unwrap().size,
            Address(24)
        );
        assert_eq!(
            c.layout(&declared(&c, "pointers").id)
                .unwrap()
                .unwrap()
                .size,
            Address(32)
        );
        assert_eq!(
            c.layout(&declared(&c, "array_pointer").id)
                .unwrap()
                .unwrap()
                .size,
            Address(8)
        );
        let Kind::Array { element, count } = &declared(&c, "callbacks").kind else {
            panic!()
        };
        assert_eq!(*count, Some(Address(4)));
        assert!(matches!(
            c.resolve(element).unwrap().kind,
            Kind::Pointer { .. }
        ));
        let Kind::Function { parameters, .. } = &declared(&c, "adjusted").kind else {
            panic!()
        };
        assert!(parameters
            .iter()
            .all(|p| matches!(c.resolve(&p.ty).unwrap().kind, Kind::Pointer { .. })));
        let Kind::Pointer { target } = &c.resolve(&parameters[0].ty).unwrap().kind else {
            panic!()
        };
        assert!(matches!(
            c.resolve(target).unwrap().kind,
            Kind::Array {
                count: Some(Address(3)),
                ..
            }
        ));
    }
    #[test]
    fn aggregates_flexible_arrays_bitfields_and_aliases_have_explicit_layouts() {
        let c=parsed("typedef struct Node Node; struct Node { Node *next; uint32_t value; }; typedef uint32_t Word; Word value; struct Header { uint8_t tag; uint32_t length; void *data; }; struct Payload { struct Header header; uint16_t values[3]; char tail[]; }; union Number { uint8_t small; uint64_t wide; }; struct Bits { char c; unsigned a:3; unsigned b:30; char d; }; struct Barrier {char c; unsigned :0; char d;}; struct Unnamed {char c; unsigned :1; char d;}; struct Node root; struct Header header; struct Payload payload; union Number number; struct Bits bits; struct Barrier barrier; struct Unnamed unnamed;");
        for (name, size, align) in [
            ("root", 16, 8),
            ("header", 16, 8),
            ("payload", 24, 8),
            ("number", 8, 8),
            ("bits", 12, 4),
            ("barrier", 5, 1),
            ("unnamed", 3, 1),
        ] {
            assert_eq!(
                c.layout(&declared(&c, name).id).unwrap(),
                Some(Layout {
                    size: Address(size),
                    alignment: Some(Address(align))
                }),
                "{name}"
            );
        }
        let Kind::Aggregate { members, .. } = &declared(&c, "bits").kind else {
            panic!()
        };
        assert_eq!(members[1].data_bit_offset, Some(Address(8)));
        assert_eq!(members[2].data_bit_offset, Some(Address(32)));
        assert_eq!(members[3].byte_offset, Some(Address(8)));
        let value = c.declarations.iter().find(|d| d.name == "value").unwrap();
        assert_eq!(c.get(&value.ty).unwrap().name.as_deref(), Some("Word"));
        assert!(matches!(c.get(&value.ty).unwrap().kind, Kind::Alias { .. }));
    }
    #[test]
    fn constants_obey_integer_types_wrap_and_short_circuit() {
        let c=parsed("enum Count { COUNT=3, MORE=(1U<<5)/4U }; uint32_t words[COUNT+MORE]; unsigned char wrapped[(uint32_t)-1+2U]; unsigned char bytes[sizeof(uint64_t)*2]; _Static_assert(1 || (1/0),\"short circuit\"); _Static_assert(!(0 && (1/0)),\"short circuit\"); _Static_assert(_Alignof(void*)==8,\"pointer\");");
        assert_eq!(
            c.layout(&declared(&c, "words").id).unwrap().unwrap().size,
            Address(44)
        );
        assert_eq!(
            c.layout(&declared(&c, "wrapped").id).unwrap().unwrap().size,
            Address(1)
        );
        assert_eq!(
            c.layout(&declared(&c, "bytes").id).unwrap().unwrap().size,
            Address(16)
        );
        for source in [
            "enum E { X=2147483647+1 };",
            "enum E { X=((int)(-2147483647-1)) % -1 };",
            "enum E { X=1/0 };",
            "int invalid[1<<32];",
        ] {
            assert!(
                parse(source, DataLayout::sysv_x86_64()).is_err(),
                "{source}"
            );
        }
    }
    #[test]
    fn unsupported_or_invalid_declarations_never_run_tools_or_invent_layouts() {
        for source in [
            "#include <anything>",
            "int f(void) {return 1;}",
            "struct Bad {struct Bad self;};",
            "struct S; union S;",
            "typedef int T; typedef unsigned T;",
            "int a[0];",
            "int f(void value);",
            "_Atomic(int) value;",
            "struct Empty {};",
            "struct Unnamed {unsigned :1;};",
            "struct Lone {char tail[];};",
            "struct Flex {int n;char tail[];}; struct Outer {struct Flex field;};",
            "struct Flex {int n;char tail[];}; union U {struct Flex field;}; union U values[2];",
            "struct Flex {int n;char tail[];}; struct Flex values[2];",
        ] {
            assert!(
                parse(source, DataLayout::sysv_x86_64()).is_err(),
                "{source}"
            );
        }
        let deep = format!("int {}value{};", "(".repeat(130), ")".repeat(130));
        assert_eq!(
            parse(&deep, DataLayout::sysv_x86_64()).unwrap_err().code,
            "c_type_depth"
        );
        parsed("typedef int (*Callback)(int); typedef int (*Callback)(int); Callback cb;");
        parsed("struct Flex {struct {int n;}; char tail[];}; struct Flex value;");
        parsed(
            "struct Flex {int n;char tail[];}; union U {struct Flex field;int n;}; union U value;",
        );
        parsed("# 1 \"header.h\"\nint value;");
        let chain = format!("enum E {{ A={}0 }};", "sizeof ".repeat(130));
        assert_eq!(
            parse(&chain, DataLayout::sysv_x86_64()).unwrap_err().code,
            "c_type_depth"
        );

        assert!(parse(
            "typedef int *P; typedef const int *P;",
            DataLayout::sysv_x86_64()
        )
        .is_err());
    }
}
