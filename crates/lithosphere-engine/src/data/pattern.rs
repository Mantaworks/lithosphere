//! Declarative byte layouts. No scripts, external paths or implicit pointer reads.
use super::{check, read, Endian, Range, MAX_RANGE_BYTES};
use crate::{Address, Error, Image, Location, ReadSpan, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_NODES: usize = 8192;
const MAX_DEPTH: usize = 32;
const MAX_READ_WORK: u64 = 3 * MAX_RANGE_BYTES;
fn one() -> u64 {
    1
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged, deny_unknown_fields)]
pub enum Count {
    Fixed(u64),
    Field {
        field: String,
        #[serde(default = "one")]
        scale: u64,
        #[serde(default)]
        add: u64,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Kind {
    Integer {
        bits: u16,
        #[serde(default)]
        signed: bool,
    },
    Float {
        bits: u16,
    },
    Bytes {
        length: Count,
    },
    String {
        length: Count,
        encoding: super::search::Encoding,
        #[serde(default)]
        require_null: bool,
    },
    Array {
        count: Count,
        element: Box<Kind>,
    },
    Struct {
        name: String,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    pub ty: Kind,
    pub offset: Option<u64>,
    pub endian: Option<Endian>,
    #[serde(default = "one")]
    pub alignment: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Structure {
    pub fields: Vec<Field>,
    pub size: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub schema_version: u32,
    pub endian: Endian,
    pub root: String,
    pub types: BTreeMap<String, Structure>,
}
#[derive(Debug, Serialize)]
pub struct ParsedField {
    pub id: usize,
    pub path: String,
    pub name: String,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub range: Range,
    pub type_name: String,
    pub endian: Endian,
    pub value: String,
    pub value_truncated: bool,
    pub raw_bits: Option<String>,
    pub preview_hex: String,
    pub preview_spans: Vec<ReadSpan>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub description_sha256: String,
    pub source_range: Range,
    pub root: usize,
    pub fields: Vec<ParsedField>,
    pub bytes_read: u64,
    pub complete: bool,
    pub interpretation_only: bool,
}
fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .enumerate()
            .all(|(n, b)| b == b'_' || b.is_ascii_alphabetic() || n > 0 && b.is_ascii_digit())
}
fn validate_count(count: &Count) -> Result<()> {
    if let Count::Field { field, .. } = count {
        if field.is_empty()
            || field.len() > 2048
            || !field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']' | b'/'))
        {
            return Err(Error::new(
                "pattern_count",
                "count references require a bounded field path",
            ));
        }
    }
    Ok(())
}
struct Validation<'a> {
    description: &'a Description,
    states: BTreeMap<String, u8>,
    nodes: usize,
}
impl Validation<'_> {
    fn kind(&mut self, kind: &Kind, depth: usize) -> Result<()> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(Error::new(
                "pattern_limit",
                "description exceeds32 levels or8192 type nodes",
            ));
        }
        match kind {
            Kind::Integer { bits, .. } if !matches!(bits, 8 | 16 | 24 | 32 | 48 | 64 | 128) => Err(
                Error::new("pattern_type", "integer width must be8,16,24,32,48,64or128"),
            ),
            Kind::Float { bits } if !matches!(bits, 32 | 64) => {
                Err(Error::new("pattern_type", "float width must be32or64"))
            }
            Kind::Bytes { length } | Kind::String { length, .. } => validate_count(length),
            Kind::Array { count, element } => {
                validate_count(count)?;
                self.kind(element, depth + 1)
            }
            Kind::Struct { name } => self.structure(name, depth + 1),
            _ => Ok(()),
        }
    }
    fn structure(&mut self, name: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::new("pattern_limit", "structure depth exceeds32"));
        }
        match self.states.get(name) {
            Some(1) => {
                return Err(Error::new(
                    "pattern_cycle",
                    "recursive by-value structure definition",
                ))
            }
            Some(2) => return Ok(()),
            _ => (),
        }
        let description = self.description;
        let definition = description
            .types
            .get(name)
            .ok_or_else(|| Error::new("pattern_type", format!("undefined structure {name}")))?;
        if !identifier(name)
            || definition.fields.is_empty()
            || definition.fields.len() > 256
            || definition.size.is_some_and(|n| n > MAX_RANGE_BYTES)
        {
            return Err(Error::new(
                "pattern_limit",
                "structures need a valid name,1..256fields and at most64MiB extent",
            ));
        }
        self.states.insert(name.into(), 1);
        let mut names = BTreeSet::new();
        for field in &definition.fields {
            if !identifier(&field.name) || !names.insert(&field.name) {
                return Err(Error::new(
                    "pattern_field",
                    "field names must be unique bounded identifiers",
                ));
            }
            if !field.alignment.is_power_of_two() || field.alignment > 16 {
                return Err(Error::new(
                    "pattern_alignment",
                    "field alignment must be1,2,4,8or16",
                ));
            }
            self.kind(&field.ty, depth + 1)?;
        }
        self.states.insert(name.into(), 2);
        Ok(())
    }
}
impl Description {
    pub fn validate(&self, cancel: &dyn Fn() -> bool) -> Result<String> {
        check(cancel)?;
        if self.schema_version != 1 {
            return Err(Error::new(
                "pattern_version",
                "structured description schema must be1",
            ));
        }
        if self.types.is_empty() || self.types.len() > 128 {
            return Err(Error::new(
                "pattern_limit",
                "description requires1..128 named structures",
            ));
        }
        let mut validation = Validation {
            description: self,
            states: BTreeMap::new(),
            nodes: 0,
        };
        validation.structure(&self.root, 0)?;
        for name in self.types.keys() {
            check(cancel)?;
            validation.structure(name, 0)?;
        }
        let bytes = serde_json::to_vec(self)
            .map_err(|e| Error::new("pattern_description", e.to_string()))?;
        if bytes.len() > 65536 {
            return Err(Error::new(
                "pattern_limit",
                "serialized description exceeds64KiB",
            ));
        }
        check(cancel)?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}
struct Parser<'a> {
    image: &'a Image,
    description: &'a Description,
    source: &'a Range,
    fields: Vec<ParsedField>,
    integers: BTreeMap<String, u128>,
    bytes_read: u64,
    cancel: &'a dyn Fn() -> bool,
}
impl Parser<'_> {
    fn fits(&self, at: u64, length: u64, limit: u64) -> Result<()> {
        let end = at
            .checked_add(length)
            .ok_or_else(|| Error::new("pattern_range", "field extent overflows"))?;
        if at < self.source.at.address.0 || end > limit || end > self.source.end()?.0 {
            return Err(Error::new(
                "pattern_range",
                "field extends beyond the selected source or enclosing structure",
            ));
        }
        Ok(())
    }
    fn bytes(&mut self, at: u64, length: u64, retain: usize) -> Result<(Vec<u8>, Vec<ReadSpan>)> {
        check(self.cancel)?;
        if self
            .bytes_read
            .checked_add(length)
            .is_none_or(|n| n > MAX_READ_WORK)
        {
            return Err(Error::new(
                "pattern_limit",
                "structured parsing exceeds192MiB read work",
            ));
        }
        let chunk = self.image.limits.max_read_bytes.min(65536) as u64;
        if chunk == 0 && length > 0 {
            return Err(Error::new(
                "read_limit",
                "structured parsing requires a nonzero read budget",
            ));
        }
        let mut bytes = Vec::with_capacity((length as usize).min(retain));
        let mut spans = vec![];
        let mut offset = 0;
        while offset < length {
            check(self.cancel)?;
            let n = chunk.min(length - offset);
            let range = Range {
                at: Location {
                    space: self.source.at.space.clone(),
                    address: Address(at + offset),
                },
                length: n,
            };
            let (data, pieces) = read(self.image, &range, self.cancel)?;
            let take = (retain - bytes.len()).min(data.len());
            bytes.extend_from_slice(&data[..take]);
            // Spans here are retained only when the caller keeps the entire read.
            if retain >= length as usize {
                spans.extend(pieces);
            }
            offset += n;
            self.bytes_read += n;
        }
        Ok((bytes, spans))
    }
    fn count(&self, count: &Count, scope: &str) -> Result<u64> {
        match count {
            Count::Fixed(n) => Ok(*n),
            Count::Field { field, scale, add } => {
                let path = field
                    .strip_prefix('/')
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{scope}.{field}"));
                let value = self.integers.get(&path).ok_or_else(|| {
                    Error::new(
                        "pattern_count",
                        format!("count needs an earlier nonnegative integer field: {path}"),
                    )
                })?;
                u64::try_from(*value)
                    .ok()
                    .and_then(|n| n.checked_mul(*scale))
                    .and_then(|n| n.checked_add(*add))
                    .ok_or_else(|| Error::new("pattern_count", "dependent count overflows u64"))
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn kind(
        &mut self,
        kind: &Kind,
        at: u64,
        endian: Endian,
        path: String,
        name: String,
        parent: Option<usize>,
        scope: &str,
        limit: u64,
        depth: usize,
    ) -> Result<(usize, u64)> {
        check(self.cancel)?;
        if self.fields.len() >= MAX_NODES || depth > MAX_DEPTH || path.len() > 2048 {
            return Err(Error::new(
                "pattern_limit",
                "parsed fields exceed8192nodes,32levels or2048path bytes",
            ));
        }
        self.fits(at, 0, limit)?;
        let index = self.fields.len();
        self.fields.push(ParsedField {
            id: index,
            path: path.clone(),
            name,
            parent,
            children: vec![],
            range: Range {
                at: Location {
                    space: self.source.at.space.clone(),
                    address: Address(at),
                },
                length: 0,
            },
            type_name: String::new(),
            endian: match kind {
                Kind::String {
                    encoding: super::search::Encoding::Utf16Le,
                    ..
                } => Endian::Little,
                Kind::String {
                    encoding: super::search::Encoding::Utf16Be,
                    ..
                } => Endian::Big,
                _ => endian,
            },
            value: String::new(),
            value_truncated: false,
            raw_bits: None,
            preview_hex: String::new(),
            preview_spans: vec![],
        });
        let (type_name, value, length, raw_bits, truncated) = match kind {
            Kind::Integer { bits, signed } => {
                let length = *bits as u64 / 8;
                self.fits(at, length, limit)?;
                let (bytes, _) = self.bytes(at, length, 16)?;
                let bits_value = super::unsigned(&bytes, endian);
                let signed_value = ((bits_value << (128 - *bits)) as i128) >> (128 - *bits);
                if !signed || signed_value >= 0 {
                    self.integers.insert(path.clone(), bits_value);
                }
                (
                    format!("{}{bits}", if *signed { "i" } else { "u" }),
                    if *signed {
                        signed_value.to_string()
                    } else {
                        bits_value.to_string()
                    },
                    length,
                    Some(format!(
                        "0x{bits_value:0digits$x}",
                        digits = length as usize * 2
                    )),
                    false,
                )
            }
            Kind::Float { bits } => {
                let length = *bits as u64 / 8;
                self.fits(at, length, limit)?;
                let (bytes, _) = self.bytes(at, length, 8)?;
                let bits_value = super::unsigned(&bytes, endian);
                let value = if *bits == 32 {
                    f32::from_bits(bits_value as u32).to_string()
                } else {
                    f64::from_bits(bits_value as u64).to_string()
                };
                (
                    format!("f{bits}"),
                    value,
                    length,
                    Some(format!(
                        "0x{bits_value:0digits$x}",
                        digits = length as usize * 2
                    )),
                    false,
                )
            }
            Kind::Bytes { length } => {
                let length = self.count(length, scope)?;
                self.fits(at, length, limit)?;
                self.bytes(at, length, 0)?;
                (
                    "bytes".into(),
                    format!("{length} bytes"),
                    length,
                    None,
                    false,
                )
            }
            Kind::String {
                length,
                encoding,
                require_null,
            } => {
                let length = self.count(length, scope)?;
                if length > 1024 * 1024 {
                    return Err(Error::new(
                        "pattern_limit",
                        "a decoded string is limited to1MiB",
                    ));
                }
                self.fits(at, length, limit)?;
                let (bytes, _) = self.bytes(at, length, length as usize)?;
                let value = match encoding {
                    super::search::Encoding::Ascii | super::search::Encoding::Utf8 => {
                        let stop = bytes.iter().position(|b| *b == 0);
                        if *require_null && stop.is_none() {
                            return Err(Error::new(
                                "pattern_terminator",
                                "string lacks its required NUL within the declared field",
                            ));
                        }
                        let text = &bytes[..stop.unwrap_or(bytes.len())];
                        if matches!(encoding, super::search::Encoding::Ascii) && !text.is_ascii() {
                            return Err(Error::new(
                                "pattern_encoding",
                                "ASCII field contains non-ASCII bytes",
                            ));
                        }
                        std::str::from_utf8(text)
                            .map_err(|_| Error::new("pattern_encoding", "invalid UTF8 field"))?
                            .to_owned()
                    }
                    super::search::Encoding::Utf16Le | super::search::Encoding::Utf16Be => {
                        if bytes.len() % 2 != 0 {
                            return Err(Error::new(
                                "pattern_encoding",
                                "UTF16 field needs whole16-bit units",
                            ));
                        }
                        let units: Vec<_> = bytes
                            .chunks_exact(2)
                            .map(|b| {
                                if matches!(encoding, super::search::Encoding::Utf16Le) {
                                    u16::from_le_bytes([b[0], b[1]])
                                } else {
                                    u16::from_be_bytes([b[0], b[1]])
                                }
                            })
                            .collect();
                        let stop = units.iter().position(|u| *u == 0);
                        if *require_null && stop.is_none() {
                            return Err(Error::new(
                                "pattern_terminator",
                                "UTF16 field lacks its required NUL",
                            ));
                        }
                        String::from_utf16(&units[..stop.unwrap_or(units.len())]).map_err(|_| {
                            Error::new("pattern_encoding", "invalid UTF16 surrogate sequence")
                        })?
                    }
                };
                let mut chars = value.chars();
                let text = chars.by_ref().take(256).collect();
                let truncated = chars.next().is_some();
                (format!("{encoding:?}"), text, length, None, truncated)
            }
            Kind::Array { count, element } => {
                let count = self.count(count, scope)?;
                if count > 4096 {
                    return Err(Error::new(
                        "pattern_limit",
                        "arrays contain at most4096 elements",
                    ));
                }
                let mut cursor = at;
                for n in 0..count {
                    let (child, length) = self.kind(
                        element,
                        cursor,
                        endian,
                        format!("{path}[{n}]"),
                        format!("[{n}]"),
                        Some(index),
                        scope,
                        limit,
                        depth + 1,
                    )?;
                    self.fields[index].children.push(child);
                    cursor = cursor
                        .checked_add(length)
                        .ok_or_else(|| Error::new("pattern_range", "array extent overflows"))?;
                }
                let length = cursor - at;
                self.bytes(at, length, 0)?;
                (
                    "array".into(),
                    format!("{count} elements"),
                    length,
                    None,
                    false,
                )
            }
            Kind::Struct { name } => {
                let description = self.description;
                let definition = &description.types[name];
                let limit = if let Some(size) = definition.size {
                    self.fits(at, size, limit)?;
                    at + size
                } else {
                    limit
                };
                let mut cursor = 0u64;
                for field in &definition.fields {
                    let relative = match field.offset {
                        Some(n) => n,
                        None => cursor
                            .checked_add(field.alignment - 1)
                            .map(|n| n & !(field.alignment - 1))
                            .ok_or_else(|| {
                                Error::new("pattern_range", "aligned field offset overflows")
                            })?,
                    };
                    let field_at = at
                        .checked_add(relative)
                        .ok_or_else(|| Error::new("pattern_range", "field offset overflows"))?;
                    let (child, length) = self.kind(
                        &field.ty,
                        field_at,
                        field.endian.unwrap_or(endian),
                        format!("{path}.{}", field.name),
                        field.name.clone(),
                        Some(index),
                        &path,
                        limit,
                        depth + 1,
                    )?;
                    self.fields[index].children.push(child);
                    cursor = cursor.max(relative.checked_add(length).ok_or_else(|| {
                        Error::new("pattern_range", "structure extent overflows")
                    })?);
                }
                let length = definition.size.unwrap_or(cursor);
                self.fits(at, length, limit)?;
                self.bytes(at, length, 0)?;
                (
                    name.clone(),
                    format!("{} fields", definition.fields.len()),
                    length,
                    None,
                    false,
                )
            }
        };
        let preview_length = length.min(64).min(self.image.limits.max_read_bytes as u64);
        let (preview, spans) = self.bytes(at, preview_length, preview_length as usize)?;
        let node = &mut self.fields[index];
        node.range.length = length;
        node.type_name = type_name;
        node.value = value;
        node.value_truncated = truncated;
        node.raw_bits = raw_bits;
        node.preview_hex = crate::hex(&preview);
        node.preview_spans = spans;
        Ok((index, length))
    }
}
pub fn parse(
    image: &Image,
    source: &Range,
    description: &Description,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    check(cancel)?;
    source.bounded(MAX_RANGE_BYTES)?;
    let description_sha256 = description.validate(cancel)?;
    let mut parser = Parser {
        image,
        description,
        source,
        fields: vec![],
        integers: BTreeMap::new(),
        bytes_read: 0,
        cancel,
    };
    let (root, _) = parser.kind(
        &Kind::Struct {
            name: description.root.clone(),
        },
        source.at.address.0,
        description.endian,
        description.root.clone(),
        description.root.clone(),
        None,
        &description.root,
        source.end()?.0,
        0,
    )?;
    check(cancel)?;
    Ok(Report {
        artifact_sha256: image.info.artifact_sha256.clone(),
        description_sha256,
        source_range: source.clone(),
        root,
        fields: parser.fields,
        bytes_read: parser.bytes_read,
        complete: true,
        interpretation_only: true,
    })
}
