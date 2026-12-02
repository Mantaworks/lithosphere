use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, fs::File, io::Read, path::Path};

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

/// Full-width addresses and file offsets cross JSON boundaries as hex strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Address(pub u64);
#[cfg(feature = "schema")]
impl schemars::JsonSchema for Address {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Address".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = <String as schemars::JsonSchema>::json_schema(generator);
        schema.insert(
            "description".into(),
            serde_json::json!("Lossless unsigned64 address encoded as hexadecimal or decimal text"),
        );
        schema
    }
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:x}", self.0)
    }
}
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_address(&text)
            .map(Address)
            .map_err(serde::de::Error::custom)
    }
}
pub fn parse_address(text: &str) -> std::result::Result<u64, String> {
    let result = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        text.parse()
    };
    result.map_err(|_| format!("invalid unsigned 64-bit address: {text}"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Location {
    pub space: String,
    pub address: Address,
}

#[derive(Debug, Clone, Serialize)]
pub struct Region {
    pub name: String,
    pub space: String,
    pub start: Address,
    pub size: u64,
    pub file_offset: Address,
    pub file_size: u64,
    pub permissions: String,
}
impl Region {
    pub fn end(&self) -> Result<u64> {
        self.start
            .0
            .checked_add(self.size)
            .ok_or_else(|| Error::new("range_overflow", "mapping exceeds u64 address space"))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub index: usize,
    pub name: String,
    pub location: Location,
    pub size: u64,
    pub file_offset: Option<Address>,
    pub file_size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Symbol {
    pub index: usize,
    pub table: String,
    pub name: String,
    pub location: Option<Location>,
    pub size: u64,
    pub kind: String,
    pub scope: String,
    pub undefined: bool,
    pub weak: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Relocation {
    pub location: Location,
    pub kind: String,
    pub encoding: String,
    pub bits: u8,
    pub target: String,
    pub addend: String,
    pub implicit_addend: bool,
    pub flags: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<crate::rebase::Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<crate::rebase::Resolution>,
}
impl Relocation {
    pub fn is_applied(&self) -> bool {
        matches!(
            self.resolution,
            Some(crate::rebase::Resolution::Applied { .. } | crate::rebase::Resolution::Linked)
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Import {
    pub name: String,
    pub library: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<Location>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageInfo {
    pub artifact_sha256: String,
    pub format: String,
    pub kind: String,
    pub architecture: String,
    pub bits: u8,
    pub endianness: String,
    pub file_size: u64,
    pub entry: Option<Location>,
    pub load_base: Option<Address>,
    pub relocatable: bool,
    pub relocations_applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_slice: Option<SelectedSlice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebase: Option<crate::rebase::Report>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectedSlice {
    pub index: usize,
    pub architecture: String,
    pub cpu_subtype: u32,
    pub file_offset: Address,
    pub file_size: u64,
    pub sha256: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoadOptions {
    pub slice_architecture: Option<String>,
    pub slice_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base: Option<Address>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMapping {
    pub name: String,
    pub start: Address,
    pub size: u64,
    pub file_offset: Address,
    pub file_size: u64,
    pub permissions: String,
}

#[derive(Debug, Clone)]
pub struct RawConfig {
    pub architecture: String,
    pub base: Address,
    pub virtual_size: Option<u64>,
    pub mappings: Option<Vec<RawMapping>>,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_entries: usize,
    pub max_metadata_bytes: usize,
    pub max_read_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 128 * 1024 * 1024,
            max_entries: 200_000,
            max_metadata_bytes: 32 * 1024 * 1024,
            max_read_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct Image {
    pub info: ImageInfo,
    pub regions: Vec<Region>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub relocations: Vec<Relocation>,
    pub imports: Vec<Import>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) limits: Limits,
    pub(crate) object_offset: usize,
    pub(crate) object_size: usize,
    pub(crate) rebase_alignment: u64,
    pub(crate) can_rebase: bool,
    pub(crate) patches: BTreeMap<(String, Address), crate::rebase::Patch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadSpan {
    pub location: Location,
    pub length: usize,
    pub file_offset: Option<Address>,
    pub zero_fill: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixup: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    pub hex: String,
    pub length: usize,
    pub spans: Vec<ReadSpan>,
}

impl Image {
    pub fn open(path: &Path, raw: Option<RawConfig>, limits: Limits) -> Result<Self> {
        Self::open_with_options(path, raw, LoadOptions::default(), limits)
    }
    pub fn open_with_options(
        path: &Path,
        raw: Option<RawConfig>,
        options: LoadOptions,
        limits: Limits,
    ) -> Result<Self> {
        let initial =
            std::fs::metadata(path).map_err(|e| Error::new("file_metadata", e.to_string()))?;
        if !initial.is_file() {
            return Err(Error::new(
                "not_regular_file",
                "input must be a regular file",
            ));
        }
        let file = File::open(path).map_err(|e| Error::new("file_open", e.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|e| Error::new("file_metadata", e.to_string()))?;
        if !metadata.is_file() {
            return Err(Error::new(
                "not_regular_file",
                "input must be a regular file",
            ));
        }
        if limits.max_file_bytes > 1024 * 1024 * 1024 || metadata.len() > limits.max_file_bytes {
            return Err(Error::new(
                "file_limit",
                "input exceeds the configured file limit (maximum 1 GiB)",
            ));
        }
        let mut bytes = Vec::new();
        file.take(limits.max_file_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| Error::new("file_read", e.to_string()))?;
        Self::from_bytes_with_options(bytes, raw, options, limits)
    }

    pub fn from_bytes(bytes: Vec<u8>, raw: Option<RawConfig>, limits: Limits) -> Result<Self> {
        Self::from_bytes_with_options(bytes, raw, LoadOptions::default(), limits)
    }
    pub fn from_bytes_with_options(
        bytes: Vec<u8>,
        raw: Option<RawConfig>,
        options: LoadOptions,
        limits: Limits,
    ) -> Result<Self> {
        if bytes.len() as u64 > limits.max_file_bytes {
            return Err(Error::new(
                "file_limit",
                "input exceeds configured file limit",
            ));
        }
        if raw.is_some() && options != LoadOptions::default() {
            return Err(Error::new(
                "invalid_option",
                "native slice/rebase options cannot be used with raw input",
            ));
        }
        let selected_slice = if raw.is_none() {
            crate::formats::select_slice(&bytes, &options, &limits)?
        } else {
            None
        };
        let object_offset = selected_slice
            .as_ref()
            .map_or(0, |s| s.file_offset.0 as usize);
        let object_size = selected_slice
            .as_ref()
            .map_or(bytes.len(), |s| s.file_size as usize);
        let mut image = Self {
            info: ImageInfo {
                artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
                format: String::new(),
                kind: String::new(),
                architecture: String::new(),
                bits: 64,
                endianness: "little".into(),
                file_size: bytes.len() as u64,
                entry: None,
                load_base: None,
                relocatable: false,
                relocations_applied: false,
                selected_slice,
                rebase: None,
            },
            regions: vec![],
            sections: vec![],
            symbols: vec![],
            relocations: vec![],
            imports: vec![],
            bytes,
            limits,
            object_offset,
            object_size,
            rebase_alignment: 4096,
            can_rebase: false,
            patches: BTreeMap::new(),
        };
        if let Some(config) = raw {
            image.load_raw(config)?;
        } else {
            crate::formats::load(&mut image)?;
        }
        image.validate_mappings()?;
        crate::rebase::apply(&mut image, options.image_base)?;
        image.validate_mappings()?;
        Ok(image)
    }
    pub(crate) fn object_bytes(&self) -> &[u8] {
        &self.bytes[self.object_offset..self.object_offset + self.object_size]
    }

    fn load_raw(&mut self, config: RawConfig) -> Result<()> {
        if !matches!(config.architecture.as_str(), "x86_64" | "aarch64") {
            return Err(Error::new(
                "unsupported_architecture",
                "raw architecture must be x86_64 or aarch64",
            ));
        }
        self.info.format = "raw".into();
        self.info.kind = "raw".into();
        self.info.architecture = config.architecture;
        self.info.load_base = Some(config.base);
        self.info.entry = Some(Location {
            space: "virtual".into(),
            address: config.base,
        });
        let mappings = config.mappings.unwrap_or_else(|| {
            vec![RawMapping {
                name: "raw".into(),
                start: config.base,
                size: config.virtual_size.unwrap_or(self.bytes.len() as u64),
                file_offset: Address(0),
                file_size: self.bytes.len() as u64,
                permissions: "rx".into(),
            }]
        });
        if mappings.len() > 1024 {
            return Err(Error::new("mapping_limit", "at most 1024 raw mappings"));
        }
        for mapping in mappings {
            if mapping.name.len() > 4096
                || mapping.permissions.is_empty()
                || mapping
                    .permissions
                    .chars()
                    .any(|c| !matches!(c, 'r' | 'w' | 'x' | '-'))
            {
                return Err(Error::new(
                    "invalid_mapping",
                    "invalid mapping name or permissions",
                ));
            }
            self.regions.push(Region {
                name: mapping.name,
                space: "virtual".into(),
                start: mapping.start,
                size: mapping.size,
                file_offset: mapping.file_offset,
                file_size: mapping.file_size,
                permissions: mapping.permissions,
            });
        }
        Ok(())
    }

    pub fn validate_mappings(&mut self) -> Result<()> {
        self.regions
            .sort_by(|a, b| (&a.space, a.start).cmp(&(&b.space, b.start)));
        let mut previous: Option<&Region> = None;
        for region in &self.regions {
            let end = region.end()?;
            let file_end = region
                .file_offset
                .0
                .checked_add(region.file_size)
                .ok_or_else(|| Error::new("range_overflow", "file mapping range overflows"))?;
            if file_end > self.bytes.len() as u64 || region.file_size > region.size {
                return Err(Error::new(
                    "invalid_mapping",
                    "mapping exceeds file bytes or virtual size",
                ));
            }
            if region.size == 0 {
                continue;
            }
            if let Some(old) = previous {
                if old.space == region.space && region.start.0 < old.end()? {
                    return Err(Error::new(
                        "overlapping_mappings",
                        format!("{} overlaps {}", old.name, region.name),
                    ));
                }
            }
            if end > region.start.0 {
                previous = Some(region);
            }
        }
        Ok(())
    }

    pub fn memory_bytes(
        &self,
        location: &Location,
        length: usize,
    ) -> Result<(Vec<u8>, Vec<ReadSpan>)> {
        self.memory_bytes_with_cancel(location, length, &|| false)
    }

    /// Mappings are sorted and nonoverlapping after `validate_mappings`.
    pub fn memory_bytes_with_cancel(
        &self,
        location: &Location,
        length: usize,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(Vec<u8>, Vec<ReadSpan>)> {
        if cancel() {
            return Err(Error::new("cancelled", "mapped read cancelled"));
        }
        self.validate_read_length(length)?;
        location
            .address
            .0
            .checked_add(length as u64)
            .ok_or_else(|| Error::new("range_overflow", "read range overflows"))?;
        let mut output = Vec::with_capacity(length);
        let mut spans = vec![];
        let mut cursor = location.address.0;
        while output.len() < length {
            if cancel() {
                return Err(Error::new("cancelled", "mapped read cancelled"));
            }
            let next = self.regions.partition_point(|r| {
                r.space < location.space || (r.space == location.space && r.start.0 <= cursor)
            });
            let region = self.regions[..next]
                .iter()
                .rev()
                .find(|r| r.size != 0)
                .filter(|r| {
                    r.space == location.space
                        && r.start.0 <= cursor
                        && r.end().is_ok_and(|end| cursor < end)
                })
                .ok_or_else(|| {
                    Error::new(
                        "unmapped_address",
                        format!("{}:{cursor:#x} is not mapped", location.space),
                    )
                })?;
            if !region
                .permissions
                .chars()
                .any(|c| matches!(c, 'r' | 'w' | 'x'))
            {
                return Err(Error::new(
                    "reserved_region",
                    "address belongs to an inaccessible reserved region",
                ));
            }
            let relative = cursor - region.start.0;
            let backed = relative < region.file_size;
            let available = if backed {
                region.file_size - relative
            } else {
                region.size - relative
            };
            let prior = self
                .patches
                .range(..=(location.space.clone(), Address(cursor)))
                .next_back()
                .filter(|((space, start), patch)| {
                    space == &location.space
                        && cursor >= start.0
                        && cursor - start.0 < patch.bytes.len() as u64
                });
            let mut count = available.min((length - output.len()) as u64) as usize;
            if let Some(((_, start), patch)) = prior {
                count = count.min(patch.bytes.len() - (cursor - start.0) as usize);
            } else if let Some(((space, start), _)) = self
                .patches
                .range((location.space.clone(), Address(cursor))..)
                .next()
            {
                if space == &location.space {
                    count = count.min((start.0 - cursor) as usize);
                }
            }
            let offset = if backed {
                Some(region.file_offset.0 + relative)
            } else {
                None
            };
            if let Some(((_, start), patch)) = prior {
                let begin = (cursor - start.0) as usize;
                output.extend_from_slice(&patch.bytes[begin..begin + count]);
            } else if let Some(offset) = offset {
                output.extend_from_slice(&self.bytes[offset as usize..offset as usize + count]);
            } else {
                output.resize(output.len() + count, 0);
            }
            spans.push(ReadSpan {
                location: Location {
                    space: location.space.clone(),
                    address: Address(cursor),
                },
                length: count,
                file_offset: offset.map(Address),
                zero_fill: !backed && prior.is_none(),
                fixup: prior.map(|(_, patch)| patch.relocation),
            });
            cursor += count as u64;
        }
        if cancel() {
            return Err(Error::new("cancelled", "mapped read cancelled"));
        }
        Ok((output, spans))
    }

    pub fn read_memory(&self, location: &Location, length: usize) -> Result<ReadResult> {
        let (bytes, spans) = self.memory_bytes(location, length)?;
        Ok(ReadResult {
            hex: hex(&bytes),
            length,
            spans,
        })
    }

    pub fn validate_read_length(&self, length: usize) -> Result<()> {
        if length > self.limits.max_read_bytes {
            return Err(Error::new(
                "read_limit",
                "requested read exceeds configured limit",
            ));
        }
        Ok(())
    }

    pub fn max_read_bytes(&self) -> usize {
        self.limits.max_read_bytes
    }

    pub fn read_file(&self, offset: Address, length: usize) -> Result<ReadResult> {
        if length > self.limits.max_read_bytes {
            return Err(Error::new(
                "read_limit",
                "requested read exceeds configured limit",
            ));
        }
        let end = offset
            .0
            .checked_add(length as u64)
            .ok_or_else(|| Error::new("range_overflow", "file read range overflows"))?;
        if end > self.bytes.len() as u64 {
            return Err(Error::new(
                "file_range",
                "requested range exceeds actual file bytes",
            ));
        }
        Ok(ReadResult {
            hex: hex(&self.bytes[offset.0 as usize..end as usize]),
            length,
            spans: vec![ReadSpan {
                location: Location {
                    space: "file".into(),
                    address: offset,
                },
                length,
                file_offset: Some(offset),
                zero_fill: false,
                fixup: None,
            }],
        })
    }

    pub fn symbol_location(&self, name: &str) -> Result<(&Symbol, Location)> {
        let mut found = self
            .symbols
            .iter()
            .filter(|s| s.name == name && s.location.is_some());
        let symbol = found.next().ok_or_else(|| {
            Error::new(
                "symbol_not_found",
                format!("no defined symbol named {name}"),
            )
        })?;
        if found.any(|other| other.location != symbol.location) {
            return Err(Error::new(
                "ambiguous_symbol",
                "symbol name has multiple locations; select an explicit location",
            ));
        }
        Ok((symbol, symbol.location.clone().unwrap()))
    }

    pub fn image_relative(&self, location: &Location) -> Option<Address> {
        if location.space != "virtual" {
            return None;
        }
        location
            .address
            .0
            .checked_sub(self.info.load_base?.0)
            .map(Address)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
