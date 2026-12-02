use crate::image::*;
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
use sha2::{Digest, Sha256};
mod macho;
mod pe;

/// Bounded container metadata. Addresses remain slice-local, file offsets remain
/// relative to the original immutable container throughout analysis.
pub fn slices(bytes: &[u8], limits: &Limits) -> Result<Vec<SelectedSlice>> {
    if bytes.len() as u64 > limits.max_file_bytes {
        return Err(Error::new("file_limit", "container exceeds file limit"));
    }
    fn parse<F: object::read::macho::FatArch>(
        bytes: &[u8],
        arches: &[F],
        limits: &Limits,
    ) -> Result<Vec<SelectedSlice>> {
        if arches.is_empty() || arches.len() > 64 || arches.len() > limits.max_entries {
            return Err(Error::new(
                "slice_limit",
                "universal container requires1..64 slices",
            ));
        }
        let header = 8usize
            .checked_add(std::mem::size_of_val(arches))
            .ok_or_else(|| Error::new("slice_range", "slice table overflows"))?;
        let mut intervals = Vec::new();
        let mut output = Vec::new();
        for (index, arch) in arches.iter().enumerate() {
            let (offset, size) = arch.file_range();
            let end = offset
                .checked_add(size)
                .ok_or_else(|| Error::new("slice_range", "slice range overflows"))?;
            if size == 0
                || offset < header as u64
                || end > bytes.len() as u64
                || arch.align() > 31
                || offset % (1u64 << arch.align()) != 0
            {
                return Err(Error::new("slice_range", "invalid slice extent/alignment"));
            }
            intervals.push((offset, end));
            output.push(SelectedSlice {
                index,
                architecture: match arch.architecture() {
                    object::Architecture::X86_64 => "x86_64".into(),
                    object::Architecture::Aarch64 => "aarch64".into(),
                    other => format!("{other:?}").to_lowercase(),
                },
                cpu_subtype: arch.cpusubtype(),
                file_offset: Address(offset),
                file_size: size,
                sha256: String::new(),
            });
        }
        intervals.sort_unstable();
        if intervals.windows(2).any(|p| p[0].1 > p[1].0) {
            return Err(Error::new("slice_overlap", "universal slices overlap"));
        }
        for slice in &mut output {
            let start = slice.file_offset.0 as usize;
            let end = start + slice.file_size as usize;
            slice.sha256 = format!("{:x}", Sha256::digest(&bytes[start..end]));
        }
        Ok(output)
    }
    match object::FileKind::parse(bytes).map_err(format_error)? {
        object::FileKind::MachOFat32 => {
            let file = object::read::macho::MachOFatFile32::parse(bytes).map_err(format_error)?;
            parse(bytes, file.arches(), limits)
        }
        object::FileKind::MachOFat64 => {
            let file = object::read::macho::MachOFatFile64::parse(bytes).map_err(format_error)?;
            parse(bytes, file.arches(), limits)
        }
        _ => Ok(Vec::new()),
    }
}
pub(crate) fn select_slice(
    bytes: &[u8],
    options: &LoadOptions,
    limits: &Limits,
) -> Result<Option<SelectedSlice>> {
    if options.slice_architecture.is_some() && options.slice_index.is_some() {
        return Err(Error::new(
            "slice_selection",
            "select a slice by architecture or index, not both",
        ));
    }
    let choices = slices(bytes, limits)?;
    if choices.is_empty() {
        if options.slice_architecture.is_some() || options.slice_index.is_some() {
            return Err(Error::new(
                "slice_selection",
                "slice selection requires a universal Mach-O input",
            ));
        }
        return Ok(None);
    }
    let selected: Vec<_> = choices
        .iter()
        .filter(|s| {
            options.slice_index.map_or_else(
                || {
                    options
                        .slice_architecture
                        .as_ref()
                        .is_none_or(|a| a == &s.architecture)
                },
                |index| s.index == index,
            )
        })
        .collect();
    if selected.len() != 1 {
        return Err(Error::new(
            "slice_selection",
            format!(
                "select one universal slice; available {}",
                choices
                    .iter()
                    .map(|s| format!("{}:{}:subtype{}", s.index, s.architecture, s.cpu_subtype))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ));
    }
    let slice = selected[0];
    let data = &bytes
        [slice.file_offset.0 as usize..slice.file_offset.0 as usize + slice.file_size as usize];
    let file = object::File::parse(data).map_err(format_error)?;
    let actual = match file.architecture() {
        object::Architecture::X86_64 => "x86_64",
        object::Architecture::Aarch64 => "aarch64",
        _ => "unsupported",
    };
    if file.format() != object::BinaryFormat::MachO || actual != slice.architecture {
        return Err(Error::new(
            "slice_identity",
            "selected slice is not a matching thin Mach-O image",
        ));
    }
    use object::read::macho::MachHeader;
    let subtype = match &file {
        object::File::MachO64(mach) => mach.macho_header().cpusubtype(mach.endian()),
        object::File::MachO32(mach) => mach.macho_header().cpusubtype(mach.endian()),
        _ => {
            return Err(Error::new(
                "slice_identity",
                "selected payload is not Mach-O",
            ))
        }
    };
    if subtype != slice.cpu_subtype {
        return Err(Error::new(
            "slice_identity",
            "container and thin CPU subtype differ",
        ));
    }
    Ok(Some(slice.clone()))
}

struct Budget {
    entries: usize,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}
impl Budget {
    fn entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.max_entries {
            return Err(Error::new("metadata_limit", "too many metadata records"));
        }
        Ok(())
    }
    fn name(&mut self, bytes: &[u8]) -> Result<String> {
        if bytes.len() > 4096 {
            return Err(Error::new("name_limit", "metadata name exceeds 4096 bytes"));
        }
        self.bytes = self.bytes.saturating_add(bytes.len().saturating_mul(3));
        if self.bytes > self.max_bytes {
            return Err(Error::new(
                "metadata_limit",
                "metadata strings exceed budget",
            ));
        }
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}
fn format_error(error: object::Error) -> Error {
    Error::new("format_error", error.to_string())
}
fn macho_entry_offset(file: &object::File<'_>, limit: usize) -> Result<Option<u64>> {
    macro_rules! entry {
        ($mach:expr) => {{
            use object::read::macho::MachHeader;
            let mach = $mach;
            if mach.macho_header().ncmds(mach.endian()) as usize > limit {
                return Err(Error::new(
                    "metadata_limit",
                    "too many Mach-O load commands",
                ));
            }
            let mut commands = mach.macho_load_commands().map_err(format_error)?;
            let mut entry = None;
            while let Some(command) = commands.next().map_err(format_error)? {
                if let Some(main) = command.entry_point().map_err(format_error)? {
                    if entry.replace(main.entryoff.get(mach.endian())).is_some() {
                        return Err(Error::new(
                            "invalid_entry",
                            "multiple Mach-O entry commands",
                        ));
                    }
                }
            }
            entry
        }};
    }
    Ok(match file {
        object::File::MachO64(mach) => entry!(mach),
        object::File::MachO32(mach) => entry!(mach),
        _ => None,
    })
}
fn permissions(read: bool, write: bool, execute: bool) -> String {
    format!(
        "{}{}{}",
        if read { 'r' } else { '-' },
        if write { 'w' } else { '-' },
        if execute { 'x' } else { '-' }
    )
}
fn segment_permissions(flags: object::SegmentFlags) -> String {
    match flags {
        object::SegmentFlags::Elf { p_flags } => {
            permissions(p_flags & 4 != 0, p_flags & 2 != 0, p_flags & 1 != 0)
        }
        object::SegmentFlags::MachO { initprot, .. } => {
            permissions(initprot & 1 != 0, initprot & 2 != 0, initprot & 4 != 0)
        }
        object::SegmentFlags::Coff { characteristics } => permissions(
            characteristics & 0x4000_0000 != 0,
            characteristics & 0x8000_0000 != 0,
            characteristics & 0x2000_0000 != 0,
        ),
        _ => "r--".into(),
    }
}
fn section_permissions(flags: object::SectionFlags, kind: object::SectionKind) -> String {
    match flags {
        object::SectionFlags::Elf { sh_flags } => {
            permissions(true, sh_flags & 1 != 0, sh_flags & 4 != 0)
        }
        object::SectionFlags::Coff { characteristics } => permissions(
            characteristics & 0x4000_0000 != 0,
            characteristics & 0x8000_0000 != 0,
            characteristics & 0x2000_0000 != 0,
        ),
        _ => permissions(
            true,
            matches!(
                kind,
                object::SectionKind::Data
                    | object::SectionKind::UninitializedData
                    | object::SectionKind::Tls
                    | object::SectionKind::UninitializedTls
            ),
            kind == object::SectionKind::Text,
        ),
    }
}
fn relocation(
    location: Location,
    value: object::Relocation,
    table: &str,
    info: &ImageInfo,
    plain_relative: bool,
) -> Relocation {
    let target = match value.target() {
        object::RelocationTarget::Symbol(index) => format!("{table}:symbol:{}", index.0),
        object::RelocationTarget::Section(index) => format!("section:{}", index.0),
        object::RelocationTarget::Absolute => "absolute".into(),
        _ => "unknown".into(),
    };
    let operation = if table == "static" && !info.relocatable {
        Some(crate::rebase::Operation::LinkedBytes)
    } else if plain_relative
        && info.bits == 64
        && info.endianness == "little"
        && table == "dynamic"
        && matches!(value.target(), object::RelocationTarget::Absolute)
    {
        match (info.architecture.as_str(), value.flags()) {
            ("x86_64", object::RelocationFlags::Elf { r_type: 8 })
            | ("aarch64", object::RelocationFlags::Elf { r_type: 1027 }) => {
                Some(crate::rebase::Operation::Relative64)
            }
            _ => None,
        }
    } else {
        None
    };
    Relocation {
        operation,
        resolution: None,
        location,
        kind: format!("{:?}", value.kind()),
        encoding: format!("{:?}", value.encoding()),
        bits: if operation == Some(crate::rebase::Operation::Relative64) {
            64
        } else {
            value.size()
        },
        target,
        addend: value.addend().to_string(),
        implicit_addend: value.has_implicit_addend(),
        flags: format!("{:?}", value.flags()),
    }
}

pub fn load(image: &mut Image) -> Result<()> {
    let file = object::File::parse(
        &image.bytes[image.object_offset..image.object_offset + image.object_size],
    )
    .map_err(format_error)?;
    let format = file.format();
    let entry_offset = macho_entry_offset(&file, image.limits.max_entries)?;
    if !matches!(
        format,
        object::BinaryFormat::Elf
            | object::BinaryFormat::MachO
            | object::BinaryFormat::Pe
            | object::BinaryFormat::Coff
    ) {
        return Err(Error::new(
            "unsupported_format",
            "loader supports ELF, PE/COFF, thin/selected universal Mach-O or explicit raw input",
        ));
    }
    image.info.format = format!("{format:?}").to_lowercase();
    image.info.kind = format!("{:?}", file.kind()).to_lowercase();
    image.info.relocatable = file.kind() == object::ObjectKind::Relocatable;
    image.info.architecture = match file.architecture() {
        object::Architecture::X86_64 => "x86_64".into(),
        object::Architecture::I386 => "x86".into(),
        object::Architecture::Aarch64 => "aarch64".into(),
        other => format!("{other:?}").to_lowercase(),
    };
    image.info.bits = if file.is_64() { 64 } else { 32 };
    image.info.endianness = if file.is_little_endian() {
        "little"
    } else {
        "big"
    }
    .into();
    image.rebase_alignment = match format {
        object::BinaryFormat::Pe => 65536,
        object::BinaryFormat::MachO if image.info.architecture == "aarch64" => 16384,
        _ => file
            .segments()
            .map(|s| s.align())
            .max()
            .unwrap_or(4096)
            .max(4096),
    };
    if !image.rebase_alignment.is_power_of_two() {
        return Err(Error::new(
            "format_alignment",
            "native segment alignment must be a power of two",
        ));
    }
    image.can_rebase = file.is_little_endian()
        && file.is_64()
        && matches!(
            file.architecture(),
            object::Architecture::X86_64 | object::Architecture::Aarch64
        )
        && match format {
            object::BinaryFormat::Elf => file.kind() == object::ObjectKind::Dynamic,
            object::BinaryFormat::Pe => {
                matches!(file.flags(),object::FileFlags::Coff{characteristics} if characteristics&object::pe::IMAGE_FILE_RELOCS_STRIPPED==0)
            }
            // Enabled only after the native dyld fixup path is interpreted.
            object::BinaryFormat::MachO => false,
            _ => false,
        };
    let relocatable = image.info.relocatable;
    let mut budget = Budget {
        entries: 0,
        bytes: 0,
        max_entries: image.limits.max_entries,
        max_bytes: image.limits.max_metadata_bytes,
    };
    let location = |section: usize, address: u64| Location {
        space: if relocatable {
            format!("section:{section}")
        } else {
            "virtual".into()
        },
        address: Address(address),
    };
    let pe_bounds = pe::header(&file, image.object_offset, image.object_size)?;
    // Go's Mach-O linker emits file-only DWARF with zero virtual extent.
    // Its section addresses can overlap LINKEDIT: preserve file identity instead.
    let mut file_only_segments = Vec::new();
    if !relocatable {
        if let Some((header, _)) = &pe_bounds {
            budget.entry()?;
            image.regions.push(header.clone());
        }
        for (index, segment) in file.segments().enumerate() {
            budget.entry()?;
            let (offset, size) = segment.file_range();
            let name = segment
                .name_bytes()
                .map_err(format_error)?
                .map(|n| budget.name(n))
                .transpose()?
                .unwrap_or_else(|| format!("segment:{index}"));
            if format == object::BinaryFormat::MachO
                && name == "__DWARF"
                && segment.size() == 0
                && matches!(
                    segment.flags(),
                    object::SegmentFlags::MachO {
                        initprot: 0,
                        maxprot: 0,
                        ..
                    }
                )
            {
                if offset
                    .checked_add(size)
                    .is_none_or(|end| end > image.object_size as u64)
                {
                    return Err(Error::new(
                        "section_file_range",
                        "file-only DWARF exceeds image bytes",
                    ));
                }
                file_only_segments.push((offset, size));
                continue;
            }
            image.regions.push(Region {
                name,
                space: "virtual".into(),
                start: Address(segment.address()),
                size: segment.size(),
                file_offset: Address(offset + image.object_offset as u64),
                file_size: size,
                permissions: segment_permissions(segment.flags()),
            });
        }
        if let Some((header, end)) = &pe_bounds {
            if image
                .regions
                .iter()
                .any(|r| r.start < header.start || r.end().map_or(true, |e| e > *end))
            {
                return Err(Error::new(
                    "pe_image_range",
                    "section exceeds declared PE image range",
                ));
            }
        }
        image.info.load_base = image
            .regions
            .iter()
            .filter(|r| r.permissions.chars().any(|c| matches!(c, 'r' | 'w' | 'x')))
            .map(|r| r.start)
            .min();
        if format == object::BinaryFormat::Pe {
            image.info.load_base = Some(Address(file.relative_address_base()));
        }
        if let Some(offset) = entry_offset {
            let offset = offset
                .checked_add(image.object_offset as u64)
                .ok_or_else(|| Error::new("invalid_entry", "entry file offset overflows"))?;
            let candidates: Vec<_> = image
                .regions
                .iter()
                .filter(|r| {
                    r.permissions.contains('x')
                        && offset >= r.file_offset.0
                        && offset - r.file_offset.0 < r.file_size
                })
                .collect();
            if candidates.len() != 1 {
                return Err(Error::new(
                    "invalid_entry",
                    "Mach-O entry file offset must identify one executable mapping",
                ));
            }
            let region = candidates[0];
            image.info.entry = Some(Location {
                space: "virtual".into(),
                address: Address(
                    region
                        .start
                        .0
                        .checked_add(offset - region.file_offset.0)
                        .ok_or_else(|| Error::new("invalid_entry", "entry address overflows"))?,
                ),
            });
        } else if format != object::BinaryFormat::MachO
            && file.entry() != 0
            && !(format == object::BinaryFormat::Pe && file.entry() == file.relative_address_base())
        {
            image.info.entry = Some(Location {
                space: "virtual".into(),
                address: Address(file.entry()),
            });
        }
    }
    // Unknown AArch64 processor-specific dynamic environments can extend
    // RELATIVE semantics (for example allocation tags). Keep them unresolved.
    let plain_relative =
        if image.info.architecture == "aarch64" && format == object::BinaryFormat::Elf {
            if let Some(section) = file.section_by_name(".dynamic") {
                if section.size() > image.limits.max_metadata_bytes as u64
                    || section.size() / 16 > image.limits.max_entries as u64
                {
                    return Err(Error::new(
                        "metadata_limit",
                        "ELF dynamic table exceeds metadata budget",
                    ));
                }
                let data = section.data().map_err(format_error)?;
                if data.len() % 16 != 0 {
                    return Err(Error::new(
                        "format_error",
                        "ELF64 dynamic entries are truncated",
                    ));
                }
                !data
                    .chunks_exact(16)
                    .take_while(|entry| u64::from_le_bytes(entry[..8].try_into().unwrap()) != 0)
                    .any(|entry| {
                        let tag = u64::from_le_bytes(entry[..8].try_into().unwrap());
                        (0x70000009..=0x7fffffff).contains(&tag)
                    })
            } else {
                true
            }
        } else {
            true
        };
    for section in file.sections() {
        budget.entry()?;
        let index = section.index().0;
        let name = budget.name(section.name_bytes().map_err(format_error)?)?;
        let address = if relocatable { 0 } else { section.address() };
        let file_range = section.file_range();
        if let Some((offset, size)) = file_range {
            if offset
                .checked_add(size)
                .is_none_or(|end| end > image.object_size as u64)
            {
                return Err(Error::new(
                    "section_file_range",
                    format!("section {name} exceeds file bytes"),
                ));
            }
        }
        let file_only = file_range.is_some_and(|(offset, size)| {
            file_only_segments.iter().any(|(start, length)| {
                offset >= *start
                    && offset
                        .checked_add(size)
                        .is_some_and(|end| end <= start + length)
            })
        });
        image.sections.push(Section {
            index,
            name: name.clone(),
            location: if file_only {
                Location {
                    space: "file".into(),
                    address: Address(file_range.unwrap().0 + image.object_offset as u64),
                }
            } else {
                location(index, address)
            },
            size: section.size(),
            file_offset: file_range.map(|r| Address(r.0 + image.object_offset as u64)),
            file_size: file_range.map_or(0, |r| r.1),
            kind: format!("{:?}", section.kind()),
        });
        if relocatable && section.size() != 0 {
            image.regions.push(Region {
                name,
                space: format!("section:{index}"),
                start: Address(0),
                size: section.size(),
                file_offset: file_range.map_or(Address(image.object_offset as u64), |r| {
                    Address(r.0 + image.object_offset as u64)
                }),
                file_size: file_range.map_or(0, |r| r.1),
                permissions: section_permissions(section.flags(), section.kind()),
            });
        }
        for (offset, value) in section.relocations() {
            budget.entry()?;
            let address = address.checked_add(offset).ok_or_else(|| {
                Error::new("range_overflow", "section relocation address overflows")
            })?;
            image.relocations.push(relocation(
                location(index, address),
                value,
                "static",
                &image.info,
                plain_relative,
            ));
        }
    }
    for (table, values) in [
        ("static", file.symbols()),
        ("dynamic", file.dynamic_symbols()),
    ] {
        for symbol in values {
            budget.entry()?;
            let name = budget.name(symbol.name_bytes().map_err(format_error)?)?;
            let at = if symbol.is_undefined() || symbol.is_common() {
                None
            } else if let Some(index) = symbol.section_index() {
                let address = if relocatable && format != object::BinaryFormat::Elf {
                    let section = file.section_by_index(index).map_err(format_error)?;
                    symbol
                        .address()
                        .checked_sub(section.address())
                        .ok_or_else(|| {
                            Error::new("invalid_symbol", "symbol precedes its section")
                        })?
                } else {
                    symbol.address()
                };
                Some(location(index.0, address))
            } else if matches!(symbol.section(), object::SymbolSection::Absolute) {
                Some(Location {
                    space: "absolute".into(),
                    address: Address(symbol.address()),
                })
            } else {
                None
            };
            image.symbols.push(Symbol {
                index: symbol.index().0,
                table: table.into(),
                name,
                location: at,
                size: symbol.size(),
                kind: match symbol.kind() {
                    object::SymbolKind::Text => "function".into(),
                    other => format!("{other:?}").to_lowercase(),
                },
                scope: format!("{:?}", symbol.scope()).to_lowercase(),
                undefined: symbol.is_undefined(),
                weak: symbol.is_weak(),
                ordinal: None,
                forward_to: None,
            });
        }
    }
    if let Some(relocations) = file.dynamic_relocations() {
        for (address, value) in relocations {
            budget.entry()?;
            image.relocations.push(relocation(
                Location {
                    space: "virtual".into(),
                    address: Address(address),
                },
                value,
                "dynamic",
                &image.info,
                plain_relative,
            ));
        }
    }
    if format == object::BinaryFormat::Pe {
        pe::tables(
            &file,
            &image.regions,
            &mut image.symbols,
            &mut image.imports,
            &mut image.relocations,
            &mut budget,
        )?;
    } else if format == object::BinaryFormat::MachO {
        image.can_rebase = macho::tables(
            &image.bytes[image.object_offset..image.object_offset + image.object_size],
            &image.info,
            &mut image.relocations,
            &mut image.imports,
            &mut image.symbols,
            &mut budget,
        )?;
    } else {
        for import in file.imports().map_err(format_error)? {
            budget.entry()?;
            image.imports.push(Import {
                name: budget.name(import.name())?,
                library: budget.name(import.library())?,
                ordinal: None,
                slot: None,
            });
        }
    }
    Ok(())
}
