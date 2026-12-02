//! Bounded PE tables. Iterate borrowed entries before allocating owned records.
use super::*;
use object::{
    endian::LittleEndian as LE,
    read::pe::{ExportTable, ImageNtHeaders, ImageOptionalHeader, ImageThunkData},
};
use std::collections::BTreeSet;

pub(super) fn header(
    file: &object::File<'_>,
    offset: usize,
    size: usize,
) -> Result<Option<(Region, u64)>> {
    macro_rules! bounds {
        ($pe:expr) => {{
            let pe = $pe;
            let optional = pe.nt_headers().optional_header();
            let base = pe.relative_address_base();
            let size_image = optional.size_of_image() as u64;
            let headers = optional.size_of_headers() as u64;
            let end = base
                .checked_add(size_image)
                .ok_or_else(|| Error::new("pe_image_range", "PE image address range overflows"))?;
            if headers == 0 || headers > size_image || headers > size as u64 {
                return Err(Error::new(
                    "pe_header_range",
                    "PE headers exceed file or image extent",
                ));
            }
            Some((
                Region {
                    name: "headers".into(),
                    space: "virtual".into(),
                    start: Address(base),
                    size: headers,
                    file_offset: Address(offset as u64),
                    file_size: headers,
                    permissions: "r--".into(),
                },
                end,
            ))
        }};
    }
    Ok(match file {
        object::File::Pe64(pe) => bounds!(pe),
        object::File::Pe32(pe) => bounds!(pe),
        _ => None,
    })
}
struct Sink<'a> {
    regions: &'a [Region],
    symbols: &'a mut Vec<Symbol>,
    imports: &'a mut Vec<Import>,
    budget: &'a mut Budget,
    known: BTreeSet<(String, Option<Address>)>,
}
impl Sink<'_> {
    fn export(
        &mut self,
        name: &[u8],
        index: u32,
        table: &ExportTable<'_>,
        base: u64,
    ) -> Result<()> {
        self.budget.entry()?;
        let name = self.budget.name(name)?;
        let ordinal = table
            .ordinal_base()
            .checked_add(index)
            .ok_or_else(|| Error::new("pe_export_range", "export ordinal overflows"))?;
        let rva = table.address_by_index(index).map_err(format_error)?;
        let forward_to = table
            .forward_string(rva)
            .map_err(format_error)?
            .map(|s| self.budget.name(s))
            .transpose()?;
        let address = if forward_to.is_some() || rva == 0 {
            None
        } else {
            Some(Address(base.checked_add(rva as u64).ok_or_else(|| {
                Error::new("pe_export_range", "export address overflows")
            })?))
        };
        if !self.known.insert((name.clone(), address)) {
            return Ok(());
        }
        let executable = address.is_some_and(|address| {
            self.regions.iter().any(|r| {
                r.permissions.contains('x')
                    && address.0 >= r.start.0
                    && address.0 - r.start.0 < r.size
            })
        });
        self.symbols.push(Symbol {
            index: index as usize,
            table: "exports".into(),
            name,
            location: address.map(|address| Location {
                space: "virtual".into(),
                address,
            }),
            size: 0,
            kind: if forward_to.is_some() {
                "forwarder"
            } else if address.is_none() {
                "unavailable_export"
            } else if executable {
                "function"
            } else {
                "data"
            }
            .into(),
            scope: "dynamic".into(),
            undefined: address.is_none(),
            weak: false,
            ordinal: Some(ordinal),
            forward_to,
        });
        Ok(())
    }
}
pub(super) fn tables(
    file: &object::File<'_>,
    regions: &[Region],
    symbols: &mut Vec<Symbol>,
    imports: &mut Vec<Import>,
    relocations: &mut Vec<Relocation>,
    budget: &mut Budget,
) -> Result<()> {
    let known = symbols
        .iter()
        .map(|s| (s.name.clone(), s.location.as_ref().map(|l| l.address)))
        .collect();
    let mut sink = Sink {
        regions,
        symbols,
        imports,
        budget,
        known,
    };
    macro_rules! tables {
        ($pe:expr,$headers:ty,$width:expr) => {{
            let pe = $pe;
            let base = pe.relative_address_base();
            if let Some(table) = pe.export_table().map_err(format_error)? {
                if table.addresses().len() > sink.budget.max_entries
                    || table.name_pointers().len() > sink.budget.max_entries
                {
                    return Err(Error::new(
                        "metadata_limit",
                        "PE export table exceeds entry budget",
                    ));
                }
                let mut named = BTreeSet::new();
                for (pointer, index) in table.name_iter() {
                    sink.export(
                        table.name_from_pointer(pointer).map_err(format_error)?,
                        index as u32,
                        &table,
                        base,
                    )?;
                    named.insert(index as u32);
                }
                for (index, rva) in table.addresses().iter().enumerate() {
                    if rva.get(LE) != 0 && !named.contains(&(index as u32)) {
                        let ordinal = table
                            .ordinal_base()
                            .checked_add(index as u32)
                            .ok_or_else(|| Error::new("pe_export_range", "ordinal overflows"))?;
                        sink.export(format!("#{ordinal}").as_bytes(), index as u32, &table, base)?;
                    }
                }
            }
            let sections = pe.section_table();
            if let Some(mut blocks) = pe
                .data_directories()
                .relocation_blocks(pe.data(), &sections)
                .map_err(format_error)?
            {
                while let Some(block) = blocks.next().map_err(format_error)? {
                    sink.budget.entry()?;
                    if block.virtual_address() & 4095 != 0 {
                        return Err(Error::new(
                            "pe_relocation_range",
                            "base relocation page is not aligned",
                        ));
                    }
                    for value in block {
                        sink.budget.entry()?;
                        if value.typ == 0 {
                            continue;
                        }
                        if value.typ == 4 {
                            return Err(Error::new(
                                "unsupported_fixup",
                                "PE HIGHADJ relocation pairs are unavailable",
                            ));
                        }
                        let (operation, bits) = match value.typ {
                            10 => (Some(crate::rebase::Operation::AddSlide64), 64),
                            3 => (Some(crate::rebase::Operation::AddSlide32), 32),
                            _ => (None, 0),
                        };
                        let address =
                            base.checked_add(value.virtual_address as u64)
                                .ok_or_else(|| {
                                    Error::new(
                                        "pe_relocation_range",
                                        "base relocation address overflows",
                                    )
                                })?;
                        let count = if bits == 0 { 1 } else { bits / 8 };
                        if !sink.regions.iter().any(|r| {
                            address >= r.start.0
                                && (address - r.start.0)
                                    .checked_add(count)
                                    .is_some_and(|end| end <= r.size)
                        }) {
                            return Err(Error::new(
                                "pe_relocation_range",
                                "base relocation is outside the mapped image",
                            ));
                        }
                        relocations.push(Relocation {
                            location: Location {
                                space: "virtual".into(),
                                address: Address(address),
                            },
                            kind: "base_relative".into(),
                            encoding: "generic".into(),
                            bits: bits as u8,
                            target: "image-base".into(),
                            addend: "0".into(),
                            implicit_addend: true,
                            flags: format!("PE base relocation type{}", value.typ),
                            operation,
                            resolution: None,
                        });
                    }
                }
            }
            if let Some(table) = pe.import_table().map_err(format_error)? {
                let mut descriptors = table.descriptors().map_err(format_error)?;
                while let Some(descriptor) = descriptors.next().map_err(format_error)? {
                    sink.budget.entry()?;
                    let library = table.name(descriptor.name.get(LE)).map_err(format_error)?;
                    // Validate even empty descriptors without building an unbounded import Vec.
                    sink.budget.name(library)?;
                    let iat = descriptor.first_thunk.get(LE);
                    if iat == 0 {
                        return Err(Error::new("pe_import_range", "import descriptor lacks IAT"));
                    }
                    let lookup = if descriptor.original_first_thunk.get(LE) == 0 {
                        iat
                    } else {
                        descriptor.original_first_thunk.get(LE)
                    };
                    let mut thunks = table.thunks(lookup).map_err(format_error)?;
                    let mut index = 0u64;
                    while let Some(thunk) = thunks.next::<$headers>().map_err(format_error)? {
                        sink.budget.entry()?;
                        let ordinal = thunk.is_ordinal().then(|| thunk.ordinal());
                        let name = if let Some(ordinal) = ordinal {
                            format!("#{ordinal}")
                        } else {
                            let (_, name) =
                                table.hint_name(thunk.address()).map_err(format_error)?;
                            sink.budget.name(name)?
                        };
                        let address = base
                            .checked_add(iat as u64)
                            .and_then(|a| {
                                index
                                    .checked_mul($width)
                                    .and_then(|offset| a.checked_add(offset))
                            })
                            .ok_or_else(|| {
                                Error::new("pe_import_range", "IAT address overflows")
                            })?;
                        if !sink.regions.iter().any(|r| {
                            address >= r.start.0
                                && (address - r.start.0)
                                    .checked_add($width)
                                    .is_some_and(|end| end <= r.size)
                        }) {
                            return Err(Error::new(
                                "pe_import_range",
                                "IAT slot is outside the mapped image",
                            ));
                        }
                        sink.imports.push(Import {
                            name,
                            library: sink.budget.name(library)?,
                            ordinal,
                            slot: Some(Location {
                                space: "virtual".into(),
                                address: Address(address),
                            }),
                        });
                        index += 1;
                    }
                }
            }
        }};
    }
    match file {
        object::File::Pe64(pe) => tables!(pe, object::pe::ImageNtHeaders64, 8),
        object::File::Pe32(pe) => tables!(pe, object::pe::ImageNtHeaders32, 4),
        _ => return Err(Error::new("format_error", "PE table reader requires PE")),
    }
    Ok(())
}
