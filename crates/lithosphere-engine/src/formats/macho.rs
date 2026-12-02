//! Bounded dyld streams and chained pointers from Apple's loader/fixup headers.
//! Parsing never loads a host library or treats a bind/authentication as resolved.
use super::*;
use std::collections::BTreeSet;

fn bad(message: &str) -> Error {
    Error::new("macho_fixup", message)
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| bad("fixup address overflows"))
}
fn range(data: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = add(offset, size)?;
    data.get(
        usize::try_from(offset).map_err(|_| bad("offset exceeds host"))?
            ..usize::try_from(end).map_err(|_| bad("extent exceeds host"))?,
    )
    .ok_or_else(|| bad("truncated dyld metadata"))
}
fn u16le(data: &[u8], at: u64) -> Result<u16> {
    Ok(u16::from_le_bytes(range(data, at, 2)?.try_into().unwrap()))
}
fn u32le(data: &[u8], at: u64) -> Result<u32> {
    Ok(u32::from_le_bytes(range(data, at, 4)?.try_into().unwrap()))
}
fn u64le(data: &[u8], at: u64) -> Result<u64> {
    Ok(u64::from_le_bytes(range(data, at, 8)?.try_into().unwrap()))
}
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8> {
        let value = *self
            .data
            .get(self.at)
            .ok_or_else(|| bad("truncated dyld stream"))?;
        self.at += 1;
        Ok(value)
    }
    fn uleb(&mut self) -> Result<u64> {
        let mut n = 0u64;
        for shift in (0..70).step_by(7) {
            let b = self.byte()?;
            if shift == 63 && b & 0x7e != 0 {
                return Err(bad("ULEB exceeds64 bits"));
            }
            n |= ((b & 127) as u64) << shift;
            if b & 128 == 0 {
                return Ok(n);
            }
        }
        Err(bad("unterminated ULEB"))
    }
    fn sleb(&mut self) -> Result<i64> {
        let mut n = 0i128;
        for shift in (0..70).step_by(7) {
            let b = self.byte()?;
            n |= ((b & 127) as i128) << shift;
            if b & 128 == 0 {
                if b & 64 != 0 {
                    n |= (-1i128) << (shift + 7);
                }
                return i64::try_from(n).map_err(|_| bad("SLEB exceeds64 bits"));
            }
        }
        Err(bad("unterminated SLEB"))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let tail = self
            .data
            .get(self.at..)
            .ok_or_else(|| bad("string offset exceeds stream"))?;
        let n = tail
            .iter()
            .take(4097)
            .position(|b| *b == 0)
            .ok_or_else(|| bad("unterminated or oversized dyld name"))?;
        self.at += n + 1;
        Ok(&tail[..n])
    }
}
#[derive(Clone)]
struct Segment {
    address: u64,
    size: u64,
    offset: u64,
    file_size: u64,
    executable: bool,
}
#[derive(Clone)]
struct Binding {
    name: String,
    library: String,
    addend: i64,
    symbol_flags: u8,
}
struct Sink<'a> {
    data: &'a [u8],
    segments: Vec<Segment>,
    libraries: Vec<String>,
    base: u64,
    budget: &'a mut Budget,
    relocations: &'a mut Vec<Relocation>,
    imports: &'a mut Vec<Import>,
    symbols: &'a mut Vec<Symbol>,
    seen: BTreeSet<u64>,
}
impl Sink<'_> {
    fn exports(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut stack = vec![(0u64, String::new())];
        let mut seen = BTreeSet::new();
        let mut known: BTreeSet<_> = self
            .symbols
            .iter()
            .map(|s| (s.name.clone(), s.location.as_ref().map(|l| l.address)))
            .collect();
        while let Some((offset, prefix)) = stack.pop() {
            self.budget.entry()?;
            if !seen.insert(offset) {
                return Err(bad("export trie cycles or aliases a node"));
            }
            let mut c = Cursor {
                data,
                at: usize::try_from(offset).map_err(|_| bad("export offset exceeds host"))?,
            };
            let length = c.uleb()?;
            let terminal = range(data, c.at as u64, length)?;
            c.at = usize::try_from(add(c.at as u64, length)?)
                .map_err(|_| bad("export terminal exceeds host"))?;
            if !terminal.is_empty() {
                let mut t = Cursor {
                    data: terminal,
                    at: 0,
                };
                let flags = t.uleb()?;
                if flags & !0x3f != 0 || flags & 3 == 3 {
                    return Err(bad("unsupported export terminal flags"));
                }
                let (location, forward_to, kind) = if flags & 8 != 0 {
                    let ordinal =
                        i64::try_from(t.uleb()?).map_err(|_| bad("reexport ordinal overflows"))?;
                    let name = t.string()?;
                    let imported = if name.is_empty() {
                        prefix.clone()
                    } else {
                        self.budget.name(name)?
                    };
                    (
                        None,
                        Some(format!("{}:{imported}", self.library(ordinal)?)),
                        "forwarder",
                    )
                } else {
                    let value = t.uleb()?;
                    let absolute = flags & 3 == 2;
                    let address = if absolute {
                        value
                    } else {
                        add(self.base, value)?
                    };
                    if flags & 0x10 != 0 {
                        t.uleb()?;
                    }
                    let kind = if flags & 3 == 1 {
                        "threadlocal"
                    } else if flags & 0x10 != 0 {
                        "resolver"
                    } else if self.segments.iter().any(|s| {
                        s.executable && address >= s.address && address - s.address < s.size
                    }) {
                        "function"
                    } else {
                        "data"
                    };
                    (
                        Some(Location {
                            space: if absolute { "absolute" } else { "virtual" }.into(),
                            address: Address(address),
                        }),
                        None,
                        kind,
                    )
                };
                if t.at != terminal.len() {
                    return Err(bad("unsupported trailing export terminal data"));
                }
                let name = self.budget.name(prefix.as_bytes())?;
                if known.insert((name.clone(), location.as_ref().map(|l| l.address))) {
                    self.symbols.push(Symbol {
                        index: self.symbols.len(),
                        table: "dyld-exports".into(),
                        name,
                        undefined: location.is_none(),
                        location,
                        size: 0,
                        kind: kind.into(),
                        scope: "dynamic".into(),
                        weak: flags & 4 != 0,
                        ordinal: None,
                        forward_to,
                    });
                }
            }
            let children = c.byte()?;
            for _ in 0..children {
                self.budget.entry()?;
                let suffix = c.string()?;
                if suffix.is_empty() {
                    return Err(bad("empty export trie edge"));
                }
                let mut name = prefix.clone();
                name.push_str(&String::from_utf8_lossy(suffix));
                let name = self.budget.name(name.as_bytes())?;
                let child = c.uleb()?;
                if child >= data.len() as u64 {
                    return Err(bad("export child exceeds trie"));
                }
                stack.push((child, name));
            }
        }
        Ok(())
    }
    fn library(&self, ordinal: i64) -> Result<String> {
        match ordinal {
            0 => Ok("self".into()),
            -1 => Ok("main-executable".into()),
            -2 => Ok("flat-lookup".into()),
            -3 => Ok("weak-lookup".into()),
            n if n > 0 => self
                .libraries
                .get((n - 1) as usize)
                .cloned()
                .ok_or_else(|| bad("library ordinal exceeds load commands")),
            _ => Err(bad("unsupported special library ordinal")),
        }
    }
    fn slot(&self, segment: usize, offset: u64, width: u64) -> Result<(u64, u64)> {
        let s = self
            .segments
            .get(segment)
            .ok_or_else(|| bad("segment ordinal exceeds load commands"))?;
        if add(offset, width)? > s.size || add(offset, width)? > s.file_size {
            return Err(bad("fixup exceeds file-backed segment"));
        }
        let file = add(s.offset, offset)?;
        range(self.data, file, width)?;
        Ok((add(s.address, offset)?, file))
    }
    #[allow(clippy::too_many_arguments)] // One explicit dyld record, shared by both encodings.
    fn emit(
        &mut self,
        segment: usize,
        offset: u64,
        width: u8,
        operation: Option<crate::rebase::Operation>,
        binding: Option<&Binding>,
        extra: i64,
        flags: String,
    ) -> Result<()> {
        self.budget.entry()?;
        let (address, _) = self.slot(segment, offset, u64::from(width) / 8)?;
        if binding.is_none() && !self.seen.insert(address) {
            return Err(bad("duplicate dyld fixup slot"));
        }
        let target = if let Some(binding) = binding {
            self.imports.push(Import {
                name: self.budget.name(binding.name.as_bytes())?,
                library: self.budget.name(binding.library.as_bytes())?,
                ordinal: None,
                slot: Some(Location {
                    space: "virtual".into(),
                    address: Address(address),
                }),
            });
            binding.name.clone()
        } else {
            "image-base".into()
        };
        let flags = if let Some(binding) = binding {
            format!("{flags}; symbol_flags{}", binding.symbol_flags)
        } else {
            flags
        };
        self.relocations.push(Relocation {
            location: Location {
                space: "virtual".into(),
                address: Address(address),
            },
            kind: if binding.is_some() {
                "dyld_bind"
            } else {
                "dyld_rebase"
            }
            .into(),
            encoding: "dyld".into(),
            bits: width,
            target,
            addend: (binding.map_or(0, |b| b.addend) as i128 + extra as i128).to_string(),
            implicit_addend: true,
            flags,
            operation,
            resolution: None,
        });
        Ok(())
    }
    fn rebases(&mut self, data: &[u8]) -> Result<()> {
        let mut c = Cursor { data, at: 0 };
        let (mut segment, mut offset, mut typ) = (usize::MAX, 0u64, 0u8);
        while c.at < data.len() {
            self.budget.entry()?;
            let b = c.byte()?;
            let imm = b & 15;
            let (count, skip) = match b & 0xf0 {
                0 => return Ok(()),
                0x10 => {
                    typ = imm;
                    continue;
                }
                0x20 => {
                    segment = imm as usize;
                    offset = c.uleb()?;
                    continue;
                }
                0x30 => {
                    offset = add(offset, c.uleb()?)?;
                    continue;
                }
                0x40 => {
                    offset = add(offset, u64::from(imm) * 8)?;
                    continue;
                }
                0x50 => (u64::from(imm), 0),
                0x60 => (c.uleb()?, 0),
                0x70 => (1, c.uleb()?),
                0x80 => (c.uleb()?, c.uleb()?),
                _ => return Err(bad("unsupported dyld rebase opcode")),
            };
            if count > self.budget.max_entries as u64 {
                return Err(bad("rebase repetition exceeds budget"));
            }
            for _ in 0..count {
                let (operation, width) = match typ {
                    1 => (Some(crate::rebase::Operation::AddSlide64), 64),
                    2 => (Some(crate::rebase::Operation::AddSlide32), 32),
                    3 => (None, 32),
                    _ => return Err(bad("unsupported dyld rebase type")),
                };
                self.emit(
                    segment,
                    offset,
                    width,
                    operation,
                    None,
                    0,
                    format!("legacy rebase type{typ}"),
                )?;
                offset = add(offset, add(8, skip)?)?;
            }
        }
        Ok(())
    }
    fn binds(&mut self, data: &[u8], lazy: bool) -> Result<()> {
        let mut c = Cursor { data, at: 0 };
        let (mut segment, mut offset, mut typ, mut ordinal, mut name, mut addend) =
            (usize::MAX, 0u64, 1u8, 0i64, String::new(), 0i64);
        let mut symbol_flags = 0;
        while c.at < data.len() {
            self.budget.entry()?;
            let b = c.byte()?;
            let imm = b & 15;
            let (count, skip) = match b & 0xf0 {
                0 => {
                    if !lazy {
                        return Ok(());
                    }
                    segment = usize::MAX;
                    offset = 0;
                    typ = 1;
                    ordinal = 0;
                    name.clear();
                    addend = 0;
                    symbol_flags = 0;
                    continue;
                }
                0x10 => {
                    ordinal = imm as i64;
                    continue;
                }
                0x20 => {
                    ordinal =
                        i64::try_from(c.uleb()?).map_err(|_| bad("library ordinal overflows"))?;
                    continue;
                }
                0x30 => {
                    ordinal = if imm == 0 {
                        0
                    } else {
                        (imm | 0xf0) as i8 as i64
                    };
                    continue;
                }
                0x40 => {
                    name = self.budget.name(c.string()?)?;
                    symbol_flags = imm;
                    continue;
                }
                0x50 => {
                    typ = imm;
                    continue;
                }
                0x60 => {
                    addend = c.sleb()?;
                    continue;
                }
                0x70 => {
                    segment = imm as usize;
                    offset = c.uleb()?;
                    continue;
                }
                0x80 => {
                    offset = add(offset, c.uleb()?)?;
                    continue;
                }
                0x90 => (1, 0),
                0xa0 => (1, c.uleb()?),
                0xb0 => (1, u64::from(imm) * 8),
                0xc0 => (c.uleb()?, c.uleb()?),
                _ => {
                    return Err(bad(
                        "unsupported dyld bind opcode (including threaded binding)",
                    ))
                }
            };
            if count > self.budget.max_entries as u64 || name.is_empty() {
                return Err(bad("invalid bind name/count"));
            }
            let width = match typ {
                1 => 64,
                2 | 3 => 32,
                _ => return Err(bad("unsupported dyld bind type")),
            };
            let binding = Binding {
                name: name.clone(),
                library: self.library(ordinal)?,
                addend,
                symbol_flags,
            };
            for _ in 0..count {
                self.emit(
                    segment,
                    offset,
                    width,
                    None,
                    Some(&binding),
                    0,
                    format!("legacy bind type{typ}; lazy{lazy}"),
                )?;
                offset = add(offset, add(8, skip)?)?;
            }
        }
        Ok(())
    }
    fn chained(&mut self, data: &[u8]) -> Result<()> {
        if u32le(data, 0)? != 0 || u32le(data, 24)? != 0 {
            return Err(bad(
                "unsupported chained header version or compressed symbols",
            ));
        }
        let starts = u32le(data, 4)? as u64;
        let imports = u32le(data, 8)? as u64;
        let names = u32le(data, 12)? as u64;
        let count = u32le(data, 16)? as u64;
        let format = u32le(data, 20)?;
        if count > self.budget.max_entries as u64 {
            return Err(bad("chained import count exceeds budget"));
        }
        let stride = match format {
            1 => 4,
            2 => 8,
            3 => 16,
            _ => return Err(bad("unsupported chained import format")),
        };
        range(data, imports, count * stride)?;
        let mut bindings = Vec::new();
        for i in 0..count {
            self.budget.entry()?;
            let at = imports + i * stride;
            let (ordinal, name_offset, addend) = if format == 3 {
                let bits = u64le(data, at)?;
                if (bits >> 17) & 0x7fff != 0 {
                    return Err(bad("reserved chained import bits are set"));
                }
                (
                    if bits as u16 > 0xfff0 {
                        (bits as u16) as i64 - 65536
                    } else {
                        (bits as u16) as i64
                    },
                    bits >> 32,
                    u64le(data, at + 8)? as i64,
                )
            } else {
                let bits = u32le(data, at)?;
                (
                    if bits as u8 > 0xf0 {
                        (bits as u8) as i64 - 256
                    } else {
                        (bits as u8) as i64
                    },
                    (bits >> 9) as u64,
                    if format == 2 {
                        u32le(data, at + 4)? as i32 as i64
                    } else {
                        0
                    },
                )
            };
            let mut c = Cursor {
                data,
                at: usize::try_from(add(names, name_offset)?)
                    .map_err(|_| bad("chained name offset exceeds host"))?,
            };
            let library = self.library(ordinal)?;
            let library = self.budget.name(library.as_bytes())?;
            bindings.push(Binding {
                name: self.budget.name(c.string()?)?,
                library,
                addend,
                symbol_flags: if format == 3 {
                    ((u64le(data, at)? >> 16) & 1) as u8
                } else {
                    ((u32le(data, at)? >> 8) & 1) as u8
                },
            });
        }
        let segments = u32le(data, starts)? as usize;
        if segments > self.segments.len() {
            return Err(bad("chained segment count exceeds load commands"));
        }
        range(data, add(starts, 4)?, segments as u64 * 4)?;
        for segment in 0..segments {
            self.budget.entry()?;
            let relative = u32le(data, starts + 4 + segment as u64 * 4)? as u64;
            if relative == 0 {
                continue;
            }
            let at = add(starts, relative)?;
            let size = u32le(data, at)? as u64;
            let block = range(data, at, size)?;
            if size < 22 {
                return Err(bad("chained segment header is truncated"));
            }
            let page_size = u16le(block, 4)? as u64;
            let pointer_format = u16le(block, 6)?;
            let segment_offset = u64le(block, 8)?;
            let pages = u16le(block, 20)? as u64;
            if !matches!(page_size, 4096 | 16384)
                || !matches!(pointer_format, 1 | 2 | 6 | 9 | 12)
                || segment_offset
                    != self.segments[segment]
                        .address
                        .checked_sub(self.base)
                        .ok_or_else(|| bad("chained segment precedes image base"))?
            {
                return Err(bad(
                    "unsupported chained pointer format/page/segment offset",
                ));
            }
            range(block, 22, pages * 2)?;
            for page in 0..pages {
                self.budget.entry()?;
                let first = u16le(block, 22 + page * 2)?;
                if first == 0xffff {
                    continue;
                }
                let mut starts = Vec::new();
                if first & 0x8000 != 0 {
                    let mut index = (first & 0x7fff) as u64;
                    loop {
                        self.budget.entry()?;
                        if index < pages {
                            return Err(bad("chained overflow list overlaps page starts"));
                        }
                        let value = u16le(block, 22 + index * 2)?;
                        starts.push((value & 0x7fff) as u64);
                        if value & 0x8000 != 0 {
                            break;
                        }
                        index += 1;
                    }
                } else {
                    starts.push(first as u64)
                }
                for mut within in starts {
                    loop {
                        if add(within, 8)? > page_size {
                            return Err(bad("chained slot leaves its page"));
                        }
                        let offset = add(page * page_size, within)?;
                        let (_, file) = self.slot(segment, offset, 8)?;
                        let raw = u64le(self.data, file)?;
                        let arm = !matches!(pointer_format, 2 | 6);
                        let next = if arm {
                            (raw >> 51) & 0x7ff
                        } else {
                            (raw >> 51) & 0xfff
                        };
                        let bind = raw & (1u64 << if arm { 62 } else { 63 }) != 0;
                        let auth = arm && raw >> 63 != 0;
                        let (operation, binding, extra) = if bind {
                            let index = (raw
                                & if pointer_format == 12 {
                                    0xff_ffff
                                } else if arm {
                                    0xffff
                                } else {
                                    0xff_ffff
                                }) as usize;
                            let binding = bindings
                                .get(index)
                                .ok_or_else(|| bad("chained bind ordinal exceeds import table"))?;
                            let extra = if auth {
                                0
                            } else if arm {
                                ((((raw >> 32) & 0x7ffff) as i64) << 45) >> 45
                            } else {
                                ((raw >> 24) as u8) as i8 as i64
                            };
                            (None, Some(binding), extra)
                        } else if auth {
                            (None, None, 0)
                        } else {
                            let op = match pointer_format {
                                2 => crate::rebase::Operation::Chained64,
                                6 => crate::rebase::Operation::Chained64Offset,
                                1 => crate::rebase::Operation::ChainedArm64e,
                                9 | 12 => crate::rebase::Operation::ChainedArm64eOffset,
                                _ => unreachable!(),
                            };
                            if !arm && (raw >> 44) & 127 != 0 {
                                return Err(bad("reserved chained pointer bits are set"));
                            }
                            (Some(op), None, 0)
                        };
                        // Borrowed import table entries are local, never host-resolved.
                        self.emit(segment,offset,64,operation,binding,extra,format!("chained format{pointer_format}; authenticated{auth}; raw{raw:016x}"))?;
                        if next == 0 {
                            break;
                        }
                        within = add(within, next * if arm { 8 } else { 4 })?;
                    }
                }
            }
        }
        Ok(())
    }
}

pub(super) fn tables(
    data: &[u8],
    info: &ImageInfo,
    relocations: &mut Vec<Relocation>,
    imports: &mut Vec<Import>,
    symbols: &mut Vec<Symbol>,
    budget: &mut Budget,
) -> Result<bool> {
    if info.relocatable {
        return Ok(false);
    }
    if info.bits != 64 || info.endianness != "little" {
        return Ok(false);
    }
    let n = u32le(data, 16)? as usize;
    let commands = u32le(data, 20)? as u64;
    range(data, 32, commands)?;
    let mut at = 32u64;
    let mut sink = Sink {
        data,
        segments: Vec::new(),
        libraries: Vec::new(),
        base: info.load_base.unwrap_or_default().0,
        budget,
        relocations,
        imports,
        symbols,
        seen: BTreeSet::new(),
    };
    let mut legacy = None;
    let mut chains = None;
    let mut exports = None;
    for _ in 0..n {
        sink.budget.entry()?;
        let cmd = u32le(data, at)?;
        let size = u32le(data, at + 4)? as u64;
        if size < 8 || !size.is_multiple_of(8) || add(at, size)? > 32 + commands {
            return Err(bad("invalid load command extent"));
        }
        let command = range(data, at, size)?;
        match cmd {
            0x19 => {
                if size < 72 {
                    return Err(bad("truncated segment command"));
                }
                sink.segments.push(Segment {
                    address: u64le(command, 24)?,
                    size: u64le(command, 32)?,
                    offset: u64le(command, 40)?,
                    file_size: u64le(command, 48)?,
                    executable: u32le(command, 60)? & 4 != 0,
                });
            }
            0xc | 0x80000018 | 0x8000001f | 0x80000023 | 0x20 => {
                let offset = u32le(command, 8)? as usize;
                let mut c = Cursor {
                    data: command,
                    at: offset,
                };
                sink.libraries.push(sink.budget.name(c.string()?)?);
            }
            0x22 | 0x80000022 => {
                if legacy.replace(command).is_some() {
                    return Err(bad("duplicate dyld info command"));
                }
                let size = u32le(command, 44)? as u64;
                if size != 0
                    && exports
                        .replace((u32le(command, 40)? as u64, size))
                        .is_some()
                {
                    return Err(bad("duplicate export trie"));
                }
            }
            0x80000034 => {
                if chains.replace(command).is_some() {
                    return Err(bad("duplicate chained fixup command"));
                }
            }
            0x80000033 => {
                let size = u32le(command, 12)? as u64;
                if size != 0 && exports.replace((u32le(command, 8)? as u64, size)).is_some() {
                    return Err(bad("duplicate export trie"));
                }
            }
            _ => {}
        }
        at = add(at, size)?;
    }
    if at != 32 + commands {
        return Err(bad("load command count/size mismatch"));
    }
    if let Some(command) = legacy {
        for (field, kind) in [(8, 0), (16, 1), (24, 1), (32, 2)] {
            let offset = u32le(command, field)? as u64;
            let size = u32le(command, field + 4)? as u64;
            if size > sink.budget.max_bytes as u64 {
                return Err(bad("dyld stream exceeds metadata budget"));
            }
            let stream = range(data, offset, size)?;
            if kind == 0 {
                sink.rebases(stream)?
            } else {
                sink.binds(stream, kind == 2)?
            }
        }
    }
    if let Some(command) = chains {
        let offset = u32le(command, 8)? as u64;
        let size = u32le(command, 12)? as u64;
        if size > sink.budget.max_bytes as u64 {
            return Err(bad("chained metadata exceeds budget"));
        }
        sink.chained(range(data, offset, size)?)?;
    }
    if let Some((offset, size)) = exports {
        if size > sink.budget.max_bytes as u64 {
            return Err(bad("export trie exceeds metadata budget"));
        }
        sink.exports(range(data, offset, size)?)?;
    }
    Ok(u32le(data, 24)? & 0x200000 != 0 || matches!(u32le(data, 12)?, 6 | 8))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn image(chain: Option<(u16, u64)>, stream: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        let commands = 72 + if chain.is_some() { 16 } else { 48 };
        for (at, value) in [
            (0, 0xfeedfacfu32),
            (4, 0x01000007),
            (8, 3),
            (12, 2),
            (16, 2),
            (20, commands),
            (24, 0x200000),
            (32, 0x19),
            (36, 72),
            (88, 3),
            (92, 3),
        ] {
            b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        b[40..46].copy_from_slice(b"__DATA");
        for (at, value) in [(56, 0x1000u64), (64, 4096), (72, 0), (80, 4096)] {
            b[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let cmd = 104;
        if let Some((format, raw)) = chain {
            for (at, value) in [
                (cmd, 0x80000034u32),
                (cmd + 4, 16),
                (cmd + 8, 1024),
                (cmd + 12, 60),
                (1028, 28),
                (1032, 60),
                (1036, 60),
                (1044, 1),
                (1052, 1),
                (1056, 8),
                (1060, 24),
            ] {
                b[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            for (at, value) in [(1064, 4096u16), (1066, format), (1080, 1), (1082, 512)] {
                b[at..at + 2].copy_from_slice(&value.to_le_bytes());
            }
            b[512..520].copy_from_slice(&raw.to_le_bytes());
        } else {
            for (at, value) in [
                (cmd, 0x80000022u32),
                (cmd + 4, 48),
                (cmd + 8, 1024),
                (cmd + 12, stream.len() as u32),
            ] {
                b[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            b[1024..1024 + stream.len()].copy_from_slice(stream);
            b[512..520].copy_from_slice(&0x1800u64.to_le_bytes());
        }
        b
    }
    fn load(bytes: Vec<u8>) -> Result<Image> {
        Image::from_bytes_with_options(
            bytes,
            None,
            LoadOptions {
                image_base: Some(Address(0x2000)),
                ..Default::default()
            },
            Limits::default(),
        )
    }
    #[test]
    fn legacy_and_chained_pointers_rebase_through_actual_loader_without_patching_source() {
        for bytes in [
            image(None, &[0x11, 0x20, 0x80, 4, 0x51, 0]),
            image(Some((2, 0x1800)), &[]),
            image(Some((6, 0x800)), &[]),
        ] {
            let original = bytes.clone();
            let loaded = load(bytes).unwrap();
            assert_eq!(
                loaded
                    .read_memory(
                        &Location {
                            space: "virtual".into(),
                            address: Address(0x2200)
                        },
                        8
                    )
                    .unwrap()
                    .hex,
                crate::hex(&0x2800u64.to_le_bytes())
            );
            assert_eq!(loaded.bytes, original);
            assert!(loaded.info.relocations_applied);
            assert_eq!(loaded.info.rebase.as_ref().unwrap().applied, 1);
        }
    }
    #[test]
    fn authenticated_chains_remain_encoded_and_unresolved() {
        let raw = (1u64 << 63) | 0x800;
        let loaded = load(image(Some((9, raw)), &[])).unwrap();
        assert!(!loaded.info.relocations_applied);
        assert!(!loaded.relocations[0].is_applied());
        assert!(loaded.relocations[0].flags.contains("authenticatedtrue"));
        let protection = crate::protection::import(&loaded, &|| false).unwrap();
        let auth = protection
            .features
            .iter()
            .find(|f| f.name == "authenticated_pointer_fixup")
            .unwrap();
        assert_eq!(auth.details["applied"], false);
        assert!(auth.runtime_enforced.is_none());
        assert_eq!(auth.location.as_ref().unwrap().address, Address(0x2200));
        assert_eq!(
            loaded
                .read_memory(
                    &Location {
                        space: "virtual".into(),
                        address: Address(0x2200)
                    },
                    8
                )
                .unwrap()
                .hex,
            crate::hex(&raw.to_le_bytes())
        );
    }
    #[test]
    fn malformed_rebase_streams_are_bounded_and_never_silently_accepted() {
        for stream in [
            vec![0x11, 0x20, 0x80],
            vec![0x11, 0x20, 0x80, 4, 0x51, 0x20, 0x80, 4, 0x51],
            vec![
                0x11, 0x60, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1,
            ],
        ] {
            assert_eq!(load(image(None, &stream)).unwrap_err().code, "macho_fixup");
        }
        let mut truncated = image(Some((2, 0x1800)), &[]);
        truncated[1082..1084].copy_from_slice(&4092u16.to_le_bytes());
        assert_eq!(load(truncated).unwrap_err().code, "macho_fixup");
    }
    #[test]
    fn leb_decoding_preserves_extremes_and_rejects_overflow() {
        assert_eq!(
            Cursor {
                data: &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
                at: 0
            }
            .uleb()
            .unwrap(),
            u64::MAX
        );
        assert_eq!(
            Cursor {
                data: &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f],
                at: 0
            }
            .sleb()
            .unwrap(),
            i64::MIN
        );
        assert!(Cursor {
            data: &[0xff; 10],
            at: 0
        }
        .uleb()
        .is_err());
    }
    #[test]
    fn unresolved_weak_bindings_retain_flags_and_slot_identity() {
        let data = vec![0u8; 4096];
        let mut relocations = vec![];
        let mut imports = vec![];
        let mut symbols = vec![];
        let mut budget = Budget {
            entries: 0,
            bytes: 0,
            max_entries: 100,
            max_bytes: 4096,
        };
        let mut sink = Sink {
            data: &data,
            segments: vec![Segment {
                address: 0x1000,
                size: 4096,
                offset: 0,
                file_size: 4096,
                executable: false,
            }],
            libraries: vec![],
            base: 0x1000,
            budget: &mut budget,
            relocations: &mut relocations,
            imports: &mut imports,
            symbols: &mut symbols,
            seen: BTreeSet::new(),
        };
        sink.binds(&[0x3e, 0x41, b'_', b'f', 0, 0x70, 0x80, 4, 0x90, 0], false)
            .unwrap();
        assert_eq!(imports[0].library, "flat-lookup");
        assert_eq!(imports[0].slot.as_ref().unwrap().address, Address(0x1200));
        assert!(relocations[0].flags.contains("symbol_flags1"));
        assert!(relocations[0].operation.is_none());
    }
    #[test]
    fn copied_chained_library_names_are_charged_to_metadata_budget() {
        let mut data = vec![0u8; 64];
        for (at, value) in [
            (4, 40u32),
            (8, 28),
            (12, 36),
            (16, 2),
            (20, 1),
            (28, 1),
            (32, 1),
        ] {
            data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        data[36..39].copy_from_slice(b"_x\0");
        let (mut relocations, mut imports, mut symbols) = (vec![], vec![], vec![]);
        let mut budget = Budget {
            entries: 0,
            bytes: 0,
            max_entries: 100,
            max_bytes: 350,
        };
        let mut sink = Sink {
            data: &data,
            segments: vec![],
            libraries: vec!["L".repeat(100)],
            base: 0,
            budget: &mut budget,
            relocations: &mut relocations,
            imports: &mut imports,
            symbols: &mut symbols,
            seen: BTreeSet::new(),
        };
        assert_eq!(sink.chained(&data).unwrap_err().code, "metadata_limit");
        assert!(imports.is_empty());
        assert!(relocations.is_empty());
    }
}
