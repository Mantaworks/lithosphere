//! Go1.26.5 linked Mach-O metadata. Never execute the compiler/runtime or infer C ABI.
use super::{metadata::Reader, *};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub(super) const PROFILE: &str = "go1.26.5-macho64-v1";
pub(super) struct Output {
    pub pass: Pass,
    pub records: Vec<Record>,
    pub complete: bool,
}
fn bad(message: &str) -> Error {
    Error::new("language_go_layout", message)
}
fn word(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn uint(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn row(kind: &str, name: String, at: u64, evidence: Vec<Evidence>) -> Record {
    Record {
        profile: PROFILE.into(),
        language: "go".into(),
        kind: kind.into(),
        status: "decoded".into(),
        name,
        at: Some(Reader::at(at)),
        related: vec![],
        details: BTreeMap::new(),
        evidence,
        limitations: vec![],
    }
}
struct Decoder<'a> {
    reader: Reader<'a>,
    records: Vec<Record>,
    max: usize,
    text_bytes: usize,
    types: u64,
    etypes: u64,
    queue: VecDeque<u64>,
    visited: BTreeSet<u64>,
    names: BTreeMap<u64, String>,
    functions: BTreeMap<u64, String>,
    files: BTreeMap<u64, String>,
    issues: Vec<String>,
    complete: bool,
}
impl Decoder<'_> {
    fn push(&mut self, mut r: Record) -> Result<()> {
        // Reader emits a mapped span immediately followed by its file span(s).
        // If one exact file span has identical bytes, retain that original once.
        // Applied fixups with different bytes always retain both representations.
        r.evidence = r
            .evidence
            .iter()
            .enumerate()
            .filter(|(i, e)| {
                !(e.source == "mapped_metadata_bytes"
                    && r.evidence
                        .get(i + 1)
                        .is_some_and(|next| next.source == "file_bytes" && next.hex == e.hex))
            })
            .map(|(_, e)| e.clone())
            .collect();
        let n = serde_json::to_vec(&r)
            .map_err(|e| bad(&e.to_string()))?
            .len();
        if self.records.len() >= self.max || self.text_bytes.saturating_add(n) > 8 * 1024 * 1024 {
            return Err(Error::new(
                "language_metadata_limit",
                "Go record/text budget reached",
            ));
        }
        self.text_bytes += n;
        self.records.push(r);
        Ok(())
    }
    fn unsupported(&mut self, at: u64, error: Error, evidence: Vec<Evidence>) -> Result<()> {
        if error.code == "cancelled" {
            return Err(error);
        }
        self.complete = false;
        if self.issues.len() < 32 {
            self.issues
                .push(format!("{}: {}", error.code, error.message));
        }
        let mut r = row(
            "unsupported_metadata",
            "Unsupported Go metadata".into(),
            at,
            evidence,
        );
        r.status = "unsupported".into();
        r.limitations
            .push(format!("{}: {}", error.code, error.message));
        match self.push(r) {
            Err(e) if e.code == "language_metadata_limit" => Ok(()),
            other => other,
        }
    }
    fn span(&self, at: u64, n: u64) -> Result<()> {
        if at < self.types || at.checked_add(n).is_none_or(|end| end > self.etypes) {
            return Err(bad("type/name reference is outside module type range"));
        }
        Ok(())
    }
    fn offset(&self, offset: i32) -> Result<u64> {
        if offset <= 0 {
            return Err(bad(
                "dynamic, negative or null type/name offset requires runtime resolution",
            ));
        }
        let at = Reader::add(self.types, offset as u64)?;
        self.span(at, 1)?;
        Ok(at)
    }
    fn varint(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<(u64, u64)> {
        let mut v = 0;
        for i in 0..10 {
            let b = self.reader.bytes(Reader::add(at, i)?, 1, &mut vec![])?[0];
            if i == 9 && b > 1 {
                return Err(bad("Go varint overflows uint64"));
            }
            v |= u64::from(b & 127) << (i * 7);
            if b & 128 == 0 {
                self.reader.bytes(at, (i + 1) as usize, e)?;
                return Ok((v, i + 1));
            }
        }
        Err(bad("unterminated Go varint"))
    }
    fn name(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<String> {
        self.span(at, 2)?;
        let flags = self.reader.bytes(at, 1, e)?[0];
        if flags & !15 != 0 {
            return Err(bad("unknown Go encoded Name flags"));
        }
        let (n, count) = self.varint(Reader::add(at, 1)?, e)?;
        if n > 4095 {
            return Err(Error::new(
                "language_metadata_limit",
                "Go type name exceeds4095bytes",
            ));
        }
        let text = Reader::add(at, 1 + count)?;
        self.span(text, n)?;
        String::from_utf8(self.reader.bytes(text, n as usize, e)?)
            .map_err(|_| bad("Go encoded Name is not UTF-8"))
    }
    fn enqueue(&mut self, at: u64) -> Result<()> {
        self.span(at, 48)?;
        if !self.visited.contains(&at) && !self.queue.contains(&at) {
            if self.queue.len() + self.visited.len() >= 8192 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "Go type graph exceeds8192nodes",
                ));
            }
            self.queue.push_back(at);
        }
        Ok(())
    }
    fn slice(b: &[u8], i: usize, limit: u64) -> Result<(u64, u64)> {
        let (p, n, cap) = (word(b, i), word(b, i + 8), word(b, i + 16));
        if n > limit || cap < n || cap > limit || (n != 0 && p == 0) {
            return Err(bad(
                "Go slice length/capacity/pointer is invalid or exceeds profile budget",
            ));
        }
        Ok((p, n))
    }
    fn code(&self, at: u64) -> bool {
        self.reader.image.regions.iter().any(|r| {
            r.space == "virtual"
                && r.permissions.contains('x')
                && at >= r.start.0
                && at - r.start.0 < r.file_size
        })
    }
    fn module(&mut self, header: u64, module: u64, e: &mut Vec<Evidence>) -> Result<()> {
        let h = self.reader.bytes(header, 72, e)?;
        if uint(&h, 0) != 0xfffffff1
            || h[4..6] != [0, 0]
            || h[7] != 8
            || h[6]
                != if self.reader.image.info.architecture == "aarch64" {
                    4
                } else {
                    1
                }
            || word(&h, 24) != 0
        {
            return Err(bad(
                "incompatible Go1.26.5 PC header; do not reuse older textStart rules",
            ));
        }
        let n = word(&h, 8);
        if n == 0 || n > 100000 {
            return Err(bad("invalid or oversized Go function count"));
        }
        let b = self.reader.bytes(module, 408, e)?;
        if word(&b, 0) != header {
            return Err(bad("module pcHeader does not match"));
        }
        for (field, offset) in [(8, 32), (32, 40), (56, 48), (80, 56), (104, 64)] {
            if word(&b, field) != Reader::add(header, word(&h, offset))? {
                return Err(bad("module slices disagree with PC header"));
            }
        }
        let (names, names_len) = Self::slice(&b, 8, 4 * 1024 * 1024)?;
        let (cutab, cu_len) = Self::slice(&b, 32, 1024 * 1024)?;
        let (filetab, file_len) = Self::slice(&b, 56, 4 * 1024 * 1024)?;
        let (pctab, pc_len) = Self::slice(&b, 80, 16 * 1024 * 1024)?;
        let (pcln, pcln_len) = Self::slice(&b, 104, 16 * 1024 * 1024)?;
        let (ftab, ftab_len) = Self::slice(&b, 128, 100001)?;
        let text = word(&b, 176);
        let etext = word(&b, 184);
        if ftab != pcln
            || ftab_len != n + 1
            || !self.code(text)
            || etext <= text
            || word(&b, 160) < text
            || word(&b, 168) >= etext
        {
            return Err(bad("Go text/function mappings disagree"));
        }
        let (textmap, text_count) = Self::slice(&b, 336, 1024)?;
        if text_count != 1 {
            return Err(bad(
                "split/multi-module Go text needs a separate supported mapping profile",
            ));
        }
        let map = self.reader.bytes(textmap, 24, e)?;
        if word(&map, 16) != text || word(&map, 0) != 0 || word(&map, 8) < etext - text {
            return Err(bad(
                "Go text mapping is not the supported contiguous image layout",
            ));
        }
        self.types = word(&b, 296);
        self.etypes = word(&b, 304);
        if self.types >= self.etypes {
            return Err(bad("Go module types are missing or unordered"));
        }
        let mut r = row("module", "Go1.26.5 module".into(), module, e.clone());
        for (k, v) in [
            ("functions", n.to_string()),
            ("text", format!("{text:#x}")),
            ("types", format!("{:#x}", self.types)),
            ("etypes", format!("{:#x}", self.etypes)),
            ("abi", "Go1.26.5 ABIInternal; assembly may use ABI0".into()),
            (
                "closure_context_register",
                if self.reader.image.info.architecture == "aarch64" {
                    "R26"
                } else {
                    "RDX"
                }
                .into(),
            ),
        ] {
            r.details.insert(k.into(), v);
        }
        r.limitations.push("ABIInternal is not the platform C ABI. Metadata does not reconstruct register assignment, stack maps, inlined scopes or capture/state layouts".into());
        self.push(r)?;
        let table_len = (n + 1)
            .checked_mul(8)
            .ok_or_else(|| bad("Go function table overflows"))?;
        if table_len > pcln_len {
            return Err(bad("Go function table exceeds pclntable"));
        }
        // Keep the whole function-name table once, without repeating its evidence in each row.
        let mut table_e = vec![];
        let table = self.reader.bytes(ftab, table_len as usize, &mut table_e)?;
        for i in 0..n as usize {
            check(self.reader.cancel)?;
            let off = u64::from(uint(&table, i * 8));
            let end = u64::from(uint(&table, (i + 1) * 8));
            let foff = u64::from(uint(&table, i * 8 + 4));
            if end <= off
                || Reader::add(text, end)? > etext
                || foff < table_len
                || foff.checked_add(44).is_none_or(|end| end > pcln_len)
            {
                return Err(bad("Go function entry or metadata range is invalid"));
            }
            let at = Reader::add(text, off)?;
            let mut ev = vec![];
            self.reader
                .bytes(Reader::add(ftab, (i * 8) as u64)?, 16, &mut ev)?;
            let f = self.reader.bytes(Reader::add(pcln, foff)?, 44, &mut ev)?;
            let name_off = uint(&f, 4) as i32;
            if u64::from(uint(&f, 0)) != off
                || name_off < 0
                || name_off as u64 >= names_len
                || f[41] & !7 != 0
                || f[40] > 23
                || f[42] != 0
            {
                return Err(bad("unknown Go _func layout/flags or invalid name offset"));
            }
            let name = self
                .reader
                .string(Reader::add(names, name_off as u64)?, &mut ev)?;
            if (name.len() + name_off as usize) >= names_len as usize {
                return Err(bad("Go function name exceeds its slice"));
            }
            self.functions.insert(at, name.clone());
            let mut r = row("function", name.clone(), at, ev);
            for (k, v) in [
                ("extent", (end - off).to_string()),
                ("start_line", (uint(&f, 36) as i32).to_string()),
                ("argument_frame_bytes", (uint(&f, 8) as i32).to_string()),
                ("func_id", f[40].to_string()),
                ("func_flags", f[41].to_string()),
            ] {
                r.details.insert(k.into(), v);
            }
            let pcfile = u64::from(uint(&f, 20));
            if pcfile != 0 {
                if pcfile >= pc_len {
                    return Err(bad("Go pcfile table exceeds pctab"));
                }
                let (encoded, _) = self.varint(Reader::add(pctab, pcfile)?, &mut r.evidence)?;
                let delta = if encoded & 1 == 0 {
                    (encoded >> 1) as i64
                } else {
                    !((encoded >> 1) as i64)
                };
                let file = delta
                    .checked_sub(1)
                    .ok_or_else(|| bad("Go file index overflows"))?;
                if file >= 0 {
                    let cu = u64::from(uint(&f, 32))
                        .checked_add(file as u64)
                        .filter(|v| *v < cu_len)
                        .ok_or_else(|| bad("Go source CU index exceeds cutab"))?;
                    let fileoff = u64::from(
                        self.reader
                            .u32(Reader::add(cutab, cu * 4)?, &mut r.evidence)?,
                    );
                    if fileoff >= file_len {
                        return Err(bad("Go file name offset exceeds filetab"));
                    }
                    let file_at = Reader::add(filetab, fileoff)?;
                    let file = if let Some(file) = self.files.get(&file_at) {
                        file.clone()
                    } else {
                        let mut evidence = vec![];
                        let file = self.reader.string(file_at, &mut evidence)?;
                        self.push(row("source_file", file.clone(), file_at, evidence))?;
                        self.files.insert(file_at, file.clone());
                        file
                    };
                    if fileoff + file.len() as u64 >= file_len {
                        return Err(bad("Go source filename exceeds filetab"));
                    }
                    r.details.insert("source_file".into(), file);
                    r.related.push(Related {
                        relation: "source_file".into(),
                        name: None,
                        at: Some(Reader::at(file_at)),
                    });
                }
            }
            let defer = u64::from(uint(&f, 12));
            if defer != 0 {
                if defer >= end - off {
                    return Err(bad("Go deferreturn offset exceeds function"));
                }
                r.related.push(Related {
                    relation: "defer_return_pc".into(),
                    name: None,
                    at: Some(Reader::at(Reader::add(at, defer)?)),
                });
            }
            let mut patterns = vec![];
            if name.contains("go.shape.") || name.contains('[') {
                patterns.push("generic_instantiation_name");
            }
            if name.rsplit('.').any(|p| {
                p.strip_prefix("func")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            }) {
                patterns.push("closure_generated_name");
            }
            if name.contains(".gowrap") {
                patterns.push("goroutine_wrapper_name");
            }
            if name.contains(".deferwrap") {
                patterns.push("defer_wrapper_name");
            }
            if !patterns.is_empty() {
                r.details
                    .insert("compiler_name_patterns".into(), patterns.join(","));
                r.limitations.push("Compiler naming evidence only; no capture fields, coroutine states or source generic parameters are invented".into());
            }
            if f[40] != 0 {
                r.details.insert(
                    "runtime_special_function".into(),
                    "Go1.26.5 abi.FuncID".into(),
                );
            }
            self.push(r)?;
        }
        let (links, count) = Self::slice(&b, 360, 8192)?;
        if count == 0 {
            return Err(bad("Go module typelinks are absent"));
        }
        for i in 0..count {
            let mut ev = vec![];
            let off = self.reader.u32(Reader::add(links, i * 4)?, &mut ev)? as i32;
            let at = self.offset(off)?;
            self.enqueue(at)?;
        }
        let (itabs, count) = Self::slice(&b, 384, 8192)?;
        for i in 0..count {
            let mut ev = vec![];
            let at = self.reader.ptr(Reader::add(itabs, i * 8)?, &mut ev)?;
            let tab = self.reader.bytes(at, 24, &mut ev)?;
            let inter = word(&tab, 0);
            let concrete = word(&tab, 8);
            self.enqueue(inter)?;
            self.enqueue(concrete)?;
            let shape = self.reader.bytes(inter, 80, &mut ev)?;
            if shape[23] != 20 {
                return Err(bad("Go itab interface does not reference an InterfaceType"));
            }
            let (_, methods) = Self::slice(&shape, 56, 256)?;
            if methods == 0 {
                return Err(bad("Go static itab has no interface methods"));
            }
            let mut r = row(
                "interface_implementation",
                format!("Go itab {at:#x}"),
                at,
                ev,
            );
            r.related.push(Related {
                relation: "interface_type".into(),
                name: None,
                at: Some(Reader::at(inter)),
            });
            r.related.push(Related {
                relation: "concrete_type".into(),
                name: None,
                at: Some(Reader::at(concrete)),
            });
            r.details.insert("hash".into(), uint(&tab, 16).to_string());
            let (mlist, _) = Self::slice(&shape, 56, 256)?;
            for slot in 0..methods {
                let entry = Reader::add(mlist, slot * 8)?;
                let method = self.reader.bytes(entry, 8, &mut r.evidence)?;
                let nameat = self.offset(uint(&method, 0) as i32)?;
                let name = self.name(nameat, &mut r.evidence)?;
                let target = self
                    .reader
                    .ptr(Reader::add(at, 24 + slot * 8)?, &mut r.evidence)?;
                if !self.code(target) {
                    return Err(bad("Go static itab method target is not mapped code"));
                }
                r.related.push(Related {
                    relation: format!("interface_method_{name}"),
                    name: self.functions.get(&target).cloned(),
                    at: Some(Reader::at(target)),
                });
            }
            self.push(r)?;
        }
        while let Some(at) = self.queue.pop_front() {
            if !self.visited.insert(at) {
                continue;
            }
            let mut ev = vec![];
            if let Err(err) = self.type_record(at, &mut ev) {
                if err.code == "language_metadata_limit" || err.code == "cancelled" {
                    return Err(err);
                }
                self.unsupported(at, err, ev)?;
            }
        }
        // Type names are supplied by actual metadata, never symbol spelling or a runtime probe.
        for r in &mut self.records {
            for rel in &mut r.related {
                if rel.name.is_none() {
                    rel.name = rel
                        .at
                        .as_ref()
                        .and_then(|a| self.names.get(&a.address.0).cloned());
                }
            }
        }
        Ok(())
    }
    fn type_record(&mut self, at: u64, ev: &mut Vec<Evidence>) -> Result<()> {
        self.span(at, 48)?;
        let t = self.reader.bytes(at, 48, ev)?;
        let kind = t[23];
        let flags = t[20];
        let size = word(&t, 0);
        if !(1..=26).contains(&kind)
            || flags & !63 != 0
            || ![1, 2, 4, 8, 16].contains(&t[21])
            || ![1, 2, 4, 8, 16].contains(&t[22])
            || word(&t, 8) > size
        {
            return Err(bad(
                "invalid or unknown Go Type header kind/flags/alignment",
            ));
        }
        let nameat = self.offset(uint(&t, 40) as i32)?;
        let mut name = self.name(nameat, ev)?;
        if flags & 2 != 0 {
            name = name
                .strip_prefix('*')
                .ok_or_else(|| bad("Go ExtraStar name lacks leading star"))?
                .into();
        }
        self.names.insert(at, name.clone());
        let mut r = row("type", name, at, ev.clone());
        for (k, v) in [
            ("kind", kind.to_string()),
            ("size", size.to_string()),
            ("alignment", t[21].to_string()),
            ("type_flags", flags.to_string()),
        ] {
            r.details.insert(k.into(), v);
        }
        let pointer = uint(&t, 44) as i32;
        if pointer != 0 {
            let target = self.offset(pointer)?;
            self.enqueue(target)?;
            r.related.push(Related {
                relation: "pointer_to_this".into(),
                name: None,
                at: Some(Reader::at(target)),
            });
        }
        match kind {
            17 | 18 | 22 | 23 => {
                self.span(at, 56)?;
                let elem = self.reader.ptr(Reader::add(at, 48)?, &mut r.evidence)?;
                self.enqueue(elem)?;
                r.related.push(Related {
                    relation: "element_type".into(),
                    name: None,
                    at: Some(Reader::at(elem)),
                });
            }
            20 | 25 => {
                self.span(at, 80)?;
                let extra = self
                    .reader
                    .bytes(Reader::add(at, 48)?, 32, &mut r.evidence)?;
                let (entries, count) = Self::slice(&extra, 8, 256)?;
                for i in 0..count {
                    let field = Reader::add(entries, i * if kind == 25 { 24 } else { 8 })?;
                    self.span(field, if kind == 25 { 24 } else { 8 })?;
                    let bytes = self.reader.bytes(
                        field,
                        if kind == 25 { 24 } else { 8 },
                        &mut r.evidence,
                    )?;
                    let (n, t) = if kind == 25 {
                        (word(&bytes, 0), word(&bytes, 8))
                    } else {
                        (
                            self.offset(uint(&bytes, 0) as i32)?,
                            self.offset(uint(&bytes, 4) as i32)?,
                        )
                    };
                    let name = self.name(n, &mut r.evidence)?;
                    self.enqueue(t)?;
                    r.related.push(Related {
                        relation: format!(
                            "{}_{name}",
                            if kind == 25 {
                                "field"
                            } else {
                                "interface_method_type"
                            }
                        ),
                        name: None,
                        at: Some(Reader::at(t)),
                    });
                    if kind == 25 {
                        let offset = word(&bytes, 16);
                        if offset > size {
                            return Err(bad("Go struct field offset exceeds type size"));
                        }
                        r.details
                            .insert(format!("field_{name}_offset"), offset.to_string());
                    }
                }
            }
            19 => {
                self.span(at, 56)?;
                let extra = self
                    .reader
                    .bytes(Reader::add(at, 48)?, 8, &mut r.evidence)?;
                let inputs = u16::from_le_bytes(extra[..2].try_into().unwrap()) as u64;
                let outputs = u16::from_le_bytes(extra[2..4].try_into().unwrap());
                let count = inputs + u64::from(outputs & 0x7fff);
                if count > 256 {
                    return Err(bad("Go function type parameter count exceeds256"));
                }
                r.details
                    .insert("variadic".into(), (outputs & 0x8000 != 0).to_string());
                for i in 0..count {
                    let field = Reader::add(at, 56 + if flags & 1 != 0 { 16 } else { 0 } + i * 8)?;
                    self.span(field, 8)?;
                    let target = self.reader.ptr(field, &mut r.evidence)?;
                    self.enqueue(target)?;
                    r.related.push(Related {
                        relation: format!("{}_{i}", if i < inputs { "input" } else { "output" }),
                        name: None,
                        at: Some(Reader::at(target)),
                    });
                }
            }
            _ => {}
        }
        self.push(r)
    }
}
pub(super) fn inspect(image: &Image, max: usize, cancel: &dyn Fn() -> bool) -> Result<Output> {
    let limits=vec!["Exact Go1.26.5 little-endian64-bit linked Mach-O profile, single contiguous text/type module; unknown compiler versions/layouts remain unsupported".into(),"Function/type/interface metadata and compiler-name patterns are separate from machine semantics. No full Go source, GC maps, inlined scope, captures, generic dictionaries, scheduler or async state reconstruction; Go goroutines are not Rust/Swift async states".into(),"Only emitted typelinks/itab-reachable types are recoverable; metadata absence and stripped symbols do not prove language absence".into(),"Exact unchanged mapped/file byte pairs share the original file evidence; differing applied-fixup bytes retain both representations".into()];
    let mut d = Decoder {
        reader: Reader::new(image, cancel),
        records: vec![],
        max,
        text_bytes: 0,
        types: 0,
        etypes: 0,
        queue: VecDeque::new(),
        visited: BTreeSet::new(),
        names: BTreeMap::new(),
        functions: BTreeMap::new(),
        files: BTreeMap::new(),
        issues: vec![],
        complete: true,
    };
    let build = image.sections.iter().find(|s| s.name == "__go_buildinfo");
    let mut status = "not_present";
    if let Some(build) = build {
        status = "complete";
        let at = build.location.address.0;
        let mut e = vec![];
        let result = (|| {
            if image.info.format != "macho"
                || image.info.bits != 64
                || image.info.endianness != "little"
                || !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
                || image.info.relocatable
            {
                return Err(bad("unsupported Go object, target format or architecture"));
            }
            let b = d.reader.bytes(at, 32, &mut e)?;
            if &b[..14] != b"\xff Go buildinf:" || b[14] != 8 || b[15] != 2 {
                return Err(bad("unknown Go build-info magic/width/flags"));
            }
            let (n, k) = d.varint(Reader::add(at, 32)?, &mut e)?;
            if n > 128 || 32 + k + n > build.file_size {
                return Err(bad("Go build version is truncated/oversized"));
            }
            let version = d
                .reader
                .bytes(Reader::add(at, 32 + k)?, n as usize, &mut e)?;
            if version != b"go1.26.5" {
                return Err(Error::new(
                    "language_go_version",
                    format!(
                        "unsupported Go runtime {:?}; requires go1.26.5",
                        String::from_utf8_lossy(&version)
                    ),
                ));
            }
            let headers: Vec<_> = image
                .sections
                .iter()
                .filter(|s| s.name == "__gopclntab")
                .collect();
            let modules: Vec<_> = image
                .sections
                .iter()
                .filter(|s| s.name == "__go_module")
                .collect();
            if headers.len() != 1 || modules.len() != 1 || modules[0].file_size < 408 {
                return Err(bad("missing or ambiguous Go PC/module metadata"));
            }
            d.module(
                headers[0].location.address.0,
                modules[0].location.address.0,
                &mut e,
            )
        })();
        if let Err(err) = result {
            d.unsupported(at, err, e)?;
        }
    } else if image
        .sections
        .iter()
        .any(|s| s.name == "__gopclntab" || s.name == "__go_module")
    {
        d.unsupported(
            0,
            bad("Go metadata lacks required build-version identity"),
            vec![],
        )?;
    }
    if !d.complete {
        status = "partial";
    }
    let mut limits = limits;
    limits.extend(d.issues);
    Ok(Output {
        pass: Pass {
            profile: PROFILE.into(),
            language: "go".into(),
            status: status.into(),
            records: d.records.len(),
            limitations: limits,
        },
        records: d.records,
        complete: d.complete,
    })
}
