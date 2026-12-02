//! Swift stable ABI6.3 metadata (Swift5 compatibility tag7), never runtime calls.
mod mangling;
use super::{metadata::Reader, *};
use std::collections::{BTreeMap, BTreeSet};
pub(super) const PROFILE: &str = "swift6.3-macho64-v1";
pub(super) struct Output {
    pub pass: Pass,
    pub records: Vec<Record>,
    pub complete: bool,
}
fn bad(s: impl Into<String>) -> Error {
    Error::new("language_swift_layout", s)
}
fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(
            i..i.checked_add(4)
                .ok_or_else(|| bad("Swift offset overflows"))?,
        )
        .ok_or_else(|| bad("truncated Swift metadata"))?
        .try_into()
        .unwrap(),
    ))
}
fn row(kind: &str, name: String, at: u64, evidence: Vec<Evidence>) -> Record {
    Record {
        profile: PROFILE.into(),
        language: "swift".into(),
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
#[derive(Clone)]
struct Context {
    flags: u32,
    name: String,
    evidence: Vec<Evidence>,
}
#[derive(Clone)]
struct Target {
    at: Option<u64>,
    symbol: Option<String>,
}
struct Decoder<'a> {
    reader: Reader<'a>,
    max: usize,
    text_bytes: usize,
    records: Vec<Record>,
    complete: bool,
    issues: Vec<String>,
    contexts: BTreeMap<u64, Context>,
    visiting: BTreeSet<u64>,
    protocol_requirements: BTreeMap<u64, u32>,
    symbols: BTreeMap<u64, Vec<&'a crate::Symbol>>,
}
impl Decoder<'_> {
    fn push(&mut self, r: Record) -> Result<()> {
        let n = serde_json::to_vec(&r)
            .map_err(|e| bad(e.to_string()))?
            .len();
        if self.records.len() >= self.max || self.text_bytes.saturating_add(n) > 8 * 1024 * 1024 {
            return Err(Error::new(
                "language_metadata_limit",
                "Swift record/text budget reached",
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
            format!("Unsupported Swift metadata at {at:#x}"),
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
    fn rel(&mut self, field: u64, nullable: bool, e: &mut Vec<Evidence>) -> Result<Option<u64>> {
        let off = self.reader.u32(field, e)? as i32;
        if off == 0 {
            return if nullable {
                Ok(None)
            } else {
                Err(bad("required Swift relative pointer is null"))
            };
        }
        Ok(Some(Reader::relative(field, off)?))
    }
    fn pointer(&mut self, field: u64, e: &mut Vec<Evidence>) -> Result<Target> {
        let relocs: Vec<_> = self
            .reader
            .image
            .relocations
            .iter()
            .filter(|r| {
                r.location.space == "virtual" && r.location.address.0 == field && !r.is_applied()
            })
            .collect();
        if !relocs.is_empty() {
            if relocs.len() != 1
                || relocs[0].bits != 64
                || relocs[0].flags.contains("authenticatedtrue")
            {
                return Err(bad("ambiguous/authenticated Swift metadata binding"));
            }
            let r = relocs[0];
            self.reader.raw(field, 8, e)?;
            e.push(Evidence {
                source: "symbolic_binding".into(),
                symbol_index: None,
                original_symbol: Some(r.target.clone()),
                at: Some(Reader::at(field)),
                hex: None,
            });
            return Ok(Target {
                at: None,
                symbol: Some(r.target.clone()),
            });
        }
        let p = self.reader.ptr(field, e)?;
        if p == 0 {
            return Err(bad("required Swift indirect pointer is null"));
        }
        Ok(Target {
            at: Some(p),
            symbol: None,
        })
    }
    fn indirect_rel(&mut self, field: u64, e: &mut Vec<Evidence>) -> Result<Target> {
        let raw = self.reader.u32(field, e)? as i32;
        if raw == 0 {
            return Err(bad("required Swift indirectable relative pointer is null"));
        }
        let at = Reader::relative(field, raw & !1)?;
        if raw & 1 == 0 {
            Ok(Target {
                at: Some(at),
                symbol: None,
            })
        } else {
            self.pointer(at, e)
        }
    }
    fn context(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<Context> {
        if let Some(c) = self.contexts.get(&at) {
            e.extend(c.evidence.clone());
            return Ok(c.clone());
        }
        if self.visiting.len() >= 64 || !self.visiting.insert(at) {
            return Err(bad("cyclic/excessive Swift context parents"));
        }
        let result = (|| {
            let mut ev = vec![];
            let flags = self.reader.u32(at, &mut ev)?;
            let kind = flags & 31;
            if flags & 0xff20 != 0 || !matches!(kind, 0 | 3 | 16 | 17 | 18) {
                return Err(bad(
                    "unknown Swift context kind/reserved version/invertible-protocol layout",
                ));
            }
            let name = self.rel(Reader::add(at, 8)?, false, &mut ev)?.unwrap();
            let name = self.reader.string(name, &mut ev)?;
            let parent = self.reader.u32(Reader::add(at, 4)?, &mut ev)? as i32;
            let name = if parent == 0 {
                name
            } else {
                let target = self.indirect_rel(Reader::add(at, 4)?, &mut ev)?;
                let p = target
                    .at
                    .ok_or_else(|| bad("external Swift parent context is not reconstructed"))?;
                format!("{}.{}", self.context(p, &mut ev)?.name, name)
            };
            if name.len() > 16384 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "qualified Swift name exceeds16KiB",
                ));
            }
            Ok(Context {
                flags,
                name,
                evidence: ev,
            })
        })();
        self.visiting.remove(&at);
        let c = result?;
        self.contexts.insert(at, c.clone());
        e.extend(c.evidence.clone());
        Ok(c)
    }
    fn target_name(&mut self, target: &Target, e: &mut Vec<Evidence>) -> Result<String> {
        if let Some(at) = target.at {
            return Ok(self.context(at, e)?.name);
        }
        Ok(target
            .symbol
            .as_deref()
            .and_then(mangling::prefix)
            .or_else(|| target.symbol.clone())
            .unwrap_or_else(|| "unresolved Swift reference".into()))
    }
    fn code(&self, at: u64) -> bool {
        self.reader.image.regions.iter().any(|r| {
            r.space == "virtual"
                && r.permissions.contains('x')
                && at >= r.start.0
                && at - r.start.0 < r.file_size
        })
    }
    fn type_name(&mut self, at: u64, e: &mut Vec<Evidence>) -> Result<(String, String)> {
        // Symbolic references contain embedded NULs and are valid only in immutable metadata.
        let region = self
            .reader
            .image
            .regions
            .iter()
            .find(|r| r.space == "virtual" && at >= r.start.0 && at - r.start.0 < r.file_size)
            .ok_or_else(|| bad("Swift mangled type is not file backed"))?;
        if region.permissions.contains('w') {
            return Err(bad(
                "symbolic Swift names in mutable data are not interpreted",
            ));
        }
        let name_end = Reader::add(region.start.0, region.file_size)?;
        let mut bytes = vec![];
        let mut names: Vec<String> = vec![];
        let mut used = 0u64;
        while used < 4096 {
            if Reader::add(at, used)? >= name_end {
                return Err(bad("Swift mangled name exceeds its immutable mapping"));
            }
            let byte = self.reader.bytes(Reader::add(at, used)?, 1, &mut vec![])?[0];
            if byte == 0 {
                self.reader.bytes(at, (used + 1) as usize, e)?;
                let display = if bytes.len() == 5
                    && names.len() == 1
                    && bytes.first().is_some_and(|b| *b == 1 || *b == 2)
                {
                    names[0].clone()
                } else {
                    mangling::simple_type(&bytes)
                        .unwrap_or_else(|| "unresolved Swift mangled type".into())
                };
                return Ok((display, crate::hex(&bytes)));
            }
            bytes.push(byte);
            used += 1;
            if (1..=31).contains(&byte) {
                let width = if byte < 24 { 4 } else { 8 };
                if used + width > 4095 {
                    return Err(bad("Swift symbolic name exceeds length budget"));
                }
                let payload_at = Reader::add(at, used)?;
                if Reader::add(payload_at, width)? > name_end {
                    return Err(bad(
                        "Swift symbolic reference exceeds its immutable mapping",
                    ));
                }
                let payload = self.reader.bytes(payload_at, width as usize, &mut vec![])?;
                if byte == 1 || byte == 2 {
                    let off = i32::from_le_bytes(payload.as_slice().try_into().unwrap());
                    let p = Reader::relative(payload_at, off)?;
                    let target = if byte == 1 {
                        Target {
                            at: Some(p),
                            symbol: None,
                        }
                    } else {
                        self.pointer(p, e)?
                    };
                    names.push(self.target_name(&target, e)?);
                } else {
                    return Err(bad("unsupported Swift symbolic-reference kind; no arbitrary pointer interpretation"));
                }
                bytes.extend(payload);
                used += width;
            }
        }
        Err(Error::new(
            "language_metadata_limit",
            "Swift mangled metadata name exceeds4095bytes",
        ))
    }
    fn requirements(&mut self, at: u64, count: u32, r: &mut Record) -> Result<()> {
        if count > 256 {
            return Err(bad("Swift generic requirement count exceeds256"));
        }
        for i in 0..count {
            let p = Reader::add(at, u64::from(i) * 12)?;
            let flags = self.reader.u32(p, &mut r.evidence)?;
            let kind = flags & 31;
            if flags & !0x9f != 0 || !matches!(kind, 0 | 1 | 2 | 3 | 31) {
                return Err(bad(
                    "unsupported Swift pack/value/unknown generic requirement flags",
                ));
            }
            let param = self
                .rel(Reader::add(p, 4)?, false, &mut r.evidence)?
                .unwrap();
            let (name, raw) = self.type_name(param, &mut r.evidence)?;
            r.details.insert(format!("requirement_{i}_parameter"), name);
            r.details
                .insert(format!("requirement_{i}_parameter_mangled_hex"), raw);
            r.details
                .insert(format!("requirement_{i}_kind"), kind.to_string());
            if kind == 0 {
                let target = self.indirect_rel(Reader::add(p, 8)?, &mut r.evidence)?;
                let name = self.target_name(&target, &mut r.evidence)?;
                r.related.push(Related {
                    relation: format!("generic_protocol_requirement_{i}"),
                    name: Some(name),
                    at: target.at.map(Reader::at),
                });
            } else if kind == 1 || kind == 2 {
                let target = self
                    .rel(Reader::add(p, 8)?, false, &mut r.evidence)?
                    .unwrap();
                let (name, raw) = self.type_name(target, &mut r.evidence)?;
                r.details.insert(format!("requirement_{i}_target"), name);
                r.details
                    .insert(format!("requirement_{i}_target_mangled_hex"), raw);
            } else if kind == 31 {
                if self.reader.u32(Reader::add(p, 8)?, &mut r.evidence)? != 0 {
                    return Err(bad("unknown Swift generic layout requirement"));
                }
            } else {
                return Err(bad(
                    "Swift same-conformance requirements need another profile",
                ));
            }
        }
        Ok(())
    }
    fn nominal(&mut self, at: u64) -> Result<()> {
        let mut ev = vec![];
        let context = self.context(at, &mut ev)?;
        let kind = context.flags & 31;
        if !matches!(kind, 17 | 18) || context.flags >> 16 != 0 {
            return Err(bad(
                "Swift class/resilient/specialized nominal layout needs another profile",
            ));
        }
        let data = self.reader.bytes(at, 28, &mut ev)?;
        let mut r = row(
            if kind == 17 { "struct" } else { "enum" },
            context.name,
            at,
            ev,
        );
        if let Some(accessor) = self.rel(Reader::add(at, 12)?, true, &mut r.evidence)? {
            if !self.code(accessor) {
                return Err(bad("Swift metadata accessor is not executable"));
            }
            r.related.push(Related {
                relation: "metadata_accessor".into(),
                name: None,
                at: Some(Reader::at(accessor)),
            });
        }
        if let Some(fields) = self.rel(Reader::add(at, 16)?, true, &mut r.evidence)? {
            r.related.push(Related {
                relation: "field_descriptor".into(),
                name: None,
                at: Some(Reader::at(fields)),
            });
        }
        if kind == 17 {
            r.details
                .insert("stored_fields".into(), u32_at(&data, 20)?.to_string());
            r.details.insert(
                "field_offset_vector_words".into(),
                u32_at(&data, 24)?.to_string(),
            );
        } else {
            r.details.insert(
                "payload_cases".into(),
                (u32_at(&data, 20)? & 0xffffff).to_string(),
            );
            r.details
                .insert("empty_cases".into(), u32_at(&data, 24)?.to_string());
            r.details.insert(
                "payload_size_vector_words".into(),
                (u32_at(&data, 20)? >> 24).to_string(),
            );
        }
        if context.flags & 0x80 != 0 {
            let h = self
                .reader
                .bytes(Reader::add(at, 28)?, 16, &mut r.evidence)?;
            let n = u16::from_le_bytes(h[8..10].try_into().unwrap()) as usize;
            let req = u16::from_le_bytes(h[10..12].try_into().unwrap()) as u32;
            let keys = u16::from_le_bytes(h[12..14].try_into().unwrap());
            let flags = u16::from_le_bytes(h[14..16].try_into().unwrap());
            if n > 256 || keys > 512 || flags != 0 {
                return Err(bad(
                    "unsupported Swift generic pack/inverted/unknown header",
                ));
            }
            let params = self
                .reader
                .bytes(Reader::add(at, 44)?, n, &mut r.evidence)?;
            if params.iter().any(|b| *b & !0x80 != 0) {
                return Err(bad("unsupported Swift type-pack/value generic parameter"));
            }
            r.details.insert("generic_parameters".into(), n.to_string());
            r.details
                .insert("generic_key_arguments".into(), keys.to_string());
            r.details
                .insert("generic_requirements".into(), req.to_string());
            self.requirements(
                Reader::add(at, 44 + (n as u64).div_ceil(4) * 4)?,
                req,
                &mut r,
            )?;
        }
        r.limitations.push("Descriptor counts/offset-vector locations only; runtime generic instantiation and concrete field offsets are not invented".into());
        self.push(r)
    }
    fn protocol(&mut self, at: u64) -> Result<()> {
        let mut ev = vec![];
        let c = self.context(at, &mut ev)?;
        if c.flags & 31 != 3 || c.flags & 0x80 != 0 || c.flags >> 16 & !3 != 0 {
            return Err(bad("unsupported Swift special/generic protocol descriptor"));
        }
        let h = self.reader.bytes(at, 24, &mut ev)?;
        let signature = u32_at(&h, 12)?;
        let count = u32_at(&h, 16)?;
        if signature > 256 || count > 256 {
            return Err(bad("Swift protocol requirement count exceeds256"));
        }
        self.protocol_requirements.insert(at, count);
        let mut r = row("protocol", c.name, at, ev);
        r.details
            .insert("signature_requirements".into(), signature.to_string());
        r.details
            .insert("witness_requirements".into(), count.to_string());
        if let Some(names) = self.rel(Reader::add(at, 20)?, true, &mut r.evidence)? {
            r.details.insert(
                "associated_type_names".into(),
                self.reader.string(names, &mut r.evidence)?,
            );
        }
        self.requirements(Reader::add(at, 24)?, signature, &mut r)?;
        for i in 0..count {
            let p = Reader::add(at, 24 + u64::from(signature) * 12 + u64::from(i) * 8)?;
            let flags = self.reader.u32(p, &mut r.evidence)?;
            if flags & !0x3f != 0 || flags & 15 > 8 {
                return Err(bad("unknown Swift protocol requirement flags"));
            }
            r.details.insert(
                format!("witness_requirement_{i}_flags"),
                format!("{flags:#x}"),
            );
            if let Some(code) = self.rel(Reader::add(p, 4)?, true, &mut r.evidence)? {
                if !self.code(code) {
                    return Err(bad("Swift protocol default implementation is not code"));
                }
                r.related.push(Related {
                    relation: format!("default_implementation_{i}"),
                    name: None,
                    at: Some(Reader::at(code)),
                });
            }
        }
        self.push(r)
    }
    fn conformance(&mut self, at: u64) -> Result<()> {
        let mut e = vec![];
        let h = self.reader.bytes(at, 16, &mut e)?;
        let flags = u32_at(&h, 12)?;
        if flags & !0x0003fff8 != 0 || flags & 0x38 > 8 {
            return Err(bad("unknown Swift conformance kind/actor/pack/flag layout"));
        }
        let protocol = self.indirect_rel(at, &mut e)?;
        let name = self.target_name(&protocol, &mut e)?;
        let ty = if flags & 0x38 == 0 {
            let at = self.rel(Reader::add(at, 4)?, false, &mut e)?.unwrap();
            Target {
                at: Some(at),
                symbol: None,
            }
        } else {
            let slot = self.rel(Reader::add(at, 4)?, false, &mut e)?.unwrap();
            self.pointer(slot, &mut e)?
        };
        let type_name = self.target_name(&ty, &mut e)?;
        let mut r = row(
            "protocol_conformance",
            format!("{type_name}: {name}"),
            at,
            e,
        );
        r.details
            .insert("conformance_flags".into(), format!("{flags:#x}"));
        r.details.insert(
            "conditional_requirements".into(),
            ((flags >> 8) & 255).to_string(),
        );
        r.related.push(Related {
            relation: "protocol".into(),
            name: Some(name),
            at: protocol.at.map(Reader::at),
        });
        r.related.push(Related {
            relation: "conforming_type".into(),
            name: Some(type_name),
            at: ty.at.map(Reader::at),
        });
        if protocol.at.is_none() {
            r.limitations.push("Protocol is an unresolved symbolic import; no external descriptor or runtime library is read".into());
        }
        if let Some(table) = self.rel(Reader::add(at, 8)?, true, &mut r.evidence)? {
            r.related.push(Related {
                relation: "witness_table_pattern".into(),
                name: None,
                at: Some(Reader::at(table)),
            });
            if flags & 0x3ff00 == 0 {
                let header = self.pointer(table, &mut r.evidence)?;
                if header.at != Some(at) {
                    return Err(bad(
                        "Swift witness table does not point to its conformance descriptor",
                    ));
                }
                if let Some(count) = protocol
                    .at
                    .and_then(|p| self.protocol_requirements.get(&p).copied())
                {
                    for i in 0..count {
                        let slot = Reader::add(table, 8 + u64::from(i) * 8)?;
                        let target = self.pointer(slot, &mut r.evidence)?;
                        let name = target
                            .at
                            .and_then(|a| self.symbols.get(&a))
                            .and_then(|s| s.iter().find_map(|s| mangling::prefix(&s.name)))
                            .or(target.symbol.clone());
                        r.related.push(Related {
                            relation: format!("witness_prefix_slot_{i}"),
                            name,
                            at: target.at.map(Reader::at),
                        });
                    }
                } else {
                    r.limitations.push("Witness count is unavailable for an external protocol; only its pattern/header is inspected".into());
                }
            }
        }
        if flags & 0x3ff00 != 0 {
            r.limitations.push("Conditional, resilient or generic witness-table trailers are retained as flags; their private/runtime table layouts are not reconstructed".into());
        }
        self.push(r)
    }
    fn fields(&mut self, at: u64, end: u64) -> Result<u64> {
        let mut e = vec![];
        let h = self.reader.bytes(at, 16, &mut e)?;
        let kind = u16::from_le_bytes(h[8..10].try_into().unwrap());
        let stride = u16::from_le_bytes(h[10..12].try_into().unwrap());
        let count = u32_at(&h, 12)?;
        if kind > 7 || stride != 12 || count > 256 {
            return Err(bad("unknown Swift field kind/record width/count"));
        }
        let next = Reader::add(at, 16 + u64::from(count) * 12)?;
        if next > end {
            return Err(bad("Swift field records exceed their original section"));
        }
        let owner = self.rel(at, false, &mut e)?.unwrap();
        let (name, mangled) = self.type_name(owner, &mut e)?;
        let mut r = row("field_descriptor", name, at, e);
        r.details.insert("field_kind".into(), kind.to_string());
        r.details.insert("field_count".into(), count.to_string());
        r.details.insert("owner_mangled_hex".into(), mangled);
        if let Some(superclass) = self.rel(Reader::add(at, 4)?, true, &mut r.evidence)? {
            let (name, raw) = self.type_name(superclass, &mut r.evidence)?;
            r.details.insert("superclass".into(), name);
            r.details.insert("superclass_mangled_hex".into(), raw);
        }
        for i in 0..count {
            let p = Reader::add(at, 16 + u64::from(i) * 12)?;
            let flags = self.reader.u32(p, &mut r.evidence)?;
            if flags & !7 != 0 {
                return Err(bad("unknown Swift field record flags"));
            }
            let name = self
                .rel(Reader::add(p, 8)?, false, &mut r.evidence)?
                .unwrap();
            let name = self.reader.string(name, &mut r.evidence)?;
            r.details.insert(format!("field_{i}_name"), name);
            r.details
                .insert(format!("field_{i}_flags"), format!("{flags:#x}"));
            if let Some(ty) = self.rel(Reader::add(p, 4)?, true, &mut r.evidence)? {
                let (name, raw) = self.type_name(ty, &mut r.evidence)?;
                r.details.insert(format!("field_{i}_type"), name);
                r.details.insert(format!("field_{i}_mangled_hex"), raw);
            }
        }
        r.limitations.push("Stored field/enum case declarations only; byte offsets and concrete generic substitutions require separate runtime/debug evidence".into());
        self.push(r)?;
        Ok(next)
    }
    fn capture(&mut self, at: u64, end: u64) -> Result<u64> {
        let mut e = vec![];
        let h = self.reader.bytes(at, 12, &mut e)?;
        let captures = u32_at(&h, 0)?;
        let sources = u32_at(&h, 4)?;
        let bindings = u32_at(&h, 8)?;
        if captures > 256 || sources > 256 || bindings > 256 {
            return Err(bad("Swift capture/source/binding count exceeds256"));
        }
        let next = Reader::add(at, 12 + u64::from(captures) * 4 + u64::from(sources) * 8)?;
        if next > end {
            return Err(bad("Swift capture records exceed their original section"));
        }
        let mut r = row(
            "closure_capture_descriptor",
            format!("Swift closure captures at {at:#x}"),
            at,
            e,
        );
        for (k, v) in [
            ("captures", captures),
            ("metadata_sources", sources),
            ("necessary_bindings", bindings),
        ] {
            r.details.insert(k.into(), v.to_string());
        }
        for i in 0..captures {
            let p = Reader::add(at, 12 + u64::from(i) * 4)?;
            if let Some(ty) = self.rel(p, true, &mut r.evidence)? {
                let (name, raw) = self.type_name(ty, &mut r.evidence)?;
                r.details.insert(format!("capture_{i}_type"), name);
                r.details.insert(format!("capture_{i}_mangled_hex"), raw);
            } else {
                r.details
                    .insert(format!("capture_{i}_type"), "unavailable".into());
            }
        }
        if sources != 0 {
            self.reader.bytes(
                Reader::add(at, 12 + u64::from(captures) * 4)?,
                sources as usize * 8,
                &mut r.evidence,
            )?;
            r.limitations
                .push("Metadata-source expressions are retained as bytes, not executed".into());
        }
        r.limitations.push("Compiler capture layout description; not an invented mapping to a particular closure object, field offset or lifetime".into());
        self.push(r)?;
        Ok(next)
    }
    fn async_function(&mut self, s: &crate::Symbol) -> Result<()> {
        let at = s
            .location
            .as_ref()
            .ok_or_else(|| bad("Swift async descriptor has no original location"))?
            .address
            .0;
        let mut e = vec![Evidence {
            source: "original_symbol".into(),
            symbol_index: Some(s.index),
            original_symbol: Some(s.name.clone()),
            at: s.location.clone(),
            hex: None,
        }];
        let b = self.reader.bytes(at, 8, &mut e)?;
        let offset = u32_at(&b, 0)? as i32;
        let code = Reader::relative(at, offset)?;
        let context = u32_at(&b, 4)?;
        if offset == 0 || !self.code(code) || context > 16 * 1024 * 1024 {
            return Err(bad(
                "Swift async descriptor entry/context size is invalid or exceeds16MiB",
            ));
        }
        let mut r = row(
            "async_function",
            mangling::prefix(&s.name).unwrap_or_else(|| s.name.clone()),
            at,
            e,
        );
        r.details
            .insert("expected_context_bytes".into(), context.to_string());
        r.related.push(Related {
            relation: "async_entry".into(),
            name: None,
            at: Some(Reader::at(code)),
        });
        let base = s
            .name
            .strip_suffix("Tu")
            .ok_or_else(|| bad("missing Swift async descriptor suffix"))?;
        for candidates in self.symbols.values() {
            for candidate in candidates {
                let name = &candidate.name;
                let matched = ["TY", "TQ"].iter().any(|marker| {
                    name.strip_prefix(base)
                        .and_then(|s| s.strip_prefix(marker))
                        .and_then(|s| s.strip_suffix('_'))
                        .is_some_and(|s| s.is_empty() || s.bytes().all(|b| b.is_ascii_digit()))
                });
                if matched {
                    if let Some(target) = &candidate.location {
                        if self.code(target.address.0) {
                            r.related.push(Related {
                                relation: "compiler_named_continuation".into(),
                                name: Some(name.clone()),
                                at: Some(target.clone()),
                            });
                        }
                    }
                }
            }
        }
        r.limitations.push("ABI entry/context-size metadata plus compiler continuation-name evidence, not a recovered state enum, scheduler, await expression or C calling convention".into());
        self.push(r)
    }
    fn functions(&mut self, max_symbols: usize) -> Result<()> {
        if !self.reader.image.symbols.iter().take(max_symbols).any(|s| {
            s.name
                .strip_prefix('_')
                .unwrap_or(&s.name)
                .starts_with("$s")
                && s.location.as_ref().is_some_and(|l| l.space == "virtual")
        }) {
            return Ok(());
        }
        let unwind = crate::unwind::import(self.reader.image, self.reader.cancel)?;
        if !unwind.complete {
            return Err(bad("Swift native unwind index is incomplete"));
        }
        for s in self.reader.image.symbols.iter().take(max_symbols) {
            check(self.reader.cancel)?;
            let normalized = s.name.strip_prefix('_').unwrap_or(&s.name);
            if !normalized.starts_with("$s") {
                continue;
            }
            let Some(location) = &s.location else {
                continue;
            };
            if location.space != "virtual" {
                continue;
            }
            if normalized.ends_with("Tu") {
                self.async_function(s)?;
                continue;
            }
            if !self.code(location.address.0) {
                continue;
            }
            let Some(name) = mangling::prefix(&s.name) else {
                continue;
            };
            let mut r = row(
                "symbol_prefix",
                name,
                location.address.0,
                vec![Evidence {
                    source: "original_symbol".into(),
                    symbol_index: Some(s.index),
                    original_symbol: Some(s.name.clone()),
                    at: Some(location.clone()),
                    hex: None,
                }],
            );
            r.details.insert(
                "grammar".into(),
                "Swift5 bounded length-coded identifier prefix".into(),
            );
            if let Some(frame) = unwind
                .ranges
                .iter()
                .find(|f| f.start.address == location.address)
            {
                r.details
                    .insert("unwind_format".into(), frame.format.clone());
                r.details
                    .insert("unwind_range_end".into(), frame.end.to_string());
                r.details
                    .insert("unwind_encoding".into(), frame.encoding.clone());
                if let Some(file) = frame.source_file_offset {
                    r.evidence.push(Evidence {
                        source: "file_bytes".into(),
                        symbol_index: None,
                        original_symbol: None,
                        at: Some(Location {
                            space: "file".into(),
                            address: file,
                        }),
                        hex: Some(self.reader.image.read_file(file, 4)?.hex),
                    });
                }
            }
            r.limitations.push("Identifier prefix only: not a full Swift demangler, signature, generic substitution or dispatch proof. Swift throws does not imply C++ exception unwinding".into());
            self.push(r)?;
        }
        Ok(())
    }
}
pub(super) fn inspect(
    image: &Image,
    max: usize,
    max_symbols: usize,
    cancel: &dyn Fn() -> bool,
) -> Result<Output> {
    let mut symbols: BTreeMap<u64, Vec<&crate::Symbol>> = BTreeMap::new();
    for s in image.symbols.iter().take(max_symbols) {
        if let Some(at) = &s.location {
            if at.space == "virtual" {
                symbols.entry(at.address.0).or_default().push(s);
            }
        }
    }
    let mut d = Decoder {
        reader: Reader::new(image, cancel),
        max,
        text_bytes: 0,
        records: vec![],
        complete: true,
        issues: vec![],
        contexts: BTreeMap::new(),
        visiting: BTreeSet::new(),
        protocol_requirements: BTreeMap::new(),
        symbols,
    };
    let present = image.sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "__swift5_types" | "__swift5_protos" | "__swift5_fieldmd" | "__swift5_capture"
        )
    });
    let mut limits=vec!["Swift stable ABI6.3, Swift5 compatibility tag7, linked little-endian64-bit Mach-O on A64/x64; explicit metadata widths/reserved bits are checked, incompatible versions/layouts remain unsupported".into(),"Types/protocol/generic headers, common conformance prefix, reflection fields/capture descriptions and async entry/context metadata; classes/resilience/packs/runtime metadata instantiation remain outside this layout profile".into(),"Compiler identifier/continuation prefixes are not a full Swift demangler or source state-machine reconstruction. Imported references remain symbolic; arbitrary target/runtime libraries are never loaded".into()];
    if present {
        let result = (|| {
            if image.info.format != "macho"
                || image.info.bits != 64
                || image.info.endianness != "little"
                || image.info.relocatable
                || !matches!(image.info.architecture.as_str(), "aarch64" | "x86_64")
            {
                return Err(bad("unsupported Swift metadata target/container"));
            }
            let info: Vec<_> = image
                .sections
                .iter()
                .filter(|s| s.name == "__objc_imageinfo" && s.location.space == "virtual")
                .collect();
            if info.len() != 1 || info[0].file_size != 8 {
                return Err(bad("Swift image lacks unique ABI version identity"));
            }
            let mut ev = vec![];
            let b = d.reader.bytes(info[0].location.address.0, 8, &mut ev)?;
            let flags = u32_at(&b, 4)?;
            if u32_at(&b, 0)? != 0
                || flags >> 16 != 0x0603
                || (flags >> 8) & 255 != 7
                || flags & 255 & !0x60 != 0
            {
                return Err(Error::new("language_swift_version",format!("unsupported Swift image version/flags {flags:#x}; requires stableABI6.3/tag7")));
            }
            let mut r = row(
                "runtime_abi",
                "Swift stable ABI6.3".into(),
                info[0].location.address.0,
                ev,
            );
            r.details
                .insert("image_flags".into(), format!("{flags:#x}"));
            r.details.insert("stable_abi_version".into(), "6.3".into());
            d.push(r)?;
            for (name, kind) in [
                ("__swift5_protos", 0),
                ("__swift5_types", 1),
                ("__swift5_proto", 2),
            ] {
                for section in image.sections.iter().filter(|s| s.name == name) {
                    if section.location.space != "virtual"
                        || !section.file_size.is_multiple_of(4)
                        || section.file_size / 4 > 8192
                    {
                        return Err(bad("invalid/oversized Swift relative descriptor table"));
                    }
                    for offset in (0..section.file_size).step_by(4) {
                        let field = Reader::add(section.location.address.0, offset)?;
                        let mut e = vec![];
                        let target = d.rel(field, false, &mut e)?.unwrap();
                        let result = match kind {
                            0 => d.protocol(target),
                            1 => d.nominal(target),
                            _ => d.conformance(target),
                        };
                        if let Err(error) = result {
                            if matches!(error.code, "language_metadata_limit" | "cancelled") {
                                return Err(error);
                            }
                            d.unsupported(target, error, e)?;
                        }
                    }
                }
            }
            for (name, capture) in [("__swift5_fieldmd", false), ("__swift5_capture", true)] {
                for section in image.sections.iter().filter(|s| s.name == name) {
                    let end = Reader::add(section.location.address.0, section.file_size)?;
                    let mut at = section.location.address.0;
                    let mut count = 0;
                    while at < end {
                        check(cancel)?;
                        count += 1;
                        if count > 8192 {
                            return Err(bad("Swift reflection table exceeds8192records"));
                        }
                        at = if capture {
                            d.capture(at, end)?
                        } else {
                            d.fields(at, end)?
                        };
                    }
                }
            }
            d.functions(max_symbols)?;
            Ok(())
        })();
        if let Err(error) = result {
            d.unsupported(0, error, vec![])?;
        }
    } else {
        limits.push("Swift reflection metadata is absent; absence of mangled symbols does not prove absence of Swift".into());
    }
    limits.extend(d.issues);
    Ok(Output {
        pass: Pass {
            profile: PROFILE.into(),
            language: "swift".into(),
            status: if !d.complete {
                "partial"
            } else if present {
                "complete"
            } else {
                "not_present"
            }
            .into(),
            records: d.records.len(),
            limitations: limits,
        },
        records: d.records,
        complete: d.complete,
    })
}
