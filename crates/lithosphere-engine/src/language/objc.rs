//! ObjC2 on-disk 64-bit class/selector metadata, never runtime object snapshots.
use super::{metadata::Reader, *};
use std::collections::BTreeSet;
pub(super) const PROFILE: &str = "objc2-64-v1";
pub(super) struct Output {
    pub pass: Pass,
    pub records: Vec<Record>,
    pub complete: bool,
}
struct Decoder<'a> {
    reader: Reader<'a>,
    records: Vec<Record>,
    max: usize,
    text_bytes: usize,
    complete: bool,
    visited: BTreeSet<u64>,
}
fn record(kind: &str, name: String, at: u64, evidence: Vec<Evidence>) -> Record {
    Record {
        profile: PROFILE.into(),
        language: "objective_c".into(),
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
impl Decoder<'_> {
    fn push(&mut self, r: Record) -> Result<()> {
        let size = serde_json::to_vec(&r)
            .map_err(|e| Error::new("language_record", e.to_string()))?
            .len();
        if self.records.len() >= self.max || self.text_bytes.saturating_add(size) > 8 * 1024 * 1024
        {
            self.complete = false;
            return Err(Error::new(
                "language_metadata_limit",
                "metadata record budget reached",
            ));
        }
        self.text_bytes += size;
        self.records.push(r);
        Ok(())
    }
    fn unsupported(
        &mut self,
        at: u64,
        kind: &str,
        error: Error,
        evidence: Vec<Evidence>,
    ) -> Result<()> {
        if error.code == "cancelled" {
            return Err(error);
        }
        self.complete = false;
        if self.records.len() >= self.max || self.text_bytes >= 8 * 1024 * 1024 {
            return Ok(());
        }
        let mut r = record(
            kind,
            format!("Unsupported {kind} at {}", crate::Address(at)),
            at,
            evidence,
        );
        r.status = "unsupported".into();
        r.limitations
            .push(format!("{}: {}", error.code, error.message));
        match self.push(r) {
            Err(error) if error.code == "language_metadata_limit" => Ok(()),
            result => result,
        }
    }
    fn ro(&mut self, class: u64, e: &mut Vec<Evidence>) -> Result<(u64, u32, String)> {
        let bits = self.reader.ptr(Reader::add(class, 32)?, e)?;
        if bits & 3 != 0 || bits & !0x00007fffffffffff != 0 {
            return Err(Error::new(
                "language_objc_layout",
                "Swift/runtime/signed class data is outside the plain on-disk ObjC2 profile",
            ));
        }
        let ro = bits & !7;
        let flags = self.reader.u32(ro, e)?;
        if flags & !0x7ff != 0 {
            return Err(Error::new(
                "language_objc_layout",
                "unknown or realized class_ro flags; do not apply a stale layout",
            ));
        }
        let name = self.reader.ptr(Reader::add(ro, 24)?, e)?;
        let name = self.reader.string(name, e)?;
        Ok((ro, flags, name))
    }
    fn methods(
        &mut self,
        list: u64,
        owner: u64,
        name: &str,
        meta: bool,
        context: &[Evidence],
    ) -> Result<()> {
        if list == 0 {
            return Ok(());
        }
        if list & 7 != 0 {
            return Err(Error::new(
                "language_objc_layout",
                "signed/tagged or relative list-of-lists requires a separate runtime profile",
            ));
        }
        let mut header = context.to_vec();
        let flags = self.reader.u32(list, &mut header)?;
        let count = self.reader.u32(Reader::add(list, 4)?, &mut header)?;
        let small = flags & 0x80000000 != 0;
        let stride = flags & !0xffff0003;
        if flags & 0x7fff0003 != 0 || stride != if small { 12 } else { 24 } {
            return Err(Error::new(
                "language_objc_layout",
                "unknown/direct-selector/fixed method-list flags or entry size",
            ));
        }
        if count > 8192 {
            return Err(Error::new(
                "language_metadata_limit",
                "method list exceeds8192entries",
            ));
        }
        for index in 0..count {
            check(self.reader.cancel)?;
            let entry = Reader::add(list, 8 + u64::from(index) * u64::from(stride))?;
            let mut e = header.clone();
            let bytes = self.reader.bytes(entry, stride as usize, &mut e)?;
            let (selector, types, implementation) = if small {
                let relative = |offset: usize| {
                    Reader::relative(
                        Reader::add(entry, offset as u64)?,
                        i32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()),
                    )
                };
                let selref = relative(0)?;
                let selector = self.reader.ptr(selref, &mut e)?;
                let types = if bytes[4..8] == [0; 4] {
                    0
                } else {
                    relative(4)?
                };
                (selector, types, relative(8)?)
            } else {
                (
                    u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                    u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                    u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                )
            };
            let selector = self.reader.string(selector, &mut e)?;
            let types = if types == 0 {
                None
            } else {
                Some(self.reader.string(types, &mut e)?)
            };
            let mut r = record(
                "method",
                format!("{}[{name} {selector}]", if meta { '+' } else { '-' }),
                implementation,
                e,
            );
            r.related.push(Related {
                relation: "declared_owner".into(),
                name: Some(name.into()),
                at: Some(Reader::at(owner)),
            });
            r.related.push(Related {
                relation: "method_metadata".into(),
                name: None,
                at: Some(Reader::at(entry)),
            });
            r.details.insert("selector".into(), selector);
            r.details.insert(
                "dispatch".into(),
                if meta { "class" } else { "instance" }.into(),
            );
            r.details.insert(
                "method_list".into(),
                if small {
                    "relative_indirect_selector"
                } else {
                    "absolute_pointers"
                }
                .into(),
            );
            if let Some(types) = types {
                r.details.insert("type_encoding".into(), types);
            } else {
                r.limitations.push("Method type encoding is absent".into());
            }
            if !self.reader.image.regions.iter().any(|v| {
                v.space == "virtual"
                    && v.permissions.contains('x')
                    && implementation >= v.start.0
                    && v.end().is_ok_and(|end| implementation < end)
            }) {
                r.status = "unsupported".into();
                r.limitations
                    .push("Implementation pointer does not address mapped executable bytes".into());
                self.complete = false;
            }
            self.push(r)?;
        }
        Ok(())
    }
    fn class(&mut self, class: u64, mut e: Vec<Evidence>) -> Result<()> {
        if !self.visited.insert(class) {
            return Ok(());
        }
        let (ro, flags, name) = self.ro(class, &mut e)?;
        if flags & 1 != 0 {
            return Err(Error::new(
                "language_objc_layout",
                "class list points to a metaclass",
            ));
        }
        let mut r = record("class", name.clone(), class, e);
        r.details
            .insert("class_ro_flags".into(), format!("{flags:#x}"));
        let superclass = self.reader.ptr(Reader::add(class, 8)?, &mut r.evidence);
        match superclass {
            Ok(0) => {}
            Ok(parent) => {
                let mut evidence = vec![];
                let parent_name = self.ro(parent, &mut evidence).ok().map(|(_, _, name)| name);
                r.evidence.extend(evidence);
                r.related.push(Related {
                    relation: "superclass".into(),
                    name: parent_name,
                    at: Some(Reader::at(parent)),
                });
            }
            Err(error) => {
                if error.code == "cancelled" {
                    return Err(error);
                }
                r.limitations
                    .push(format!("Superclass unresolved: {error}"));
                self.complete = false;
            }
        }
        let methods = self.reader.ptr(Reader::add(ro, 32)?, &mut r.evidence)?;
        let meta = self.reader.ptr(class, &mut r.evidence)?;
        let context = r.evidence.clone();
        self.push(r)?;
        self.methods(methods, class, &name, false, &context)?;
        if meta != 0 {
            let mut e = context;
            let (meta_ro, meta_flags, meta_name) = self.ro(meta, &mut e)?;
            if meta_flags & 1 == 0 || meta_name != name {
                return Err(Error::new(
                    "language_objc_layout",
                    "metaclass identity/flags disagree with class",
                ));
            }
            let methods = self.reader.ptr(Reader::add(meta_ro, 32)?, &mut e)?;
            self.methods(methods, class, &name, true, &e)?;
        }
        Ok(())
    }
    fn walk(&mut self) -> Result<()> {
        let sections = self
            .reader
            .image
            .sections
            .iter()
            .filter(|s| s.name == "__objc_classlist" || s.name == "__objc_selrefs")
            .collect::<Vec<_>>();
        for section in sections {
            if section.location.space != "virtual"
                || section.size % 8 != 0
                || section.size / 8 > 8192
            {
                return Err(Error::new(
                    "language_objc_layout",
                    "metadata pointer section requires bounded64-bit mapped entries",
                ));
            }
            for index in 0..section.size / 8 {
                check(self.reader.cancel)?;
                let at = Reader::add(section.location.address.0, index * 8)?;
                let mut e = vec![];
                let result = (|| -> Result<()> {
                    let target = self.reader.ptr(at, &mut e)?;
                    if section.name == "__objc_classlist" {
                        self.class(target, e.clone())
                    } else {
                        let name = self.reader.string(target, &mut e)?;
                        let mut r = record("selector", name, at, e.clone());
                        r.related.push(Related {
                            relation: "selector_string".into(),
                            name: None,
                            at: Some(Reader::at(target)),
                        });
                        self.push(r)
                    }
                })();
                if let Err(error) = result {
                    let limit = error.code == "language_metadata_limit";
                    self.unsupported(
                        at,
                        if section.name == "__objc_classlist" {
                            "class"
                        } else {
                            "selector"
                        },
                        error,
                        e,
                    )?;
                    if limit {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}
pub(super) fn inspect(image: &Image, max: usize, cancel: &dyn Fn() -> bool) -> Result<Output> {
    let present = image.sections.iter().any(|s| s.name.starts_with("__objc_"));
    let mut decoder = Decoder {
        reader: Reader::new(image, cancel),
        records: vec![],
        max,
        text_bytes: 0,
        complete: true,
        visited: BTreeSet::new(),
    };
    if present {
        let result = (|| -> Result<()> {
            if image.info.format != "macho"
                || image.info.bits != 64
                || image.info.endianness != "little"
                || image.info.relocatable
            {
                return Err(Error::new("language_objc_layout","ObjC2 profile requires linked64-bit little-endian Mach-O; object relocations/other runtimes require separate profiles"));
            }
            let info = image
                .sections
                .iter()
                .find(|s| s.name == "__objc_imageinfo")
                .ok_or_else(|| {
                    Error::new(
                        "language_objc_layout",
                        "Objective-C metadata has no image-info version",
                    )
                })?;
            if info.size != 8 || info.location.space != "virtual" {
                return Err(Error::new(
                    "language_objc_layout",
                    "unsupported Objective-C image-info layout",
                ));
            }
            let mut e = vec![];
            let version = decoder.reader.u32(info.location.address.0, &mut e)?;
            let flags = decoder
                .reader
                .u32(Reader::add(info.location.address.0, 4)?, &mut e)?;
            if version != 0 || flags & !0x60 != 0 {
                decoder.unsupported(info.location.address.0,"runtime",Error::new("language_objc_layout",format!("unsupported image-info version{version}/flags{flags:#x}; optimized shared-cache, signed/Swift/GC layouts need separate profiles")),e)?;
                return Ok(());
            }
            decoder.walk()
        })();
        if let Err(error) = result {
            decoder.unsupported(
                image.info.load_base.unwrap_or_default().0,
                "runtime",
                error,
                vec![],
            )?;
        }
    }
    let status = if !decoder.complete {
        "partial"
    } else if !present {
        "not_present"
    } else {
        "complete"
    };
    Ok(Output {pass:Pass {profile:PROFILE.into(),language:"objective_c".into(),status:status.into(),records:decoder.records.len(),limitations:vec!["On-disk linked plain ObjC2 image-info0, 64-bit class_ro and absolute/indirect-relative method lists; no optimized shared-cache, signed runtime objects or Swift class layouts".into(),"Relationships describe embedded metadata; dynamic message dispatch, categories/protocols/ivars and runtime method replacement remain separate evidence".into()]},records:decoder.records,complete:decoder.complete})
}
