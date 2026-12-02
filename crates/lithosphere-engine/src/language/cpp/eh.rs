//! Bounded Itanium LSDA relationships; no CFA execution or invented catch edges.
use super::*;
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, Pointer, UnwindSection};
struct Frame {
    start: u64,
    end: u64,
    lsda: u64,
    personality: String,
    evidence: Vec<Evidence>,
}
struct Cursor<'a> {
    data: &'a [u8],
    base: u64,
    pos: usize,
}
impl Cursor<'_> {
    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::new("language_cpp_lsda", "truncated exception table"))?;
        self.pos += 1;
        Ok(b)
    }
    fn integer(&mut self, width: usize) -> Result<u64> {
        let mut value = 0u64;
        for i in 0..width {
            value |= u64::from(self.byte()?) << (i * 8);
        }
        Ok(value)
    }
    fn uleb(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                return Err(Error::new("language_cpp_lsda", "ULEB128 overflows64bits"));
            }
            v |= u64::from(b & 0x7f) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Error::new("language_cpp_lsda", "ULEB128 exceeds10bytes"))
    }
    fn sleb(&mut self) -> Result<i64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            if i == 9 && !matches!(b, 0 | 0x7f) {
                return Err(Error::new("language_cpp_lsda", "SLEB128 overflows64bits"));
            }
            v |= u64::from(b & 0x7f).wrapping_shl((i * 7) as u32);
            if b & 0x80 == 0 {
                let bits = (i + 1) * 7;
                if bits < 64 && b & 0x40 != 0 {
                    v |= u64::MAX << bits;
                }
                return Ok(v as i64);
            }
        }
        Err(Error::new("language_cpp_lsda", "SLEB128 exceeds10bytes"))
    }
    fn value(&mut self, encoding: u8) -> Result<i128> {
        match encoding & 15 {
            0 => Ok(i128::from(self.integer(8)?)),
            1 => Ok(i128::from(self.uleb()?)),
            2 => Ok(i128::from(self.integer(2)?)),
            3 => Ok(i128::from(self.integer(4)?)),
            4 => Ok(i128::from(self.integer(8)?)),
            9 => Ok(i128::from(self.sleb()?)),
            10 => Ok(i128::from(self.integer(2)? as i16)),
            11 => Ok(i128::from(self.integer(4)? as i32)),
            12 => Ok(i128::from(self.integer(8)? as i64)),
            _ => Err(Error::new(
                "language_cpp_lsda",
                "unsupported exception scalar encoding",
            )),
        }
    }
    fn unsigned(&mut self, encoding: u8) -> Result<u64> {
        if encoding & 0xf0 != 0 {
            return Err(Error::new(
                "language_cpp_lsda",
                "call-site offsets must use a scalar encoding",
            ));
        }
        u64::try_from(self.value(encoding)?)
            .map_err(|_| Error::new("language_cpp_lsda", "negative/overflowing call-site offset"))
    }
    fn encoded(&mut self, encoding: u8) -> Result<(u64, bool)> {
        if encoding == 0xff {
            return Err(Error::new(
                "language_cpp_lsda",
                "required encoded pointer is omitted",
            ));
        }
        let field = Reader::add(self.base, self.pos as u64)?;
        let mut value = self.value(encoding)?;
        if value == 0 {
            return Ok((0, encoding & 0x80 != 0));
        }
        let base = match encoding & 0x70 {
            0 => 0,
            0x10 => field,
            _ => {
                return Err(Error::new(
                    "language_cpp_lsda",
                    "unsupported exception pointer base/alignment",
                ))
            }
        };
        if base != 0 && encoding & 15 == 0 {
            value = i128::from(value as u64 as i64);
        }
        let value = u64::try_from(i128::from(base) + value)
            .map_err(|_| Error::new("language_cpp_lsda", "exception pointer overflows"))?;
        Ok((value, encoding & 0x80 != 0))
    }
}
fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| Error::new("language_cpp_lsda", "exception offset overflows"))?,
        )
        .ok_or_else(|| Error::new("language_cpp_lsda", "truncated unwind index"))?
        .try_into()
        .unwrap(),
    ))
}
impl Decoder<'_> {
    fn encoded_metadata(
        &mut self,
        cursor: &mut Cursor<'_>,
        encoding: u8,
        e: &mut Vec<Evidence>,
    ) -> Result<(u64, bool)> {
        if encoding & 0x7f == 0 {
            let field = Reader::add(cursor.base, cursor.pos as u64)?;
            cursor.integer(8)?;
            return Ok((self.pointer(field, e)?, encoding & 0x80 != 0));
        }
        cursor.encoded(encoding)
    }
    fn personality(&mut self, pointer: Pointer, e: &mut Vec<Evidence>) -> Result<String> {
        let (at, indirect) = match pointer {
            Pointer::Direct(at) => (at, false),
            Pointer::Indirect(at) => (at, true),
        };
        if indirect {
            if let Some(r) = self.relocs.get(&at) {
                let name = normalized(self.reader.image, &r.target);
                if name == "__gxx_personality_v0" {
                    self.reader.raw(at, 8, e)?;
                    e.push(Evidence {
                        source: "relocation_symbol".into(),
                        symbol_index: None,
                        original_symbol: Some(r.target.clone()),
                        at: Some(Reader::at(at)),
                        hex: None,
                    });
                    return Ok(name.into());
                }
                if matches!(
                    name,
                    "__objc_personality_v0"
                        | "rust_eh_personality"
                        | "__swift_personality_v0"
                        | "__gcc_personality_v0"
                ) {
                    return Err(Error::new(
                        "language_foreign_personality",
                        "handler belongs to another language pass",
                    ));
                }
            }
        }
        let target = if indirect { self.pointer(at, e)? } else { at };
        if self.symbol_names.get(&target).is_some_and(|s| {
            s.iter()
                .any(|s| normalized(self.reader.image, &s.name) == "__gxx_personality_v0")
        }) {
            Ok("__gxx_personality_v0".into())
        } else {
            Err(Error::new(
                "language_cpp_personality",
                "exception personality is not identified as Itanium C++ __gxx_personality_v0",
            ))
        }
    }
    fn compact_frames(&mut self) -> Result<Vec<Frame>> {
        let Some(section) = self
            .reader
            .image
            .sections
            .iter()
            .find(|s| s.name == "__unwind_info" && s.location.space == "virtual")
        else {
            return Ok(vec![]);
        };
        if section.size > 65536 {
            return Err(Error::new(
                "language_metadata_limit",
                "compact exception index exceeds64KiB pass budget",
            ));
        }
        let mut evidence = vec![];
        let data = self.reader.bytes(
            section.location.address.0,
            section.size as usize,
            &mut evidence,
        )?;
        if u32_at(&data, 0)? != 1 {
            return Err(Error::new(
                "language_cpp_lsda",
                "unsupported compact-unwind version",
            ));
        }
        let personality_offset = u32_at(&data, 12)? as usize;
        let personalities = u32_at(&data, 16)? as usize;
        let index = u32_at(&data, 20)? as usize;
        let count = u32_at(&data, 24)? as usize;
        if count == 0 || count > 8192 || personalities > 3 {
            return Err(Error::new(
                "language_cpp_lsda",
                "invalid compact personality/index count",
            ));
        }
        let unwind = crate::unwind::import(self.reader.image, self.reader.cancel)?;
        let base = self.reader.image.info.load_base.unwrap_or_default().0;
        let mut frames = vec![];
        for i in 0..count - 1 {
            check(self.reader.cancel)?;
            let row = index
                .checked_add(i * 12)
                .ok_or_else(|| Error::new("language_cpp_lsda", "compact index overflows"))?;
            let start = u32_at(&data, row + 8)? as usize;
            let end = u32_at(&data, row + 20)? as usize;
            if end < start
                || !(end - start).is_multiple_of(8)
                || end > data.len()
                || (end - start) / 8 > 8192
            {
                return Err(Error::new(
                    "language_cpp_lsda",
                    "invalid compact LSDA array extent",
                ));
            }
            for at in (start..end).step_by(8) {
                let function = Reader::add(base, u64::from(u32_at(&data, at)?))?;
                let lsda = Reader::add(base, u64::from(u32_at(&data, at + 4)?))?;
                let range = unwind
                    .ranges
                    .iter()
                    .find(|r| r.format == "macho-compact" && r.start.address.0 == function)
                    .ok_or_else(|| {
                        Error::new(
                            "language_cpp_lsda",
                            "LSDA descriptor has no validated compact function range",
                        )
                    })?;
                let p = range.details["personality_index"].as_u64().unwrap_or(0) as usize;
                if !range.details["has_lsda"].as_bool().unwrap_or(false)
                    || p == 0
                    || p > personalities
                {
                    return Err(Error::new(
                        "language_cpp_lsda",
                        "LSDA/function personality flags disagree",
                    ));
                }
                let slot = Reader::add(
                    base,
                    u64::from(u32_at(&data, personality_offset + (p - 1) * 4)?),
                )?;
                let mut e = evidence.clone();
                let personality = match self.personality(Pointer::Indirect(slot), &mut e) {
                    Err(error) if error.code == "language_foreign_personality" => continue,
                    result => result?,
                };
                frames.push(Frame {
                    start: function,
                    end: range.end.0,
                    lsda,
                    personality,
                    evidence: e,
                });
            }
        }
        Ok(frames)
    }
    fn dwarf_frames(&mut self) -> Result<Vec<Frame>> {
        let Some(section) = self.reader.image.sections.iter().find(|s| {
            matches!(s.name.as_str(), "__eh_frame" | ".eh_frame") && s.location.space == "virtual"
        }) else {
            return Ok(vec![]);
        };
        if section.size > 65536 {
            return Err(Error::new(
                "language_metadata_limit",
                "DWARF exception index exceeds64KiB pass budget",
            ));
        }
        let mut e = vec![];
        let data = self
            .reader
            .bytes(section.location.address.0, section.size as usize, &mut e)?;
        let frame = EhFrame::new(&data, LittleEndian);
        let bases = BaseAddresses::default()
            .set_eh_frame(section.location.address.0)
            .set_text(self.reader.image.info.load_base.unwrap_or_default().0);
        let mut entries = frame.entries(&bases);
        let mut result = vec![];
        let mut count = 0;
        while let Some(entry) = entries
            .next()
            .map_err(|e| Error::new("language_cpp_lsda", e.to_string()))?
        {
            check(self.reader.cancel)?;
            count += 1;
            if count > 8192 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "DWARF exception entries exceed8192",
                ));
            }
            if let CieOrFde::Fde(partial) = entry {
                let fde = partial
                    .parse(EhFrame::cie_from_offset)
                    .map_err(|e| Error::new("language_cpp_lsda", e.to_string()))?;
                let Some(lsda) = fde.lsda() else {
                    continue;
                };
                let mut evidence = e.clone();
                let personality = match self.personality(
                    fde.personality().ok_or_else(|| {
                        Error::new("language_cpp_personality", "LSDA has no personality")
                    })?,
                    &mut evidence,
                ) {
                    Err(error) if error.code == "language_foreign_personality" => continue,
                    result => result?,
                };
                let lsda = match lsda {
                    Pointer::Direct(at) => at,
                    Pointer::Indirect(at) => self.pointer(at, &mut evidence)?,
                };
                let start = fde.initial_address();
                let end = Reader::add(start, fde.len())?;
                if !self.executable(start)
                    || !self.executable(
                        end.checked_sub(1)
                            .ok_or_else(|| Error::new("language_cpp_lsda", "empty FDE"))?,
                    )
                {
                    return Err(Error::new(
                        "language_cpp_lsda",
                        "FDE exception range is not executable",
                    ));
                }
                result.push(Frame {
                    start,
                    end,
                    lsda,
                    personality,
                    evidence,
                });
            }
        }
        Ok(result)
    }
    fn catch_type(
        &mut self,
        address: u64,
        indirect: bool,
        e: &mut Vec<Evidence>,
    ) -> Result<Related> {
        if address == 0 {
            return Ok(Related {
                relation: "catch_all".into(),
                name: None,
                at: None,
            });
        }
        let target = if indirect {
            match self.pointer(address, e) {
                Ok(target) => target,
                Err(error) if error.code == "language_cpp_binding" => {
                    if let Some(r) = self.relocs.get(&address) {
                        let symbol = normalized(self.reader.image, &r.target);
                        if symbol.starts_with("_ZTI") && r.addend == "0" {
                            if let Some(name) = symbols::cpp(symbol)
                                .and_then(|s| s.strip_prefix("typeinfo for ").map(str::to_owned))
                            {
                                self.reader.raw(address, 8, e)?;
                                e.push(Evidence {
                                    source: "relocation_symbol".into(),
                                    symbol_index: None,
                                    original_symbol: Some(r.target.clone()),
                                    at: Some(Reader::at(address)),
                                    hex: None,
                                });
                                return Ok(Related {
                                    relation: "caught_external_type_info".into(),
                                    name: Some(name),
                                    at: None,
                                });
                            }
                        }
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        } else {
            address
        };
        let name = if let Some(name) = self.names.get(&target) {
            name.clone()
        } else {
            self.type_name(target, e)?.0
        };
        Ok(Related {
            relation: "caught_type_info".into(),
            name: Some(name),
            at: Some(Reader::at(target)),
        })
    }
    fn lsda(&mut self, frame: Frame) -> Result<()> {
        let section = self
            .reader
            .image
            .sections
            .iter()
            .find(|s| {
                s.location.space == "virtual"
                    && frame.lsda >= s.location.address.0
                    && s.location
                        .address
                        .0
                        .checked_add(s.size)
                        .is_some_and(|end| frame.lsda < end)
            })
            .ok_or_else(|| {
                Error::new("language_cpp_lsda", "LSDA is not inside an actual section")
            })?;
        let end = Reader::add(section.location.address.0, section.size)?;
        let extent = usize::try_from(end - frame.lsda)
            .unwrap_or(usize::MAX)
            .min(65536);
        let mut source = frame.evidence;
        let data = self.reader.bytes(frame.lsda, extent, &mut source)?;
        let mut cursor = Cursor {
            data: &data,
            base: frame.lsda,
            pos: 0,
        };
        let lp_encoding = cursor.byte()?;
        let lp = if lp_encoding == 0xff {
            frame.start
        } else {
            let (value, indirect) = self.encoded_metadata(&mut cursor, lp_encoding, &mut source)?;
            if indirect {
                self.pointer(value, &mut source)?
            } else {
                value
            }
        };
        let type_encoding = cursor.byte()?;
        let type_base = if type_encoding == 0xff {
            None
        } else {
            let offset = cursor.uleb()?;
            Some(
                cursor
                    .pos
                    .checked_add(usize::try_from(offset).map_err(|_| {
                        Error::new("language_cpp_lsda", "type table offset exceeds host")
                    })?)
                    .ok_or_else(|| {
                        Error::new("language_cpp_lsda", "type table offset overflows")
                    })?,
            )
        };
        let call_encoding = cursor.byte()?;
        let call_length = usize::try_from(cursor.uleb()?)
            .map_err(|_| Error::new("language_cpp_lsda", "call-site extent exceeds host"))?;
        let call_end = cursor
            .pos
            .checked_add(call_length)
            .filter(|v| *v <= data.len())
            .ok_or_else(|| {
                Error::new("language_cpp_lsda", "call-site table exceeds LSDA extent")
            })?;
        let actions = call_end;
        if type_base.is_some_and(|b| b < actions || b > data.len()) {
            return Err(Error::new(
                "language_cpp_lsda",
                "type table overlaps call sites or leaves the LSDA section",
            ));
        }
        let mut count = 0;
        let mut previous_end = None;
        while cursor.pos < call_end {
            check(self.reader.cancel)?;
            count += 1;
            if count > 8192 {
                return Err(Error::new(
                    "language_metadata_limit",
                    "LSDA call sites exceed8192",
                ));
            }
            let entry = cursor.pos;
            let begin = cursor.unsigned(call_encoding)?;
            let length = cursor.unsigned(call_encoding)?;
            let landing = cursor.unsigned(call_encoding)?;
            let action = cursor.uleb()?;
            if cursor.pos > call_end || length == 0 || landing == 0 && action != 0 {
                return Err(Error::new(
                    "language_cpp_lsda",
                    "invalid call-site entry extent",
                ));
            }
            let start = Reader::add(frame.start, begin)?;
            let code_end = Reader::add(start, length)?;
            if start < frame.start
                || code_end > frame.end
                || previous_end.is_some_and(|end| start < end)
            {
                return Err(Error::new(
                    "language_cpp_lsda",
                    "call-site range leaves its unwind function",
                ));
            }
            previous_end = Some(code_end);
            let mut evidence = source.clone();
            let mut related = vec![Related {
                relation: "unwind_function".into(),
                name: None,
                at: Some(Reader::at(frame.start)),
            }];
            let mut cleanup = false;
            if landing != 0 {
                let target = Reader::add(lp, landing)?;
                if !self.executable(target) {
                    return Err(Error::new(
                        "language_cpp_lsda",
                        "landing pad does not address executable bytes",
                    ));
                }
                related.push(Related {
                    relation: "landing_pad".into(),
                    name: None,
                    at: Some(Reader::at(target)),
                });
                cleanup = action == 0;
            }
            if action != 0 {
                let mut at = actions
                    .checked_add(usize::try_from(action - 1).map_err(|_| {
                        Error::new("language_cpp_lsda", "action offset exceeds host")
                    })?)
                    .ok_or_else(|| Error::new("language_cpp_lsda", "action offset overflows"))?;
                let mut seen = BTreeSet::new();
                loop {
                    if at < actions || seen.len() >= 64 || !seen.insert(at) {
                        return Err(Error::new(
                            "language_cpp_lsda",
                            "action chain exceeds64entries or cycles",
                        ));
                    }
                    let mut a = Cursor {
                        data: &data,
                        base: frame.lsda,
                        pos: at,
                    };
                    let index = a.sleb()?;
                    let next_base = a.pos;
                    let next = a.sleb()?;
                    if index == 0 {
                        cleanup = true;
                    } else if index < 0 {
                        return Err(Error::new(
                            "language_cpp_lsda",
                            "dynamic exception specification actions are unsupported",
                        ));
                    } else {
                        let width = match type_encoding & 15 {
                            0 | 4 | 12 => 8,
                            2 | 10 => 2,
                            3 | 11 => 4,
                            _ => {
                                return Err(Error::new(
                                    "language_cpp_lsda",
                                    "catch type table requires a fixed-width encoding",
                                ))
                            }
                        };
                        let bytes = usize::try_from(index)
                            .ok()
                            .and_then(|n| n.checked_mul(width))
                            .ok_or_else(|| {
                                Error::new("language_cpp_lsda", "type index overflows")
                            })?;
                        let at = type_base
                            .and_then(|b| b.checked_sub(bytes))
                            .ok_or_else(|| {
                                Error::new("language_cpp_lsda", "type index leaves its type table")
                            })?;
                        if at < actions || a.pos > at {
                            return Err(Error::new(
                                "language_cpp_lsda",
                                "type table overlaps the action chain",
                            ));
                        }
                        let mut t = Cursor {
                            data: &data,
                            base: frame.lsda,
                            pos: at,
                        };
                        let (value, indirect) =
                            self.encoded_metadata(&mut t, type_encoding, &mut evidence)?;
                        related.push(self.catch_type(value, indirect, &mut evidence)?);
                    }
                    if next == 0 {
                        break;
                    }
                    at = next_base
                        .checked_add_signed(isize::try_from(next).map_err(|_| {
                            Error::new("language_cpp_lsda", "action displacement exceeds host")
                        })?)
                        .ok_or_else(|| {
                            Error::new("language_cpp_lsda", "action displacement overflows")
                        })?;
                }
            }
            let mut row = record(
                "exception_region",
                format!("C++ exception region at {}", Address(start)),
                start,
                evidence,
            );
            row.related = related;
            row.details.insert("length".into(), length.to_string());
            row.details
                .insert("lsda".into(), Address(frame.lsda).to_string());
            row.details.insert(
                "call_site_entry".into(),
                Address(Reader::add(frame.lsda, entry as u64)?).to_string(),
            );
            row.details
                .insert("personality".into(), frame.personality.clone());
            row.details.insert("cleanup".into(), cleanup.to_string());
            row.limitations.push("Language-specific table relationship only; machine SSA does not acquire invented source-level catch semantics".into());
            self.push(row)?;
        }
        Ok(())
    }
    pub(super) fn exceptions(&mut self) -> Result<()> {
        let mut frames = BTreeMap::new();
        for frame in self
            .compact_frames()?
            .into_iter()
            .chain(self.dwarf_frames()?)
        {
            if let Some(prior) = frames.get(&frame.start) {
                let prior: &Frame = prior;
                if prior.lsda != frame.lsda {
                    return Err(Error::new(
                        "language_cpp_lsda",
                        "compact and DWARF LSDA identities disagree",
                    ));
                }
            }
            frames.insert(frame.start, frame);
        }
        for (_, frame) in frames {
            self.lsda(frame)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_and_absolute_null_catch_all_are_distinct_and_cycles_fail() {
        for mode in 0..3 {
            let mut bytes = vec![0; 512];
            if mode == 0 {
                bytes[0x100..0x108].copy_from_slice(&[0xff, 0xff, 1, 4, 0, 4, 8, 0]);
            } else {
                bytes[0x100..0x10b].copy_from_slice(&[
                    0xff,
                    0,
                    21,
                    1,
                    4,
                    0,
                    4,
                    8,
                    1,
                    1,
                    if mode == 2 { 0x7f } else { 0 },
                ]);
            }
            let mut image = Image::from_bytes(
                bytes,
                Some(crate::RawConfig {
                    architecture: "x86_64".into(),
                    base: Address(0x1000),
                    virtual_size: None,
                    mappings: None,
                }),
                crate::Limits::default(),
            )
            .unwrap();
            image.sections.push(crate::Section {
                index: 0,
                name: "__gcc_except_tab".into(),
                location: Reader::at(0x1100),
                size: 32,
                file_offset: Some(Address(0x100)),
                file_size: 32,
                kind: "data".into(),
            });
            let mut decoder = Decoder {
                reader: Reader::new(&image, &|| false),
                records: vec![],
                max: 10,
                text_bytes: 0,
                complete: true,
                relocs: BTreeMap::new(),
                names: BTreeMap::new(),
                kinds: BTreeMap::new(),
                symbol_names: BTreeMap::new(),
                symbol_targets: BTreeMap::new(),
                ambiguous: BTreeSet::new(),
            };
            let result = decoder.lsda(Frame {
                start: 0x1000,
                end: 0x1040,
                lsda: 0x1100,
                personality: "__gxx_personality_v0".into(),
                evidence: vec![],
            });
            if mode == 2 {
                assert!(result.unwrap_err().message.contains("cycles"));
            } else {
                result.unwrap();
                assert_eq!(decoder.records.len(), 1);
                let row = &decoder.records[0];
                assert_eq!(
                    row.details["cleanup"],
                    if mode == 0 { "true" } else { "false" }
                );
                assert_eq!(
                    row.related.iter().any(|r| r.relation == "catch_all"),
                    mode == 1
                );
            }
        }
    }
    #[test]
    fn bounded_leb_and_relative_native_pointer_decoding_rejects_malformed_data() {
        let mut c = Cursor {
            data: &[0xe5, 0x8e, 0x26],
            base: 0,
            pos: 0,
        };
        assert_eq!(c.uleb().unwrap(), 624485);
        let mut c = Cursor {
            data: &[0x9b, 0xf1, 0x59],
            base: 0,
            pos: 0,
        };
        assert_eq!(c.sleb().unwrap(), -624485);
        let bytes = (-8i64).to_le_bytes();
        let mut c = Cursor {
            data: &bytes,
            base: 0x1000,
            pos: 0,
        };
        assert_eq!(c.encoded(0x10).unwrap(), (0xff8, false));
        for data in [&[0xff; 11][..], &[0x80][..]] {
            let mut c = Cursor {
                data,
                base: 0,
                pos: 0,
            };
            assert!(c.uleb().is_err());
        }
        let mut c = Cursor {
            data: &[0xff; 11],
            base: 0,
            pos: 0,
        };
        assert!(c.sleb().is_err());
        let mut c = Cursor {
            data: &[1, 0, 0, 0],
            base: 0,
            pos: 0,
        };
        assert!(c.encoded(0x23).is_err());
    }
}
