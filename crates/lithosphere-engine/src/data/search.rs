//! Bounded, source-linked searches. A decoded match does not prove executable code.
use super::{check, read, Endian, Range, MAX_RANGE_BYTES};
use crate::{Address, Error, Image, Location, ReadSpan, Result};
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

const MAX_MATCHES: usize = 10000;
const MAX_PATTERN: usize = 4096;
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum NumberType {
    U8,
    I8,
    U16,
    I16,
    U24,
    I24,
    U32,
    I32,
    U48,
    I48,
    U64,
    I64,
    U128,
    I128,
    F32,
    F64,
}
impl NumberType {
    fn width(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U24 | Self::I24 => 3,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U48 | Self::I48 => 6,
            Self::U64 | Self::I64 | Self::F64 => 8,
            Self::U128 | Self::I128 => 16,
        }
    }
    fn signed(self) -> bool {
        matches!(
            self,
            Self::I8 | Self::I16 | Self::I24 | Self::I32 | Self::I48 | Self::I64 | Self::I128
        )
    }
    fn floating(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}
fn alignment() -> u8 {
    1
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    Strings {
        encoding: Encoding,
        min_chars: usize,
        #[serde(default)]
        null_terminated: bool,
    },
    Regex {
        pattern: String,
        #[serde(default)]
        case_insensitive: bool,
    },
    Bytes {
        pattern: String,
    },
    Number {
        ty: NumberType,
        endian: Endian,
        minimum: String,
        maximum: String,
        #[serde(default = "alignment")]
        alignment: u8,
    },
    Instructions {
        pattern: String,
        #[serde(default)]
        case_insensitive: bool,
    },
}
#[derive(Debug, Serialize)]
pub struct Match {
    pub range: Range,
    pub preview_hex: String,
    pub preview_spans: Vec<ReadSpan>,
    pub display: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub query: Query,
    pub ranges: Vec<Range>,
    pub matches: Vec<Match>,
    pub bytes_read: u64,
    pub complete: bool,
    pub match_limit: usize,
    pub limit_reason: Option<&'static str>,
    pub interpretation_only: bool,
}
enum Bound {
    Unsigned(u128),
    Signed(i128),
    Float(f64),
}
enum Prepared {
    Strings(Encoding, usize, bool),
    Regex(Regex),
    Bytes(Vec<(u8, u8)>),
    Number(NumberType, Endian, Bound, Bound, u8),
    Instructions(Regex),
}
fn regex(pattern: &str, case_insensitive: bool) -> Result<Regex> {
    if pattern.len() > MAX_PATTERN {
        return Err(Error::new("search_pattern", "pattern exceeds4096bytes"));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .unicode(false)
        .size_limit(1024 * 1024)
        .dfa_size_limit(1024 * 1024)
        .nest_limit(64)
        .build()
        .map_err(|e| Error::new("search_pattern", e.to_string()))
}
fn unsigned(text: &str) -> Result<u128> {
    let result = if let Some(hex) = text.strip_prefix("0x") {
        u128::from_str_radix(hex, 16)
    } else {
        text.parse()
    };
    result.map_err(|_| Error::new("search_number", "invalid unsigned numeric bound"))
}
fn bound(ty: NumberType, text: &str) -> Result<Bound> {
    let width = ty.width() * 8;
    if ty.floating() {
        let f = text
            .parse::<f64>()
            .map_err(|_| Error::new("search_number", "invalid floating bound"))?;
        if f.is_nan() {
            return Err(Error::new(
                "search_number",
                "NaN cannot order a numeric range",
            ));
        }
        return Ok(Bound::Float(f));
    }
    if ty.signed() {
        let negative = text.starts_with('-');
        let value = unsigned(if negative { &text[1..] } else { text })?;
        let maximum = 1u128 << (width - 1);
        if value > maximum || !negative && value == maximum {
            return Err(Error::new(
                "search_number",
                "signed bound exceeds selected width",
            ));
        }
        let signed = if negative && value == 1u128 << 127 {
            i128::MIN
        } else {
            let value = value as i128;
            if negative {
                -value
            } else {
                value
            }
        };
        Ok(Bound::Signed(signed))
    } else {
        let value = unsigned(text)?;
        if width < 128 && value >= 1u128 << width {
            return Err(Error::new(
                "search_number",
                "unsigned bound exceeds selected width",
            ));
        }
        Ok(Bound::Unsigned(value))
    }
}
fn ordered(a: &Bound, b: &Bound) -> bool {
    match (a, b) {
        (Bound::Unsigned(a), Bound::Unsigned(b)) => a <= b,
        (Bound::Signed(a), Bound::Signed(b)) => a <= b,
        (Bound::Float(a), Bound::Float(b)) => a <= b,
        _ => false,
    }
}
fn prepare(query: &Query) -> Result<Prepared> {
    Ok(match query {
        Query::Strings {
            encoding,
            min_chars,
            null_terminated,
        } => {
            if !(1..=4096).contains(min_chars) {
                return Err(Error::new(
                    "search_pattern",
                    "minimum string length must be1..4096characters",
                ));
            }
            Prepared::Strings(*encoding, *min_chars, *null_terminated)
        }
        Query::Regex {
            pattern,
            case_insensitive,
        } => Prepared::Regex(regex(pattern, *case_insensitive)?),
        Query::Instructions {
            pattern,
            case_insensitive,
        } => Prepared::Instructions(regex(pattern, *case_insensitive)?),
        Query::Bytes { pattern } => {
            if pattern.len() > MAX_PATTERN * 3 {
                return Err(Error::new(
                    "search_pattern",
                    "byte pattern exceeds4096bytes",
                ));
            }
            let mut bytes = vec![];
            for token in pattern.split_ascii_whitespace() {
                if token.len() != 2 {
                    return Err(Error::new(
                        "search_pattern",
                        "byte patterns require hex pairs or nibble wildcards, such as48 ?? A? ?F",
                    ));
                }
                let mut value = 0;
                let mut mask = 0;
                for c in token.chars() {
                    value <<= 4;
                    mask <<= 4;
                    if c != '?' {
                        value |= c
                            .to_digit(16)
                            .ok_or_else(|| Error::new("search_pattern", "invalid hex nibble"))?
                            as u8;
                        mask |= 15;
                    }
                }
                bytes.push((value, mask));
            }
            if bytes.is_empty() || bytes.len() > MAX_PATTERN {
                return Err(Error::new(
                    "search_pattern",
                    "byte patterns require1..4096bytes",
                ));
            }
            Prepared::Bytes(bytes)
        }
        Query::Number {
            ty,
            endian,
            minimum,
            maximum,
            alignment,
        } => {
            if !alignment.is_power_of_two() || *alignment > 16 {
                return Err(Error::new("search_number", "alignment must be1,2,4,8or16"));
            }
            let lo = bound(*ty, minimum)?;
            let hi = bound(*ty, maximum)?;
            if !ordered(&lo, &hi) {
                return Err(Error::new("search_number", "minimum exceeds maximum"));
            }
            Prepared::Number(*ty, *endian, lo, hi, *alignment)
        }
    })
}
fn normalize(ranges: &[Range]) -> Result<Vec<Range>> {
    if ranges.is_empty() || ranges.len() > 64 {
        return Err(Error::new("search_limit", "select1..64 ranges"));
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_by(|a, b| (&a.at.space, a.at.address).cmp(&(&b.at.space, b.at.address)));
    let mut total = 0u64;
    let mut result: Vec<Range> = vec![];
    for range in sorted {
        range.bounded(MAX_RANGE_BYTES)?;
        total = total
            .checked_add(range.length)
            .ok_or_else(|| Error::new("search_limit", "total range length overflows"))?;
        if total > MAX_RANGE_BYTES {
            return Err(Error::new(
                "search_limit",
                "total selected data exceeds64MiB",
            ));
        }
        if let Some(previous) = result.last_mut() {
            if previous.at.space == range.at.space {
                let end = previous.end()?;
                if range.at.address.0 < end.0 {
                    return Err(Error::new("search_range", "selected ranges overlap"));
                }
                if range.at.address == end {
                    previous.length += range.length;
                    continue;
                }
            }
        }
        result.push(range);
    }
    Ok(result)
}
fn whole(
    image: &Image,
    range: &Range,
    cancel: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, Vec<ReadSpan>)> {
    let mut bytes = Vec::with_capacity(range.length as usize);
    let mut spans = vec![];
    let chunk = image.limits.max_read_bytes.min(65536) as u64;
    if chunk == 0 {
        return Err(Error::new(
            "read_limit",
            "search requires a nonzero read budget",
        ));
    }
    while (bytes.len() as u64) < range.length {
        check(cancel)?;
        let offset = bytes.len() as u64;
        let count = chunk.min(range.length - offset);
        let piece = Range {
            at: Location {
                space: range.at.space.clone(),
                address: Address(range.at.address.0 + offset),
            },
            length: count,
        };
        let (data, pieces) = read(image, &piece, cancel)?;
        bytes.extend(data);
        spans.extend(pieces);
    }
    Ok((bytes, spans))
}
struct Collector<'a> {
    image: &'a Image,
    range: &'a Range,
    bytes: &'a [u8],
    matches: &'a mut Vec<Match>,
    cap: usize,
    cancel: &'a dyn Fn() -> bool,
    ticks: usize,
}
impl Collector<'_> {
    fn step(&mut self) -> Result<()> {
        self.ticks += 1;
        if self.ticks.is_multiple_of(1024) {
            check(self.cancel)?;
        }
        Ok(())
    }
    fn push(&mut self, start: usize, end: usize, display: String) -> Result<bool> {
        self.step()?;
        if self.matches.len() == self.cap {
            return Ok(false);
        }
        let at = Location {
            space: self.range.at.space.clone(),
            address: Address(self.range.at.address.0 + start as u64),
        };
        let preview_length = (end - start).min(64).min(self.image.limits.max_read_bytes);
        let (_, preview_spans) = read(
            self.image,
            &Range {
                at: at.clone(),
                length: preview_length as u64,
            },
            self.cancel,
        )?;
        self.matches.push(Match {
            range: Range {
                at,
                length: (end - start) as u64,
            },
            preview_hex: crate::hex(&self.bytes[start..start + preview_length]),
            preview_spans,
            display: display.chars().take(256).collect(),
        });
        Ok(true)
    }
}
fn character(bytes: &[u8], at: usize, encoding: Encoding) -> Option<(char, usize)> {
    let first = *bytes.get(at)?;
    match encoding {
        Encoding::Ascii => first.is_ascii().then_some((first as char, 1)),
        Encoding::Utf8 => {
            let width = match first {
                0..=127 => 1,
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return None,
            };
            std::str::from_utf8(bytes.get(at..at + width)?)
                .ok()?
                .chars()
                .next()
                .map(|c| (c, width))
        }
        Encoding::Utf16Le | Encoding::Utf16Be => {
            let word = |at: usize| {
                let pair: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
                Some(if matches!(encoding, Encoding::Utf16Le) {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                })
            };
            let first = word(at)?;
            if (0xd800..=0xdbff).contains(&first) {
                let second = word(at + 2)?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return None;
                }
                char::from_u32(0x10000 + ((first as u32 - 0xd800) << 10) + (second as u32 - 0xdc00))
                    .map(|c| (c, 4))
            } else {
                char::from_u32(first as u32).map(|c| (c, 2))
            }
        }
    }
}
fn strings(
    c: &mut Collector<'_>,
    encoding: Encoding,
    min_chars: usize,
    null_terminated: bool,
) -> Result<bool> {
    let unit = if matches!(encoding, Encoding::Utf16Le | Encoding::Utf16Be) {
        2
    } else {
        1
    };
    for parity in 0..unit {
        let mut cursor = parity;
        while cursor < c.bytes.len() {
            c.step()?;
            let start = cursor;
            let mut chars = 0;
            let mut display = String::new();
            while let Some((character, width)) = character(c.bytes, cursor, encoding) {
                c.step()?;
                if character.is_control() {
                    break;
                }
                if display.len() < 512 {
                    display.push(character);
                }
                chars += 1;
                cursor += width;
            }
            let terminated = character(c.bytes, cursor, encoding).is_some_and(|(c, _)| c == '\0');
            if chars >= min_chars
                && (!null_terminated || terminated)
                && !c.push(start, cursor, display)?
            {
                return Ok(false);
            }
            cursor = cursor.saturating_add(unit);
        }
    }
    Ok(true)
}
fn search_one(
    image: &Image,
    c: &mut Collector<'_>,
    query: &Prepared,
    spans: &[ReadSpan],
) -> Result<bool> {
    match query {
        Prepared::Strings(encoding, n, terminated) => strings(c, *encoding, *n, *terminated),
        Prepared::Regex(regex) => {
            for found in regex.find_iter(c.bytes) {
                check(c.cancel)?;
                if !c.push(
                    found.start(),
                    found.end(),
                    String::from_utf8_lossy(
                        &c.bytes[found.start()..found.end().min(found.start() + 512)],
                    )
                    .into_owned(),
                )? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Prepared::Bytes(pattern) => {
            if pattern.len() > c.bytes.len() {
                return Ok(true);
            }
            let mut histogram = [0usize; 256];
            for (i, b) in c.bytes.iter().enumerate() {
                if i % 4096 == 0 {
                    check(c.cancel)?;
                }
                histogram[*b as usize] += 1;
            }
            let anchor = pattern
                .iter()
                .enumerate()
                .min_by_key(|(_, (value, mask))| {
                    histogram
                        .iter()
                        .enumerate()
                        .filter(|(b, _)| (*b as u8 & mask) == *value)
                        .map(|(_, n)| *n)
                        .sum::<usize>()
                })
                .map(|(n, _)| n)
                .unwrap();
            for start in 0..=c.bytes.len() - pattern.len() {
                c.step()?;
                let (value, mask) = pattern[anchor];
                if c.bytes[start + anchor] & mask != value {
                    continue;
                }
                if pattern
                    .iter()
                    .enumerate()
                    .all(|(i, (v, m))| c.bytes[start + i] & m == *v)
                    && !c.push(start, start + pattern.len(), "masked byte pattern".into())?
                {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Prepared::Number(ty, endian, low, high, alignment) => {
            let width = ty.width();
            if width > c.bytes.len() {
                return Ok(true);
            }
            for start in 0..=c.bytes.len() - width {
                c.step()?;
                if !(c.range.at.address.0 + start as u64).is_multiple_of(*alignment as u64) {
                    continue;
                }
                let bits = super::unsigned(&c.bytes[start..start + width], *endian);
                let value = if ty.floating() {
                    Bound::Float(if matches!(ty, NumberType::F32) {
                        f32::from_bits(bits as u32) as f64
                    } else {
                        f64::from_bits(bits as u64)
                    })
                } else if ty.signed() {
                    let shift = 128 - width * 8;
                    Bound::Signed(((bits << shift) as i128) >> shift)
                } else {
                    Bound::Unsigned(bits)
                };
                if ordered(low, &value) && ordered(&value, high) {
                    let text = match value {
                        Bound::Unsigned(v) => v.to_string(),
                        Bound::Signed(v) => v.to_string(),
                        Bound::Float(v) => v.to_string(),
                    };
                    if !c.push(start, start + width, text)? {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        }
        Prepared::Instructions(pattern) => {
            if !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
                || image.info.endianness != "little"
            {
                return Err(Error::new(
                    "unsupported_decoder",
                    "instruction search supports little-endian x86-64 or AArch64",
                ));
            }
            if c.range.at.space == "file" {
                return Err(Error::new(
                    "instruction_space",
                    "select an explicit mapped address space before instruction search",
                ));
            }
            if image.info.architecture == "aarch64" && !c.range.at.address.0.is_multiple_of(4) {
                return Err(Error::new(
                    "instruction_alignment",
                    "AArch64 instruction search requires four-byte alignment",
                ));
            }
            let mut offset = 0;
            while offset < c.bytes.len() {
                check(c.cancel)?;
                let at = Location {
                    space: c.range.at.space.clone(),
                    address: Address(c.range.at.address.0 + offset as u64),
                };
                let decoded =
                    crate::decode::decode_bytes(image, &at, &c.bytes[offset..], spans, 4096, true);
                if decoded.is_empty() {
                    return Err(Error::new("search_decode", "decoder made no progress"));
                }
                for instruction in decoded {
                    c.step()?;
                    let length = instruction.length;
                    if instruction.valid
                        && pattern.is_match(instruction.text.as_bytes())
                        && !c.push(offset, offset + length, instruction.text)?
                    {
                        return Ok(false);
                    }
                    offset += length;
                }
            }
            Ok(true)
        }
    }
}
pub fn search(
    image: &Image,
    ranges: &[Range],
    query: &Query,
    match_limit: usize,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    check(cancel)?;
    if !(1..=MAX_MATCHES).contains(&match_limit) {
        return Err(Error::new("search_limit", "match limit must be1..10000"));
    }
    let source_query = query.clone();
    let query = prepare(query)?;
    let ranges = normalize(ranges)?;
    let mut matches = vec![];
    let mut bytes_read = 0;
    let mut complete = true;
    for range in &ranges {
        let (bytes, spans) = whole(image, range, cancel)?;
        bytes_read += range.length;
        let mut collector = Collector {
            image,
            range,
            bytes: &bytes,
            matches: &mut matches,
            cap: match_limit,
            cancel,
            ticks: 0,
        };
        if !search_one(image, &mut collector, &query, &spans)? {
            complete = false;
            break;
        }
    }
    matches.sort_by(|a, b| {
        (
            &a.range.at.space,
            a.range.at.address,
            a.range.length,
            &a.display,
        )
            .cmp(&(
                &b.range.at.space,
                b.range.at.address,
                b.range.length,
                &b.display,
            ))
    });
    check(cancel)?;
    Ok(Report {
        artifact_sha256: image.info.artifact_sha256.clone(),
        query: source_query,
        ranges,
        matches,
        bytes_read,
        complete,
        match_limit,
        limit_reason: (!complete).then_some("match_limit"),
        interpretation_only: true,
    })
}
