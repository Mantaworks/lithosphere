//! Bounded textual replacement assembly. Target execution is never part of assembly.
mod aarch64;
mod x86_64;
use crate::{Address, Error, Location, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
pub const VERSION: &str = "lithosphere-assembly-v1";
pub const MAX_SOURCE: usize = 65536;
pub const MAX_INSTRUCTIONS: usize = 256;
pub const MAX_OUTPUT: usize = 65536;
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct LocationSchema {
    space: String,
    address: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub at: Location,
    pub source: String,
    pub pad_to: Option<usize>,
}
#[derive(Debug, Serialize)]
pub struct Line {
    pub source_line: usize,
    pub at: Location,
    pub bytes: String,
    pub text: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub architecture: String,
    pub at: Location,
    pub source_sha256: String,
    pub bytes: String,
    pub lines: Vec<Line>,
    pub labels: BTreeMap<String, Address>,
    pub padding: usize,
}
struct Statement {
    line: usize,
    mnemonic: String,
    operands: Vec<String>,
    text: String,
}
enum Item {
    Label(String),
    Instruction(Statement),
}
fn error(message: impl Into<String>) -> Error {
    Error::new("assembly_syntax", message)
}
fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "assembly cancelled"))
    } else {
        Ok(())
    }
}
fn identifier(value: &str) -> bool {
    value.len() <= 128
        && value.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_alphabetic() || b == b'_' || b == b'.' || (i > 0 && b.is_ascii_digit())
        })
        && !value.is_empty()
}
fn operands(text: &str) -> Result<Vec<String>> {
    let mut result = vec![];
    let mut depth = 0;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth < 0 {
                    return Err(error("unmatched closing memory bracket"));
                }
            }
            ',' if depth == 0 => {
                result.push(text[start..i].trim().into());
                start = i + 1;
            }
            _ => (),
        }
    }
    if depth != 0 {
        return Err(error("unclosed memory bracket"));
    }
    if !text.trim().is_empty() {
        result.push(text[start..].trim().into());
    }
    if result.iter().any(String::is_empty) || result.len() > 5 {
        return Err(error("empty operand or more than5operands"));
    }
    Ok(result)
}
fn parse(source: &str) -> Result<Vec<Item>> {
    if source.len() > MAX_SOURCE || source.contains('\0') {
        return Err(Error::new(
            "assembly_limit",
            "source exceeds64KiB or contains NUL",
        ));
    }
    let mut items = vec![];
    let mut count = 0;
    let mut labels = BTreeMap::new();
    for (line, raw) in source.lines().enumerate() {
        let mut text = raw.split("//").next().unwrap_or("").trim();
        if text.is_empty() {
            continue;
        }
        if let Some((name, rest)) = text.split_once(':') {
            if identifier(name.trim()) {
                let name = name.trim().to_owned();
                if labels.insert(name.clone(), ()).is_some() {
                    return Err(error(format!("line{}: duplicate label {name}", line + 1)));
                }
                if labels.len() > MAX_INSTRUCTIONS {
                    return Err(Error::new(
                        "assembly_limit",
                        "at most256labels including trailing labels",
                    ));
                }
                items.push(Item::Label(name));
                text = rest.trim();
            }
        }
        if text.is_empty() {
            continue;
        }
        let split = text.find(char::is_whitespace).unwrap_or(text.len());
        let mnemonic = text[..split].to_ascii_lowercase();
        if !mnemonic
            .bytes()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphabetic() || c == b'.' || i > 0 && c.is_ascii_digit())
            || mnemonic.starts_with('.')
        {
            return Err(error(format!(
                "line{}: instructions required; directives/expressions are unsupported",
                line + 1
            )));
        }
        let operands = operands(&text[split..])
            .map_err(|e| error(format!("line{}: {}", line + 1, e.message)))?;
        items.push(Item::Instruction(Statement {
            line: line + 1,
            mnemonic,
            operands,
            text: text.into(),
        }));
        count += 1;
        if count > MAX_INSTRUCTIONS || labels.len() > MAX_INSTRUCTIONS {
            return Err(Error::new(
                "assembly_limit",
                "at most256source instructions and256labels",
            ));
        }
    }
    if count == 0 {
        return Err(error("assembly source has no instructions"));
    }
    Ok(items)
}
fn number(text: &str) -> Result<i128> {
    let text = text.trim().strip_prefix('#').unwrap_or(text.trim());
    let (negative, text) = if let Some(t) = text.strip_prefix('-') {
        (true, t)
    } else {
        (false, text.strip_prefix('+').unwrap_or(text))
    };
    let (radix, digits) =
        if let Some(t) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (16, t)
        } else if let Some(t) = text.strip_prefix("0b") {
            (2, t)
        } else {
            (10, text)
        };
    if digits.is_empty() || digits.len() > 40 {
        return Err(error("invalid numeric literal"));
    }
    let value = i128::from_str_radix(digits, radix)
        .map_err(|_| error(format!("invalid numeric literal {text}")))?;
    Ok(if negative { -value } else { value })
}
fn target(
    text: &str,
    labels: &BTreeMap<String, Address>,
    pc: u64,
    provisional: bool,
) -> Result<u64> {
    if let Some(at) = labels.get(text.trim()) {
        return Ok(at.0);
    }
    if identifier(text.trim()) {
        return if provisional {
            Ok(pc)
        } else {
            Err(error(format!("undefined label {text}")))
        };
    }
    u64::try_from(number(text)?)
        .map_err(|_| Error::new("assembly_range", "target address must fit u64"))
}
fn encode(
    architecture: &str,
    s: &Statement,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Vec<u8>> {
    match architecture {
        "x86_64" => x86_64::encode(s, pc, labels, provisional),
        "aarch64" => aarch64::encode(s, pc, labels, provisional),
        _ => Err(Error::new(
            "unsupported_architecture",
            "assembly supports x86_64 and aarch64",
        )),
    }
    .map_err(|e| Error::new(e.code, format!("line{}: {}", s.line, e.message)))
}
pub fn assemble(
    architecture: &str,
    request: &Request,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    check(cancel)?;
    if request.at.space.is_empty() || request.at.space.len() > 256 {
        return Err(error(
            "assembly requires an explicit nonempty address space",
        ));
    }
    if architecture == "aarch64" && !request.at.address.0.is_multiple_of(4) {
        return Err(Error::new(
            "assembly_alignment",
            "AArch64 instructions require4-byte alignment",
        ));
    }
    let items = parse(&request.source)?;
    let mut labels = BTreeMap::new();
    let mut lengths = vec![];
    let mut pc = request.at.address.0;
    for item in &items {
        check(cancel)?;
        match item {
            Item::Label(name) => {
                labels.insert(name.clone(), Address(pc));
            }
            Item::Instruction(s) => {
                let bytes = encode(architecture, s, pc, &labels, true)?;
                lengths.push(bytes.len());
                pc = pc.checked_add(bytes.len() as u64).ok_or_else(|| {
                    Error::new("assembly_range", "assembled address overflows u64")
                })?;
            }
        }
    }
    let mut output = vec![];
    let mut lines = vec![];
    let mut index = 0;
    for item in &items {
        check(cancel)?;
        if let Item::Instruction(s) = item {
            let pc = request.at.address.0 + output.len() as u64;
            let bytes = encode(architecture, s, pc, &labels, false)?;
            if bytes.len() != lengths[index] {
                return Err(Error::new(
                    "assembly_layout",
                    "symbol resolution changed instruction size; use an explicit encoding width",
                ));
            }
            index += 1;
            if output.len() + bytes.len() > MAX_OUTPUT {
                return Err(Error::new(
                    "assembly_limit",
                    "assembled replacement exceeds64KiB",
                ));
            }
            lines.push(Line {
                source_line: s.line,
                at: Location {
                    space: request.at.space.clone(),
                    address: Address(pc),
                },
                bytes: crate::hex(&bytes),
                text: s.text.clone(),
            });
            output.extend(bytes);
        }
    }
    let mut padding = 0;
    if let Some(length) = request.pad_to {
        if length > MAX_OUTPUT || length < output.len() {
            return Err(Error::new(
                "assembly_padding",
                "explicit pad length must fit64KiB and contain all assembled bytes",
            ));
        }
        padding = length - output.len();
        if architecture == "aarch64" {
            if !padding.is_multiple_of(4) {
                return Err(Error::new(
                    "assembly_alignment",
                    "AArch64 padding requires whole4-byte NOP instructions",
                ));
            }
            for _ in 0..padding / 4 {
                output.extend_from_slice(&0xd503201fu32.to_le_bytes());
            }
        } else {
            output.resize(length, 0x90);
        }
    }
    request
        .at
        .address
        .0
        .checked_add(output.len() as u64)
        .ok_or_else(|| Error::new("assembly_range", "padded address overflows u64"))?;
    check(cancel)?;
    Ok(Report {
        version: VERSION,
        architecture: architecture.into(),
        at: request.at.clone(),
        source_sha256: format!("{:x}", Sha256::digest(request.source.as_bytes())),
        bytes: crate::hex(&output),
        lines,
        labels,
        padding,
    })
}
