//! Bounded GDB/MI output grammar. Repeated result-list entries retain their order.
//! No command execution or arbitrary expression interface lives in this module.
use crate::{Error, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Value {
    Text(String),
    Tuple(Vec<(String, Value)>),
    Values(Vec<Value>),
    Results(Vec<(String, Value)>),
}
impl Value {
    pub fn text(&self) -> Result<&str> {
        if let Self::Text(value) = self {
            Ok(value)
        } else {
            Err(failure("expected a MI text value"))
        }
    }
    pub fn field(&self, name: &str) -> Result<&Value> {
        if let Self::Tuple(fields) = self {
            field(fields, name)
        } else {
            Err(failure("expected a MI tuple"))
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Result,
    Exec,
    Status,
    Notify,
    Console,
    Target,
    Log,
    Prompt,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Record {
    pub kind: Kind,
    pub token: Option<u64>,
    pub class: Option<String>,
    pub fields: Vec<(String, Value)>,
    pub stream: Option<String>,
}
impl Record {
    pub fn field(&self, name: &str) -> Result<&Value> {
        field(&self.fields, name)
    }
}
fn field<'a>(fields: &'a [(String, Value)], name: &str) -> Result<&'a Value> {
    let mut values = fields.iter().filter(|(key, _)| key == name);
    let value = values
        .next()
        .ok_or_else(|| failure("required MI field is missing"))?;
    if values.next().is_some() {
        return Err(failure("ambiguous duplicate MI field"));
    }
    Ok(&value.1)
}
fn failure(message: &str) -> Error {
    Error::new("replay_mi_protocol", message)
}
struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    nodes: usize,
}
impl Parser<'_> {
    fn next(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
    fn byte(&mut self, wanted: u8) -> Result<()> {
        if self.next() != Some(wanted) {
            return Err(failure("unexpected MI delimiter"));
        }
        self.at += 1;
        Ok(())
    }
    fn word(&mut self) -> Result<String> {
        let start = self.at;
        while self
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            self.at += 1;
        }
        if self.at == start || self.at - start > 128 {
            return Err(failure("invalid MI identifier"));
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.at])
            .map_err(|_| failure("MI identifier encoding"))?
            .into())
    }
    fn string(&mut self) -> Result<String> {
        self.byte(b'"')?;
        let mut text = vec![];
        loop {
            let b = self.next().ok_or_else(|| failure("unclosed MI C string"))?;
            self.at += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let escape = self.next().ok_or_else(|| failure("incomplete MI escape"))?;
                    self.at += 1;
                    match escape {
                        b'"' | b'\\' | b'\'' | b'?' => text.push(escape),
                        b'a' => text.push(7),
                        b'b' => text.push(8),
                        b'f' => text.push(12),
                        b'n' => text.push(10),
                        b'r' => text.push(13),
                        b't' => text.push(9),
                        b'v' => text.push(11),
                        b'0'..=b'7' => {
                            let mut value = u16::from(escape - b'0');
                            for _ in 0..2 {
                                if let Some(next @ b'0'..=b'7') = self.next() {
                                    self.at += 1;
                                    value = value * 8 + u16::from(next - b'0');
                                } else {
                                    break;
                                }
                            }
                            if value > 255 {
                                return Err(failure("MI octal escape exceeds byte"));
                            }
                            text.push(value as u8);
                        }
                        b'x' => {
                            let mut value = 0u16;
                            let mut digits = 0;
                            while let Some(next) = self.next().filter(|b| b.is_ascii_hexdigit()) {
                                self.at += 1;
                                digits += 1;
                                if digits > 2 {
                                    return Err(failure("MI hex escape exceeds byte"));
                                }
                                value = value * 16
                                    + u16::from(
                                        (next as char)
                                            .to_digit(16)
                                            .ok_or_else(|| failure("invalid MI hex digit"))?
                                            as u8,
                                    );
                            }
                            if digits == 0 {
                                return Err(failure("empty MI hex escape"));
                            }
                            text.push(value as u8);
                        }
                        _ => return Err(failure("unsupported MI escape")),
                    }
                }
                0..=31 | 127 => return Err(failure("unescaped MI control byte")),
                _ => text.push(b),
            }
            if text.len() > 262144 {
                return Err(Error::new("replay_mi_limit", "MI string exceeds256KiB"));
            }
        }
        String::from_utf8(text)
            .map_err(|_| failure("MI text is not UTF-8; no lossy source identity conversion"))
    }
    fn pair(&mut self, depth: usize) -> Result<(String, Value)> {
        let key = self.word()?;
        self.byte(b'=')?;
        Ok((key, self.value(depth)?))
    }
    fn fields(&mut self, end: u8, depth: usize) -> Result<Vec<(String, Value)>> {
        let mut fields = vec![];
        if self.next() == Some(end) {
            return Ok(fields);
        }
        loop {
            fields.push(self.pair(depth)?);
            if self.next() != Some(b',') {
                break;
            }
            self.at += 1;
        }
        Ok(fields)
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        self.nodes += 1;
        if depth > 32 || self.nodes > 16384 {
            return Err(Error::new(
                "replay_mi_limit",
                "MI nesting/node budget exceeded",
            ));
        }
        match self.next() {
            Some(b'"') => Ok(Value::Text(self.string()?)),
            Some(b'{') => {
                self.at += 1;
                let fields = self.fields(b'}', depth + 1)?;
                self.byte(b'}')?;
                Ok(Value::Tuple(fields))
            }
            Some(b'[') => {
                self.at += 1;
                if self.next() == Some(b']') {
                    self.at += 1;
                    return Ok(Value::Values(vec![]));
                }
                if matches!(self.next(), Some(b'"' | b'{' | b'[')) {
                    let mut values = vec![];
                    loop {
                        values.push(self.value(depth + 1)?);
                        if self.next() != Some(b',') {
                            break;
                        }
                        self.at += 1;
                    }
                    self.byte(b']')?;
                    Ok(Value::Values(values))
                } else {
                    let fields = self.fields(b']', depth + 1)?;
                    self.byte(b']')?;
                    Ok(Value::Results(fields))
                }
            }
            _ => Err(failure("MI values must be quoted text, tuple or list")),
        }
    }
}

pub fn parse(line: &[u8]) -> Result<Record> {
    if line.len() > 1048576 {
        return Err(Error::new("replay_mi_limit", "MI output line exceeds1MiB"));
    }
    let mut bytes = line;
    while bytes
        .last()
        .is_some_and(|b| matches!(b, b'\r' | b'\n' | b' '))
    {
        bytes = &bytes[..bytes.len() - 1];
    }
    if bytes == b"(gdb)" {
        return Ok(Record {
            kind: Kind::Prompt,
            token: None,
            class: None,
            fields: vec![],
            stream: None,
        });
    }
    let mut p = Parser {
        bytes,
        at: 0,
        nodes: 0,
    };
    while p.next().is_some_and(|b| b.is_ascii_digit()) {
        p.at += 1;
    }
    let token = if p.at == 0 {
        None
    } else {
        if p.at > 20 {
            return Err(failure("MI token too large"));
        }
        Some(
            std::str::from_utf8(&bytes[..p.at])
                .map_err(|_| failure("MI token encoding"))?
                .parse::<u64>()
                .map_err(|_| failure("MI token overflow"))?,
        )
    };
    let kind = match p.next().ok_or_else(|| failure("empty MI record"))? {
        b'^' => Kind::Result,
        b'*' => Kind::Exec,
        b'+' => Kind::Status,
        b'=' => Kind::Notify,
        b'~' => Kind::Console,
        b'@' => Kind::Target,
        b'&' => Kind::Log,
        _ => return Err(failure("unrecognized MI record prefix")),
    };
    p.at += 1;
    let (stream, class, fields) = if matches!(kind, Kind::Console | Kind::Target | Kind::Log) {
        if token.is_some() {
            return Err(failure("MI stream cannot carry command token"));
        }
        (Some(p.string()?), None, vec![])
    } else {
        let class = p.word()?;
        let fields = if p.next() == Some(b',') {
            p.at += 1;
            p.fields(0, 0)?
        } else {
            vec![]
        };
        (None, Some(class), fields)
    };
    if p.at != bytes.len() {
        return Err(failure("trailing or malformed MI output"));
    }
    Ok(Record {
        kind,
        token,
        class,
        fields,
        stream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prompt_reply_and_nested_stop_are_preserved() {
        assert_eq!(parse(b"(gdb) \r\n").unwrap().kind, Kind::Prompt);
        let r =
            parse(br#"42^done,memory=[{begin="0x404010",contents="1300000000000000"}]"#).unwrap();
        assert_eq!(r.token, Some(42));
        assert_eq!(r.kind, Kind::Result);
        assert!(matches!(r.field("memory").unwrap(),Value::Values(v)if v.len()==1));
        let r=parse(br#"*stopped,reason="watchpoint-trigger",frame={addr="0x401116",func="p21_write",args=[{name="x",value="19"}]},value={old="19",new="7"}"#).unwrap();
        assert_eq!(
            r.field("frame")
                .unwrap()
                .field("addr")
                .unwrap()
                .text()
                .unwrap(),
            "0x401116"
        );
        assert_eq!(
            r.field("value")
                .unwrap()
                .field("new")
                .unwrap()
                .text()
                .unwrap(),
            "7"
        );
    }
    #[test]
    fn repeated_result_lists_keep_all_entries_and_duplicate_fields_are_ambiguous() {
        let r = parse(br#"7^done,stack=[frame={level="0"},frame={level="1"}]"#).unwrap();
        assert!(matches!(r.field("stack").unwrap(),Value::Results(v)if v.len()==2));
        let r = parse(br#"8^done,value="first",value="second""#).unwrap();
        assert!(r.field("value").is_err());
    }
    #[test]
    fn c_string_escapes_are_lossless_or_explicitly_rejected() {
        assert_eq!(
            parse(br#"~"a\n\"\\\101\x42\303\251""#)
                .unwrap()
                .stream
                .unwrap(),
            "a\n\"\\ABé"
        );
        for bytes in [
            br#"~"\777""#.as_slice(),
            br#"~"\xff""#,
            br#"~"\x""#,
            br#"~"\u1234""#,
        ] {
            assert!(parse(bytes).is_err());
        }
    }
    #[test]
    fn malformed_or_unbounded_mi_never_becomes_a_reply() {
        for text in [
            "",
            "^done,x=bare",
            "^done,x=\"missing",
            "^done,x=[\"a\",]",
            "^done,x={a=\"b\"",
            "18446744073709551616^done",
            "1~\"stream\"",
            "^done trailing",
        ] {
            assert!(parse(text.as_bytes()).is_err(), "{text}");
        }
        assert_eq!(
            parse(&vec![b'x'; 1048577]).unwrap_err().code,
            "replay_mi_limit"
        );
        let deep = format!("^done,x={}\"leaf\"{}", "[".repeat(34), "]".repeat(34));
        assert_eq!(parse(deep.as_bytes()).unwrap_err().code, "replay_mi_limit");
    }
}
