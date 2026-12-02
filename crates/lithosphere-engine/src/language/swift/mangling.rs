//! A deliberately bounded Swift5 identifier prefix, not a full demangler.
pub(super) fn prefix(input: &str) -> Option<String> {
    let input = input.strip_prefix('_').unwrap_or(input);
    let mut rest = input.strip_prefix("$s")?;
    if input.len() > 4096 {
        return None;
    }
    fn identifier(rest: &mut &str) -> Option<String> {
        let n = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 || rest.starts_with('0') || n > 4 {
            return None;
        }
        let size = rest.get(..n)?.parse::<usize>().ok()?;
        if size == 0 || size > 4095 {
            return None;
        }
        let text = rest.get(n..n.checked_add(size)?)?;
        *rest = rest.get(n + size..)?;
        Some(text.into())
    }
    let mut parts = vec![];
    if let Some(next) = rest.strip_prefix('s') {
        parts.push("Swift".to_string());
        rest = next;
    } else {
        parts.push(identifier(&mut rest)?);
    }
    for _ in 0..16 {
        if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            parts.push(identifier(&mut rest)?);
        } else if rest.starts_with(['V', 'C', 'O', 'P']) {
            rest = &rest[1..];
            if !rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                break;
            }
        } else {
            break;
        }
    }
    (parts.len() >= 2).then(|| parts.join("."))
}
pub(super) fn simple_type(input: &[u8]) -> Option<String> {
    let primitive = match input {
        b"Si" => Some("Swift.Int"),
        b"Su" => Some("Swift.UInt"),
        b"Sd" => Some("Swift.Double"),
        b"Sf" => Some("Swift.Float"),
        b"Sb" => Some("Swift.Bool"),
        b"SS" => Some("Swift.String"),
        b"yt" => Some("Swift.Void"),
        b"x" => Some("generic parameter0"),
        _ => None,
    };
    primitive.map(str::to_string).or_else(|| {
        let text = std::str::from_utf8(input).ok()?;
        if text.starts_with("$s") {
            prefix(text)
        } else {
            prefix(&format!("$s{text}"))
        }
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_supported_prefixes_are_displayed_without_guessing_signatures() {
        assert_eq!(
            prefix("_$s8P16Swift7CounterV5valueys6UInt64VAEF").as_deref(),
            Some("P16Swift.Counter.value")
        );
        assert_eq!(prefix("_$ss5ErrorMp").as_deref(), Some("Swift.Error"));
        assert!(prefix("$s99x").is_none());
        assert!(prefix("$s0x").is_none());
        assert!(prefix("$s1é").is_none());
        assert!(prefix("$sIetH_yts5Error").is_none());
        assert_eq!(simple_type(b"x").as_deref(), Some("generic parameter0"));
    }
}
