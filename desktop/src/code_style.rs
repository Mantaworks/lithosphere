//! Display-only lexical colour. It never rewrites canonical engine text or mappings.
use gpui::{HighlightStyle, StyledText, rgb};
use std::ops::Range;

pub fn highlights(text: &str) -> Vec<(Range<usize>, HighlightStyle)> {
    let mut runs = Vec::new();
    let mut cursor = 0;
    let bytes = text.as_bytes();
    while cursor < bytes.len() {
        let start = cursor;
        let color = if bytes[cursor..].starts_with(b"//") {
            cursor = bytes.len();
            Some(0x9696a0)
        } else if bytes[cursor] == b'"' {
            cursor += 1;
            while cursor < bytes.len() {
                if bytes[cursor] == b'\\' {
                    cursor = (cursor + 2).min(bytes.len());
                } else if bytes[cursor] == b'"' {
                    cursor += 1;
                    break;
                } else {
                    cursor += 1;
                }
            }
            Some(0xb9c7a0)
        } else if bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_' {
            cursor += 1;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
            {
                cursor += 1;
            }
            let token = &text[start..cursor];
            if bytes[start].is_ascii_digit() {
                Some(0xc9ad86)
            } else if matches!(
                token,
                "if" | "else"
                    | "return"
                    | "while"
                    | "for"
                    | "switch"
                    | "case"
                    | "break"
                    | "goto"
                    | "default"
                    | "void"
                    | "uint64_t"
                    | "uint32_t"
                    | "uint16_t"
                    | "uint8_t"
                    | "int64_t"
                    | "int32_t"
                    | "const"
                    | "struct"
            ) {
                Some(0xb9aed8)
            } else if token.starts_with("litho_") || token == "UINT64_C" {
                Some(0x9fbbd0)
            } else {
                None
            }
        } else {
            // Advance by a Unicode scalar, never produce invalid highlight boundaries.
            cursor += text[cursor..].chars().next().map_or(1, char::len_utf8);
            None
        };
        if let Some(color) = color {
            runs.push((
                start..cursor,
                HighlightStyle {
                    color: Some(rgb(color).into()),
                    ..Default::default()
                },
            ));
        }
    }
    runs
}
pub fn code(text: String) -> StyledText {
    let runs = highlights(&text);
    StyledText::new(text).with_highlights(runs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn display_preserves_text_and_utf8_boundaries() {
        for text in [
            "if (v1) return UINT64_C(0xff);",
            "// naïve → 函数",
            "v2 = \"é\\\"x\";",
            "v0 = litho_load(&ctx->memory, v1, 64);",
        ] {
            let runs = highlights(text);
            assert!(runs.windows(2).all(|r| r[0].0.end <= r[1].0.start));
            for (range, _) in runs {
                assert!(!text[range].is_empty());
            }
        }
    }
}
