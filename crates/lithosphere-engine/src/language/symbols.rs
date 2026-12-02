use super::*;
use crate::Symbol;
use std::fmt::{self, Write};
struct Text(String);
impl fmt::Write for Text {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.0.len().saturating_add(text.len()) > 16384 {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}
pub(super) fn cpp(name: &str) -> Option<String> {
    if name.len() > 4096 {
        return None;
    }
    let symbol = cpp_demangle::Symbol::new_with_options(
        name.as_bytes(),
        &cpp_demangle::ParseOptions::default().recursion_limit(128),
    )
    .ok()?;
    let mut output = Text(String::new());
    symbol
        .structured_demangle(
            &mut output,
            &cpp_demangle::DemangleOptions::default().recursion_limit(128),
        )
        .ok()?;
    Some(output.0)
}
pub(super) fn inspect(image: &Image, symbol: &Symbol, selected: &[&str]) -> Option<Record> {
    let original = &symbol.name;
    let name = if image.info.format == "macho" {
        original.strip_prefix('_').unwrap_or(original)
    } else {
        original
    };
    let rust_candidate = name.starts_with("_R")
        || (name.starts_with("_ZN")
            && name.ends_with('E')
            && name.rsplit_once("17h").is_some_and(|(_, s)| {
                s.len() == 17 && s.as_bytes()[..16].iter().all(|c| c.is_ascii_hexdigit())
            }));
    let cpp_candidate = name.starts_with("_Z") && !rust_candidate;
    let (profile, language) = if rust_candidate && selected.contains(&RUST_SYMBOLS) {
        (RUST_SYMBOLS, "rust")
    } else if cpp_candidate && selected.contains(&CPP_SYMBOLS) {
        (CPP_SYMBOLS, "c++")
    } else {
        return None;
    };
    // Avoid unbounded names/recursive substitutions before entering either parser.
    let mut output = Text(String::new());
    let decoded = if name.len() > 4096 {
        false
    } else if profile == RUST_SYMBOLS {
        rustc_demangle::try_demangle(name)
            .ok()
            .is_some_and(|value| write!(&mut output, "{value:#}").is_ok())
    } else {
        cpp_demangle::Symbol::new_with_options(
            name.as_bytes(),
            &cpp_demangle::ParseOptions::default().recursion_limit(128),
        )
        .ok()
        .is_some_and(|value| {
            value
                .structured_demangle(
                    &mut output,
                    &cpp_demangle::DemangleOptions::default().recursion_limit(128),
                )
                .is_ok()
        })
    };
    let bounded_original = if original.len() > 4096 {
        let end = original
            .char_indices()
            .map(|(i, _)| i)
            .take_while(|i| *i <= 4096)
            .last()
            .unwrap_or(0);
        original[..end].to_owned()
    } else {
        original.clone()
    };
    Some(Record {
        profile: profile.into(),
        language: language.into(),
        kind: "symbol".into(),
        status: if decoded { "decoded" } else { "unsupported" }.into(),
        name: if decoded {
            output.0
        } else {
            bounded_original.clone()
        },
        at: symbol.location.clone(),
        related: vec![],
        details: BTreeMap::from([
            (
                "grammar".into(),
                if profile == RUST_SYMBOLS {
                    "rustc v0 / legacy hash-suffixed"
                } else {
                    "Itanium C++ ABI"
                }
                .into(),
            ),
            ("symbol_table".into(), symbol.table.clone()),
            ("undefined".into(), symbol.undefined.to_string()),
        ]),
        evidence: vec![Evidence {
            source: "symbol_table".into(),
            symbol_index: Some(symbol.index),
            original_symbol: Some(bounded_original),
            at: symbol.location.clone(),
            hex: None,
        }],
        limitations: if decoded {
            vec![]
        } else {
            vec!["Unsupported/malformed symbol grammar or bounded demangling limit; original table/index identity retained".into()]
        },
    })
}
