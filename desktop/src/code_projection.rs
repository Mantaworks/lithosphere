//! Lossless display folding. Original rows and source locations remain authoritative.
use lithosphere_engine::Location;
#[derive(Clone)]
pub struct Row {
    pub text: String,
    pub locations: Vec<Location>,
    pub first_line: usize,
    pub folded_lines: usize,
}
fn variable(text: &str) -> bool {
    text.strip_prefix('v')
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
fn register(text: &str) -> bool {
    text.strip_prefix("ctx->registers[")
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
fn scaffold(text: &str) -> Option<&'static str> {
    let text = text.trim().strip_suffix(';')?;
    if text.strip_prefix("uint64_t ").is_some_and(variable) {
        return Some("temporary declarations");
    }
    let (left, right) = text.split_once(" = ")?;
    if variable(left) && register(right) {
        Some("incoming machine registers")
    } else if register(left) && variable(right) {
        Some("outgoing machine registers")
    } else {
        None
    }
}
pub fn prepare(rows: &[(String, Vec<Location>)], fold: bool) -> Vec<Row> {
    let mut out = Vec::with_capacity(rows.len());
    let mut i = 0;
    while i < rows.len() {
        let start = i;
        let category = fold.then(|| scaffold(&rows[i].0)).flatten();
        i += 1;
        if category.is_some() {
            while i < rows.len() && scaffold(&rows[i].0) == category {
                i += 1;
            }
        }
        if i - start > 1 {
            let mut locations = Vec::new();
            for (_, mapped) in &rows[start..i] {
                for location in mapped {
                    if !locations.contains(location) {
                        locations.push(location.clone());
                    }
                }
            }
            out.push(Row {
                text: format!(
                    "// › {} {} · expand",
                    i - start,
                    category.unwrap_or_default()
                ),
                locations,
                first_line: start + 1,
                folded_lines: i - start,
            });
        } else {
            out.push(Row {
                text: rows[start].0.clone(),
                locations: rows[start].1.clone(),
                first_line: start + 1,
                folded_lines: 0,
            });
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use lithosphere_engine::Address;
    #[test]
    fn folds_scaffolding_without_hiding_computation_or_fault_checks() {
        let text = [
            "uint64_t v0;",
            "uint64_t v1;",
            "v0 = ctx->registers[7];",
            "v1 = ctx->registers[6];",
            "v2 = litho_load(&ctx->memory,v0,64);",
            "if (ctx->memory.fault) return 0;",
            "v3 = (v2 + v1);",
            "ctx->registers[0] = v3;",
            "ctx->registers[1] = v1;",
        ];
        let rows = text
            .iter()
            .enumerate()
            .map(|(i, t)| {
                (
                    t.to_string(),
                    vec![Location {
                        space: "virtual".into(),
                        address: Address(0x1000 + i as u64),
                    }],
                )
            })
            .collect::<Vec<_>>();
        let compact = prepare(&rows, true);
        assert_eq!(compact.len(), 6);
        assert_eq!(
            compact.iter().map(|r| r.locations.len()).sum::<usize>(),
            rows.len()
        );
        for (i, row) in compact.iter().enumerate().skip(2).take(3) {
            assert_eq!(row.text, text[i + 2]);
            assert_eq!(row.folded_lines, 0);
        }
        assert_eq!(compact[1].first_line, 3);
        let expanded = prepare(&rows, false);
        for (i, row) in expanded.iter().enumerate() {
            assert_eq!(row.text, rows[i].0);
            assert_eq!(row.locations, rows[i].1);
            assert_eq!(row.first_line, i + 1);
            assert_eq!(row.folded_lines, 0);
        }
    }
    #[test]
    fn does_not_guess_that_other_context_effects_are_scaffolding() {
        for text in [
            "ctx->mxcsr = v1;",
            "v1 = litho_load(&ctx->memory,0,64);",
            "ctx->registers[0] = litho_load(0);",
            "if (!ctx) return 0;",
            "ctx->return_target = v0;",
            "v1 = ctx->registers[x];",
        ] {
            assert_eq!(scaffold(text), None);
        }
    }
}
