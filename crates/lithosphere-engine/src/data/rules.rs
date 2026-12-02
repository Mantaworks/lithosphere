//! Real YARA-X compilation/scanning. Clients run this inside a killable worker.
//! Limits never turn a saturated pattern count into a successful rule verdict.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

pub const MAX_SOURCE: usize = 65536;
pub const MAX_RULES: usize = 128;
pub const MAX_PATTERNS: usize = 256;
pub const MAX_MATCHES: usize = 10000;
pub const MAX_PER_PATTERN: usize = 4096;
pub const MAX_OUTPUT: usize = 4 * 1024 * 1024;
pub const PROFILE: &str = "lithosphere-yara-x-1-pulley";
pub const MODULES: &[&str] = &["elf", "hash", "macho", "math", "pe", "string"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    pub namespace: String,
    pub private: bool,
    pub global: bool,
    pub tags: Vec<String>,
    pub metadata: Vec<(String, serde_json::Value)>,
    pub patterns: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Match {
    pub pattern: String,
    pub kind: String,
    pub private: bool,
    /// Offset relative to the selected scan buffer, never a virtual address.
    pub offset: usize,
    pub length: usize,
    pub xor_key: Option<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule: Definition,
    pub matches: Vec<Match>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub engine: String,
    pub engine_version: String,
    pub profile: String,
    pub source_sha256: String,
    pub enabled_modules: Vec<String>,
    pub imports: Vec<String>,
    pub definitions: Vec<Definition>,
    pub warnings: Vec<String>,
    /// None means compilation only. An empty list means a completed negative scan.
    pub matched_rules: Option<Vec<RuleMatch>>,
    pub scanned_bytes: usize,
    pub complete: bool,
    pub interpretation_only: bool,
}

pub fn validate_source(source: &str) -> Result<()> {
    if source.is_empty() || source.len() > MAX_SOURCE {
        return Err(Error::new(
            "rules_limit",
            "YARA source must contain1..65536 UTF-8 bytes",
        ));
    }
    Ok(())
}

fn definition(rule: &yara_x::Rule<'_, '_>) -> Result<Definition> {
    let metadata = rule
        .metadata()
        .map(|(k, v)| {
            serde_json::to_value(v)
                .map(|v| (k.to_owned(), v))
                .map_err(|e| Error::new("rules_output", e.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Definition {
        name: rule.identifier().to_owned(),
        namespace: rule.namespace().to_owned(),
        private: rule.is_private(),
        global: rule.is_global(),
        tags: rule.tags().map(|t| t.identifier().to_owned()).collect(),
        metadata,
        patterns: rule.patterns().include_private(true).len(),
    })
}

/// The caller must provide process isolation for a hard compile/scan deadline.
/// Upstream's in-process timeout alone is cooperative and can overshoot.
pub fn evaluate(source: &str, data: Option<&[u8]>, timeout: Duration) -> Result<Report> {
    validate_source(source)?;
    if data.is_some_and(|d| d.len() as u64 > super::MAX_RANGE_BYTES) {
        return Err(Error::new("rules_limit", "YARA scan buffer exceeds64MiB"));
    }
    let mut compiler = yara_x::Compiler::new();
    compiler
        .enable_includes(false)
        .colorize_errors(false)
        .max_warnings(32);
    compiler
        .add_source(yara_x::SourceCode::from(source).with_origin("rules.yar"))
        .map_err(|e| Error::new("rules_compile", e.to_string()))?;
    let rules = compiler.build();
    let definitions = rules
        .iter()
        .map(|r| definition(&r))
        .collect::<Result<Vec<_>>>()?;
    let patterns: usize = definitions.iter().map(|r| r.patterns).sum();
    if definitions.is_empty() || definitions.len() > MAX_RULES || patterns > MAX_PATTERNS {
        return Err(Error::new(
            "rules_limit",
            "rule set must contain1..128 rules and at most256 patterns",
        ));
    }
    let mut report = Report {
        engine: "YARA-X".into(),
        engine_version: yara_x::VERSION.into(),
        profile: PROFILE.into(),
        source_sha256: format!("{:x}", Sha256::digest(source.as_bytes())),
        enabled_modules: MODULES.iter().map(|s| (*s).to_owned()).collect(),
        imports: rules.imports().map(str::to_owned).collect(),
        definitions,
        warnings: rules.warnings().iter().map(ToString::to_string).collect(),
        matched_rules: None,
        scanned_bytes: data.map_or(0, <[u8]>::len),
        complete: true,
        interpretation_only: true,
    };
    if let Some(data) = data {
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner
            .set_timeout(timeout)
            .fast_scan(false)
            .max_matches_per_pattern(MAX_PER_PATTERN);
        let results = scanner.scan(data).map_err(|e| {
            Error::new(
                if matches!(e, yara_x::ScanError::Timeout) {
                    "rules_timeout"
                } else {
                    "rules_scan"
                },
                e.to_string(),
            )
        })?;
        // Check every rule, including nonmatching/private rules. A saturated
        // count can otherwise turn `#a > N` into an undetected false negative.
        let all = results
            .matching_rules()
            .include_private(true)
            .chain(results.non_matching_rules().include_private(true));
        let mut total = 0usize;
        for rule in all {
            for pattern in rule.patterns().include_private(true) {
                let count = pattern.matches().len();
                total = total
                    .checked_add(count)
                    .ok_or_else(|| Error::new("rules_limit", "match count overflow"))?;
                if count >= MAX_PER_PATTERN || total > MAX_MATCHES {
                    return Err(Error::new(
                        "rules_limit",
                        "pattern match budget exhausted; no rule verdict returned",
                    ));
                }
            }
        }
        let mut matched = Vec::new();
        for rule in results.matching_rules().include_private(true) {
            let mut matches = Vec::new();
            for pattern in rule.patterns().include_private(true) {
                for m in pattern.matches() {
                    let range = m.range();
                    if range.start > range.end || range.end > data.len() {
                        return Err(Error::new(
                            "rules_output",
                            "backend match exceeds scan buffer",
                        ));
                    }
                    matches.push(Match {
                        pattern: pattern.identifier().to_owned(),
                        kind: match pattern.kind() {
                            yara_x::PatternKind::Text => "text",
                            yara_x::PatternKind::Hex => "hex",
                            yara_x::PatternKind::Regexp => "regexp",
                        }
                        .into(),
                        private: pattern.is_private(),
                        offset: range.start,
                        length: range.len(),
                        xor_key: m.xor_key(),
                    });
                }
            }
            matches.sort_by(|a, b| {
                (a.offset, &a.pattern, a.length).cmp(&(b.offset, &b.pattern, b.length))
            });
            matched.push(RuleMatch {
                rule: definition(&rule)?,
                matches,
            });
        }
        matched.sort_by(|a, b| {
            (&a.rule.namespace, &a.rule.name).cmp(&(&b.rule.namespace, &b.rule.name))
        });
        report.matched_rules = Some(matched);
    }
    if serde_json::to_vec(&report)
        .map_err(|e| Error::new("rules_output", e.to_string()))?
        .len()
        > MAX_OUTPUT
    {
        return Err(Error::new("rules_limit", "rule results exceed4MiB"));
    }
    Ok(report)
}
