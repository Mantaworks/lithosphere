//! Versioned, non-mutating compiler/runtime evidence; never a replacement lifter.
mod cpp;
mod go;
mod metadata;
mod objc;
mod rust;
mod swift;
mod symbols;
use crate::{Error, Image, Location, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const VERSION: &str = "lithosphere-language-v1";
pub const RUST_SYMBOLS: &str = "rust-symbols-v1";
pub const CPP_SYMBOLS: &str = "itanium-symbols-v1";
pub fn profiles() -> &'static [&'static str] {
    &[
        RUST_SYMBOLS,
        CPP_SYMBOLS,
        objc::PROFILE,
        cpp::PROFILE,
        go::PROFILE,
        rust::PROFILE,
        swift::PROFILE,
    ]
}
fn symbols_default() -> usize {
    16384
}
fn records_default() -> usize {
    2048
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: Option<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default = "symbols_default")]
    pub max_symbols: usize,
    #[serde(default = "records_default")]
    pub max_records: usize,
}
impl Default for Request {
    fn default() -> Self {
        Self {
            version: None,
            profiles: vec![],
            max_symbols: symbols_default(),
            max_records: records_default(),
        }
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub source: String,
    pub symbol_index: Option<usize>,
    pub original_symbol: Option<String>,
    pub at: Option<Location>,
    pub hex: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Related {
    pub relation: String,
    pub name: Option<String>,
    pub at: Option<Location>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub profile: String,
    pub language: String,
    pub kind: String,
    pub status: String,
    pub name: String,
    pub at: Option<Location>,
    pub related: Vec<Related>,
    pub details: BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Pass {
    pub profile: String,
    pub language: String,
    pub status: String,
    pub records: usize,
    pub limitations: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct Summary {
    pub version: String,
    pub artifact_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_artifact_sha256: Option<String>,
    pub configuration_sha256: String,
    pub report_sha256: String,
    pub total_symbols: usize,
    pub examined_symbols: usize,
    pub complete: bool,
    pub passes: Vec<Pass>,
    pub limitations: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub summary: Summary,
    pub records: Vec<Record>,
}
pub(crate) fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "language inspection cancelled"))
    } else {
        Ok(())
    }
}
pub(crate) fn digest(value: &impl Serialize) -> Result<String> {
    let data =
        serde_json::to_vec(value).map_err(|e| Error::new("language_identity", e.to_string()))?;
    Ok(format!("{:x}", Sha256::digest(data)))
}
pub fn inspect(image: &Image, request: &Request, cancel: &dyn Fn() -> bool) -> Result<Report> {
    inspect_with_debug(image, None, request, cancel)
}
/// A companion is explicit input. Recorded file/source paths are never opened.
pub fn inspect_with_debug(
    image: &Image,
    debug: Option<&Image>,
    request: &Request,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    check(cancel)?;
    if request.version.as_deref().is_some_and(|v| v != VERSION) {
        return Err(Error::new(
            "language_version",
            format!("refresh language inspection with schema {VERSION}"),
        ));
    }
    if request.profiles.len() > 16
        || request
            .profiles
            .iter()
            .any(|p| !profiles().contains(&p.as_str()))
    {
        return Err(Error::new(
            "language_profile",
            "unsupported compiler/runtime profile; inspect the current profile catalog",
        ));
    }
    if request.max_symbols == 0
        || request.max_symbols > 100000
        || request.max_records == 0
        || request.max_records > 8192
    {
        return Err(Error::new(
            "language_limit",
            "language inspection permits1..100000 symbols and1..8192 records",
        ));
    }
    let selected: Vec<_> = profiles()
        .iter()
        .copied()
        .filter(|p| request.profiles.is_empty() || request.profiles.iter().any(|v| v == p))
        .collect();
    let mut configuration_sha256 = digest(&(
        VERSION,
        profiles(),
        &image.info,
        &image.regions,
        &image.sections,
        request,
    ))?;
    if let Some(debug) = debug {
        configuration_sha256 = digest(&(configuration_sha256, &debug.info, &debug.sections))?;
    }
    let mut report=Report { summary:Summary { version:VERSION.into(), artifact_sha256:image.info.artifact_sha256.clone(),debug_artifact_sha256:debug.map(|i|i.info.artifact_sha256.clone()), configuration_sha256, report_sha256:String::new(),total_symbols:image.symbols.len(),examined_symbols:0,complete:true,passes:vec![],limitations:vec!["Records distinguish symbol grammar from embedded metadata evidence; neither establishes a source declaration or general dynamic dispatch target".into(),"Machine IR, ordinary C-like output and analyst facts are unchanged".into()] },records:vec![] };
    let mut text_bytes = 0usize;
    for symbol in image.symbols.iter().take(request.max_symbols) {
        check(cancel)?;
        report.summary.examined_symbols += 1;
        if let Some(record) = symbols::inspect(image, symbol, &selected) {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
    }
    report.summary.complete &= report.summary.examined_symbols == image.symbols.len();
    if !report.summary.complete {
        report.summary.limitations.push("Inspection budget reached; omitted symbols/records must not be interpreted as absent metadata".into());
    }
    for profile in selected
        .iter()
        .copied()
        .filter(|p| *p == RUST_SYMBOLS || *p == CPP_SYMBOLS)
    {
        let found: Vec<_> = report
            .records
            .iter()
            .filter(|r| r.profile == profile)
            .collect();
        report.summary.passes.push(Pass { profile:profile.into(), language:if profile==RUST_SYMBOLS {"rust"} else {"c++"}.into(),status:if !report.summary.complete {"partial"} else if found.is_empty() {"not_present"} else if found.iter().any(|r|r.status!="decoded") {"partial"} else {"complete"}.into(),records:found.len(),limitations:vec!["Symbol grammar only; absence of symbols does not establish absence of this language".into()] });
    }
    if selected.contains(&objc::PROFILE) {
        let mut output = objc::inspect(
            image,
            request.max_records.saturating_sub(report.records.len()),
            cancel,
        )?;
        report.summary.complete &= output.complete;
        let first = report.records.len();
        for record in output.records {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
        let retained = report.records.len() - first;
        if retained != output.pass.records {
            output.pass.status = "partial".into();
        }
        output.pass.records = retained;
        report.summary.passes.push(output.pass);
    }
    if selected.contains(&cpp::PROFILE) {
        let mut output = cpp::inspect(
            image,
            request.max_records.saturating_sub(report.records.len()),
            request.max_symbols,
            cancel,
        )?;
        report.summary.complete &= output.complete;
        let first = report.records.len();
        for record in output.records {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
        let retained = report.records.len() - first;
        if retained != output.pass.records {
            output.pass.status = "partial".into();
        }
        output.pass.records = retained;
        report.summary.passes.push(output.pass);
    }
    if selected.contains(&go::PROFILE) {
        let mut output = go::inspect(
            image,
            request.max_records.saturating_sub(report.records.len()),
            cancel,
        )?;
        report.summary.complete &= output.complete;
        let first = report.records.len();
        for record in output.records {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
        let retained = report.records.len() - first;
        if retained != output.pass.records {
            output.pass.status = "partial".into();
        }
        output.pass.records = retained;
        report.summary.passes.push(output.pass);
    }
    if selected.contains(&rust::PROFILE) {
        let mut output = rust::inspect(
            image,
            debug,
            request.max_records.saturating_sub(report.records.len()),
            request.max_symbols,
            request.profiles.iter().any(|p| p == rust::PROFILE),
            cancel,
        )?;
        report.summary.complete &= output.complete;
        let first = report.records.len();
        for record in output.records {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
        let retained = report.records.len() - first;
        if retained != output.pass.records {
            output.pass.status = "partial".into();
        }
        output.pass.records = retained;
        report.summary.passes.push(output.pass);
    }
    if selected.contains(&swift::PROFILE) {
        let mut output = swift::inspect(
            image,
            request.max_records.saturating_sub(report.records.len()),
            request.max_symbols,
            cancel,
        )?;
        report.summary.complete &= output.complete;
        let first = report.records.len();
        for record in output.records {
            let cost = serde_json::to_vec(&record)
                .map_err(|e| Error::new("language_record", e.to_string()))?
                .len();
            if report.records.len() >= request.max_records
                || text_bytes.saturating_add(cost) > 8 * 1024 * 1024
            {
                report.summary.complete = false;
                break;
            }
            text_bytes += cost;
            report.records.push(record);
        }
        let retained = report.records.len() - first;
        if retained != output.pass.records {
            output.pass.status = "partial".into();
        }
        output.pass.records = retained;
        report.summary.passes.push(output.pass);
    }
    if !report.summary.complete
        && !report
            .summary
            .limitations
            .iter()
            .any(|s| s.contains("partial"))
    {
        report.summary.limitations.push("Inspection is partial; review per-pass limitations and unsupported records before treating relationships as complete".into());
    }
    check(cancel)?;
    report.summary.report_sha256 = digest(&report)?;
    Ok(report)
}
