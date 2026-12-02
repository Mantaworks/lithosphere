//! Shared data operations; cancellation and deadlines apply to every client.
use crate::{review::Cancellation, Inspection};
use lithosphere_engine::{data, Location, Result};
use serde::Serialize;

#[derive(Serialize)]
pub struct SearchPage<'a> {
    pub artifact_sha256: &'a str,
    pub query: &'a data::search::Query,
    pub ranges: &'a [data::Range],
    pub page: crate::Page<&'a data::search::Match>,
    pub bytes_read: u64,
    pub complete: bool,
    pub matched_count: usize,
    pub count_is_lower_bound: bool,
    pub match_limit: usize,
    pub limit_reason: Option<&'static str>,
    pub interpretation_only: bool,
}
pub fn search_page<'a>(
    report: &'a data::search::Report,
    query: &crate::Query,
) -> Result<SearchPage<'a>> {
    let rows = report.matches.iter().filter(|m| {
        query.filter.as_ref().is_none_or(|f| {
            format!("{} {} {}", m.display, m.preview_hex, m.range.at.address)
                .to_lowercase()
                .contains(&f.to_lowercase())
        })
    });
    Ok(SearchPage {
        artifact_sha256: &report.artifact_sha256,
        query: &report.query,
        ranges: &report.ranges,
        page: crate::page(rows, query)?,
        bytes_read: report.bytes_read,
        complete: report.complete,
        matched_count: report.matches.len(),
        count_is_lower_bound: !report.complete,
        match_limit: report.match_limit,
        limit_reason: report.limit_reason,
        interpretation_only: report.interpretation_only,
    })
}

#[derive(Serialize)]
pub struct PatternPage<'a> {
    pub artifact_sha256: &'a str,
    pub description_sha256: &'a str,
    pub source_range: &'a data::Range,
    pub root: usize,
    pub field_count: usize,
    pub page: crate::Page<&'a data::pattern::ParsedField>,
    pub bytes_read: u64,
    pub complete: bool,
    pub interpretation_only: bool,
}
pub fn pattern_page<'a>(
    report: &'a data::pattern::Report,
    query: &crate::Query,
    parent: Option<usize>,
) -> Result<PatternPage<'a>> {
    if parent.is_some_and(|n| n >= report.fields.len()) {
        return Err(lithosphere_engine::Error::new(
            "pattern_field",
            "selected parent field does not exist",
        ));
    }
    let rows = report.fields.iter().filter(|field| {
        parent.is_none_or(|n| field.parent == Some(n))
            && query.filter.as_ref().is_none_or(|f| {
                format!("{} {} {}", field.path, field.type_name, field.value)
                    .to_lowercase()
                    .contains(&f.to_lowercase())
            })
    });
    Ok(PatternPage {
        artifact_sha256: &report.artifact_sha256,
        description_sha256: &report.description_sha256,
        source_range: &report.source_range,
        root: report.root,
        field_count: report.fields.len(),
        page: crate::page(rows, query)?,
        bytes_read: report.bytes_read,
        complete: report.complete,
        interpretation_only: report.interpretation_only,
    })
}

fn run<T>(
    cancel: &Cancellation,
    operation: impl FnOnce(&dyn Fn() -> bool) -> Result<T>,
) -> Result<T> {
    cancel.check()?;
    let result = operation(&|| cancel.check().is_err());
    cancel.check()?;
    result
}
impl Inspection {
    pub fn data_parse(
        &self,
        range: &data::Range,
        description: &data::pattern::Description,
        cancel: &Cancellation,
    ) -> Result<data::pattern::Report> {
        run(cancel, |cancel| {
            data::pattern::parse(self.image(), range, description, cancel)
        })
    }
    pub fn data_search(
        &self,
        ranges: &[data::Range],
        query: &data::search::Query,
        match_limit: usize,
        cancel: &Cancellation,
    ) -> Result<data::search::Report> {
        run(cancel, |cancel| {
            data::search::search(self.image(), ranges, query, match_limit, cancel)
        })
    }
    pub fn data_mappings(&self, cancel: &Cancellation) -> Result<Vec<data::Mapping>> {
        run(cancel, |cancel| data::mappings(self.image(), cancel))
    }
    pub fn data_translate(
        &self,
        at: &Location,
        cancel: &Cancellation,
    ) -> Result<data::Translation> {
        run(cancel, |cancel| data::translate(self.image(), at, cancel))
    }
    pub fn data_inspect(
        &self,
        range: &data::Range,
        endian: data::Endian,
        cancel: &Cancellation,
    ) -> Result<data::Inspector> {
        run(cancel, |cancel| {
            data::inspect(self.image(), range, endian, cancel)
        })
    }
    pub fn data_statistics(
        &self,
        range: &data::Range,
        block_bytes: u64,
        cancel: &Cancellation,
    ) -> Result<data::Statistics> {
        run(cancel, |cancel| {
            data::statistics(self.image(), range, block_bytes, cancel)
        })
    }
}
