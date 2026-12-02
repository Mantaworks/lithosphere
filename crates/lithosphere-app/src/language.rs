//! Shared compiler/runtime inspection; no analyst writes or implicit retyping.
use crate::{review::Cancellation, Inspection, Page, Query};
use lithosphere_engine::{language, Result};
use serde::Serialize;
#[derive(Serialize)]
pub struct View {
    pub source_artifact_sha256: String,
    pub summary: language::Summary,
    pub page: Page<language::Record>,
}
impl Inspection {
    pub fn language_inspect(
        &self,
        request: &language::Request,
        query: &Query,
        cancel: &Cancellation,
    ) -> Result<View> {
        self.language_inspect_with_debug(request, query, None, cancel)
    }
    pub fn language_inspect_with_debug(
        &self,
        request: &language::Request,
        query: &Query,
        debug: Option<&Inspection>,
        cancel: &Cancellation,
    ) -> Result<View> {
        cancel.check()?;
        let report =
            language::inspect_with_debug(self.image(), debug.map(|s| s.image()), request, &|| {
                cancel.check().is_err()
            })?;
        let filter = query.filter.as_ref().map(|s| s.to_lowercase());
        let rows = crate::page(
            report.records.iter().filter(|r| {
                filter.as_ref().is_none_or(|q| {
                    r.name.to_lowercase().contains(q)
                        || r.language.contains(q)
                        || r.kind.contains(q)
                })
            }),
            query,
        )?;
        let page = Page {
            items: rows.items.into_iter().cloned().collect(),
            total: rows.total,
            offset: rows.offset,
            limit: rows.limit,
            next_offset: rows.next_offset,
        };
        cancel.check()?;
        Ok(View {
            source_artifact_sha256: self.source_artifact_sha256().into(),
            summary: report.summary,
            page,
        })
    }
}
