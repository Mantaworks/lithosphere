//! Bounded native-IR symbolic analysis. Solver processes belong to the application.
mod execution;
pub mod terms;
use crate::{Address, Result};
pub use execution::{explore, Input, InputLocation, Limits, Question, Report, VERSION};
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Solve {
    Sat { values: BTreeMap<usize, Address> },
    Unsat,
    Timeout,
    Cancelled,
    Unavailable,
    Unknown { reason: String },
}
pub trait Solver {
    fn check(
        &mut self,
        terms: &terms::Terms,
        constraints: &[terms::Term],
        time_ms: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Solve>;
    fn identity(&self) -> serde_json::Value;
}
