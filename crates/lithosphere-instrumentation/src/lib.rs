//! Bounded runtime observations, independent of the decompiler and native UI.
mod service;
pub mod store;
#[cfg(test)]
mod tests;
mod transport;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use service::{Configuration, Service};
use std::path::PathBuf;

pub const MAX_RETAINED: usize = 4096;
pub const MAX_RECORDING_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}
impl Error {
    pub fn new(code: &'static str, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub trait Cancellation {
    fn check(&self) -> Result<()>;
}
impl<F: Fn() -> bool> Cancellation for F {
    fn check(&self) -> Result<()> {
        if self() {
            Err(Error::new("cancelled", "instrumentation cancelled"))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub project_id: String,
    pub revision: String,
    pub artifact: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    pub start: u64,
    pub size: u64,
    pub permissions: String,
}
/// Computed by the application from immutable image bytes, never agent input.
#[derive(Clone, Debug)]
pub struct Image {
    pub header: u64,
    pub header_hex: String,
    pub architecture: String,
    pub regions: Vec<Region>,
    pub hook_bytes: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub id: String,
    pub address: String,
    pub argument_count: u8,
    #[serde(default)]
    pub trace: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub pid: u32,
    pub module_file: PathBuf,
    pub hooks: Vec<Hook>,
    #[serde(default = "default_capacity")]
    pub queue_capacity: usize,
    #[serde(default = "default_retained")]
    pub retained_limit: usize,
    #[serde(default = "one")]
    pub sample_every: u32,
    #[serde(default)]
    pub thread_ids: Vec<u32>,
    #[serde(default = "default_duration")]
    pub max_duration_ms: u64,
}
fn default_duration() -> u64 {
    600000
}
fn default_capacity() -> usize {
    128
}
fn default_retained() -> usize {
    1024
}
fn one() -> u32 {
    1
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Probe,
    Start { options: Options },
    Drain { recording_id: String },
    Stop { recording_id: String },
    Detach { recording_id: String },
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadRequest {
    List {
        offset: usize,
        limit: usize,
    },
    Inspect {
        recording_id: String,
        offset: usize,
        limit: usize,
        #[serde(default)]
        thread_id: Option<u32>,
        #[serde(default)]
        hook: Option<String>,
    },
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub seen: u64,
    pub filtered: u64,
    pub dropped: u64,
    pub in_flight: u64,
    pub queued: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub runtime: String,
    pub static_address: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub hook: String,
    pub thread_id: u32,
    pub location: Frame,
    pub caller: Frame,
    pub arguments: Vec<String>,
    pub return_value: String,
    pub trace: Vec<Frame>,
    pub trace_error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub path: PathBuf,
    pub runtime_header: u64,
    pub size: u64,
    pub static_header: u64,
    pub architecture: String,
    pub header_sha256: String,
    pub regions: Vec<Region>,
}
impl Module {
    pub fn map(&self, address: u64) -> Option<u64> {
        let delta = address.checked_sub(self.runtime_header)?;
        if delta >= self.size {
            return None;
        }
        let address = self.static_header.checked_add(delta)?;
        let mut matches = self.regions.iter().filter(|r| {
            r.permissions.contains('x') && address.checked_sub(r.start).is_some_and(|d| d < r.size)
        });
        matches.next()?;
        matches.next().is_none().then_some(address)
    }
    pub fn frame(&self, address: &str) -> Result<Frame> {
        let raw = number(address)?;
        Ok(Frame {
            runtime: format!("0x{raw:x}"),
            static_address: self.map(raw).map(|a| format!("0x{a:x}")),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recording {
    pub schema_version: u32,
    pub id: String,
    pub identity: Identity,
    pub backend: serde_json::Value,
    pub pid: u32,
    pub module: Module,
    pub options: Options,
    pub state: String,
    pub started_ms: u64,
    pub finished_ms: Option<u64>,
    pub counts: Counts,
    pub retained_dropped: u64,
    pub loss_unknown: bool,
    pub events: Vec<Event>,
}
pub fn number(value: &str) -> Result<u64> {
    let body = value
        .strip_prefix("0x")
        .ok_or_else(|| Error::new("instrumentation_address", "expected 0x-prefixed address"))?;
    if body.is_empty() || body.len() > 16 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(
            "instrumentation_address",
            "invalid 64-bit hexadecimal value",
        ));
    }
    u64::from_str_radix(body, 16).map_err(|e| Error::new("instrumentation_address", e))
}
fn io(error: impl std::fmt::Display) -> Error {
    Error::new("instrumentation_io", error)
}
