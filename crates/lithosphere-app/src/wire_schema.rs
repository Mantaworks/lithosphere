//! Schema for the engine's intentionally string-encoded lossless location.
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
pub struct LocationSchema {
    pub space: String,
    pub address: String,
}
