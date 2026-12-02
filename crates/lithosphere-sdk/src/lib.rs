//! Versioned public wire SDK. No application, engine, database or UI dependency.
pub mod client;
pub mod extension;
pub use client::{Client, Configuration, Mode};
use serde::{Deserialize, Serialize};
pub const API_VERSION: u32 = 1;
pub const API_NAME: &str = "lithosphere-service-v1";
pub const MODERN_MCP: &str = "2026-07-28";
pub const LEGACY_MCP: &str = "2025-11-25";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Negotiation {
    pub api_versions: Vec<u32>,
    #[serde(default)]
    pub required_features: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SchemaRequest {
    pub api_version: u32,
    pub operations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project_id: String,
    pub revision: String,
    pub artifact: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contract {
    pub api: String,
    pub selected_version: u32,
    pub supported_versions: Vec<u32>,
    pub features: Vec<String>,
    pub project_schema: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: String,
    pub message: String,
}
impl Error {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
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
impl Contract {
    pub fn validate(&self, request: &Negotiation) -> Result<()> {
        if self.api != API_NAME
            || self.selected_version != API_VERSION
            || !request.api_versions.contains(&self.selected_version)
            || !self.supported_versions.contains(&self.selected_version)
        {
            return Err(Error::new(
                "api_version",
                "no compatible public service API",
            ));
        }
        if request
            .required_features
            .iter()
            .any(|f| !self.features.contains(f))
        {
            return Err(Error::new(
                "api_feature",
                "required public service feature is unavailable",
            ));
        }
        Ok(())
    }
}
