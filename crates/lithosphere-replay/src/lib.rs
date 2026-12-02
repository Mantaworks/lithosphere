//! Optional Linux rr boundary. This crate never supplies decompiler semantics.
pub mod capabilities;
pub mod mi;
mod process;
pub mod recording;
pub mod service;
pub mod session;
pub mod wire;
use serde::Serialize;
use std::path::PathBuf;

pub const VERSION: &str = "lithosphere-rr-v1";
#[derive(Clone)]
pub struct Configuration {
    pub rr: PathBuf,
    pub gdb: PathBuf,
    /// Operator-only private extracted dependency directory, never agent input.
    pub library_path: Option<PathBuf>,
}
impl Configuration {
    pub fn new(rr: PathBuf, gdb: PathBuf) -> Self {
        Self {
            rr,
            gdb,
            library_path: None,
        }
    }
    pub(crate) fn environment(&self) -> Result<Vec<(String, String)>> {
        let mut values = vec![];
        if let Some(path) = &self.library_path {
            let path = path
                .canonicalize()
                .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
            let text = path
                .to_str()
                .filter(|p| p.len() <= 4096 && !p.contains(':'))
                .ok_or_else(|| {
                    Error::new(
                        "replay_configuration",
                        "private library path needs one bounded UTF-8 directory",
                    )
                })?;
            if !path.is_dir() {
                return Err(Error::new(
                    "replay_configuration",
                    "private library path is not a directory",
                ));
            }
            values.push(("LD_LIBRARY_PATH".into(), text.into()));
        }
        Ok(values)
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}
impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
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
