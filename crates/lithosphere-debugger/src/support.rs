use serde::Serialize;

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

/// The application retains cancellation ownership; the runtime needs no engine,
/// project store, analysis worker, window system or LLM.
pub trait Cancellation {
    fn check(&self) -> Result<()>;
}
impl<F: Fn() -> bool> Cancellation for F {
    fn check(&self) -> Result<()> {
        if self() {
            Err(Error::new("cancelled", "runtime request cancelled"))
        } else {
            Ok(())
        }
    }
}
