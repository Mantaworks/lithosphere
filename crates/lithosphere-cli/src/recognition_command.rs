use super::{value, CodeArgs, Input};
use clap::Subcommand;
use lithosphere_app::Inspection;
use lithosphere_engine::Result;
use serde_json::Value;

#[derive(Subcommand)]
pub enum Command {
    /// Generate local library signatures from a source-permitted JSON manifest.
    Create {
        #[command(flatten)]
        input: Input,
        #[arg(long)]
        manifest: std::path::PathBuf,
    },
    /// Apply local signatures as reviewable identification evidence.
    Apply {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long)]
        signatures: std::path::PathBuf,
    },
    /// Inspect versioned normalized machine-IR, CFG and similarity features.
    Features {
        #[command(flatten)]
        code: CodeArgs,
        /// Require this normalization; incompatible stored indexes must rebuild.
        #[arg(long)]
        normalization: Option<String>,
    },
}
impl Command {
    pub(super) fn input(&self) -> &Input {
        match self {
            Self::Create { input, .. } => input,
            Self::Apply { code, .. } => &code.input,
            Self::Features { code, .. } => &code.input,
        }
    }
}
pub fn execute(command: &Command, service: &Inspection) -> Result<Value> {
    match command {
        Command::Create { manifest, .. } => {
            let bytes = super::project::read(manifest, 65536)?;
            let request = serde_json::from_slice(&bytes)
                .map_err(|e| lithosphere_engine::Error::new("signature_manifest", e.to_string()))?;
            value(service.signatures_create(&request, &Default::default())?)
        }
        Command::Apply { code, signatures } => {
            let bytes = super::project::read(
                signatures,
                lithosphere_engine::recognition::signatures::MAX_SET_BYTES as u64,
            )?;
            let set = serde_json::from_slice(&bytes)
                .map_err(|e| lithosphere_engine::Error::new("signature_format", e.to_string()))?;
            value(service.signatures_apply(
                &set,
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
                &Default::default(),
            )?)
        }
        Command::Features {
            code,
            normalization,
        } => value(service.recognition_features(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
            normalization.as_deref(),
            &Default::default(),
        )?),
    }
}
