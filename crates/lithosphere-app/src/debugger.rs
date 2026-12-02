//! Project identity and cancellation bridge to the optional independent runtime.
use crate::{review, Inspection};
pub use lithosphere_debugger::*;
use lithosphere_engine::{Address, Error as EngineError, Result as EngineResult};
use schemars::JsonSchema;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindOptions {
    pub stop: Stop,
    pub module_id: String,
    pub static_artifact: Option<String>,
    pub module_file: PathBuf,
}
pub fn static_module(artifact: String, image: &Inspection) -> EngineResult<mapping::StaticModule> {
    let identity = lithosphere_engine::image_linkage::inspect(image.image())?;
    Ok(mapping::StaticModule {
        artifact,
        artifact_sha256: identity.artifact_sha256,
        mapping_sha256: identity.mapping_sha256,
        format: identity.format,
        architecture: identity.architecture,
        linkage_hex: identity.linkage_hex,
        header: identity.header.address.0,
        regions: identity
            .regions
            .into_iter()
            .filter(|r| r.space == "virtual" && r.size > 0)
            .map(|r| mapping::Region {
                start: r.start.0,
                size: r.size,
                permissions: r.permissions,
            })
            .collect(),
    })
}

pub fn identity(
    project_id: String,
    revision: Address,
    artifact: String,
    image: &Inspection,
) -> EngineResult<Identity> {
    Ok(Identity {
        project_id,
        revision: revision.to_string(),
        artifact,
        artifact_sha256: image.image().info.artifact_sha256.clone(),
        mapping_sha256: format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&image.image().regions)
                    .map_err(|e| EngineError::new("serialization", e.to_string()))?
            )
        ),
    })
}
impl Cancellation for review::Cancellation {
    fn check(&self) -> lithosphere_debugger::Result<()> {
        review::Cancellation::check(self)
            .map_err(|e| lithosphere_debugger::Error::new("cancelled", e.message))
    }
}
