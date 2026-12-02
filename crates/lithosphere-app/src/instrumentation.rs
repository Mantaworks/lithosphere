//! Trusted static identity bridge. Runtime observations never change analysis facts.
use crate::Inspection;
use lithosphere_engine::{Address, Error as EngineError, Location, Result as EngineResult};
pub use lithosphere_instrumentation::*;

pub fn identity(
    project_id: String,
    revision: Address,
    artifact: String,
    image: &Inspection,
) -> EngineResult<Identity> {
    let native = lithosphere_engine::image_linkage::inspect(image.image())?;
    Ok(Identity {
        project_id,
        revision: revision.to_string(),
        artifact,
        artifact_sha256: native.artifact_sha256,
        mapping_sha256: native.mapping_sha256,
    })
}
pub fn image(inspection: &Inspection, hooks: &[Hook]) -> EngineResult<Image> {
    if hooks.is_empty() || hooks.len() > 16 {
        return Err(EngineError::new(
            "instrumentation_limit",
            "hooks must contain 1..16 entries",
        ));
    }
    let source = inspection.image();
    let identity = lithosphere_engine::image_linkage::inspect(source)?;
    let mut hook_bytes = vec![];
    for hook in hooks {
        let address = number(&hook.address).map_err(|e| EngineError::new(e.code, e.message))?;
        hook_bytes.push(
            source
                .read_memory(
                    &Location {
                        space: "virtual".into(),
                        address: Address(address),
                    },
                    16,
                )?
                .hex,
        );
    }
    Ok(Image {
        header: identity.header.address.0,
        header_hex: source.read_memory(&identity.header, 4096)?.hex,
        architecture: identity.architecture,
        regions: identity
            .regions
            .into_iter()
            .filter(|r| r.space == "virtual" && r.size > 0)
            .map(|r| Region {
                start: r.start.0,
                size: r.size,
                permissions: r.permissions,
            })
            .collect(),
        hook_bytes,
    })
}
impl Cancellation for crate::review::Cancellation {
    fn check(&self) -> Result<()> {
        crate::review::Cancellation::check(self).map_err(|e| Error::new("cancelled", e.message))
    }
}
