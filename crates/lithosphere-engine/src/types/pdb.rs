//! Matched native PDB evidence. File identity and bounded source validation are
//! separate from type and symbol interpretation; a GUID is a linkage identifier.
mod addresses;
mod catalog;
mod records;
pub use records::{Line, Report, SymbolEvidence};
mod source;
use crate::{Error, Image, Result};
use object::Object;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub artifact_sha256: String,
    pub pdb_sha256: String,
    pub guid: String,
    pub image_age: u32,
    pub pdb_age: u32,
    pub dbi_age: Option<u32>,
    pub image_recorded_path: String,
    pub architecture: String,
}
fn error(e: impl std::fmt::Display) -> Error {
    Error::new("pdb_parse", e.to_string())
}
fn match_identity(
    image_guid: [u8; 16],
    image_age: u32,
    pdb_guid: uuid::Uuid,
    pdb_age: u32,
    dbi_age: Option<u32>,
) -> Result<()> {
    // Post-processing may advance PDB Info.age while leaving DBI's original
    // linker age intact. Require the original age when it is available.
    if image_guid != pdb_guid.to_bytes_le()
        || pdb_age < image_age
        || dbi_age.is_some_and(|age| age != image_age)
    {
        return Err(Error::new(
            "pdb_identity",
            "PDB GUID or linker age does not match the image's CodeView record",
        ));
    }
    Ok(())
}
fn reader<'a>(
    image: &Image,
    bytes: &'a [u8],
    cancel: &'a dyn Fn() -> bool,
) -> Result<(
    ::pdb::PDB<'a, source::Bounded<'a>>,
    Identity,
    source::Msf<'a>,
)> {
    if cancel() {
        return Err(Error::new("cancelled", "PDB import cancelled"));
    }
    if image.info.format != "pe" || image.info.bits != 64 {
        return Err(Error::new(
            "pdb_image",
            "matched native PDB ingestion requires a supported PE64 image",
        ));
    }
    let file = object::File::parse(image.object_bytes()).map_err(error)?;
    let cv = file.pdb_info().map_err(error)?.ok_or_else(|| {
        Error::new(
            "pdb_missing_identity",
            "image has no CodeView GUID/age record",
        )
    })?;
    if cv.path().len() > 4096 {
        return Err(Error::new("pdb_bounds", "CodeView path exceeds4096 bytes"));
    }
    let msf = source::Msf::parse(bytes, cancel)?;
    let mut input = ::pdb::PDB::open(source::Bounded::new(bytes, cancel)).map_err(error)?;
    let info = input.pdb_information().map_err(error)?;
    let dbi = input.debug_information().map_err(error)?;
    let dbi_age = dbi.age();
    let machine = dbi.machine_type().map_err(error)?;
    match_identity(cv.guid(), cv.age(), info.guid, info.age, dbi_age)?;
    let matches = matches!(
        (image.info.architecture.as_str(), machine),
        ("x86_64", ::pdb::MachineType::Amd64) | ("aarch64", ::pdb::MachineType::Arm64)
    );
    if !matches {
        return Err(Error::new(
            "pdb_architecture",
            "PDB DBI machine differs from the selected image",
        ));
    }
    let identity = Identity {
        artifact_sha256: image.info.artifact_sha256.clone(),
        pdb_sha256: format!("{:x}", Sha256::digest(bytes)),
        guid: info.guid.to_string(),
        image_age: cv.age(),
        pdb_age: info.age,
        dbi_age,
        image_recorded_path: String::from_utf8_lossy(cv.path()).into_owned(),
        architecture: image.info.architecture.clone(),
    };
    Ok((input, identity, msf))
}
pub fn identity(image: &Image, bytes: &[u8], cancel: &dyn Fn() -> bool) -> Result<Identity> {
    reader(image, bytes, cancel).map(|(_, identity, _)| identity)
}
pub fn types(
    image: &Image,
    bytes: &[u8],
    cancel: &dyn Fn() -> bool,
) -> Result<(Identity, super::Catalog)> {
    let (mut input, identity, _) = reader(image, bytes, cancel)?;
    let information = input.type_information().map_err(error)?;
    let target = crate::abi::Profile::for_image(image)?.data_layout();
    let namespace = format!(
        "pdb:{}:{}:{}",
        identity.artifact_sha256, identity.pdb_sha256, target.profile
    );
    let builder = catalog::Builder::new(&information, namespace, target, cancel)?;
    builder.catalog.verify()?;
    Ok((identity, builder.catalog))
}

pub fn import(image: &Image, bytes: &[u8], cancel: &dyn Fn() -> bool) -> Result<Report> {
    records::import(image, bytes, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linkage_guid_and_original_age_are_required_but_postprocessing_age_is_allowed() {
        let guid = uuid::Uuid::from_fields(0x12345678, 0x9abc, 0xdef0, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let wire = guid.to_bytes_le();
        match_identity(wire, 1, guid, 1, Some(1)).unwrap();
        match_identity(wire, 1, guid, 4, Some(1)).unwrap();
        match_identity(wire, 1, guid, 4, None).unwrap();
        assert_eq!(
            match_identity(wire, 2, guid, 1, Some(2)).unwrap_err().code,
            "pdb_identity"
        );
        assert!(match_identity(wire, 1, guid, 2, Some(2)).is_err());
        let mut wrong = wire;
        wrong[0] ^= 1;
        assert!(match_identity(wrong, 1, guid, 1, Some(1)).is_err());
        assert!(match_identity(*guid.as_bytes(), 1, guid, 1, Some(1)).is_err());
    }
}
