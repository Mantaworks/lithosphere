//! Checked addresses supplied by the application's static-image authority.
use crate::{Error, Identity, Result, Stop};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    #[serde(serialize_with = "hex", deserialize_with = "from_hex")]
    pub start: u64,
    pub size: u64,
    pub permissions: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticModule {
    pub artifact: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub format: String,
    pub architecture: String,
    pub linkage_hex: String,
    #[serde(serialize_with = "hex", deserialize_with = "from_hex")]
    pub header: u64,
    pub regions: Vec<Region>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Binding {
    pub id: String,
    pub stop: Stop,
    pub project: Identity,
    pub module_id: String,
    pub module_generation: u64,
    #[serde(serialize_with = "hex")]
    pub runtime_header: u64,
    pub image: StaticModule,
}
fn hex<S: serde::Serializer>(value: &u64, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&format!("0x{value:x}"))
}
fn from_hex<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u64, D::Error> {
    let text = String::deserialize(deserializer)?;
    address(&text).map_err(serde::de::Error::custom)
}
pub fn address(value: &str) -> Result<u64> {
    if value.len() > 18 || !value.starts_with("0x") {
        return Err(Error::new(
            "debugger_address",
            "expected a0x-prefixed64bit hexadecimal address",
        ));
    }
    u64::from_str_radix(&value[2..], 16)
        .map_err(|_| Error::new("debugger_address", "invalid64bit hexadecimal address"))
}
pub fn linkage(value: &str) -> Result<String> {
    if value.len() > 192 || !value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(Error::new(
            "debugger_module_identity",
            "invalid module linkage identifier",
        ));
    }
    let normalized = value.replace('-', "").to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 128 || !normalized.len().is_multiple_of(2) {
        return Err(Error::new(
            "debugger_module_identity",
            "module linkage identifier must contain1..64bytes",
        ));
    }
    Ok(normalized)
}
impl Binding {
    pub fn new(
        project: Identity,
        stop: Stop,
        module_id: String,
        module_generation: u64,
        runtime_header: u64,
        image: StaticModule,
    ) -> Result<Self> {
        if linkage(&module_id)? != linkage(&image.linkage_hex)? {
            return Err(Error::new(
                "debugger_module_identity",
                "loaded module UUID/build-id differs from the static image",
            ));
        }
        if runtime_header == u64::MAX || image.regions.is_empty() || image.regions.len() > 4096 {
            return Err(Error::new(
                "debugger_mapping",
                "invalid module header or region count",
            ));
        }
        let mut prior_end = None;
        for region in &image.regions {
            let end = region
                .start
                .checked_add(region.size)
                .ok_or_else(|| Error::new("debugger_mapping", "static region overflows"))?;
            if region.size == 0
                || prior_end.is_some_and(|old| region.start < old)
                || region.permissions.len() > 3
                || !region.permissions.bytes().all(|b| b"rwx-".contains(&b))
            {
                return Err(Error::new(
                    "debugger_mapping",
                    "static regions must be nonempty, ordered and disjoint",
                ));
            }
            prior_end = Some(end);
        }
        let mut result = Self {
            id: String::new(),
            project,
            stop,
            module_id,
            module_generation,
            runtime_header,
            image,
        };
        result.id = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&result)
                    .map_err(|e| Error::new("serialization", e.to_string()))?
            )
        );
        Ok(result)
    }
    pub fn current(&self, identity: &Identity, stop: &Stop, module_generation: u64) -> Result<()> {
        if &self.project != identity
            || self.stop.session_id != stop.session_id
            || self.stop.generation != stop.generation
            || self.module_generation != module_generation
        {
            return Err(Error::new(
                "debugger_stale_binding",
                "binding belongs to an old session, stop, module or static mapping",
            ));
        }
        Ok(())
    }
    pub fn map(&self, runtime_address: u64) -> Result<serde_json::Value> {
        let delta = runtime_address as i128 - self.runtime_header as i128;
        let static_address = u64::try_from(self.image.header as i128 + delta)
            .map_err(|_| Error::new("debugger_address", "runtime/static slide overflows64bits"))?;
        let region = self
            .image
            .regions
            .iter()
            .find(|r| {
                static_address >= r.start
                    && static_address - r.start < r.size
                    && r.permissions.bytes().any(|b| b != b'-')
            })
            .ok_or_else(|| {
                Error::new(
                    "debugger_address",
                    "address does not belong to this bound module's accessible regions",
                )
            })?;
        Ok(
            serde_json::json!({"binding_id":self.id,"stop":self.stop,"module_id":self.module_id,
            "module_generation":self.module_generation,"project_id":self.project.project_id,
            "revision":self.project.revision,"artifact":self.image.artifact,
            "artifact_sha256":self.image.artifact_sha256,"mapping_sha256":self.image.mapping_sha256,
            "runtime_address":format!("0x{runtime_address:x}"),
            "static_location":{"space":"virtual","address":format!("0x{static_address:x}")},
            "permissions":region.permissions,"executable":region.permissions.contains('x'),
            "preview_bytes":(region.size-(static_address-region.start)).min(16)}),
        )
    }
    pub fn map_static(&self, static_address: u64) -> Result<serde_json::Value> {
        let runtime = u64::try_from(
            self.runtime_header as i128 + static_address as i128 - self.image.header as i128,
        )
        .map_err(|_| Error::new("debugger_address", "static/runtime slide overflows64bits"))?;
        self.map(runtime)
    }
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"id":self.id,"stop":self.stop,"project_id":self.project.project_id,
            "revision":self.project.revision,"module_id":self.module_id,"module_generation":self.module_generation,
            "runtime_header":format!("0x{:x}",self.runtime_header),"static_header":format!("0x{:x}",self.image.header),
            "artifact":self.image.artifact,"artifact_sha256":self.image.artifact_sha256,
            "mapping_sha256":self.image.mapping_sha256,"format":self.image.format,"architecture":self.image.architecture,
            "linkage_hex":self.image.linkage_hex})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> Binding {
        let root = Identity {
            project_id: "p".into(),
            revision: "0x1".into(),
            artifact: "a".into(),
            artifact_sha256: "sha".into(),
            mapping_sha256: "map".into(),
        };
        Binding::new(
            root,
            Stop {
                session_id: "session".into(),
                generation: 1,
            },
            "AB-CD".into(),
            2,
            0x2000,
            StaticModule {
                artifact: "a".into(),
                artifact_sha256: "sha".into(),
                mapping_sha256: "map".into(),
                format: "macho".into(),
                architecture: "aarch64".into(),
                linkage_hex: "abcd".into(),
                header: 0x100000000,
                regions: vec![Region {
                    start: 0x100000000,
                    size: 0x1000,
                    permissions: "r-x".into(),
                }],
            },
        )
        .unwrap()
    }
    #[test]
    fn checked_slide_preserves_full_width_and_rejects_other_regions() {
        let b = binding();
        assert_eq!(
            b.map(0x2040).unwrap()["static_location"]["address"],
            "0x100000040"
        );
        assert!(b.map(0x1fff).is_err());
        assert!(b.map(0x3000).is_err());
    }
    #[test]
    fn binding_rejects_stale_stop_session_mapping_module_and_uuid() {
        let b = binding();
        b.current(&b.project, &b.stop, 2).unwrap();
        let mut stop = b.stop.clone();
        stop.generation += 1;
        assert!(b.current(&b.project, &stop, 2).is_err());
        stop = b.stop.clone();
        stop.session_id = "other".into();
        assert!(b.current(&b.project, &stop, 2).is_err());
        assert!(b.current(&b.project, &b.stop, 3).is_err());
        let mut identity = b.project.clone();
        identity.mapping_sha256 = "other".into();
        assert!(b.current(&identity, &b.stop, 2).is_err());
        assert!(Binding::new(b.project, b.stop, "dead".into(), 2, 0x2000, b.image).is_err());
        assert!(linkage("ab!cd").is_err());
    }
}
