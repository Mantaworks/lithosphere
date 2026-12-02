//! Declared boundaries and separately validated reached-call candidates.
//! Successful decoding alone is neither kind of boundary evidence.
use crate::{ir::Expr, Address, Error, Location, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Authority {
    ImageSymbol {
        artifact_sha256: String,
        symbol_record: usize,
    },
    LinkedImport {
        artifact_sha256: String,
        import_record: usize,
    },
    ExplicitEntry,
    EncodedCallCandidate {
        artifact_sha256: String,
        mapping_sha256: String,
        source: Location,
        instruction_hex: String,
    },
    ExternalSummary {
        sha256: String,
    },
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Boundary {
    pub entry: Location,
    pub authority: Authority,
}
#[derive(Clone, Debug, Serialize)]
pub struct Proof {
    pub source: Location,
    pub original: Expr,
    pub targets: Vec<Boundary>,
    pub method: &'static str,
}
/// Inter-unit transfers can be explicit jumps or continuations reached after a
/// call returns. The continuation needs no second call/return transition.
pub(crate) fn target_expression(control: &crate::ir::Control) -> Option<Expr> {
    match control {
        crate::ir::Control::Jump { target } => Some(target.clone()),
        crate::ir::Control::Call { return_to, .. } => Some(Expr::constant(64, return_to.0)),
        _ => None,
    }
}
pub struct Boundaries {
    space: String,
    entries: Arc<BTreeMap<Address, Boundary>>,
    declared_root: Option<Boundary>,
    candidates: Option<Arc<CandidateCache>>,
    validated_image: Option<usize>,
}
struct CandidateCache {
    mapping_sha256: String,
    symbols_sha256: String,
    entries: BTreeMap<Address, Boundary>,
}
fn symbol_identity(image: &crate::Image) -> Result<String> {
    let metadata = serde_json::to_vec(&image.symbols)
        .map_err(|e| Error::new("boundary_identity", e.to_string()))?;
    if metadata.len() > 32 * 1024 * 1024 {
        return Err(Error::new(
            "analysis_limit",
            "candidate symbol identity exceeds32MiB",
        ));
    }
    Ok(format!("{:x}", Sha256::digest(&metadata)))
}
fn candidates(
    image: &crate::Image,
    report: &crate::discovery::Report,
    space: &str,
) -> Result<CandidateCache> {
    let entries = report
        .heads
        .iter()
        .filter(|h| h.entry_decoded && h.location.space == space)
        .filter_map(|head| {
            let (source, instruction_hex) =
                head.origins.iter().find_map(|origin| match origin {
                    crate::discovery::Origin::DirectCall {
                        source,
                        instruction_hex,
                    } => Some((source, instruction_hex)),
                    _ => None,
                })?;
            Some((
                head.location.address,
                Boundary {
                    entry: head.location.clone(),
                    authority: Authority::EncodedCallCandidate {
                        artifact_sha256: image.info.artifact_sha256.clone(),
                        mapping_sha256: report.mapping_sha256.clone(),
                        source: source.clone(),
                        instruction_hex: instruction_hex.clone(),
                    },
                },
            ))
        })
        .collect();
    Ok(CandidateCache {
        mapping_sha256: report.mapping_sha256.clone(),
        symbols_sha256: symbol_identity(image)?,
        entries,
    })
}
impl Boundaries {
    pub fn from_image(
        image: &crate::Image,
        space: &str,
        extra: impl IntoIterator<Item = Boundary>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let extra: Vec<_> = extra.into_iter().take(200_001).collect();
        let declared = image
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| {
                !symbol.undefined
                    && symbol.kind == "function"
                    && symbol.location.as_ref().is_some_and(|at| at.space == space)
            })
            .map(|(symbol_record, symbol)| Boundary {
                entry: symbol.location.clone().unwrap(),
                authority: Authority::ImageSymbol {
                    artifact_sha256: image.info.artifact_sha256.clone(),
                    symbol_record,
                },
            });
        let mut imports = Vec::new();
        if image.info.format == "macho" && image.info.architecture == "aarch64" {
            let entries = image
                .sections
                .iter()
                .filter(|s| s.name == "__stubs" && s.location.space == space)
                .flat_map(|s| {
                    (0..s.file_size / 12).filter_map(|i| s.location.address.0.checked_add(i * 12))
                })
                .take(4096);
            for address in entries {
                if cancel() {
                    return Err(Error::new(
                        "cancelled",
                        "import boundary indexing cancelled",
                    ));
                }
                let entry = Location {
                    space: space.to_owned(),
                    address: Address(address),
                };
                if let Some((import_record, _)) =
                    crate::image_linkage::linked_arm64_import(image, &entry)
                {
                    imports.push(Boundary {
                        entry,
                        authority: Authority::LinkedImport {
                            artifact_sha256: image.info.artifact_sha256.clone(),
                            import_record,
                        },
                    });
                }
            }
        }
        let mut boundaries = Self::new(
            space,
            declared.chain(extra.iter().cloned()).chain(imports),
            cancel,
        )?;
        if image.info.architecture == "x86_64" && image.info.endianness == "little" {
            let explicit: Vec<_> = extra
                .iter()
                .filter(|b| matches!(b.authority, Authority::ExplicitEntry))
                .map(|b| (b.entry.space.clone(), b.entry.address))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|(space, address)| Location { space, address })
                .collect();
            let report = crate::discovery::discover(image, &explicit, cancel)?;
            let cache = candidates(image, &report, space)?;
            let entries = Arc::make_mut(&mut boundaries.entries);
            for (&at, candidate) in &cache.entries {
                if !entries.contains_key(&at) && entries.len() >= 200_000 {
                    return Err(Error::new(
                        "analysis_limit",
                        "function/candidate boundary index exceeds200000 entries",
                    ));
                }
                entries.entry(at).or_insert_with(|| candidate.clone());
            }
            boundaries.candidates = Some(Arc::new(cache));
        }
        Ok(boundaries)
    }
    pub fn new(
        space: &str,
        entries: impl IntoIterator<Item = Boundary>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self> {
        if cancel() {
            return Err(Error::new(
                "cancelled",
                "function boundary indexing cancelled",
            ));
        }
        if space.is_empty() || space.len() > 256 {
            return Err(Error::new(
                "program_space",
                "boundary space requires1..256 bytes",
            ));
        }
        let mut indexed = BTreeMap::new();
        for (n, entry) in entries.into_iter().enumerate() {
            if cancel() {
                return Err(Error::new(
                    "cancelled",
                    "function boundary indexing cancelled",
                ));
            }
            if n >= 200_000 {
                return Err(Error::new(
                    "analysis_limit",
                    "at most200,000 declared boundaries",
                ));
            }
            if entry.entry.space != space {
                return Err(Error::new(
                    "program_space",
                    "function boundary belongs to another address space",
                ));
            }
            match &entry.authority {
                Authority::EncodedCallCandidate {
                    mapping_sha256,
                    source,
                    instruction_hex,
                    ..
                } if mapping_sha256.len() != 64
                    || !mapping_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    || source.space != space
                    || instruction_hex.is_empty()
                    || instruction_hex.len() > 30
                    || instruction_hex.len() % 2 != 0
                    || !instruction_hex.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    return Err(Error::new("boundary_identity","candidate requires a bounded SHA256 profile and same-space instruction-byte witness"));
                }
                Authority::ImageSymbol {
                    artifact_sha256, ..
                }
                | Authority::LinkedImport {
                    artifact_sha256, ..
                }
                | Authority::EncodedCallCandidate {
                    artifact_sha256, ..
                }
                | Authority::ExternalSummary {
                    sha256: artifact_sha256,
                } if artifact_sha256.len() != 64
                    || !artifact_sha256.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    return Err(Error::new(
                        "boundary_identity",
                        "boundary authority requires a SHA256 identity",
                    ))
                }
                _ => (),
            }
            // Defined aliases may share an entry. Its first symbol index identifies
            // an immutable source record, rather than a guessed decode boundary.
            indexed.entry(entry.entry.address).or_insert(entry);
        }
        Ok(Self {
            space: space.into(),
            entries: Arc::new(indexed),
            declared_root: None,
            candidates: None,
            validated_image: None,
        })
    }
    pub fn get(&self, at: &Location) -> Option<&Boundary> {
        if at.space != self.space {
            return None;
        }
        self.entries
            .get(&at.address)
            .or_else(|| self.declared_root.as_ref().filter(|root| root.entry == *at))
    }
    pub(crate) fn with_root(&self, entry: Location) -> Result<Self> {
        if entry.space != self.space {
            return Err(Error::new(
                "program_space",
                "root and declared boundaries use different spaces",
            ));
        }
        Ok(Self {
            space: self.space.clone(),
            entries: Arc::clone(&self.entries),
            declared_root: Some(Boundary {
                entry,
                authority: Authority::ExplicitEntry,
            }),
            candidates: self.candidates.clone(),
            validated_image: None,
        })
    }
    /// The prepared copy stays private to recovery. It binds once to the current
    /// immutable image, so program units share checked candidate evidence.
    pub(crate) fn prepare(
        &self,
        image: Option<&crate::Image>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self> {
        if cancel() {
            return Err(Error::new("cancelled", "boundary validation cancelled"));
        }
        let has_candidates = self
            .entries
            .values()
            .any(|b| matches!(b.authority, Authority::EncodedCallCandidate { .. }));
        if has_candidates {
            let image = image.ok_or_else(|| {
                Error::new(
                    "boundary_identity",
                    "encoded-call candidates require their immutable image",
                )
            })?;
            let identity = crate::discovery::image_identity(image, cancel)?;
            let fresh;
            let cache = if let Some(cache) = &self.candidates {
                if cache.mapping_sha256 != identity
                    || cache.symbols_sha256 != symbol_identity(image)?
                {
                    return Err(Error::new(
                        "boundary_identity",
                        "candidate image mapping or symbol metadata identity is stale",
                    ));
                }
                cache.as_ref()
            } else {
                // Untrusted metadata cannot turn CALL-shaped padding into a
                // reached witness. Regenerate the canonical candidate index.
                let mut explicit: Vec<_> = self
                    .entries
                    .values()
                    .filter(|b| matches!(b.authority, Authority::ExplicitEntry))
                    .map(|b| b.entry.clone())
                    .collect();
                if let Some(root) = &self.declared_root {
                    if !explicit.contains(&root.entry) {
                        explicit.push(root.entry.clone());
                    }
                }
                let report = crate::discovery::discover(image, &explicit, cancel)?;
                fresh = candidates(image, &report, &self.space)?;
                &fresh
            };
            for boundary in self.entries.values() {
                if cancel() {
                    return Err(Error::new("cancelled", "boundary validation cancelled"));
                }
                if let Authority::EncodedCallCandidate {
                    artifact_sha256,
                    mapping_sha256,
                    ..
                } = &boundary.authority
                {
                    if *artifact_sha256 != image.info.artifact_sha256
                        || *mapping_sha256 != identity
                        || cache.entries.get(&boundary.entry.address) != Some(boundary)
                    {
                        return Err(Error::new(
                            "boundary_identity",
                            "boundary differs from the canonical reached encoded-call witness",
                        ));
                    }
                }
            }
        }
        Ok(Self {
            space: self.space.clone(),
            entries: Arc::clone(&self.entries),
            declared_root: self.declared_root.clone(),
            candidates: self.candidates.clone(),
            // Identity only, never dereferenced. This private copy lives while
            // recovery holds an immutable borrow of this exact Image.
            validated_image: image.map(|image| image as *const crate::Image as usize),
        })
    }
    pub(crate) fn verified(
        &self,
        at: &Location,
        image: Option<&crate::Image>,
    ) -> Result<Option<&Boundary>> {
        let Some(boundary) = self.get(at) else {
            return Ok(None);
        };
        if matches!(boundary.authority, Authority::EncodedCallCandidate { .. })
            && (self.validated_image.is_none()
                || self.validated_image != image.map(|i| i as *const crate::Image as usize))
        {
            return Err(Error::new(
                "boundary_identity",
                "encoded-call witness lacks a prepared image context",
            ));
        }
        if let Authority::ImageSymbol {
            artifact_sha256,
            symbol_record,
        } = &boundary.authority
        {
            let Some(image) = image else {
                return Err(Error::new(
                    "boundary_identity",
                    "symbol boundary requires its immutable image context",
                ));
            };
            if image.info.artifact_sha256 != *artifact_sha256
                || !image.symbols.get(*symbol_record).is_some_and(|symbol| {
                    !symbol.undefined
                        && symbol.kind == "function"
                        && symbol.location.as_ref() == Some(at)
                })
            {
                return Err(Error::new(
                    "boundary_identity",
                    "symbol boundary differs from the image symbol record",
                ));
            }
        }
        if let Authority::LinkedImport {
            artifact_sha256,
            import_record,
        } = &boundary.authority
        {
            let valid = image.is_some_and(|image| {
                image.info.artifact_sha256 == *artifact_sha256
                    && crate::image_linkage::linked_arm64_import(image, at)
                        .is_some_and(|(record, _)| record == *import_record)
            });
            if !valid {
                return Err(Error::new(
                    "boundary_identity",
                    "linked import boundary differs from its image binding",
                ));
            }
        }
        Ok(Some(boundary))
    }
}
