//! Immutable-image assumptions and bounded byte evidence, separate from value propagation.
use super::*;
use crate::{image::ReadSpan, Image};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize)]
pub struct ReadEvidence {
    pub location: Location,
    pub width: u8,
    pub hex: String,
    pub spans: Vec<ReadSpan>,
    pub sources: Vec<Location>,
    pub sources_truncated: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ReadRejection {
    pub location: Location,
    pub width: u8,
    pub reason: &'static str,
    pub sources: Vec<Location>,
    pub sources_truncated: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ImageEvidence {
    pub artifact_sha256: String,
    /// Includes mapping extents, permissions, relocation records and image profile.
    pub mapping_sha256: String,
    pub reads: Vec<ReadEvidence>,
    pub rejected_reads: Vec<ReadRejection>,
    pub assumptions: Vec<&'static str>,
}
struct Record {
    value: Option<u64>,
    evidence: std::result::Result<ReadEvidence, ReadRejection>,
}
pub(super) struct ImageMemory<'a> {
    image: &'a Image,
    regions: BTreeMap<u64, &'a crate::image::Region>,
    relocations: BTreeMap<u64, u128>,
    records: BTreeMap<(u64, u8), Record>,
    mapping_sha256: Option<String>,
}
impl<'a> ImageMemory<'a> {
    pub(super) fn code(
        &self,
        address: u64,
    ) -> std::result::Result<crate::InstructionView, &'static str> {
        if !self.is_x86() && address & 3 != 0 {
            return Err("instruction_alignment");
        }
        let region = self
            .regions
            .range(..=address)
            .next_back()
            .map(|(_, r)| *r)
            .ok_or("unmapped_address")?;
        if region.permissions.contains('w') {
            return Err("mutable_code_mapping");
        }
        let file_end = region
            .start
            .0
            .checked_add(region.file_size.min(region.size))
            .ok_or("range_overflow")?;
        if address >= file_end {
            return Err("unbacked_code");
        }
        let size = (file_end - address).min(15) as usize;
        let at = Location {
            space: "virtual".into(),
            address: Address(address),
        };
        let (bytes, spans) = self.image.memory_bytes(&at, size).map_err(|e| e.code)?;
        let view = crate::decode::decode_bytes(self.image, &at, &bytes, &spans, 1, false)
            .into_iter()
            .next()
            .ok_or("invalid_code")?;
        self.allowed(address, view.length, true)?;
        if !view.valid || view.file_offset.is_none() {
            return Err("invalid_code");
        }
        Ok(view)
    }
    pub(super) fn is_x86(&self) -> bool {
        self.image.info.architecture == "x86_64"
    }
    pub(super) fn identity(&self) -> (&str, &str) {
        (
            &self.image.info.artifact_sha256,
            self.mapping_sha256
                .as_deref()
                .expect("image evidence requires a mapping identity"),
        )
    }

    pub(super) fn new(image: &'a Image, work: &mut Work<'_>) -> Result<Self> {
        let mut memory = Self::for_code_validation(image, work)?;
        let metadata = if image.imports.iter().any(|i| i.slot.is_some()) {
            serde_json::to_vec(&(
                &image.info,
                &image.regions,
                &image.relocations,
                &image.imports,
            ))
        } else {
            serde_json::to_vec(&(&image.info, &image.regions, &image.relocations))
        }
        .map_err(|e| Error::new("image_identity", e.to_string()))?;
        if metadata.len() > 32 * 1024 * 1024 {
            return Err(Error::new(
                "analysis_limit",
                "control image identity exceeds32MiB",
            ));
        }
        let mut hash = Sha256::new();
        for chunk in metadata.chunks(65536) {
            work.step()?;
            hash.update(chunk);
        }
        memory.mapping_sha256 = Some(format!("{:x}", hash.finalize()));
        Ok(memory)
    }

    fn for_code_validation(image: &'a Image, work: &mut Work<'_>) -> Result<Self> {
        if !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
            || image.info.endianness != "little"
        {
            return Err(Error::new(
                "unsupported_control_image",
                "image target recovery requires supported little-endian x86-64 or AArch64",
            ));
        }
        if image.regions.len() > 200_000
            || image.relocations.len() > 200_000
            || image.imports.len() > 200_000
        {
            return Err(Error::new(
                "analysis_limit",
                "control image metadata exceeds200,000 entries",
            ));
        }
        let mut regions = BTreeMap::new();
        for region in &image.regions {
            work.step()?;
            if region.space == "virtual" && region.size != 0 {
                region.end()?;
                if regions.insert(region.start.0, region).is_some() {
                    return Err(Error::new(
                        "overlapping_mappings",
                        "ambiguous control image mappings",
                    ));
                }
            }
        }
        let mut end = 0;
        for region in regions.values() {
            if region.start.0 < end {
                return Err(Error::new(
                    "overlapping_mappings",
                    "ambiguous control image mappings",
                ));
            }
            end = region.end()?;
        }
        let mut ranges = vec![];
        for relocation in &image.relocations {
            work.step()?;
            if relocation.location.space == "virtual" && !relocation.is_applied() {
                let start = relocation.location.address.0;
                // Unknown encoding width cannot justify a finite unaffected suffix.
                let end = if relocation.bits == 0 {
                    1u128 << 64
                } else {
                    start as u128 + u128::from(relocation.bits).div_ceil(8)
                };
                ranges.push((start, end));
            }
        }
        // On-disk IAT words are lookup records, not the loaded library's actual
        // runtime address, even when their section becomes readonly after binding.
        for import in &image.imports {
            work.step()?;
            if let Some(slot) = &import.slot {
                if slot.space == "virtual" {
                    ranges.push((
                        slot.address.0,
                        slot.address.0 as u128 + u128::from(image.info.bits).div_ceil(8),
                    ));
                }
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u128)> = vec![];
        for (start, end) in ranges {
            work.step()?;
            if let Some(last) = merged.last_mut().filter(|last| start as u128 <= last.1) {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        Ok(Self {
            image,
            regions,
            relocations: merged.into_iter().collect(),
            records: BTreeMap::new(),
            mapping_sha256: None,
        })
    }
    fn allowed(
        &self,
        address: u64,
        bytes: usize,
        executable: bool,
    ) -> std::result::Result<(), &'static str> {
        if self.image.info.relocatable && !self.image.info.relocations_applied {
            return Err("unapplied_relocatable_image");
        }
        let end = address.checked_add(bytes as u64).ok_or("range_overflow")?;
        // Inspection/reconstruction preserves full-width code identity. Only data
        // loads depend on the current interpreter's 48-bit private-memory model.
        if bytes == 0 || (!executable && !(address..end).all(interpreter::canonical)) {
            return Err("noncanonical_memory_address");
        }
        if self
            .relocations
            .range(..end)
            .next_back()
            .is_some_and(|(_, &rel_end)| rel_end > address as u128)
        {
            return Err("relocation_dependent_bytes");
        }
        for cursor in address..end {
            let region = self
                .regions
                .range(..=cursor)
                .next_back()
                .map(|(_, r)| *r)
                .ok_or("unmapped_address")?;
            if region.end().map_err(|_| "range_overflow")? <= cursor {
                return Err("unmapped_address");
            }
            if executable {
                if !region.permissions.contains('x') {
                    return Err("nonexecutable_code");
                }
            } else if !region.permissions.contains('r') || region.permissions.contains('w') {
                return Err("mutable_or_unreadable_mapping");
            }
        }
        Ok(())
    }
    pub(super) fn read(
        &mut self,
        address: u64,
        width: u8,
        source: &Location,
    ) -> Result<Option<u64>> {
        let key = (address, width);
        if !self.records.contains_key(&key) {
            if self.records.len() >= 4096 {
                return Err(Error::new(
                    "analysis_limit",
                    "control image exceeds4096 distinct reads",
                ));
            }
            let location = Location {
                space: "virtual".into(),
                address: Address(address),
            };
            let read = self
                .allowed(address, width as usize / 8, false)
                .and_then(|()| {
                    self.image
                        .memory_bytes(&location, width as usize / 8)
                        .map_err(|e| e.code)
                });
            let record = match read {
                Ok((bytes, spans)) => {
                    let value = bytes
                        .iter()
                        .enumerate()
                        .fold(0u64, |acc, (n, &byte)| acc | (u64::from(byte) << (n * 8)));
                    Record {
                        value: Some(value),
                        evidence: Ok(ReadEvidence {
                            location,
                            width,
                            hex: crate::image::hex(&bytes),
                            spans,
                            sources: vec![],
                            sources_truncated: false,
                        }),
                    }
                }
                Err(reason) => Record {
                    value: None,
                    evidence: Err(ReadRejection {
                        location,
                        width,
                        reason,
                        sources: vec![],
                        sources_truncated: false,
                    }),
                },
            };
            self.records.insert(key, record);
        }
        let record = self.records.get_mut(&key).unwrap();
        let (sources, truncated) = match &mut record.evidence {
            Ok(read) => (&mut read.sources, &mut read.sources_truncated),
            Err(read) => (&mut read.sources, &mut read.sources_truncated),
        };
        if !sources.contains(source) {
            if sources.len() < 64 {
                sources.push(source.clone());
            } else {
                *truncated = true;
            }
        }
        Ok(record.value)
    }
    pub(super) fn finish(self) -> ImageEvidence {
        let mut reads = vec![];
        let mut rejected_reads = vec![];
        for record in self.records.into_values() {
            match record.evidence {
                Ok(read) => reads.push(read),
                Err(read) => rejected_reads.push(read),
            }
        }
        ImageEvidence { artifact_sha256: self.image.info.artifact_sha256.clone(), mapping_sha256: self.mapping_sha256.expect("image evidence requires a mapping identity"), reads, rejected_reads, assumptions: vec![
            "only canonical virtual readonly readable mappings supply table values; runtime must preserve those bytes",
            "relocation-dependent and unapplied relocatable-image bytes are not static values",
            "original loads and their faults remain in SSA and generated C; dispatch checks the actual runtime target",
            "finite sets overapproximate normal results; an unreadable candidate makes the entire loaded value unknown",
        ] }
    }
}

/// Reject code/data confusion and stale decoded bytes using the same immutable image.
pub(crate) fn validate_code(
    image: &Image,
    instructions: &[LiftedInstruction],
    graph: &crate::cfg::Graph,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    let mut work = Work::new(cancel, None);
    // This pass checks reached bytes. Only computed-target proofs publish a
    // mapping identity and need to serialize and hash the image metadata.
    let memory = ImageMemory::for_code_validation(image, &mut work)?;
    for n in graph
        .blocks
        .iter()
        .flat_map(|b| b.instructions.iter().copied())
    {
        work.step()?;
        let instruction = &instructions[n];
        if instruction.location.space != "virtual" {
            return Err(Error::new(
                "unsupported_control_image",
                "image reconstruction requires virtual code addresses",
            ));
        }
        memory
            .allowed(
                instruction.location.address.0,
                instruction.bytes.len() / 2,
                true,
            )
            .map_err(|code| {
                Error::new(
                    code,
                    "reached instruction is not executable resolved image code",
                )
            })?;
        let read = image.read_memory(&instruction.location, instruction.bytes.len() / 2)?;
        if read.hex != instruction.bytes {
            return Err(Error::new(
                "stale_code_bytes",
                "reached lifted instruction differs from image bytes",
            ));
        }
    }
    Ok(())
}
