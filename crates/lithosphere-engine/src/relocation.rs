//! Checked instruction relocation, not a whole-program equivalence assertion.
mod aarch64;
mod x86_64;
use crate::{Address, Error, Image, InstructionView, Location, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub const VERSION: &str = "lithosphere-instruction-relocation-v1";
pub const MAX_BYTES: usize = 4096;
pub const MAX_INSTRUCTIONS: usize = 256;
pub const MAX_OUTPUT: usize = 65536;
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct LocationSchema {
    space: String,
    address: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub source: Location,
    pub byte_count: usize,
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub destination: Location,
    #[serde(default)]
    pub allow_branch_widening: bool,
}
#[derive(Debug, Serialize)]
pub struct Target {
    pub role: &'static str,
    pub internal_control: bool,
    pub original: Location,
    pub expected: Location,
    pub observed: Location,
}
#[derive(Debug, Serialize)]
pub struct Mapping {
    pub source: Location,
    pub destination: Location,
    pub original_bytes: String,
    pub bytes: String,
    pub original_text: String,
    pub text: String,
    pub width_changed: bool,
    pub targets: Vec<Target>,
}
#[derive(Debug, Serialize)]
pub struct Continuation {
    pub at: Location,
    pub bytes: String,
    pub target: Location,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub architecture: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub source: Location,
    pub destination: Location,
    pub source_bytes: String,
    pub bytes: String,
    pub instructions: Vec<Mapping>,
    pub continuation: Option<Continuation>,
    pub requires_review: bool,
    pub equivalence_proof: bool,
    pub notes: Vec<&'static str>,
    pub sha256: String,
}
struct Encoded {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
    continuation: Option<usize>,
}
fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "instruction relocation cancelled"))
    } else {
        Ok(())
    }
}
fn location(request: &Request, address: u64) -> Location {
    Location {
        space: request.source.space.clone(),
        address: Address(address),
    }
}
fn internal_target(
    request: &Request,
    target: u64,
    offsets: &BTreeMap<u64, usize>,
) -> Result<Option<usize>> {
    let end = request.source.address.0 + request.byte_count as u64;
    if (request.source.address.0..end).contains(&target) {
        Ok(Some(*offsets.get(&target).ok_or_else(|| {
            Error::new(
                "relocation_mid_instruction",
                "internal branch enters the middle of a selected instruction",
            )
        })?))
    } else {
        Ok(None)
    }
}
fn target_proof(
    request: &Request,
    role: &'static str,
    control: bool,
    original: u64,
    observed: u64,
    source_offsets: &BTreeMap<u64, usize>,
    new_offsets: &[usize],
) -> Result<Target> {
    let internal = if control {
        internal_target(request, original, source_offsets)?
    } else {
        None
    };
    let expected = internal.map_or(original, |id| {
        request.destination.address.0 + new_offsets[id] as u64
    });
    if expected != observed {
        return Err(Error::new(
            "relocation_target_check",
            format!("{role} target differs: expected {expected:#x}, observed {observed:#x}"),
        ));
    }
    Ok(Target {
        role,
        internal_control: internal.is_some(),
        original: location(request, original),
        expected: location(request, expected),
        observed: location(request, observed),
    })
}
fn raw_image(architecture: &str, base: u64, bytes: Vec<u8>) -> Result<Image> {
    Image::from_bytes(
        bytes,
        Some(crate::RawConfig {
            architecture: architecture.into(),
            base: Address(base),
            virtual_size: None,
            mappings: None,
        }),
        crate::Limits::default(),
    )
}
fn decode_output(architecture: &str, base: u64, bytes: &[u8]) -> Result<Vec<InstructionView>> {
    let image = raw_image(architecture, base, bytes.to_vec())?;
    crate::decode(
        &image,
        &Location {
            space: "virtual".into(),
            address: Address(base),
        },
        bytes.len(),
        MAX_INSTRUCTIONS + 1,
    )
}
fn falls_through(instruction: &InstructionView) -> Result<bool> {
    match instruction.flow_control.as_str(){"Next"|"ConditionalBranch"=>Ok(true),"Call" if instruction.encoded_target.is_some()=>Ok(true),"Return"|"UnconditionalBranch"=>Ok(false),
        _=>Err(Error::new("relocation_effect","indirect, interrupt, exception, transactional or environment-dependent control is outside this relocation profile"))}
}
pub fn relocate(image: &Image, request: &Request, cancel: &dyn Fn() -> bool) -> Result<Report> {
    check(cancel)?;
    if request.byte_count == 0 || request.byte_count > MAX_BYTES {
        return Err(Error::new(
            "relocation_limit",
            "select1..4096 exact instruction bytes",
        ));
    }
    if request.source.space.is_empty()
        || request.source.space.len() > 256
        || request.source.space == "file"
        || request.source.space != request.destination.space
    {
        return Err(Error::new("relocation_space","source/destination require the same explicit memory address space; section placement is a checked rewrite"));
    }
    let end = request
        .source
        .address
        .0
        .checked_add(request.byte_count as u64)
        .ok_or_else(|| Error::new("relocation_range", "source span overflows"))?;
    if (request.source.address.0..end).contains(&request.destination.address.0) {
        return Err(Error::new(
            "relocation_overlap",
            "destination overlaps source instructions",
        ));
    }
    let (source_bytes, spans) = image.memory_bytes(&request.source, request.byte_count)?;
    for span in &spans {
        if span.zero_fill || span.file_offset.is_none() || span.fixup.is_some() {
            return Err(Error::new("relocation_source","selected instructions require original file-backed bytes, not zero-fill/runtime fixups"));
        }
        if !image.regions.iter().any(|r| {
            r.space == span.location.space
                && r.start.0 <= span.location.address.0
                && r.end().is_ok_and(|e| span.location.address.0 < e)
                && r.permissions.contains('x')
        }) {
            return Err(Error::new(
                "relocation_source",
                "selected source range is not executable",
            ));
        }
    }
    let instructions = crate::decode(image, &request.source, request.byte_count, MAX_INSTRUCTIONS)?;
    if instructions.is_empty()
        || instructions.iter().any(|i| !i.valid || i.length == 0)
        || instructions.iter().map(|i| i.length).sum::<usize>() != request.byte_count
    {
        return Err(Error::new(
            "relocation_span",
            "selection must end on a decoded instruction boundary within256instructions",
        ));
    }
    if instructions.iter().any(|i| i.overlaps_unapplied_relocation) {
        return Err(Error::new(
            "relocation_unresolved",
            "selected instructions overlap unapplied input relocations",
        ));
    }
    for instruction in &instructions {
        check(cancel)?;
        falls_through(instruction)?;
    }
    let source_offsets = instructions
        .iter()
        .enumerate()
        .map(|(i, v)| (v.location.address.0, i))
        .collect::<BTreeMap<_, _>>();
    for instruction in &instructions {
        if let Some(target) = &instruction.encoded_target {
            internal_target(request, target.address.0, &source_offsets)?;
        }
    }
    let continuation = falls_through(instructions.last().unwrap())?;
    let encoded = match image.info.architecture.as_str() {
        "x86_64" => x86_64::encode(request, &instructions, continuation, cancel)?,
        "aarch64" => aarch64::encode(
            request,
            &instructions,
            continuation,
            &source_offsets,
            cancel,
        )?,
        _ => {
            return Err(Error::new(
                "unsupported_architecture",
                "relocation supports x86_64/AArch64",
            ))
        }
    };
    if encoded.bytes.len() > MAX_OUTPUT || encoded.offsets.len() != instructions.len() {
        return Err(Error::new(
            "relocation_limit",
            "relocated output exceeds64KiB or instruction mapping differs",
        ));
    }
    let destination_end = request
        .destination
        .address
        .0
        .checked_add(encoded.bytes.len() as u64)
        .ok_or_else(|| Error::new("relocation_range", "destination span overflows"))?;
    if request.destination.address.0 < end && destination_end > request.source.address.0 {
        return Err(Error::new(
            "relocation_overlap",
            "expanded destination overlaps source instructions",
        ));
    }
    let decoded = decode_output(
        &image.info.architecture,
        request.destination.address.0,
        &encoded.bytes,
    )?;
    if decoded.iter().any(|i| !i.valid)
        || decoded.len() != instructions.len() + usize::from(continuation)
    {
        return Err(Error::new("relocation_decode","relocated output does not retain one checked instruction per source plus its explicit continuation"));
    }
    let mut mappings = vec![];
    for (i, old) in instructions.iter().enumerate() {
        check(cancel)?;
        let new = &decoded[i];
        if image.info.architecture == "aarch64" {
            aarch64::check_operands(old, new)?;
        }
        if new.location.address.0 != request.destination.address.0 + encoded.offsets[i] as u64
            || new.flow_control != old.flow_control
        {
            return Err(Error::new(
                "relocation_mapping",
                "relocated instruction boundaries/control kinds differ",
            ));
        }
        let mut targets = vec![];
        if let Some(target) = &old.encoded_target {
            let observed = new
                .encoded_target
                .as_ref()
                .ok_or_else(|| {
                    Error::new(
                        "relocation_target_check",
                        "new direct control target missing",
                    )
                })?
                .address
                .0;
            targets.push(target_proof(
                request,
                "control",
                true,
                target.address.0,
                observed,
                &source_offsets,
                &encoded.offsets,
            )?);
        }
        if image.info.architecture == "x86_64" {
            if old.native().mnemonic() != new.native().mnemonic() {
                return Err(Error::new(
                    "relocation_effect",
                    "instruction mnemonic changed during relocation",
                ));
            }
            if old.native().is_ip_rel_memory_operand() {
                if !new.native().is_ip_rel_memory_operand()
                    || old.native().memory_base() != new.native().memory_base()
                {
                    return Err(Error::new(
                        "relocation_address_width",
                        "PC-relative memory address width changed; choose a closer destination",
                    ));
                }
                targets.push(target_proof(
                    request,
                    "pc_relative_data",
                    false,
                    old.native().ip_rel_memory_address(),
                    new.native().ip_rel_memory_address(),
                    &source_offsets,
                    &encoded.offsets,
                )?);
            }
        } else if let Some((role, original)) = aarch64::pc_data(old)? {
            let (_, observed) = aarch64::pc_data(new)?.ok_or_else(|| {
                Error::new(
                    "relocation_target_check",
                    "new PC-relative data target missing",
                )
            })?;
            targets.push(target_proof(
                request,
                role,
                false,
                original,
                observed,
                &source_offsets,
                &encoded.offsets,
            )?);
        }
        mappings.push(Mapping {
            source: old.location.clone(),
            destination: location(request, new.location.address.0),
            original_bytes: old.bytes.clone(),
            bytes: new.bytes.clone(),
            original_text: old.text.clone(),
            text: new.text.clone(),
            width_changed: old.length != new.length,
            targets,
        });
    }
    let continuation = if let Some(offset) = encoded.continuation {
        let tail = decoded.last().unwrap();
        if tail.location.address.0 != request.destination.address.0 + offset as u64
            || tail.flow_control != "UnconditionalBranch"
            || tail.encoded_target.as_ref().map(|t| t.address.0) != Some(end)
        {
            return Err(Error::new(
                "relocation_continuation",
                "continuation does not return exactly to the original next instruction",
            ));
        }
        Some(Continuation {
            at: location(request, tail.location.address.0),
            bytes: tail.bytes.clone(),
            target: location(request, end),
        })
    } else {
        None
    };
    let mut report=Report{version:VERSION,architecture:image.info.architecture.clone(),artifact_sha256:image.info.artifact_sha256.clone(),mapping_sha256:crate::recognition::hash(&image.regions)?,source:request.source.clone(),destination:request.destination.clone(),source_bytes:crate::hex(&source_bytes),bytes:crate::hex(&encoded.bytes),instructions:mappings,continuation,requires_review:true,equivalence_proof:false,notes:vec!["Direct internal control targets follow relocated instruction boundaries; PC-relative data/address targets retain their original absolute addresses.","Source bytes are not changed by relocation generation. Inbound references, runtime return addresses, load-base changes and whole-program effects require separate review."],sha256:String::new()};
    report.notes.push("The caller declares the selection start; decoding checks its exact end and direct internal targets, not all possible inbound references or globally unique instruction boundaries.");
    report.sha256 = crate::recognition::hash(&report)?;
    check(cancel)?;
    Ok(report)
}
