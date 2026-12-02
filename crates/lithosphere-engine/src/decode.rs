use crate::image::*;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, OpKind};
use serde::Serialize;
pub(crate) mod aarch64;

#[derive(Debug, Clone, Serialize)]
pub struct InstructionView {
    #[serde(skip_serializing_if = "crate::architecture::Architecture::is_x86")]
    pub architecture: crate::architecture::Architecture,
    pub location: Location,
    pub image_relative: Option<Address>,
    pub file_offset: Option<Address>,
    pub bytes: String,
    pub length: usize,
    pub valid: bool,
    pub text: String,
    pub flow_control: String,
    pub encoded_target: Option<Location>,
    pub overlaps_unapplied_relocation: bool,
    #[serde(skip)]
    pub(crate) native: Instruction,
    #[serde(skip)]
    pub(crate) arm: Option<yaxpeax_arm::armv8::a64::Instruction>,
}
impl InstructionView {
    pub fn native(&self) -> &Instruction {
        &self.native
    }
}

pub fn decode(
    image: &Image,
    location: &Location,
    byte_count: usize,
    instruction_limit: usize,
) -> Result<Vec<InstructionView>> {
    if !matches!(image.info.architecture.as_str(), "x86_64" | "aarch64")
        || image.info.endianness != "little"
    {
        return Err(Error::new(
            "unsupported_decoder",
            "instruction decoding supports little-endian x86-64 or AArch64",
        ));
    }
    if image.info.architecture == "aarch64" && location.address.0 & 3 != 0 {
        return Err(Error::new(
            "instruction_alignment",
            "AArch64 instruction address must be four-byte aligned",
        ));
    }
    if instruction_limit == 0 || instruction_limit > 4096 {
        return Err(Error::new(
            "instruction_limit",
            "instruction count must be between 1 and 4096",
        ));
    }
    image.validate_read_length(byte_count)?;
    let region = image
        .regions
        .iter()
        .find(|r| {
            r.space == location.space
                && r.start.0 <= location.address.0
                && r.end().is_ok_and(|end| location.address.0 < end)
        })
        .ok_or_else(|| Error::new("unmapped_address", "instruction start is not mapped"))?;
    let byte_count = (region.end()? - location.address.0).min(byte_count as u64) as usize;
    let (bytes, spans) = image.memory_bytes(location, byte_count)?;
    Ok(decode_bytes(
        image,
        location,
        &bytes,
        &spans,
        instruction_limit,
        true,
    ))
}

/// Internal decoder for bytes already read from this image. Disabling relocation
/// inspection requires an independent checked relocation-interval lookup over
/// every consumed instruction byte before its effects are used.
pub(crate) fn decode_bytes(
    image: &Image,
    location: &Location,
    bytes: &[u8],
    spans: &[ReadSpan],
    instruction_limit: usize,
    inspect_relocations: bool,
) -> Vec<InstructionView> {
    if image.info.architecture == "aarch64" {
        return aarch64::decode(
            image,
            location,
            bytes,
            spans,
            instruction_limit,
            inspect_relocations,
        );
    }
    let mut decoder = Decoder::with_ip(64, bytes, location.address.0, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut output = vec![];
    while decoder.can_decode() && output.len() < instruction_limit {
        let before = decoder.position();
        let instruction = decoder.decode();
        let count = decoder.position() - before;
        let address = location.address.0 + before as u64;
        let at = Location {
            space: location.space.clone(),
            address: Address(address),
        };
        let file_offset = spans
            .iter()
            .find(|span| {
                span.location.address.0 <= address
                    && address < span.location.address.0 + span.length as u64
            })
            .and_then(|span| {
                span.file_offset
                    .map(|off| Address(off.0 + address - span.location.address.0))
            });
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        let target = (0..instruction.op_count())
            .any(|i| {
                matches!(
                    instruction.op_kind(i),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
            })
            .then(|| Location {
                space: location.space.clone(),
                address: Address(instruction.near_branch_target()),
            });
        output.push(InstructionView {
            architecture: crate::architecture::Architecture::X86_64,
            image_relative: image.image_relative(&at),
            location: at,
            file_offset,
            bytes: hex(&bytes[before..before + count]),
            length: count,
            valid: !instruction.is_invalid(),
            text,
            flow_control: format!("{:?}", instruction.flow_control()),
            encoded_target: target,
            overlaps_unapplied_relocation: inspect_relocations
                && image.relocations.iter().any(|r| {
                    !r.is_applied()
                        && r.location.space == location.space
                        && (r.location.address.0 as u128) < address as u128 + count as u128
                        && (if r.bits == 0 {
                            1u128 << 64
                        } else {
                            r.location.address.0 as u128 + u128::from(r.bits).div_ceil(8)
                        }) > address as u128
                }),
            native: instruction,
            arm: None,
        });
    }
    output
}
