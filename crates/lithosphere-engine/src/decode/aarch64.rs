//! Native Rust decoder adapter. Decoding is separate from supported machine effects.
use super::*;
use iced_x86::FlowControl;
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};

pub(crate) fn flow_control(opcode: Opcode) -> FlowControl {
    match opcode {
        Opcode::B => FlowControl::UnconditionalBranch,
        Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => {
            FlowControl::IndirectBranch
        }
        Opcode::BL => FlowControl::Call,
        Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => {
            FlowControl::IndirectCall
        }
        Opcode::Bcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ => {
            FlowControl::ConditionalBranch
        }
        Opcode::RET | Opcode::RETAA | Opcode::RETAB => FlowControl::Return,
        Opcode::BRK | Opcode::HLT | Opcode::SVC | Opcode::HVC | Opcode::SMC | Opcode::UDF => {
            FlowControl::Exception
        }
        _ => FlowControl::Next,
    }
}

pub(crate) fn encoded_target(
    instruction: &yaxpeax_arm::armv8::a64::Instruction,
    flow: FlowControl,
    at: &Location,
) -> Option<Location> {
    if !matches!(
        flow,
        FlowControl::UnconditionalBranch | FlowControl::Call | FlowControl::ConditionalBranch
    ) {
        return None;
    }
    instruction
        .operands
        .iter()
        .find_map(|operand| match operand {
            Operand::PCOffset(offset) => Some(Location {
                space: at.space.clone(),
                address: Address(at.address.0.wrapping_add(*offset as u64)),
            }),
            _ => None,
        })
}

pub(super) fn decode(
    image: &Image,
    location: &Location,
    bytes: &[u8],
    spans: &[ReadSpan],
    limit: usize,
    relocations: bool,
) -> Vec<InstructionView> {
    let decoder = InstDecoder::default();
    let mut output = vec![];
    for (index, chunk) in bytes.chunks(4).take(limit).enumerate() {
        let address = location.address.0 + index as u64 * 4;
        let at = Location {
            space: location.space.clone(),
            address: Address(address),
        };
        let decoded = decoder.decode(&mut U8Reader::new(chunk));
        let (arm, text, flow, target) = match decoded {
            Ok(instruction) => {
                let flow = flow_control(instruction.opcode);
                let target = encoded_target(&instruction, flow, &at);
                (Some(instruction), instruction.to_string(), flow, target)
            }
            Err(error) => (
                None,
                format!(".invalid {} ({error})", hex(chunk)),
                FlowControl::Exception,
                None,
            ),
        };
        let file_offset = spans
            .iter()
            .find(|s| {
                s.location.address.0 <= address && address < s.location.address.0 + s.length as u64
            })
            .and_then(|s| {
                s.file_offset
                    .map(|off| Address(off.0 + address - s.location.address.0))
            });
        output.push(InstructionView {
            architecture: crate::architecture::Architecture::Aarch64,
            image_relative: image.image_relative(&at),
            location: at,
            file_offset,
            bytes: hex(chunk),
            length: chunk.len(),
            valid: arm.is_some(),
            text,
            flow_control: format!("{flow:?}"),
            encoded_target: target,
            overlaps_unapplied_relocation: relocations
                && image.relocations.iter().any(|r| {
                    !r.is_applied()
                        && r.location.space == location.space
                        && (r.location.address.0 as u128) < address as u128 + chunk.len() as u128
                        && (if r.bits == 0 {
                            1u128 << 64
                        } else {
                            r.location.address.0 as u128 + u128::from(r.bits).div_ceil(8)
                        }) > address as u128
                }),
            native: Instruction::default(),
            arm,
        });
    }
    output
}
