use super::*;
use iced_x86::{BlockEncoder, BlockEncoderOptions, Code, Encoder, Instruction, InstructionBlock};
fn failure(error: impl std::fmt::Display) -> Error {
    Error::new("relocation_encoding", error.to_string())
}
pub(super) fn encode(
    request: &Request,
    instructions: &[InstructionView],
    continuation: bool,
    cancel: &dyn Fn() -> bool,
) -> Result<Encoded> {
    let mut input = vec![];
    for old in instructions {
        check(cancel)?;
        let mut instruction = if old.encoded_target.is_some()
            || old.native().is_ip_rel_memory_operand()
        {
            *old.native()
        } else {
            Instruction::with_declare_byte(&crate::patch::bytes(&old.bytes)?).map_err(failure)?
        };
        instruction.set_ip(old.location.address.0);
        input.push(instruction);
    }
    if continuation {
        // Keep the synthetic IP distinct from all original labels/references, so
        // a branch to original source_end remains an external control transfer.
        let mut sentinel = u64::MAX - 256;
        while instructions.iter().any(|i| {
            i.location.address.0 == sentinel
                || i.encoded_target
                    .as_ref()
                    .is_some_and(|t| t.address.0 == sentinel)
                || i.native().is_ip_rel_memory_operand()
                    && i.native().ip_rel_memory_address() == sentinel
        }) {
            sentinel -= 1;
        }
        let mut tail = Instruction::with_branch(
            Code::Jmp_rel32_64,
            request.source.address.0 + request.byte_count as u64,
        )
        .map_err(failure)?;
        tail.set_ip(sentinel);
        input.push(tail);
    }
    let mut options = BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS
        | BlockEncoderOptions::RETURN_RELOC_INFOS;
    if !request.allow_branch_widening {
        options |= BlockEncoderOptions::DONT_FIX_BRANCHES;
    }
    let mut result = BlockEncoder::encode(
        64,
        InstructionBlock::new(&input, request.destination.address.0),
        options,
    )
    .map_err(failure)?;
    check(cancel)?;
    if !result.reloc_infos.is_empty() {
        return Err(Error::new("relocation_runtime_fixup","encoding needs new absolute pointer/runtime relocation data; choose a closer destination or a checked format rewrite"));
    }
    if result.new_instruction_offsets.len() != input.len()
        || result.new_instruction_offsets.contains(&u32::MAX)
    {
        return Err(Error::new("relocation_synthetic","encoding needs an unsupported multi-instruction expansion; exact source instruction tracking is required"));
    }
    let offsets = result
        .new_instruction_offsets
        .iter()
        .map(|v| *v as usize)
        .collect::<Vec<_>>();
    request
        .destination
        .address
        .0
        .checked_add(result.code_buffer.len() as u64)
        .ok_or_else(|| Error::new("relocation_range", "destination span overflows"))?;
    if offsets.iter().any(|v| *v >= result.code_buffer.len())
        || offsets.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(Error::new(
            "relocation_mapping",
            "encoder returned non-monotonic instruction offsets",
        ));
    }
    for (id, old) in instructions.iter().enumerate() {
        check(cancel)?;
        if !old.native().is_ip_rel_memory_operand() {
            continue;
        }
        // BlockEncoder maps any target equal to an instruction IP, including RIP
        // data references. Preserve data/address references to the original bytes.
        let start = offsets[id];
        let end = offsets
            .get(id + 1)
            .copied()
            .unwrap_or(result.code_buffer.len());
        let mut fixed = *old.native();
        fixed.set_memory_displacement64(old.native().ip_rel_memory_address());
        let mut encoder = Encoder::new(64);
        encoder
            .encode(&fixed, request.destination.address.0 + start as u64)
            .map_err(failure)?;
        let bytes = encoder.take_buffer();
        if bytes.len() != end - start {
            return Err(Error::new("relocation_address_width","preserving the original PC-relative data address changes encoded width; choose a closer destination"));
        }
        result.code_buffer[start..end].copy_from_slice(&bytes);
    }
    Ok(Encoded {
        bytes: result.code_buffer,
        offsets: offsets[..instructions.len()].to_vec(),
        continuation: continuation.then(|| offsets[instructions.len()]),
    })
}
