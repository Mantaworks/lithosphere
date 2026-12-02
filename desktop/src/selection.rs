use lithosphere_app::review::FunctionReview;
use lithosphere_engine::Location;

/// A linear decode window can contain padding or another function. Only reached
/// CFG instructions establish ownership beyond the discovery index's ranges.
pub fn review_owns(review: &FunctionReview, at: &Location) -> bool {
    let Some(analysis) = &review.analysis else {
        return false;
    };
    let root = analysis.root();
    let Some(instruction) = review.instructions.iter().find(|instruction| {
        instruction.location.space == at.space
            && at.address.0 >= instruction.location.address.0
            && at.address.0 - instruction.location.address.0 < instruction.length as u64
    }) else {
        return false;
    };
    root.graph.blocks.iter().any(|block| {
        block
            .instructions
            .iter()
            .any(|&index| root.instruction_locations.get(index) == Some(&instruction.location))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lithosphere_app::{Inspection, review::Cancellation};
    use lithosphere_engine::{Address, Limits, RawConfig};

    #[test]
    fn computed_reachable_instructions_own_their_bytes_but_not_padding_or_following_code() {
        let path =
            std::env::temp_dir().join(format!("lithosphere-navigation-{}.bin", std::process::id()));
        // mov eax,1008h; jmp rax; int3 padding; ret; unrelated ret.
        std::fs::write(&path, [0xb8, 8, 0x10, 0, 0, 0xff, 0xe0, 0xcc, 0xc3, 0xc3]).unwrap();
        let service = Inspection::open(
            &path,
            Some(RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            Limits::default(),
        )
        .unwrap();
        let at = |address| Location {
            space: "virtual".into(),
            address: Address(address),
        };
        let review = service
            .review_function(&at(0x1000), 10, 16, &Cancellation::default())
            .unwrap();
        assert!(review.diagnostic.is_none());
        for address in [0x1000, 0x1004, 0x1005, 0x1006, 0x1008] {
            assert!(review_owns(&review, &at(address)));
        }
        for address in [0xfff, 0x1007, 0x1009, 0x100a] {
            assert!(!review_owns(&review, &at(address)));
        }
        assert!(!review_owns(
            &review,
            &Location {
                space: "file".into(),
                address: Address(0x1008)
            }
        ));
        std::fs::remove_file(path).unwrap();
    }
}
