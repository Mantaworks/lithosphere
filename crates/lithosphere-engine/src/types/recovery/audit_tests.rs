use super::*;
#[test]
fn actual_dependency_forwarding_stops_at_atomic_fence_and_system_barriers() {
    for barrier in ["", "48870f", "0faee8", "0faef8", "0faef0", "0f05", "cc"] {
        let hex = format!("488937{barrier}488b07c3");
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let length = bytes.len();
        let image = crate::Image::from_bytes(
            bytes,
            Some(crate::RawConfig {
                architecture: "x86_64".into(),
                base: Address(0x1000),
                virtual_size: None,
                mappings: None,
            }),
            crate::Limits::default(),
        )
        .unwrap();
        let at = Location {
            space: "virtual".into(),
            address: Address(0x1000),
        };
        let code: Vec<_> = crate::decode(&image, &at, length, 128)
            .unwrap()
            .iter()
            .map(crate::lift::lift)
            .collect();
        assert!(code.iter().all(|i| i.unsupported.is_none()));
        let p = crate::program::recover(at.clone(), 64, |entry| {
            Ok((entry == &at).then(|| crate::program::Input {
                instructions: code.clone(),
                origin: crate::program::Origin::Summary {
                    name: "ordered barrier fixture".into(),
                    sha256: "44".repeat(32),
                },
            }))
        })
        .unwrap();
        let f = &p.units[0].function;
        let load = f
            .nodes
            .iter()
            .find(|n| matches!(n.value, Value::Load { .. }))
            .unwrap();
        let Value::Load { address, version } = load.value else {
            unreachable!()
        };
        let forwarded = stored_value(
            f,
            version,
            (address, load.width),
            &mut BTreeSet::new(),
            0,
            &mut || true,
            &mut BTreeMap::new(),
        );
        assert_eq!(forwarded.is_some(), barrier.is_empty(), "{barrier}");
    }
}
#[test]
fn affine_disjointness_respects_address_wraparound_and_interval_edges() {
    for a in [
        i64::MIN,
        i64::MIN + 1,
        -16,
        -1,
        0,
        1,
        16,
        i64::MAX - 1,
        i64::MAX,
    ] {
        for b in [
            i64::MIN,
            i64::MIN + 1,
            -16,
            -1,
            0,
            1,
            16,
            i64::MAX - 1,
            i64::MAX,
        ] {
            for aw in [1, 2, 4, 8, 16] {
                for bw in [1, 2, 4, 8, 16] {
                    let overlap = (0..aw).any(|i| {
                        (0..bw).any(|j| (a as u64).wrapping_add(i) == (b as u64).wrapping_add(j))
                    });
                    assert_eq!(
                        disjoint_offsets(a, aw, b, bw),
                        !overlap,
                        "{a} {aw} {b} {bw}"
                    );
                }
            }
        }
    }
}
#[test]
fn actual_forwarding_stops_at_modulo_adjacent_overlapping_store() {
    use crate::{Address, Image, Limits, Location, RawConfig};
    let mut bytes = vec![0x48, 0xb8];
    bytes.extend(i64::MIN.to_le_bytes());
    bytes.extend([0x48, 0x01, 0xf8, 0x48, 0x89, 0x30, 0x48, 0xb9]);
    bytes.extend(i64::MAX.to_le_bytes());
    bytes.extend([0x48, 0x01, 0xf9, 0x48, 0x89, 0x11, 0x48, 0x8b, 0x00, 0xc3]);
    let length = bytes.len();
    let image = Image::from_bytes(
        bytes,
        Some(RawConfig {
            architecture: "x86_64".into(),
            base: Address(0x1000),
            virtual_size: None,
            mappings: None,
        }),
        Limits::default(),
    )
    .unwrap();
    let at = Location {
        space: "virtual".into(),
        address: Address(0x1000),
    };
    let instructions: Vec<_> = crate::decode(&image, &at, length, 128)
        .unwrap()
        .iter()
        .map(crate::lift::lift)
        .collect();
    let f = ssa::recover_machine(&instructions, 64).unwrap();
    let load = f
        .nodes
        .iter()
        .find(|n| matches!(n.value, Value::Load { .. }))
        .unwrap();
    let Value::Load { address, version } = load.value else {
        unreachable!()
    };
    assert_eq!(
        stored_value(
            &f,
            version,
            (address, load.width),
            &mut BTreeSet::new(),
            0,
            &mut || true,
            &mut BTreeMap::new()
        ),
        None
    );
}
