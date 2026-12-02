//! Compiler-pinned Rust DWARF relationships; no stable Rust ABI is presumed.
mod dwarf;
use super::{metadata::Reader, *};
use object::Object;
pub(super) const PROFILE: &str = "rust1.97.1-dwarf4-a64-v1";
pub(super) const PRODUCER: &str = "rustc version 1.97.1 (8bab26f4f 2026-07-14)";
pub(super) struct Output {
    pub pass: Pass,
    pub records: Vec<Record>,
    pub complete: bool,
}
fn bad(message: impl Into<String>) -> Error {
    Error::new("language_rust_layout", message)
}
fn row(kind: &str, name: String, at: Option<Location>, evidence: Vec<Evidence>) -> Record {
    Record {
        profile: PROFILE.into(),
        language: "rust".into(),
        kind: kind.into(),
        status: "decoded".into(),
        name,
        at,
        related: vec![],
        details: BTreeMap::new(),
        evidence,
        limitations: vec![],
    }
}
fn validate<'a>(image: &'a Image, debug: &'a Image) -> Result<()> {
    if image.info.format != "macho"
        || image.info.architecture != "aarch64"
        || image.info.bits != 64
        || image.info.endianness != "little"
        || image.info.relocatable
        || debug.info.format != "macho"
        || debug.info.architecture != image.info.architecture
        || debug.info.bits != 64
        || debug.info.endianness != "little"
        || debug.info.relocatable
    {
        return Err(bad(
            "Rust DWARF profile requires linked Darwin A64 image and flat Mach-O dSYM",
        ));
    }
    if debug.info.file_size > 32 * 1024 * 1024 {
        return Err(Error::new(
            "language_metadata_limit",
            "Rust debug companion exceeds32MiB",
        ));
    }
    let target = object::File::parse(image.object_bytes()).map_err(|e| bad(e.to_string()))?;
    let companion = object::File::parse(debug.object_bytes()).map_err(|e| bad(e.to_string()))?;
    let uuid = target
        .mach_uuid()
        .map_err(|e| bad(e.to_string()))?
        .ok_or_else(|| bad("target has no Mach-O UUID"))?;
    if companion.mach_uuid().map_err(|e| bad(e.to_string()))? != Some(uuid) {
        return Err(Error::new(
            "language_debug_identity",
            "debug companion UUID does not match target",
        ));
    }
    if debug.object_bytes().get(12..16) != Some(10u32.to_le_bytes().as_slice())
        || image.info.load_base != debug.info.load_base
        || image
            .info
            .rebase
            .as_ref()
            .is_some_and(|r| r.preferred_base != r.load_base)
    {
        return Err(bad(
            "debug companion file type or original address mapping is incompatible",
        ));
    }
    Ok(())
}
pub(super) fn inspect(
    image: &Image,
    debug: Option<&Image>,
    max: usize,
    max_symbols: usize,
    explicit: bool,
    cancel: &dyn Fn() -> bool,
) -> Result<Output> {
    check(cancel)?;
    let mut records = vec![];
    let mut complete = true;
    let mut status = "not_present";
    let mut limitations=vec!["Exact rustc1.97.1 commit8bab26f4f68e0e26f0bb7960be334d5b520ea452 Darwin A64/DWARF4 profile; Rust layout/calling conventions are not stable C ABI".into(),"An explicit UUID-matched flat dSYM is required; recorded object/source paths are descriptive and never opened. Debug addresses are not evaluated as runtime local/frame expressions".into(),"Trait-object tables describe only the debug-declared minimum prefix; missing private vtable holders, supertrait/vacant slots and runtime replacements are not invented. Async states and captures come from compiler debug descriptions, not proof of source-level control flow".into()];
    if let Some(debug) = debug {
        let result = validate(image, debug)
            .and_then(|_| dwarf::inspect(image, debug, max, max_symbols, cancel));
        match result {
            Ok(output) => {
                complete = output.complete;
                records = output.records;
                limitations.extend(output.limitations);
                status = if !complete {
                    "partial"
                } else if records.is_empty() {
                    "not_present"
                } else {
                    "complete"
                };
            }
            Err(e) => {
                if e.code == "cancelled" {
                    return Err(e);
                }
                complete = false;
                status = "partial";
                let mut r = row(
                    "unsupported_metadata",
                    "Unsupported Rust debug metadata".into(),
                    None,
                    vec![],
                );
                r.status = "unsupported".into();
                r.limitations.push(format!("{}: {}", e.code, e.message));
                if max > 0 {
                    records.push(r);
                }
                limitations.push(e.message);
            }
        }
    } else if explicit {
        complete = false;
        status = "partial";
        limitations.push("missing_debug_metadata: supply an explicit UUID-matched flat dSYM; machine and symbol evidence remains available".into());
        if max > 0 {
            let mut r = row(
                "unsupported_metadata",
                "Rust runtime metadata unavailable".into(),
                None,
                vec![],
            );
            r.status = "unsupported".into();
            r.limitations
                .push("missing_debug_metadata: no explicit companion was supplied".into());
            records.push(r);
        }
    } else {
        limitations.push(
            "No Rust debug metadata supplied; symbol grammar alone does not select a runtime layout, and absence of symbols is not proof of absence of Rust"
                .into(),
        );
    }
    check(cancel)?;
    Ok(Output {
        pass: Pass {
            profile: PROFILE.into(),
            language: "rust".into(),
            status: status.into(),
            records: records.len(),
            limitations,
        },
        records,
        complete,
    })
}
