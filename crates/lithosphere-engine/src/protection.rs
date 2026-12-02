//! Declared protection metadata and instruction requirements. Static declarations
//! do not prove OS enforcement, and a landing marker does not model a CFI tracker.
use crate::{Address, Error, Image, InstructionView, Location, Result};
use object::{Object, ObjectSection};
use serde::Serialize;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 65536;
#[derive(Debug, Clone, Serialize)]
pub struct Feature {
    pub name: String,
    pub source: String,
    pub location: Option<Location>,
    pub file_offset: Option<Address>,
    pub declared: bool,
    pub runtime_enforced: Option<bool>,
    pub details: serde_json::Value,
}
#[derive(Debug, Clone, Serialize)]
pub struct InstructionRequirement {
    pub location: Location,
    pub bytes: String,
    pub assembly: String,
    pub feature: String,
    pub machine_effect: String,
    pub environment: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub artifact_sha256: String,
    pub capability: &'static str,
    pub complete: bool,
    pub features: Vec<Feature>,
    pub instructions: Vec<InstructionRequirement>,
    pub instructions_scanned: usize,
    pub diagnostics: Vec<Error>,
    pub assumptions: Vec<&'static str>,
}
fn bad(message: impl std::fmt::Display) -> Error {
    Error::new("protection_format", message.to_string())
}
fn data(bytes: &[u8], at: usize, length: usize) -> Result<&[u8]> {
    let end = at
        .checked_add(length)
        .ok_or_else(|| bad("metadata extent overflows"))?;
    bytes
        .get(at..end)
        .ok_or_else(|| bad("metadata extent leaves its source"))
}
fn word(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(data(bytes, at, 4)?.try_into().unwrap()))
}
fn quad(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(data(bytes, at, 8)?.try_into().unwrap()))
}
fn short(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(data(bytes, at, 2)?.try_into().unwrap()))
}
fn align(value: usize, alignment: usize) -> Result<usize> {
    value
        .checked_add(alignment - 1)
        .map(|v| v & !(alignment - 1))
        .ok_or_else(|| bad("metadata alignment overflows"))
}
struct Budget<'a> {
    entries: usize,
    bytes: usize,
    cancel: &'a dyn Fn() -> bool,
}
impl Budget<'_> {
    fn tick(&mut self) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new("cancelled", "protection import cancelled"));
        }
        self.entries += 1;
        if self.entries > MAX_RECORDS {
            return Err(Error::new(
                "protection_limit",
                "protection records exceed65536",
            ));
        }
        Ok(())
    }
    fn bytes(&mut self, count: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(count)
            .ok_or_else(|| bad("metadata budget overflows"))?;
        if self.bytes > MAX_BYTES {
            return Err(Error::new(
                "protection_limit",
                "protection metadata exceeds8MiB",
            ));
        }
        Ok(())
    }
}
fn declared(
    name: &str,
    source: &str,
    file_offset: Option<Address>,
    details: serde_json::Value,
) -> Feature {
    Feature {
        name: name.into(),
        source: source.into(),
        location: None,
        file_offset,
        declared: true,
        runtime_enforced: None,
        details,
    }
}
fn elf_notes(
    image: &Image,
    file: &object::File<'_>,
    report: &mut Report,
    budget: &mut Budget<'_>,
) -> Result<()> {
    let Some(section) = file.section_by_name(".note.gnu.property") else {
        return Ok(());
    };
    let bytes = section.data().map_err(bad)?;
    budget.bytes(bytes.len())?;
    let origin = section.file_range().map(|r| {
        r.0 + image
            .info
            .selected_slice
            .as_ref()
            .map_or(0, |s| s.file_offset.0)
    });
    let mut at = 0;
    while at < bytes.len() {
        budget.tick()?;
        let names = word(bytes, at)? as usize;
        let length = word(bytes, at + 4)? as usize;
        let kind = word(bytes, at + 8)?;
        let name = data(bytes, at + 12, names)?;
        let start = align(at + 12 + names, 4)?;
        let desc = data(bytes, start, length)?;
        at = align(start + length, 4)?;
        if kind != 5 || name != b"GNU\0" {
            continue;
        }
        let mut index = 0;
        let mut previous = None;
        while index < desc.len() {
            budget.tick()?;
            let property = word(desc, index)?;
            let size = word(desc, index + 4)? as usize;
            if previous.is_some_and(|p| property <= p) {
                return Err(bad("GNU properties are not strictly ordered"));
            }
            previous = Some(property);
            let value = data(desc, index + 8, size)?;
            let offset = origin.map(|o| Address(o + (start + index) as u64));
            if (image.info.architecture == "aarch64"
                && property == object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND)
                || (image.info.architecture == "x86_64"
                    && property == object::elf::GNU_PROPERTY_X86_FEATURE_1_AND)
            {
                if size != 4 {
                    return Err(bad("GNU feature bitmask requires four bytes"));
                }
                let bits = word(value, 0)?;
                let names = if image.info.architecture == "aarch64" {
                    [(1, "aarch64_bti"), (2, "aarch64_pac"), (4, "aarch64_gcs")].as_slice()
                } else {
                    [(1, "x86_ibt"), (2, "x86_shadow_stack")].as_slice()
                };
                for (bit, name) in names {
                    if bits & bit != 0 {
                        report.features.push(declared(name,"ELF GNU property",offset,serde_json::json!({"property":format!("0x{property:x}"),"bits":format!("0x{bits:x}"),"note_section":".note.gnu.property"})));
                    }
                }
                let known = if image.info.architecture == "aarch64" {
                    7
                } else {
                    3
                };
                if bits & !known != 0 {
                    report.complete = false;
                    report.diagnostics.push(bad(format!(
                        "unknown GNU feature bits 0x{:x}",
                        bits & !known
                    )));
                }
            }
            index = align(index + 8 + size, 8)?;
            if index > desc.len() {
                return Err(bad("GNU property alignment leaves descriptor"));
            }
        }
    }
    if at > bytes.len() {
        return Err(bad("ELF note padding leaves section"));
    }
    Ok(())
}
fn mapped(image: &Image, rva: u32, length: usize, executable: bool) -> Result<Location> {
    let start = image
        .info
        .load_base
        .ok_or_else(|| bad("image base is unavailable"))?
        .0
        .checked_add(rva as u64)
        .ok_or_else(|| bad("RVA overflows image"))?;
    let end = start
        .checked_add(length as u64)
        .ok_or_else(|| bad("image range overflows"))?;
    if !image.regions.iter().any(|r| {
        r.space == "virtual"
            && (!executable || r.permissions.contains('x'))
            && start >= r.start.0
            && r.end().is_ok_and(|limit| end <= limit)
    }) {
        return Err(bad("protection RVA range leaves its image mapping"));
    }
    Ok(Location {
        space: "virtual".into(),
        address: Address(start),
    })
}
fn pe(image: &Image, report: &mut Report, budget: &mut Budget<'_>) -> Result<()> {
    let bytes = image.object_bytes();
    let nt = word(bytes, 0x3c)? as usize;
    data(bytes, nt, 24)?;
    let optional = nt + 24;
    let optional_size = short(bytes, nt + 20)? as usize;
    let header = data(bytes, optional, optional_size)?;
    if short(header, 0)? != 0x20b {
        return Err(bad("protection import requires PE64"));
    }
    let flags = short(header, 70)?;
    if flags & object::pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0 {
        report.features.push(declared(
            "windows_cfg",
            "PE optional header",
            Some(Address((optional + 70) as u64)),
            serde_json::json!({"dll_characteristics":format!("0x{flags:x}")}),
        ));
    }
    if word(header, 108)? <= 10 {
        return Ok(());
    }
    let rva = word(header, 112 + 10 * 8)?;
    let size = word(header, 112 + 10 * 8 + 4)? as usize;
    if rva == 0 || size == 0 {
        if flags & 0x4000 != 0 {
            report.complete = false;
            report
                .diagnostics
                .push(bad("CFG is declared without load-configuration metadata"));
        }
        return Ok(());
    }
    if size > MAX_BYTES {
        return Err(Error::new(
            "protection_limit",
            "PE load configuration exceeds8MiB",
        ));
    }
    let location = mapped(image, rva, size, false)?;
    budget.bytes(size)?;
    let (config, spans) = image.memory_bytes(&location, size)?;
    let declared_size = word(&config, 0)? as usize;
    if declared_size < 4 || declared_size > size {
        return Err(bad("PE load-configuration size leaves its directory"));
    }
    if declared_size < 148 {
        return Ok(());
    }
    let guard_flags = word(&config, 144)?;
    let table = quad(&config, 128)?;
    let count = quad(&config, 136)?;
    let mut feature = declared(
        "windows_cfg_load_config",
        "PE load configuration",
        spans.first().and_then(|s| s.file_offset),
        serde_json::json!({"guard_flags":format!("0x{guard_flags:x}"),"check_pointer_slot":Address(quad(&config,112)?),"dispatch_pointer_slot":Address(quad(&config,120)?),"function_table":Address(table),"function_count":count,"instrumented":guard_flags&0x100!=0,"function_table_present":guard_flags&0x400!=0}),
    );
    feature.location = Some(location);
    if count > MAX_RECORDS as u64 {
        return Err(Error::new(
            "protection_limit",
            "CFG target table exceeds65536",
        ));
    }
    let stride = 4 + (guard_flags >> 28) as usize;
    let size = (count as usize)
        .checked_mul(stride)
        .ok_or_else(|| bad("CFG table size overflows"))?;
    if count > 0 {
        let base = image.info.load_base.unwrap().0;
        let rva = u32::try_from(
            table
                .checked_sub(base)
                .ok_or_else(|| bad("CFG function table precedes image"))?,
        )
        .map_err(|_| bad("CFG function table RVA exceeds32bits"))?;
        let table_location = mapped(image, rva, size, false)?;
        budget.bytes(size)?;
        let (rows, _) = image.memory_bytes(&table_location, size)?;
        let mut previous = None;
        let mut sample = vec![];
        for row in rows.chunks_exact(stride) {
            budget.tick()?;
            let rva = word(row, 0)?;
            if previous.is_some_and(|p| rva <= p) {
                return Err(bad("CFG target RVAs are not strictly ordered"));
            }
            previous = Some(rva);
            let at = mapped(image, rva, 1, true)?;
            if sample.len() < 32 {
                sample.push(serde_json::json!({"location":at,"metadata":crate::hex(&row[4..])}));
            }
        }
        feature.details["target_sample"] = serde_json::json!(sample);
        feature.details["sample_limit"] = serde_json::json!(32);
    }
    report.features.push(feature);
    Ok(())
}
/// Returns the actual control-state/environment boundary of one encoded instruction.
pub fn instruction(view: &InstructionView) -> Option<InstructionRequirement> {
    if !view.valid {
        return None;
    }
    let (feature, effect, environment) = if view.architecture.is_x86() {
        if view.native().mnemonic() != iced_x86::Mnemonic::Endbr64 {
            return None;
        }
        (
            "x86_ibt",
            "no GPR/flags/memory change; CET tracker reset is outside the machine projection",
            "CET enablement, target checks and shadow-stack state are not executed",
        )
    } else {
        if view.bytes.len() != 8 {
            return None;
        }
        let bytes = (0..view.bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&view.bytes[i..i + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        let word = u32::from_le_bytes(bytes.try_into().ok()?);
        let hint = if word & !0xfe0 == 0xd503201f {
            Some((word >> 5) & 127)
        } else {
            None
        };
        let opcode = view
            .arm
            .as_ref()
            .map(|a| format!("{:?}", a.opcode))
            .unwrap_or_default();
        if hint.is_some_and(|h| matches!(h, 32 | 34 | 36 | 38)) {
            ("aarch64_bti","landing-pad and branch-type control state; unavailable in the current machine interpreter","BTI guard-page enablement and PSTATE.BTYPE must be supplied by a future environment model")
        } else if hint.is_some_and(|h| matches!(h, 7 | 8 | 10 | 12 | 14 | 24..=31))
            || [
                "PAC", "AUT", "XPAC", "BRAA", "BRAB", "BLRAA", "BLRAB", "RETA", "ERETA", "LDRAA",
                "LDRAB",
            ]
            .iter()
            .any(|p| opcode.starts_with(p))
        {
            ("aarch64_pointer_authentication","pointer/register/control effects are unavailable; never stripped or treated as a plain return/call","requires explicit PAuth feature/enablement, key, modifier, address-size and authentication-failure contracts")
        } else {
            return None;
        }
    };
    Some(InstructionRequirement {
        location: view.location.clone(),
        bytes: view.bytes.clone(),
        assembly: view.text.clone(),
        feature: feature.into(),
        machine_effect: effect.into(),
        environment: environment.into(),
    })
}
pub fn import(image: &Image, cancel: &dyn Fn() -> bool) -> Result<Report> {
    let mut budget = Budget {
        entries: 0,
        bytes: 0,
        cancel,
    };
    budget.tick()?;
    let mut report=Report{artifact_sha256:image.info.artifact_sha256.clone(),capability:"declared_protection_metadata_and_instruction_requirements",complete:true,features:vec![],instructions:vec![],instructions_scanned:0,diagnostics:vec![],assumptions:vec!["Static declarations and observed instruction bytes do not prove runtime enforcement","No host library, signing key, PAC oracle, loader, CET/BTI tracker or shadow stack is supplied","Instruction evidence covers only the explicitly decoded bounded window; absence is not a whole-image claim"]};
    if image.info.format == "raw" {
        return Ok(report);
    }
    let file = object::File::parse(image.object_bytes()).map_err(bad)?;
    match image.info.format.as_str() {
        "elf" => elf_notes(image, &file, &mut report, &mut budget)?,
        "pe" => pe(image, &mut report, &mut budget)?,
        "macho" => {
            let subtype = word(image.object_bytes(), 8)?;
            if image.info.architecture == "aarch64"
                && subtype & 0xffffff == object::macho::CPU_SUBTYPE_ARM64E
            {
                report.features.push(declared(
                    "darwin_arm64e_pointer_authentication_abi",
                    "Mach-O CPU subtype",
                    Some(Address(
                        image
                            .info
                            .selected_slice
                            .as_ref()
                            .map_or(0, |s| s.file_offset.0)
                            + 8,
                    )),
                    serde_json::json!({"cpu_subtype":format!("0x{subtype:x}")}),
                ));
            }
        }
        _ => {}
    }
    for relocation in &image.relocations {
        budget.tick()?;
        if relocation.flags.contains("authenticatedtrue") {
            let mut feature = declared(
                "authenticated_pointer_fixup",
                "Mach-O chained fixups",
                None,
                serde_json::json!({"encoding":relocation.flags,"resolution":relocation.resolution,"target":relocation.target,"applied":relocation.is_applied()}),
            );
            feature.location = Some(relocation.location.clone());
            report.features.push(feature);
        }
    }
    Ok(report)
}
