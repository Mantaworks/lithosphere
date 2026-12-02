//! Versioned, inspectable machine-IR features. Similarity is never equivalence.
use crate::{cfg, ir, Error, Image, Location, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub mod comparison;
pub mod index;
pub mod signatures;

pub const VERSION: &str = "lithosphere-machine-features-v2";
pub const MAX_INSTRUCTIONS: usize = 4096;
pub const MAX_TOKENS_BYTES: usize = 4 * 1024 * 1024;
pub(super) fn complete() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OpaqueInstruction {
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub at: Location,
    pub bytes: String,
    pub mnemonic: String,
    pub reason: String,
}
impl OpaqueInstruction {
    fn token(&self) -> Value {
        json!({"kind":"opaque_instruction","bytes":self.bytes,"mnemonic":self.mnemonic,"reason":self.reason})
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub id: usize,
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub start: Location,
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocationSchema>"))]
    pub instructions: Vec<Location>,
    pub successors: Vec<usize>,
    pub normalized_sha256: String,
    pub normalized: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Features {
    #[serde(default = "complete")]
    pub ir_complete: bool,
    #[serde(default)]
    pub opaque_instructions: Vec<OpaqueInstruction>,
    pub schema_version: u32,
    pub normalization: String,
    pub architecture: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    #[cfg_attr(feature = "schema", schemars(with = "LocationSchema"))]
    pub entry: Location,
    /// Raw bytes and spans identify evidence; they do not participate in similarity.
    #[cfg_attr(feature = "schema", schemars(with = "Vec<(LocationSchema, String)>"))]
    pub instruction_bytes: Vec<(Location, String)>,
    pub bytes_sha256: String,
    pub normalized_sha256: String,
    pub blocks: Vec<Block>,
    pub histogram: BTreeMap<String, u32>,
    pub instruction_count: usize,
    pub call_count: usize,
    pub loop_count: usize,
    pub equivalence_proof: bool,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct LocationSchema {
    space: String,
    address: String,
}

pub fn hash(value: &impl Serialize) -> Result<String> {
    let bytes =
        serde_json::to_vec(value).map_err(|e| Error::new("recognition_encoding", e.to_string()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

pub fn compatible(schema: u32, normalization: &str) -> Result<()> {
    if schema != 1 || normalization != VERSION {
        Err(Error::new("recognition_version", format!("index/signature normalization is incompatible; rebuild from the original images using {VERSION}")))
    } else {
        Ok(())
    }
}

#[derive(Default)]
struct Names {
    registers: BTreeMap<String, usize>,
    vectors: BTreeMap<u64, usize>,
    temps: BTreeMap<u64, usize>,
}
impl Names {
    fn normalize(&mut self, value: &Value, field: &str, kind: &str) -> Value {
        match value {
            Value::Object(object) => {
                let kind = object.get("kind").and_then(Value::as_str).unwrap_or(kind);
                object
                    .iter()
                    .map(|(key, value)| (key.clone(), self.normalize(value, key, kind)))
                    .collect()
            }
            Value::Array(values) => values
                .iter()
                .map(|v| self.normalize(v, field, kind))
                .collect(),
            Value::String(name) if field == "register" => {
                // Stack storage remains distinct; alpha-renaming is not an ABI proof.
                if name == "rsp" || name == "sp" {
                    return json!("stack_pointer");
                }
                let next = self.registers.len();
                let id = *self.registers.entry(name.clone()).or_insert(next);
                json!(format!("gpr{id}"))
            }
            Value::Number(number)
                if matches!(field, "register" | "destination" | "source" | "sources") =>
            {
                let raw = number.as_u64().unwrap_or(u64::MAX);
                let next = self.vectors.len();
                let id = *self.vectors.entry(raw).or_insert(next);
                json!(format!("vector{id}"))
            }
            Value::Number(number)
                if (field == "id" && matches!(kind, "bind" | "temp"))
                    || (field == "result" && kind == "atomic") =>
            {
                let raw = number.as_u64().unwrap_or(u64::MAX);
                let next = self.temps.len();
                let id = *self.temps.entry(raw).or_insert(next);
                json!(format!("temp{id}"))
            }
            _ => value.clone(),
        }
    }
}

fn add(histogram: &mut BTreeMap<String, u32>, feature: String) {
    *histogram.entry(feature).or_default() += 1;
}

fn fragments(value: &Value, parent: &str, histogram: &mut BTreeMap<String, u32>) {
    match value {
        Value::Object(object) => {
            let kind = object
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("record");
            if kind != "record" {
                add(histogram, format!("kind:{kind}"));
                add(histogram, format!("flow:{parent}>{kind}"));
                let attributes: BTreeMap<_, _> = object
                    .iter()
                    .filter(|(key, value)| {
                        matches!(
                            key.as_str(),
                            "width"
                                | "lane_width"
                                | "vector_bits"
                                | "signed"
                                | "op"
                                | "operation"
                                | "format"
                                | "ordering"
                                | "offset"
                                | "zero_upper"
                                | "mnemonic"
                        ) && !value.is_array()
                            && !value.is_object()
                    })
                    .collect();
                add(
                    histogram,
                    format!(
                        "operation:{kind}:{}",
                        serde_json::to_string(&attributes).expect("JSON primitives")
                    ),
                );
            }
            for child in object.values() {
                fragments(child, kind, histogram);
            }
        }
        Value::Array(values) => {
            for child in values {
                fragments(child, parent, histogram);
            }
        }
        _ => {}
    }
}

/// Recovered reachable CFG only. Unsupported effects/targets fail explicitly.
/// Normalization removes physical register names, instruction-local temporary IDs,
/// fallthrough addresses and direct intra-function jump addresses. Literal values,
/// widths, signedness, alias relationships, memory effects and direct call targets
/// remain in the strict fingerprint. The broad vector omits literal values.
pub fn features(
    image: &Image,
    instructions: &[ir::LiftedInstruction],
    cancel: &dyn Fn() -> bool,
) -> Result<Features> {
    if cancel() {
        return Err(Error::new("cancelled", "recognition cancelled"));
    }
    if instructions.is_empty() || instructions.len() > MAX_INSTRUCTIONS {
        return Err(Error::new(
            "recognition_limit",
            "function must contain 1..4096 decoded instructions",
        ));
    }
    let section_relative =
        image.info.relocatable && instructions[0].location.space.starts_with("section:");
    if section_relative || instructions.iter().any(|i| i.unsupported.is_some()) {
        // The image-backed computed-target prover deliberately models virtual
        // addresses. A closed relocatable section instead uses the existing
        // image-independent CFG path after checking its exact executable bytes.
        for instruction in instructions {
            if cancel() {
                return Err(Error::new("cancelled", "recognition cancelled"));
            }
            let length = instruction.bytes.len() / 2;
            let end = instruction
                .location
                .address
                .0
                .checked_add(length as u64)
                .ok_or_else(|| {
                    Error::new("recognition_code_evidence", "instruction range overflows")
                })?;
            let backed = instruction.location.space == instructions[0].location.space
                && length > 0
                && length <= 15
                && instruction.bytes.len().is_multiple_of(2)
                && image.regions.iter().any(|r| {
                    r.space == instruction.location.space
                        && r.permissions.contains('x')
                        && r.start.0 <= instruction.location.address.0
                        && r.end().is_ok_and(|bound| end <= bound)
                });
            if !backed {
                return Err(Error::new(
                    "recognition_code_evidence",
                    "relocatable instruction is not backed by the selected executable section",
                ));
            }
            let (bytes, _) =
                image.memory_bytes_with_cancel(&instruction.location, length, cancel)?;
            if crate::hex(&bytes) != instruction.bytes {
                return Err(Error::new(
                    "recognition_code_evidence",
                    "instruction bytes differ from the original section evidence",
                ));
            }
            if image.relocations.iter().any(|r| {
                r.location.space == instruction.location.space
                    && !r.is_applied()
                    && r.location.address.0 < end
                    && r.location
                        .address
                        .0
                        .saturating_add(u64::from(r.bits).div_ceil(8).max(1))
                        > instruction.location.address.0
            }) {
                return Err(Error::new("recognition_relocation","unresolved instruction fixup needs a linked image before strict semantic normalization"));
            }
        }
    }
    let mut topology = instructions.to_vec();
    let mut opaque = BTreeMap::new();
    for (id, instruction) in instructions.iter().enumerate() {
        if let Some(reason) = &instruction.unsupported {
            if cancel() {
                return Err(Error::new("cancelled", "recognition cancelled"));
            }
            let view = crate::decode(image, &instruction.location, instruction.bytes.len() / 2, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    Error::new("recognition_code_evidence", "missing opaque instruction")
                })?;
            if view.bytes != instruction.bytes {
                return Err(Error::new(
                    "recognition_code_evidence",
                    "opaque instruction differs from original bytes",
                ));
            }
            // This is structural pattern evidence only. Unknown control transfer
            // remains unsupported, and opaque effects never feed target proofs.
            if view.valid && view.flow_control == "Next" && !view.overlaps_unapplied_relocation {
                let target = instruction
                    .location
                    .address
                    .0
                    .checked_add(view.length as u64)
                    .ok_or_else(|| {
                        Error::new("recognition_code_evidence", "opaque instruction overflows")
                    })?;
                topology[id].unsupported = None;
                topology[id].operations.clear();
                topology[id].control = Some(ir::Control::Next {
                    target: crate::Address(target),
                });
                opaque.insert(
                    id,
                    OpaqueInstruction {
                        at: instruction.location.clone(),
                        bytes: instruction.bytes.clone(),
                        mnemonic: view
                            .text
                            .split_whitespace()
                            .next()
                            .unwrap_or("unknown")
                            .to_lowercase(),
                        reason: reason.clone(),
                    },
                );
            }
        }
    }
    let graph = if opaque.is_empty() {
        cfg::recover_context(
            instructions,
            true,
            if section_relative { None } else { Some(image) },
            None,
            cancel,
        )?
    } else {
        cfg::recover_direct(&topology, true, &[], &[], None, None)?
    };
    cfg::verify(&graph)?;
    let mut queue = VecDeque::from([graph.entry]);
    let mut order = vec![];
    let mut seen = BTreeSet::new();
    while let Some(id) = queue.pop_front() {
        if seen.insert(id) {
            order.push(id);
            queue.extend(graph.blocks[id].successors.iter().copied());
        }
    }
    let canonical: BTreeMap<_, _> = order
        .iter()
        .enumerate()
        .map(|(new, old)| (*old, new))
        .collect();
    let mut names = Names::default();
    let mut blocks = vec![];
    let mut histogram = BTreeMap::new();
    let mut raw = vec![];
    let mut call_count = 0;
    let mut bytes_used = 0;
    let mut opaque_instructions = vec![];
    for old in order {
        if cancel() {
            return Err(Error::new("cancelled", "recognition cancelled"));
        }
        let block = &graph.blocks[old];
        let mut normalized = vec![];
        let mut locations = vec![];
        for &index in &block.instructions {
            let instruction = &instructions[index];
            names.temps.clear();
            raw.push((instruction.location.clone(), instruction.bytes.clone()));
            locations.push(instruction.location.clone());
            if let Some(unknown) = opaque.get(&index) {
                let value = unknown.token();
                fragments(&value, "instruction", &mut histogram);
                bytes_used += serde_json::to_vec(&value).expect("JSON value").len();
                normalized.push(value);
                opaque_instructions.push(unknown.clone());
            }
            let operations = if opaque.contains_key(&index) {
                &[][..]
            } else {
                instruction.operations.as_slice()
            };
            for operation in operations {
                let value = serde_json::to_value(operation)
                    .map_err(|e| Error::new("recognition_encoding", e.to_string()))?;
                let value = names.normalize(&value, "", "");
                fragments(&value, "instruction", &mut histogram);
                bytes_used += serde_json::to_vec(&value).expect("JSON value").len();
                normalized.push(value);
            }
            if let Some(control) = &instruction.control {
                let value = match control {
                    ir::Control::Next { .. } => continue,
                    ir::Control::Branch { condition, .. } => {
                        json!({"kind":"branch", "condition":condition})
                    }
                    ir::Control::Jump { target }
                        if !matches!(target, ir::Expr::Constant { .. }) =>
                    {
                        json!({"kind":"indirect_jump", "target":target})
                    }
                    ir::Control::Jump { .. } => json!({"kind":"jump"}),
                    ir::Control::Call { target, .. } => {
                        call_count += 1;
                        // Conservative: a changed direct callee is a strict difference.
                        json!({"kind":"call", "target":target})
                    }
                    ir::Control::Return { target } => json!({"kind":"return", "target":target}),
                };
                let value = names.normalize(&value, "", "");
                fragments(&value, "control", &mut histogram);
                bytes_used += serde_json::to_vec(&value).expect("JSON value").len();
                normalized.push(value);
            }
            if bytes_used > MAX_TOKENS_BYTES {
                return Err(Error::new(
                    "recognition_limit",
                    "normalized function exceeds 4MiB",
                ));
            }
        }
        let successors: Vec<_> = block.successors.iter().map(|id| canonical[id]).collect();
        add(
            &mut histogram,
            format!("cfg:in{}:out{}", block.predecessors.len(), successors.len()),
        );
        blocks.push(Block {
            id: canonical[&old],
            start: block.start.clone(),
            instructions: locations,
            normalized_sha256: hash(&normalized)?,
            normalized,
            successors,
        });
    }
    let strict: Vec<_> = blocks
        .iter()
        .map(|b| (&b.normalized, &b.successors))
        .collect();
    let byte_strings: Vec<_> = raw.iter().map(|(_, bytes)| bytes).collect();
    Ok(Features {
        ir_complete: opaque_instructions.is_empty(),
        opaque_instructions,
        schema_version: 1,
        normalization: VERSION.into(),
        architecture: image.info.architecture.clone(),
        artifact_sha256: image.info.artifact_sha256.clone(),
        mapping_sha256: hash(&image.regions)?,
        entry: instructions[0].location.clone(),
        bytes_sha256: hash(&byte_strings)?,
        normalized_sha256: hash(&strict)?,
        instruction_count: raw.len(),
        instruction_bytes: raw,
        blocks,
        histogram,
        call_count,
        loop_count: graph.loops.len(),
        equivalence_proof: false,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Similarity {
    pub score_basis_points: u16,
    pub common_features: usize,
    pub strict_match: bool,
    pub byte_match: bool,
    pub equivalence_proof: bool,
}

pub fn similarity(left: &Features, right: &Features) -> Result<Similarity> {
    compatible(left.schema_version, &left.normalization)?;
    compatible(right.schema_version, &right.normalization)?;
    let dot: f64 = left
        .histogram
        .iter()
        .map(|(k, n)| *n as f64 * right.histogram.get(k).copied().unwrap_or(0) as f64)
        .sum();
    let norm =
        |h: &BTreeMap<String, u32>| h.values().map(|n| (*n as f64).powi(2)).sum::<f64>().sqrt();
    let divisor = norm(&left.histogram) * norm(&right.histogram);
    let score = if divisor == 0. {
        0.
    } else {
        (dot / divisor).clamp(0., 1.)
    };
    Ok(Similarity {
        score_basis_points: (score * 10000.).round() as u16,
        common_features: left
            .histogram
            .keys()
            .filter(|k| right.histogram.contains_key(*k))
            .count(),
        strict_match: left.architecture == right.architecture
            && left.ir_complete
            && right.ir_complete
            && left.normalized_sha256 == right.normalized_sha256,
        byte_match: left.architecture == right.architecture
            && left.bytes_sha256 == right.bytes_sha256,
        equivalence_proof: false,
    })
}

/// A stored feature index must be validated before any candidate is considered.
pub fn validate(features: &Features) -> Result<()> {
    compatible(features.schema_version, &features.normalization)?;
    if features.blocks.is_empty()
        || features.blocks.len() > MAX_INSTRUCTIONS
        || features.instruction_count == 0
        || features.instruction_count > MAX_INSTRUCTIONS
        || features.instruction_bytes.len() != features.instruction_count
        || features.histogram.len() > MAX_TOKENS_BYTES
    {
        return Err(Error::new(
            "recognition_index",
            "invalid bounded feature index; rebuild from original image",
        ));
    }
    let invalid = || {
        Error::new(
            "recognition_index",
            "invalid feature evidence; rebuild from original image",
        )
    };
    let mut histogram = BTreeMap::new();
    let mut locations = vec![];
    let mut bytes_used = 0;
    let mut opaque_tokens = vec![];
    for (id, block) in features.blocks.iter().enumerate() {
        if block.id != id
            || block.instructions.is_empty()
            || block.instructions.first() != Some(&block.start)
            || block
                .successors
                .iter()
                .any(|next| *next >= features.blocks.len())
            || block.normalized_sha256 != hash(&block.normalized)?
        {
            return Err(invalid());
        }
        let predecessors = features
            .blocks
            .iter()
            .filter(|b| b.successors.contains(&id))
            .count();
        add(
            &mut histogram,
            format!("cfg:in{predecessors}:out{}", block.successors.len()),
        );
        for token in &block.normalized {
            if token.get("kind").and_then(Value::as_str) == Some("opaque_instruction") {
                opaque_tokens.push(token.clone());
            }
            bytes_used += serde_json::to_vec(token).expect("JSON value").len();
            if bytes_used > MAX_TOKENS_BYTES {
                return Err(invalid());
            }
            let kind = token.get("kind").and_then(Value::as_str).unwrap_or("");
            let parent = if matches!(
                kind,
                "branch" | "jump" | "indirect_jump" | "call" | "return"
            ) {
                "control"
            } else {
                "instruction"
            };
            fragments(token, parent, &mut histogram);
        }
        locations.extend(block.instructions.iter().cloned());
    }
    if features.ir_complete != features.opaque_instructions.is_empty()
        || opaque_tokens
            != features
                .opaque_instructions
                .iter()
                .map(OpaqueInstruction::token)
                .collect::<Vec<_>>()
        || features.opaque_instructions.iter().any(|o| {
            !features
                .instruction_bytes
                .iter()
                .any(|(at, bytes)| *at == o.at && *bytes == o.bytes)
        })
        || features.blocks[0].start != features.entry
        || histogram != features.histogram
        || locations
            != features
                .instruction_bytes
                .iter()
                .map(|(at, _)| at.clone())
                .collect::<Vec<_>>()
        || features.equivalence_proof
    {
        return Err(invalid());
    }
    let mut ranges = BTreeMap::new();
    for (at, bytes) in &features.instruction_bytes {
        if at.space != features.entry.space
            || bytes.is_empty()
            || bytes.len() > 30
            || bytes.len() % 2 != 0
            || !bytes.bytes().all(|b| b.is_ascii_hexdigit())
            || ranges
                .insert(at.address.0, bytes.len() as u64 / 2)
                .is_some()
        {
            return Err(invalid());
        }
    }
    let mut end = 0;
    for (start, length) in ranges {
        if start < end {
            return Err(invalid());
        }
        end = start.checked_add(length).ok_or_else(invalid)?;
    }
    let strict: Vec<_> = features
        .blocks
        .iter()
        .map(|b| (&b.normalized, &b.successors))
        .collect();
    let raw: Vec<_> = features.instruction_bytes.iter().map(|(_, b)| b).collect();
    if hash(&strict)? != features.normalized_sha256 || hash(&raw)? != features.bytes_sha256 {
        return Err(Error::new(
            "recognition_index",
            "feature evidence hash differs; rebuild from original image",
        ));
    }
    Ok(())
}
