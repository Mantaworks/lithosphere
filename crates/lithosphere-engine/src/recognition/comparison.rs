//! Conservative version matching: unique evidence anchors, retained alternatives.
use super::signatures::Entry;
use super::{hash, similarity, validate, Features, VERSION};
use crate::{Error, Location, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_FUNCTIONS: usize = 256;
pub const MAX_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_WORK: usize = 16_000_000;

#[derive(Debug, Clone, Serialize)]
pub struct Function {
    pub id: usize,
    pub name: String,
    pub entry: Location,
    pub architecture: String,
    pub artifact_sha256: String,
    pub mapping_sha256: String,
    pub bytes_sha256: String,
    pub normalized_sha256: String,
    pub instructions: usize,
    pub bytes: usize,
    pub blocks: usize,
    pub edges: usize,
    pub calls: usize,
    pub ir_complete: bool,
    pub opaque_instructions: usize,
}
fn describe(id: usize, entry: &Entry) -> Function {
    let f = &entry.features;
    Function {
        id,
        name: entry.name.clone(),
        entry: f.entry.clone(),
        architecture: f.architecture.clone(),
        artifact_sha256: f.artifact_sha256.clone(),
        mapping_sha256: f.mapping_sha256.clone(),
        bytes_sha256: f.bytes_sha256.clone(),
        normalized_sha256: f.normalized_sha256.clone(),
        instructions: f.instruction_count,
        bytes: f.instruction_bytes.iter().map(|(_, b)| b.len() / 2).sum(),
        blocks: f.blocks.len(),
        edges: f.blocks.iter().map(|b| b.successors.len()).sum(),
        calls: f.call_count,
        ir_complete: f.ir_complete,
        opaque_instructions: f.opaque_instructions.len(),
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
}
fn constant_address(
    value: &serde_json::Value,
    bindings: &BTreeMap<String, Option<crate::Address>>,
) -> Option<crate::Address> {
    match value["kind"].as_str()? {
        "constant" if value["bits"]["width"] == 64 => {
            serde_json::from_value(value["bits"]["value"].clone()).ok()
        }
        "temp" => bindings.get(value["id"].as_str()?).copied().flatten(),
        _ => None,
    }
}
fn calls(functions: &[Entry]) -> Vec<Edge> {
    let mut edges = vec![];
    for (from, function) in functions.iter().enumerate() {
        for block in &function.features.blocks {
            let mut bindings = BTreeMap::new();
            for token in &block.normalized {
                if token["kind"] == "opaque_instruction" {
                    bindings.clear();
                }
                if let (true, Some(id)) = (token["kind"] == "bind", token["id"].as_str()) {
                    let value = constant_address(&token["value"], &bindings);
                    bindings.insert(id.to_owned(), value);
                }
                if token["kind"] != "call" {
                    continue;
                }
                let Some(address) = constant_address(&token["target"], &bindings) else {
                    continue;
                };
                for (to, target) in functions.iter().enumerate() {
                    if target.features.entry.space == function.features.entry.space
                        && target.features.entry.address == address
                    {
                        edges.push(Edge { from, to });
                    }
                }
            }
        }
    }
    edges
}
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub source: usize,
    pub score_basis_points: u16,
    pub common_features: usize,
    pub byte_match: bool,
    pub normalized_match: bool,
    pub ir_complete: bool,
    pub matched_call_neighbors: usize,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Match {
    pub target: usize,
    pub source_anchor: Option<usize>,
    pub status: &'static str,
    pub moved: bool,
    pub requires_review: bool,
    pub candidates: Vec<Candidate>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub normalization: &'static str,
    pub sha256: String,
    pub source: Vec<Function>,
    pub target: Vec<Function>,
    pub matches: Vec<Match>,
    pub source_calls: Vec<Edge>,
    pub target_calls: Vec<Edge>,
    /// No unique confirmed anchor; scored suggestions may still exist.
    pub unmatched_source: Vec<usize>,
    pub unmatched_target: Vec<usize>,
    pub minimum_score_basis_points: u16,
    pub work: usize,
    pub equivalence_proof: bool,
}
struct Work<'a> {
    used: usize,
    cancel: &'a dyn Fn() -> bool,
}
impl Work<'_> {
    fn step(&mut self, n: usize) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new("cancelled", "version matching cancelled"));
        }
        self.used = self.used.saturating_add(n);
        if self.used > MAX_WORK {
            return Err(Error::new(
                "recognition_limit",
                "comparison work budget exhausted; select a smaller function/block set",
            ));
        }
        Ok(())
    }
}
fn validate_set(functions: &[Entry], work: &mut Work<'_>) -> Result<()> {
    if functions.is_empty() || functions.len() > MAX_FUNCTIONS {
        return Err(Error::new(
            "recognition_limit",
            "compare1..256 functions per side",
        ));
    }
    let mut bytes = 0;
    let mut locations = BTreeSet::new();
    for function in functions {
        work.step(1)?;
        validate(&function.features)?;
        if function.name.is_empty()
            || function.name.len() > 256
            || !locations.insert((
                function.name.clone(),
                function.features.entry.space.clone(),
                function.features.entry.address,
            ))
        {
            return Err(Error::new("recognition_comparison","comparison names must be bounded; identical name/location selections cannot repeat"));
        }
        let first = &functions[0].features;
        if function.features.artifact_sha256 != first.artifact_sha256
            || function.features.mapping_sha256 != first.mapping_sha256
        {
            return Err(Error::new(
                "recognition_comparison",
                "each side must use one exact image/mapping identity",
            ));
        }
        bytes += serde_json::to_vec(&function.features)
            .map_err(|e| Error::new("recognition_encoding", e.to_string()))?
            .len();
        if bytes > MAX_BYTES {
            return Err(Error::new(
                "recognition_limit",
                "comparison feature evidence exceeds32MiB per side",
            ));
        }
    }
    Ok(())
}
pub fn compare(
    source: &[Entry],
    target: &[Entry],
    minimum: u16,
    cancel: &dyn Fn() -> bool,
) -> Result<Report> {
    if minimum > 10000 {
        return Err(Error::new(
            "recognition_score",
            "minimum score must be0..10000",
        ));
    }
    let mut work = Work { used: 0, cancel };
    validate_set(source, &mut work)?;
    validate_set(target, &mut work)?;
    let source_calls = calls(source);
    let target_calls = calls(target);
    let mut candidates = vec![vec![]; target.len()];
    let mut strong = vec![vec![]; target.len()];
    let mut reverse = vec![vec![]; source.len()];
    for (t, right) in target.iter().enumerate() {
        for (s, left) in source.iter().enumerate() {
            work.step(left.features.histogram.len() + right.features.histogram.len())?;
            let score = similarity(&left.features, &right.features)?;
            if score.byte_match || score.strict_match {
                strong[t].push(s);
                reverse[s].push(t);
            }
            if score.score_basis_points >= minimum || score.byte_match || score.strict_match {
                let mut reasons = vec![
                    format!(
                        "{} shared data/control-flow features",
                        score.common_features
                    ),
                    format!(
                        "CFG blocks {}→{}; edges {}→{}",
                        left.features.blocks.len(),
                        right.features.blocks.len(),
                        left.features
                            .blocks
                            .iter()
                            .map(|b| b.successors.len())
                            .sum::<usize>(),
                        right
                            .features
                            .blocks
                            .iter()
                            .map(|b| b.successors.len())
                            .sum::<usize>()
                    ),
                ];
                if score.byte_match {
                    reasons.push("equal reachable instruction bytes".into());
                }
                if score.strict_match {
                    reasons.push("equal complete normalized machine IR; not equivalence".into());
                }
                if !left.features.ir_complete || !right.features.ir_complete {
                    reasons.push("opaque effects: decoded pattern evidence only".into());
                }
                candidates[t].push(Candidate {
                    source: s,
                    score_basis_points: score.score_basis_points,
                    common_features: score.common_features,
                    byte_match: score.byte_match,
                    normalized_match: score.strict_match,
                    ir_complete: left.features.ir_complete && right.features.ir_complete,
                    matched_call_neighbors: 0,
                    reasons,
                });
            }
        }
    }
    let mut anchors: Vec<_> = strong
        .iter()
        .enumerate()
        .map(|(t, values)| {
            values
                .first()
                .copied()
                .filter(|&s| values.len() == 1 && reverse[s].len() == 1 && reverse[s][0] == t)
        })
        .collect();
    let mapped: BTreeMap<_, _> = anchors
        .iter()
        .enumerate()
        .filter_map(|(t, s)| s.map(|s| (s, t)))
        .collect();
    // Equal caller bytes can refer to different callees after a layout change.
    // Confirmed callee contradictions downgrade the caller anchor to review.
    for (t, anchor) in anchors.iter_mut().enumerate() {
        if let Some(s) = *anchor {
            let contradiction = source_calls.iter().filter(|e| e.from == s).any(|e| {
                mapped
                    .get(&e.to)
                    .is_some_and(|to| !target_calls.iter().any(|r| r.from == t && r.to == *to))
            });
            if contradiction {
                *anchor = None;
            }
        }
    }
    let mapped: BTreeMap<_, _> = anchors
        .iter()
        .enumerate()
        .filter_map(|(t, s)| s.map(|s| (s, t)))
        .collect();
    let mut matches = vec![];
    for (t, mut rows) in candidates.into_iter().enumerate() {
        work.step(rows.len())?;
        for row in &mut rows {
            let outgoing = source_calls
                .iter()
                .filter(|e| e.from == row.source)
                .filter(|e| {
                    mapped
                        .get(&e.to)
                        .is_some_and(|to| target_calls.iter().any(|r| r.from == t && r.to == *to))
                })
                .count();
            let incoming = source_calls
                .iter()
                .filter(|e| e.to == row.source)
                .filter(|e| {
                    mapped.get(&e.from).is_some_and(|from| {
                        target_calls.iter().any(|r| r.to == t && r.from == *from)
                    })
                })
                .count();
            row.matched_call_neighbors = outgoing + incoming;
            if row.matched_call_neighbors > 0 {
                row.reasons.push(format!(
                    "{} anchored caller/callee correspondences",
                    row.matched_call_neighbors
                ));
            }
        }
        rows.sort_by(|a, b| {
            b.normalized_match
                .cmp(&a.normalized_match)
                .then_with(|| b.byte_match.cmp(&a.byte_match))
                .then_with(|| b.matched_call_neighbors.cmp(&a.matched_call_neighbors))
                .then_with(|| b.score_basis_points.cmp(&a.score_basis_points))
                .then_with(|| a.source.cmp(&b.source))
        });
        let anchor = anchors[t];
        let tied = rows.len() > 1
            && rows[0].score_basis_points == rows[1].score_basis_points
            && rows[0].normalized_match == rows[1].normalized_match
            && rows[0].byte_match == rows[1].byte_match
            && rows[0].matched_call_neighbors == rows[1].matched_call_neighbors;
        let status = if let Some(s) = anchor {
            if source[s].features.bytes_sha256 == target[t].features.bytes_sha256 {
                "byte_identical"
            } else {
                "normalized_anchor"
            }
        } else if rows.is_empty() {
            "unmatched"
        } else if strong[t].len() > 1 || tied {
            "ambiguous"
        } else {
            "review_candidate"
        };
        matches.push(Match {
            target: t,
            source_anchor: anchor,
            status,
            moved: anchor.is_some_and(|s| source[s].features.entry != target[t].features.entry),
            requires_review: true,
            candidates: rows,
        });
    }
    let source_anchors: BTreeSet<_> = anchors.iter().flatten().copied().collect();
    let mut report = Report {
        schema_version: 1,
        normalization: VERSION,
        sha256: String::new(),
        source: source
            .iter()
            .enumerate()
            .map(|(id, f)| describe(id, f))
            .collect(),
        target: target
            .iter()
            .enumerate()
            .map(|(id, f)| describe(id, f))
            .collect(),
        matches,
        source_calls,
        target_calls,
        unmatched_source: (0..source.len())
            .filter(|s| !source_anchors.contains(s))
            .collect(),
        unmatched_target: anchors
            .iter()
            .enumerate()
            .filter_map(|(t, s)| s.is_none().then_some(t))
            .collect(),
        minimum_score_basis_points: minimum,
        work: work.used,
        equivalence_proof: false,
    };
    report.sha256 = hash(&(
        VERSION,
        &report.source,
        &report.target,
        &report.matches,
        &report.source_calls,
        &report.target_calls,
        minimum,
    ))?;
    Ok(report)
}

#[derive(Debug, Serialize)]
pub struct Block {
    pub id: usize,
    pub at: Location,
    pub instructions: Vec<(Location, String)>,
    pub successors: Vec<usize>,
    pub predecessors: Vec<usize>,
    pub normalized_sha256: String,
    pub bytes_sha256: String,
    pub ir_complete: bool,
}
fn blocks(f: &Features) -> Result<Vec<Block>> {
    f.blocks
        .iter()
        .map(|b| {
            let instructions: Vec<_> = b
                .instructions
                .iter()
                .map(|at| {
                    f.instruction_bytes
                        .iter()
                        .find(|(loc, _)| loc == at)
                        .cloned()
                        .expect("validated instruction evidence")
                })
                .collect();
            let raw: Vec<_> = instructions.iter().map(|(_, bytes)| bytes).collect();
            Ok(Block {
                id: b.id,
                at: b.start.clone(),
                successors: b.successors.clone(),
                predecessors: f
                    .blocks
                    .iter()
                    .filter(|n| n.successors.contains(&b.id))
                    .map(|n| n.id)
                    .collect(),
                normalized_sha256: b.normalized_sha256.clone(),
                bytes_sha256: hash(&raw)?,
                instructions,
                ir_complete: f.ir_complete,
            })
        })
        .collect()
}
#[derive(Debug, Serialize)]
pub struct BlockReport {
    pub normalization: &'static str,
    pub source_entry: Location,
    pub target_entry: Location,
    pub source_artifact_sha256: String,
    pub source_mapping_sha256: String,
    pub target_artifact_sha256: String,
    pub target_mapping_sha256: String,
    pub source: Vec<Block>,
    pub target: Vec<Block>,
    pub matches: Vec<Match>,
    pub unmatched_source: Vec<usize>,
    pub unmatched_target: Vec<usize>,
    pub equivalence_proof: bool,
}
pub fn compare_blocks(
    left: &Features,
    right: &Features,
    minimum: u16,
    cancel: &dyn Fn() -> bool,
) -> Result<BlockReport> {
    validate(left)?;
    validate(right)?;
    if minimum > 10000 {
        return Err(Error::new(
            "recognition_score",
            "minimum score must be0..10000",
        ));
    }
    let source = blocks(left)?;
    let target = blocks(right)?;
    let mut work = Work { used: 0, cancel };
    let mut source_features = vec![];
    let mut target_features = vec![];
    for (function, output) in [(left, &mut source_features), (right, &mut target_features)] {
        for block in &function.blocks {
            let mut h = BTreeMap::new();
            for token in &block.normalized {
                super::fragments(token, "block", &mut h);
            }
            output.push(h);
        }
    }
    let mut rows = vec![vec![]; target.len()];
    let mut strong = vec![vec![]; target.len()];
    let mut reverse = vec![vec![]; source.len()];
    for (t, b) in target.iter().enumerate() {
        for (s, a) in source.iter().enumerate() {
            work.step(source_features[s].len() + target_features[t].len() + 1)?;
            let same_arch = left.architecture == right.architecture;
            let byte_match = same_arch && a.bytes_sha256 == b.bytes_sha256;
            let normalized = same_arch
                && left.ir_complete
                && right.ir_complete
                && a.normalized_sha256 == b.normalized_sha256;
            let degree = a.predecessors.len() == b.predecessors.len()
                && a.successors.len() == b.successors.len();
            if degree && (byte_match || normalized) {
                strong[t].push(s);
                reverse[s].push(t);
            }
            let dot: f64 = source_features[s]
                .iter()
                .map(|(k, n)| *n as f64 * target_features[t].get(k).copied().unwrap_or(0) as f64)
                .sum();
            let norm = |h: &BTreeMap<String, u32>| {
                h.values().map(|n| (*n as f64).powi(2)).sum::<f64>().sqrt()
            };
            let divisor = norm(&source_features[s]) * norm(&target_features[t]);
            let score = if divisor == 0. {
                0
            } else {
                ((dot / divisor).clamp(0., 1.) * 10000.).round() as u16
            };
            if score >= minimum || byte_match || normalized {
                rows[t].push(Candidate {
                    source: s,
                    score_basis_points: score,
                    common_features: source_features[s]
                        .keys()
                        .filter(|k| target_features[t].contains_key(*k))
                        .count(),
                    byte_match,
                    normalized_match: normalized,
                    ir_complete: left.ir_complete && right.ir_complete,
                    matched_call_neighbors: 0,
                    reasons: vec![format!(
                        "predecessors {}→{}; successors {}→{}",
                        a.predecessors.len(),
                        b.predecessors.len(),
                        a.successors.len(),
                        b.successors.len()
                    )],
                });
            }
        }
    }
    let mut anchors: Vec<_> = strong
        .iter()
        .enumerate()
        .map(|(t, s)| {
            s.first()
                .copied()
                .filter(|&id| s.len() == 1 && reverse[id].len() == 1 && reverse[id][0] == t)
        })
        .collect();
    let map: BTreeMap<_, _> = anchors
        .iter()
        .enumerate()
        .filter_map(|(t, s)| s.map(|s| (s, t)))
        .collect();
    for (t, anchor) in anchors.iter_mut().enumerate() {
        if let Some(s) = *anchor {
            if source[s].successors.iter().any(|next| {
                map.get(next)
                    .is_some_and(|to| !target[t].successors.contains(to))
            }) {
                *anchor = None;
            }
        }
    }
    let mut matches = vec![];
    for (t, mut candidates) in rows.into_iter().enumerate() {
        candidates.sort_by(|a, b| {
            b.normalized_match
                .cmp(&a.normalized_match)
                .then_with(|| b.byte_match.cmp(&a.byte_match))
                .then_with(|| b.score_basis_points.cmp(&a.score_basis_points))
                .then_with(|| a.source.cmp(&b.source))
        });
        let anchor = anchors[t];
        matches.push(Match {
            target: t,
            source_anchor: anchor,
            status: if anchor.is_some() {
                "local_block_anchor"
            } else if candidates.is_empty() {
                "unmatched"
            } else if strong[t].len() > 1 {
                "ambiguous"
            } else {
                "review_candidate"
            },
            moved: anchor.is_some_and(|s| source[s].at != target[t].at),
            requires_review: true,
            candidates,
        });
    }
    let used: BTreeSet<_> = anchors.iter().flatten().copied().collect();
    Ok(BlockReport {
        normalization: VERSION,
        source_entry: left.entry.clone(),
        target_entry: right.entry.clone(),
        source_artifact_sha256: left.artifact_sha256.clone(),
        source_mapping_sha256: left.mapping_sha256.clone(),
        target_artifact_sha256: right.artifact_sha256.clone(),
        target_mapping_sha256: right.mapping_sha256.clone(),
        unmatched_source: (0..source.len()).filter(|s| !used.contains(s)).collect(),
        unmatched_target: anchors
            .iter()
            .enumerate()
            .filter_map(|(t, s)| s.is_none().then_some(t))
            .collect(),
        source,
        target,
        matches,
        equivalence_proof: false,
    })
}
