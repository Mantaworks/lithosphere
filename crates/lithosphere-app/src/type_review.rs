//! Shared, read-only type projection. Analyst text never mutates the canonical machine result.
use crate::{
    project::{Field, ProjectInfo},
    review::{Analysis, Cancellation, FunctionReview},
    Inspection,
};
use lithosphere_engine::{
    types::{dwarf, recovery},
    Error, Result,
};
use serde::Serialize;

use lithosphere_engine::{
    abi::Profile,
    ir::Register,
    structure::{AggregateField, AggregateResult},
    types::{declarations, Catalog, Kind},
};

#[derive(Debug, Serialize)]
pub struct ReviewSignature {
    pub declaration: String,
    pub authority: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_registers: Option<(Register, Register)>,
    #[serde(skip)]
    pub(crate) aggregate: bool,
    #[serde(skip)]
    pub(crate) scalar_gpr: bool,
    #[serde(skip)]
    pub(crate) aggregate_result: Option<AggregateResult>,
    #[serde(skip)]
    pub(crate) parameter_names: Vec<Option<String>>,
}

fn display_type(catalog: &Catalog, id: &str, depth: usize) -> Option<String> {
    if depth == 0 {
        return None;
    }
    let ty = catalog.get(id).ok()?;
    if let Some(name) = &ty.name {
        return Some(name.clone());
    }
    match &ty.kind {
        Kind::Void => Some("void".into()),
        Kind::Boolean => Some("bool".into()),
        Kind::Integer { bits, signed } => Some(format!(
            "{}int{bits}_t",
            if *signed == Some(true) { "" } else { "u" }
        )),
        Kind::Pointer { target } => {
            Some(format!("{} *", display_type(catalog, target, depth - 1)?))
        }
        Kind::Qualified { target, qualifiers } => {
            let qualifiers = qualifiers
                .iter()
                .map(|q| format!("{q:?}").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            Some(format!(
                "{qualifiers} {}",
                display_type(catalog, target, depth - 1)?
            ))
        }
        _ => None,
    }
}

fn review_signature(
    catalog: &Catalog,
    signature: &str,
    name: &str,
    authority: &'static str,
    profile: Profile,
) -> Option<ReviewSignature> {
    let Kind::Function {
        result,
        parameters,
        variadic,
        unspecified_parameters,
    } = &catalog.resolve(signature).ok()?.kind
    else {
        return None;
    };
    let return_type = catalog.resolve(result).ok()?;
    let mut args: Vec<_> = parameters
        .iter()
        .map(|p| {
            Some(format!(
                "{}{}",
                display_type(catalog, &p.ty, 12)?,
                p.name
                    .as_ref()
                    .map_or_else(String::new, |n| format!(" {n}"))
            ))
        })
        .collect::<Option<_>>()?;
    if *variadic {
        args.push("...".into());
    }
    if args.is_empty() && !unspecified_parameters {
        args.push("void".into());
    }
    let pair = match &return_type.kind {
        Kind::Aggregate {
            union: false,
            declaration_only: false,
            members,
        } if return_type
            .byte_size
            .is_some_and(|n| (9..=16).contains(&n.0))
            && members
                .iter()
                .any(|m| m.byte_offset.is_some_and(|at| at.0 < 8))
            && members
                .iter()
                .any(|m| m.byte_offset.is_some_and(|at| at.0 >= 8))
            && members.iter().all(|m| {
                if m.bit_size.is_some() {
                    return false;
                }
                let Ok(ty) = catalog.resolve(&m.ty) else {
                    return false;
                };
                let (Some(at), Some(size)) = (m.byte_offset, ty.byte_size) else {
                    return false;
                };
                matches!(
                    ty.kind,
                    Kind::Integer { .. } | Kind::Pointer { .. } | Kind::Boolean
                ) && matches!(size.0, 1 | 2 | 4 | 8)
                    && at.0 % size.0 == 0
                    && at
                        .0
                        .checked_add(size.0)
                        .is_some_and(|end| end <= return_type.byte_size.unwrap().0)
            }) =>
        {
            match profile {
                Profile::Aapcs64 | Profile::DarwinArm64 => Some((Register::X0, Register::X1)),
                Profile::SysvX86_64 | Profile::DarwinX86_64 => Some((Register::Rax, Register::Rdx)),
                _ => None,
            }
        }
        _ => None,
    };
    let result_name = display_type(catalog, result, 12)?;
    let aggregate_result = pair.and_then(|(first, second)| {
        let Kind::Aggregate { members, .. } = &return_type.kind else {
            return None;
        };
        let mut occupied = [false; 16];
        let fields = members
            .iter()
            .map(|member| {
                let ty = catalog.resolve(&member.ty).ok()?;
                let Kind::Integer {
                    bits,
                    signed: Some(signed),
                } = ty.kind
                else {
                    return None;
                };
                let offset = usize::try_from(member.byte_offset?.0).ok()?;
                let size = usize::try_from(ty.byte_size?.0).ok()?;
                if member
                    .data_bit_offset
                    .is_some_and(|at| at.0 != offset as u64 * 8)
                    || usize::from(bits) != size * 8
                    || offset / 8 != (offset + size - 1) / 8
                {
                    return None;
                }
                let bytes = occupied.get_mut(offset..offset + size)?;
                if bytes.iter().any(|&used| used) {
                    return None;
                }
                bytes.fill(true);
                Some(AggregateField {
                    name: member.name.clone()?,
                    register: if offset < 8 { first } else { second },
                    offset: (offset % 8 * 8) as u8,
                    width: bits.try_into().ok()?,
                    signed,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(AggregateResult {
            name: result_name.clone(),
            fields,
        })
    });
    let parameter_names = if matches!(profile, Profile::Aapcs64 | Profile::DarwinArm64)
        && parameters.iter().all(|p| {
            catalog.resolve(&p.ty).is_ok_and(|ty| {
                matches!(
                    ty.kind,
                    Kind::Integer { .. }
                        | Kind::Boolean
                        | Kind::Pointer { .. }
                        | Kind::Enumeration { .. }
                ) && ty.byte_size.is_some_and(|n| n.0 <= 8)
            })
        }) {
        parameters.iter().map(|p| p.name.clone()).collect()
    } else {
        Vec::new()
    };
    Some(ReviewSignature {
        declaration: format!("{result_name} {name}({})", args.join(", ")),
        authority,
        return_registers: pair,
        aggregate: matches!(return_type.kind, Kind::Aggregate { .. }),
        scalar_gpr: matches!(
            return_type.kind,
            Kind::Integer { .. } | Kind::Boolean | Kind::Pointer { .. } | Kind::Enumeration { .. }
        ) && return_type.byte_size.is_some_and(|n| n.0 <= 8),
        aggregate_result,
        parameter_names,
    })
}
#[derive(Debug, Serialize)]
pub struct DebugSummary {
    pub available: bool,
    pub units: usize,
    pub entries: usize,
    pub complete: bool,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub debug: DebugSummary,
    pub recovery: Option<recovery::Recovery>,
    pub source_variables: Vec<dwarf::Variable>,
    pub diagnostics: Vec<Error>,
}
impl Inspection {
    pub(crate) fn source_review_signature(
        &self,
        at: &lithosphere_engine::Location,
        hints: &[recovery::Hint],
        cancel: &Cancellation,
    ) -> Result<Option<ReviewSignature>> {
        cancel.check()?;
        let image = self.image();
        let profile = Profile::for_image(image)?;
        if let Some(hint) = hints.iter().rev().find(|hint| hint.entry == *at) {
            let text = hint.declaration.trim_end();
            let text = if text.ends_with(';') {
                text.to_owned()
            } else {
                format!("{text};")
            };
            let catalog = declarations::parse(&text, profile.data_layout())?;
            let mut funcs = catalog.declarations.iter().filter(|d| {
                !d.typedef
                    && catalog
                        .resolve(&d.ty)
                        .is_ok_and(|t| matches!(t.kind, Kind::Function { .. }))
            });
            if let Some(d) = funcs.next() {
                if funcs.next().is_none() {
                    return Ok(review_signature(
                        &catalog, &d.ty, &d.name, "analyst", profile,
                    ));
                }
            }
            return Err(Error::new(
                "review_signature",
                "expected a single function declaration for the selected entry",
            ));
        }
        if self.pdb().is_none()
            && !image.sections.iter().any(|s| {
                matches!(
                    s.name.as_str(),
                    ".debug_info" | "__debug_info" | ".zdebug_info"
                )
            })
        {
            return Ok(None);
        }
        let debug = self.debug_types(cancel)?;
        let mut defs = debug
            .functions
            .iter()
            .filter(|f| !f.declaration_only && f.ranges.iter().any(|r| r.start == *at));
        let Some(def) = defs.next() else {
            return Ok(None);
        };
        if defs.next().is_some() {
            return Ok(None);
        }
        Ok(def
            .name
            .as_deref()
            .or(def.linkage_name.as_deref())
            .and_then(|name| {
                review_signature(&debug.catalog, &def.signature, name, "imported", profile)
            }))
    }

    pub fn debug_types(&self, cancel: &Cancellation) -> Result<dwarf::DebugInfo> {
        cancel.check()?;
        if let Some(pdb) = self.pdb() {
            return Ok(pdb.debug.clone());
        }
        if self.image().info.format == "pe" {
            let target = lithosphere_engine::abi::Profile::for_image(self.image())?.data_layout();
            let mut catalog = lithosphere_engine::types::Catalog::new(
                format!(
                    "debug:{}:{}",
                    self.image().info.artifact_sha256,
                    target.profile
                ),
                target,
            );
            catalog.diagnostics.push(lithosphere_engine::types::Diagnostic{code:"pdb_not_attached".into(),message:"No matched PDB is attached; recorded debug paths are never opened automatically".into(),type_id:None});
            return Ok(dwarf::DebugInfo {
                artifact_sha256: self.image().info.artifact_sha256.clone(),
                available: false,
                units: 0,
                entries: 0,
                section_bytes: 0,
                catalog,
                functions: vec![],
                variables: vec![],
                scopes: vec![],
            });
        }
        dwarf::import_with_cancel(self.image(), &|| cancel.is_cancelled())
    }
    pub fn review_types(
        &self,
        review: &FunctionReview,
        hints: &[recovery::Hint],
        cancel: &Cancellation,
    ) -> Result<Report> {
        cancel.check()?;
        let mut diagnostics = vec![];
        let debug = if self.image().info.format == "raw" {
            None
        } else {
            match self.debug_types(cancel) {
                Ok(info) => Some(info),
                Err(e) if e.code != "cancelled" => {
                    diagnostics.push(e);
                    None
                }
                Err(e) => return Err(e),
            }
        };
        let summary = debug.as_ref().map_or(
            DebugSummary {
                available: false,
                units: 0,
                entries: 0,
                complete: diagnostics.is_empty(),
            },
            |d| DebugSummary {
                available: d.available,
                units: d.units,
                entries: d.entries,
                complete: d.catalog.complete,
            },
        );
        let Some(analysis) = &review.analysis else {
            if let Some(e) = &review.diagnostic {
                diagnostics.push(e.clone());
            }
            return Ok(Report {
                debug: summary,
                recovery: None,
                source_variables: vec![],
                diagnostics,
            });
        };
        let functions: Vec<_> = match analysis {
            Analysis::Function { function } => vec![function.as_ref()],
            Analysis::Program { program } => program.units.iter().map(|u| &u.function).collect(),
        };
        if let Some(error) = &review.diagnostic {
            diagnostics.push(error.clone());
        }
        let source_functions: std::collections::BTreeSet<_> = debug
            .as_ref()
            .into_iter()
            .flat_map(|d| &d.functions)
            .filter(|d| {
                d.ranges
                    .iter()
                    .any(|r| functions.iter().any(|f| f.entry == r.start))
            })
            .map(|d| d.id.clone())
            .collect();
        let source_variables = debug
            .as_ref()
            .into_iter()
            .flat_map(|d| &d.variables)
            .filter(|v| {
                v.function
                    .as_ref()
                    .is_some_and(|f| source_functions.contains(f))
            })
            .cloned()
            .collect();
        let recovery = recovery::recover(
            &self.image().info.artifact_sha256,
            &functions,
            hints,
            debug.as_ref(),
            &|| cancel.is_cancelled(),
        )?;
        Ok(Report {
            debug: summary,
            recovery: Some(recovery),
            source_variables,
            diagnostics,
        })
    }
}
pub fn project_hints(
    info: &ProjectInfo,
    artifact: &str,
    review: &FunctionReview,
) -> Vec<recovery::Hint> {
    let entries: Vec<_> = match &review.analysis {
        Some(Analysis::Function { function }) => vec![&function.entry],
        Some(Analysis::Program { program }) => {
            program.units.iter().map(|u| &u.function.entry).collect()
        }
        None => vec![&review.entry],
    };
    info.facts
        .iter()
        .filter(|f| {
            f.key.artifact == artifact
                && f.key.field == Field::Type
                && entries.contains(&&f.key.location)
        })
        .filter_map(|f| {
            Some(recovery::Hint {
                entry: f.key.location.clone(),
                declaration: f.value.as_ref()?.as_str()?.to_owned(),
            })
        })
        .collect()
}

pub fn relevant_hints(hints: &[recovery::Hint], review: &FunctionReview) -> Vec<recovery::Hint> {
    let entries: Vec<_> = match &review.analysis {
        Some(Analysis::Function { function }) => vec![&function.entry],
        Some(Analysis::Program { program }) => {
            program.units.iter().map(|u| &u.function.entry).collect()
        }
        None => vec![&review.entry],
    };
    hints
        .iter()
        .filter(|hint| entries.contains(&&hint.entry))
        .cloned()
        .collect()
}
