//! Prepare bounded, virtualized type evidence off the UI thread.
use lithosphere_app::type_review::Report;
use lithosphere_engine::{
    Location,
    types::{Catalog, Kind, Qualifier, TypeId},
};
use std::collections::BTreeMap;
pub type Row = (String, Vec<Location>);
fn label(catalogs: &BTreeMap<String, Catalog>, id: &str, depth: usize) -> String {
    if depth > 8 {
        return "…".into();
    }
    let Some((catalog, t)) = catalogs
        .values()
        .find_map(|c| c.types.get(id).map(|t| (c, t)))
    else {
        return "unavailable type".into();
    };
    if let Kind::Function {
        result,
        parameters,
        variadic,
        ..
    } = &t.kind
    {
        let mut args = parameters
            .iter()
            .map(|p| {
                format!(
                    "{}{}",
                    label(catalogs, &p.ty, depth + 1),
                    p.name
                        .as_ref()
                        .map_or(String::new(), |name| format!(" {name}"))
                )
            })
            .collect::<Vec<_>>();
        if *variadic {
            args.push("…".into());
        }
        return format!(
            "{} {}({})",
            label(catalogs, result, depth + 1),
            t.name
                .as_deref()
                .or_else(|| catalog
                    .declarations
                    .iter()
                    .find(|d| d.ty == id && !d.typedef)
                    .map(|d| d.name.as_str()))
                .unwrap_or("function"),
            args.join(", ")
        );
    }
    if let Some(name) = &t.name {
        return name.clone();
    }
    match &t.kind {
        Kind::Void => "void".into(),
        Kind::Boolean => "bool".into(),
        Kind::Integer { bits, signed } => format!(
            "{}{}",
            match signed {
                Some(true) => "int",
                Some(false) => "uint",
                None => "bits",
            },
            bits
        ),
        Kind::Float { bits } => format!("float{bits}"),
        Kind::Pointer { target } => format!("{} *", label(catalogs, target, depth + 1)),
        Kind::Qualified { target, qualifiers } => format!(
            "{} {}",
            qualifiers
                .iter()
                .map(|q| match q {
                    Qualifier::Const => "const",
                    Qualifier::Volatile => "volatile",
                    Qualifier::Restrict => "restrict",
                    Qualifier::Atomic => "atomic",
                })
                .collect::<Vec<_>>()
                .join(" "),
            label(catalogs, target, depth + 1)
        ),
        Kind::Alias { target } => label(catalogs, target, depth + 1),
        Kind::Array { element, count } => format!(
            "{}[{}]",
            label(catalogs, element, depth + 1),
            count.map_or("?".into(), |n| n.0.to_string())
        ),
        Kind::Aggregate { union, members, .. } => format!(
            "{} ({} members)",
            if *union { "union" } else { "struct" },
            members.len()
        ),
        Kind::Enumeration { .. } => "enum".into(),
        Kind::Opaque { .. } => "unknown".into(),
        Kind::Function { .. } => unreachable!(),
    }
}
fn push(rows: &mut Vec<Row>, text: impl Into<String>, locations: Vec<Location>) {
    if rows.len() < 4095 {
        let text = text.into();
        let line = if text.chars().count() > 4096 {
            format!("{}…", text.chars().take(4096).collect::<String>())
        } else {
            text
        };
        rows.push((line, locations));
    }
}
pub fn prepare(report: &Report) -> Vec<Row> {
    let mut rows = vec![];
    push(
        &mut rows,
        if report.debug.available {
            format!(
                "Debug info: {} entries · {} units · {}",
                report.debug.entries,
                report.debug.units,
                if report.debug.complete {
                    "imported"
                } else {
                    "partial"
                }
            )
        } else {
            "Debug info: unavailable in this artifact".into()
        },
        vec![],
    );
    for error in &report.diagnostics {
        push(
            &mut rows,
            if error.code == "partial_program" {
                format!("Partial program: {}", error.message)
            } else {
                format!("Type evidence unavailable: {error}")
            },
            vec![],
        );
    }
    let Some(r) = &report.recovery else {
        return rows;
    };
    push(
        &mut rows,
        format!(
            "Propagation: {} · {} work items",
            if r.complete { "converged" } else { "partial" },
            r.work_items
        ),
        vec![],
    );
    if !r.conflicts.is_empty() {
        push(
            &mut rows,
            format!(
                "{} type conflict{} · source declarations retained",
                r.conflicts.len(),
                if r.conflicts.len() == 1 { "" } else { "s" }
            ),
            vec![],
        );
        for conflict in r.conflicts.iter().take(8) {
            push(
                &mut rows,
                format!(
                    "Review {}: {}",
                    conflict.entry.address,
                    if conflict.code == "observed_width_exceeds_declaration" {
                        "input requirement exceeds declaration".into()
                    } else {
                        conflict.code.replace('_', " ")
                    }
                ),
                vec![],
            );
        }
        push(
            &mut rows,
            "Compare signatures below; correct or undo the analyst declaration.",
            vec![],
        );
    }
    for diagnostic in &r.diagnostics {
        push(&mut rows, format!("Diagnostic: {diagnostic}"), vec![]);
    }
    for (index, function) in r.functions.iter().enumerate() {
        push(&mut rows, "", vec![]);
        push(
            &mut rows,
            format!(
                "{}{} at {}",
                if index == 0 {
                    "Selected function: "
                } else {
                    "Callee: "
                },
                function
                    .source_name
                    .as_deref()
                    .unwrap_or("generated function"),
                function.entry.address
            ),
            vec![function.entry.clone()],
        );
        let mut layouts = std::collections::BTreeSet::<TypeId>::new();
        for signature in &function.signatures {
            push(
                &mut rows,
                format!(
                    "{:?} signature: {}",
                    signature.authority,
                    label(&r.catalogs, &signature.ty, 0)
                ),
                vec![],
            );
            if let Some(text) = &signature.authored {
                for line in text.lines().take(256) {
                    push(&mut rows, format!("  Authored: {line}"), vec![]);
                }
            }
            if let Some(message) = &signature.binding_diagnostic {
                push(&mut rows, format!("  Partial binding: {message}"), vec![]);
            }
            for binding in &signature.bindings {
                layouts.insert(binding.ty.clone());
                push(
                    &mut rows,
                    format!(
                        "  {}: {} → {} {}",
                        binding.name.as_deref().unwrap_or("unnamed parameter"),
                        label(&r.catalogs, &binding.ty, 0),
                        binding.storage,
                        binding
                            .pieces
                            .iter()
                            .map(|p| format!(
                                "{:?}[{}..{}]",
                                p.register,
                                p.value_bit_offset,
                                p.value_bit_offset + p.bits
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    vec![],
                );
            }
        }
        for ty in layouts {
            let Some(c) = r.catalogs.values().find(|c| c.types.contains_key(&ty)) else {
                continue;
            };
            let Ok(t) = c.resolve(&ty) else {
                continue;
            };
            if let Kind::Aggregate { members, .. } = &t.kind {
                if let Ok(Some(layout)) = c.layout(&ty) {
                    push(
                        &mut rows,
                        format!(
                            "Layout {}: {} bytes · alignment {}",
                            label(&r.catalogs, &ty, 0),
                            layout.size.0,
                            layout
                                .alignment
                                .map_or("not supplied".into(), |a| a.0.to_string())
                        ),
                        vec![],
                    );
                }
                for member in members.iter().take(128) {
                    push(
                        &mut rows,
                        format!(
                            "  {} at {}: {}{}",
                            member.name.as_deref().unwrap_or("anonymous"),
                            member
                                .byte_offset
                                .map_or("unknown".into(), |o| o.to_string()),
                            label(&r.catalogs, &member.ty, 0),
                            member
                                .bit_size
                                .map_or(String::new(), |b| format!(" · {b} bits"))
                        ),
                        vec![],
                    );
                }
            }
        }
        for input in &function.inputs {
            push(
                &mut rows,
                format!(
                    "Input {:?}: {} bits required{}{}{}",
                    input.register,
                    input.required_bits,
                    if input.used_as_address {
                        " · address use"
                    } else {
                        ""
                    },
                    if input.signed_operations {
                        " · signed operations"
                    } else {
                        ""
                    },
                    if input.unsigned_operations {
                        " · unsigned operations"
                    } else {
                        ""
                    }
                ),
                input
                    .evidence
                    .iter()
                    .take(1)
                    .map(|s| s.location.clone())
                    .collect(),
            );
            for claim in &input.claims {
                push(
                    &mut rows,
                    format!(
                        "  {:?}: {} ({})",
                        claim.authority,
                        label(&r.catalogs, &claim.ty, 0),
                        claim.reason
                    ),
                    vec![],
                );
            }
        }
        for call in &function.calls {
            push(
                &mut rows,
                format!(
                    "Call at {} → {}{}",
                    call.source.location.address,
                    call.target.as_ref().map_or_else(
                        || {
                            if call.complete_targets {
                                format!("{} finite targets", call.target_count)
                            } else {
                                "unresolved".into()
                            }
                        },
                        |at| at.address.to_string()
                    ),
                    if call.summary_available {
                        ""
                    } else {
                        " · conservative inputs"
                    }
                ),
                vec![call.source.location.clone()],
            );
            if call.omitted_candidates != 0 {
                push(
                    &mut rows,
                    format!(
                        "  {} candidate contracts omitted by analysis budget",
                        call.omitted_candidates
                    ),
                    vec![],
                );
            }
            // The aggregate argument list is useful for a single target. With
            // multiple targets, keep each contract beside its owning target.
            let single_arguments = if call.candidates.len() <= 1 {
                call.arguments.as_slice()
            } else {
                &[]
            };
            for arg in single_arguments {
                for claim in &arg.claims {
                    push(
                        &mut rows,
                        format!(
                            "  {:?} value_{}: {:?} {}",
                            arg.register,
                            arg.value,
                            claim.authority,
                            label(&r.catalogs, &claim.ty, 0)
                        ),
                        vec![],
                    );
                }
            }
            for candidate in &call.candidates {
                if call.candidates.len() > 1 {
                    push(
                        &mut rows,
                        format!(
                            "  Target {}{}",
                            candidate.target.address,
                            if candidate.summary_available {
                                ""
                            } else {
                                " · unavailable, conservative inputs"
                            }
                        ),
                        vec![call.source.location.clone()],
                    );
                    for arg in &candidate.arguments {
                        push(
                            &mut rows,
                            format!("    {:?} ← value_{}", arg.register, arg.value),
                            vec![call.source.location.clone()],
                        );
                        for claim in &arg.claims {
                            push(
                                &mut rows,
                                format!(
                                    "      {:?} {}",
                                    claim.authority,
                                    label(&r.catalogs, &claim.ty, 0)
                                ),
                                vec![],
                            );
                        }
                    }
                }
                for claim in &candidate.return_claims {
                    push(
                        &mut rows,
                        format!(
                            "    Return: {:?} {}",
                            claim.authority,
                            label(&r.catalogs, &claim.ty, 0)
                        ),
                        vec![],
                    );
                }
            }
        }
        for tail in &function.tail_transfers {
            push(
                &mut rows,
                format!(
                    "Tail transfer at {} · machine frame {}",
                    tail.source.location.address,
                    if tail.frame.compatible {
                        "compatible"
                    } else {
                        "not established"
                    }
                ),
                vec![tail.source.location.clone()],
            );
            push(
                &mut rows,
                format!(
                    "  Entry RSP {} · return slot {}",
                    tail.frame
                        .stack_pointer_offset
                        .as_deref()
                        .unwrap_or("unknown"),
                    if tail.frame.return_slot == "proven_unchanged" {
                        "unchanged"
                    } else {
                        "not proven"
                    }
                ),
                vec![],
            );
            if !tail.frame.unproven_registers.is_empty() {
                push(
                    &mut rows,
                    format!(
                        "  Preserved-register identity not proven: {:?}",
                        tail.frame.unproven_registers
                    ),
                    vec![],
                );
            }
            for candidate in &tail.candidates {
                push(
                    &mut rows,
                    format!(
                        "  Target {}{}",
                        candidate.target.address,
                        if candidate.summary_available {
                            ""
                        } else {
                            " · unavailable, conservative inputs"
                        }
                    ),
                    vec![tail.source.location.clone()],
                );
                for argument in &candidate.arguments {
                    for claim in &argument.claims {
                        push(
                            &mut rows,
                            format!(
                                "    {:?} value_{}: {:?} {}",
                                argument.register,
                                argument.value,
                                claim.authority,
                                label(&r.catalogs, &claim.ty, 0)
                            ),
                            vec![],
                        );
                    }
                }
                for claim in &candidate.return_claims {
                    push(
                        &mut rows,
                        format!(
                            "    Return: {:?} {}",
                            claim.authority,
                            label(&r.catalogs, &claim.ty, 0)
                        ),
                        vec![],
                    );
                }
            }
        }
        if index == 0 {
            for access in function.accesses.iter().take(64) {
                push(
                    &mut rows,
                    format!(
                        "{} {} bits: base {} offset {}{}",
                        if access.write { "Store" } else { "Load" },
                        access.width,
                        access
                            .base_register
                            .map_or("unresolved".into(), |r| format!("{r:?}")),
                        access.byte_offset.as_deref().unwrap_or("unknown"),
                        access.index_scale.map_or(String::new(), |s| format!(
                            " · index value_{} × {}",
                            access.index_value.unwrap_or(0),
                            s.0
                        ))
                    ),
                    access
                        .evidence
                        .iter()
                        .take(1)
                        .map(|s| s.location.clone())
                        .collect(),
                );
            }
            for local in function.locals.iter().take(64) {
                push(
                    &mut rows,
                    format!(
                        "{}: entry RSP {} · {} bits{}",
                        local.name,
                        local.byte_offset,
                        local.width,
                        local
                            .saved_register
                            .map_or(String::new(), |r| format!(" · saved {r:?}"))
                    ),
                    local
                        .reads
                        .iter()
                        .chain(&local.writes)
                        .take(1)
                        .map(|s| s.location.clone())
                        .collect(),
                );
            }
            for value in function.values.iter().take(64) {
                push(
                    &mut rows,
                    format!(
                        "{}: {} bits · unsigned range {}..{}",
                        value.name, value.width, value.known.unsigned_min, value.known.unsigned_max
                    ),
                    value
                        .evidence
                        .iter()
                        .take(1)
                        .map(|s| s.location.clone())
                        .collect(),
                );
            }
            if function.values.len() > 64 {
                push(
                    &mut rows,
                    format!(
                        "{} more value facts available through types.inspect pagination",
                        function.values.len() - 64
                    ),
                    vec![],
                );
            }
        }
    }
    for variable in report.source_variables.iter().take(128) {
        push(
            &mut rows,
            format!(
                "Imported {} {}: {} · {}",
                if variable.parameter {
                    "parameter"
                } else {
                    "local"
                },
                variable.name.as_deref().unwrap_or("unnamed"),
                label(&r.catalogs, &variable.ty, 0),
                if variable.locations.is_empty() {
                    "location unavailable"
                } else {
                    "scoped location evidence"
                }
            ),
            vec![],
        );
        for location in variable.locations.iter().take(4) {
            push(
                &mut rows,
                format!(
                    "  {} · {}",
                    location
                        .range
                        .as_ref()
                        .map_or("containing scope".into(), |range| format!(
                            "{}..{}",
                            range.start.address, range.end
                        )),
                    location
                        .operations
                        .iter()
                        .map(|op| format!("{op:?}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                vec![],
            );
        }
    }
    for conflict in &r.conflicts {
        push(
            &mut rows,
            format!(
                "Conflict at {}: {}",
                conflict.entry.address, conflict.message
            ),
            vec![],
        );
        push(&mut rows, format!("  {}", conflict.action), vec![]);
    }
    for limitation in &r.limitations {
        push(&mut rows, format!("Scope: {limitation}"), vec![]);
    }
    if rows.len() == 4095 {
        rows.push((
            "Type view row limit reached; inspect the paged headless result for remaining evidence"
                .into(),
            vec![],
        ));
    }
    rows
}
