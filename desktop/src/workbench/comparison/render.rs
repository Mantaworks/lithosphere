use super::*;
fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(text.into())
}
fn status(value: &str) -> &str {
    match value {
        "byte_identical" => "Byte-identical",
        "normalized_anchor" => "Normalized anchor",
        "review_candidate" => "Review candidate",
        "ambiguous" => "Ambiguous",
        _ => "Unmatched",
    }
}
fn value(text: &Option<Value>) -> String {
    text.as_ref().map_or("No analyst fact".into(), |v| {
        v.as_str().map_or_else(|| v.to_string(), str::to_owned)
    })
}
impl Workbench {
    fn comparison_target_picker(&self, cx: &mut Context<Self>) -> AnyElement {
        let info = self.comparison.info.clone();
        let selected = self.comparison.target.as_ref();
        let name = info
            .as_ref()
            .and_then(|i| i.artifacts.iter().find(|a| Some(&a.id) == selected))
            .map_or("Target image".into(), |a| format!("Target · {}", a.name));
        let owner = cx.entity().downgrade();
        Button::new("comparison-target")
            .label(name)
            .accessibility_label("Choose comparison target image")
            .ghost()
            .small()
            .disabled(self.data.mutating)
            .dropdown_menu(move |mut menu, _, _| {
                if let Some(info) = &info {
                    for artifact in &info.artifacts {
                        let owner = owner.clone();
                        let id = artifact.id.clone();
                        menu = menu.item(
                            PopupMenuItem::new(format!(
                                "{} · {}",
                                artifact.name,
                                &artifact.id[..artifact.id.len().min(12)]
                            ))
                            .on_click(move |_, _, app| {
                                let _ = owner.update(app, |this, cx| {
                                    if this.data.mutating {
                                        return;
                                    }
                                    this.comparison.target = Some(id.clone());
                                    this.comparison.result = None;
                                    this.comparison.pair = None;
                                    this.comparison.preview = None;
                                    this.comparison.last_commit = None;
                                    this.error = None;
                                    cx.notify();
                                });
                            }),
                        );
                    }
                }
                menu
            })
            .into_any_element()
    }
    fn comparison_source_picker(&self, cx: &mut Context<Self>) -> AnyElement {
        let result = self.comparison.result.clone();
        let target = self.comparison.target_function;
        let count = result
            .as_ref()
            .and_then(|r| r.report.matches.iter().find(|m| m.target == target))
            .map_or(0, |m| m.candidates.len());
        let owner = cx.entity().downgrade();
        Button::new("comparison-source")
            .label(format!("Source alternatives ({count})"))
            .accessibility_label("Review source alternative")
            .ghost()
            .small()
            .disabled(self.data.mutating || count == 0)
            .dropdown_menu(move |mut menu, _, _| {
                if let Some(result) = &result
                    && let Some(matched) = result.report.matches.iter().find(|m| m.target == target)
                {
                    for candidate in &matched.candidates {
                        let owner = owner.clone();
                        let source = candidate.source;
                        let function = &result.report.source[source];
                        menu = menu.item(
                            PopupMenuItem::new(format!(
                                "{} · {} · score {} / 10000{}{}",
                                function.name,
                                function.entry.address,
                                candidate.score_basis_points,
                                if candidate.byte_match {
                                    " · bytes"
                                } else {
                                    ""
                                },
                                if candidate.normalized_match {
                                    " · normalized"
                                } else {
                                    ""
                                }
                            ))
                            .on_click(move |_, _, app| {
                                let _ = owner.update(app, |this, cx| {
                                    this.comparison_select_source(source, cx)
                                });
                            }),
                        );
                    }
                }
                menu
            })
            .into_any_element()
    }
    fn comparison_functions(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(result) = self.comparison.result.clone() else {
            return div().into_any_element();
        };
        let length = result.report.target.len();
        let selected = self.comparison.target_function;
        let disabled = self.data.mutating;
        let list = uniform_list(
            "comparison-functions",
            length,
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|id| {
                        let function = &result.report.target[id];
                        let matched = result.report.matches.iter().find(|m| m.target == id);
                        let state = matched.map_or("Unmatched", |m| status(m.status));
                        Button::new(("comparison-function", id))
                            .label(function.name.clone())
                            .accessibility_label(format!("Review {} · {}", function.name, state))
                            .ghost()
                            .small()
                            .w_full()
                            .selected(id == selected)
                            .disabled(disabled)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.comparison_select_target(id, cx)
                            }))
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .size_full();
        div()
            .w(px(176.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(rgb(PANEL))
            .p_2()
            .child(label(format!("Target functions · {length}")))
            .child(div().flex_1().min_h_0().mt_2().child(list))
            .into_any_element()
    }
    fn comparison_code(&self, source: bool, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.comparison;
        let Some(result) = &state.result else {
            return div().into_any_element();
        };
        let function = if source {
            state
                .source_function
                .and_then(|s| result.report.source.get(s))
        } else {
            result.report.target.get(state.target_function)
        };
        let artifact = if source {
            &result.source_artifact
        } else {
            &result.target_artifact
        };
        let name = state
            .info
            .as_ref()
            .and_then(|i| i.artifacts.iter().find(|a| a.id == *artifact))
            .map_or(artifact.as_str(), |a| a.name.as_str());
        let identity = format!(
            "{} image {name}, artifact {artifact}, index source revision {}, current facts revision {}",
            if source { "Source" } else { "Target" },
            result.source_revision,
            state
                .info
                .as_ref()
                .map_or(result.target_revision, |i| i.revision)
        );
        let title = function.map_or("No source candidate".into(), |f| {
            format!("{} · {}:{}", f.name, f.entry.space, f.entry.address)
        });
        let rows = state.pair.as_ref().map(|p| {
            if source {
                p.source.clone()
            } else {
                p.target.clone()
            }
        });
        let mut pane = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .px_3()
                    .py_2()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .id(if source {
                                "comparison-source-identity"
                            } else {
                                "comparison-target-identity"
                            })
                            .role(Role::Label)
                            .aria_label(SharedString::from(identity))
                            .text_size(px(11.))
                            .text_color(rgb(MUTED))
                            .child(format!(
                                "{} · {name} · {}",
                                if source { "Source" } else { "Target" },
                                &artifact[..artifact.len().min(12)]
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .child(title),
                    ),
            );
        if let Some(rows) = rows {
            let width =
                (rows.iter().map(|s| s.len()).max().unwrap_or(0) as f32 * 6.7 + 24.).max(400.);
            let list = uniform_list(
                if source {
                    "comparison-source-code"
                } else {
                    "comparison-target-code"
                },
                rows.len(),
                cx.processor(move |_, range: std::ops::Range<usize>, _, _| {
                    range
                        .map(|id| {
                            div()
                                .id((if source { "source-line" } else { "target-line" }, id))
                                .role(Role::Label)
                                .aria_label(SharedString::from(rows[id].clone()))
                                .h(px(21.))
                                .px_3()
                                .font_family("Menlo")
                                .text_size(px(10.5))
                                .child(rows[id].clone())
                        })
                        .collect::<Vec<_>>()
                }),
            )
            .h_full()
            .w(px(width));
            pane = pane.child(
                div()
                    .id(if source {
                        "source-code-scroll"
                    } else {
                        "target-code-scroll"
                    })
                    .flex_1()
                    .min_h_0()
                    .overflow_x_scroll()
                    .child(list),
            );
        } else {
            pane =
                pane.child(label("Select a function pair to inspect original instructions").p_3());
        }
        pane.into_any_element()
    }
    fn comparison_transfer_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.comparison;
        let disabled = self.data.mutating || matches!(self.gate.state, JobState::Running(_));
        let mut fields = div().flex().items_center().gap_1().child(label("Transfer"));
        for (field, name) in [
            (TransferField::Name, "Name"),
            (TransferField::Comment, "Comment"),
            (TransferField::Type, "Type"),
        ] {
            fields = fields.child(
                command(name)
                    .label(format!(
                        "{}{name}",
                        if state.fields.contains(&field) {
                            "✓ "
                        } else {
                            ""
                        }
                    ))
                    .selected(state.fields.contains(&field))
                    .disabled(disabled)
                    .accessibility_label(format!(
                        "Transfer {name} · {}",
                        if state.fields.contains(&field) {
                            "selected"
                        } else {
                            "not selected"
                        }
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.comparison.fields.contains(&field) {
                            this.comparison.fields.retain(|f| *f != field);
                        } else {
                            this.comparison.fields.push(field);
                        }
                        this.comparison.preview = None;
                        cx.notify();
                    })),
            );
        }
        let mut panel = div()
            .flex_shrink_0()
            .px_3()
            .py_2()
            .flex()
            .flex_col()
            .gap_2()
            .bg(rgb(0x202023))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(fields)
                    .child(div().flex_1())
                    .child(
                        command("Preview transfer")
                            .disabled(
                                disabled
                                    || state.fields.is_empty()
                                    || state.source_function.is_none(),
                            )
                            .on_click(cx.listener(|this, _, _, cx| this.comparison_preview(cx))),
                    ),
            );
        if let Some(preview) = state.preview.clone() {
            let mut facts = div()
                .id("transfer-preview-facts")
                .max_h(px(160.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2();
            for (id, fact) in preview.facts.iter().enumerate() {
                let field = format!("{:?}", fact.source_key.field);
                let before = value(&fact.target_value);
                let after = value(&fact.source_value);
                let description = format!(
                    "{field} · {} · Source: {after} · Target before: {before}",
                    fact.status
                );
                facts = facts.child(
                    div()
                        .id(("transfer-fact", id))
                        .role(Role::Label)
                        .aria_label(SharedString::from(description))
                        .flex()
                        .gap_3()
                        .text_size(px(11.))
                        .child(
                            div()
                                .w(px(94.))
                                .flex_shrink_0()
                                .text_color(rgb(MUTED))
                                .child(format!("{field} · {}", fact.status)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(after.chars().take(500).collect::<String>()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(MUTED))
                                .child(before.chars().take(500).collect::<String>()),
                        ),
                );
            }
            panel = panel
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .text_size(px(10.))
                        .text_color(rgb(MUTED))
                        .child(div().w(px(94.)))
                        .child(div().flex_1().child("Source fact → target"))
                        .child(div().flex_1().child("Current target fact")),
                )
                .child(facts)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(label(format!(
                            "{} changes · {} conflicts · reviewed facts, not equivalence",
                            preview.changes, preview.conflicts
                        )))
                        .child(div().flex_1())
                        .child(
                            command(if preview.conflicts > 0 {
                                "Replace selected conflicts"
                            } else {
                                "Apply selected facts"
                            })
                            .disabled(disabled || preview.changes == 0)
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.comparison_apply(preview.conflicts > 0, cx)
                                },
                            )),
                        ),
                );
        }
        if let Some(notice) = &state.notice {
            panel = panel.child(label(notice.clone()));
        }
        panel.into_any_element()
    }
    pub(in crate::workbench) fn comparison_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.comparison;
        let disabled = self.data.mutating || matches!(self.gate.state, JobState::Running(_));
        let mut controls = div()
            .px_3()
            .py_2()
            .flex()
            .items_center()
            .gap_2()
            .child(self.comparison_target_picker(cx))
            .child(
                command("Load comparison…")
                    .disabled(disabled || state.info.is_none())
                    .on_click(cx.listener(|this, _, _, cx| this.comparison_choose(cx))),
            )
            .child(
                command("Compare versions")
                    .disabled(disabled || state.request.is_none())
                    .on_click(cx.listener(|this, _, _, cx| this.comparison_run(cx))),
            )
            .child(div().flex_1());
        if let Some(revision) = state.last_commit {
            controls = controls.child(command("Undo transfer").disabled(disabled).on_click(
                cx.listener(move |this, _, _, cx| {
                    if let Some(target) = this.comparison.target.clone() {
                        this.comparison_job(Job::Undo { target, revision }, cx);
                    }
                }),
            ));
        }
        let mut body = div()
            .id("comparison-workbench")
            .role(Role::Group)
            .aria_label("Version comparison workbench")
            .size_full()
            .flex()
            .flex_col()
            .child(controls);
        if let Some(result) = &state.result {
            let matched = result
                .report
                .matches
                .iter()
                .find(|m| m.target == state.target_function);
            let summary = matched.map_or("Unmatched".into(), |m| {
                format!(
                    "{} · {} alternatives · {}",
                    status(m.status),
                    m.candidates.len(),
                    if state.explicit_pair {
                        "Explicit pair review"
                    } else {
                        "Unique anchor required for transfer"
                    }
                )
            });
            let block_summary = state.pair.as_ref().map_or(String::new(), |p| {
                format!(
                    "{} / {} target blocks anchored",
                    p.blocks
                        .report
                        .matches
                        .iter()
                        .filter(|m| m.source_anchor.is_some())
                        .count(),
                    p.blocks.report.target.len()
                )
            });
            body = body
                .child(
                    div()
                        .px_3()
                        .pb_2()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(label(summary))
                        .child(self.comparison_source_picker(cx))
                        .child(div().flex_1())
                        .child(label(block_summary)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .flex()
                        .child(self.comparison_functions(cx))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_h_0()
                                        .flex()
                                        .child(self.comparison_code(true, cx))
                                        .child(self.comparison_code(false, cx)),
                                )
                                .child(self.comparison_transfer_panel(cx)),
                        ),
                );
        } else {
            body=body.child(div().flex_1().p_4().flex().flex_col().gap_2()
                .child(div().text_size(px(14.)).child("Compare library versions"))
                .child(label("Choose a target image and load a comparison prepared through the CLI or agent."))
                .child(label("The manifest selects a versioned source index and bounded target functions. Matching preserves alternatives; transferring facts always requires review."))
                .when_some(state.manifest.clone(),|pane,path|pane.child(label(format!("Ready · {}",path.file_name().unwrap_or_default().to_string_lossy())))));
        }
        body.into_any_element()
    }
}
