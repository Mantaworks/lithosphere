use super::*;
fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(text.into())
}
fn text(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Stateful<Div> {
    let text = text.into();
    div()
        .id(id)
        .role(Role::Label)
        .aria_label(text.clone())
        .text_size(px(12.))
        .child(text)
}
fn section(title: &'static str) -> Div {
    div()
        .mt_3()
        .mb_1()
        .font_weight(FontWeight::MEDIUM)
        .child(title)
}
fn hex_preview(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .take(128)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}
impl Workbench {
    fn language_family_picker(&self, cx: &mut Context<Self>) -> AnyElement {
        let owner = cx.entity().downgrade();
        Button::new("language-family")
            .label(self.languages.family.label())
            .accessibility_label("Choose language family")
            .ghost()
            .small()
            .dropdown_menu(move |mut menu, _, _| {
                for family in Family::ALL {
                    let owner = owner.clone();
                    menu = menu.item(PopupMenuItem::new(family.label()).on_click(
                        move |_, _, app| {
                            let _ = owner.update(app, |this, cx| {
                                this.languages.family = family;
                                this.language_load(0, cx);
                            });
                        },
                    ));
                }
                menu
            })
            .into_any_element()
    }
    fn language_location(&self, id: usize, at: &Location, cx: &mut Context<Self>) -> AnyElement {
        let code = self
            .index
            .as_ref()
            .is_some_and(|index| index.function_at(at).is_some());
        let target = at.clone();
        Button::new(("language-location", id))
            .justify_start()
            .label(format!(
                "{} · {}:{}",
                if code { "Assembly" } else { "Hex" },
                at.space,
                at.address
            ))
            .accessibility_label(format!(
                "Inspect original {} at {}:{}",
                if code { "assembly" } else { "bytes" },
                at.space,
                at.address
            ))
            .ghost()
            .small()
            .on_click(
                cx.listener(move |this, _, w, cx| this.language_jump(target.clone(), code, w, cx)),
            )
            .into_any_element()
    }
    fn language_detail(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(result) = &self.languages.result else {
            return label(if matches!(self.gate.state, JobState::Running(_)) {
                "Inspecting language metadata…"
            } else {
                "Choose a language or retry inspection"
            })
            .p_4()
            .into_any_element();
        };
        let Some(record) = result.page.items.get(self.languages.selected) else {
            return label("No matching records. Clear the filter or choose another language; profile limitations appear above.").p_4().into_any_element();
        };
        let mut body = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_4()
            .child(
                text("language-record-name", record.name.clone())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(14.)),
            )
            .child(label(format!(
                "{} · {} · {}",
                record.language, record.kind, record.status
            )))
            .child(label(record.profile.clone()));
        if let Some(at) = &record.at {
            body = body.child(self.language_location(0, at, cx));
        }
        for (id, (key, value)) in record.details.iter().enumerate() {
            body = body.child(text(
                ("language-field", id),
                format!("{} · {value}", key.replace('_', " ")),
            ));
        }
        if !record.related.is_empty() {
            body = body.child(section("Relationships"));
        }
        for (id, related) in record.related.iter().enumerate() {
            body = body.child(text(
                ("language-relation", id),
                format!(
                    "{}{}",
                    related.relation.replace('_', " "),
                    related
                        .name
                        .as_ref()
                        .map_or(String::new(), |name| format!(" · {name}"))
                ),
            ));
            if let Some(at) = &related.at {
                body = body.child(self.language_location(id + 1, at, cx));
            }
        }
        if !record.evidence.is_empty() {
            body = body.child(section("Original evidence"));
        }
        // Put the target's original machine bytes before companion provenance.
        // The compiler's complete evidence remains available below it.
        let evidence = record.evidence.iter().enumerate();
        for (id, evidence) in evidence
            .clone()
            .filter(|(_, e)| e.source != "dwarf_file_bytes")
            .chain(evidence.filter(|(_, e)| e.source == "dwarf_file_bytes"))
        {
            let companion = evidence.source == "dwarf_file_bytes";
            body = body.child(label(format!(
                "{} · {}",
                if companion { "Companion" } else { "Target" },
                evidence.source
            )));
            if let Some(symbol) = &evidence.original_symbol {
                body = body.child(
                    text(("language-symbol", id), symbol.clone())
                        .aria_label(format!("Original symbol: {symbol}"))
                        .font_family("Menlo")
                        .text_size(px(10.5)),
                );
            }
            if let Some(at) = &evidence.at {
                if companion {
                    body = body.child(label(format!("Companion {}:{}", at.space, at.address)));
                } else {
                    body =
                        body.child(self.language_location(record.related.len() + id + 1, at, cx));
                }
            }
            if let Some(hex) = &evidence.hex {
                body = body
                    .child(
                        text(("language-hex", id), hex_preview(hex))
                            .aria_label(format!(
                                "{} {}, {} bytes{}: {}",
                                if companion { "Companion" } else { "Target" },
                                evidence.source,
                                hex.len() / 2,
                                evidence.at.as_ref().map_or(String::new(), |at| format!(
                                    " at {}:{}",
                                    at.space, at.address
                                )),
                                hex_preview(hex)
                            ))
                            .font_family("Menlo")
                            .text_size(px(10.5)),
                    )
                    .child(label(format!(
                        "{} bytes{}",
                        hex.len() / 2,
                        if hex.len() > 256 {
                            " · first 128 shown"
                        } else {
                            ""
                        }
                    )));
            }
        }
        if !record.limitations.is_empty() {
            body = body.child(section("Limitations"));
        }
        for (id, limitation) in record.limitations.iter().enumerate() {
            body = body.child(text(("language-limitation", id), limitation.clone()));
        }
        div()
            .id(("language-detail", self.languages.selected))
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .child(body)
            .into_any_element()
    }
    pub(in crate::workbench) fn language_view(
        &self,
        _window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let running = matches!(self.gate.state, JobState::Running(_));
        let controls = div()
            .px_3()
            .py_2()
            .flex()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .child(self.language_family_picker(cx))
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&self.languages.query)
                        .small()
                        .aria_label("Filter language records"),
                ),
            )
            .child(
                command("Find")
                    .disabled(self.artifact.is_none())
                    .on_click(cx.listener(|this, _, _, cx| this.language_load(0, cx))),
            )
            .child(
                command("Companion…")
                    .disabled(self.artifact.is_none())
                    .accessibility_label("Choose companion DWARF file")
                    .on_click(cx.listener(|this, _, w, cx| this.language_choose_debug(w, cx))),
            )
            .child(
                command("Identity")
                    .selected(self.languages.identities_open)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.languages.identities_open = !this.languages.identities_open;
                        cx.notify();
                    })),
            );
        let mut pane = div().size_full().flex().flex_col().child(controls);
        if let Some(result) = &self.languages.result {
            let mut summary = div()
                .px_3()
                .pb_2()
                .flex()
                .flex_col()
                .gap_1()
                .flex_shrink_0()
                .child(label(format!(
                    "{} matching records · {}",
                    result.page.total,
                    if result.summary.complete {
                        "Inspection finished"
                    } else {
                        "Partial · inspect limitations"
                    }
                )));
            for pass in &result.summary.passes {
                summary = summary.child(label(format!(
                    "{} · {} · {} records",
                    pass.profile, pass.status, pass.records
                )));
                for limitation in &pass.limitations {
                    summary = summary.child(label(limitation.clone()));
                }
            }
            for limitation in &result.summary.limitations {
                summary = summary.child(label(limitation.clone()));
            }
            // Bounded height keeps the records usable when several profiles report gaps.
            pane = pane.child(
                div()
                    .id("language-summary")
                    .max_h(px(108.))
                    .overflow_y_scroll()
                    .flex_shrink_0()
                    .child(summary),
            );
            if self.languages.identities_open {
                let mut identities = div()
                    .px_3()
                    .pb_2()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(label(format!(
                        "Target SHA256 · {}",
                        result.summary.artifact_sha256
                    )))
                    .child(label(format!(
                        "Source SHA256 · {}",
                        result.source_artifact_sha256
                    )))
                    .child(label(format!(
                        "Configuration SHA256 · {}",
                        result.summary.configuration_sha256
                    )))
                    .child(label(format!(
                        "Report SHA256 · {}",
                        result.summary.report_sha256
                    )))
                    .child(label(
                        "Derived, read-only inspection · analyst facts unchanged",
                    ));
                if let Some(debug) = &result.summary.debug_artifact_sha256 {
                    identities = identities.child(label(format!("Companion SHA256 · {debug}")));
                }
                pane = pane.child(identities.flex_shrink_0());
            }
        }
        if let Some(path) = &self.languages.debug_path {
            pane = pane.child(
                div()
                    .px_3()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_shrink_0()
                    .child(label(format!(
                        "Companion · {}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    )))
                    .child(
                        command("Remove")
                            .accessibility_label("Remove companion DWARF file")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.languages.debug = None;
                                this.languages.debug_path = None;
                                this.language_load(0, cx);
                            })),
                    ),
            );
        }
        let result = self.languages.result.clone();
        let count = result.as_ref().map_or(0, |r| r.page.items.len());
        let selected = self.languages.selected;
        let rows = uniform_list(
            "language-records",
            count,
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .filter_map(|id| {
                        let record = result.as_ref()?.page.items.get(id)?;
                        Some(
                            Button::new(("language-record", id))
                                .label(format!(
                                    "{} · {}",
                                    record.kind.replace('_', " "),
                                    record.name
                                ))
                                .justify_start()
                                .accessibility_label(format!(
                                    "Review {} · {} · {}",
                                    record.name, record.kind, record.status
                                ))
                                .tooltip(record.name.clone())
                                .ghost()
                                .small()
                                .w_full()
                                .selected(id == selected)
                                .on_click(cx.listener(move |this, _, w, cx| {
                                    this.languages.focus.focus(w, cx);
                                    this.language_select(id, cx);
                                }))
                                .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.languages.scroll)
        .size_full();
        pane = pane.child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .child(
                    div()
                        .w(px(230.))
                        .h_full()
                        .flex_shrink_0()
                        .px_2()
                        .key_context("LanguageRecords")
                        .track_focus(&self.languages.focus)
                        .child(rows),
                )
                .child(self.language_detail(cx)),
        );
        let (offset, end, total, next) =
            self.languages.result.as_ref().map_or((0, 0, 0, None), |r| {
                (
                    r.page.offset,
                    r.page.offset + r.page.items.len(),
                    r.page.total,
                    r.page.next_offset,
                )
            });
        pane.child(
            div()
                .px_3()
                .py_1()
                .flex()
                .items_center()
                .gap_2()
                .flex_shrink_0()
                .child(label(format!(
                    "{}–{end} of {total}",
                    if total == 0 { 0 } else { offset + 1 }
                )))
                .child(div().flex_1())
                .child(
                    command("Previous")
                        .disabled(running || offset == 0)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.language_load(offset.saturating_sub(64), cx)
                        })),
                )
                .child(
                    command("Next")
                        .disabled(running || next.is_none())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(next) = next {
                                this.language_load(next, cx);
                            }
                        })),
                ),
        )
        .into_any_element()
    }
}
