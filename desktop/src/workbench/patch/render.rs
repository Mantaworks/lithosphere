use super::*;
fn label(id: &'static str, text: String) -> AnyElement {
    div()
        .id(id)
        .role(Role::Label)
        .aria_label(SharedString::from(text.clone()))
        .child(text)
        .into_any_element()
}
fn instruction(id: &'static str, title: &str, value: &InstructionView) -> AnyElement {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(7.))
        .child(
            div()
                .text_size(px(11.))
                .text_color(rgb(MUTED))
                .child(title.to_owned()),
        )
        .child(
            div()
                .rounded(px(6.))
                .bg(rgb(SELECTED))
                .p(px(12.))
                .font_family("Menlo")
                .text_size(px(12.))
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .id(id)
                        .role(Role::Label)
                        .aria_label(SharedString::from(format!(
                            "{title}: {}  {} · bytes {}",
                            value.location.address, value.text, value.bytes
                        )))
                        .child(format!("{}  {}", value.location.address, value.text)),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(MUTED))
                        .child(value.bytes.clone()),
                ),
        )
        .into_any_element()
}
impl Workbench {
    pub(in crate::workbench) fn patch_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.data.mutating || matches!(self.gate.state, JobState::Running(_));
        let mut content = div()
            .id("patch-scroll")
            .size_full()
            .overflow_y_scroll()
            .p(px(20.))
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Patch"),
                    )
                    .child(div().flex_1())
                    .child(
                        command("Reload selection")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| this.patch_open(cx))),
                    ),
            );
        if let Some(current) = &self.patch.current {
            content = content.child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(label(
                "patch-scope",
                format!(
                    "{} · revision {} · {} active range{}",
                    current.architecture,
                    current.status.revision,
                    current.status.spans.len(),
                    if current.status.spans.len() == 1 {
                        ""
                    } else {
                        "s"
                    }
                ),
            )));
            if let Some(old) = &current.instruction {
                let mut row = div().flex().gap(px(16.)).child(instruction(
                    "patch-current-instruction",
                    "Current instruction",
                    old,
                ));
                if let Some(preview) = &self.patch.preview {
                    row = row.child(instruction(
                        "patch-replacement-instruction",
                        "Replacement",
                        &preview.after,
                    ));
                }
                content = content.child(row);
                if let Some(target) = &old.encoded_target {
                    content = content.child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(
                        label(
                            "patch-branch-target",
                            format!(
                                "Branch target {} · {}",
                                target.address,
                                if self.patch.preview.is_some() {
                                    "preserved"
                                } else {
                                    "current"
                                }
                            ),
                        ),
                    ));
                }
            }
            if let Some(reason) = &current.unsupported {
                content = content.child(
                    div()
                        .text_color(rgb(MUTED))
                        .text_size(px(12.))
                        .child(label("patch-unsupported", reason.clone())),
                );
            }
            content = content.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        command("Reverse condition")
                            .disabled(busy || current.replacement.is_none())
                            .on_click(
                                cx.listener(|this, _, _, cx| this.patch_job(Job::Review, cx)),
                            ),
                    )
                    .when_some(self.patch.preview.clone(), |row, preview| {
                        row.child(
                            command("Apply patch")
                                .selected(true)
                                .disabled(busy)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.patch_job(Job::Apply(preview.clone()), cx)
                                })),
                        )
                    })
                    .when_some(current.undo, |row, batch| {
                        row.child(command("Undo patch").disabled(busy).on_click(
                            cx.listener(move |this, _, _, cx| this.patch_job(Job::Undo(batch), cx)),
                        ))
                    }),
            );
            if let Some(p) = self
                .patch
                .preview
                .as_ref()
                .and_then(|v| v.assembled.patch_preview.as_ref())
            {
                content =
                    content.child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(label(
                        "patch-preview-summary",
                        format!(
                            "{} byte{} will change · revision {}",
                            p.bytes.changed_bytes,
                            if p.bytes.changed_bytes == 1 { "" } else { "s" },
                            p.revision
                        ),
                    )));
            }
            content =
                content.child(
                    div()
                        .mt(px(8.))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .child("Export binary"),
                        )
                        .child(div().flex_1())
                        .child(command("Review export").disabled(busy).on_click(
                            cx.listener(|this, _, _, cx| this.patch_job(Job::Export, cx)),
                        ))
                        .when(self.patch.export.is_some(), |row| {
                            row.child(command("Save binary…").disabled(busy).on_click(
                                cx.listener(|this, _, _, cx| this.patch_choose_export(cx)),
                            ))
                        }),
                );
            if let Some(export) = &self.patch.export {
                content = content.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(7.))
                        .text_size(px(11.))
                        .text_color(rgb(MUTED))
                        .child(label(
                            "patch-export-summary",
                            format!(
                                "{} bytes · revision {} · SHA-256 {}",
                                export.size, export.revision, export.result_sha256
                            ),
                        ))
                        .when_some(export.binary.as_ref(), |panel, binary| {
                            panel
                                .child(label(
                                    "patch-export-constraints",
                                    format!(
                                        "{}{} · {} unwind range{} · {} relocation{}",
                                        binary.format,
                                        if binary.checksum.is_some() {
                                            " · PE checksum recalculated"
                                        } else {
                                            ""
                                        },
                                        binary.unwind_ranges,
                                        if binary.unwind_ranges == 1 { "" } else { "s" },
                                        binary.existing_relocations,
                                        if binary.existing_relocations == 1 {
                                            ""
                                        } else {
                                            "s"
                                        }
                                    ),
                                ))
                                .when(binary.source_signature_invalidated == Some(true), |p| {
                                    p.child(label(
                                        "patch-export-signature",
                                        "Original embedded signature invalidated".into(),
                                    ))
                                })
                                .when(binary.source_signature_invalidated.is_none(), |p| {
                                    p.child(label(
                                        "patch-export-signature",
                                        "Signature validity requires independent verification"
                                            .into(),
                                    ))
                                })
                        }),
                );
            }
        } else {
            content = content.child(
                div().text_size(px(12.)).text_color(rgb(MUTED)).child(label(
                    "patch-empty",
                    if busy {
                        "Loading selected instruction…"
                    } else {
                        "Open a project and select a conditional branch in Assembly or Hex."
                    }
                    .into(),
                )),
            );
        }
        if let Some(notice) = &self.patch.notice {
            content = content.child(
                div()
                    .mt(px(4.))
                    .text_size(px(12.))
                    .child(label("patch-notice", notice.clone())),
            );
        }
        content.into_any_element()
    }
}
