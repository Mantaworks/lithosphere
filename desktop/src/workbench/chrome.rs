//! Native shell. Navigation recedes; the current function owns the content canvas.
use super::*;
// AppKit requires the original mouse-down event for performDrag(with:).
// Starting from mouse-move uses a different native event and fails on this host.
fn title_drag(event: &MouseDownEvent, window: &mut Window, cx: &mut App) {
    if event.click_count == 2 {
        window.titlebar_double_click();
    } else {
        window.start_window_move();
    }
    cx.stop_propagation();
}
impl Workbench {
    pub(super) fn details_visible(&self, window: &Window) -> bool {
        if self.effective_view() == View::Data {
            return self.data.inspector_open;
        }
        self.details
            .unwrap_or(f32::from(window.bounds().size.width) >= 1180.)
    }
    pub(super) fn toggle_details(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.effective_view() == View::Data {
            self.data.inspector_open = !self.data.inspector_open;
            cx.notify();
            return;
        }
        self.details = Some(!self.details_visible(window));
        cx.notify();
    }
    pub(super) fn toggle_state(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_state = !self.show_state;
        self.root_focus.focus(window, cx);
        self.code_scroll = UniformListScrollHandle::new();
        self.reveal_selection();
        self.input("toggle_machine_state", window);
        cx.notify();
    }
    pub(super) fn toolbar(
        &self,
        name: String,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let edit_owner = cx.entity().downgrade();
        div()
            .h(px(38.))
            .pl(px(if cfg!(target_os = "macos") { 80. } else { 0. }))
            .flex_shrink_0()
            .bg(rgb(PANEL))
            .child(
                div()
                    .w_full()
                    .h(px(38.))
                    .flex_shrink_0()
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        command("‹")
                            .accessibility_label("Back")
                            .tooltip(shortcut_label("Back · ⌘["))
                            .disabled(
                                self.data.mutating
                                    || if self.effective_view() == View::Data {
                                        !self.data.can_back()
                                    } else {
                                        !self.navigation.can_back()
                                    },
                            )
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.history_move(false, w, cx);
                            })),
                    )
                    .child(
                        command("›")
                            .accessibility_label("Forward")
                            .tooltip(shortcut_label("Forward · ⌘]"))
                            .disabled(
                                self.data.mutating
                                    || if self.effective_view() == View::Data {
                                        !self.data.can_forward()
                                    } else {
                                        !self.navigation.can_forward()
                                    },
                            )
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.history_move(true, w, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("file-identity-drag")
                            .on_mouse_down(MouseButton::Left, title_drag)
                            .ml(px(6.))
                            .text_color(rgb(TEXT))
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .overflow_hidden()
                            .text_ellipsis()
                            .child(name),
                    )
                    .child(
                        command("Open…")
                            .disabled(self.data.mutating || self.preview.is_some())
                            .accessibility_label("Open file")
                            .tooltip(shortcut_label("Open binary or project · ⌘O"))
                            .on_click(cx.listener(|this, _, w, cx| this.choose_file(w, cx))),
                    )
                    .child(
                        command("Commands")
                            .tooltip(shortcut_label("Find a command · ⌘K"))
                            .on_click(cx.listener(|this, _, w, cx| this.open_commands(w, cx))),
                    )
                    .child(
                        command("Edit…")
                            .disabled(
                                self.data.mutating
                                    || self.project.is_none()
                                    || self.navigation.current().is_none(),
                            )
                            .dropdown_menu(move |mut menu, _, _| {
                                for (label, field) in [
                                    ("Name", lithosphere_app::project::Field::Name),
                                    ("Comment", lithosphere_app::project::Field::Comment),
                                    ("Function type", lithosphere_app::project::Field::Type),
                                ] {
                                    let owner = edit_owner.clone();
                                    menu = menu.item(PopupMenuItem::new(label).on_click(
                                        move |_, w, cx| {
                                            let _ = owner.update(cx, |this, cx| {
                                                this.edit_annotation(field, w, cx)
                                            });
                                        },
                                    ));
                                }
                                menu
                            }),
                    )
                    .child(
                        div()
                            .id("titlebar-drag-region")
                            .flex_1()
                            .h_full()
                            .on_mouse_down(MouseButton::Left, title_drag),
                    )
                    .child(
                        div().w(px(162.)).child(
                            Input::new(&self.address)
                                .small()
                                .aria_label("Go to address")
                                .cleanable(false),
                        ),
                    )
                    .child(
                        command("Go")
                            .disabled(self.data.mutating || self.artifact.is_none())
                            .tooltip(shortcut_label("Go to address · ⌘L"))
                            .on_click(cx.listener(|this, _, w, cx| this.go_address(w, cx))),
                    )
                    .child(
                        command("Details")
                            .selected(self.details_visible(window))
                            .tooltip(shortcut_label("Toggle details · ⌘I"))
                            .on_click(cx.listener(|this, _, w, cx| this.toggle_details(w, cx))),
                    ),
            )
            .into_any_element()
    }
    pub(super) fn view_tabs(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut navigation = div().flex().items_center().gap(px(3.));
        for (view, label, shortcut) in [
            (View::Pseudocode, "Code", "Code · ⌘1"),
            (View::Assembly, "Assembly", "Assembly · ⌘2"),
            (View::Bytes, "Hex", "Hex · ⌘3"),
            (View::Graph, "Graph", "Graph · ⌘4"),
            (View::Types, "Types", "Types · ⌘5"),
        ] {
            navigation = navigation.child(
                command(label)
                    .disabled(self.data.mutating || !self.view_allowed(view))
                    .flex_shrink_0()
                    .selected(self.effective_view() == view)
                    .tooltip(shortcut_label(shortcut))
                    .on_click(cx.listener(move |this, _, w, cx| this.set_view(view, w, cx))),
            );
        }
        let extra_views = [
            (View::Data, "Data"),
            (View::Compare, "Compare"),
            (View::Patch, "Patch"),
            (View::Languages, "Languages"),
            (View::Debugger, "Debug"),
            (View::Investigations, "Saved investigations"),
            (View::Changes, "Project changes"),
        ];
        let selected = self.effective_view();
        let current_extra = extra_views.iter().find(|(view, _)| *view == selected);
        let owner = cx.entity().downgrade();
        let options = extra_views.map(|(view, label)| (view, label, self.view_allowed(view)));
        navigation = navigation.child(
            Button::new("more-investigation-views")
                .label(current_extra.map_or("More", |(_, label)| *label))
                .accessibility_label("More investigation views")
                .ghost()
                .small()
                .flex_shrink_0()
                .selected(current_extra.is_some())
                .disabled(self.data.mutating)
                .tooltip("Data, comparison, patches, languages, runtime, saved work and changes")
                .dropdown_menu(move |mut menu, _, _| {
                    for (view, label, allowed) in options {
                        let owner = owner.clone();
                        menu = menu.item(
                            PopupMenuItem::new(label)
                                .checked(selected == view)
                                .disabled(!allowed)
                                .on_click(move |_, window, app| {
                                    let _ = owner.update(app, |this, cx| {
                                        this.set_view(view, window, cx);
                                    });
                                }),
                        );
                    }
                    menu
                }),
        );
        div()
            .h(px(36.))
            .flex_shrink_0()
            .px(px(10.))
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .id("view-navigation-scroll")
                    .flex_1()
                    .min_w_0()
                    .overflow_x_scroll()
                    .child(navigation),
            )
            .when(self.effective_view() == View::Pseudocode, |tabs| {
                tabs.child(
                    command("State")
                        .flex_shrink_0()
                        .selected(self.show_state)
                        .accessibility_label(if self.show_state {
                            "Fold state"
                        } else {
                            "Expand state"
                        })
                        .tooltip(shortcut_label(
                            "Display declarations and machine register transfers · ⌘⇧S",
                        ))
                        .on_click(cx.listener(|this, _, w, cx| this.toggle_state(w, cx))),
                )
            })
            .when(
                matches!(
                    self.effective_view(),
                    View::Pseudocode | View::Assembly | View::Types
                ),
                |tabs| {
                    tabs.child(
                        command("Split")
                            .selected(self.paired.is_some())
                            .tooltip(shortcut_label("Linked listing split · ⌘\\"))
                            .on_click(cx.listener(|this, _, w, cx| this.toggle_split(w, cx))),
                    )
                },
            )
            .into_any_element()
    }
    pub(super) fn function_heading(&self) -> AnyElement {
        let selection = self.navigation.current();
        let function = selection.and_then(|s| s.function.as_ref()).and_then(|at| {
            self.index
                .as_ref()?
                .functions
                .iter()
                .find(|f| f.location == *at)
        });
        let name = function.map(|f| f.name.clone()).unwrap_or_else(|| {
            if selection.is_some() {
                "Data".into()
            } else {
                "Explore a binary".into()
            }
        });
        let location = selection
            .map(|s| s.location.address.to_string())
            .unwrap_or_default();
        let mode = match self.effective_view() {
            View::Pseudocode => "Low-level C",
            View::Assembly => {
                if self
                    .artifact
                    .as_ref()
                    .is_some_and(|a| a.image().info.architecture == "aarch64")
                {
                    "AArch64 assembly"
                } else {
                    "x86-64 assembly"
                }
            }
            View::Bytes => "Hexadecimal",
            View::Graph => "Control flow",
            View::Types => "Type evidence",
            View::Data => "Binary data",
            View::Compare => "Version comparison",
            View::Patch => "Patch review",
            View::Languages => "Language evidence",
            View::Investigations => "Saved investigations",
            View::Changes => "Analyst and agent changes",
            View::Debugger => {
                if self.recordings.active {
                    "Recorded calls"
                } else {
                    "Live debugger"
                }
            }
        };
        div()
            .h(px(48.))
            .flex_shrink_0()
            .px(px(20.))
            .flex()
            .items_center()
            .gap(px(12.))
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT))
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(name),
            )
            .child(
                div()
                    .font_family("Menlo")
                    .text_size(px(10.))
                    .text_color(rgb(MUTED))
                    .child(location),
            )
            .child(div().flex_1())
            .child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(mode))
            .into_any_element()
    }
    pub(super) fn inspector(&self, cx: &mut Context<Self>) -> AnyElement {
        let selected = self.navigation.current();
        let review = self.active_review();
        let instruction = selected.and_then(|s| {
            review
                .as_ref()?
                .instructions
                .iter()
                .find(|i| i.location == s.location)
        });
        let function = selected.and_then(|s| s.function.as_ref()).and_then(|at| {
            self.index
                .as_ref()?
                .functions
                .iter()
                .find(|f| f.location == *at)
        });
        let field = |label: &'static str, value: String| {
            div()
                .id(SharedString::from(format!("detail-{label}")))
                .role(Role::Label)
                .aria_label(SharedString::from(format!("{label}: {value}")))
                .flex()
                .items_start()
                .gap(px(8.))
                .py(px(5.))
                .child(
                    div()
                        .w(px(68.))
                        .flex_shrink_0()
                        .text_color(rgb(MUTED))
                        .child(label),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .child(value),
                )
        };
        let section = |label: &'static str| {
            div()
                .mt(px(20.))
                .mb(px(8.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(TEXT))
                .child(label)
        };
        let mut details = div()
            .id("details-inspector")
            .w(px(224.))
            .flex_shrink_0()
            .h_full()
            .px(px(16.))
            .pb(px(16.))
            .overflow_y_scroll()
            .bg(rgb(0x1c1c1f))
            .text_size(px(11.))
            .child(
                div()
                    .h(px(36.))
                    .flex()
                    .items_center()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .child("Details"),
            )
            .child(section("Selection"));
        if let Some(s) = selected {
            details = details
                .child(field("Address", s.location.address.to_string()))
                .child(field("Space", s.location.space.clone()));
        }
        if let Some(i) = instruction {
            details = details
                .child(
                    div()
                        .mt(px(8.))
                        .p(px(10.))
                        .rounded(px(5.))
                        .bg(rgb(0x252528))
                        .font_family("Menlo")
                        .text_size(px(11.))
                        .child(i.text.clone()),
                )
                .child(
                    div()
                        .mt(px(6.))
                        .font_family("Menlo")
                        .text_size(px(10.))
                        .text_color(rgb(MUTED))
                        .child(i.bytes.clone()),
                );
        }
        if let Some(f) = function {
            details = details
                .child(section("Function"))
                .child(field("Name", f.name.clone()))
                .child(field("Entry", f.location.address.to_string()))
                .child(field(
                    "Extent",
                    if f.size == 0 {
                        "Not established".into()
                    } else {
                        format!("{} bytes", f.size)
                    },
                ))
                .child(field("Origin", f.source.into()))
                .child(field("Authority", f.confidence.into()));
        }
        if let Some(artifact) = &self.artifact {
            let info = &artifact.image().info;
            details = details
                .child(section("Binary"))
                .child(field("Format", info.format.clone()))
                .child(field("Target", info.architecture.clone()))
                .child(field(
                    "Identity",
                    info.artifact_sha256.chars().take(16).collect(),
                ));
        }
        details
            .child(section("References"))
            .child(
                div()
                    .text_color(rgb(MUTED))
                    .child(if self.reference_rows.is_empty() {
                        "No references in indexed code".into()
                    } else {
                        format!("{} references at this location", self.reference_rows.len())
                    }),
            )
            .when(!self.reference_rows.is_empty(), |pane| {
                pane.child(
                    command("Show references").on_click(cx.listener(|this, _, _, cx| {
                        this.references_open = true;
                        cx.notify();
                    })),
                )
            })
            .into_any_element()
    }
}
