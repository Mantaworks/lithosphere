//! Paired views share semantic selection, not scroll offsets or analysis copies.
use super::*;
use gpui_component::resizable::{h_resizable, resizable_panel, v_resizable};

impl Workbench {
    fn rows_for(&self, view: View) -> Option<Arc<Vec<crate::code_projection::Row>>> {
        let review = self.review.as_ref()?;
        Some(match view {
            View::Assembly => review.assembly_listing.display.clone(),
            View::Types => review.types_listing.display.clone(),
            View::Pseudocode if self.show_state => review.pseudocode_listing.display.clone(),
            View::Pseudocode => review.compact_listing.display.clone(),
            _ => return None,
        })
    }
    pub(super) fn reveal_paired(&self) {
        if let Some(rows) = self.paired.and_then(|v| self.rows_for(v))
            && let Some(selection) = self.navigation.current()
            && let Some(row) = rows
                .iter()
                .position(|r| r.locations.contains(&selection.location))
        {
            self.paired_scroll
                .scroll_to_item(row, ScrollStrategy::Center);
        }
    }
    pub(super) fn toggle_split(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.data.mutating {
            return;
        }
        self.paired = if self.paired.is_some() {
            None
        } else {
            Some(if self.view == View::Assembly {
                View::Pseudocode
            } else {
                View::Assembly
            })
        };
        self.root_focus.focus(window, cx);
        self.reveal_selection();
        self.reveal_paired();
        self.input("split_listing", window);
        cx.notify();
    }
    pub(super) fn code_step(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let secondary = self.paired_focus.is_focused(window);
        let view = if secondary {
            self.paired.unwrap_or(self.view)
        } else {
            self.view
        };
        let Some(rows) = self.rows_for(view) else {
            return;
        };
        let selected = self.navigation.current().map(|s| &s.location);
        let current = rows
            .iter()
            .position(|r| selected.is_some_and(|at| r.locations.contains(at)));
        let indices: Box<dyn Iterator<Item = usize>> = if forward {
            Box::new(current.map_or(0, |i| i + 1)..rows.len())
        } else {
            Box::new((0..current.unwrap_or(rows.len())).rev())
        };
        let next = indices
            .filter_map(|i| rows[i].locations.first())
            .find(|at| Some(*at) != selected)
            .cloned();
        if let Some(at) = next {
            self.source_click(view, at, cx);
            self.input("listing_key_selection", window);
        }
    }
    pub(super) fn copy_code(&self, window: &mut Window, cx: &mut Context<Self>) {
        let view = if self.paired_focus.is_focused(window) {
            self.paired.unwrap_or(self.view)
        } else {
            self.view
        };
        if let Some(rows) = self.rows_for(view)
            && let Some(selection) = self.navigation.current()
            && let Some(row) = rows
                .iter()
                .find(|r| r.locations.contains(&selection.location))
        {
            cx.write_to_clipboard(ClipboardItem::new_string(row.text.clone()));
        }
    }
    pub(super) fn paired_listing(&mut self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let primary = self.listing_for(self.view, false, cx);
        let Some(view) = self.paired.filter(|_| {
            matches!(
                self.effective_view(),
                View::Pseudocode | View::Assembly | View::Types
            )
        }) else {
            return primary;
        };
        let secondary = self.listing_for(view, true, cx);
        let mut choices = div().flex().items_center().gap(px(4.));
        for candidate in [View::Pseudocode, View::Assembly, View::Types] {
            choices = choices.child(
                command(candidate.label())
                    .selected(view == candidate)
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.paired = Some(candidate);
                        this.paired_scroll = UniformListScrollHandle::new();
                        this.paired_focus.focus(w, cx);
                        this.reveal_paired();
                        cx.notify();
                    })),
            );
        }
        choices = choices.child(div().flex_1()).child(
            command("Close split").on_click(cx.listener(|this, _, w, cx| this.toggle_split(w, cx))),
        );
        let left = div()
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .h(px(32.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .text_color(rgb(MUTED))
                    .child(self.view.label()),
            )
            .child(div().flex_1().min_h_0().child(primary));
        let right = div()
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .child(div().h(px(32.)).px(px(8.)).child(choices))
            .child(div().flex_1().min_h_0().child(secondary));
        // Stack in compact windows so neither listing is squeezed below readable width.
        let group = if f32::from(window.bounds().size.width) < 1100. {
            v_resizable("linked-listing-stacked")
        } else {
            h_resizable("linked-listing-side-by-side")
        };
        group
            .child(
                resizable_panel()
                    .size_range(px(140.)..Pixels::MAX)
                    .child(left),
            )
            .child(
                resizable_panel()
                    .size_range(px(140.)..Pixels::MAX)
                    .child(right),
            )
            .into_any_element()
    }
}
