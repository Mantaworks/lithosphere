//! Real mapped bytes with viewport-sized work, including sparse/zero-fill mappings.
use super::*;
use gpui_component::scroll::{Scrollbar, ScrollbarMode};

#[derive(Clone, Debug)]
struct Extent {
    space: String,
    start: u64,
    end: u64,
    rows: usize,
}
impl Extent {
    fn new(space: String, start: u64, length: u64) -> Result<Self> {
        let end = start
            .checked_add(length)
            .ok_or_else(|| Error::new("range_overflow", "Hex mapping exceeds address space"))?;
        let rows = usize::try_from(length.div_ceil(16))
            .map_err(|_| Error::new("data_limit", "Hex mapping exceeds host row count"))?;
        if rows == 0 {
            return Err(Error::new("unmapped_address", "Hex mapping has no bytes"));
        }
        Ok(Self {
            space,
            start,
            end,
            rows,
        })
    }
    fn selected(artifact: &Inspection, at: &Location) -> Result<Self> {
        let image = artifact.image();
        let extent = if at.space == "file" {
            Self::new(at.space.clone(), 0, image.info.file_size)?
        } else {
            let region = image
                .regions
                .iter()
                .find(|region| {
                    region.space == at.space
                        && region.start.0 <= at.address.0
                        && region.end().is_ok_and(|end| at.address.0 < end)
                })
                .ok_or_else(|| Error::new("unmapped_address", "Selected address is not mapped"))?;
            Self::new(
                at.space.clone(),
                region.start.0,
                region.end()? - region.start.0,
            )?
        };
        if extent.index(at).is_none() {
            return Err(Error::new(
                "unmapped_address",
                "Selected address is outside the hex mapping",
            ));
        }
        Ok(extent)
    }
    fn index(&self, at: &Location) -> Option<usize> {
        (at.space == self.space && self.start <= at.address.0 && at.address.0 < self.end)
            .then(|| ((at.address.0 - self.start) / 16) as usize)
    }
    fn row(&self, index: usize) -> Option<lithosphere_engine::data::Range> {
        if index >= self.rows {
            return None;
        }
        let address = self.start.checked_add((index as u64).checked_mul(16)?)?;
        Some(lithosphere_engine::data::Range {
            at: Location {
                space: self.space.clone(),
                address: Address(address),
            },
            length: (self.end - address).min(16),
        })
    }
}

impl Workbench {
    pub(super) fn reveal_hex_selection(&mut self) {
        if let (Some(artifact), Some(selection)) = (&self.artifact, self.navigation.current())
            && let Ok(extent) = Extent::selected(artifact, &selection.location)
            && let Some(row) = extent.index(&selection.location)
        {
            self.hex_scroll.scroll_to_item(row, ScrollStrategy::Center);
            self.hex_reveal_column = true;
        }
    }
    pub(super) fn hex_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let Some(selected) = self.navigation.current().map(|s| s.location.clone()) else {
            return accessible_text("hex-selection-required", "Select an address")
                .p_4()
                .into_any_element();
        };
        let Some(artifact) = self.artifact.clone() else {
            return div().into_any_element();
        };
        let extent = match Extent::selected(&artifact, &selected) {
            Ok(extent) => extent,
            Err(error) => {
                return accessible_text("hex-range-error", error.to_string())
                    .p_4()
                    .into_any_element();
            }
        };
        let description = format!(
            "{} · {:#x}–{:#x} · {} rows",
            extent.space,
            extent.start,
            extent.end - 1,
            extent.rows
        );
        let scale = self.code_scale();
        let content_width = 750. * scale;
        let row_count = extent.rows;
        let mut listing = uniform_list(
            "hex-byte-rows",
            extent.rows,
            cx.processor(move |this, visible: std::ops::Range<usize>, window, cx| {
                visible
                    .filter_map(|row| {
                        let range = extent.row(row)?;
                        let address = range.at.address.0;
                        let bytes =
                            match lithosphere_engine::data::read(artifact.image(), &range, &|| {
                                false
                            }) {
                                Ok((bytes, _)) => bytes,
                                Err(error) => {
                                    return Some(
                                        accessible_text(("hex-read-error", row), error.to_string())
                                            .h(px(28. * scale))
                                            .into_any_element(),
                                    );
                                }
                            };
                        let ascii: String = bytes
                            .iter()
                            .map(|&b| {
                                if b.is_ascii_graphic() || b == b' ' {
                                    b as char
                                } else {
                                    '.'
                                }
                            })
                            .collect();
                        // One text layout per row. Keep individual accessible byte
                        // targets, positioned from that same shaped line rather than
                        // laying out sixteen independent flex/text subtrees.
                        let text: SharedString = format!(
                            "{address:#018x}  {}{}  {ascii}",
                            bytes
                                .iter()
                                .map(|b| format!("{b:02x} "))
                                .collect::<String>(),
                            "   ".repeat(16 - bytes.len()),
                        )
                        .into();
                        let runs = vec![
                            TextRun {
                                len: 20,
                                font: font("Menlo"),
                                color: rgb(MUTED).into(),
                                ..Default::default()
                            },
                            TextRun {
                                len: text.len() - 20,
                                font: font("Menlo"),
                                color: rgb(TEXT).into(),
                                ..Default::default()
                            },
                        ];
                        let shaped = window.text_system().shape_line(
                            text.clone(),
                            px(12. * scale),
                            &runs,
                            None,
                        );
                        if this.hex_reveal_column
                            && selected.space == range.at.space
                            && selected.address.0 >= address
                            && selected.address.0 < address + bytes.len() as u64
                        {
                            let column = (selected.address.0 - address) as usize;
                            let left = shaped.x_for_index(20 + column * 3);
                            let right = shaped.x_for_index(23 + column * 3);
                            let scroll = &this.hex_horizontal;
                            let position = scroll.offset();
                            let width = scroll.bounds().size.width;
                            if width > px(0.) {
                                let offset = -position.x;
                                let next = if left < offset {
                                    -left
                                } else if right > offset + width {
                                    width - right
                                } else {
                                    position.x
                                };
                                if next != position.x {
                                    scroll.set_offset(point(next, position.y));
                                    cx.notify();
                                }
                                this.hex_reveal_column = false;
                            }
                        }
                        let mut line = div()
                            .relative()
                            .h(px(28. * scale))
                            .flex()
                            .items_center()
                            .whitespace_nowrap();
                        for (column, &byte) in bytes.iter().enumerate() {
                            let location = Location {
                                space: range.at.space.clone(),
                                address: Address(address + column as u64),
                            };
                            line = line.child(
                                div()
                                    .id(SharedString::from(format!(
                                        "hex-byte-{}-{}",
                                        location.space, location.address
                                    )))
                                    .absolute()
                                    .left(shaped.x_for_index(20 + column * 3))
                                    .top(px(2. * scale))
                                    .w(shaped.x_for_index(23 + column * 3)
                                        - shaped.x_for_index(20 + column * 3))
                                    .h(px(24. * scale))
                                    .bg(rgb(if selected == location { SELECTED } else { BG }))
                                    .role(Role::Button)
                                    .aria_label(SharedString::from(format!(
                                        "Byte {}:{}, {byte:02x}",
                                        location.space, location.address
                                    )))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.input("byte", window);
                                        let function = this.function_for_location(&location);
                                        this.visit(
                                            Selection {
                                                location: location.clone(),
                                                function,
                                            },
                                            cx,
                                        );
                                    })),
                            );
                        }
                        Some(
                            line.child(StyledText::new(text).with_runs(runs))
                                .into_any_element(),
                        )
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.hex_scroll)
        .size_full()
        .min_w(px(content_width));
        listing.style().restrict_scroll_to_axis = Some(true);
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(
                accessible_text("hex-mapping-range", description)
                    .h(px(25.))
                    .flex_shrink_0()
                    .px_3()
                    .text_size(px(11.))
                    .text_color(rgb(MUTED)),
            )
            .child(
                div()
                    .id("hex-viewport")
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(
                        div()
                            .id("hex-scroll-x")
                            .size_full()
                            .overflow_x_scroll()
                            .restrict_scroll_to_axis()
                            .track_scroll(&self.hex_horizontal)
                            .font_family("Menlo")
                            .text_size(px(12. * scale))
                            .child(listing),
                    )
                    .child(
                        div().absolute().inset_0().child(
                            Scrollbar::horizontal(&self.hex_horizontal)
                                .mode(ScrollbarMode::Always)
                                .viewport_from_layout()
                                .scroll_size(size(
                                    px(content_width),
                                    px(row_count as f32 * 28. * scale),
                                ))
                                .styles(|styles| {
                                    styles
                                        .track(|style| {
                                            style.bg(rgb(0x19191d).into()).width(px(12.))
                                        })
                                        .thumb(|style| style.bg(rgb(0x68686f)).width(px(6.)))
                                }),
                        ),
                    ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::Extent;
    use lithosphere_engine::{Address, Location};
    #[test]
    fn nonaligned_mapping_keeps_exact_final_byte_and_excludes_gap() {
        let range = Extent::new("virtual".into(), 0x1003, 17).unwrap();
        assert_eq!(range.rows, 2);
        assert_eq!(
            range.row(1).unwrap(),
            lithosphere_engine::data::Range {
                at: Location {
                    space: "virtual".into(),
                    address: Address(0x1013)
                },
                length: 1
            }
        );
        assert!(
            range
                .index(&Location {
                    space: "virtual".into(),
                    address: Address(0x1002)
                })
                .is_none()
        );
        assert!(
            range
                .index(&Location {
                    space: "virtual".into(),
                    address: Address(0x1014)
                })
                .is_none()
        );
        assert!(
            range
                .index(&Location {
                    space: "file".into(),
                    address: Address(0x1003)
                })
                .is_none()
        );
        assert!(range.row(2).is_none());
    }
    #[test]
    fn multimillion_rows_need_only_a_constant_sized_extent() {
        let range = Extent::new("file".into(), 0, 33_554_433).unwrap();
        assert_eq!(range.rows, 2_097_153);
        let last = range.row(2_097_152).unwrap();
        assert_eq!(last.at.address.0, 33_554_432);
        assert_eq!(last.length, 1);
        assert_eq!(range.index(&last.at), Some(2_097_152));
    }
    #[test]
    fn empty_and_overflowing_mappings_are_explicit_errors() {
        assert!(Extent::new("file".into(), 0, 0).is_err());
        assert!(Extent::new("virtual".into(), u64::MAX - 1, 3).is_err());
    }
}
