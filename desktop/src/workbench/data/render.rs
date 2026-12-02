use super::*;

fn note(text: impl Into<SharedString>) -> Div {
    div()
        .p_3()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(text.into())
}
fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(text.into())
}
#[derive(Clone, Copy)]
enum Pick {
    Kind(SearchKind),
    Encoding(Encoding),
    Number(NumberType),
    Alignment(u8),
}

impl Workbench {
    fn data_picker(
        &self,
        id: &'static str,
        title: String,
        options: Vec<(String, Pick)>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let owner = cx.entity().downgrade();
        Button::new(id)
            .label(title)
            .ghost()
            .small()
            .dropdown_menu(move |mut menu, _, _| {
                for (label, pick) in &options {
                    let owner = owner.clone();
                    let pick = *pick;
                    menu = menu.item(PopupMenuItem::new(label.clone()).on_click(
                        move |_, window, app| {
                            let _ = owner.update(app, |this, cx| {
                                this.data.focus.focus(window, cx);
                                this.data.search = None;
                                match pick {
                                    Pick::Kind(kind) => this.data.search_kind = kind,
                                    Pick::Encoding(encoding) => this.data.encoding = encoding,
                                    Pick::Number(number) => this.data.number = number,
                                    Pick::Alignment(alignment) => this.data.alignment = alignment,
                                };
                                cx.notify();
                            });
                        },
                    ));
                }
                menu
            })
            .into_any_element()
    }
    fn data_controls(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let mut navigation = div().flex().items_center().gap_1();
        for mode in [
            Mode::Inspect,
            Mode::Structure,
            Mode::Map,
            Mode::Search,
            Mode::Rules,
            Mode::Saved,
        ] {
            navigation = navigation.child(
                command(mode.label())
                    .selected(self.data.mode == mode)
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.data.mode = mode;
                        this.data.focus.focus(w, cx);
                        cx.notify();
                    })),
            );
        }
        let mut panel = div()
            .flex_shrink_0()
            .px_3()
            .pt_2()
            .pb_2()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(navigation)
                    .child(div().flex_1())
                    .child(command("Range…").on_click(cx.listener(|this, _, w, cx| {
                        this.data.scope_edit = !this.data.scope_edit;
                        if let Some(scope) = &this.data.scope {
                            this.data.start.update(cx, |input, cx| {
                                input.set_value(scope.at.address.to_string(), w, cx)
                            });
                            this.data.length.update(cx, |input, cx| {
                                input.set_value(scope.length.to_string(), w, cx)
                            });
                        }
                        cx.notify();
                    }))),
            );
        if let Some(scope) = &self.data.scope {
            panel = panel.child(label(format!(
                "Scope · {}:{} · {} bytes",
                scope.at.space, scope.at.address, scope.length
            )));
        }
        if self.data.scope_edit {
            let owner = cx.entity().downgrade();
            let maps = self.data.maps.clone();
            let choose = command("Source").dropdown_menu(move |mut menu, _, _| {
                let owner_file = owner.clone();
                menu = menu.item(
                    PopupMenuItem::new("Original file").on_click(move |_, _, app| {
                        let _ = owner_file.update(app, |this, cx| {
                            if let Some(service) = &this.artifact {
                                this.data_scope(
                                    Range {
                                        at: Location {
                                            space: "file".into(),
                                            address: Address(0),
                                        },
                                        length: service.image().info.file_size,
                                    },
                                    cx,
                                );
                            }
                        });
                    }),
                );
                for mapping in maps.iter() {
                    let region = &mapping.region;
                    if region.size == 0 {
                        continue;
                    }
                    let range = Range {
                        at: Location {
                            space: region.space.clone(),
                            address: region.start,
                        },
                        length: region.size,
                    };
                    let owner = owner.clone();
                    menu = menu.item(
                        PopupMenuItem::new(format!(
                            "{} · {}:{}",
                            region.name, region.space, region.start
                        ))
                        .on_click(move |_, _, app| {
                            let _ =
                                owner.update(app, |this, cx| this.data_scope(range.clone(), cx));
                        }),
                    );
                }
                menu
            });
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(choose)
                    .child(label("Start"))
                    .child(
                        div().w(px(150.)).child(
                            Input::new(&self.data.start)
                                .small()
                                .aria_label("Range start"),
                        ),
                    )
                    .child(label("Bytes"))
                    .child(
                        div().w(px(95.)).child(
                            Input::new(&self.data.length)
                                .small()
                                .aria_label("Range length"),
                        ),
                    )
                    .child(
                        command("Apply range").on_click(cx.listener(|this, _, _, cx| {
                            let parsed = (|| -> Result<Range> {
                                let address = lithosphere_engine::parse_address(
                                    this.data.start.read(cx).value().trim(),
                                )
                                .map_err(|e| Error::new("data_range", e))?;
                                let length = lithosphere_engine::parse_address(
                                    this.data.length.read(cx).value().trim(),
                                )
                                .map_err(|e| Error::new("data_range", e))?;
                                let range = Range {
                                    at: Location {
                                        space: this
                                            .data
                                            .scope
                                            .as_ref()
                                            .map_or("file".into(), |r| r.at.space.clone()),
                                        address: Address(address),
                                    },
                                    length,
                                };
                                range.bounded(core::MAX_RANGE_BYTES)?;
                                Ok(range)
                            })();
                            match parsed {
                                Ok(range) => {
                                    this.data.scope_edit = false;
                                    this.data_scope(range, cx);
                                }
                                Err(e) => {
                                    this.error = Some(e.to_string());
                                    cx.notify();
                                }
                            }
                        })),
                    ),
            );
        }
        let selected = self.data.selection.clone();
        let mut tools = div().flex().items_center().gap_2().min_w_0();
        match self.data.mode {
            Mode::Structure => {
                tools = tools.child(
                    command("Load format…")
                        .on_click(cx.listener(|this, _, _, cx| this.data_choose(false, cx))),
                );
                if let Some(path) = &self.data.description_path {
                    tools = tools.child(label(
                        path.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    ));
                }
            }
            Mode::Rules => {
                tools = tools.child(
                    command("Load rules…")
                        .on_click(cx.listener(|this, _, _, cx| this.data_choose(true, cx))),
                );
                if let Some(path) = &self.data.rules_path {
                    tools = tools.child(label(
                        path.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    ));
                }
            }
            Mode::Search => {
                let kinds = [
                    SearchKind::Text,
                    SearchKind::Strings,
                    SearchKind::Regex,
                    SearchKind::Bytes,
                    SearchKind::Instructions,
                    SearchKind::Number,
                ]
                .into_iter()
                .map(|k| (k.label().to_owned(), Pick::Kind(k)))
                .collect();
                tools = tools.child(self.data_picker(
                    "data-search-kind",
                    self.data.search_kind.label().into(),
                    kinds,
                    cx,
                ));
                if matches!(
                    self.data.search_kind,
                    SearchKind::Text | SearchKind::Strings
                ) {
                    let encodings = [
                        ("ASCII", Encoding::Ascii),
                        ("UTF8", Encoding::Utf8),
                        ("UTF16 LE", Encoding::Utf16Le),
                        ("UTF16 BE", Encoding::Utf16Be),
                    ]
                    .into_iter()
                    .map(|(label, e)| (label.into(), Pick::Encoding(e)))
                    .collect();
                    let encoding = match self.data.encoding {
                        Encoding::Ascii => "ASCII",
                        Encoding::Utf8 => "UTF8",
                        Encoding::Utf16Le => "UTF16 LE",
                        Encoding::Utf16Be => "UTF16 BE",
                    };
                    tools = tools.child(self.data_picker(
                        "data-encoding",
                        encoding.into(),
                        encodings,
                        cx,
                    ));
                }
                if self.data.search_kind == SearchKind::Number {
                    let types = [
                        NumberType::U8,
                        NumberType::I8,
                        NumberType::U16,
                        NumberType::I16,
                        NumberType::U24,
                        NumberType::I24,
                        NumberType::U32,
                        NumberType::I32,
                        NumberType::U48,
                        NumberType::I48,
                        NumberType::U64,
                        NumberType::I64,
                        NumberType::U128,
                        NumberType::I128,
                        NumberType::F32,
                        NumberType::F64,
                    ];
                    tools = tools
                        .child(
                            self.data_picker(
                                "data-number-type",
                                format!("{:?}", self.data.number),
                                types
                                    .into_iter()
                                    .map(|ty| (format!("{ty:?}"), Pick::Number(ty)))
                                    .collect(),
                                cx,
                            ),
                        )
                        .child(
                            div().w(px(130.)).child(
                                Input::new(&self.data.minimum)
                                    .small()
                                    .aria_label("Minimum number"),
                            ),
                        )
                        .child(label("to"))
                        .child(
                            div().w(px(130.)).child(
                                Input::new(&self.data.maximum)
                                    .small()
                                    .aria_label("Maximum number"),
                            ),
                        )
                        .child(
                            self.data_picker(
                                "data-number-alignment",
                                format!("Align {}", self.data.alignment),
                                [1, 2, 4, 8, 16]
                                    .into_iter()
                                    .map(|n| (n.to_string(), Pick::Alignment(n)))
                                    .collect(),
                                cx,
                            ),
                        );
                } else {
                    tools = tools.child(div().flex_1().min_w(px(100.)).child(
                        Input::new(&self.data.query).small().aria_label(
                            if self.data.search_kind == SearchKind::Strings {
                                "Filter discovered strings"
                            } else {
                                "Search text or pattern"
                            },
                        ),
                    ));
                    if self.data.search_kind == SearchKind::Strings {
                        tools = tools
                            .child(label("Min"))
                            .child(
                                div().w(px(52.)).child(
                                    Input::new(&self.data.minimum)
                                        .small()
                                        .aria_label("Minimum string characters"),
                                ),
                            )
                            .child(
                                command("NUL")
                                    .selected(self.data.null_terminated)
                                    .tooltip("Require a trailing zero codepoint")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.data.null_terminated = !this.data.null_terminated;
                                        this.data.search = None;
                                        cx.notify();
                                    })),
                            );
                    } else if matches!(
                        self.data.search_kind,
                        SearchKind::Regex | SearchKind::Instructions
                    ) {
                        tools = tools.child(
                            command("Aa")
                                .selected(self.data.case_insensitive)
                                .accessibility_label("Case insensitive")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.data.case_insensitive = !this.data.case_insensitive;
                                    this.data.search = None;
                                    cx.notify();
                                })),
                        );
                    }
                }
                tools = tools.child(
                    command("Find").on_click(cx.listener(|this, _, _, cx| this.data_search(cx))),
                );
            }
            Mode::Saved => {
                tools = tools.child(label(if self.project.is_some() {
                    "Project ranges"
                } else {
                    "Open a project to save ranges"
                }));
                if let Some(revision) = self.data.last_commit {
                    tools = tools.child(command("Undo").on_click(cx.listener(
                        move |this, _, _, cx| this.data_job(Job::Undo { revision }, cx),
                    )));
                }
            }
            Mode::Inspect | Mode::Map => {}
        }
        panel = panel.child(tools);
        if let Some(range) = selected {
            let name = if self.data.selection_name.is_empty() {
                format!("{}:{}", range.at.space, range.at.address)
            } else {
                self.data.selection_name.clone()
            };
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .text_size(px(12.))
                            .child(format!("{name} · {} bytes", range.length)),
                    )
                    .child(
                        command("LE")
                            .selected(self.data.endian == Endian::Little)
                            .accessibility_label("Little endian")
                            .on_click(
                                cx.listener(|this, _, _, cx| this.data_endian(Endian::Little, cx)),
                            ),
                    )
                    .child(
                        command("BE")
                            .selected(self.data.endian == Endian::Big)
                            .accessibility_label("Big endian")
                            .on_click(
                                cx.listener(|this, _, _, cx| this.data_endian(Endian::Big, cx)),
                            ),
                    )
                    .child(
                        command("Bookmark…")
                            .disabled(self.project.is_none() || range.length == 0)
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.data.save_edit = !this.data.save_edit;
                                let name = if this.data.selection_name.is_empty() {
                                    this.data.selection.as_ref().map_or("Range".into(), |r| {
                                        format!("{}:{}", r.at.space, r.at.address)
                                    })
                                } else {
                                    this.data.selection_name.clone()
                                };
                                this.data
                                    .label
                                    .update(cx, |input, cx| input.set_value(name, w, cx));
                                cx.notify();
                            })),
                    ),
            );
        }
        if self.data.save_edit {
            panel = panel.child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(
                        div().flex_1().child(
                            Input::new(&self.data.label)
                                .small()
                                .aria_label("Bookmark name"),
                        ),
                    )
                    .child(
                        command("Save range").on_click(cx.listener(|this, _, _, cx| {
                            if let Some(range) = this.data.selection.clone() {
                                let label = this.data.label.read(cx).value().to_string();
                                this.data_job(Job::Bookmark { range, label }, cx);
                            }
                        })),
                    )
                    .child(command("Dismiss").on_click(cx.listener(|this, _, _, cx| {
                        this.data.save_edit = false;
                        cx.notify();
                    }))),
            );
        }
        if let Some(notice) = &self.data.notice {
            panel = panel.child(label(notice.clone()));
        }
        let _ = window;
        panel.into_any_element()
    }
    fn data_inspector(&self) -> AnyElement {
        let Some(bytes) = &self.data.bytes else {
            return note("Select bytes to inspect").into_any_element();
        };
        let Some(inspector) = &bytes.inspector else {
            return note("This field has no bytes").into_any_element();
        };
        let mut rows = div().flex().flex_col().min_w(px(530.)).gap_1();
        for number in &inspector.values {
            rows = rows.child(
                div()
                    .flex()
                    .gap_3()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .child(
                        div()
                            .w(px(48.))
                            .flex_shrink_0()
                            .text_color(rgb(MUTED))
                            .child(number.kind.clone()),
                    )
                    .child(
                        div()
                            .w(px(290.))
                            .flex_shrink_0()
                            .child(number.value.clone()),
                    )
                    .child(div().text_color(rgb(MUTED)).child(number.bits.clone())),
            );
        }
        div()
            .flex_shrink_0()
            .h(px(146.))
            .px_3()
            .py_2()
            .bg(rgb(PANEL))
            .child(label(format!(
                "Numeric interpretation · first {} bytes · {}",
                inspector.range.length,
                if inspector.endian == Endian::Little {
                    "little endian"
                } else {
                    "big endian"
                }
            )))
            .child(
                div()
                    .id("data-inspector-values")
                    .mt_2()
                    .h(px(108.))
                    .overflow_scroll()
                    .child(rows),
            )
            .into_any_element()
    }
    fn data_bytes(&mut self, columns: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(preview) = self.data.bytes.clone() else {
            return note(if matches!(self.gate.state, JobState::Running(_)) {
                "Reading bytes…"
            } else {
                "Select data to view bytes"
            })
            .into_any_element();
        };
        let selected = self.data.selection.clone();
        let mut rows = div()
            .flex()
            .flex_col()
            .size_full()
            .font_family("Menlo")
            .text_size(px(11.))
            .min_w(px(if columns == 16 { 650. } else { 400. }));
        let mut header = div()
            .h(px(25.))
            .flex()
            .items_center()
            .text_color(rgb(MUTED))
            .child(
                div()
                    .w(px(144.))
                    .flex_shrink_0()
                    .child(preview.start.space.clone()),
            );
        for n in 0..columns {
            header = header.child(div().w(px(24.)).flex_shrink_0().child(format!("{n:02x}")));
        }
        rows = rows.child(header.child(div().ml_3().child("ASCII")));
        let count = preview.bytes.len().div_ceil(columns);
        let list = uniform_list(
            "data-byte-rows",
            count,
            cx.processor(move |_this, visible: std::ops::Range<usize>, _, cx| {
                visible
                    .map(|row| {
                        let start = row * columns;
                        let chunk =
                            &preview.bytes[start..(start + columns).min(preview.bytes.len())];
                        let address = preview.start.address.0 + (row * columns) as u64;
                        let mut line = div().flex().items_center().h(px(24.)).child(
                            div()
                                .w(px(144.))
                                .flex_shrink_0()
                                .text_color(rgb(MUTED))
                                .child(format!("{address:#018x}")),
                        );
                        for (column, byte) in chunk.iter().enumerate() {
                            let location = Location {
                                space: preview.start.space.clone(),
                                address: Address(address + column as u64),
                            };
                            let active = selected.as_ref().is_some_and(|r| {
                                r.at.space == location.space
                                    && r.at.address.0 <= location.address.0
                                    && location.address.0 - r.at.address.0 < r.length
                            });
                            line = line.child(
                                Button::new(SharedString::from(format!(
                                    "data-byte-{}-{}",
                                    location.space, location.address
                                )))
                                .label(format!("{byte:02x}"))
                                .ghost()
                                .xsmall()
                                .w(px(24.))
                                .h(px(22.))
                                .p_0()
                                .selected(active)
                                .accessibility_label(SharedString::from(format!(
                                    "Byte {}:{} = {byte:02x}",
                                    location.space, location.address
                                )))
                                .on_click(cx.listener(
                                    move |this, event: &ClickEvent, w, cx| {
                                        this.data.focus.focus(w, cx);
                                        let anchor = if event.modifiers().shift {
                                            this.data
                                                .selection
                                                .as_ref()
                                                .filter(|r| r.at.space == location.space)
                                                .map_or(location.address.0, |r| r.at.address.0)
                                        } else {
                                            location.address.0
                                        };
                                        let start = anchor.min(location.address.0);
                                        let length = anchor.abs_diff(location.address.0) + 1;
                                        this.data_select(
                                            Range {
                                                at: Location {
                                                    space: location.space.clone(),
                                                    address: Address(start),
                                                },
                                                length,
                                            },
                                            String::new(),
                                            true,
                                            cx,
                                        );
                                    },
                                )),
                            );
                        }
                        let ascii = chunk
                            .iter()
                            .map(|b| {
                                if b.is_ascii_graphic() || *b == b' ' {
                                    *b as char
                                } else {
                                    '.'
                                }
                            })
                            .collect::<String>();
                        line.child(div().ml_3().text_color(rgb(MUTED)).child(ascii))
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .size_full();
        div()
            .id("data-byte-scroll")
            .flex_1()
            .min_h_0()
            .px_3()
            .overflow_x_scroll()
            .child(rows.child(div().flex_1().min_h_0().child(list)))
            .into_any_element()
    }
    fn data_explorer(&mut self, cx: &mut Context<Self>) -> AnyElement {
        match self.data.mode {
            Mode::Structure => {
                let Some(report) = self.data.pattern.clone() else {
                    return note("Load a JSON format description to link named fields to bytes")
                        .into_any_element();
                };
                let selected = self.data.selection.clone();
                uniform_list(
                    "data-fields",
                    report.fields.len(),
                    cx.processor(move |_this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .map(|n| {
                                let field = &report.fields[n];
                                let target = field.range.clone();
                                let path = field.path.clone();
                                let depth = path
                                    .bytes()
                                    .filter(|c| *c == b'.' || *c == b'[')
                                    .count()
                                    .min(6);
                                Button::new(SharedString::from(format!("data-field-{}", field.id)))
                                    .label(format!(
                                        "{}{}  {}",
                                        "  ".repeat(depth),
                                        field.name,
                                        field.value
                                    ))
                                    .ghost()
                                    .small()
                                    .w_full()
                                    .justify_start()
                                    .selected(selected.as_ref() == Some(&field.range))
                                    .accessibility_label(SharedString::from(format!(
                                        "Field {} at {}:{} length {} value {}",
                                        field.path,
                                        field.range.at.space,
                                        field.range.at.address,
                                        field.range.length,
                                        field.value
                                    )))
                                    .tooltip(SharedString::from(format!(
                                        "{} · {} · {}:{} · {} bytes",
                                        field.path,
                                        field.type_name,
                                        field.range.at.space,
                                        field.range.at.address,
                                        field.range.length
                                    )))
                                    .on_click(cx.listener(move |this, _, w, cx| {
                                        this.data.focus.focus(w, cx);
                                        this.data_select(target.clone(), path.clone(), true, cx);
                                    }))
                                    .into_any_element()
                            })
                            .collect()
                    }),
                )
                .size_full()
                .into_any_element()
            }
            Mode::Search => {
                let Some(report) = self.data.search.clone() else {
                    return note("Choose a strategy and find matches in the scope")
                        .into_any_element();
                };
                let filter = (self.data.search_kind == SearchKind::Strings)
                    .then(|| self.data.query.read(cx).value().to_lowercase());
                let indexes = Arc::new(
                    report
                        .matches
                        .iter()
                        .enumerate()
                        .filter_map(|(n, m)| {
                            filter
                                .as_ref()
                                .is_none_or(|f| m.display.to_lowercase().contains(f))
                                .then_some(n)
                        })
                        .collect::<Vec<_>>(),
                );
                let count = indexes.len();
                let header = format!(
                    "{}{} matches",
                    count,
                    if report.complete {
                        ""
                    } else {
                        "+ · limit reached"
                    }
                );
                let list = uniform_list(
                    "data-search-results",
                    count,
                    cx.processor(move |_this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .map(|row| {
                                let m = &report.matches[indexes[row]];
                                let target = m.range.clone();
                                let display = m.display.clone();
                                Button::new(("data-match", row))
                                    .label(format!(
                                        "{} · {} · {}",
                                        m.range.at.address, m.range.length, m.display
                                    ))
                                    .ghost()
                                    .small()
                                    .w_full()
                                    .justify_start()
                                    .tooltip(SharedString::from(m.display.clone()))
                                    .on_click(cx.listener(move |this, _, w, cx| {
                                        this.data.focus.focus(w, cx);
                                        this.data_select(target.clone(), display.clone(), true, cx);
                                    }))
                                    .into_any_element()
                            })
                            .collect()
                    }),
                );
                div()
                    .flex()
                    .flex_col()
                    .size_full()
                    .child(note(header))
                    .child(list.flex_1())
                    .into_any_element()
            }
            Mode::Rules => {
                let Some(report) = self.data.rules.clone() else {
                    return note(
                        "Load YARA rules to scan the scope. Indicators are evidence, not verdicts.",
                    )
                    .into_any_element();
                };
                let count = report.matches.len();
                let names = report
                    .result
                    .matched_rules
                    .as_ref()
                    .map_or_else(String::new, |rows| {
                        rows.iter()
                            .map(|r| r.rule.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    });
                let list = uniform_list(
                    "data-rule-matches",
                    count,
                    cx.processor(move |_this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .map(|n| {
                                let m = &report.matches[n];
                                let target = m.range.clone();
                                let name = format!("{}.{}", m.rule, m.pattern);
                                Button::new(("data-rule-match", n))
                                    .label(format!(
                                        "{} · {} · {}",
                                        m.range.at.address, m.rule, m.pattern
                                    ))
                                    .ghost()
                                    .small()
                                    .w_full()
                                    .justify_start()
                                    .on_click(cx.listener(move |this, _, w, cx| {
                                        this.data.focus.focus(w, cx);
                                        this.data_select(target.clone(), name.clone(), true, cx);
                                    }))
                                    .into_any_element()
                            })
                            .collect()
                    }),
                );
                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .child(note(format!(
                        "Matched: {}\n{} byte occurrences · YARA-X1.22.1",
                        if names.is_empty() { "none" } else { &names },
                        count
                    )))
                    .child(list.flex_1())
                    .into_any_element()
            }
            Mode::Saved => {
                let rows = self.data.bookmarks.clone();
                let selected = self.data.selection.clone();
                if rows.is_empty() {
                    return note("No saved ranges in this project").into_any_element();
                }
                uniform_list(
                    "data-bookmarks",
                    rows.len(),
                    cx.processor(move |_this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .map(|n| {
                                let b = &rows[n];
                                let target = b.range.clone();
                                let name = b.label.clone();
                                let at = b.range.at.clone();
                                div()
                                    .h(px(34.))
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Button::new(("data-bookmark", n))
                                            .label(b.label.clone())
                                            .ghost()
                                            .small()
                                            .flex_1()
                                            .min_w_0()
                                            .justify_start()
                                            .selected(selected.as_ref() == Some(&b.range))
                                            .tooltip(SharedString::from(format!(
                                                "{}:{} · {} bytes",
                                                b.range.at.space,
                                                b.range.at.address,
                                                b.range.length
                                            )))
                                            .on_click(cx.listener(move |this, _, w, cx| {
                                                this.data.focus.focus(w, cx);
                                                this.data_select(
                                                    target.clone(),
                                                    name.clone(),
                                                    true,
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(
                                        Button::new(("data-bookmark-remove", n))
                                            .label("Remove")
                                            .ghost()
                                            .xsmall()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.data_job(
                                                    Job::RemoveBookmark { at: at.clone() },
                                                    cx,
                                                )
                                            })),
                                    )
                                    .into_any_element()
                            })
                            .collect()
                    }),
                )
                .size_full()
                .into_any_element()
            }
            _ => {
                let Some(stats) = self.data.stats.clone() else {
                    return note(
                        "Choose a bounded readable scope to analyze its byte distribution",
                    )
                    .into_any_element();
                };
                let mut indexes = (0..stats.blocks.len()).collect::<Vec<_>>();
                indexes.sort_by(|a, b| {
                    stats.blocks[*b]
                        .entropy
                        .total_cmp(&stats.blocks[*a].entropy)
                        .then(a.cmp(b))
                });
                indexes.truncate(8);
                let mut pane = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .child(label(format!(
                        "{} bytes · entropy {:.3}/8",
                        stats.range.length, stats.entropy
                    )))
                    .child(label("Byte distribution"));
                let max = *stats.histogram.iter().max().unwrap_or(&1);
                let mut bars = div().h(px(38.)).flex().items_end().w_full();
                for count in &stats.histogram {
                    bars = bars.child(
                        div()
                            .flex_1()
                            .min_w(px(0.4))
                            .h(px(1. + 35. * (*count as f32) / (max.max(1) as f32)))
                            .bg(rgb(0x7d8c96)),
                    );
                }
                pane = pane
                    .child(bars)
                    .child(label("00                                            FF"))
                    .child(label("Highest entropy blocks"));
                for index in indexes {
                    let block = &stats.blocks[index];
                    let target = block.range.clone();
                    let name = format!("Entropy {:.3} · {}", block.entropy, block.range.at.address);
                    pane = pane.child(
                        Button::new(("data-entropy", index))
                            .label(format!("{}   {:.3}", block.range.at.address, block.entropy))
                            .ghost()
                            .small()
                            .justify_start()
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .accessibility_label(SharedString::from(format!(
                                "Entropy block at {}:{} length {} entropy {:.3}",
                                block.range.at.space,
                                block.range.at.address,
                                block.range.length,
                                block.entropy
                            )))
                            .on_click(cx.listener(move |this, _, w, cx| {
                                this.data.focus.focus(w, cx);
                                this.data_select(target.clone(), name.clone(), true, cx);
                            })),
                    );
                }
                pane.child(label(
                    "Entropy describes byte variety, not encryption or maliciousness",
                ))
                .into_any_element()
            }
        }
    }
    fn data_map(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let maps = self.data.maps.clone();
        let mut table = div().min_w(px(820.)).flex().flex_col().gap_1().px_3();
        let row = |values: Vec<String>| {
            let widths = [140., 144., 144., 144., 96., 70.];
            let mut row = div()
                .h(px(28.))
                .flex()
                .items_center()
                .font_family("Menlo")
                .text_size(px(11.));
            for (value, width) in values.into_iter().zip(widths) {
                row = row.child(
                    div()
                        .w(px(width))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .child(value),
                );
            }
            row
        };
        table = table.child(
            row(["Region", "Start", "End", "File offset", "Bytes", "Access"]
                .into_iter()
                .map(str::to_owned)
                .collect())
            .text_color(rgb(MUTED)),
        );
        for (n, mapping) in maps.iter().enumerate() {
            let region = &mapping.region;
            let target = Range {
                at: Location {
                    space: region.space.clone(),
                    address: region.start,
                },
                length: region.size,
            };
            table = table.child(
                div()
                    .id(("data-map", n))
                    .role(Role::Button)
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SELECTED)))
                    .aria_label(SharedString::from(format!(
                        "Region {} {}:{} to {} file {} size {} {}",
                        region.name,
                        region.space,
                        region.start,
                        mapping.end,
                        region.file_offset,
                        region.size,
                        region.permissions
                    )))
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.data.focus.focus(w, cx);
                        this.data_scope(target.clone(), cx);
                    }))
                    .child(row(vec![
                        region.name.clone(),
                        region.start.to_string(),
                        mapping.end.to_string(),
                        region.file_offset.to_string(),
                        region.size.to_string(),
                        region.permissions.clone(),
                    ])),
            );
        }
        div()
            .id("data-map-scroll")
            .flex_1()
            .min_h_0()
            .overflow_scroll()
            .child(table)
            .into_any_element()
    }
    pub(in crate::workbench) fn data_view(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if self.artifact.is_none() {
            return note("Open a binary or project to inspect data").into_any_element();
        }
        let columns = if f32::from(window.bounds().size.width) >= 1150. {
            16
        } else {
            8
        };
        let controls = self.data_controls(window, cx);
        let bytes = self.data_bytes(columns, cx);
        let body = if self.data.mode == Mode::Map {
            let mut column = div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(self.data_map(cx))
                .child(
                    div()
                        .h(px(180.))
                        .flex_shrink_0()
                        .flex()
                        .flex_col()
                        .child(bytes),
                );
            if self.data.inspector_open {
                column = column.child(self.data_inspector());
            }
            column
        } else {
            let explorer = self.data_explorer(cx);
            let mut right = div()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .flex()
                .flex_col()
                .child(bytes);
            if self.data.inspector_open {
                right = right.child(self.data_inspector());
            }
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .child(
                    div()
                        .w(px(270.))
                        .flex_shrink_0()
                        .min_h_0()
                        .id("data-explorer-scroll")
                        .overflow_y_scroll()
                        .bg(rgb(PANEL))
                        .child(explorer),
                )
                .child(right)
        };
        div()
            .id("data-workbench")
            .role(Role::Group)
            .aria_label("Binary data workbench")
            .size_full()
            .min_h_0()
            .flex()
            .flex_col()
            .key_context("Data")
            .track_focus(&self.data.focus)
            .child(controls)
            .child(body)
            .into_any_element()
    }
}
