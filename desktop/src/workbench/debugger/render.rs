use super::*;

fn note(value: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .text_color(rgb(MUTED))
        .child(value.into())
}
fn label(id: impl Into<ElementId>, value: impl Into<SharedString>) -> Stateful<Div> {
    let value = value.into();
    div()
        .id(id)
        .role(Role::Label)
        .aria_label(value.clone())
        .child(value)
}
fn string(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value[key].to_string())
}
fn small(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Button {
    Button::new(id).label(text).ghost().small()
}

impl Workbench {
    fn debugger_setup(&self, cx: &mut Context<Self>) -> AnyElement {
        let program = self.debugger.program.as_ref().or_else(|| {
            self.project
                .is_none()
                .then_some(self.path.as_ref())
                .flatten()
        });
        let program = program
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Choose executable…".into());
        let mut setup = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .max_w(px(760.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        small("debug-local", "Local")
                            .disabled(self.debugger.busy())
                            .selected(!self.debugger.remote)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.debugger.remote = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        small("debug-remote", "Remote")
                            .disabled(self.debugger.busy())
                            .selected(self.debugger.remote)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.debugger.remote = true;
                                cx.notify();
                            })),
                    ),
            )
            .child(note(if self.debugger.remote {
                "Connect through your selected debugger endpoint. Execution is not sandboxed."
            } else {
                "Run this binary on this computer. Opening a file alone never executes it."
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        note(if self.debugger.remote {
                            "Symbol image"
                        } else {
                            "Executable"
                        })
                        .w(px(90.)),
                    )
                    .child(
                        small("debug-program", program)
                            .accessibility_label("Choose matching executable or symbol image")
                            .on_click(
                                cx.listener(|this, _, w, cx| this.debugger_pick(false, w, cx)),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(note("Adapter").w(px(90.)))
                    .child(
                        small(
                            "debug-adapter",
                            self.debugger
                                .adapter
                                .as_ref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "Choose LLDB adapter…".into()),
                        )
                        .accessibility_label("Choose LLDB DAP adapter")
                        .on_click(cx.listener(|this, _, w, cx| this.debugger_pick(true, w, cx))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(note("Breakpoint").w(px(90.)))
                    .child(
                        div().flex_1().child(
                            Input::new(&self.debugger.function)
                                .small()
                                .aria_label("Initial function breakpoint")
                                .cleanable(false),
                        ),
                    ),
            )
            .child(note("Leave the breakpoint empty to stop at entry."));
        if self.debugger.remote {
            setup = setup
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(note("Endpoint").w(px(90.)))
                        .child(
                            div().w(px(260.)).child(
                                Input::new(&self.debugger.endpoint)
                                    .small()
                                    .aria_label("Remote debugger IP address and port")
                                    .cleanable(false),
                            ),
                        ),
                )
                .child(
                    small(
                        "debug-owned",
                        if self.debugger.remote_owned {
                            "Terminate owned target on close: On"
                        } else {
                            "Terminate owned target on close: Off"
                        },
                    )
                    .disabled(self.debugger.busy())
                    .selected(self.debugger.remote_owned)
                    .accessibility_label(if self.debugger.remote_owned {
                        "Terminate owned remote target on close: On"
                    } else {
                        "Terminate owned remote target on close: Off"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.debugger.remote_owned = !this.debugger.remote_owned;
                        cx.notify();
                    })),
                )
                .child(note(if self.debugger.remote_owned {
                    "Closing terminates the target you own."
                } else {
                    "Closing detaches and leaves the external target running."
                }));
        } else {
            setup = setup.child(
                small(
                    "debug-arguments",
                    format!("Arguments · {}", self.debugger.arguments.len()),
                )
                .selected(self.debugger.arguments_open)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.debugger.arguments_open = !this.debugger.arguments_open;
                    cx.notify();
                })),
            );
            if self.debugger.arguments_open {
                for (i, argument) in self.debugger.arguments.iter().enumerate() {
                    setup = setup.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(label(("debug-argument", i), argument.clone()).flex_1())
                            .child(
                                small(("debug-remove-argument", i), "Remove")
                                    .accessibility_label(format!("Remove argument{}", i + 1))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.debugger.arguments.remove(i);
                                        cx.notify();
                                    })),
                            ),
                    );
                }
                setup = setup
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div().flex_1().child(
                                    Input::new(&self.debugger.argument)
                                        .small()
                                        .aria_label("One exact launch argument")
                                        .cleanable(false),
                                ),
                            )
                            .child(
                                small("debug-add-argument", "Add argument")
                                    .disabled(self.debugger.arguments.len() >= 64)
                                    .on_click(cx.listener(|this, _, w, cx| {
                                        this.debugger.arguments.push(
                                            this.debugger.argument.read(cx).value().to_string(),
                                        );
                                        this.debugger
                                            .argument
                                            .update(cx, |input, cx| input.set_value("", w, cx));
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(note(
                        "Each row is one argument. Spaces and quotes are passed literally.",
                    ));
            }
        }
        setup = setup.child(
            div().mt_2().flex().child(
                Button::new("debug-start")
                    .label(if self.debugger.remote {
                        "Connect remote"
                    } else {
                        "Run binary"
                    })
                    .small()
                    .disabled(self.artifact.is_none() || self.debugger.busy())
                    .accessibility_label(if self.debugger.remote {
                        "Connect to selected remote debugger"
                    } else {
                        "Run selected binary with debugger"
                    })
                    .on_click(cx.listener(|this, _, _, cx| this.debugger_start(cx))),
            ),
        );
        setup.into_any_element()
    }
    fn debugger_controls(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.debugger.busy();
        let stopped = self.debugger.state() == "stopped";
        let running = self.debugger.state() == "running";
        let mut bar = div()
            .flex()
            .items_center()
            .gap_1()
            .flex_wrap()
            .px_3()
            .py_2()
            .child(
                label(
                    "debug-runtime-state",
                    format!(
                        "{}{}",
                        self.debugger.state(),
                        if busy { " · Working…" } else { "" }
                    ),
                )
                .text_size(px(12.))
                .min_w(px(110.)),
            );
        for (id, title, command, enabled) in [
            ("debug-continue", "Continue", "continue", stopped),
            ("debug-pause", "Pause", "pause", running),
            ("debug-step", "Into", "step_in", stopped),
            ("debug-next", "Over", "next", stopped),
            ("debug-out", "Out", "step_out", stopped),
        ] {
            bar = bar.child(
                small(id, title)
                    .disabled(busy || !enabled)
                    .accessibility_label(match command {
                        "step_in" => "Step into one instruction",
                        "next" => "Step over one instruction",
                        "step_out" => "Step out of current function",
                        "pause" => "Pause running target",
                        _ => "Continue target",
                    })
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.debugger_control(command, cx)),
                    ),
            );
        }
        bar = bar
            .child(
                small(
                    "debug-close",
                    if self.debugger.remote && !self.debugger.remote_owned {
                        "Detach"
                    } else {
                        "Stop"
                    },
                )
                .accessibility_label("Close debugger session")
                .on_click(cx.listener(|this, _, _, cx| this.debugger_close(cx))),
            )
            .child(div().flex_1())
            .child(
                small("debug-live-assembly", "Assembly")
                    .disabled(busy || !stopped || self.debugger.pc.is_none())
                    .accessibility_label("Navigate live PC to verified original assembly")
                    .on_click(
                        cx.listener(|this, _, _, cx| this.debugger_navigate(View::Assembly, cx)),
                    ),
            )
            .child(
                small("debug-live-code", "Code")
                    .disabled(busy || !stopped || self.debugger.pc.is_none())
                    .accessibility_label("Navigate live PC to verified original pseudocode")
                    .on_click(
                        cx.listener(|this, _, _, cx| this.debugger_navigate(View::Pseudocode, cx)),
                    ),
            );
        bar.into_any_element()
    }
    fn debugger_rows(&self, cx: &mut Context<Self>) -> AnyElement {
        let result = &self.debugger.result;
        let pane = self.debugger.pane;
        let mut content = div().flex().flex_col().gap_1().p_3().text_size(px(12.));
        let key = match pane {
            Pane::Stack => "stackFrames",
            Pane::Threads => "threads",
            Pane::Modules => "modules",
            Pane::Values => {
                if result.get("scopes").is_some() {
                    "scopes"
                } else {
                    "variables"
                }
            }
            _ => "",
        };
        if let Some(rows) = result[key].as_array() {
            if rows.is_empty() {
                content = content.child(note("No records at this stop"));
            }
            let thread_offset = if pane == Pane::Threads {
                self.debugger.thread_offset
            } else {
                0
            };
            for (i, row) in rows.iter().skip(thread_offset).take(64).enumerate() {
                let row = row.clone();
                let description = match pane {
                    Pane::Stack => format!(
                        "{}  {}",
                        string(&row, "instructionPointerReference"),
                        string(&row, "name")
                    ),
                    Pane::Threads => format!("{}  {}", row["id"], string(&row, "name")),
                    Pane::Modules => {
                        format!("{}  {}", string(&row, "addressRange"), string(&row, "name"))
                    }
                    _ => format!(
                        "{}{}",
                        string(&row, "name"),
                        row["value"]
                            .as_str()
                            .map(|v| format!("  {v}"))
                            .unwrap_or_default()
                    ),
                };
                let selected = match pane {
                    Pane::Stack => row["id"].as_i64() == Some(self.debugger.frame),
                    Pane::Threads => row["id"].as_i64() == Some(self.debugger.thread),
                    _ => false,
                };
                content = content.child(
                    Button::new(("debug-record", i))
                        .ghost()
                        .small()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(description.clone()),
                        )
                        .accessibility_label(description)
                        .justify_start()
                        .w_full()
                        .selected(selected)
                        .disabled(self.debugger.busy())
                        .on_click(cx.listener(move |this, _, w, cx| match pane {
                            Pane::Threads => {
                                this.debugger.thread = row["id"].as_i64().unwrap_or(0);
                                this.debugger.stack_offset = 0;
                                this.debugger_set_pane(Pane::Stack, cx);
                            }
                            Pane::Stack => {
                                this.debugger.frame = row["id"].as_i64().unwrap_or(0);
                                this.debugger.pc = row["instructionPointerReference"]
                                    .as_str()
                                    .map(str::to_owned);
                                this.debugger.module = row["moduleId"].as_str().map(str::to_owned);
                                this.debugger.values_reference = 0;
                                this.debugger.values_offset = 0;
                                this.debugger_set_pane(Pane::Values, cx);
                            }
                            Pane::Values => {
                                if let Some(reference) =
                                    row["variablesReference"].as_i64().filter(|r| *r > 0)
                                {
                                    this.debugger.values_reference = reference;
                                    this.debugger.values_offset = 0;
                                    this.debugger_load(cx);
                                } else if let Some(reference) = row["memoryReference"].as_str() {
                                    this.debugger
                                        .memory
                                        .update(cx, |input, cx| input.set_value(reference, w, cx));
                                    this.debugger_set_pane(Pane::Memory, cx);
                                }
                            }
                            Pane::Modules => {
                                this.debugger.result = json!({"module_detail":row});
                                cx.notify();
                            }
                            _ => {}
                        })),
                );
            }
            let offset = match pane {
                Pane::Modules => self.debugger.module_offset,
                Pane::Stack => self.debugger.stack_offset,
                Pane::Values => self.debugger.values_offset,
                Pane::Threads => thread_offset,
                _ => 0,
            };
            let next = result["next_offset"].as_u64().is_some()
                || (rows.len() == 64 && matches!(pane, Pane::Stack | Pane::Values))
                || (pane == Pane::Threads && thread_offset + 64 < rows.len());
            if offset > 0 || next {
                content = content.child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            small("debug-page-previous", "Previous64")
                                .disabled(offset == 0 || self.debugger.busy())
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match pane {
                                        Pane::Modules => {
                                            this.debugger.module_offset = offset.saturating_sub(64)
                                        }
                                        Pane::Stack => {
                                            this.debugger.stack_offset = offset.saturating_sub(64)
                                        }
                                        Pane::Threads => {
                                            this.debugger.thread_offset = offset.saturating_sub(64)
                                        }
                                        _ => {
                                            this.debugger.values_offset = offset.saturating_sub(64)
                                        }
                                    }
                                    this.debugger_load(cx);
                                })),
                        )
                        .child(
                            small("debug-page-next", "Next64")
                                .disabled(!next || self.debugger.busy())
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match pane {
                                        Pane::Modules => this.debugger.module_offset = offset + 64,
                                        Pane::Stack => this.debugger.stack_offset = offset + 64,
                                        Pane::Threads => this.debugger.thread_offset = offset + 64,
                                        _ => this.debugger.values_offset = offset + 64,
                                    }
                                    this.debugger_load(cx);
                                })),
                        )
                        .child(note(format!(
                            "Showing{}–{}",
                            offset + 1,
                            offset + rows.len()
                        ))),
                );
            }
        } else if let Some(module) = result.get("module_detail") {
            for (index, key) in ["name", "id", "path", "addressRange", "symbolStatus"]
                .into_iter()
                .enumerate()
            {
                content = content
                    .child(note(key))
                    .child(label(("debug-module-field", index), string(module, key)));
            }
            content=content.child(note("Load addresses are backend observations. Live PC navigation checks UUID, file SHA and static mapping against the open artifact."));
        } else if pane == Pane::Memory {
            content = content.child(note("Read target memory at a current stopped state"));
            if let Some(hex) = result["hex"].as_str() {
                let address = result["address"].as_str().unwrap_or("address unknown");
                content = content
                    .child(label("debug-memory-address", address.to_owned()).font_family("Menlo"));
                for (i, chunk) in hex.as_bytes().chunks(32).enumerate() {
                    let bytes = chunk
                        .chunks(2)
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .collect::<Vec<_>>()
                        .join(" ");
                    content = content.child(
                        label(
                            ("debug-memory-line", i),
                            format!("+{:04x}  {bytes}", i * 16),
                        )
                        .font_family("Menlo"),
                    );
                }
                if result["unreadableBytes"].as_u64().unwrap_or(0) > 0 {
                    content = content.child(note(format!(
                        "Unreadable bytes: {}",
                        result["unreadableBytes"]
                    )));
                }
            } else if !result.is_null() {
                content = content.child(note(
                    "No decodable memory bytes returned; the address may be unreadable.",
                ));
            }
        } else if self.debugger.state() == "running" {
            content = content.child(note("Target running. Pause to inspect a stopped state."));
        } else if self.debugger.state() == "exited" {
            let code = self
                .debugger
                .snapshot
                .as_ref()
                .and_then(|s| s["events"].as_array())
                .into_iter()
                .flatten()
                .rev()
                .find(|e| e["event"] == "exited")
                .map(|e| e["body"]["exitCode"].to_string())
                .unwrap_or_else(|| "unreported".into());
            content = content.child(label(
                "debug-exit-status",
                format!("Target exited · code {code}. Close the session to run again."),
            ));
        } else {
            content = content.child(note("Select a stopped thread or frame to inspect"));
        }
        div()
            .id("debug-records")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.debugger.scroll)
            .child(content)
            .into_any_element()
    }
    fn debugger_memory_tools(&self, cx: &mut Context<Self>) -> AnyElement {
        let count = small(
            "debug-memory-count",
            format!("{}bytes", self.debugger.memory_count),
        );
        let owner = cx.entity().downgrade();
        let count = count.dropdown_menu(move |mut menu, _, _| {
            for size in [16, 64, 256, 4096] {
                let owner = owner.clone();
                menu = menu.item(PopupMenuItem::new(format!("{size}bytes")).on_click(
                    move |_, _, app| {
                        let _ = owner.update(app, |this, cx| {
                            this.debugger.memory_count = size;
                            cx.notify();
                        });
                    },
                ));
            }
            menu
        });
        div()
            .flex()
            .gap_2()
            .items_center()
            .px_3()
            .py_2()
            .child(
                div().flex_1().child(
                    Input::new(&self.debugger.memory)
                        .small()
                        .aria_label("Runtime memory address")
                        .cleanable(false),
                ),
            )
            .child(count)
            .child(
                small("debug-memory-read", "Read memory")
                    .disabled(self.debugger.busy() || self.debugger.state() != "stopped")
                    .on_click(cx.listener(|this, _, _, cx| this.debugger_load(cx))),
            )
            .into_any_element()
    }
    fn debugger_points_view(&self, cx: &mut Context<Self>) -> AnyElement {
        let enabled = self.debugger.state() == "stopped" && !self.debugger.busy();
        let mut body = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .child(note("Function breakpoints"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            Input::new(&self.debugger.function)
                                .small()
                                .aria_label("Function breakpoint name")
                                .cleanable(false),
                        ),
                    )
                    .child(
                        small("debug-add-breakpoint", "Add function")
                            .disabled(!enabled || self.debugger.functions.len() >= 64)
                            .on_click(cx.listener(|this, _, _, cx| {
                                let name =
                                    this.debugger.function.read(cx).value().trim().to_owned();
                                if !name.is_empty() && !this.debugger.functions.contains(&name) {
                                    this.debugger.functions.push(name);
                                    this.debugger_points(false, cx);
                                }
                            })),
                    ),
            );
        for (i, name) in self.debugger.functions.iter().enumerate() {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(label(("debug-function", i), name.clone()).flex_1())
                    .child(
                        small(("debug-remove-function", i), "Remove")
                            .disabled(!enabled)
                            .accessibility_label(format!("Remove function breakpoint {name}"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.debugger.functions.remove(i);
                                this.debugger_points(false, cx);
                            })),
                    ),
            );
        }
        let owner = cx.entity().downgrade();
        let size = small(
            "debug-watch-size",
            format!("{}bytes", self.debugger.watch_size),
        )
        .dropdown_menu(move |mut menu, _, _| {
            for size in [1, 2, 4, 8] {
                let owner = owner.clone();
                menu = menu.item(PopupMenuItem::new(format!("{size}bytes")).on_click(
                    move |_, _, app| {
                        let _ = owner.update(app, |this, cx| {
                            this.debugger.watch_size = size;
                            cx.notify();
                        });
                    },
                ));
            }
            menu
        });
        let owner = cx.entity().downgrade();
        let access = small("debug-watch-access", self.debugger.watch_access).dropdown_menu(
            move |mut menu, _, _| {
                for access in ["read", "write", "readWrite"] {
                    let owner = owner.clone();
                    menu = menu.item(PopupMenuItem::new(access).on_click(move |_, _, app| {
                        let _ = owner.update(app, |this, cx| {
                            this.debugger.watch_access = access;
                            cx.notify();
                        });
                    }));
                }
                menu
            },
        );
        body=body.child(note("Hardware watchpoints · backend limits apply; writes stop on modification"))
            .child(div().flex().items_center().gap_2()
                .child(div().flex_1().child(Input::new(&self.debugger.memory).small().aria_label("Watchpoint runtime address").cleanable(false)))
                .child(size).child(access)
                .child(small("debug-add-watchpoint","Add watchpoint").disabled(!enabled||self.debugger.watchpoints.len()>=4)
                    .on_click(cx.listener(|this,_,_,cx|{let address=this.debugger.memory.read(cx).value().trim().to_owned();if !address.is_empty(){this.debugger.watchpoints.push(json!({"address":address,"bytes":this.debugger.watch_size,"access":this.debugger.watch_access}));this.debugger_points(true,cx);}}))));
        for (i, point) in self.debugger.watchpoints.iter().enumerate() {
            let description = format!(
                "{} · {}bytes · {}",
                string(point, "address"),
                point["bytes"],
                string(point, "access")
            );
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(label(("debug-watchpoint", i), description).flex_1())
                    .child(
                        small(("debug-remove-watchpoint", i), "Remove")
                            .disabled(!enabled)
                            .accessibility_label(format!("Remove hardware watchpoint{}", i + 1))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.debugger.watchpoints.remove(i);
                                this.debugger_points(true, cx);
                            })),
                    ),
            );
        }
        let points = self.debugger.point_result["backend"]["breakpoints"]
            .as_array()
            .or_else(|| self.debugger.point_result["breakpoints"].as_array());
        if let Some(points) = points {
            for (i, point) in points.iter().enumerate() {
                body = body.child(label(
                    ("debug-point-response", i),
                    format!(
                        "{}{}",
                        if point["verified"] == true {
                            "Verified"
                        } else {
                            "Unverified"
                        },
                        point["message"]
                            .as_str()
                            .map(|v| format!(" · {v}"))
                            .unwrap_or_default()
                    ),
                ));
            }
        }
        div()
            .id("debug-points-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(body)
            .into_any_element()
    }
    pub(in crate::workbench) fn debugger_view(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut body = div().size_full().min_h_0().flex().flex_col();
        if self.debugger.snapshot.is_none() {
            body = body.child(
                div()
                    .id("debug-setup-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(self.debugger_setup(cx)),
            );
            if self.debugger.busy() {
                body = body.child(
                    small("debug-cancel-start", "Cancel debugger request")
                        .on_click(cx.listener(|this, _, _, cx| this.debugger_close(cx))),
                );
            }
        } else {
            body = body.child(self.debugger_controls(cx));
            let mut panes = div().flex().items_center().gap_1().px_3().py_1();
            for (index, pane) in Pane::ALL.into_iter().enumerate() {
                panes = panes.child(
                    small(("debug-pane", index), pane.label())
                        .selected(self.debugger.pane == pane)
                        .disabled(self.debugger.busy())
                        .on_click(
                            cx.listener(move |this, _, _, cx| this.debugger_set_pane(pane, cx)),
                        ),
                );
            }
            panes = panes.child(div().flex_1()).child(
                small("debug-refresh", "Refresh")
                    .disabled(self.debugger.busy() || self.debugger.state() != "stopped")
                    .on_click(cx.listener(|this, _, _, cx| this.debugger_load(cx))),
            );
            if self.debugger.pane == Pane::Values {
                panes = panes.child(
                    small("debug-values-scopes", "Frame scopes")
                        .disabled(self.debugger.busy())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.debugger.values_reference = 0;
                            this.debugger.values_offset = 0;
                            this.debugger_load(cx);
                        })),
                )
            }
            body = body.child(panes);
            if self.debugger.pane == Pane::Memory {
                body = body.child(self.debugger_memory_tools(cx));
            }
            body = body.child(if self.debugger.pane == Pane::Points {
                self.debugger_points_view(cx)
            } else {
                self.debugger_rows(cx)
            });
            let reason = if self.debugger.state() == "stopped" {
                let stopped = self
                    .debugger
                    .snapshot
                    .as_ref()
                    .and_then(|s| s["events"].as_array())
                    .into_iter()
                    .flatten()
                    .rev()
                    .find(|e| e["event"] == "stopped");
                let reason = stopped
                    .and_then(|e| {
                        e["body"]["description"]
                            .as_str()
                            .or_else(|| e["body"]["reason"].as_str())
                    })
                    .unwrap_or("Stopped");
                format!(
                    "{} · Thread{}{}",
                    reason.chars().take(160).collect::<String>(),
                    self.debugger.thread,
                    self.debugger
                        .pc
                        .as_ref()
                        .map(|pc| format!(" · PC{pc}"))
                        .unwrap_or_default()
                )
            } else if self.debugger.remote {
                if self.debugger.remote_owned {
                    "Remote · close terminates your target"
                } else {
                    "Remote · close detaches your target"
                }
                .into()
            } else {
                "Local target".into()
            };
            body = body.child(
                label("debug-stop-reason", reason)
                    .text_size(px(11.))
                    .text_color(rgb(MUTED))
                    .px_3()
                    .py_2(),
            );
        }
        if let Some(error) = &self.debugger.error {
            body = body.child(
                label("debug-runtime-error", error.clone())
                    .p_3()
                    .bg(rgb(0x493b32)),
            );
        }
        body.into_any_element()
    }
}
