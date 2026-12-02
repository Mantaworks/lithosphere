//! Native command discovery reuses ordinary workbench actions.
use super::*;
use gpui_component::{
    WindowExt,
    command::{Command, CommandItem, CommandState},
    dialog::DialogEntrance,
};
use std::{cell::Cell, rc::Rc};

type Entry = (&'static str, &'static str, Box<dyn Action>);
fn entries() -> Vec<Entry> {
    vec![
        ("Open binary or project", "⌘O", Box::new(Open)),
        ("New investigation window", "⌘N", Box::new(NewWindow)),
        ("Reload project", "⌘R", Box::new(Retry)),
        ("Back", "⌘[", Box::new(Back)),
        ("Forward", "⌘]", Box::new(Forward)),
        ("Go to address", "⌘L", Box::new(AddressEntry)),
        ("Filter symbols", "⌘F", Box::new(Filter)),
        ("Pseudocode", "⌘1", Box::new(Pseudocode)),
        ("Assembly", "⌘2", Box::new(Assembly)),
        ("Hex bytes", "⌘3", Box::new(Bytes)),
        ("Control flow graph", "⌘4", Box::new(Graph)),
        ("Type evidence", "⌘5", Box::new(Types)),
        ("Edit analyst name", "⌘⇧N", Box::new(EditName)),
        ("Edit function type", "⌘⇧T", Box::new(EditType)),
        ("Edit comment", "", Box::new(EditComment)),
        ("Review analyst and agent changes", "⌘⌥H", Box::new(Changes)),
        ("Search and binary data", "⌘6", Box::new(Data)),
        ("Compare versions", "⌘7", Box::new(Compare)),
        ("Review patches", "⌘8", Box::new(Patches)),
        ("Language evidence", "⌘9", Box::new(Languages)),
        ("Debugger and recorded calls", "⌘0", Box::new(Debugger)),
        ("Saved investigations", "⌘⌥I", Box::new(Investigations)),
        ("Toggle linked listing split", "⌘\\", Box::new(ToggleSplit)),
        ("Show or hide details", "⌘I", Box::new(ToggleDetails)),
        ("Show or hide references", "⌘⌥R", Box::new(ToggleReferences)),
        ("Expand or fold machine state", "⌘⇧S", Box::new(ToggleState)),
        ("Increase code text size", "⌘+", Box::new(IncreaseCodeSize)),
        ("Decrease code text size", "⌘-", Box::new(DecreaseCodeSize)),
        ("Reset code text size (100%)", "", Box::new(ResetCodeSize)),
        ("Cancel background analysis", "⌘.", Box::new(Cancel)),
        ("Debugger continue", "F5", Box::new(DebugContinue)),
        ("Debugger pause", "F6", Box::new(DebugPause)),
        ("Debugger step into", "F11", Box::new(DebugStep)),
        ("Debugger step over", "F10", Box::new(DebugNext)),
        ("Close debug session", "⇧F5", Box::new(DebugClose)),
    ]
}
impl Workbench {
    pub(super) fn open_commands(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if window.has_active_dialog(cx) {
            return;
        }
        let state = cx.new(|cx| CommandState::new(window, cx));
        let first = Cell::new(true);
        let commands = Rc::new(entries());
        let focus = self.root_focus.clone();
        let mutating = self.data.mutating;
        self.input("open_commands", window);
        window.open_dialog(cx, move |dialog, window, cx| {
            if first.replace(false) {
                let handle = state.read(cx).focus_handle(cx);
                handle.focus(window, cx);
            }
            let actions = commands.clone();
            let focus = focus.clone();
            dialog
                .title("Commands")
                .w(px(500.))
                .entrance(DialogEntrance::None)
                .child(
                    Command::new(&state)
                        .placeholder("Find a command…")
                        .items(commands.iter().map(|(label, shortcut, _)| {
                            CommandItem::new()
                                .label(format!("{label}   {}", shortcut_label(shortcut)))
                                .disabled(mutating)
                        }))
                        .on_confirm(move |index, window, cx| {
                            if let Some((_, _, action)) = actions.get(index.row) {
                                let action = action.boxed_clone();
                                window.close_dialog(cx);
                                focus.focus(window, cx);
                                window.dispatch_action(action, cx);
                            }
                        }),
                )
        });
    }
}
