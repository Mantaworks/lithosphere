mod code_projection;
mod code_style;
mod selection;
mod type_rows;
mod workbench;
use gpui::{App, Bounds, WindowBounds, WindowOptions, prelude::*, px, size};
use std::{path::PathBuf, sync::Arc};
use workbench::{Trace, Workbench};
fn main() {
    if let Some(status) = lithosphere_app::data_rules::worker_entrypoint() {
        std::process::exit(status);
    }
    let mut args = std::env::args_os().skip(1);
    let mut initial = None;
    // Optional local diagnostics for a normal Launch Services app launch, which
    // cannot supply CLI arguments. Explicit --trace still takes precedence.
    let mut trace_path = std::env::var_os("LITHOSPHERE_UI_TRACE")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let mut preview = None;
    while let Some(arg) = args.next() {
        if arg == "--trace" {
            trace_path = args.next().map(PathBuf::from);
            if trace_path.is_none() {
                eprintln!("--trace requires a local output path");
                return;
            }
        } else if arg == "--preview" {
            let Some(root) = args.next().map(PathBuf::from) else {
                eprintln!("--preview requires a directory from scripts/preview_native.py");
                return;
            };
            preview = Some(workbench::preview::Control::new(root));
        } else if arg == "--help" {
            println!(
                "Usage: lithosphere-desktop [BINARY_OR_PROJECT] [--trace LOCAL_JSON_PATH] [--preview FIXTURE_DIRECTORY]\nOptional local diagnostics: LITHOSPHERE_UI_TRACE=LOCAL_JSON_PATH"
            );
            return;
        } else if initial.is_none() {
            initial = Some(PathBuf::from(arg));
        } else {
            eprintln!("Unexpected argument");
            return;
        }
    }
    if preview.is_some() && initial.is_some() {
        eprintln!("Preview fixtures and real project arguments are separate modes");
        return;
    }
    gpui::profiler::set_trace_enabled(trace_path.is_some());
    let trace = Arc::new(Trace {
        enabled: trace_path.is_some(),
        ..Default::default()
    });
    let application = gpui_platform::application();
    let (url_send, url_receive) = async_channel::bounded(16);
    application.on_open_urls(move |urls| {
        for url in urls {
            if url.starts_with("lithosphere-preview://") {
                let _ = url_send.try_send(url);
            }
        }
    });
    application.run(move |cx: &mut App| {
        gpui_component::init(cx);
        gpui_component::Theme::change(gpui_component::ThemeMode::Dark, None, cx);
        let theme = gpui_component::Theme::global_mut(cx);
        theme.font_size = px(13.);
        theme.radius = px(5.);
        theme.colors.background = gpui::rgb(0x18181b).into();
        theme.colors.foreground = gpui::rgb(0xe3e3e8).into();
        theme.colors.muted_foreground = gpui::rgb(0xa0a0aa).into();
        theme.colors.border = gpui::rgb(0x303034).into();
        theme.colors.input = gpui::rgb(0x303034).into();
        theme.colors.accent = gpui::rgb(0x303034).into();
        theme.colors.accent_foreground = gpui::rgb(0xe3e3e8).into();
        theme.colors.button = gpui::rgb(0x252528).into();
        theme.colors.button_hover = gpui::rgb(0x303034).into();
        theme.colors.button_active = gpui::rgb(0x39393e).into();
        theme.colors.button_foreground = gpui::rgb(0xe3e3e8).into();
        theme.colors.ring = gpui::rgb(0x9999a8).into();
        cx.set_global(Workbenches::default());
        cx.on_action(|_: &workbench::Quit, cx| request_quit(cx));
        cx.set_menus([
            gpui::Menu::new("Lithosphere")
                .items([gpui::MenuItem::action("Quit Lithosphere", workbench::Quit)]),
            gpui::Menu::new("File").items([
                gpui::MenuItem::action("New Window", workbench::NewWindow),
                gpui::MenuItem::action("Open Binary or Project…", workbench::Open),
                gpui::MenuItem::action("Reload Document", workbench::Retry),
                gpui::MenuItem::action("Close Window", workbench::CloseWindow),
            ]),
            gpui::Menu::new("Navigate").items([
                gpui::MenuItem::action("Back", workbench::Back),
                gpui::MenuItem::action("Forward", workbench::Forward),
                gpui::MenuItem::action("Go to Address", workbench::AddressEntry),
            ]),
            gpui::Menu::new("Edit").items([
                gpui::MenuItem::action("Edit Name…", workbench::EditName),
                gpui::MenuItem::action("Edit Comment…", workbench::EditComment),
                gpui::MenuItem::action("Edit Function Type…", workbench::EditType),
            ]),
            gpui::Menu::new("Debug").items([
                gpui::MenuItem::action("Debugger", workbench::Debugger),
                gpui::MenuItem::action("Continue", workbench::DebugContinue),
                gpui::MenuItem::action("Pause", workbench::DebugPause),
                gpui::MenuItem::action("Step Into", workbench::DebugStep),
                gpui::MenuItem::action("Step Over", workbench::DebugNext),
                gpui::MenuItem::action("Step Out", workbench::DebugOut),
                gpui::MenuItem::action("Close Debug Session", workbench::DebugClose),
            ]),
            gpui::Menu::new("Window").items([
                gpui::MenuItem::action("Compact (900 × 650)", workbench::CompactWindow),
                gpui::MenuItem::action("Large (1440 × 900)", workbench::WideWindow),
            ]),
            gpui::Menu::new("View").items([
                gpui::MenuItem::action("Commands…", workbench::Commands),
                gpui::MenuItem::action("Split Listing", workbench::ToggleSplit),
                gpui::MenuItem::action("Pseudocode", workbench::Pseudocode),
                gpui::MenuItem::action("Assembly", workbench::Assembly),
                gpui::MenuItem::action("Bytes", workbench::Bytes),
                gpui::MenuItem::action("Graph", workbench::Graph),
                gpui::MenuItem::action("Types", workbench::Types),
                gpui::MenuItem::action("Data", workbench::Data),
                gpui::MenuItem::action("Compare Versions", workbench::Compare),
                gpui::MenuItem::action("Patch", workbench::Patches),
                gpui::MenuItem::action("Languages", workbench::Languages),
                gpui::MenuItem::action("Saved Investigations", workbench::Investigations),
                gpui::MenuItem::action("Project Changes", workbench::Changes),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("Functions", workbench::Functions),
                gpui::MenuItem::action("Strings", workbench::Strings),
                gpui::MenuItem::action("Details", workbench::ToggleDetails),
                gpui::MenuItem::action("References", workbench::ToggleReferences),
                gpui::MenuItem::action("Expand or Fold Machine State", workbench::ToggleState),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("Increase Code Text Size", workbench::IncreaseCodeSize),
                gpui::MenuItem::action("Decrease Code Text Size", workbench::DecreaseCodeSize),
                gpui::MenuItem::action("Reset Code Text Size (100%)", workbench::ResetCodeSize),
                gpui::MenuItem::action("Capture Timings", workbench::CaptureTimings),
            ]),
        ]);
        workbench::bind_keys(cx);
        let saved = trace.clone();
        let path = trace_path.clone();
        cx.on_app_quit(move |cx| {
            let trace = saved.clone();
            let path = path.clone();
            cx.background_executor().spawn(async move {
                if let Some(path) = path {
                    let events = trace
                        .events
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let result = serde_json::to_vec_pretty(
                        &serde_json::json!({"schema_version":1,"events":events}),
                    )
                    .map_err(|e| e.to_string())
                    .and_then(|data| std::fs::write(path, data).map_err(|e| e.to_string()));
                    if let Err(error) = result {
                        eprintln!("Could not write requested UI trace: {error}");
                    }
                }
            })
        })
        .detach();
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let url_trace = trace.clone();
        cx.spawn(async move |cx| {
            while let Ok(url) = url_receive.recv().await {
                if let Some(preview) = workbench::preview::Control::from_url(&url) {
                    let trace = url_trace.clone();
                    cx.update(|cx| {
                        if let Err(error) = open_workbench_window(cx, trace, None, Some(preview)) {
                            eprintln!("Could not open preview: {error}");
                        } else {
                            cx.activate(true);
                        }
                    });
                }
            }
        })
        .detach();
        if let Err(error) =
            open_workbench_window(cx, trace.clone(), initial.clone(), preview.clone())
        {
            eprintln!("Could not open Lithosphere: {error}");
            cx.quit();
            return;
        }
        cx.activate(true);
    });
}

fn open_workbench_window(
    cx: &mut App,
    trace: Arc<Trace>,
    initial: Option<PathBuf>,
    preview: Option<workbench::preview::Control>,
) -> Result<(), String> {
    // Each window owns one bounded serial worker and its own document/focus state.
    if cx.windows().len() >= 8 {
        return Err(
            "Eight investigation windows are open; close one before opening another".into(),
        );
    }
    let bounds = Bounds::centered(None, size(px(1280.), px(820.)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("Lithosphere".into()),
                traffic_light_position: Some(gpui::point(px(12.), px(12.))),
                ..gpui_component::TitleBar::title_bar_options()
            }),
            window_min_size: Some(size(px(760.), px(500.))),
            ..gpui_component::TitleBar::window_options()
        },
        move |window, cx| {
            let view = cx.new(|cx| Workbench::new(window, cx, trace, initial, preview));
            let weak = view.downgrade();
            let close = weak.clone();
            window.on_window_should_close(cx, move |_, cx| {
                close
                    .update(cx, |this, cx| this.can_close(cx))
                    .unwrap_or(true)
            });
            cx.global_mut::<Workbenches>()
                .0
                .retain(|(view, _)| view.upgrade().is_some());
            cx.global_mut::<Workbenches>()
                .0
                .push((weak, window.window_handle()));
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[derive(Default)]
struct Workbenches(Vec<(gpui::WeakEntity<Workbench>, gpui::AnyWindowHandle)>);
impl gpui::Global for Workbenches {}
fn request_quit(cx: &mut App) {
    let windows = cx.global::<Workbenches>().0.clone();
    for (view, handle) in windows {
        if !view
            .update(cx, |this, cx| this.can_close(cx))
            .unwrap_or(true)
        {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
            return;
        }
    }
    cx.quit();
}
