//! A review entry into the real workbench with project writes confined to fixtures.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scenario {
    Populated,
    Saved,
    Empty,
    Loading,
    Error,
    Partial,
}
impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Self::Populated => "populated",
            Self::Saved => "saved",
            Self::Empty => "empty",
            Self::Loading => "loading",
            Self::Error => "error",
            Self::Partial => "partial",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "populated" => Self::Populated,
            "saved" => Self::Saved,
            "empty" => Self::Empty,
            "loading" => Self::Loading,
            "error" => Self::Error,
            "partial" => Self::Partial,
            _ => return None,
        })
    }
}
#[derive(Clone)]
pub(crate) struct Control {
    root: PathBuf,
    scenario: Scenario,
}
impl Control {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            scenario: Scenario::Populated,
        }
    }
    pub(crate) fn from_url(url: &str) -> Option<Self> {
        let (encoded, scenario) = url
            .strip_prefix("lithosphere-preview://")?
            .split_once('/')?;
        if encoded.is_empty() || encoded.len() > 4096 || encoded.len() % 2 != 0 {
            return None;
        }
        let path = encoded
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            root: PathBuf::from(String::from_utf8(path).ok()?),
            scenario: Scenario::parse(scenario.trim_end_matches('/'))?,
        })
    }
    pub(super) fn path(&self) -> PathBuf {
        self.root.join(match self.scenario {
            Scenario::Empty => "Empty.litho",
            Scenario::Partial => "Partial.litho",
            Scenario::Error => "Missing.litho",
            _ => "Populated.litho",
        })
    }
    pub(super) fn view(&self) -> View {
        match self.scenario {
            Scenario::Saved => View::Investigations,
            Scenario::Empty => View::Changes,
            _ => View::Pseudocode,
        }
    }
    pub(super) fn loading(&self) -> bool {
        self.scenario == Scenario::Loading
    }
    /// Runs on the existing reader worker, before any project is opened.
    pub(super) fn check(&self, path: &std::path::Path) -> Result<()> {
        let root = self
            .root
            .canonicalize()
            .map_err(|e| Error::new("preview_fixture", e.to_string()))?;
        let temporary = std::env::temp_dir()
            .canonicalize()
            .map_err(|e| Error::new("preview_fixture", e.to_string()))?;
        if !root.starts_with(temporary)
            || !root
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("lithosphere-preview-"))
        {
            return Err(Error::new(
                "preview_scope",
                "Use the isolated directory produced by scripts/preview_native.py",
            ));
        }
        let marker = root.join("preview.json");
        let meta = std::fs::symlink_metadata(&marker)
            .map_err(|e| Error::new("preview_fixture", e.to_string()))?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
            return Err(Error::new("preview_fixture", "Invalid preview marker"));
        }
        let marker: Value = serde_json::from_slice(
            &std::fs::read(marker).map_err(|e| Error::new("preview_fixture", e.to_string()))?,
        )
        .map_err(|e| Error::new("preview_fixture", e.to_string()))?;
        if marker["schema_version"] != 1 || marker["kind"] != "lithosphere_native_preview" {
            return Err(Error::new("preview_fixture", "Unrecognized preview data"));
        }
        let actual = if path.exists() {
            path.canonicalize()
        } else {
            path.parent()
                .ok_or_else(|| Error::new("preview_scope", "Preview file has no parent"))?
                .canonicalize()
                .map(|p| p.join(path.file_name().unwrap_or_default()))
        }
        .map_err(|e| Error::new("preview_fixture", e.to_string()))?;
        if !actual.starts_with(root) {
            return Err(Error::new(
                "preview_scope",
                "Preview windows open fixture projects only",
            ));
        }
        Ok(())
    }
}
impl Workbench {
    pub(super) fn view_allowed(&self, view: View) -> bool {
        self.preview.is_none()
            || matches!(
                view,
                View::Pseudocode
                    | View::Assembly
                    | View::Bytes
                    | View::Graph
                    | View::Types
                    | View::Investigations
                    | View::Changes
            )
    }
    fn preview_scenario(&mut self, scenario: Scenario, cx: &mut Context<Self>) {
        if self.data.mutating || self.annotations.pending() {
            self.error = Some(
                "Apply or cancel the current edit before changing the preview scenario".into(),
            );
            cx.notify();
            return;
        }
        let Some(preview) = &mut self.preview else {
            return;
        };
        preview.scenario = scenario;
        self.view = preview.view();
        let path = preview.path();
        self.open_path(path, cx);
    }
    pub(super) fn preview_bar(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let preview = self.preview.as_ref()?;
        let mut row = div()
            .h(px(34.))
            .flex_shrink_0()
            .px(px(12.))
            .flex()
            .items_center()
            .gap(px(6.))
            .text_size(px(11.))
            .child(
                div()
                    .text_color(rgb(MUTED))
                    .child(format!("Preview · {}", preview.scenario.name())),
            );
        for (label, scenario) in [
            ("Populated", Scenario::Populated),
            ("Saved", Scenario::Saved),
            ("Empty", Scenario::Empty),
            ("Loading", Scenario::Loading),
            ("Error", Scenario::Error),
            ("Partial", Scenario::Partial),
            ("Recover", Scenario::Populated),
        ] {
            row = row.child(
                command(label)
                    .selected(preview.scenario == scenario && label != "Recover")
                    .disabled(self.data.mutating)
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.preview_scenario(scenario, cx)),
                    ),
            );
        }
        Some(
            row.child(div().flex_1())
                .child(div().text_color(rgb(MUTED)).child(if preview.loading() {
                    "Simulated reader delay · cancel with ⌘."
                } else {
                    "Sample projects · external execution disabled"
                }))
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Control, Scenario};
    use std::path::PathBuf;
    #[test]
    fn preview_links_are_bounded_and_only_route_declared_scenarios() {
        let path = "/tmp/lithosphere-preview-历史";
        let encoded = path
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let link = format!("lithosphere-preview://{encoded}/saved");
        let control = Control::from_url(&link).unwrap();
        assert_eq!(control.root, PathBuf::from(path));
        assert!(control.scenario == Scenario::Saved);
        for invalid in [
            "https://example.com/preview",
            "lithosphere-preview://ff/saved",
            "lithosphere-preview://123/saved",
            "lithosphere-preview://00/execute",
            "lithosphere-preview://00/saved?execute=true",
        ] {
            assert!(Control::from_url(invalid).is_none());
        }
    }
    #[test]
    fn preview_paths_reject_external_files_and_symlink_escapes() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(format!("lithosphere-preview-{suffix}"));
        std::fs::create_dir(&root).unwrap();
        let outside = std::env::temp_dir().join(format!("lithosphere-outside-preview-{suffix}"));
        std::fs::write(&outside, b"unrelated fixture").unwrap();
        let marker = root.join("preview.json");
        std::fs::write(
            &marker,
            br#"{"schema_version":1,"kind":"lithosphere_native_preview"}"#,
        )
        .unwrap();
        let path = root.join("Populated.litho");
        std::fs::write(&path, b"private fixture").unwrap();
        let control = Control::new(root.clone());
        assert!(control.check(&path).is_ok());
        assert!(control.check(&root.join("Missing.litho")).is_ok());
        assert_eq!(control.check(&outside).unwrap_err().code, "preview_scope");
        #[cfg(unix)]
        {
            let escape = root.join("Escaped.litho");
            std::os::unix::fs::symlink(&outside, &escape).unwrap();
            assert_eq!(control.check(&escape).unwrap_err().code, "preview_scope");
            std::fs::remove_file(&marker).unwrap();
            std::os::unix::fs::symlink(&outside, &marker).unwrap();
            assert_eq!(control.check(&path).unwrap_err().code, "preview_fixture");
        }
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(outside).unwrap();
    }
}
