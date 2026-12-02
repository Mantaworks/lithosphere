//! Model/store regressions only. Actual hook acceptance uses the real fixture.
use crate::*;
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static SERIAL: AtomicU64 = AtomicU64::new(1);
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "lithosphere-observation-test-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn identity() -> Identity {
    Identity {
        project_id: "project".into(),
        revision: "0x1".into(),
        artifact: "artifact".into(),
        artifact_sha256: "a".repeat(64),
        mapping_sha256: "b".repeat(64),
    }
}
fn module() -> Module {
    Module {
        path: PathBuf::from("/fixture"),
        runtime_header: 0x100100000,
        static_header: 0x100000000,
        size: 0x3000,
        architecture: "aarch64".into(),
        header_sha256: "c".repeat(64),
        regions: vec![
            Region {
                start: 0x100000000,
                size: 0x1000,
                permissions: "r-x".into(),
            },
            Region {
                start: 0x100002000,
                size: 0x1000,
                permissions: "rw-".into(),
            },
        ],
    }
}
fn recording(id: &str) -> Recording {
    Recording {
        schema_version: 1,
        id: id.into(),
        identity: identity(),
        backend: json!({"test_model_only":true}),
        pid: 123,
        module: module(),
        options: Options {
            pid: 123,
            module_file: "/fixture".into(),
            hooks: vec![Hook {
                id: "mix".into(),
                address: "0x100000010".into(),
                argument_count: 2,
                trace: true,
            }],
            queue_capacity: 8,
            retained_limit: 8,
            sample_every: 1,
            thread_ids: vec![],
            max_duration_ms: 600000,
        },
        state: "detached".into(),
        started_ms: 1,
        finished_ms: Some(2),
        counts: Counts {
            seen: 1,
            ..Counts::default()
        },
        retained_dropped: 0,
        loss_unknown: false,
        events: vec![Event {
            sequence: 1,
            timestamp_ms: 1,
            hook: "mix".into(),
            thread_id: 9,
            location: module().frame("0x100100010").unwrap(),
            caller: module().frame("0x100100020").unwrap(),
            arguments: vec!["0xffffffffffffffff".into(), "0x7".into()],
            return_value: "0x4".into(),
            trace: vec![],
            trace_error: None,
        }],
    }
}
#[test]
fn mappings_preserve_full_width_and_reject_gaps_data_ambiguity_and_overflow() {
    let mut image = module();
    assert_eq!(image.map(0x100100010), Some(0x100000010));
    assert_eq!(number("0xffffffffffffffff").unwrap(), u64::MAX);
    assert!(number("0x10000000000000000").is_err());
    assert!(number("10").is_err());
    assert_eq!(image.map(0x100101010), None);
    assert_eq!(image.map(0x100102010), None);
    image.regions.push(image.regions[0].clone());
    assert_eq!(image.map(0x100100010), None);
    image = module();
    image.static_header = u64::MAX;
    assert_eq!(image.map(0x100100010), None);
}
#[test]
fn read_only_queries_need_no_backend_and_create_no_state() {
    let temp = Temporary::new();
    let root = temp.0.join("records");
    let mut service = Service::new(store::Store::new(root.clone()));
    let data = service
        .inspect(
            &identity(),
            ReadRequest::List {
                offset: 0,
                limit: 16,
            },
        )
        .unwrap();
    assert_eq!(data["total"], 0);
    assert!(!root.exists());
    assert_eq!(
        service
            .execute(identity(), None, Request::Probe, 1000, &|| false)
            .unwrap_err()
            .code,
        "execution_denied"
    );
}
#[test]
fn restart_preserves_raw_words_filters_and_labels_stale_revision() {
    let temp = Temporary::new();
    let root = temp.0.join("records");
    let store = store::Store::new(root.clone());
    store.save(&recording("12345678")).unwrap();
    drop(store);
    let service = Service::new(store::Store::new(root));
    let mut current = identity();
    current.revision = "0x2".into();
    let data = service
        .inspect(
            &current,
            ReadRequest::Inspect {
                recording_id: "12345678".into(),
                offset: 0,
                limit: 64,
                thread_id: Some(9),
                hook: Some("mix".into()),
            },
        )
        .unwrap();
    assert_eq!(data["recording"]["identity_matches"], false);
    assert_eq!(data["recording"]["absence_proves_unreachable"], false);
    assert_eq!(data["events"][0]["arguments"][0], "0xffffffffffffffff");
    let empty = service
        .inspect(
            &current,
            ReadRequest::Inspect {
                recording_id: "12345678".into(),
                offset: 0,
                limit: 64,
                thread_id: Some(10),
                hook: None,
            },
        )
        .unwrap();
    assert_eq!(empty["filtered_total"], 0);
}
#[test]
fn recording_count_path_and_schema_limits_are_enforced() {
    let temp = Temporary::new();
    let store = store::Store::new(temp.0.join("records"));
    for i in 0..16 {
        store.save(&recording(&format!("{i:08x}"))).unwrap();
    }
    assert!(store.save(&recording("ffffffff")).is_err());
    store.save(&recording("00000000")).unwrap();
    assert!(store.load("../12345678").is_err());
    let mut bad = recording("00000000");
    bad.schema_version = 2;
    fs::write(
        temp.0.join("records/00000000.json"),
        serde_json::to_vec(&bad).unwrap(),
    )
    .unwrap();
    assert!(store.load("00000000").is_err());
}
#[test]
fn abandoned_capture_is_explicitly_incomplete_after_restart() {
    let mut record = recording("12345678");
    record.state = "recording".into();
    record.finished_ms = None;
    let data = store::summary(&record, &identity(), None);
    assert_eq!(data["state"], "interrupted");
    assert_eq!(data["loss_unknown"], true);
    let live = store::summary(&record, &identity(), Some("12345678"));
    assert_eq!(live["state"], "recording");
}
#[test]
fn persisted_oversized_word_rejects_before_native_text_layout() {
    let temp = Temporary::new();
    let root = temp.0.join("records");
    let store = store::Store::new(root.clone());
    store.save(&recording("12345678")).unwrap();
    let mut bad = recording("12345678");
    bad.events[0].arguments[0] = "0x".to_owned() + &"a".repeat(100000);
    fs::write(
        root.join("12345678.json"),
        serde_json::to_vec(&bad).unwrap(),
    )
    .unwrap();
    assert!(store.load("12345678").is_err());
}
#[cfg(unix)]
#[test]
fn symlink_sidecars_and_recordings_are_rejected() {
    let temp = Temporary::new();
    let actual = temp.0.join("actual");
    fs::create_dir(&actual).unwrap();
    let root = temp.0.join("records");
    std::os::unix::fs::symlink(&actual, &root).unwrap();
    assert!(store::Store::new(root)
        .save(&recording("12345678"))
        .is_err());
    let store = store::Store::new(actual.clone());
    store.save(&recording("12345678")).unwrap();
    std::os::unix::fs::symlink(actual.join("12345678.json"), actual.join("87654321.json")).unwrap();
    assert!(store.load("87654321").is_err());
}
