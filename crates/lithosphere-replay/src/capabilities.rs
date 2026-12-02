//! Installation/facility facts, never a fabricated recording or replay success.
use crate::{process, Configuration, Error, Result, VERSION};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

fn text(path: &str) -> Option<String> {
    let mut value = String::new();
    File::open(path)
        .ok()?
        .take(4096)
        .read_to_string(&mut value)
        .ok()?;
    Some(value.trim().into())
}
fn executable(
    path: &Path,
    args: &[&str],
    cancelled: &dyn Fn() -> bool,
    environment: &[(String, String)],
) -> Result<Value> {
    let path = path
        .canonicalize()
        .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
    let meta = path
        .metadata()
        .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
    if !meta.is_file() || meta.len() > 134217728 {
        return Err(Error::new(
            "replay_configuration",
            "backend must be a bounded regular operator-selected executable",
        ));
    }
    let mut bytes = vec![];
    File::open(&path)
        .map_err(|e| Error::new("replay_configuration", e.to_string()))?
        .take(134217729)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("replay_configuration", e.to_string()))?;
    if bytes.len() > 134217728 {
        return Err(Error::new(
            "replay_configuration",
            "backend changed beyond size budget",
        ));
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    drop(bytes);
    let (exit, out, err) =
        process::collect_with_environment(&path, args, 1000, 32768, cancelled, environment)?;
    if exit != 0 {
        return Err(Error::new(
            "replay_backend_version",
            format!(
                "{} version probe exit{exit}; stdout={:?}; stderr={:?}",
                path.file_name().unwrap_or_default().to_string_lossy(),
                out.chars().take(256).collect::<String>(),
                err.chars().take(512).collect::<String>()
            ),
        ));
    }
    Ok(
        json!({"version":out.lines().next().unwrap_or("").trim(),"executable_sha256":digest,
        "diagnostics":err.trim().chars().take(2048).collect::<String>()}),
    )
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn branch_counter() -> Value {
    use std::os::raw::{c_int, c_long};
    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
        fn close(fd: c_int) -> c_int;
    }
    #[cfg(target_arch = "x86_64")]
    const NUMBER: c_long = 298;
    #[cfg(target_arch = "aarch64")]
    const NUMBER: c_long = 241;
    // Linux perf_event_attr,128zeroed bytes; type=HARDWARE, config=BRANCH_INSTRUCTIONS,
    // exclude kernel/hypervisor. This only opens/closes our own user-mode counter.
    let mut attr = [0u8; 128];
    attr[4..8].copy_from_slice(&128u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&5u64.to_ne_bytes());
    attr[40..48].copy_from_slice(&((1u64 << 5) | (1u64 << 6)).to_ne_bytes());
    // SAFETY: valid zeroed attr buffer with declared length, syscall arguments
    // use the documented Linux ABI, and a successful descriptor is closed once.
    let fd = unsafe {
        syscall(
            NUMBER,
            attr.as_ptr(),
            0 as c_int,
            -1 as c_int,
            -1 as c_int,
            0 as c_long,
        )
    };
    if fd >= 0 {
        unsafe {
            close(fd as c_int);
        };
        json!({"checked":true,"opened":true,"errno":0,"scope":"user-mode generic branch counter; not a complete rr CPU compatibility test"})
    } else {
        let error = std::io::Error::last_os_error();
        json!({"checked":true,"opened":false,"errno":error.raw_os_error(),"reason":error.to_string()})
    }
}
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn branch_counter() -> Value {
    json!({"checked":false,"opened":false,"reason":"requires supported Linux syscall ABI"})
}

pub fn inspect(
    configuration: Option<&Configuration>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    if cancelled() {
        return Err(Error::new("cancelled", "capability inspection cancelled"));
    }
    let host = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let supported = host == "linux" && matches!(arch, "x86_64" | "aarch64");
    let mut rr = Value::Null;
    let mut gdb = Value::Null;
    let mut reasons = vec![];
    if !supported {
        reasons.push(
            "rr requires supported Linux; macOS/Windows have no native rr backend".to_string(),
        );
    }
    if configuration.is_none() {
        reasons.push("no operator-selected rr/GDB backend configured".into());
    }
    if supported {
        if let Some(c) = configuration {
            let environment = c.environment()?;
            rr = executable(&c.rr, &["--version"], cancelled, &environment)?;
            gdb = executable(&c.gdb, &["--version"], cancelled, &environment)?;
            if !rr["version"]
                .as_str()
                .is_some_and(|v| v.starts_with("rr version"))
                || !gdb["version"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("GNU gdb"))
            {
                return Err(Error::new(
                    "replay_configuration",
                    "selected backends did not identify as rr and GNU GDB",
                ));
            }
        }
    }
    let counter = branch_counter();
    if supported && counter["opened"] != true {
        reasons.push("hardware branch counter is unavailable or denied; do not change shared kernel settings automatically".into());
    }
    let candidate = supported && configuration.is_some() && counter["opened"] == true;
    Ok(
        json!({"version":VERSION,"backend":"rr","optional":true,"host":{"os":host,"architecture":arch,"kernel":text("/proc/sys/kernel/osrelease")},
        "configured":configuration.is_some(),"available":false,"installation_candidate":candidate,"availability_scope":"preliminary installation/facility inspection; real recording/replay not yet verified",
        "recording_verified":false,"replay_verified":false,"historical_timeline":false,"reasons":reasons,"rr":rr,"gdb":gdb,
        "facilities":{"perf_event_paranoid":text("/proc/sys/kernel/perf_event_paranoid"),"ptrace_scope":text("/proc/sys/kernel/yama/ptrace_scope"),"branch_counter":counter},
        "matrix":[{"host":"Linux","architectures":["x86_64","aarch64"],"cpu":"selected rr-supported Intel/AMD/AArch64 microarchitectures","facilities":["Linux>=4.7","ptrace of owned target","usable retired conditional branch performance counter","matching installed rr/GDB","bounded recording storage"],"status":"conditional; actual recording is definitive"},
            {"host":"macOS","status":"unavailable for native rr recording/replay"},{"host":"Windows","status":"unavailable for native rr recording/replay"}],
        "vm_requirement":"virtualized hardware performance counters; a generic Linux VM is insufficient","global_settings_changed":false,"target_executed":false}),
    )
}
