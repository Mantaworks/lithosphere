//! Independent optional Linux rr helper. All executable paths are operator input.
use lithosphere_replay::{capabilities, service::Service, wire, Configuration, Error, Result};
use std::path::PathBuf;
fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let op = args.first().map(String::as_str).unwrap_or("");
    if !matches!(op, "capabilities" | "serve") {
        return Err(Error::new("replay_configuration","usage: lithosphere-replay capabilities|serve --rr PATH --gdb PATH [--library-path PATH] [--store DIR --targets DIR --execute]"));
    }
    let (mut rr, mut gdb, mut library, mut store, mut targets) = (None, None, None, None, None);
    let mut execute = false;
    let mut at = 1;
    while at < args.len() {
        let key = &args[at];
        at += 1;
        if key == "--execute" {
            if execute {
                return Err(Error::new("replay_configuration", "duplicate execute flag"));
            }
            execute = true;
            continue;
        }
        let value = args
            .get(at)
            .ok_or_else(|| Error::new("replay_configuration", "option lacks a value"))?;
        at += 1;
        let field = match key.as_str() {
            "--rr" => &mut rr,
            "--gdb" => &mut gdb,
            "--library-path" => &mut library,
            "--store" => &mut store,
            "--targets" => &mut targets,
            _ => return Err(Error::new("replay_configuration", "unknown helper option")),
        };
        if field.replace(PathBuf::from(value)).is_some() {
            return Err(Error::new(
                "replay_configuration",
                "duplicate helper option",
            ));
        }
    }
    let configuration = match (rr, gdb) {
        (Some(rr), Some(gdb)) => {
            let mut c = Configuration::new(rr, gdb);
            c.library_path = library;
            Some(c)
        }
        (None, None) if library.is_none() => None,
        _ => {
            return Err(Error::new(
                "replay_configuration",
                "rr and GDB must be selected together",
            ))
        }
    };
    if op == "capabilities" {
        if execute || store.is_some() || targets.is_some() {
            return Err(Error::new(
                "replay_configuration",
                "capability probing grants no target execution",
            ));
        }
        println!(
            "{}",
            serde_json::json!({"status":"ok","data":capabilities::inspect(configuration.as_ref(),&||false)?})
        );
        return Ok(());
    }
    wire::serve(Service::new(
        configuration
            .ok_or_else(|| Error::new("replay_configuration", "serve requires selected rr/GDB"))?,
        store.ok_or_else(|| {
            Error::new(
                "replay_configuration",
                "serve requires an existing private recording store",
            )
        })?,
        targets.ok_or_else(|| {
            Error::new(
                "replay_configuration",
                "serve requires an existing registered-target directory",
            )
        })?,
        execute,
    )?)
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
