mod data_command;
mod patch_command;
mod project;
mod recognition_command;
use clap::{Args, ColorChoice, Parser, Subcommand};
use lithosphere_app::{Inspection, Query};
use lithosphere_engine::{
    parse_address, Address, Error, Limits, Location, RawConfig, RawMapping, Result,
};
use serde_json::{json, Value};
use std::{io::Read, path::PathBuf};

#[derive(Parser)]
#[command(name = "lithosphere", version, about = "Native binary inspector", color = ColorChoice::Never)]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Emit a versioned, machine-readable JSON response"
    )]
    json: bool,
    #[command(subcommand)]
    command: Command,
}
#[derive(Args)]
struct Input {
    file: PathBuf,
    #[arg(long, help = "Treat the file as explicitly mapped raw bytes")]
    raw: bool,
    #[arg(long, requires = "raw", value_parser = ["x86_64", "aarch64"])]
    arch: Option<String>,
    #[arg(long, default_value = "0", value_parser = parse_address)]
    base: u64,
    #[arg(long, requires = "raw", value_parser = parse_address)]
    virtual_size: Option<u64>,
    #[arg(
        long,
        requires = "raw",
        conflicts_with = "virtual_size",
        help = "JSON array of explicit raw mappings (maximum 64 KiB)"
    )]
    map_file: Option<PathBuf>,
    #[arg(long, default_value = "134217728", value_parser = parse_address)]
    max_file_bytes: u64,
    #[arg(
        long,
        help = "Explicit matched native PDB file (maximum64MiB); recorded debug paths are never followed"
    )]
    pdb: Option<PathBuf>,
    #[arg(long,conflicts_with_all=["raw","slice_index"],value_parser=["x86_64","aarch64"])]
    slice_arch: Option<String>,
    #[arg(long,conflicts_with_all=["raw","slice_arch"])]
    slice_index: Option<usize>,
    #[arg(long,conflicts_with="raw",value_parser=parse_address)]
    image_base: Option<u64>,
}
impl Input {
    fn open(&self) -> Result<Inspection> {
        if !self.raw && self.base != 0 {
            return Err(Error::new("invalid_option", "--base requires --raw"));
        }
        let raw = if self.raw {
            let architecture = self
                .arch
                .clone()
                .ok_or_else(|| Error::new("architecture_required", "--raw requires --arch"))?;
            let mappings = if let Some(path) = &self.map_file {
                let metadata =
                    std::fs::metadata(path).map_err(|e| Error::new("map_file", e.to_string()))?;
                if !metadata.is_file() || metadata.len() > 65536 {
                    return Err(Error::new(
                        "map_file_limit",
                        "map file must be a regular file no larger than 64 KiB",
                    ));
                }
                let file =
                    std::fs::File::open(path).map_err(|e| Error::new("map_file", e.to_string()))?;
                let mut bytes = vec![];
                file.take(65537)
                    .read_to_end(&mut bytes)
                    .map_err(|e| Error::new("map_file", e.to_string()))?;
                if bytes.len() > 65536 {
                    return Err(Error::new("map_file_limit", "map file grew beyond limit"));
                }
                Some(
                    serde_json::from_slice::<Vec<RawMapping>>(&bytes)
                        .map_err(|e| Error::new("map_file_format", e.to_string()))?,
                )
            } else {
                None
            };
            Some(RawConfig {
                architecture,
                base: Address(self.base),
                virtual_size: self.virtual_size,
                mappings,
            })
        } else {
            None
        };
        let service = Inspection::open_with_options(
            &self.file,
            raw,
            lithosphere_engine::LoadOptions {
                slice_architecture: self.slice_arch.clone(),
                slice_index: self.slice_index,
                image_base: self.image_base.map(Address),
            },
            Limits {
                max_file_bytes: self.max_file_bytes,
                ..Limits::default()
            },
        )?;
        match &self.pdb {
            Some(path) => {
                service.with_pdb(&project::read(path, 64 * 1024 * 1024)?, &Default::default())
            }
            None => Ok(service),
        }
    }
}
#[derive(Args)]
struct PageArgs {
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    #[arg(long)]
    filter: Option<String>,
}
#[derive(Args)]
struct CodeArgs {
    #[command(flatten)]
    input: Input,
    #[arg(long, value_parser = parse_address, conflicts_with = "symbol")]
    address: Option<u64>,
    #[arg(long)]
    symbol: Option<String>,
    #[arg(long, default_value = "virtual")]
    space: String,
    #[arg(long, default_value_t = 256)]
    bytes: usize,
    #[arg(long, default_value_t = 128)]
    count: usize,
}
impl CodeArgs {
    fn location(&self) -> Option<Location> {
        self.address.map(|a| Location {
            space: self.space.clone(),
            address: Address(a),
        })
    }
}
impl PageArgs {
    fn query(&self) -> Query {
        Query {
            offset: self.offset,
            limit: self.limit,
            filter: self.filter.clone(),
        }
    }
}
#[derive(Subcommand)]
enum Command {
    /// Inspect bounded versioned compiler/runtime evidence and original symbols.
    Languages {
        #[command(flatten)]
        input: Input,
        #[arg(
            long,
            help = "Explicit UUID-matched flat Mach-O dSYM companion; recorded paths are never followed"
        )]
        debug_file: Option<PathBuf>,
        #[command(flatten)]
        page: PageArgs,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        profile: Vec<String>,
        #[arg(long, default_value_t = 16384)]
        max_symbols: usize,
        #[arg(long, default_value_t = 2048)]
        max_records: usize,
    },
    /// Local signatures, normalized features and binary-version recognition.
    Recognition {
        #[command(subcommand)]
        command: recognition_command::Command,
    },
    /// Byte-linked maps, translations, numeric/endian inspectors and statistics.
    Data {
        #[command(subcommand)]
        command: data_command::Command,
    },
    /// Local newline JSON-RPC or MCP service; read-only unless --write is explicit.
    Serve {
        project: PathBuf,
        #[arg(long,default_value="mcp",value_parser=["mcp","rpc"])]
        protocol: String,
        #[arg(long)]
        write: bool,
        #[arg(
            long,
            help = "Grant runtime execution independently of project writes; target execution is not sandboxed"
        )]
        execute: bool,
        #[arg(
            long,
            requires = "execute",
            help = "Operator-selected lldb-dap executable; never loaded from inspected metadata"
        )]
        debug_adapter: Option<PathBuf>,
        #[arg(
            long,
            requires_all = ["execute", "debug_adapter"],
            help = "Operator-selected gdb-remote IP:port; agent requests cannot choose the endpoint",
        )]
        debug_remote: Option<std::net::SocketAddr>,
        #[arg(
            long,
            requires = "debug_remote",
            help = "Declare the remote target owned by this session and terminate it on close; default detaches"
        )]
        debug_remote_owned: bool,
        #[arg(
            long,
            requires = "execute",
            help = "Operator-selected optional Frida Rust helper executable"
        )]
        instrumentation_adapter: Option<PathBuf>,
        #[arg(
            long,
            requires = "instrumentation_adapter",
            help = "Operator-selected loopback Frida/Gadget endpoint; never chosen by agent input"
        )]
        instrumentation_endpoint: Option<std::net::SocketAddr>,
        #[arg(
            long,
            requires = "instrumentation_endpoint",
            help = "Private token file for the explicit Frida/Gadget endpoint"
        )]
        instrumentation_token_file: Option<PathBuf>,
        #[arg(
            long,
            help = "Optional operator-selected Z3 executable for bounded native-IR symbolic analysis; does not grant target execution"
        )]
        symbolic_solver: Option<PathBuf>,
        #[arg(
            long,
            requires = "replay_gdb",
            help = "Operator-selected optional local Linux rr executable for capability inspection"
        )]
        replay_rr: Option<PathBuf>,
        #[arg(
            long,
            requires = "replay_rr",
            help = "Operator-selected GNU GDB for the optional rr backend"
        )]
        replay_gdb: Option<PathBuf>,
        #[arg(
            long,
            help = "Operator-selected native Linux rr JSON-lines helper or fixed SSH wrapper; native replay also requires --execute"
        )]
        replay_helper: Option<PathBuf>,
        #[arg(
            long,
            help = "Operator-selected isolated JSON analysis-pass extension; receives a bounded byte window and no target-execution grant"
        )]
        analysis_extension: Option<PathBuf>,
    },
    /// Durable local projects, revisioned analyst edits and background job records.
    Project {
        #[command(subcommand)]
        command: project::Command,
    },
    /// Bounded function, literal-string and direct-reference review index.
    Review {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
        #[arg(long,default_value="functions",value_parser=["functions","strings","references"])]
        view: String,
        #[arg(long,value_parser=parse_address)]
        address: Option<u64>,
        #[arg(long, default_value = "virtual")]
        space: String,
    },
    /// Actual assembly, native reconstruction and emitter-linked source rows.
    ReviewFunction {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long, help = "JSON array of entry/declaration hints; at most64KiB")]
        hints_file: Option<PathBuf>,
    },
    /// Recursive function candidates and reached code ranges with explicit provenance.
    Discover {
        #[command(flatten)]
        input: Input,
        #[arg(long, value_parser=parse_address)]
        function_entry: Vec<u64>,
        #[arg(long, default_value = "virtual")]
        space: String,
        #[arg(long, default_value_t=lithosphere_engine::discovery::MAX_WORK)]
        work_items: usize,
    },
    /// Prove local constant computed targets; retain unknown and outside-window edges.
    ControlTargets(CodeArgs),
    /// Declared control-protection metadata and optional bounded instruction requirements.
    Protections(CodeArgs),
    /// Artifact-contained DWARF types, source variables and unevaluated locations.
    DebugTypes(Input),
    /// Matched PDB symbols, source lines, identity and declared interpretation limits.
    DebugPdb(Input),
    /// Native DWARF, PE and Mach-O unwind ranges with original metadata provenance.
    Unwind(Input),
    /// Native SSA input, value and type recovery with distinct analyst declarations.
    RecoverTypes {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long, help = "JSON array of entry/declaration hints; at most64KiB")]
        hints_file: Option<PathBuf>,
    },
    /// Reconstruct a bounded direct-call graph, including explicit external summaries.
    Program {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long, default_value_t = 64)]
        return_bits: u8,
        #[arg(long)]
        emit_c: bool,
        #[arg(long)]
        bindings_file: Option<PathBuf>,
        #[arg(long = "external")]
        external_symbols: Vec<String>,
        #[arg(long="function-entry",value_parser=parse_address)]
        function_entries: Vec<u64>,
    },
    /// Execute a reconstructed program with shared block and call-depth budgets.
    ExecuteProgram {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long)]
        state_file: PathBuf,
        #[arg(long, default_value_t = 64)]
        return_bits: u8,
        #[arg(long, default_value_t = 10000)]
        blocks: usize,
        #[arg(long, default_value_t = 32)]
        depth: usize,
        #[arg(long, default_value_t = 10000)]
        steps: usize,
        #[arg(long,default_value="ssa",value_parser=["ssa","ir"])]
        layer: String,
        #[arg(long)]
        bindings_file: Option<PathBuf>,
        #[arg(long = "external")]
        external_symbols: Vec<String>,
        #[arg(long="function-entry",value_parser=parse_address)]
        function_entries: Vec<u64>,
    },
    Info(Input),
    /// Lower real instruction bytes into native machine effects.
    Lift(CodeArgs),
    /// Recover reachable control-flow blocks and dominance.
    Cfg(CodeArgs),
    /// Inspect scalar SSA, phi edges and structured control flow.
    Ssa {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long, default_value_t = 64)]
        return_bits: u8,
    },
    /// Execute scalar SSA with parallel phi transfers.
    ExecuteSsa {
        #[arg(
            long,
            help = "JSON state file supplying private memory; arguments use --arg"
        )]
        state_file: Option<PathBuf>,
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long, default_value_t = 64)]
        return_bits: u8,
        #[arg(long="arg",value_parser=parse_address)]
        arguments: Vec<u64>,
        #[arg(long, default_value_t = 1000)]
        blocks: usize,
    },
    /// Reconstruct a scalar function using its selected platform integer ABI.
    Decompile {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(
            long,
            default_value_t = 64,
            help = "Explicit integer return width: 32 or 64"
        )]
        return_bits: u8,
        #[arg(long, help = "Print standalone compilable C instead of pseudocode")]
        emit_c: bool,
    },
    /// Interpret native IR in explicit private memory with a step budget.
    ExecuteIr {
        #[command(flatten)]
        code: CodeArgs,
        #[arg(long)]
        state_file: PathBuf,
        #[arg(long, default_value_t = 1000)]
        steps: usize,
    },
    Maps {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    Sections {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    Symbols {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    Relocations {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    Imports {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    Read {
        #[command(flatten)]
        input: Input,
        #[arg(long, value_parser = parse_address, conflicts_with = "address")]
        file_offset: Option<u64>,
        #[arg(long, value_parser = parse_address)]
        address: Option<u64>,
        #[arg(long, default_value = "virtual")]
        space: String,
        #[arg(long, default_value_t = 64)]
        length: usize,
    },
    Disassemble {
        #[command(flatten)]
        input: Input,
        #[arg(long, value_parser = parse_address, conflicts_with = "symbol")]
        address: Option<u64>,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value = "virtual")]
        space: String,
        #[arg(long, default_value_t = 64)]
        bytes: usize,
        #[arg(long, default_value_t = 32)]
        count: usize,
    },
}
impl Command {
    fn input(&self) -> Option<&Input> {
        Some(match self {
            Self::Languages { input, .. } => input,
            Self::Data { command } => command.input(),
            Self::Recognition { command } => command.input(),
            Self::Project { .. } | Self::Serve { .. } => return None,
            Self::Lift(code)
            | Self::Protections(code)
            | Self::Cfg(code)
            | Self::Ssa { code, .. }
            | Self::ExecuteSsa { code, .. }
            | Self::ExecuteIr { code, .. }
            | Self::Decompile { code, .. } => &code.input,
            Self::Program { code, .. }
            | Self::ExecuteProgram { code, .. }
            | Self::RecoverTypes { code, .. }
            | Self::ControlTargets(code)
            | Self::ReviewFunction { code, .. } => &code.input,
            Self::DebugTypes(input)
            | Self::DebugPdb(input)
            | Self::Unwind(input)
            | Self::Info(input)
            | Self::Review { input, .. }
            | Self::Discover { input, .. }
            | Self::Maps { input, .. }
            | Self::Sections { input, .. }
            | Self::Symbols { input, .. }
            | Self::Relocations { input, .. }
            | Self::Imports { input, .. }
            | Self::Read { input, .. }
            | Self::Disassemble { input, .. } => input,
        })
    }
}
fn value<T: serde::Serialize>(value: T) -> Result<Value> {
    serde_json::to_value(value).map_err(|e| Error::new("serialization_error", e.to_string()))
}
fn read_type_hints(
    path: Option<&std::path::Path>,
) -> Result<Vec<lithosphere_engine::types::recovery::Hint>> {
    let hints = if let Some(path) = path {
        let file =
            std::fs::File::open(path).map_err(|e| Error::new("hints_file", e.to_string()))?;
        if !file
            .metadata()
            .map_err(|e| Error::new("hints_file", e.to_string()))?
            .is_file()
        {
            return Err(Error::new("hints_file", "expected a regular file"));
        }
        let mut bytes = vec![];
        file.take(65537)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::new("hints_file", e.to_string()))?;
        if bytes.len() > 65536 {
            return Err(Error::new("hints_file_limit", "hint source exceeds64KiB"));
        }
        serde_json::from_slice(&bytes).map_err(|e| Error::new("hints_format", e.to_string()))?
    } else {
        vec![]
    };
    Ok(hints)
}

fn read_state(path: &PathBuf) -> Result<lithosphere_engine::interpreter::MachineState> {
    let metadata = std::fs::metadata(path).map_err(|e| Error::new("state_file", e.to_string()))?;
    if !metadata.is_file() || metadata.len() > 8 * 1024 * 1024 {
        return Err(Error::new(
            "state_file_limit",
            "state must be a regular JSON file at most 8 MiB",
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| Error::new("state_file", e.to_string()))?;
    let mut bytes = vec![];
    file.take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("state_file", e.to_string()))?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(Error::new(
            "state_file_limit",
            "state file grew beyond limit",
        ));
    }
    let state = serde_json::from_slice(&bytes)
        .map_err(|e| Error::new("state_file_format", e.to_string()))?;
    Ok(state)
}
fn read_bindings(
    path: Option<&PathBuf>,
) -> Result<Vec<lithosphere_engine::program::ExternalSummary>> {
    let Some(path) = path else {
        return Ok(vec![]);
    };
    let metadata =
        std::fs::metadata(path).map_err(|e| Error::new("bindings_file", e.to_string()))?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err(Error::new(
            "bindings_file_limit",
            "bindings must be a regular file at most 1 MiB",
        ));
    }
    let mut bytes = vec![];
    std::fs::File::open(path)
        .map_err(|e| Error::new("bindings_file", e.to_string()))?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("bindings_file", e.to_string()))?;
    if bytes.len() > 1024 * 1024 {
        return Err(Error::new(
            "bindings_file_limit",
            "bindings grew beyond 1 MiB",
        ));
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bindings {
        schema_version: u32,
        summaries: Vec<lithosphere_engine::program::ExternalSummary>,
    }
    let bindings: Bindings = serde_json::from_slice(&bytes)
        .map_err(|e| Error::new("bindings_file_format", e.to_string()))?;
    if bindings.schema_version != 1 || bindings.summaries.len() > 32 {
        return Err(Error::new(
            "bindings_file_format",
            "expected schema 1 with at most 32 summaries",
        ));
    }
    Ok(bindings.summaries)
}
fn execute(command: &Command) -> Result<Value> {
    if let Command::Project { command } = command {
        return project::execute(command);
    }
    let service = command
        .input()
        .ok_or_else(|| Error::new("input_required", "binary input required"))?
        .open()?;
    let data = match command {
        Command::Languages {
            page,
            version,
            profile,
            max_symbols,
            max_records,
            debug_file,
            ..
        } => {
            let debug = debug_file
                .as_ref()
                .map(|file| {
                    let metadata = std::fs::metadata(file)
                        .map_err(|e| Error::new("language_debug_file", e.to_string()))?;
                    if metadata.len() > 32 * 1024 * 1024 {
                        return Err(Error::new(
                            "language_debug_limit",
                            "debug companion exceeds32MiB",
                        ));
                    }
                    let mut bytes = vec![];
                    std::fs::File::open(file)
                        .and_then(|f| f.take(32 * 1024 * 1024 + 1).read_to_end(&mut bytes))
                        .map_err(|e| Error::new("language_debug_file", e.to_string()))?;
                    if bytes.len() > 32 * 1024 * 1024 {
                        return Err(Error::new(
                            "language_debug_limit",
                            "debug companion grew beyond32MiB",
                        ));
                    }
                    Ok(Inspection::from_image(
                        lithosphere_engine::Image::from_bytes(bytes, None, Limits::default())?,
                    ))
                })
                .transpose()?;
            value(service.language_inspect_with_debug(
                &lithosphere_engine::language::Request {
                    version: version.clone(),
                    profiles: profile.clone(),
                    max_symbols: *max_symbols,
                    max_records: *max_records,
                },
                &page.query(),
                debug.as_ref(),
                &Default::default(),
            )?)?
        }
        Command::Data { command } => data_command::execute(command, &service)?,
        Command::Recognition { command } => recognition_command::execute(command, &service)?,
        Command::Project { .. } | Command::Serve { .. } => {
            return Err(Error::new("input_required", "use project service"));
        }
        Command::Review {
            input: _,
            page,
            view,
            address,
            space,
        } => {
            let cancel = Default::default();
            let mut index = service.review_index(&cancel)?;
            let query = page.query();
            let accepts = |text: &str| {
                query
                    .filter
                    .as_ref()
                    .is_none_or(|filter| text.to_lowercase().contains(&filter.to_lowercase()))
            };
            let target = address.map(|value| Location {
                space: space.clone(),
                address: Address(value),
            });
            let mut result = match view.as_str() {
                "strings" => value(lithosphere_app::page(
                    index.strings.iter().filter(|s| {
                        accepts(&s.text) && target.as_ref().is_none_or(|at| *at == s.location)
                    }),
                    &query,
                )?)?,
                "references" if target.is_some() => {
                    let (rows, truncated) = service.review_incoming_references(
                        &index,
                        target.as_ref().unwrap(),
                        &cancel,
                    )?;
                    let encoded = rows.iter().any(|r| {
                        matches!(
                            r,
                            lithosphere_app::review::IncomingReference::Encoded { .. }
                        )
                    });
                    let result = value(lithosphere_app::page(
                        rows.iter().filter(|r| accepts(r.kind())),
                        &query,
                    )?)?;
                    if encoded {
                        index.limitations.push("Encoded AArch64 section candidates indicate direct instruction encodings. Their reachability and function ownership remain unverified.");
                    }
                    if truncated {
                        index.complete = false;
                        index.diagnostics.push(
                            "Encoded AArch64 reference scan reached its byte or result limit"
                                .into(),
                        );
                    }
                    result
                }
                "references" => value(lithosphere_app::page(
                    index.references.iter().filter(|r| accepts(r.kind)),
                    &query,
                )?)?,
                _ => value(lithosphere_app::page(
                    index.functions.iter().filter(|f| {
                        accepts(&f.name) && target.as_ref().is_none_or(|at| *at == f.location)
                    }),
                    &query,
                )?)?,
            };
            if let Some(object) = result.as_object_mut() {
                object.insert("complete".into(), value(index.complete)?);
                object.insert("discovery".into(), value(index.discovery)?);
                object.insert("limitations".into(), value(index.limitations)?);
                object.insert("diagnostics".into(), value(index.diagnostics)?);
            }
            result
        }
        Command::Discover {
            function_entry,
            space,
            work_items,
            ..
        } => {
            let entries: Vec<_> = function_entry
                .iter()
                .map(|&address| Location {
                    space: space.clone(),
                    address: Address(address),
                })
                .collect();
            value(service.discover_functions(&entries, *work_items, &Default::default())?)?
        }
        Command::Protections(code) => value(service.protection_info(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
            &Default::default(),
        )?)?,
        Command::ControlTargets(code) => value(service.control_targets(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
            &Default::default(),
        )?)?,
        Command::DebugPdb(_) => value(
            service
                .pdb()
                .ok_or_else(|| Error::new("pdb_missing", "provide an explicit --pdb file"))?,
        )?,
        Command::DebugTypes(_) => value(service.debug_types(&Default::default())?)?,
        Command::Unwind(_) => value(service.unwind_info(&Default::default())?)?,
        Command::RecoverTypes { code, hints_file } => {
            let instructions = service.disassemble(
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
            )?;
            let at = &instructions
                .first()
                .ok_or_else(|| Error::new("empty_ir", "no function instructions"))?
                .location;
            let cancel = Default::default();
            let review = service.review_function(
                at,
                instructions.iter().map(|i| i.length).sum(),
                code.count,
                &cancel,
            )?;
            let hints = read_type_hints(hints_file.as_deref())?;
            value(service.review_types(&review, &hints, &cancel)?)?
        }
        Command::ReviewFunction { code, hints_file } => {
            let instructions = service.disassemble(
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
            )?;
            let at = &instructions
                .first()
                .ok_or_else(|| Error::new("empty_ir", "no function instructions"))?
                .location;
            let hints = read_type_hints(hints_file.as_deref())?;
            value(service.review_function_with_hints(
                at,
                instructions.iter().map(|i| i.length).sum(),
                code.count,
                &hints,
                &Default::default(),
            )?)?
        }
        Command::Program {
            code,
            return_bits,
            bindings_file,
            external_symbols,
            function_entries,
            ..
        }
        | Command::ExecuteProgram {
            code,
            return_bits,
            bindings_file,
            external_symbols,
            function_entries,
            ..
        } => {
            let summaries = read_bindings(bindings_file.as_ref())?;
            let function_entries = function_entries
                .iter()
                .map(|&address| Location {
                    space: code.space.clone(),
                    address: Address(address),
                })
                .collect::<Vec<_>>();
            let program = service.program(
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
                lithosphere_app::ProgramOptions {
                    function_entries: &function_entries,
                    return_width: *return_bits,
                    external_symbols,
                    summaries: &summaries,
                },
            )?;
            if let Command::ExecuteProgram {
                state_file,
                blocks,
                depth,
                layer,
                steps,
                ..
            } = command
            {
                let state = read_state(state_file)?;
                if layer == "ir" {
                    value(lithosphere_engine::program::execute_ir(
                        &program, state, *steps,
                    )?)?
                } else {
                    value(lithosphere_engine::program::execute(
                        &program, state, *blocks, *depth,
                    )?)?
                }
            } else {
                value(program)?
            }
        }
        Command::Cfg(code) => value(service.control_flow(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
        )?)?,
        Command::Ssa { code, return_bits } => value(service.analyze_ssa(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
            *return_bits,
        )?)?,
        Command::ExecuteSsa {
            state_file,
            code,
            return_bits,
            arguments,
            blocks,
        } => {
            let function = service.analyze_ssa(
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
                *return_bits,
            )?;
            let state = state_file.as_ref().map(read_state).transpose()?;
            value(service.execute_ssa(&function, arguments, state, *blocks)?)?
        }
        Command::Decompile {
            code, return_bits, ..
        } => value(service.decompile(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
            *return_bits,
        )?)?,
        Command::Lift(code) => value(service.lift(
            code.location(),
            code.symbol.as_deref(),
            code.bytes,
            code.count,
        )?)?,
        Command::ExecuteIr {
            code,
            state_file,
            steps,
        } => {
            let state = read_state(state_file)?;
            let instructions = service.lift(
                code.location(),
                code.symbol.as_deref(),
                code.bytes,
                code.count,
            )?;
            value(service.execute_ir(&instructions, state, *steps)?)?
        }
        Command::Info(_) => value(service.summary())?,
        Command::Maps { page, .. } => value(service.regions(&page.query())?)?,
        Command::Sections { page, .. } => value(service.sections(&page.query())?)?,
        Command::Symbols { page, .. } => value(service.symbols(&page.query())?)?,
        Command::Relocations { page, .. } => value(service.relocations(&page.query())?)?,
        Command::Imports { page, .. } => value(service.imports(&page.query())?)?,
        Command::Read {
            file_offset,
            address,
            space,
            length,
            ..
        } => match (file_offset, address) {
            (Some(offset), None) => value(service.read_file(Address(*offset), *length)?)?,
            (None, Some(address)) => value(service.read_memory(
                &Location {
                    space: space.clone(),
                    address: Address(*address),
                },
                *length,
            )?)?,
            _ => {
                return Err(Error::new(
                    "location_required",
                    "choose exactly one --address or --file-offset",
                ));
            }
        },
        Command::Disassemble {
            address,
            symbol,
            space,
            bytes,
            count,
            ..
        } => value(service.disassemble(
            address.map(|a| Location {
                space: space.clone(),
                address: Address(a),
            }),
            symbol.as_deref(),
            *bytes,
            *count,
        )?)?,
    };
    value(service.envelope(data))
}

fn location(value: &Value) -> String {
    value
        .as_object()
        .map(|_| {
            format!(
                "{}:{}",
                value["space"].as_str().unwrap_or("?"),
                value["address"].as_str().unwrap_or("?")
            )
        })
        .unwrap_or_else(|| "undefined".into())
}
fn safe(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}
fn human(response: &Value) -> String {
    let data = &response["data"];
    let mut lines = vec![format!(
        "Artifact {}",
        response["artifact_sha256"].as_str().unwrap_or("?")
    )];
    if let Some(rows) = data["pseudocode"].as_array() {
        for row in rows {
            if let Some(text) = row["text"].as_str() {
                lines.push(text.into());
            }
        }
        if let Some(diagnostic) = data["diagnostic"].as_object() {
            lines.push(format!("{}", Value::Object(diagnostic.clone())));
        }
    } else if data.get("blocks_executed").is_some() {
        lines.push(format!(
            "{} after {} blocks; returned {}",
            data["stop"].as_str().unwrap_or("?"),
            data["blocks_executed"],
            data["returned"]["value"].as_str().unwrap_or("none")
        ));
    } else if let Some(blocks) = data["blocks"].as_array() {
        for block in blocks {
            lines.push(format!(
                "Block {} {} → {}",
                block["id"],
                location(&block["start"]),
                block["successors"]
            ));
        }
        lines.push(format!(
            "{} natural loops; {} irreducible components",
            data["loops"].as_array().map_or(0, |v| v.len()),
            data["irreducible_components"]
                .as_array()
                .map_or(0, |v| v.len())
        ));
    } else if let Some(code) = data["pseudocode"].as_str() {
        lines.push(code.into());
    } else if let Some(stop) = data["stop"].as_str() {
        lines.push(format!(
            "{} after {} instructions; next {}",
            stop,
            data["steps"],
            data["next"].as_str().unwrap_or("?")
        ));
        lines.push(serde_json::to_string_pretty(&data["state"]).unwrap_or_default());
    } else if data.get("image").is_some() {
        let image = &data["image"];
        lines.push(format!(
            "{} {} {}-bit {} — {} bytes",
            image["format"].as_str().unwrap_or("?"),
            image["architecture"].as_str().unwrap_or("?"),
            image["bits"],
            image["kind"].as_str().unwrap_or("?"),
            image["file_size"]
        ));
        lines.push(format!(
            "{} mappings · {} sections · {} symbols · {} relocations · {} imports",
            data["regions"],
            data["sections"],
            data["symbols"],
            data["relocations"],
            data["imports"]
        ));
        if !image["entry"].is_null() {
            lines.push(format!("Entry {}", location(&image["entry"])));
        }
    } else if let Some(bytes) = data["hex"].as_str() {
        for chunk in bytes.as_bytes().chunks(32) {
            let text = std::str::from_utf8(chunk).unwrap();
            lines.push(
                text.as_bytes()
                    .chunks(2)
                    .map(|pair| std::str::from_utf8(pair).unwrap())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        lines.push(format!("{} bytes", data["length"]));
    } else {
        let items = data.as_array().or_else(|| data["items"].as_array());
        if let Some(items) = items {
            for row in items {
                if let Some(assembly) = row["assembly"].as_str() {
                    lines.push(format!(
                        "{}  {}",
                        location(&row["location"]),
                        safe(assembly)
                    ));
                    if let Some(reason) = row["unsupported"].as_str() {
                        lines.push(format!("  unsupported: {}", safe(reason)));
                    } else {
                        lines.push(
                            serde_json::to_string_pretty(&row["operations"]).unwrap_or_default(),
                        );
                        lines.push(format!("  control: {}", row["control"]));
                    }
                } else if let Some(text) = row["text"].as_str() {
                    lines.push(format!(
                        "{:<28} {:<30} {}{}",
                        location(&row["location"]),
                        row["bytes"].as_str().unwrap_or(""),
                        safe(text),
                        if row["valid"] == false {
                            " [invalid]"
                        } else {
                            ""
                        }
                    ));
                } else if let Some(start) = row["start"].as_str() {
                    lines.push(format!(
                        "{}:{:<18} {:>10} {:<3} {}",
                        row["space"].as_str().unwrap_or("virtual"),
                        start,
                        row["size"],
                        row["permissions"].as_str().unwrap_or(""),
                        safe(row["name"].as_str().unwrap_or(""))
                    ));
                } else if row.get("name").is_some() {
                    lines.push(format!(
                        "{:<28} {:<12} {} {}",
                        location(&row["location"]),
                        row["kind"].as_str().unwrap_or("import"),
                        safe(row["name"].as_str().unwrap_or("")),
                        safe(row["library"].as_str().unwrap_or(""))
                    ));
                } else {
                    lines.push(format!(
                        "{} {} {}",
                        location(&row["location"]),
                        row["kind"].as_str().unwrap_or(""),
                        safe(row["target"].as_str().unwrap_or(""))
                    ));
                }
            }
            if data.get("total").is_some() {
                lines.push(format!(
                    "Showing {} of {} (offset {})",
                    items.len(),
                    data["total"],
                    data["offset"]
                ));
                if !data["next_offset"].is_null() {
                    lines.push(format!("Next offset: {}", data["next_offset"]));
                }
            }
        }
    }
    lines.join("\n")
}

fn main() {
    if let Some(status) = lithosphere_app::data_rules::worker_entrypoint() {
        std::process::exit(status);
    }
    let wants_json = std::env::args_os().any(|arg| arg == "--json");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                return;
            }
            if wants_json {
                println!(
                    "{}",
                    json!({"schema_version":1,"status":"error","error":{"code":"usage_error","message":error.to_string()}})
                );
            } else {
                let _ = error.print();
            }
            std::process::exit(2);
        }
    };
    if let Command::Serve {
        project,
        protocol,
        write,
        execute,
        debug_adapter,
        debug_remote,
        debug_remote_owned,
        instrumentation_adapter,
        instrumentation_endpoint,
        instrumentation_token_file,
        symbolic_solver,
        replay_rr,
        replay_gdb,
        replay_helper,
        analysis_extension,
    } = &cli.command
    {
        let result =
            lithosphere_app::agent::Session::open(project, *write).and_then(|mut session| {
                if let Some(path) = symbolic_solver {
                    session = session.with_symbolic_solver(path.clone());
                }
                if let (Some(rr), Some(gdb)) = (replay_rr, replay_gdb) {
                    session = session.with_replay_backend(rr.clone(), gdb.clone());
                }
                if let Some(path)=replay_helper{session=session.with_replay_helper(path.clone(),*execute);}
                if let Some(path)=analysis_extension{session=session.with_analysis_extension(path.clone());}
                if *execute {
                    if debug_adapter.is_none() && instrumentation_adapter.is_none() && replay_helper.is_none() {
                        return Err(lithosphere_engine::Error::new(
                            "execution_configuration",
                            "--execute requires --debug-adapter, --instrumentation-adapter or --replay-helper",
                        ));
                    }
                    if let Some(adapter) = debug_adapter {
                        session = session.with_debugger(lithosphere_app::debugger::Configuration {
                            adapter: adapter.clone(),
                            remote: debug_remote.map(|endpoint| {
                                lithosphere_app::debugger::RemoteConfiguration {
                                    endpoint,
                                    terminate_owned_target: *debug_remote_owned,
                                }
                            }),
                        });
                    }
                    if let Some(adapter) = instrumentation_adapter {
                        session = session.with_instrumentation(
                            lithosphere_app::instrumentation::Configuration {
                                adapter: adapter.clone(),
                                store: lithosphere_app::instrumentation::store::Store::for_project(
                                    project,
                                ),
                                endpoint: *instrumentation_endpoint,
                                token_file: instrumentation_token_file.clone(),
                            },
                        );
                    }
                }
                lithosphere_app::agent_transport::run_stdio(
                    session,
                    if protocol == "mcp" {
                        lithosphere_app::agent_transport::Protocol::Mcp
                    } else {
                        lithosphere_app::agent_transport::Protocol::Rpc
                    },
                )
            });
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(2);
        }
        return;
    }
    match execute(&cli.command) {
        Ok(response) => {
            if cli.json {
                println!("{response}");
            } else if matches!(
                cli.command,
                Command::Decompile { emit_c: true, .. } | Command::Program { emit_c: true, .. }
            ) {
                println!("{}", response["data"]["c_source"].as_str().unwrap_or(""));
            } else {
                println!("{}", human(&response));
            }
        }
        Err(error) => {
            if cli.json {
                println!(
                    "{}",
                    json!({"schema_version":1,"status":"error","error":error})
                );
            } else {
                eprintln!("{}", safe(&error.to_string()));
            }
            std::process::exit(2);
        }
    }
}
