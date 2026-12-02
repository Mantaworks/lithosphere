use clap::Subcommand;
use lithosphere_app::project::{Batch, Project, RawInput};
use lithosphere_engine::{parse_address, Address, Error, Result};
use serde_json::{json, Value};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Command {
    /// Review and transact patches; immutable source bytes remain intact.
    Patch {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[command(subcommand)]
        action: super::patch_command::Command,
    },
    /// Preview selected function-entry facts; --apply requires the reviewed preview hash.
    Transfer {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        /// TransferRequest JSON; select name/comment/type and an explicit mapping.
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, requires = "preview")]
        apply: bool,
        #[arg(long, requires = "apply")]
        preview: Option<String>,
        #[arg(long, requires = "apply")]
        overwrite_conflicts: bool,
        #[arg(long, default_value = "cli")]
        author: String,
    },
    /// Compare versions; select a source/target function pair for byte-linked blocks.
    Compare {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, requires = "target_function")]
        source_function: Option<usize>,
        #[arg(long, requires = "source_function")]
        target_function: Option<usize>,
        #[command(flatten)]
        page: super::PageArgs,
    },
    /// Build a persistent versioned normalized function-feature index.
    Index {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Retrieve scored function candidates from a persistent project index.
    Similar {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long)]
        index: String,
        #[arg(long,value_parser=parse_address)]
        address: u64,
        #[arg(long, default_value = "virtual")]
        space: String,
        #[arg(long, default_value_t = 256)]
        bytes: usize,
        #[arg(long, default_value_t = 1024)]
        count: usize,
        #[arg(long, default_value_t = 1000)]
        minimum_score: u16,
        #[command(flatten)]
        page: super::PageArgs,
    },
    /// List durable analyst byte ranges and legacy point bookmarks.
    Bookmarks {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[command(flatten)]
        page: super::PageArgs,
    },
    /// Save a byte-linked range through the existing revisioned analyst history.
    Bookmark {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[command(flatten)]
        at: super::data_command::At,
        #[arg(long,value_parser=parse_address)]
        length: u64,
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "analyst")]
        author: String,
    },
    RemoveBookmark {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[command(flatten)]
        at: super::data_command::At,
        #[arg(long, default_value = "analyst")]
        author: String,
    },
    /// Create a new local project; never overwrite an existing path.
    Create {
        project: PathBuf,
    },
    /// Import immutable artifact bytes into an existing project.
    Import {
        project: PathBuf,
        file: PathBuf,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long)]
        raw_config: Option<PathBuf>,
        #[arg(long,conflicts_with_all=["raw_config","slice_index"],value_parser=["x86_64","aarch64"])]
        slice_arch: Option<String>,
        #[arg(long,conflicts_with_all=["raw_config","slice_arch"])]
        slice_index: Option<usize>,
        #[arg(long,conflicts_with="raw_config",value_parser=parse_address)]
        image_base: Option<u64>,
    },
    Info {
        project: PathBuf,
    },
    /// Persist a fully parsed, identity-matched native PDB; compare-and-swap revision.
    AttachPdb {
        project: PathBuf,
        pdb: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
    },
    /// Inspect the selected immutable PDB evidence at one project revision.
    Debug {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long,default_value="info",value_parser=["info","symbols","lines"])]
        view: String,
        #[command(flatten)]
        page: super::PageArgs,
    },
    /// Apply an atomic analyst batch with a revision precondition.
    Apply {
        project: PathBuf,
        batch: PathBuf,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
    },
    Undo {
        project: PathBuf,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long,value_parser=parse_address)]
        batch: u64,
        #[arg(long, default_value = "analyst")]
        author: String,
    },
    History {
        project: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    Backup {
        project: PathBuf,
        destination: PathBuf,
    },
    /// Export an integrity-bound portable project and observation bundle.
    BundleExport {
        project: PathBuf,
        destination: PathBuf,
    },
    /// Import into a new directory, preserving identity and any migration backup.
    BundleImport {
        bundle: PathBuf,
        destination: PathBuf,
    },
    /// Export selected analyst annotations/types as public JSON interchange.
    InterchangeExport {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        destination: PathBuf,
    },
    /// Import compatible annotation/type assertions without silent conflicts.
    InterchangeImport {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        input: PathBuf,
        #[arg(long, default_value = "operator")]
        author: String,
    },
    Migrate {
        project: PathBuf,
        #[arg(long)]
        backup: PathBuf,
    },
    /// Recompute real native output with analyst context and precise cache dependencies.
    Analyze {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        #[arg(long,value_parser=parse_address)]
        address: u64,
        #[arg(long, default_value = "virtual")]
        space: String,
    },
    Analysis {
        project: PathBuf,
        key: String,
    },
    /// Durable job records with leases; this operation does not execute a target.
    Enqueue {
        project: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long,value_parser=parse_address)]
        revision: u64,
        operation: String,
        request: PathBuf,
    },
    ClaimJob {
        project: PathBuf,
        id: String,
        #[arg(long, default_value_t = 30)]
        lease: u32,
    },
    FinishJob {
        project: PathBuf,
        id: String,
        #[arg(long)]
        owner: String,
        result: PathBuf,
        #[arg(long)]
        failed: bool,
    },
    CancelJob {
        project: PathBuf,
        id: String,
    },
    Jobs {
        project: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    RecoverJobs {
        project: PathBuf,
    },
}
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|e| Error::new("input_file", e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::new("input_file", e.to_string()))?;
    if !meta.is_file() || meta.len() > limit {
        return Err(Error::new(
            "input_limit",
            "input is not a bounded regular file",
        ));
    }
    let mut bytes = vec![];
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new("input_file", e.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(Error::new("input_limit", "input grew beyond limit"));
    }
    Ok(bytes)
}
fn file_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&read(path, 1024 * 1024)?)
        .map_err(|e| Error::new("input_json", e.to_string()))
}
impl Command {
    fn path(&self) -> &Path {
        match self {
            Self::BundleImport { bundle, .. } => bundle,
            Self::Create { project }
            | Self::Patch { project, .. }
            | Self::Transfer { project, .. }
            | Self::Compare { project, .. }
            | Self::Index { project, .. }
            | Self::Similar { project, .. }
            | Self::Bookmarks { project, .. }
            | Self::Bookmark { project, .. }
            | Self::RemoveBookmark { project, .. }
            | Self::Import { project, .. }
            | Self::AttachPdb { project, .. }
            | Self::Debug { project, .. }
            | Self::Info { project }
            | Self::Apply { project, .. }
            | Self::Undo { project, .. }
            | Self::History { project, .. }
            | Self::Backup { project, .. }
            | Self::BundleExport { project, .. }
            | Self::InterchangeExport { project, .. }
            | Self::InterchangeImport { project, .. }
            | Self::Migrate { project, .. }
            | Self::Analyze { project, .. }
            | Self::Analysis { project, .. }
            | Self::Enqueue { project, .. }
            | Self::ClaimJob { project, .. }
            | Self::FinishJob { project, .. }
            | Self::CancelJob { project, .. }
            | Self::Jobs { project, .. }
            | Self::RecoverJobs { project } => project,
        }
    }
}
pub fn execute(command: &Command) -> Result<Value> {
    if let Command::BundleImport {
        bundle,
        destination,
    } = command
    {
        let data = lithosphere_app::project::portable::import(bundle, destination)?;
        return Ok(json!({"schema_version":1,"status":"ok","data":data}));
    }
    if let Command::Migrate { project, backup } = command {
        Project::migrate(project, backup)?;
    }
    let mut p = if matches!(command, Command::Create { .. }) {
        Project::create(command.path())?
    } else {
        Project::open(command.path())?
    };
    let data = match command {
        Command::Patch {
            artifact,
            revision,
            action,
            ..
        } => super::patch_command::execute(action, &mut p, artifact, Address(*revision))?,
        Command::Transfer {
            artifact,
            revision,
            manifest,
            apply,
            preview,
            overwrite_conflicts,
            author,
            ..
        } => {
            let request = serde_json::from_slice(&read(manifest, 2 * 1024 * 1024)?)
                .map_err(|e| Error::new("transfer_manifest", e.to_string()))?;
            if *apply {
                json!(p.recognition_transfer_apply(
                    Address(*revision),
                    artifact,
                    &lithosphere_app::recognition::TransferApply {
                        request,
                        preview_sha256: preview.clone().unwrap(),
                        overwrite_conflicts: *overwrite_conflicts,
                        author: author.clone(),
                    },
                    &Default::default()
                )?)
            } else {
                json!(p.recognition_transfer_preview(
                    Address(*revision),
                    artifact,
                    &request,
                    &Default::default()
                )?)
            }
        }
        Command::Compare {
            artifact,
            revision,
            manifest,
            source_function,
            target_function,
            page,
            ..
        } => {
            let request = serde_json::from_slice(&read(manifest, 2 * 1024 * 1024)?)
                .map_err(|e| Error::new("comparison_manifest", e.to_string()))?;
            let report =
                p.recognition_compare(Address(*revision), artifact, &request, &Default::default())?;
            if let (Some(source), Some(target)) = (source_function, target_function) {
                json!(report.block_review(*source, *target, &Default::default())?)
            } else {
                json!(lithosphere_app::recognition::comparison_page(
                    &report,
                    &page.query()
                )?)
            }
        }
        Command::Index {
            artifact,
            revision,
            manifest,
            ..
        } => {
            let request = serde_json::from_slice(&read(manifest, 2 * 1024 * 1024)?)
                .map_err(|e| Error::new("recognition_manifest", e.to_string()))?;
            json!(p.recognition_index(
                Address(*revision),
                artifact,
                &request,
                &Default::default()
            )?)
        }
        Command::Similar {
            artifact,
            revision,
            index,
            address,
            space,
            bytes,
            count,
            minimum_score,
            page,
            ..
        } => {
            let query = lithosphere_app::recognition::IndexQuery {
                index: index.clone(),
                function: lithosphere_app::recognition::Target {
                    at: lithosphere_engine::Location {
                        space: space.clone(),
                        address: Address(*address),
                    },
                    byte_limit: *bytes,
                    instruction_limit: *count,
                },
                minimum_score_basis_points: *minimum_score,
            };
            let report =
                p.recognition_query(Address(*revision), artifact, &query, &Default::default())?;
            json!(lithosphere_app::recognition::retrieval_page(
                &report,
                &page.query()
            )?)
        }
        Command::Bookmarks {
            artifact,
            revision,
            page,
            ..
        } => {
            let info = p.info()?;
            if info.revision != Address(*revision) {
                return Err(Error::new(
                    "revision_conflict",
                    "bookmark snapshot revision changed",
                ));
            }
            let rows = lithosphere_app::bookmarks::list(&info, artifact, &Default::default())?;
            json!({"page":lithosphere_app::bookmarks::page(&rows,&page.query())?})
        }
        Command::Bookmark {
            artifact,
            revision,
            at,
            length,
            label,
            author,
            ..
        } => json!(p.set_bookmark(
            Address(*revision),
            artifact,
            &lithosphere_engine::data::Range {
                at: at.location(),
                length: *length
            },
            label,
            author,
            &lithosphere_app::review::Cancellation::with_timeout(std::time::Duration::from_secs(5))
        )?),
        Command::RemoveBookmark {
            artifact,
            revision,
            at,
            author,
            ..
        } => json!(p.remove_bookmark(
            Address(*revision),
            artifact,
            &at.location(),
            author,
            &Default::default()
        )?),
        Command::Create { .. } | Command::Info { .. } | Command::Migrate { .. } => json!(p.info()?),
        Command::AttachPdb {
            pdb,
            artifact,
            revision,
            ..
        } => json!(p.attach_pdb(
            Address(*revision),
            artifact,
            &pdb.file_name().unwrap_or_default().to_string_lossy(),
            read(pdb, 64 * 1024 * 1024)?,
            &Default::default()
        )?),
        Command::Debug {
            artifact,
            revision,
            view,
            page,
            ..
        } => {
            let service = p.inspection_at(artifact, Address(*revision))?;
            let report = service.pdb();
            match (view.as_str(), report) {
                ("info", Some(r)) => {
                    json!({"attachment":p.debug_attachment(artifact,Address(*revision))?,"complete":r.complete,"capabilities":r.capabilities,"diagnostics":r.diagnostics,"uninterpreted_symbol_kinds":r.uninterpreted_symbol_kinds})
                }
                ("symbols", Some(r)) => json!(lithosphere_app::page(
                    r.symbols.iter().filter(|s| page
                        .filter
                        .as_ref()
                        .is_none_or(|f| s.name.to_lowercase().contains(&f.to_lowercase()))),
                    &page.query()
                )?),
                ("lines", Some(r)) => json!(lithosphere_app::page(
                    r.lines.iter().filter(|l| page
                        .filter
                        .as_ref()
                        .is_none_or(|f| l.file.to_lowercase().contains(&f.to_lowercase()))),
                    &page.query()
                )?),
                _ => json!({"attachment":null,"available":false}),
            }
        }
        Command::Import {
            file,
            revision,
            raw_config,
            slice_arch,
            slice_index,
            image_base,
            ..
        } => {
            let raw: Option<RawInput> = raw_config.as_ref().map(|p| file_json(p)).transpose()?;
            json!(p.import_with_options(
                Address(*revision),
                &file.file_name().unwrap_or_default().to_string_lossy(),
                read(file, 128 * 1024 * 1024)?,
                raw,
                lithosphere_engine::LoadOptions {
                    slice_architecture: slice_arch.clone(),
                    slice_index: *slice_index,
                    image_base: image_base.map(Address),
                },
            )?)
        }
        Command::Apply {
            batch, revision, ..
        } => {
            let batch: Batch = file_json(batch)?;
            json!(p.commit(Address(*revision), &batch)?)
        }
        Command::Undo {
            revision,
            batch,
            author,
            ..
        } => json!(p.undo(Address(*revision), Address(*batch), author)?),
        Command::History { offset, limit, .. } => json!(p.history(*offset, *limit)?),
        Command::Backup { destination, .. } => {
            p.backup(destination)?;
            json!({"backup":destination})
        }
        Command::BundleImport { .. } => {
            unreachable!("bundle import is handled before opening a project")
        }
        Command::BundleExport { destination, .. } => json!(
            lithosphere_app::project::portable::export(&p, command.path(), destination)?
        ),
        Command::InterchangeExport {
            artifact,
            destination,
            ..
        } => json!(lithosphere_app::project::portable::interchange_export(
            &p,
            artifact,
            destination
        )?),
        Command::InterchangeImport {
            artifact,
            revision,
            input,
            author,
            ..
        } => lithosphere_app::project::portable::interchange_import(
            &mut p,
            artifact,
            Address(*revision),
            file_json(input)?,
            author,
        )?,
        Command::Analyze {
            artifact,
            revision,
            address,
            space,
            ..
        } => {
            json!({"key":p.analyze_function(Address(*revision),artifact,lithosphere_engine::Location{space:space.clone(),address:Address(*address)})?})
        }
        Command::Analysis { key, .. } => json!(p
            .analysis(key)?
            .ok_or_else(|| Error::new("analysis_missing", "cache key not found"))?),
        Command::Enqueue {
            artifact,
            revision,
            operation,
            request,
            ..
        } => json!(p.enqueue(
            Address(*revision),
            artifact,
            operation,
            &file_json::<Value>(request)?
        )?),
        Command::ClaimJob { id, lease, .. } => json!(p.claim_job(id, *lease)?),
        Command::FinishJob {
            id,
            owner,
            result,
            failed,
            ..
        } => json!(p.finish_job(id, owner, !failed, &file_json::<Value>(result)?)?),
        Command::CancelJob { id, .. } => json!(p.cancel_job(id)?),
        Command::Jobs { offset, limit, .. } => json!(p.jobs(*offset, *limit)?),
        Command::RecoverJobs { .. } => json!({"interrupted":p.recover_jobs()?}),
    };
    // Snapshot revision and result must describe the same read. Mutation calls return
    // their own committed revision; a later writer may already have advanced the project.
    Ok(json!({"schema_version":1,"status":"ok","project":command.path(),"data":data}))
}
