use clap::Subcommand;
use lithosphere_app::project::{patches, Project};
use lithosphere_engine::{parse_address, Address, Error, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
#[derive(Subcommand)]
pub enum Command {
    /// Review checked binary or versioned patch-bundle output before writing it.
    ExportPreview {
        #[arg(value_parser=["binary","bundle"])]
        kind: String,
    },
    /// Write the exact reviewed output to a new file; existing paths are protected.
    Export {
        #[arg(value_parser=["binary","bundle"])]
        kind: String,
        output: PathBuf,
        #[arg(long)]
        preview: String,
        #[arg(long)]
        executable: bool,
    },
    /// Review a portable patch bundle against this unchanged original artifact.
    BundlePreview { manifest: PathBuf },
    /// Apply the exact reviewed bundle as one undoable transaction.
    BundleApply {
        manifest: PathBuf,
        #[arg(long)]
        preview: String,
        #[arg(long, default_value = "cli")]
        author: String,
        #[arg(long, default_value = "Reviewed patch bundle")]
        label: String,
    },
    /// Preview checked ELF64/PE32+ mapped append growth without moving old addresses.
    RewritePreview { manifest: PathBuf },
    /// Apply only the exact reviewed append rewrite.
    RewriteApply {
        manifest: PathBuf,
        #[arg(long)]
        preview: String,
        #[arg(long, default_value = "cli")]
        author: String,
        #[arg(long, default_value = "Reviewed format rewrite")]
        label: String,
    },
    /// Relocate an exact instruction span and review targets and destination bytes.
    Relocate { manifest: PathBuf },
    /// Assemble native replacement instructions and review the derived byte patch.
    Assemble { manifest: PathBuf },
    /// Review exact original/replacement bytes and file/memory aliases.
    Preview { manifest: PathBuf },
    /// Apply only the exact reviewed preview as one revisioned transaction.
    Apply {
        manifest: PathBuf,
        #[arg(long)]
        preview: String,
        #[arg(long, default_value = "cli")]
        author: String,
        #[arg(long, default_value = "Reviewed byte patch")]
        label: String,
    },
    /// Inspect the current view, immutable source and active byte differences.
    Status,
    /// Undo a patch transaction on this artifact without changing original bytes.
    Undo {
        #[arg(long,value_parser=parse_address)]
        batch: u64,
        #[arg(long, default_value = "cli")]
        author: String,
    },
    /// Inspect newest-first patch transaction identities.
    History {
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}
pub fn execute(
    command: &Command,
    project: &mut Project,
    artifact: &str,
    revision: Address,
) -> Result<Value> {
    let request = |path: &PathBuf| -> Result<patches::Request> {
        serde_json::from_slice(&super::project::read(path, 8 * 1024 * 1024)?)
            .map_err(|e| Error::new("patch_manifest", e.to_string()))
    };
    Ok(match command {
        Command::ExportPreview { kind } => json!(project.export_preview(
            revision,
            artifact,
            export_kind(kind)?,
            &Default::default()
        )?),
        Command::Export {
            kind,
            output,
            preview,
            executable,
        } => {
            let (report, bytes) = project.export_bytes(
                revision,
                artifact,
                export_kind(kind)?,
                &Default::default(),
            )?;
            if report.sha256 != *preview {
                return Err(Error::new(
                    "patch_preview_changed",
                    "export differs from reviewed project/revision/state",
                ));
            }
            if *executable && kind != "binary" {
                return Err(Error::new(
                    "export_option",
                    "only binary exports may request executable permissions",
                ));
            }
            patches::write_new_output(output, &bytes, *executable)?;
            json!({"output":output,"size":bytes.len(),"sha256":report.result_sha256,"preview":report})
        }
        Command::BundlePreview { manifest } => {
            let bundle = serde_json::from_slice(&super::project::read(manifest, 8 * 1024 * 1024)?)
                .map_err(|e| Error::new("bundle_manifest", e.to_string()))?;
            json!(project.bundle_preview(revision, artifact, &bundle, &Default::default())?)
        }
        Command::BundleApply {
            manifest,
            preview,
            author,
            label,
        } => {
            let bundle = serde_json::from_slice(&super::project::read(manifest, 8 * 1024 * 1024)?)
                .map_err(|e| Error::new("bundle_manifest", e.to_string()))?;
            json!(project.bundle_apply(
                revision,
                artifact,
                &patches::BundleApply {
                    bundle,
                    preview_sha256: preview.clone(),
                    author: author.clone(),
                    label: label.clone()
                },
                &Default::default()
            )?)
        }
        Command::RewritePreview { manifest } => {
            let request = serde_json::from_slice(&super::project::read(manifest, 512 * 1024)?)
                .map_err(|e| Error::new("rewrite_manifest", e.to_string()))?;
            json!(project.rewrite_preview(revision, artifact, &request, &Default::default())?)
        }
        Command::RewriteApply {
            manifest,
            preview,
            author,
            label,
        } => {
            let request = serde_json::from_slice(&super::project::read(manifest, 512 * 1024)?)
                .map_err(|e| Error::new("rewrite_manifest", e.to_string()))?;
            json!(project.rewrite_apply(
                revision,
                artifact,
                &patches::RewriteApply {
                    request,
                    preview_sha256: preview.clone(),
                    author: author.clone(),
                    label: label.clone()
                },
                &Default::default()
            )?)
        }
        Command::Relocate { manifest } => {
            let request = serde_json::from_slice(&super::project::read(manifest, 512 * 1024)?)
                .map_err(|e| Error::new("relocation_manifest", e.to_string()))?;
            json!(project.patch_relocate(revision, artifact, &request, &Default::default())?)
        }
        Command::Assemble { manifest } => {
            let request = serde_json::from_slice(&super::project::read(manifest, 512 * 1024)?)
                .map_err(|e| Error::new("assembly_manifest", e.to_string()))?;
            json!(project.patch_assemble(revision, artifact, &request, &Default::default())?)
        }
        Command::Preview { manifest } => json!(project.patch_preview(
            revision,
            artifact,
            &request(manifest)?,
            &Default::default()
        )?),
        Command::Apply {
            manifest,
            preview,
            author,
            label,
        } => json!(project.patch_apply(
            revision,
            artifact,
            &patches::Apply {
                request: request(manifest)?,
                preview_sha256: preview.clone(),
                author: author.clone(),
                label: label.clone()
            },
            &Default::default()
        )?),
        Command::Status => json!(project.patch_status(revision, artifact, &Default::default())?),
        Command::Undo { batch, author } => json!(project.patch_undo(
            revision,
            artifact,
            Address(*batch),
            author,
            &Default::default()
        )?),
        Command::History { offset, limit } => {
            json!(project.patch_history(revision, artifact, *offset, *limit)?)
        }
    })
}
fn export_kind(text: &str) -> Result<patches::ExportKind> {
    match text {
        "binary" => Ok(patches::ExportKind::Binary),
        "bundle" => Ok(patches::ExportKind::Bundle),
        _ => Err(Error::new("export_kind", "select binary or bundle")),
    }
}
