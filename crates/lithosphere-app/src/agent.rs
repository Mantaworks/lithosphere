//! Bounded application operations shared by CLI JSON-RPC and MCP.
use crate::{
    project::{Batch, Field, Project, ProjectInfo, ENGINE},
    review::Cancellation,
    Inspection, Query,
};
use lithosphere_engine::{Address, Error, Location, Result};
use schemars::{schema_for, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project_id: String,
    #[schemars(with = "String")]
    pub revision: Address,
    pub artifact: String,
}
fn timeout() -> u64 {
    5000
}
fn output_limit() -> usize {
    262144
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Arguments<T> {
    pub scope: Scope,
    pub options: T,
    #[serde(default = "timeout")]
    pub max_ms: u64,
    #[serde(default = "output_limit")]
    pub max_output_bytes: usize,
}
#[derive(Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Empty {}
fn page_limit() -> usize {
    100
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageOptions {
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub filter: Option<String>,
}
impl PageOptions {
    fn query(&self) -> Result<Query> {
        if self.limit == 0 || self.limit > 200 {
            return Err(Error::new("page_limit", "limit must be1..200"));
        }
        Ok(Query {
            offset: self.offset,
            limit: self.limit,
            filter: self.filter.clone(),
        })
    }
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReferenceOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    #[serde(default)]
    pub outgoing: bool,
    pub page: PageOptions,
}
fn byte_limit() -> usize {
    4096
}
fn instruction_limit() -> usize {
    1024
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectionOptions {
    pub function: Option<FunctionOptions>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FunctionOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    #[serde(default = "byte_limit")]
    pub byte_limit: usize,
    #[serde(default = "instruction_limit")]
    pub instruction_limit: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeatureOptions {
    pub function: FunctionOptions,
    pub normalization: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LanguageOptions {
    #[serde(default)]
    pub request: lithosphere_engine::language::Request,
    pub debug_artifact: Option<String>,
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureApplyOptions {
    pub function: FunctionOptions,
    pub signatures: lithosphere_engine::recognition::signatures::Set,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SimilarityOptions {
    pub query: crate::recognition::IndexQuery,
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComparisonOptions {
    pub request: crate::recognition::CompareRequest,
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlockComparisonOptions {
    pub request: crate::recognition::CompareRequest,
    pub source: usize,
    pub target: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchHistoryOptions {
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "page_limit")]
    pub limit: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypesOptions {
    pub function: FunctionOptions,
    pub values: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControlOptions {
    pub function: FunctionOptions,
    pub page: PageOptions,
}
fn discovery_work() -> usize {
    lithosphere_engine::discovery::MAX_WORK
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryKind {
    Head,
    Range,
    Edge,
    Diagnostic,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryOptions {
    #[serde(default)]
    #[schemars(with = "Vec<crate::wire_schema::LocationSchema>")]
    pub function_entries: Vec<Location>,
    #[serde(default = "discovery_work")]
    pub work_items: usize,
    pub page: PageOptions,
    pub kind: Option<DiscoveryKind>,
}
#[derive(Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum DiscoveryRow<'a> {
    Head(&'a lithosphere_engine::discovery::Head),
    Range(&'a lithosphere_engine::discovery::Range),
    Edge(&'a lithosphere_engine::discovery::Edge),
    Diagnostic(&'a lithosphere_engine::discovery::Diagnostic),
}
impl DiscoveryRow<'_> {
    fn kind(&self) -> DiscoveryKind {
        match self {
            Self::Head(_) => DiscoveryKind::Head,
            Self::Range(_) => DiscoveryKind::Range,
            Self::Edge(_) => DiscoveryKind::Edge,
            Self::Diagnostic(_) => DiscoveryKind::Diagnostic,
        }
    }
}
fn return_bits() -> u8 {
    64
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgramInspectOptions {
    pub function: FunctionOptions,
    #[serde(default)]
    #[schemars(with = "Vec<crate::wire_schema::LocationSchema>")]
    pub function_entries: Vec<Location>,
    #[serde(default)]
    #[schemars(with = "Option<crate::wire_schema::LocationSchema>")]
    pub selected_entry: Option<Location>,
    #[serde(default = "return_bits")]
    pub return_bits: u8,
    pub page: PageOptions,
    #[serde(default)]
    pub kind: Option<ProgramRowKind>,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProgramRowKind {
    Unit,
    Unresolved,
    TailTransfer,
    Pseudocode,
}
#[derive(Serialize)]
struct ProgramUnitSummary<'a> {
    entry: &'a Location,
    origin: &'a lithosphere_engine::program::Origin,
    blocks: usize,
    tail_transfers: usize,
    tail_abi: &'static str,
}
#[derive(Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum ProgramRow<'a> {
    Unit(ProgramUnitSummary<'a>),
    Unresolved(&'a lithosphere_engine::program::Unresolved),
    TailTransfer(&'a lithosphere_engine::transfer::Proof),
    Pseudocode(&'a lithosphere_engine::structure::MappedLine),
}
impl ProgramRow<'_> {
    fn kind(&self) -> ProgramRowKind {
        match self {
            Self::Unit(_) => ProgramRowKind::Unit,
            Self::Unresolved(_) => ProgramRowKind::Unresolved,
            Self::TailTransfer(_) => ProgramRowKind::TailTransfer,
            Self::Pseudocode(_) => ProgramRowKind::Pseudocode,
        }
    }
}
fn bundle_limit() -> usize {
    16384
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    #[serde(default = "bundle_limit")]
    pub max_bytes: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    pub length: usize,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataLocationOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataRangeOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    pub length: u64,
}
impl DataRangeOptions {
    fn range(&self) -> lithosphere_engine::data::Range {
        lithosphere_engine::data::Range {
            at: self.at.clone(),
            length: self.length,
        }
    }
}
#[derive(Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DataEndian {
    Little,
    Big,
}
impl From<DataEndian> for lithosphere_engine::data::Endian {
    fn from(value: DataEndian) -> Self {
        match value {
            DataEndian::Little => Self::Little,
            DataEndian::Big => Self::Big,
        }
    }
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataInspectOptions {
    pub range: DataRangeOptions,
    pub endian: DataEndian,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataStatisticsOptions {
    pub range: DataRangeOptions,
    pub block_bytes: u64,
}
fn search_match_limit() -> usize {
    10000
}
fn default_page() -> PageOptions {
    PageOptions {
        offset: 0,
        limit: 100,
        filter: None,
    }
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataSearchOptions {
    pub ranges: Vec<DataRangeOptions>,
    pub query: lithosphere_engine::data::search::Query,
    #[serde(default = "search_match_limit")]
    pub match_limit: usize,
    #[serde(default = "default_page")]
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataParseOptions {
    pub range: DataRangeOptions,
    pub description: lithosphere_engine::data::pattern::Description,
    pub parent: Option<usize>,
    #[serde(default = "default_page")]
    pub page: PageOptions,
}
fn rules_timeout() -> u64 {
    5000
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataRulesOptions {
    pub range: Option<DataRangeOptions>,
    pub source: String,
    #[serde(default = "rules_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_page")]
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BookmarkSetOptions {
    pub range: DataRangeOptions,
    pub label: String,
    pub author: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BookmarkRemoveOptions {
    #[schemars(with = "crate::wire_schema::LocationSchema")]
    pub at: Location,
    pub author: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyOptions {
    pub batch: Batch,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UndoOptions {
    #[schemars(with = "String")]
    pub batch: Address,
    pub author: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeOptions {
    #[schemars(with = "String")]
    pub batch: Address,
    pub page: PageOptions,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobOptions {
    pub id: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalysisOptions {
    pub key: String,
}

pub type JobTokens = Arc<Mutex<BTreeMap<String, Cancellation>>>;
struct CachedExport {
    artifact: String,
    revision: Address,
    kind: crate::project::patches::ExportKind,
    preview_sha256: String,
    result_sha256: String,
    bytes: Arc<Vec<u8>>,
}
#[derive(Clone)]
pub struct Session {
    pub path: PathBuf,
    pub identity: String,
    pub writable: bool,
    pub jobs: JobTokens,
    exports: Arc<Mutex<Option<CachedExport>>>,
    debugger: Arc<Mutex<crate::debugger::Service>>,
    instrumentation: Arc<Mutex<crate::instrumentation::Service>>,
    emulation: Arc<Mutex<crate::emulation::Service>>,
    symbolic: Arc<Mutex<crate::symbolic::Service>>,
    replay_configuration: Option<lithosphere_replay::Configuration>,
    replay: Arc<Mutex<crate::replay::Service>>,
    extension: Arc<crate::extensions::Service>,
}
fn parameters<T: for<'a> Deserialize<'a>>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|e| Error::new("invalid_arguments", e.to_string()))
}
fn value<T: Serialize>(v: T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::new("serialization", e.to_string()))
}
impl Session {
    pub fn open(path: &Path, writable: bool) -> Result<Self> {
        let path = path
            .canonicalize()
            .map_err(|e| Error::new("project_io", e.to_string()))?;
        let info = Project::open(&path)?.info()?;
        let instrumentation = crate::instrumentation::Service::new(
            crate::instrumentation::store::Store::for_project(&path),
        );
        Ok(Self {
            path,
            identity: info.identity,
            writable,
            jobs: Arc::default(),
            exports: Arc::default(),
            debugger: Arc::default(),
            instrumentation: Arc::new(Mutex::new(instrumentation)),
            emulation: Arc::new(Mutex::new(crate::emulation::Service::default())),
            symbolic: Arc::default(),
            replay_configuration: None,
            replay: Arc::default(),
            extension: Arc::default(),
        })
    }
    /// Runtime execution is an independent operator capability, never implied by
    /// project write access or bytes supplied in an agent request.
    pub fn with_debugger(mut self, configuration: crate::debugger::Configuration) -> Self {
        self.debugger = Arc::new(Mutex::new(crate::debugger::Service::configured(
            configuration,
        )));
        self
    }
    pub fn execution_enabled(&self) -> bool {
        self.replay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enabled()
            || self
                .debugger
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .enabled()
            || self
                .instrumentation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .enabled()
    }
    /// Optional analysis backend chosen only by the operator at service startup.
    /// This grants no native target execution or arbitrary agent-selected process.
    pub fn with_symbolic_solver(mut self, path: PathBuf) -> Self {
        self.symbolic = Arc::new(Mutex::new(crate::symbolic::Service::configured(path)));
        self
    }
    pub fn with_replay_backend(mut self, rr: PathBuf, gdb: PathBuf) -> Self {
        self.replay_configuration = Some(lithosphere_replay::Configuration::new(rr, gdb));
        self
    }
    pub fn with_replay_helper(mut self, path: PathBuf, execute: bool) -> Self {
        self.replay = Arc::new(Mutex::new(crate::replay::Service::configured(
            path, execute,
        )));
        self
    }
    pub fn with_analysis_extension(mut self, path: PathBuf) -> Self {
        self.extension = Arc::new(crate::extensions::Service::configured(path));
        self
    }
    pub fn with_instrumentation(
        mut self,
        mut configuration: crate::instrumentation::Configuration,
    ) -> Self {
        configuration.store = crate::instrumentation::store::Store::for_project(&self.path);
        self.instrumentation = Arc::new(Mutex::new(crate::instrumentation::Service::configured(
            configuration,
        )));
        self
    }
    pub fn heavy(name: &str) -> bool {
        matches!(
            name,
            "image.summary"
                | "image.linkage"
                | "debugger.execute"
                | "debugger.bind"
                | "debugger.map"
                | "debugger.connect"
                | "instrumentation.execute"
                | "instrumentation.recordings"
                | "emulation.execute"
                | "emulation.save"
                | "emulation.replay"
                | "slices.inspect"
                | "slices.query"
                | "symbolic.capabilities"
                | "symbolic.explore"
                | "symbolic.save"
                | "symbolic.reproduce"
                | "replay.capabilities"
                | "replay.execute"
                | "replay.navigate"
                | "replay.save"
                | "replay.reproduce"
                | "extensions.inspect"
                | "extensions.run"
                | "analysis.catalog"
                | "annotations.history"
                | "annotations.change"
                | "functions.list"
                | "functions.discover"
                | "strings.list"
                | "references.list"
                | "function.inspect"
                | "types.inspect"
                | "types.catalog"
                | "unwind.ranges"
                | "debug.info"
                | "language.inspect"
                | "debug.symbols"
                | "debug.lines"
                | "image.protections"
                | "control.targets"
                | "program.inspect"
                | "context.bundle"
                | "bytes.read"
                | "data.maps"
                | "data.translate"
                | "data.inspect"
                | "data.statistics"
                | "data.search"
                | "data.parse"
                | "recognition.features"
                | "signatures.create"
                | "signatures.apply"
                | "recognition.index"
                | "recognition.query"
                | "recognition.compare"
                | "recognition.blocks"
                | "recognition.transfer_preview"
                | "recognition.transfer_apply"
                | "patches.preview"
                | "patches.assemble"
                | "patches.relocate"
                | "patches.rewrite_preview"
                | "patches.rewrite_apply"
                | "patches.export_preview"
                | "patches.export_chunk"
                | "patches.bundle_preview"
                | "patches.bundle_apply"
                | "patches.apply"
                | "patches.status"
                | "patches.history"
                | "patches.undo"
                | "data.rules"
                | "bookmarks.list"
                | "bookmarks.set"
                | "bookmarks.remove"
                | "search"
        )
    }
    pub fn mutating(name: &str) -> bool {
        matches!(
            name,
            "annotations.apply"
                | "patches.apply"
                | "patches.rewrite_apply"
                | "patches.bundle_apply"
                | "patches.undo"
                | "recognition.transfer_apply"
                | "recognition.index"
                | "bookmarks.set"
                | "bookmarks.remove"
                | "annotations.undo"
                | "analysis.start"
                | "analysis.cancel"
                | "jobs.recover"
                | "emulation.save"
                | "symbolic.save"
                | "replay.save"
        )
    }
    fn project(&self) -> Result<Project> {
        let p = Project::open(&self.path)?;
        if p.info()?.identity != self.identity {
            return Err(Error::new(
                "project_replaced",
                "the configured project file was replaced",
            ));
        }
        Ok(p)
    }
    fn scoped(&self, scope: &Scope) -> Result<(Project, ProjectInfo)> {
        let p = self.project()?;
        let info = p.info()?;
        if scope.project_id != info.identity {
            return Err(Error::new("project_scope", "project identity differs"));
        }
        if scope.revision != info.revision {
            return Err(Error::new(
                "revision_conflict",
                format!("expected {}, current {}", scope.revision, info.revision),
            ));
        }
        if !info.artifacts.iter().any(|a| a.id == scope.artifact) {
            return Err(Error::new(
                "artifact_scope",
                "artifact not found in project",
            ));
        }
        Ok((p, info))
    }
    pub fn execute(&self, name: &str, args: Value, cancel: &Cancellation) -> Result<Value> {
        cancel.check()?;
        if Self::mutating(name) && !self.writable {
            return Err(Error::new(
                "permission_denied",
                "session grants read operations only; writing requires explicit --write",
            ));
        }
        if name == "service.schemas" {
            let a: lithosphere_sdk::SchemaRequest = parameters(args)?;
            if a.api_version != lithosphere_sdk::API_VERSION {
                return Err(Error::new(
                    "api_version",
                    "supported public service API versions:[1]",
                ));
            }
            if a.operations.is_empty()
                || a.operations.len() > 32
                || a.operations.iter().any(|s| s.len() > 128)
            {
                return Err(Error::new(
                    "schema_limit",
                    "select1..32 bounded public operation names",
                ));
            }
            let all = tools();
            let mut selected = vec![];
            for name in a.operations {
                let tool = all.iter().find(|t| t["name"] == name).ok_or_else(|| {
                    Error::new("schema_operation", "requested public operation is unknown")
                })?;
                selected.push(tool.clone());
            }
            return Ok(
                json!({"api":lithosphere_sdk::API_NAME,"api_version":1,"operations":selected,"result_envelope":{"schema_version":1,"project_id":"string","revision":"u64 hex string","base_revision":"u64 hex string","artifact":"string","engine":"opaque implementation identity","operation":"string","data":"operation result object"},"compatibility":"operation inputs follow inputSchema; added output fields must be tolerated; bytes/addresses are data"}),
            );
        }
        if name == "service.contract" {
            let a: lithosphere_sdk::Negotiation = parameters(args)?;
            if a.api_versions.is_empty()
                || a.api_versions.len() > 16
                || !a.api_versions.contains(&lithosphere_sdk::API_VERSION)
            {
                return Err(Error::new(
                    "api_version",
                    "supported public service API versions:[1]",
                ));
            }
            let features = [
                "scoped-operations",
                "typed-schemas",
                "revision-conflicts",
                "cancellation",
                "read-write-permissions",
                "historical-identity",
            ];
            if a.required_features.len() > 32
                || a.required_features
                    .iter()
                    .any(|f| !features.contains(&f.as_str()))
            {
                return Err(Error::new(
                    "api_feature",
                    "required public service feature unavailable",
                ));
            }
            return Ok(
                json!({"api":lithosphere_sdk::API_NAME,"selected_version":lithosphere_sdk::API_VERSION,"supported_versions":[lithosphere_sdk::API_VERSION],"features":features,"project_schema":crate::project::SCHEMA,"transport":{"rpc":"JSON-RPC2.0 newline JSON","modern_mcp":lithosphere_sdk::MODERN_MCP,"legacy_mcp":lithosphere_sdk::LEGACY_MCP},"limits":{"input_bytes":1048576,"output_bytes":1048576,"operation_ms":10000},"compatibility":"v1 adds optional operations/output fields; incompatible input or meaning requires a new API version"}),
            );
        }
        if name == "project.info" {
            let _: Empty = parameters(args)?;
            let p = self.project()?;
            let info = p.info()?;
            return Ok(
                json!({"schema_version":1,"project_id":info.identity,"revision":info.revision,"artifacts":info.artifacts.iter().take(32).collect::<Vec<_>>(),"artifact_total":info.artifacts.len(),"analyst_fact_count":info.facts.len(),"permissions":{"read":true,"write":self.writable,"execute":self.execution_enabled()},"engine":ENGINE,"limits":{"page":200,"input_bytes":1048576,"output_bytes":1048576,"instructions":1024,"analysis_ms":10000}}),
            );
        }
        // Deserialize operation-specific types before dispatch; schemas derive from these types.
        let (scope, max_bytes, data) = match name {
            "extensions.inspect" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                self.scoped(&a.scope)?;
                let data = self.extension.inspect(a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "extensions.run" => {
                let a: Arguments<crate::extensions::Input> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data =
                    self.extension
                        .run(&a.scope, &inspection, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "image.linkage" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let image = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                (
                    a.scope.clone(),
                    a.max_output_bytes,
                    value(crate::debugger::static_module(a.scope.artifact, &image)?)?,
                )
            }
            "debugger.connect" => {
                let a: Arguments<crate::debugger::RemoteOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let image = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::debugger::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &image,
                )?;
                let image = crate::debugger::static_module(a.scope.artifact.clone(), &image)?;
                let data = self
                    .debugger
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connect_remote(
                        identity,
                        crate::debugger::RemoteRequest {
                            options: a.options,
                            image,
                        },
                        a.max_ms,
                        cancel,
                    )
                    .map_err(|e| Error::new(e.code, e.message))?;
                (a.scope, a.max_output_bytes, data)
            }
            "debugger.bind" => {
                let a: Arguments<crate::debugger::BindOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, info) = self.scoped(&a.scope)?;
                let root = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::debugger::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &root,
                )?;
                let artifact = a
                    .options
                    .static_artifact
                    .as_ref()
                    .unwrap_or(&a.scope.artifact);
                if !info.artifacts.iter().any(|item| &item.id == artifact) {
                    return Err(Error::new(
                        "artifact_scope",
                        "static module artifact is not imported in this project",
                    ));
                }
                let image = p.inspection_at(artifact, a.scope.revision)?;
                let image = crate::debugger::static_module(artifact.clone(), &image)?;
                let data = self
                    .debugger
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .bind(
                        identity,
                        crate::debugger::BindRequest {
                            stop: a.options.stop,
                            module_id: a.options.module_id,
                            image,
                            file: a.options.module_file,
                        },
                        a.max_ms,
                        cancel,
                    )
                    .map_err(|e| Error::new(e.code, e.message))?;
                (a.scope, a.max_output_bytes, data)
            }
            "debugger.map" => {
                let a: Arguments<crate::debugger::MapRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let root = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::debugger::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &root,
                )?;
                let mut data = self
                    .debugger
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .map(identity, a.options, a.max_ms, cancel)
                    .map_err(|e| Error::new(e.code, e.message))?;
                let mapped = &data["mapping"];
                let artifact = mapped["artifact"]
                    .as_str()
                    .ok_or_else(|| Error::new("debugger_mapping", "bound artifact missing"))?;
                let image = p.inspection_at(artifact, a.scope.revision)?;
                let location: Location = parameters(mapped["static_location"].clone())?;
                let length = mapped["preview_bytes"].as_u64().unwrap_or(0) as usize;
                if !(1..=16).contains(&length) {
                    return Err(Error::new(
                        "debugger_mapping",
                        "invalid static preview length",
                    ));
                }
                data["static_preview"] = value(image.read_memory(&location, length)?)?;
                data["runtime_byte_agreement"] = json!("not_checked");
                (a.scope, a.max_output_bytes, data)
            }
            "debugger.execute" => {
                let a: Arguments<crate::debugger::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let image = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::debugger::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &image,
                )?;
                let data = self
                    .debugger
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute(identity, a.options, a.max_ms, cancel)
                    .map_err(|e| Error::new(e.code, e.message))?;
                (a.scope, a.max_output_bytes, data)
            }
            "instrumentation.execute" => {
                let a: Arguments<crate::instrumentation::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::instrumentation::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &inspection,
                )?;
                let image = if let crate::instrumentation::Request::Start { options } = &a.options {
                    Some(crate::instrumentation::image(&inspection, &options.hooks)?)
                } else {
                    None
                };
                let data = self
                    .instrumentation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute(identity, image, a.options, a.max_ms, cancel)
                    .map_err(|e| Error::new(e.code, e.message))?;
                (a.scope, a.max_output_bytes, data)
            }
            "instrumentation.recordings" => {
                let a: Arguments<crate::instrumentation::ReadRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let identity = crate::instrumentation::identity(
                    a.scope.project_id.clone(),
                    a.scope.revision,
                    a.scope.artifact.clone(),
                    &inspection,
                )?;
                let data = self
                    .instrumentation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .inspect(&identity, a.options)
                    .map_err(|e| Error::new(e.code, e.message))?;
                (a.scope, a.max_output_bytes, data)
            }
            "emulation.execute" => {
                let a: Arguments<crate::emulation::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .emulation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute(&a.scope, &inspection, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "emulation.save" => {
                let a: Arguments<crate::emulation::SaveOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .emulation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .save(&a.scope, &inspection, &mut p, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "emulation.replay" => {
                let a: Arguments<crate::emulation::ReplayOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .emulation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replay(&a.scope, &inspection, &p, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "replay.capabilities" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                self.scoped(&a.scope)?;
                let start = std::time::Instant::now();
                let mut replay = self.replay.lock().unwrap_or_else(|e| e.into_inner());
                let data = if replay.configured_backend() {
                    replay.capabilities(a.max_ms, cancel)?
                } else {
                    lithosphere_replay::capabilities::inspect(
                        self.replay_configuration.as_ref(),
                        &|| {
                            cancel.check().is_err()
                                || start.elapsed() >= Duration::from_millis(a.max_ms)
                        },
                    )
                    .map_err(|e| Error::new(e.code, e.message))?
                };
                (a.scope, a.max_output_bytes, data)
            }
            "replay.execute" => {
                let a: Arguments<crate::replay::Input> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .replay
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute(&a.scope, &inspection, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "replay.navigate" => {
                let a: Arguments<crate::replay::Navigation> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .replay
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .navigate(&a.scope, &inspection, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "replay.save" => {
                let a: Arguments<crate::replay::Save> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self.replay.lock().unwrap_or_else(|e| e.into_inner()).save(
                    &a.scope,
                    &inspection,
                    &mut p,
                    a.options,
                    a.max_ms,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, data)
            }
            "replay.reproduce" => {
                let a: Arguments<crate::replay::Reproduce> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .replay
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reproduce(&a.scope, &inspection, &p, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "symbolic.capabilities" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                self.scoped(&a.scope)?;
                let data = self
                    .symbolic
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .capabilities(cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "symbolic.explore" => {
                let a: Arguments<crate::symbolic::Input> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .symbolic
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .explore(&a.scope, &inspection, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "symbolic.save" => {
                let a: Arguments<crate::symbolic::SaveOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .symbolic
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .save(&a.scope, &inspection, &mut p, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "symbolic.reproduce" => {
                let a: Arguments<crate::symbolic::ReproduceOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = self
                    .symbolic
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reproduce(&a.scope, &inspection, &p, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "slices.inspect" => {
                let a: Arguments<crate::slicing::CatalogOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let image = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = crate::slicing::catalog(&image, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "slices.query" => {
                let a: Arguments<crate::slicing::SliceOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let image = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = crate::slicing::query(&image, a.options, a.max_ms, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "image.summary" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                let (p, info) = self.scoped(&a.scope)?;
                let inspection = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"image":inspection.summary(),"analyst_fact_count":info.facts.len()}),
                )
            }
            "artifacts.list" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (_, info) = self.scoped(&a.scope)?;
                let rows: Vec<_> = info
                    .artifacts
                    .iter()
                    .filter(|v| {
                        q.filter
                            .as_ref()
                            .is_none_or(|f| v.name.contains(f) || v.id.contains(f))
                    })
                    .collect();
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows.iter(),&q)?}),
                )
            }
            "project.history" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let _ = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(p.history(a.options.offset, a.options.limit)?)?,
                )
            }
            "functions.list" | "strings.list" | "search" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, info) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let index = service.review_index(cancel)?;
                let needle = q.filter.clone().unwrap_or_default().to_lowercase();
                let mut rows = vec![];
                if name != "strings.list" {
                    for f in &index.functions {
                        let mut item = value(f)?;
                        if let Some(fact) = info.facts.iter().find(|e| {
                            e.key.artifact == a.scope.artifact
                                && e.key.location == f.location
                                && e.key.field == Field::Name
                        }) {
                            item["analyst_name"] = fact.value.clone().unwrap_or(Value::Null);
                        }
                        if item.to_string().to_lowercase().contains(&needle) {
                            rows.push(json!({"kind":"function","value":item}));
                        }
                    }
                }
                if name != "functions.list" {
                    for s in &index.strings {
                        if s.text.to_lowercase().contains(&needle) {
                            rows.push(json!({"kind":"string","value":s}));
                        }
                    }
                }
                let page = value(crate::page(rows.iter(), &q)?)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":page,"complete":index.complete,"discovery":index.discovery,"diagnostics":index.diagnostics,"limitations":index.limitations}),
                )
            }
            "references.list" => {
                let a: Arguments<ReferenceOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.page.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let index = service.review_index(cancel)?;
                let refs: Vec<_> = index
                    .references
                    .iter()
                    .filter(|r| {
                        if a.options.outgoing {
                            r.from == a.options.at || r.function == a.options.at
                        } else {
                            r.to == a.options.at
                        }
                    })
                    .collect();
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(refs.iter(),&q)?,"complete":index.complete,"diagnostics":index.diagnostics}),
                )
            }
            "functions.discover" => {
                let a: Arguments<DiscoveryOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.page.query()?;
                if q.filter.as_ref().is_some_and(|filter| filter.len() > 4096) {
                    return Err(Error::new(
                        "query_limit",
                        "discovery filter exceeds4096 bytes",
                    ));
                }
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let report = service.discover_functions(
                    &a.options.function_entries,
                    a.options.work_items,
                    cancel,
                )?;
                let needle = q.filter.as_ref().map(|s| s.to_lowercase());
                let rows = report
                    .heads
                    .iter()
                    .map(DiscoveryRow::Head)
                    .chain(report.decoded_ranges.iter().map(DiscoveryRow::Range))
                    .chain(report.edges.iter().map(DiscoveryRow::Edge))
                    .chain(report.diagnostics.iter().map(DiscoveryRow::Diagnostic));
                let mut total = 0;
                let mut items = vec![];
                for row in rows {
                    cancel.check()?;
                    if a.options.kind.is_some_and(|kind| row.kind() != kind) {
                        continue;
                    }
                    if let Some(needle) = &needle {
                        if !serde_json::to_string(&row)
                            .map_err(|e| Error::new("serialization", e.to_string()))?
                            .to_lowercase()
                            .contains(needle)
                        {
                            continue;
                        }
                    }
                    if total >= q.offset && items.len() < q.limit {
                        items.push(row);
                    }
                    total += 1;
                }
                let next = q.offset.saturating_add(items.len());
                let page = crate::Page {
                    items,
                    total,
                    offset: q.offset,
                    limit: q.limit,
                    next_offset: (next < total).then_some(next),
                };
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"artifact_sha256":report.artifact_sha256,"mapping_sha256":report.mapping_sha256,"page":page,"counts":{"heads":report.heads.len(),"ranges":report.decoded_ranges.len(),"edges":report.edges.len(),"diagnostics":report.diagnostics.len(),"omitted_diagnostics":report.omitted_diagnostics,"unresolved_sites":report.edges.iter().filter(|e|e.kind.starts_with("unresolved_")).count()},"bounded_scan_complete":report.bounded_scan_complete,"decoded_instructions":report.decoded_instructions,"work_items":report.work_items,"assumptions":report.assumptions}),
                )
            }
            "program.inspect" => {
                let a: Arguments<ProgramInspectOptions> = parameters(args)?;
                validate_budget(&a)?;
                let f = &a.options.function;
                if !(1..=4096).contains(&f.byte_limit) || !(1..=1024).contains(&f.instruction_limit)
                {
                    return Err(Error::new(
                        "analysis_limit",
                        "at most4096 bytes/1024 instructions",
                    ));
                }
                let q = a.options.page.query()?;
                if q.filter.as_ref().is_some_and(|f| f.len() > 4096) {
                    return Err(Error::new(
                        "query_limit",
                        "program filter exceeds4096 bytes",
                    ));
                }
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let program = service.program_cancellable(
                    Some(f.at.clone()),
                    None,
                    f.byte_limit,
                    f.instruction_limit,
                    crate::ProgramOptions {
                        function_entries: &a.options.function_entries,
                        return_width: a.options.return_bits,
                        external_symbols: &[],
                        summaries: &[],
                    },
                    cancel,
                )?;
                let at = a.options.selected_entry.as_ref().unwrap_or(&program.entry);
                let unit = program
                    .units
                    .iter()
                    .find(|u| u.function.entry == *at)
                    .ok_or_else(|| {
                        Error::new(
                            "function_required",
                            "selected entry is not a recovered program unit",
                        )
                    })?;
                let lines = lithosphere_engine::structure::mapped_lines(
                    &unit.function,
                    &unit.function.structure,
                )?;
                let needle = q.filter.as_ref().map(|f| f.to_lowercase());
                let rows = program
                    .units
                    .iter()
                    .map(|u| {
                        ProgramRow::Unit(ProgramUnitSummary {
                            entry: &u.function.entry,
                            origin: &u.origin,
                            blocks: u.function.graph.blocks.len(),
                            tail_transfers: u.function.graph.tail_transfers.len(),
                            tail_abi: "not_classified",
                        })
                    })
                    .chain(program.unresolved.iter().map(ProgramRow::Unresolved))
                    .chain(
                        unit.function
                            .graph
                            .tail_transfers
                            .iter()
                            .map(ProgramRow::TailTransfer),
                    )
                    .chain(lines.iter().map(ProgramRow::Pseudocode));
                let mut total = 0usize;
                let mut items = vec![];
                for row in rows {
                    cancel.check()?;
                    if a.options.kind.is_some_and(|kind| row.kind() != kind) {
                        continue;
                    }
                    if let Some(needle) = &needle {
                        let text = serde_json::to_string(&row)
                            .map_err(|e| Error::new("serialization", e.to_string()))?;
                        if !text.to_lowercase().contains(needle) {
                            continue;
                        }
                    }
                    if total >= q.offset && items.len() < q.limit {
                        items.push(row);
                    }
                    total += 1;
                }
                let next = q.offset.saturating_add(items.len());
                let page = crate::Page {
                    items,
                    total,
                    offset: q.offset,
                    limit: q.limit,
                    next_offset: (next < total).then_some(next),
                };
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"entry":program.entry,"status":program.status,"selected_entry":at,"page":page,"counts":{"units":program.units.len(),"unresolved":program.unresolved.len(),"tail_transfers":unit.function.graph.tail_transfers.len(),"pseudocode":lines.len()},"runtime_requirements":program.runtime_requirements,"assumptions":program.assumptions}),
                )
            }
            "control.targets" => {
                let a: Arguments<ControlOptions> = parameters(args)?;
                validate_budget(&a)?;
                let f = &a.options.function;
                if !(1..=4096).contains(&f.byte_limit) || !(1..=1024).contains(&f.instruction_limit)
                {
                    return Err(Error::new(
                        "analysis_limit",
                        "at most4096 bytes/1024 instructions",
                    ));
                }
                let q = a.options.page.query()?;
                if q.filter.as_ref().is_some_and(|filter| filter.len() > 4096) {
                    return Err(Error::new(
                        "query_limit",
                        "control filter exceeds4096 bytes",
                    ));
                }
                let needle = q.filter.as_ref().map(|filter| filter.to_lowercase());
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let resolution = service.control_targets(
                    Some(f.at.clone()),
                    None,
                    function_bytes(&service, &f.at, f.byte_limit),
                    f.instruction_limit,
                    cancel,
                )?;
                let counts = json!({"constant_targets":resolution.proofs.len(),"target_sets":resolution.target_sets.len(),"unresolved":resolution.unresolved.len(),"guards":resolution.guards.len(),"table_reads":resolution.image_evidence.as_ref().map_or(0,|e|e.reads.len()),"rejected_reads":resolution.image_evidence.as_ref().map_or(0,|e|e.rejected_reads.len()),"leaf_proofs":resolution.leaf_proofs.len(),"leaf_instructions":resolution.leaf_proofs.iter().map(|p|p.instructions.len()).sum::<usize>(),"call_preservations":resolution.call_preservations.len(),"leaf_rejections":resolution.leaf_rejections.len(),"omitted_leaf_requests":resolution.omitted_leaf_requests});
                let image = resolution.image_evidence.as_ref().map(|e|json!({"artifact_sha256":e.artifact_sha256,"mapping_sha256":e.mapping_sha256,"assumptions":e.assumptions}));
                let mut rows = vec![];
                for proof in resolution.proofs {
                    rows.push(json!({"kind":"constant_target","value":proof}));
                }
                for proof in resolution.target_sets {
                    rows.push(json!({"kind":"target_set","value":proof}));
                }
                for unknown in resolution.unresolved {
                    rows.push(json!({"kind":"unresolved","value":unknown}));
                }
                for guard in resolution.guards {
                    rows.push(json!({"kind":"guard","value":guard}));
                }
                for leaf in resolution.leaf_proofs {
                    rows.push(json!({"kind":"leaf_summary","value":{"entry":leaf.entry,"artifact_sha256":leaf.artifact_sha256,"mapping_sha256":leaf.mapping_sha256,"instructions":leaf.instructions.len(),"written_registers":leaf.written_registers,"return_sites":leaf.return_sites,"method":leaf.method}}));
                    for instruction in leaf.instructions {
                        rows.push(json!({"kind":"leaf_instruction","value":{"entry":leaf.entry,"instruction":instruction}}));
                    }
                }
                for proof in resolution.call_preservations {
                    rows.push(json!({"kind":"call_preservation","value":proof}));
                }
                for rejection in resolution.leaf_rejections {
                    rows.push(json!({"kind":"leaf_rejection","value":rejection}));
                }
                if let Some(e) = resolution.image_evidence {
                    for read in e.reads {
                        rows.push(json!({"kind":"table_read","value":read}));
                    }
                    for read in e.rejected_reads {
                        rows.push(json!({"kind":"rejected_read","value":read}));
                    }
                }
                let rows = rows.iter().filter(|row| {
                    needle
                        .as_ref()
                        .is_none_or(|f| row.to_string().to_lowercase().contains(f))
                });
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows,&q)?,"counts":counts,"image_evidence":image,"flow_evidence":resolution.flow_evidence,"passes":resolution.passes,"work_items":resolution.work_items,"assumptions":resolution.assumptions}),
                )
            }
            "language.inspect" => {
                let a: Arguments<LanguageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.page.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let debug = a
                    .options
                    .debug_artifact
                    .as_ref()
                    .map(|id| p.inspection_at(id, a.scope.revision))
                    .transpose()?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(service.language_inspect_with_debug(
                        &a.options.request,
                        &q,
                        debug.as_ref(),
                        cancel,
                    )?)?,
                )
            }
            "debug.info" | "debug.symbols" | "debug.lines" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = match service.pdb() {
                    None => json!({"available":false,"identity":null}),
                    Some(r) => match name {
                        "debug.symbols" => {
                            json!({"identity":r.identity,"page":crate::page(r.symbols.iter().filter(|s|q.filter.as_ref().is_none_or(|f|s.name.to_lowercase().contains(&f.to_lowercase()))),&q)?})
                        }
                        "debug.lines" => {
                            json!({"identity":r.identity,"page":crate::page(r.lines.iter().filter(|l|q.filter.as_ref().is_none_or(|f|l.file.to_lowercase().contains(&f.to_lowercase()))),&q)?})
                        }
                        _ => {
                            json!({"available":true,"identity":r.identity,"complete":r.complete,"capabilities":r.capabilities,"diagnostics":r.diagnostics,"uninterpreted_symbol_kinds":r.uninterpreted_symbol_kinds,"modules":r.modules})
                        }
                    },
                };
                (a.scope, a.max_output_bytes, data)
            }
            "image.protections" => {
                let a: Arguments<ProtectionOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let (location, bytes, count) = match a.options.function {
                    Some(f) => {
                        if !(1..=4096).contains(&f.byte_limit)
                            || !(1..=1024).contains(&f.instruction_limit)
                        {
                            return Err(Error::new(
                                "instruction_limit",
                                "protection window exceeds4096bytes/1024instructions",
                            ));
                        }
                        (Some(f.at), f.byte_limit, f.instruction_limit)
                    }
                    None => (None, 0, 0),
                };
                let report = service.protection_info(location, None, bytes, count, cancel)?;
                (a.scope, a.max_output_bytes, json!(report))
            }
            "unwind.ranges" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .unwind_info(cancel)?;
                let rows = report.ranges.iter().filter(|r| {
                    q.filter.as_ref().is_none_or(|f| {
                        format!("{} {} {} {}", r.format, r.encoding, r.start.address, r.end)
                            .to_lowercase()
                            .contains(&f.to_lowercase())
                    })
                });
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows,&q)?,"available":report.available,"complete":report.complete,"capability":report.capability,"records_scanned":report.records_scanned,"diagnostics":report.diagnostics}),
                )
            }
            "types.catalog" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let debug = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .debug_types(cancel)?;
                let rows = debug.catalog.types.values().filter(|t| {
                    q.filter.as_ref().is_none_or(|filter| {
                        t.id.contains(filter)
                            || t.name.as_ref().is_some_and(|name| {
                                name.to_lowercase().contains(&filter.to_lowercase())
                            })
                    })
                });
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows,&q)?,"available":debug.available,"complete":debug.catalog.complete,"diagnostics":debug.catalog.diagnostics,"target":debug.catalog.target,"authority":"matched PDB or artifact-contained DWARF evidence"}),
                )
            }
            "types.inspect" => {
                let a: Arguments<TypesOptions> = parameters(args)?;
                validate_budget(&a)?;
                let f = &a.options.function;
                if !(1..=4096).contains(&f.byte_limit) || !(1..=1024).contains(&f.instruction_limit)
                {
                    return Err(Error::new(
                        "analysis_limit",
                        "at most4096 bytes/1024 instructions",
                    ));
                }
                let q = a.options.values.query()?;
                let (p, info) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let review = service.review_function(
                    &f.at,
                    function_bytes(&service, &f.at, f.byte_limit),
                    f.instruction_limit,
                    cancel,
                )?;
                let hints = crate::type_review::project_hints(&info, &a.scope.artifact, &review);
                let mut report = service.review_types(&review, &hints, cancel)?;
                let mut value_pages = vec![];
                if let Some(recovery) = &mut report.recovery {
                    for function in &mut recovery.functions {
                        let values = std::mem::take(&mut function.values);
                        value_pages.push(json!({"entry":function.entry,"page":crate::page(values.iter().filter(|v|q.filter.as_ref().is_none_or(|filter|v.name.contains(filter))),&q)?}));
                    }
                }
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"report":report,"values":value_pages}),
                )
            }
            "function.inspect" => {
                let a: Arguments<FunctionOptions> = parameters(args)?;
                validate_budget(&a)?;
                if a.options.byte_limit == 0
                    || a.options.byte_limit > 4096
                    || a.options.instruction_limit == 0
                    || a.options.instruction_limit > 1024
                {
                    return Err(Error::new(
                        "analysis_limit",
                        "at most4096 bytes/1024 instructions",
                    ));
                }
                let (p, _) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let review = service.review_function(
                    &a.options.at,
                    function_bytes(&service, &a.options.at, a.options.byte_limit),
                    a.options.instruction_limit,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(review)?)
            }
            "context.bundle" => {
                let a: Arguments<BundleOptions> = parameters(args)?;
                validate_budget(&a)?;
                if !(2048..=65536).contains(&a.options.max_bytes) {
                    return Err(Error::new(
                        "context_limit",
                        "context budget must be2048..65536 bytes",
                    ));
                }
                let (p, info) = self.scoped(&a.scope)?;
                let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                let data = bundle(&service, &info, &a.scope, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, data)
            }
            "bookmarks.list" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (_, info) = self.scoped(&a.scope)?;
                let q = a.options.query()?;
                let rows = crate::bookmarks::list(&info, &a.scope.artifact, cancel)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::bookmarks::page(&rows,&q)?}),
                )
            }
            "bookmarks.set" => {
                let a: Arguments<BookmarkSetOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let committed = p.set_bookmark(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options.range.range(),
                    &a.options.label,
                    &a.options.author,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(committed)?)
            }
            "bookmarks.remove" => {
                let a: Arguments<BookmarkRemoveOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let committed = p.remove_bookmark(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options.at,
                    &a.options.author,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(committed)?)
            }
            "data.rules" => {
                let a: Arguments<DataRulesOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let q = a.options.page.query()?;
                let range = a.options.range.as_ref().map(DataRangeOptions::range);
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_rules(
                        range.as_ref(),
                        &a.options.source,
                        a.options.timeout_ms,
                        cancel,
                    )?;
                (
                    a.scope,
                    a.max_output_bytes,
                    crate::data_rules::page(&report, &q)?,
                )
            }
            "patches.export_preview" => {
                let a: Arguments<crate::project::patches::ExportRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let (report, bytes) =
                    p.export_bytes(a.scope.revision, &a.scope.artifact, a.options.kind, cancel)?;
                *self
                    .exports
                    .lock()
                    .map_err(|_| Error::new("export_cache", "export cache lock failed"))? =
                    Some(CachedExport {
                        artifact: a.scope.artifact.clone(),
                        revision: a.scope.revision,
                        kind: a.options.kind,
                        preview_sha256: report.sha256.clone(),
                        result_sha256: report.result_sha256.clone(),
                        bytes: Arc::new(bytes),
                    });
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.export_chunk" => {
                let a: Arguments<crate::project::patches::ExportOptions> = parameters(args)?;
                validate_budget(&a)?;
                self.scoped(&a.scope)?;
                if a.options.length == 0 || a.options.length > 65536 {
                    return Err(Error::new(
                        "export_limit",
                        "export chunks require1..65536bytes",
                    ));
                }
                let cache = self
                    .exports
                    .lock()
                    .map_err(|_| Error::new("export_cache", "export cache lock failed"))?;
                let cached=cache.as_ref().filter(|e|e.artifact==a.scope.artifact&&e.revision==a.scope.revision&&e.kind==a.options.kind&&e.preview_sha256==a.options.preview_sha256).ok_or_else(||Error::new("export_preview_missing","export preview is stale, replaced or not cached in this session; preview this output again"))?;
                let bytes = cached.bytes.clone();
                let result_sha256 = cached.result_sha256.clone();
                let preview_sha256 = cached.preview_sha256.clone();
                drop(cache);
                let start = usize::try_from(a.options.offset.0)
                    .map_err(|_| Error::new("export_range", "offset exceeds host"))?;
                if start >= bytes.len() {
                    return Err(Error::new("export_range", "offset outside output"));
                }
                let end = start.saturating_add(a.options.length).min(bytes.len());
                let report = crate::project::patches::ExportChunk {
                    preview_sha256,
                    result_sha256,
                    offset: a.options.offset,
                    hex: lithosphere_engine::hex(&bytes[start..end]),
                    size: bytes.len() as u64,
                    next_offset: (end < bytes.len()).then_some(Address(end as u64)),
                };
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.bundle_preview" => {
                let a: Arguments<crate::project::patches::Bundle> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report =
                    p.bundle_preview(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.bundle_apply" => {
                let a: Arguments<crate::project::patches::BundleApply> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let report =
                    p.bundle_apply(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.rewrite_preview" => {
                let a: Arguments<lithosphere_engine::rewrite::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report =
                    p.rewrite_preview(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.rewrite_apply" => {
                let a: Arguments<crate::project::patches::RewriteApply> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let report =
                    p.rewrite_apply(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.relocate" => {
                let a: Arguments<lithosphere_engine::relocation::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report =
                    p.patch_relocate(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.assemble" => {
                let a: Arguments<lithosphere_engine::assembly::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report =
                    p.patch_assemble(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.preview" => {
                let a: Arguments<crate::project::patches::Request> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report =
                    p.patch_preview(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.apply" => {
                let a: Arguments<crate::project::patches::Apply> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let report =
                    p.patch_apply(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.status" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p.patch_status(a.scope.revision, &a.scope.artifact, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.history" => {
                let a: Arguments<PatchHistoryOptions> = parameters(args)?;
                validate_budget(&a)?;
                if a.options.limit == 0 || a.options.limit > 200 {
                    return Err(Error::new("page_limit", "history limit must be1..200"));
                }
                let (p, _) = self.scoped(&a.scope)?;
                let report = p.patch_history(
                    a.scope.revision,
                    &a.scope.artifact,
                    a.options.offset,
                    a.options.limit,
                )?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "patches.undo" => {
                let a: Arguments<UndoOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let report = p.patch_undo(
                    a.scope.revision,
                    &a.scope.artifact,
                    a.options.batch,
                    &a.options.author,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "recognition.transfer_preview" => {
                let a: Arguments<crate::recognition::TransferRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let preview = p.recognition_transfer_preview(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(preview)?)
            }
            "recognition.transfer_apply" => {
                let a: Arguments<crate::recognition::TransferApply> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let committed = p.recognition_transfer_apply(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options,
                    cancel,
                )?;
                (a.scope, a.max_output_bytes, value(committed)?)
            }
            "recognition.compare" => {
                let a: Arguments<ComparisonOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p.recognition_compare(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options.request,
                    cancel,
                )?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(crate::recognition::comparison_page(
                        &report,
                        &a.options.page.query()?,
                    )?)?,
                )
            }
            "recognition.blocks" => {
                let a: Arguments<BlockComparisonOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p.recognition_compare(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options.request,
                    cancel,
                )?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(report.block_review(a.options.source, a.options.target, cancel)?)?,
                )
            }
            "recognition.index" => {
                let a: Arguments<crate::recognition::SignatureRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let built =
                    p.recognition_index(a.scope.revision, &a.scope.artifact, &a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(built)?)
            }
            "recognition.query" => {
                let a: Arguments<SimilarityOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p.recognition_query(
                    a.scope.revision,
                    &a.scope.artifact,
                    &a.options.query,
                    cancel,
                )?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(crate::recognition::retrieval_page(
                        &report,
                        &a.options.page.query()?,
                    )?)?,
                )
            }
            "signatures.create" => {
                let a: Arguments<crate::recognition::SignatureRequest> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .signatures_create(&a.options, cancel)?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "signatures.apply" => {
                let a: Arguments<SignatureApplyOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let f = &a.options.function;
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .signatures_apply(
                        &a.options.signatures,
                        Some(f.at.clone()),
                        None,
                        f.byte_limit,
                        f.instruction_limit,
                        cancel,
                    )?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "recognition.features" => {
                let a: Arguments<FeatureOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let f = &a.options.function;
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .recognition_features(
                        Some(f.at.clone()),
                        None,
                        f.byte_limit,
                        f.instruction_limit,
                        a.options.normalization.as_deref(),
                        cancel,
                    )?;
                (a.scope, a.max_output_bytes, value(report)?)
            }
            "data.parse" => {
                let a: Arguments<DataParseOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let q = a.options.page.query()?;
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_parse(&a.options.range.range(), &a.options.description, cancel)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(crate::data_review::pattern_page(
                        &report,
                        &q,
                        a.options.parent,
                    )?)?,
                )
            }
            "data.search" => {
                let a: Arguments<DataSearchOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let q = a.options.page.query()?;
                let ranges = a
                    .options
                    .ranges
                    .iter()
                    .map(DataRangeOptions::range)
                    .collect::<Vec<_>>();
                let report = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_search(&ranges, &a.options.query, a.options.match_limit, cancel)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    value(crate::data_review::search_page(&report, &q)?)?,
                )
            }
            "data.maps" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let rows = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_mappings(cancel)?;
                let rows = rows.iter().filter(|r| {
                    q.filter.as_ref().is_none_or(|f| {
                        format!(
                            "{} {} {}",
                            r.region.name, r.region.space, r.region.permissions
                        )
                        .to_lowercase()
                        .contains(&f.to_lowercase())
                    })
                });
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows,&q)?}),
                )
            }
            "data.translate" => {
                let a: Arguments<DataLocationOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let data = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_translate(&a.options.at, cancel)?;
                (a.scope, a.max_output_bytes, value(data)?)
            }
            "data.inspect" => {
                let a: Arguments<DataInspectOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let data = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_inspect(&a.options.range.range(), a.options.endian.into(), cancel)?;
                (a.scope, a.max_output_bytes, value(data)?)
            }
            "data.statistics" => {
                let a: Arguments<DataStatisticsOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let data = p
                    .inspection_at(&a.scope.artifact, a.scope.revision)?
                    .data_statistics(&a.options.range.range(), a.options.block_bytes, cancel)?;
                (a.scope, a.max_output_bytes, value(data)?)
            }
            "bytes.read" => {
                let a: Arguments<ReadOptions> = parameters(args)?;
                validate_budget(&a)?;
                if a.options.length == 0 || a.options.length > 65536 {
                    return Err(Error::new("read_limit", "read1..65536 bytes"));
                }
                let (p, _) = self.scoped(&a.scope)?;
                (a.scope.clone(), a.max_output_bytes, {
                    let service = p.inspection_at(&a.scope.artifact, a.scope.revision)?;
                    value(if a.options.at.space == "file" {
                        service.read_file(a.options.at.address, a.options.length)?
                    } else {
                        service.read_memory(&a.options.at, a.options.length)?
                    })?
                })
            }
            "annotations.list" | "types.list" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (_, info) = self.scoped(&a.scope)?;
                let rows: Vec<_> = info
                    .facts
                    .iter()
                    .filter(|e| {
                        e.key.artifact == a.scope.artifact
                            && (name != "types.list" || e.key.field == Field::Type)
                            && q.filter.as_ref().is_none_or(|f| {
                                serde_json::to_string(e).is_ok_and(|s| s.contains(f))
                            })
                    })
                    .collect();
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":crate::page(rows.iter(),&q)?,"authority":"analyst assertions; native type inference is a separate capability"}),
                )
            }
            "annotations.history" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let page = p.read_with_budget(cancel, a.max_ms, |p| {
                    p.changes_catalog(
                        a.scope.revision,
                        &a.scope.artifact,
                        a.options.offset,
                        a.options.limit,
                        a.options.filter.as_deref().unwrap_or(""),
                        &|| cancel.is_cancelled(),
                    )
                })?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":page,"author_is_claimed_label":true,"metadata_only":true}),
                )
            }
            "annotations.change" => {
                let a: Arguments<ChangeOptions> = parameters(args)?;
                validate_budget(&a)?;
                if a.options.page.filter.is_some() {
                    return Err(Error::new(
                        "unsupported_filter",
                        "Change rows use stable diff/evidence order; no text filter",
                    ));
                }
                let (p, _) = self.scoped(&a.scope)?;
                let page = p.read_with_budget(cancel, a.max_ms, |p| {
                    p.change_page(
                        a.scope.revision,
                        &a.scope.artifact,
                        a.options.batch,
                        a.options.page.offset,
                        a.options.page.limit,
                        &|| cancel.is_cancelled(),
                    )
                })?;
                (a.scope, a.max_output_bytes, value(page)?)
            }
            "annotations.apply" => {
                let a: Arguments<ApplyOptions> = parameters(args)?;
                validate_budget(&a)?;
                if a.options.batch.evidence.is_empty() {
                    return Err(Error::new(
                        "evidence_required",
                        "agent edit batches require byte-linked evidence",
                    ));
                }
                if a.options
                    .batch
                    .edits
                    .iter()
                    .any(|e| e.key.artifact != a.scope.artifact)
                    || a.options
                        .batch
                        .evidence
                        .iter()
                        .any(|e| e.artifact != a.scope.artifact)
                {
                    return Err(Error::new(
                        "artifact_scope",
                        "edits/evidence must target the selected artifact",
                    ));
                }
                let (mut p, _) = self.scoped(&a.scope)?;
                (
                    a.scope.clone(),
                    a.max_output_bytes,
                    value(p.commit(a.scope.revision, &a.options.batch)?)?,
                )
            }
            "annotations.undo" => {
                let a: Arguments<UndoOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                (
                    a.scope.clone(),
                    a.max_output_bytes,
                    value(p.undo_artifact(
                        a.scope.revision,
                        a.options.batch,
                        &a.options.author,
                        &a.scope.artifact,
                    )?)?,
                )
            }
            "analysis.start" => {
                let a: Arguments<BundleOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let pending = p
                    .jobs(0, 1000)?
                    .iter()
                    .filter(|j| matches!(j.state.as_str(), "queued" | "running"))
                    .count();
                if pending >= 32 {
                    return Err(Error::new("job_limit", "at most32 queued/running jobs"));
                }
                let job = p.enqueue(
                    a.scope.revision,
                    &a.scope.artifact,
                    "agent.review_function",
                    &json!({"scope":a.scope,"at":a.options.at,"max_ms":a.max_ms}),
                )?;
                (a.scope, a.max_output_bytes, value(job)?)
            }
            "analysis.status" | "analysis.cancel" => {
                let a: Arguments<JobOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                let job = p.job(&a.options.id)?;
                if job.artifact != a.scope.artifact {
                    return Err(Error::new(
                        "artifact_scope",
                        "job belongs to another artifact",
                    ));
                }
                let job = if name == "analysis.cancel" {
                    if let Some(token) = self
                        .jobs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&job.id)
                    {
                        token.cancel();
                    }
                    p.cancel_job(&job.id)?
                } else {
                    job
                };
                (a.scope, a.max_output_bytes, value(job)?)
            }
            "analysis.catalog" => {
                let a: Arguments<PageOptions> = parameters(args)?;
                validate_budget(&a)?;
                let q = a.options.query()?;
                let (p, _) = self.scoped(&a.scope)?;
                let data = p.read_with_budget(cancel, a.max_ms, |p| {
                    p.analysis_catalog(
                        a.scope.revision,
                        &a.scope.artifact,
                        q.offset,
                        q.limit,
                        q.filter.as_deref().unwrap_or(""),
                        &|| cancel.check().is_err(),
                    )
                })?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"page":data,"metadata_only":true,"scope":"saved source identities; validity is not proof of a successful reproduction"}),
                )
            }
            "analysis.result" => {
                let a: Arguments<AnalysisOptions> = parameters(args)?;
                validate_budget(&a)?;
                let (p, _) = self.scoped(&a.scope)?;
                let result = p
                    .analysis(&a.options.key)?
                    .ok_or_else(|| Error::new("analysis_missing", "analysis not found"))?;
                if result.spec.artifact != a.scope.artifact {
                    return Err(Error::new(
                        "artifact_scope",
                        "analysis belongs to another artifact",
                    ));
                }
                (a.scope, a.max_output_bytes, value(result)?)
            }
            "jobs.recover" => {
                let a: Arguments<Empty> = parameters(args)?;
                validate_budget(&a)?;
                let (mut p, _) = self.scoped(&a.scope)?;
                (
                    a.scope,
                    a.max_output_bytes,
                    json!({"interrupted":p.recover_jobs()?}),
                )
            }
            _ => return Err(Error::new("operation_missing", "unknown operation")),
        };
        if !Self::mutating(name) {
            cancel.check()?;
        }
        // Derived reads must not mix facts from a newer project with an older result.
        if !Self::mutating(name) && self.project()?.revision()? != scope.revision {
            return Err(Error::new(
                "revision_conflict",
                "project changed during the operation; retry against a new snapshot",
            ));
        }
        let result_revision = if matches!(
            name,
            "annotations.apply"
                | "patches.apply"
                | "patches.rewrite_apply"
                | "patches.bundle_apply"
                | "patches.undo"
                | "annotations.undo"
                | "bookmarks.set"
                | "bookmarks.remove"
                | "recognition.transfer_apply"
        ) {
            data.get("revision")
                .cloned()
                .unwrap_or(json!(scope.revision))
        } else {
            json!(scope.revision)
        };
        let result = json!({"schema_version":1,"project_id":scope.project_id,"revision":result_revision,"base_revision":scope.revision,"artifact":scope.artifact,"engine":ENGINE,"operation":name,"data":data});
        if serde_json::to_vec(&result)
            .map_err(|e| Error::new("serialization", e.to_string()))?
            .len()
            > max_bytes
        {
            return Err(Error::new(
                "output_limit",
                "result exceeds the explicit output budget; page the query or use context.bundle",
            ));
        }
        Ok(result)
    }
    pub fn run_one_job(&self) -> Result<bool> {
        if !self.writable {
            return Ok(false);
        }
        let mut p = self.project()?;
        let Some(job) = p
            .jobs(0, 1000)?
            .into_iter()
            .rev()
            .find(|j| j.state == "queued" && j.operation == "agent.review_function")
        else {
            return Ok(false);
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Work {
            scope: Scope,
            at: Location,
            max_ms: u64,
        }
        let max_ms = job
            .request
            .get("max_ms")
            .and_then(Value::as_u64)
            .unwrap_or(5000)
            .clamp(1, 10000);
        let token = Cancellation::with_timeout(Duration::from_millis(max_ms));
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job.id.clone(), token.clone());
        let result = (|| {
            let claimed = p.claim_job(&job.id, 30)?;
            let owner = claimed
                .owner
                .as_deref()
                .ok_or_else(|| Error::new("job_owner", "missing lease owner"))?;
            let result = (|| {
                let work: Work = parameters(job.request.clone())?;
                if work.scope.project_id != self.identity
                    || work.scope.artifact != job.artifact
                    || work.scope.revision != job.revision
                {
                    return Err(Error::new(
                        "project_scope",
                        "queued job scope differs from its durable record",
                    ));
                }
                if !(1..=10000).contains(&work.max_ms) {
                    return Err(Error::new("request_budget", "invalid queued job budget"));
                }
                p.analyze_function_job(job.revision, &job.artifact, work.at, &token, &job.id, owner)
                    .map(|_| ())
            })();
            if let Err(error) = &result {
                if token.is_cancelled() {
                    let _ = p.cancel_job(&job.id);
                } else {
                    let _ = p.finish_job(&job.id, owner, false, &json!({"error":error}));
                }
            }
            result
        })();
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&job.id);
        if let Err(error) = result {
            if error.code != "cancelled" && error.code != "job_conflict" {
                eprintln!("Job {}: {}", job.id, error);
            }
        }
        Ok(true)
    }
    pub fn cancel_running(&self) {
        for token in self.jobs.lock().unwrap_or_else(|e| e.into_inner()).values() {
            token.cancel();
        }
        self.debugger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .close();
        self.instrumentation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .close();
    }
}
fn validate_budget<T>(a: &Arguments<T>) -> Result<()> {
    if !(1..=10000).contains(&a.max_ms) || !(2048..=1048576).contains(&a.max_output_bytes) {
        return Err(Error::new(
            "request_budget",
            "max_ms1..10000 and max_output_bytes2048..1048576",
        ));
    }
    Ok(())
}
fn function_bytes(service: &Inspection, at: &Location, max: usize) -> usize {
    service
        .image()
        .symbols
        .iter()
        .find(|s| s.kind == "function" && s.location.as_ref() == Some(at) && s.size > 0)
        .map_or(max, |s| (s.size as usize).min(max))
}
fn bundle(
    service: &Inspection,
    info: &ProjectInfo,
    scope: &Scope,
    options: &BundleOptions,
    cancel: &Cancellation,
) -> Result<Value> {
    let index = service.review_index(cancel)?;
    let review = service.review_function(
        &options.at,
        function_bytes(service, &options.at, 4096),
        1024,
        cancel,
    )?;
    let refs: Vec<_> = index
        .references
        .iter()
        .filter(|r| r.to == options.at || r.function == options.at)
        .collect();
    let facts: Vec<_> = info
        .facts
        .iter()
        .filter(|e| e.key.artifact == scope.artifact && e.key.location == options.at)
        .collect();
    let evidence = service.read_memory(
        &options.at,
        review.instructions.first().map_or(1, |i| i.length),
    )?;
    let mut result = json!({"entry":options.at,"assembly":[],"pseudocode":[],"references":[],"annotations":[],"evidence":evidence,"diagnostic":review.diagnostic,"index_complete":index.complete,"native_analysis":review.analysis.as_ref().map(|_|"available").unwrap_or("unavailable"),"omitted":{"assembly":0,"pseudocode":0,"references":0,"annotations":0}});
    let base = serde_json::to_vec(&result).unwrap().len();
    if base > options.max_bytes {
        return Err(Error::new("context_limit", "context header exceeds budget"));
    }
    let mut used = base;
    for (name, items) in [
        (
            "assembly",
            review
                .instructions
                .iter()
                .map(value)
                .collect::<Result<Vec<_>>>()?,
        ),
        (
            "pseudocode",
            review
                .pseudocode
                .iter()
                .map(value)
                .collect::<Result<Vec<_>>>()?,
        ),
        (
            "references",
            refs.into_iter().map(value).collect::<Result<Vec<_>>>()?,
        ),
        (
            "annotations",
            facts.into_iter().map(value).collect::<Result<Vec<_>>>()?,
        ),
    ] {
        let total = items.len();
        let mut kept = 0;
        // Reserve space for other representations; a large listing cannot crowd out all evidence.
        let ceiling = if name == "assembly" {
            options.max_bytes / 2
        } else if name == "pseudocode" {
            options.max_bytes * 3 / 4
        } else {
            options.max_bytes - 64
        };
        for item in items {
            let size = serde_json::to_vec(&item).unwrap().len() + 1;
            if used + size > ceiling {
                break;
            }
            result[name].as_array_mut().unwrap().push(item);
            kept += 1;
            used += size;
        }
        result["omitted"][name] = json!(total - kept);
    }
    if serde_json::to_vec(&result).unwrap().len() > options.max_bytes {
        return Err(Error::new("context_limit", "context exceeds budget"));
    }
    Ok(result)
}
fn tool<T: JsonSchema>(name: &str, description: &str, write: bool) -> Value {
    let runtime = matches!(
        name,
        "debugger.execute" | "debugger.connect" | "instrumentation.execute"
    );
    json!({"name":name,"description":description,"inputSchema":schema_for!(T),"annotations":{"readOnlyHint":!write,"destructiveHint":runtime,"openWorldHint":name.starts_with("debugger.")}})
}
pub fn tools() -> &'static Vec<Value> {
    static TOOLS: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    TOOLS.get_or_init(|| {
        vec![
            tool::<lithosphere_sdk::Negotiation>("service.contract","Negotiate an explicit public service API version and required features, independent of MCP transport version. Reject unsupported versions/features before investigation operations.",false),
            tool::<lithosphere_sdk::SchemaRequest>("service.schemas","Get exact generated public input schemas for1..32 named operations, API compatibility and result envelope. No application/engine Rust structures required.",false),
            tool::<Arguments<Empty>>("extensions.inspect","Inspect an operator-selected isolated analysis-pass extension's versioned declaration and executable identity. A capability declaration is not implementation verification.",false),
            tool::<Arguments<crate::extensions::Input>>("extensions.run","Run an operator-selected isolated byte analysis pass with bounded JSON input/output, cancellation and process cleanup. Revalidate exact source/window/observation bytes; return limitations without changing analyst facts or treating plugin claims as verified semantics.",false),
            tool::<Empty>(
                "project.info",
                "Project identity, revision, artifacts, permissions and capability limits",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "artifacts.list",
                "Paged immutable artifacts in the configured project",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "project.history",
                "Revisioned forward/inverse history with verified evidence",
                false,
            ),
            tool::<Arguments<Empty>>(
                "image.summary",
                "Artifact format, architecture and immutable byte identity",
                false,
            ),
            tool::<Arguments<Empty>>(
                "image.linkage",
                "Read native ELF build-id/Mach-O UUID, selected-object header and current static region/hash identity from immutable project bytes. No runtime or execution capability required; no inferred process binding.",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "functions.list",
                "Paged actual function catalog with separate analyst names",
                false,
            ),
            tool::<Arguments<PageOptions>>("strings.list", "Paged mapped literal strings", false),
            tool::<Arguments<PageOptions>>("search", "Bounded function and literal search", false),
            tool::<Arguments<ReferenceOptions>>(
                "references.list",
                "Encoded direct/RIP-relative references and callers",
                false,
            ),
            tool::<Arguments<LanguageOptions>>(
                "language.inspect",
                "Versioned bounded compiler/runtime evidence and original symbols; never implicit analyst edits",
                false,
            ),
            tool::<Arguments<crate::debugger::Request>>(
                "debugger.execute",
                "Explicitly authorized LLDB runtime session: launch, stopped threads/modules/stacks/scopes/register variables/memory, instruction stepping, polling and owned-target close. Requires independent execute capability; never inferred from project write access. Runtime/static mapping and remote profiles are not yet implemented.",
                true,
            ),
            tool::<Arguments<crate::instrumentation::Request>>(
                "instrumentation.execute",
                "Explicit execution grant for the operator-selected Frida helper: bounded main-image integer/pointer hooks, capture, drain, stop and detach. Fixed script only; scoped binary/header/hook-byte checks. Records remain observations, never inferred static edges.",
                true,
            ),
            tool::<Arguments<crate::instrumentation::ReadRequest>>(
                "instrumentation.recordings",
                "Read bounded retained recording pages, raw arguments/returns, call frames, original static locations, provenance and explicit loss. No execution grant required; stale identity is labeled and absence never proves unreachability.",
                false,
            ),
            tool::<Arguments<crate::emulation::Request>>(
                "emulation.execute",
                "Bounded concrete execution over Lithosphere native IR: explicit input registers/private memory and named environment stubs, step/run, inspect, snapshot/restore, bounded allocation and close. Does not launch target code or host syscalls; requires only project read capability. Unknown effects and exhausted limits stay explicit.",
                false,
            ),
            tool::<Arguments<crate::emulation::SaveOptions>>(
                "emulation.save",
                "Recompute a completed native-IR session from its explicit initial inputs and source dependencies, then attach selected private memory bytes and their deterministic derivation to the project analysis store. Requires project write permission; preserves original bytes and analyst facts.",
                true,
            ),
            tool::<Arguments<crate::emulation::ReplayOptions>>(
                "emulation.replay",
                "Reproduce a saved concrete derivation after restart. Verify source/version/plan dependencies and exact final machine state, trace and selected bytes. Environment stubs remain labeled; changed dependencies or exhausted limits are errors, never agreement.",
                false,
            ),
            tool::<Arguments<Empty>>(
                "replay.capabilities",
                "Inspect optional Linux rr/GDB installation and actual host/architecture/performance-counter facilities. Unsupported or denied facilities are explicit; this is no recording/replay verification or fabricated historical timeline.",false,
            ),
            tool::<Arguments<crate::replay::Input>>("replay.execute","Record an exact registered artifact on an operator-configured Linux rr backend; open an integrity-bound historical recording, inspect/seek/reverse memory and execution. Native execution requires explicit operator grant. No arbitrary backend executable, expression, live attachment or invented timeline.",false),
            tool::<Arguments<crate::replay::Navigation>>("replay.navigate","Navigate the current historical PC to declared static code. Verify recording/project/revision/module identity and compare exact historical/static bytes before decoding; disclose the caller-declared address mapping.",false),
            tool::<Arguments<crate::replay::Save>>("replay.save","Reopen and reproduce exact event/tick/PC/memory and static navigation before saving a durable rr investigation. Requires project write and native execution; cannot save an instruction position that does not reproduce.",true),
            tool::<Arguments<crate::replay::Reproduce>>("replay.reproduce","Reopen a saved rr investigation after service restart; verify retained dependencies, source revision and exact historical state/static navigation. Native execution requires explicit operator grant.",false),
            tool::<Arguments<Empty>>(
                "symbolic.capabilities",
                "Disclose availability and exact executable identity of the optional operator-configured Z3 backend. No agent-selected executable, arbitrary SMT or native target execution.",false,
            ),
            tool::<Arguments<crate::symbolic::Input>>(
                "symbolic.explore",
                "Bounded native-IR symbolic reachability over explicit BV register/private-memory inputs, path constraints and named environment summaries. Returns a concretely replayed witness, conditional bounded proof, exhausted/timeout, cancelled or unknown. Retains original bytes, assumptions, solver identity and conservative read-slice pruning; no host execution or whole-program safety claim.",false,
            ),
            tool::<Arguments<crate::symbolic::SaveOptions>>(
                "symbolic.save",
                "Recompute and save a definitive symbolic investigation with exact source, input, solver and concrete-replay identities. Requires project write permission; preserves original artifact bytes, project revision and analyst facts.",true,
            ),
            tool::<Arguments<crate::symbolic::ReproduceOptions>>(
                "symbolic.reproduce",
                "Reopen and reproduce a saved symbolic investigation through the actual optional solver and native IR. Changed solver/source/assumptions, incomplete execution or a mismatched concrete witness cannot count as agreement.",false,
            ),
            tool::<Arguments<crate::slicing::CatalogOptions>>(
                "slices.inspect",
                "Inspect bounded native SSA dependency points, entry registers, returns, ordered memory/alias decisions and exact original instruction bytes. Explicit entry bindings condition alias refinements; no target execution or whole-program proof.",
                false,
            ),
            tool::<Arguments<crate::slicing::SliceOptions>>(
                "slices.query",
                "Forward/backward/source-to-sink dependencies in the inspected native graph identity. Unknown aliases stay conservative; control is explicit. Missing, opaque, cancelled or exhausted analysis never establishes a negative dependency or safety proof.",
                false,
            ),
            tool::<Arguments<crate::debugger::BindOptions>>(
                "debugger.bind",
                "Bind a stopped loaded module to an imported static artifact using its UUID/build-id, explicit module-file SHA and region mapping. Static descriptors are computed by the application, never trusted from agent input. Requires execution capability; no process resume or project edits.",
                false,
            ),
            tool::<Arguments<crate::debugger::RemoteOptions>>(
                "debugger.connect",
                "Connect LLDB21 to the operator-selected gdb-remote endpoint. Requires independent execute capability and startup --debug-remote; agent input cannot choose hosts or arbitrary attach commands. Verify loaded UUID/build-id before breakpoints/resume; external targets detach by default, termination needs operator-owned-target authority.",
                true,
            ),
            tool::<Arguments<crate::debugger::MapRequest>>(
                "debugger.map",
                "Checked bidirectional runtime/static addresses through a current session/stop/module/static binding, with original static-byte preview. Rejects stale bindings and out-of-module addresses; live byte agreement is separately observable. Requires execution capability, no process resume or project edits.",
                false,
            ),
            tool::<Arguments<FunctionOptions>>(
                "function.inspect",
                "Native Rust reconstruction and emitter-linked rows",
                false,
            ),
            tool::<Arguments<TypesOptions>>(
                "types.inspect",
                "Native type/value/input recovery with imported and analyst signatures, conflicts, call contracts and paged values",
                false,
            ),
            tool::<Arguments<ControlOptions>>(
                "control.targets",
                "Paged computed-target proofs, guards, unresolved edges and exact readonly table-byte evidence",
                false,
            ),
            tool::<Arguments<ProgramInspectOptions>>(
                "program.inspect",
                "Bounded program units and mapped pseudocode with declared function entries, call candidates and machine tail transfers",
                false,
            ),
            tool::<Arguments<DiscoveryOptions>>(
                "functions.discover",
                "Paged function-head provenance, reached code ranges and unresolved edges; candidate discovery is distinct from target resolution",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "types.catalog",
                "Paged matched PDB or artifact-contained DWARF type graph; missing layout data remains unknown",
                false,
            ),
            tool::<Arguments<PageOptions>>("debug.info","Selected matched native PDB identity, capabilities and interpretation limits",false),
            tool::<Arguments<PageOptions>>("debug.symbols","Paged matched PDB function, data and type declarations with source evidence",false),
            tool::<Arguments<PageOptions>>("debug.lines","Paged PDB C13 file/line coordinates, checked OMAP ranges and source checksums",false),
            tool::<Arguments<ProtectionOptions>>("image.protections","Declared CFI/CFG/PAC metadata and optional bounded instruction environment requirements; does not claim OS enforcement",false),
            tool::<Arguments<PageOptions>>(
                "unwind.ranges",
                "Paged native unwind ranges and encodings with original metadata provenance; does not execute a stack walk",
                false,
            ),
            tool::<Arguments<BundleOptions>>(
                "context.bundle",
                "Byte-budgeted native analysis with provenance and explicit omissions",
                false,
            ),
            tool::<Arguments<ComparisonOptions>>("recognition.compare","Bounded function-version matching with unique byte/complete-IR anchors, caller/callee evidence and retained ambiguous/unconfirmed review candidates; source/target identities are explicit",false),
            tool::<Arguments<crate::project::patches::Request>>("patches.preview","Preview bounded grouped file-backed byte patches with exact current/source identities, mappings and original/replacement bytes. Original source blobs stay immutable; growth/layout/import/relocation changes require checked rewrites.",false),
            tool::<Arguments<lithosphere_engine::assembly::Request>>("patches.assemble","Native Rust x86-64/AArch64 scalar replacement assembly at an explicit memory PC, bounded source/labels/ranges and deliberate NOP padding. Returns encodings/source locations/current bytes and an unapplied byte-patch preview; unsupported forms reject.",false),
            tool::<Arguments<lithosphere_engine::relocation::Request>>("patches.relocate","Checked bounded x86-64/AArch64 instruction relocation to an explicit mapped destination. Returns old/new boundaries, direct control/data target proofs, continuation and unapplied patch preview. No silent scratch registers/runtime fixups or whole-program equivalence claim.",false),
            tool::<Arguments<lithosphere_engine::rewrite::Request>>("patches.rewrite_preview","Review checked append-only ELF64/PE32+ mapped payload growth without moving existing loaded addresses. Bounded header capacity and source/config checks; original imports/relocations/unwind preserved, new executable unwind gap requires explicit review. Unsupported containers/layouts reject.",false),
            tool::<Arguments<crate::project::patches::RewriteApply>>("patches.rewrite_apply","Apply the exact reviewed format append rewrite as one revisioned analyst patch transaction; invalidate affected analyses and preserve originals. Ordinary patches.undo restores the previous bytes and layout.",true),
            tool::<Arguments<crate::project::patches::ExportRequest>>("patches.export_preview","Review checked binary or versioned patch-bundle output with source/config/state/output identities, PE checksum recomputation and explicit relocation/unwind/signature constraints. Caches one bounded immutable output in this session for chunk reads; no file writes/signing.",false),
            tool::<Arguments<crate::project::patches::ExportOptions>>("patches.export_chunk","Read1..65536bytes of the exact session-cached export preview; reconstruct output in the client and verify its whole-file SHA. Replaced/restarted/stale previews require refresh. Project revisions and output bounds remain explicit.",false),
            tool::<Arguments<crate::project::patches::Bundle>>("patches.bundle_preview","Review a versioned bundle against this artifact's unchanged source/configuration. Validate payload/state identities, replay checked growth profiles and reject stale/wrong/version/unsupported layout changes. No original file writes.",false),
            tool::<Arguments<crate::project::patches::BundleApply>>("patches.bundle_apply","Apply exactly the reviewed portable bundle to its unchanged original artifact as one revisioned undoable transaction. Requires write permission, target preview SHA and current revision; preserves original blobs and invalidates affected analysis.",true),
            tool::<Arguments<crate::project::patches::Apply>>("patches.apply","Apply exactly the reviewed patch preview under revision/state checks, retain dedicated undo history and invalidate affected analysis. Requires write access; returns the actual durable revision.",true),
            tool::<Arguments<Empty>>("patches.status","Inspect immutable source/current byte view identities, active patch state and normalized file differences at this revision.",false),
            tool::<Arguments<PatchHistoryOptions>>("patches.history","Bounded newest-first patch history with source/target state identities; separate from analyst annotation history.",false),
            tool::<Arguments<UndoOptions>>("patches.undo","Undo an artifact-scoped patch transaction exactly with revision/state checks; preserve immutable originals and analyst facts. Later patch conflicts reject.",true),
            tool::<Arguments<crate::recognition::TransferRequest>>("recognition.transfer_preview","Preview selected function-entry name/comment/type analyst facts, target conflicts and exact comparison/source/target identities. Ambiguous automatic mappings reject; explicit pair review is supported. No mutation.",false),
            tool::<Arguments<crate::recognition::TransferApply>>("recognition.transfer_apply","Apply the exact reviewed annotation preview in one revision-checked transaction. Requires write permission, preview SHA and explicit conflict replacement; returns the durable revision for annotations.undo.",true),
            tool::<Arguments<BlockComparisonOptions>>("recognition.blocks","Byte-linked block correspondence for an explicitly selected comparison pair; CFG edges, ambiguity, coverage and original instruction addresses retained; never equivalence",false),
            tool::<Arguments<crate::recognition::SignatureRequest>>("recognition.index","Build a bounded persistent versioned inverted function-feature index in this project; requires write access, retains source/config/revision and explicit selector manifest",true),
            tool::<Arguments<SimilarityOptions>>("recognition.query","Retrieve paged scored functions with source/target identities, reasons and tied alternatives; incompatible/stale indexes require rebuild, similarity never proves equivalence",false),
            tool::<Arguments<crate::recognition::SignatureRequest>>("signatures.create","Generate versioned local library signatures from explicitly named functions and declared source permission; retain source images/mappings/bytes and collisions",false),
            tool::<Arguments<SignatureApplyOptions>>("signatures.apply","Apply local signatures as identification evidence; retain every exact/normalized collision and source/target identity, require review before naming",false),
            tool::<Arguments<FeatureOptions>>("recognition.features","Versioned reachable machine-IR/CFG features, strict constants/operand relationships and broad similarity features with original bytes. No semantic-equivalence proof; incompatible normalization requires rebuild",false),
            tool::<Arguments<DataParseOptions>>("data.parse","Bounded named primitive/array/nested byte layouts, dependent counts and per-field endian; paged fields link to exact original bytes",false),
            tool::<Arguments<DataRulesOptions>>("data.rules","Real YARA-X compilation and optional range scan in a killable worker; bounded byte-linked indicator evidence, explicit modules and language profile",false),
            tool::<Arguments<PageOptions>>("bookmarks.list","Paged revisioned analyst ranges and legacy points with exact artifact/address-space identity; stable numeric address order",false),
            tool::<Arguments<BookmarkSetOptions>>("bookmarks.set","Save a bounded readable analyst range, byte-linked evidence and label under a revision precondition; existing history/undo applies",true),
            tool::<Arguments<BookmarkRemoveOptions>>("bookmarks.remove","Remove only the selected artifact bookmark under a revision precondition; existing history/undo applies",true),
            tool::<Arguments<DataSearchOptions>>("data.search","Bounded typed text/regex/masked-byte/numeric/instruction search over exact ranges; paged byte-linked evidence and explicit incomplete match limits",false),
            tool::<Arguments<PageOptions>>("data.maps","Paged byte mappings with full-width ends and original-file/zero-fill extents",false),
            tool::<Arguments<DataLocationOptions>>("data.translate","Translate a file/mapped address and retain every alias, sparse gap or zero-fill distinction",false),
            tool::<Arguments<DataInspectOptions>>("data.inspect","Exact endian numeric and float interpretations linked to original byte spans; interpretations are not recovered type facts",false),
            tool::<Arguments<DataStatisticsOptions>>("data.statistics","Bounded histogram and address-linked entropy blocks, highest/lowest and zero-fill/fixup provenance; no malware/encryption verdict",false),
            tool::<Arguments<ReadOptions>>(
                "bytes.read",
                "Checked original-file or mapped bytes with file/zero-fill/fixup spans",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "annotations.list",
                "Paged durable analyst assertions",
                false,
            ),
            tool::<Arguments<PageOptions>>(
                "types.list",
                "Paged analyst type declarations; inference is separate",
                false,
            ),
            tool::<Arguments<PageOptions>>("annotations.history","Page committed change metadata for the selected artifact and exact project revision. Author is a supplied label, not verified identity. Diffs and byte evidence load separately.",false),
            tool::<Arguments<ChangeOptions>>("annotations.change","Page exact before/after analyst edits and retained byte evidence from a scoped transaction, with cross-artifact and prior-undo restrictions. Read-only review is separate from annotations.undo.",false),
            tool::<Arguments<ApplyOptions>>(
                "annotations.apply",
                "Commit a revision-checked byte-evidenced batch",
                true,
            ),
            tool::<Arguments<UndoOptions>>(
                "annotations.undo",
                "Undo a committed batch without overwriting later facts",
                true,
            ),
            tool::<Arguments<BundleOptions>>(
                "analysis.start",
                "Queue a durable cancellable native analysis job",
                true,
            ),
            tool::<Arguments<JobOptions>>("analysis.status", "Inspect durable job state", false),
            tool::<Arguments<JobOptions>>(
                "analysis.cancel",
                "Cancel queued/running work and block late cache commits",
                true,
            ),
            tool::<Arguments<AnalysisOptions>>(
                "analysis.result",
                "Inspect cached result and explicit validity",
                false,
            ),
            tool::<Arguments<PageOptions>>("analysis.catalog","Page saved investigations by exact artifact/current revision, literal label/kind filter and explicit stale reason. Metadata is separate from payload loading and actual reproduction.",false),
            tool::<Arguments<Empty>>(
                "jobs.recover",
                "Mark expired running leases interrupted",
                true,
            ),
        ]
    })
}
