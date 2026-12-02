use crate::{
    io, number,
    store::{self, Store},
    transport::Transport,
    *,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static SERIAL: AtomicU64 = AtomicU64::new(1);
#[derive(Clone)]
pub struct Configuration {
    pub adapter: PathBuf,
    pub store: Store,
    pub endpoint: Option<std::net::SocketAddr>,
    pub token_file: Option<PathBuf>,
}
struct Active {
    transport: Transport,
    record: Recording,
    sequence: u64,
    started: Instant,
}
pub struct Service {
    configuration: Option<Configuration>,
    store: Store,
    active: Option<Active>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
fn failure(message: impl ToString) -> Error {
    Error::new("instrumentation_identity", message)
}
pub fn file_hash(path: &Path, cancel: &dyn Cancellation) -> Result<String> {
    let mut file = File::open(path).map_err(io)?;
    if file.metadata().map_err(io)?.len() > 256 * 1024 * 1024 {
        return Err(io("file exceeds 256MiB hash limit"));
    }
    let mut hash = Sha256::new();
    let mut bytes = [0; 65536];
    let mut total = 0;
    loop {
        cancel.check()?;
        let n = file.read(&mut bytes).map_err(io)?;
        if n == 0 {
            break;
        }
        total += n;
        if total > 256 * 1024 * 1024 {
            return Err(io("file grew beyond hash limit"));
        }
        hash.update(&bytes[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
impl Service {
    pub fn new(store: Store) -> Self {
        Self {
            configuration: None,
            store,
            active: None,
        }
    }
    pub fn configured(configuration: Configuration) -> Self {
        Self {
            store: configuration.store.clone(),
            configuration: Some(configuration),
            active: None,
        }
    }
    pub fn enabled(&self) -> bool {
        self.configuration.is_some()
    }
    pub fn inspect(&self, identity: &Identity, request: ReadRequest) -> Result<Value> {
        self.store.inspect(
            identity,
            request,
            self.active.as_ref().map(|a| a.record.id.as_str()),
        )
    }
    fn probe(&self, deadline: Instant, cancel: &dyn Cancellation) -> Result<Value> {
        let config = self.configuration.as_ref().ok_or_else(|| {
            Error::new(
                "execution_denied",
                "instrumentation adapter was not granted",
            )
        })?;
        let digest = file_hash(&config.adapter, cancel)?;
        let mut transport = Transport::spawn(
            &config.adapter,
            true,
            config.endpoint,
            config.token_file.as_deref(),
        )?;
        let mut data = transport.receive(deadline, cancel)?;
        transport.finish(deadline, cancel)?;
        if data["protocol"] != 1
            || data["arbitrary_script"] != false
            || data["mode"]
                != if config.endpoint.is_some() {
                    "loopback_attach"
                } else {
                    "local_attach"
                }
        {
            return Err(Error::new(
                "instrumentation_backend",
                "unsupported helper protocol/profile",
            ));
        }
        data["adapter_sha256"] = json!(digest);
        data["endpoint"] = json!(config.endpoint.map(|e| e.to_string()));
        data["limits"] = json!({"hooks":16,"arguments":8,"frames":16,"queue":4096,"retained":4096,"recordings":16,"lifetime_seconds":600});
        data["observations_only"] = json!(true);
        Ok(data)
    }
    pub fn execute(
        &mut self,
        identity: Identity,
        image: Option<Image>,
        request: Request,
        max_ms: u64,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        if !self.enabled() {
            return Err(Error::new(
                "execution_denied",
                "instrumentation adapter was not granted",
            ));
        }
        if !(1..=10000).contains(&max_ms) {
            return Err(io("request deadline must be 1..10000ms"));
        }
        let deadline = Instant::now() + Duration::from_millis(max_ms);
        cancel.check()?;
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.record.identity != identity)
        {
            self.interrupt();
            return Err(failure("recording identity changed; recording interrupted"));
        }
        if self.active.as_ref().is_some_and(|a| {
            a.started.elapsed() > Duration::from_millis(a.record.options.max_duration_ms)
        }) {
            let id = self.active.as_ref().unwrap().record.id.clone();
            if self
                .command(&identity, &id, "close", deadline, cancel)
                .is_ok()
            {
                let mut record = self.store.load(&id)?;
                record.state = "expired".into();
                self.store.save(&record)?;
            } else {
                self.interrupt();
            }
            return Err(Error::new(
                "instrumentation_expired",
                "capture lease expired; inspect its retained recording",
            ));
        }
        if matches!(&request, Request::Probe) {
            return self.probe(deadline, cancel);
        }
        if matches!(&request, Request::Start { .. }) && self.active.is_some() {
            return Err(io("detach the current recording before starting another"));
        }
        if let Request::Drain { recording_id }
        | Request::Stop { recording_id }
        | Request::Detach { recording_id } = &request
        {
            if self
                .active
                .as_ref()
                .is_none_or(|a| a.record.id != *recording_id)
            {
                return Err(failure("recording id differs from active session"));
            }
        }
        let result = (|| match request {
            Request::Probe => self.probe(deadline, cancel),
            Request::Start { options } => self.start(
                identity,
                image.ok_or_else(|| failure("missing trusted image descriptor"))?,
                options,
                deadline,
                cancel,
            ),
            Request::Drain { recording_id } => {
                self.command(&identity, &recording_id, "drain", deadline, cancel)
            }
            Request::Stop { recording_id } => {
                self.command(&identity, &recording_id, "stop", deadline, cancel)
            }
            Request::Detach { recording_id } => {
                self.command(&identity, &recording_id, "close", deadline, cancel)
            }
        })();
        if result.is_err() && self.active.is_some() {
            self.interrupt();
        }
        result
    }
    fn start(
        &mut self,
        identity: Identity,
        image: Image,
        options: Options,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        if self.active.is_some() {
            return Err(io("detach the current recording before starting another"));
        }
        validate(&options, &image)?;
        let path = options.module_file.canonicalize().map_err(io)?;
        if file_hash(&path, cancel)? != identity.artifact_sha256 {
            return Err(failure("selected module SHA differs from static artifact"));
        }
        let backend = self.probe(deadline, cancel)?;
        let config = self.configuration.as_ref().unwrap();
        let mut transport = Transport::spawn(
            &config.adapter,
            false,
            config.endpoint,
            config.token_file.as_deref(),
        )?;
        let hooks:Vec<_>=options.hooks.iter().map(|h|Ok(json!({"id":h.id,
            "offset":format!("0x{:x}",number(&h.address)?.checked_sub(image.header).ok_or_else(||failure("hook before native header"))?),
            "arg_count":h.argument_count,"trace":h.trace}))).collect::<Result<_>>()?;
        transport.send(&json!({"pid":options.pid,"config":{"capacity":options.queue_capacity,"hooks":hooks,"sample_every":options.sample_every,"thread_ids":options.thread_ids,"max_duration_ms":options.max_duration_ms}}))?;
        let ready = transport.receive(deadline, cancel)?;
        if ready["ready"] != true
            || ready["pid"] != options.pid
            || ready["core_version"] != backend["core_version"]
        {
            return Err(failure(
                "unexpected runtime readiness/target/backend identity",
            ));
        }
        let raw = &ready["image"];
        let runtime_path = PathBuf::from(
            raw["path"]
                .as_str()
                .ok_or_else(|| failure("missing main module path"))?,
        )
        .canonicalize()
        .map_err(io)?;
        let expected_arch = match image.architecture.as_str() {
            "aarch64" => "arm64",
            "x86_64" => "x64",
            _ => return Err(failure("unsupported native ABI")),
        };
        if runtime_path != path
            || raw["arch"] != expected_arch
            || raw["header"] != image.header_hex
            || file_hash(&path, cancel)? != identity.artifact_sha256
        {
            return Err(failure(
                "main module path, architecture, original header or SHA mismatch",
            ));
        }
        let base = number(
            raw["base"]
                .as_str()
                .ok_or_else(|| failure("missing runtime base"))?,
        )?;
        let size = raw["size"]
            .as_u64()
            .filter(|s| *s > 0 && *s <= 1 << 40)
            .ok_or_else(|| failure("invalid main module size"))?;
        base.checked_add(size)
            .ok_or_else(|| failure("runtime module range overflow"))?;
        let installed = ready["hooks"]
            .as_array()
            .filter(|h| h.len() == options.hooks.len())
            .ok_or_else(|| failure("hook installation count differs"))?;
        for ((raw, hook), bytes) in installed.iter().zip(&options.hooks).zip(&image.hook_bytes) {
            let expected = base
                .checked_add(
                    number(&hook.address)?
                        .checked_sub(image.header)
                        .ok_or_else(|| failure("hook offset underflow"))?,
                )
                .ok_or_else(|| failure("hook range overflow"))?;
            if raw["id"] != hook.id
                || raw["address"] != format!("0x{expected:x}")
                || raw["bytes"] != *bytes
            {
                return Err(failure(
                    "hook address or pre-instrumentation bytes differ from static image",
                ));
            }
        }
        let module = Module {
            path,
            runtime_header: base,
            size,
            static_header: image.header,
            architecture: image.architecture,
            header_sha256: format!(
                "{:x}",
                Sha256::digest(
                    image
                        .header_hex
                        .as_bytes()
                        .chunks_exact(2)
                        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                        .collect::<Vec<_>>()
                )
            ),
            regions: image.regions,
        };
        let recording = Recording {
            schema_version: 1,
            id: format!(
                "{:x}-{:x}-{:x}",
                now(),
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ),
            identity: identity.clone(),
            backend,
            pid: options.pid,
            module,
            options,
            state: "recording".into(),
            started_ms: now(),
            finished_ms: None,
            counts: Counts::default(),
            retained_dropped: 0,
            loss_unknown: false,
            events: vec![],
        };
        self.store.save(&recording)?;
        let result = store::summary(&recording, &identity, Some(&recording.id));
        self.active = Some(Active {
            transport,
            record: recording,
            sequence: 0,
            started: Instant::now(),
        });
        Ok(
            json!({"recording":result,"module":self.active.as_ref().unwrap().record.module,"backend":self.active.as_ref().unwrap().record.backend}),
        )
    }
    fn command(
        &mut self,
        identity: &Identity,
        id: &str,
        command: &str,
        deadline: Instant,
        cancel: &dyn Cancellation,
    ) -> Result<Value> {
        let active = self
            .active
            .as_mut()
            .ok_or_else(|| io("no active instrumentation session"))?;
        if active.record.id != id {
            return Err(failure("recording id differs from active session"));
        }
        active.sequence += 1;
        active.transport.send(
            &json!({"op":if command=="close"{"stop"}else{command},"request_id":active.sequence}),
        )?;
        let mut reply = active.transport.receive(deadline, cancel)?;
        append(active, &reply)?;
        if command != "drain" {
            // Stop disables the hooks first. Its bounded queue can then be fully
            // drained (at most 64 batches) without racing new target calls.
            for _ in 0..64 {
                if active.record.counts.queued == 0 {
                    break;
                }
                active.sequence += 1;
                active
                    .transport
                    .send(&json!({"op":"drain","request_id":active.sequence}))?;
                reply = active.transport.receive(deadline, cancel)?;
                append(active, &reply)?;
            }
            if active.record.counts.queued != 0 {
                return Err(io("stopped queue did not drain within its bound"));
            }
            if command == "close" {
                active.sequence += 1;
                active
                    .transport
                    .send(&json!({"op":"close","request_id":active.sequence}))?;
                reply = active.transport.receive(deadline, cancel)?;
                append(active, &reply)?;
            }
            if command == "close" {
                active.transport.finish(deadline, cancel)?;
            }
            active.record.state = if command == "close" {
                "detached"
            } else {
                "stopped"
            }
            .into();
            active.record.finished_ms = Some(now());
        }
        self.store.save(&active.record)?;
        let result = json!({"recording":store::summary(&active.record,identity,Some(id)),"received":reply["events"].as_array().map_or(0,Vec::len)});
        if command == "close" {
            // The fixed helper unloads its script and detaches before exiting.
            drop(self.active.take());
        }
        Ok(result)
    }
    fn interrupt(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.record.state = "interrupted".into();
            active.record.finished_ms = Some(now());
            active.record.loss_unknown = true;
            let _ = self.store.save(&active.record);
        }
    }
    pub fn close(&mut self) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        let identity = active.record.identity.clone();
        let id = active.record.id.clone();
        if self
            .command(
                &identity,
                &id,
                "close",
                Instant::now() + Duration::from_millis(700),
                &|| false,
            )
            .is_err()
        {
            self.interrupt();
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.close();
    }
}

fn validate(options: &Options, image: &Image) -> Result<()> {
    if options.pid <= 1
        || !(1..=16).contains(&options.hooks.len())
        || !(1..=4096).contains(&options.queue_capacity)
        || !(1..=MAX_RETAINED).contains(&options.retained_limit)
        || !(1..=1_000_000).contains(&options.sample_every)
        || !(100..=600000).contains(&options.max_duration_ms)
        || !matches!(image.architecture.as_str(), "aarch64" | "x86_64")
        || options.thread_ids.len() > 64
        || options.thread_ids.contains(&0)
        || image.header_hex.len() != 8192
        || !image.header_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || image.regions.is_empty()
        || image.regions.len() > 4096
        || image.hook_bytes.len() != options.hooks.len()
    {
        return Err(io("invalid PID, hook/queue/retention/filter/image limits"));
    }
    let mut ids = HashSet::new();
    let mut addresses = HashSet::new();
    for hook in &options.hooks {
        let address = number(&hook.address)?;
        if hook.id.is_empty()
            || hook.id.len() > 64
            || !hook
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !ids.insert(&hook.id)
            || !addresses.insert(address)
            || hook.argument_count > 8
            || (image.architecture == "aarch64" && address % 4 != 0)
            || image
                .regions
                .iter()
                .filter(|r| {
                    r.permissions.contains('x')
                        && address
                            .checked_sub(r.start)
                            .is_some_and(|d| d.checked_add(16).is_some_and(|end| end <= r.size))
                })
                .count()
                != 1
        {
            return Err(io(
                "invalid, duplicate, misaligned or unmapped executable hook",
            ));
        }
    }
    Ok(())
}
fn append(active: &mut Active, reply: &Value) -> Result<()> {
    if reply["request_id"] != active.sequence {
        return Err(io("helper reply correlation mismatch"));
    }
    let counts: Counts = serde_json::from_value(reply["counts"].clone()).map_err(io)?;
    if counts.seen < active.record.counts.seen
        || counts.filtered < active.record.counts.filtered
        || counts.dropped < active.record.counts.dropped
        || counts.queued > active.record.options.queue_capacity as u64
        || counts.in_flight > 256
        || counts.filtered > counts.seen
        || counts.dropped > counts.seen
    {
        return Err(io("invalid/nonmonotonic instrumentation counters"));
    }
    let events = reply["events"]
        .as_array()
        .filter(|e| e.len() <= 64)
        .ok_or_else(|| io("invalid event batch"))?;
    for raw in events {
        let sequence = raw["sequence"]
            .as_u64()
            .filter(|s| *s > 0 && *s <= counts.seen)
            .ok_or_else(|| io("invalid call sequence"))?;
        let hook = raw["hook"].as_str().ok_or_else(|| io("missing hook id"))?;
        let config = active
            .record
            .options
            .hooks
            .iter()
            .find(|h| h.id == hook)
            .ok_or_else(|| io("unexpected hook id"))?;
        let arguments: Vec<String> =
            serde_json::from_value(raw["arguments"].clone()).map_err(io)?;
        if arguments.len() != config.argument_count as usize {
            return Err(io("argument count differs"));
        }
        for arg in &arguments {
            number(arg)?;
        }
        let result = raw["return_value"]
            .as_str()
            .ok_or_else(|| io("missing return word"))?;
        number(result)?;
        let location = active.record.module.frame(
            raw["address"]
                .as_str()
                .ok_or_else(|| io("missing hook address"))?,
        )?;
        if location.static_address.as_deref()
            != Some(format!("0x{:x}", number(&config.address)?).as_str())
        {
            return Err(failure("event does not map to configured static hook"));
        }
        let caller = active
            .record
            .module
            .frame(raw["caller"].as_str().ok_or_else(|| io("missing caller"))?)?;
        let trace = raw["trace"]
            .as_array()
            .filter(|f| f.len() <= 16)
            .ok_or_else(|| io("trace frame limit"))?
            .iter()
            .map(|f| {
                active
                    .record
                    .module
                    .frame(f.as_str().ok_or_else(|| io("invalid trace address"))?)
            })
            .collect::<Result<Vec<_>>>()?;
        let thread_id = raw["thread_id"]
            .as_u64()
            .and_then(|x| u32::try_from(x).ok())
            .filter(|x| *x > 0)
            .ok_or_else(|| io("invalid thread id"))?;
        let trace_error = raw
            .get("trace_error")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if trace_error.as_ref().is_some_and(|s| s.len() > 128)
            || active.record.events.iter().any(|e| e.sequence == sequence)
        {
            return Err(io("invalid trace error or duplicate sequence"));
        }
        if active.record.events.len() < active.record.options.retained_limit {
            active.record.events.push(Event {
                sequence,
                timestamp_ms: raw["timestamp_ms"]
                    .as_u64()
                    .ok_or_else(|| io("missing timestamp"))?,
                hook: hook.into(),
                thread_id,
                location,
                caller,
                arguments,
                return_value: result.into(),
                trace,
                trace_error,
            });
        } else {
            active.record.retained_dropped = active.record.retained_dropped.saturating_add(1);
        }
    }
    active.record.counts = counts;
    Ok(())
}
