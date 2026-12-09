//! The build driver: one Dockerfile and context in, one image out.
//!
//! It parses and plans (`convert`), checks the plan against what the native
//! builder covers, and only then does any work: each stage's base, then each
//! step, answered from the step cache where its key is known, run through
//! the plug-in points where not. What it does not cover it says before
//! starting, as [`Outcome::Unsupported`], and the caller hands the whole
//! build to BuildKit.
//!
//! Stages are built in dependency order, one after the other; a stage is
//! built once however many others use it.

mod check;
mod files;
pub use files::http_time;
mod layer;
#[cfg(feature = "engine")]
mod ledger;
mod progress;

pub use check::check;
#[cfg(feature = "engine")]
pub use ledger::{Ledger, Live};
pub use progress::{Event, Plain, source_snippet, warnings_summary};

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::cache::{CacheEntry, CacheKey, Claim, Lookup, RunStep, StageBase, StepCache, StepInput, stage_key, step_key};
use crate::convert::{self, plan};
use crate::copy;
use crate::ports::{
    self, Digest, Error, ImageRecord, ImageSource, LayerBlob, LayerId, LayerStore, ResolvedImage, RootView, StepRequest,
    StepRunner, Stream,
};

/// What a build asks for besides the Dockerfile and the context.
#[derive(Clone, Default)]
pub struct Options {
    /// `--target`; empty for the last stage.
    pub target: String,
    pub build_args: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
    /// Names for the image (`app:latest`).
    pub tags: Vec<String>,
    /// Run every step, take nothing from the cache.
    pub no_cache: bool,
    /// `--no-cache-filter`: the stages, by name in any case, whose steps
    /// run again; the other stages' steps are taken from the cache.
    pub no_cache_filter: Vec<String>,
    /// `--platform` as given; the native builder builds for one platform
    /// the runner runs (the host's, or one of `StepRunner::platforms`).
    pub platform: Option<String>,
    /// The platform steps run on.
    pub host: ports::Platform,
    /// The Dockerfile's name, for the first progress line and to find
    /// `<name>.dockerignore`.
    pub dockerfile_name: String,
    /// The build's private work folder: where COPY places files before
    /// they become a layer, downloads are spooled and stage views keep
    /// their file bodies. Empty: a new private folder in the system's temp
    /// folder, made for the build alone and removed after it.
    pub work: PathBuf,
    /// The RUN mounts the step runner takes (`tmpfs`, `cache`, `bind` for
    /// a stage or image, `bind-context`); a RUN with any other mount goes
    /// to BuildKit.
    pub mount_kinds: std::collections::BTreeSet<String>,
    /// Entitlements granted to this build (`--allow`, checked by the engine
    /// against what it allows): `security.insecure` lets a
    /// `RUN --security=insecure` run natively; without it such a RUN goes to
    /// BuildKit, which refuses it as BuildKit does. `network.host` lets a
    /// `RUN --network=host` run (`check::entitlement_missing`).
    pub entitlements: std::collections::BTreeSet<String>,
    /// `--secret` values by id, for secret mounts. Never in a key or a log.
    pub secrets: BTreeMap<String, Vec<u8>>,
    /// `--ssh` ids the client forwards an agent for (`default` for none
    /// named). None: the client forwards none at all.
    pub ssh_ids: Option<Vec<String>>,
    /// Who asked for the build: the context is read with their rights
    /// (`context::Root`). None reads with the engine's own.
    pub caller: Option<crate::context::Caller>,
    /// The main context is a folder the engine made itself (a URL
    /// context's download, in the engine's own build folder): it alone is
    /// read with the engine's rights and may lie in `refused`; named
    /// contexts and everything else are still read as `caller` and never
    /// from `refused`.
    pub context_is_engines: bool,
    /// Folders never read as a context (the engine's own state).
    pub refused: Vec<PathBuf>,
    /// The main context is an archive a URL context downloaded, unpacked
    /// into this tree (`copy::unpack_context`): it is read through the
    /// copy rules, never by a host path, and the `context` path given to
    /// [`build`] is its handle. No `.dockerignore` applies to it, as
    /// BuildKit applies none to a remote context.
    pub context_tree: Option<crate::copy::Tree>,
    /// What `SOURCE_DATE_EPOCH=context` resolves to: a URL context's
    /// `Last-Modified`, else the newest file time of its archive. None for
    /// a local folder (no epoch, as BuildKit).
    pub context_epoch: Option<i64>,
    /// Before the image is recorded, read each layer this build made back
    /// from the store and check its tar hashes to its diff_id (verify mode,
    /// `KIRI_BUILD_VERIFY=1` in the engine; on when the builder test data is
    /// run).
    pub verify_layers: bool,
    /// `--output type=docker,rewrite-timestamp=true`: the layers this build
    /// made get no time later than the epoch, as BuildKit's exporter
    /// rewrites them.
    pub rewrite_timestamp: bool,
    /// The exporter's own `source-date-epoch=`: replaces the build's epoch
    /// for the rewrite; empty for none.
    pub exporter_epoch: Option<String>,
    /// `--build-context name=...`: an image or a folder by name.
    pub named_contexts: BTreeMap<String, NamedContext>,
    /// The base image source also fetches URLs (`ImageSource::fetch_url`),
    /// so `ADD <url>` builds natively; without it the build goes to BuildKit.
    pub fetch_urls: bool,
    /// What a URL context's download and its archive may cost.
    pub fetch_limits: crate::fetch::Limits,
    /// Set to end the build: it fails with BuildKit's `context canceled`
    /// at the next step, a running step gets it to end its process
    /// ([`ports::StepRequest::cancel`]), and a step another build is
    /// running is no longer waited for.
    pub cancel: ports::Cancel,
    /// `--network`: the network of every RUN that does not name its own.
    /// `Host` carries the network.host entitlement with it, as buildx
    /// grants it for `--network host`.
    pub network: ports::Network,
    /// `--shm-size` in bytes: every RUN gets a tmpfs of that size on
    /// /dev/shm, as BuildKit's frontend adds it; 0 for the runtime's own.
    pub shm_size: i64,
    /// `--ulimit`: every RUN's resource limits.
    pub ulimits: Vec<ports::Ulimit>,
    /// A `RUN --mount=type=bind` of the context gets a copy of it, read as
    /// the caller, never the folder itself. The engine sets it where the
    /// folder could gain, after the caller check, a hard link to a file the
    /// caller may not read (Linux with `fs.protected_hardlinks` off): the
    /// step runs as root and would read it through a live bind.
    pub copy_context_binds: bool,
    /// Where the Dockerfile is read and planned first, in a child process
    /// under the kernel's limits ([`crate::isolate`]); the plan the build
    /// uses is then made here with the answers the child got. None plans
    /// here only (tests, and tools that take a plan's risk themselves).
    pub planner: Option<Arc<crate::isolate::Planner>>,
    /// Prefix step names with the target platform (set during multi-platform builds).
    pub multi_platform: bool,
    /// Allow stages targeting a foreign platform when they have no `RUN` steps.
    pub allow_foreign_no_run: bool,
    /// Keep layer diff_ids and step cache traces even when `no_cache` is true
    /// (used when `--no-cache` is combined with `--cache-to`).
    pub export_cache: bool,
}

/// Secrets show their ids only, and URLs no password: options end up in
/// logs and test failures.
impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every field named: a new one cannot be printed by accident.
        let Options { target, build_args, labels, tags, no_cache, no_cache_filter, platform, host, dockerfile_name, work, mount_kinds, entitlements, secrets, ssh_ids, caller, context_is_engines, refused, context_tree, context_epoch, verify_layers, rewrite_timestamp, exporter_epoch, named_contexts, fetch_urls, fetch_limits, cancel, network, shm_size, ulimits, copy_context_binds, planner, multi_platform, allow_foreign_no_run, export_cache } = self;
        f.debug_struct("Options")
            .field("target", target)
            .field("build_args", build_args)
            .field("labels", labels)
            .field("tags", tags)
            .field("no_cache", no_cache)
            .field("no_cache_filter", no_cache_filter)
            .field("platform", platform)
            .field("host", host)
            .field("dockerfile_name", dockerfile_name)
            .field("work", work)
            .field("mount_kinds", mount_kinds)
            .field("entitlements", entitlements)
            .field("secrets", &secrets.keys().map(|k| (k, "<redacted>")).collect::<BTreeMap<_, _>>())
            .field("ssh_ids", ssh_ids)
            .field("caller", caller)
            .field("context_is_engines", context_is_engines)
            .field("refused", refused)
            .field("context_tree", context_tree)
            .field("context_epoch", context_epoch)
            .field("verify_layers", verify_layers)
            .field("rewrite_timestamp", rewrite_timestamp)
            .field("exporter_epoch", exporter_epoch)
            .field("named_contexts", named_contexts)
            .field("fetch_urls", fetch_urls)
            .field("fetch_limits", fetch_limits)
            .field("cancel", cancel)
            .field("network", network)
            .field("shm_size", shm_size)
            .field("ulimits", ulimits)
            .field("copy_context_binds", copy_context_binds)
            .field("planner", planner)
            .field("multi_platform", multi_platform)
            .field("allow_foreign_no_run", allow_foreign_no_run)
            .field("export_cache", export_cache)
            .finish()
    }
}

impl Options {
    /// Who the main context is read as: the engine for a folder it made
    /// ([`Options::context_is_engines`]), else the build's caller.
    pub fn context_caller(&self) -> Option<crate::context::Caller> {
        if self.context_is_engines { None } else { self.caller.clone() }
    }

    /// What the main context may not be: none of `refused` for a folder
    /// the engine made in its own state (a URL context's download), else
    /// `refused`.
    pub fn context_refused(&self) -> &[PathBuf] {
        if self.context_is_engines { &[] } else { &self.refused }
    }

    /// Options for an engine whose step runner takes every RUN mount the
    /// driver plans (tmpfs, cache, binds of stages and of the context,
    /// secrets), building for `host`. Engines start from this so their
    /// entry points never differ in what they build natively.
    pub fn for_engine(host: ports::Platform) -> Options {
        Options {
            host,
            dockerfile_name: "Dockerfile".into(),
            mount_kinds: ["tmpfs", "cache", "bind", "bind-context", "secret", "ssh"].map(String::from).into(),
            fetch_urls: true,
            ..Options::default()
        }
    }
}

/// A RUN's ssh mount id as BuildKit takes it: none named is `default`.
fn ssh_id(id: &str) -> String {
    if id.is_empty() { "default".into() } else { id.to_owned() }
}

/// A named context (`--build-context`).
#[derive(Clone, PartialEq, Eq)]
pub enum NamedContext {
    /// `docker-image://<ref>`; `scratch` for an empty root.
    Image(String),
    /// A folder, read in place as the main context is (its own
    /// `.dockerignore`).
    Local(PathBuf),
    /// An `http://` or `https://` URL that is not Git: the download, as one
    /// file named `context` (dockerui's `llb.HTTP(url, Filename("context"))`).
    Url(String),
}

impl std::fmt::Debug for NamedContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NamedContext::Image(r) => f.debug_tuple("Image").field(r).finish(),
            NamedContext::Local(p) => f.debug_tuple("Local").field(p).finish(),
            NamedContext::Url(u) => f.debug_tuple("Url").field(&files::redact(u)).finish(),
        }
    }
}

/// The three plug-in points and the step cache a build uses.
#[derive(Clone, Copy)]
pub struct Ports<'a> {
    pub runner: &'a dyn StepRunner,
    pub store: &'a dyn LayerStore,
    pub images: &'a dyn ImageSource,
    pub cache: &'a StepCache,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

/// How a build ended, when it did not fail.
#[derive(Debug)]
pub enum Outcome {
    Built(Built),
    /// The native builder does not cover this build; the reason names the
    /// feature (`RUN --mount=type=ssh`). Nothing was built.
    Unsupported(String),
}

/// One built stage that is not part of the exported image's `FROM` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltStage {
    /// The stage's `AS` name, or `stage-N` when unnamed.
    pub name: String,
    /// Uncompressed layer diff_ids of the stage, bottom first.
    pub layer_diff_ids: Vec<Digest>,
}

#[derive(Debug, Clone)]
pub struct Built {
    /// The image id: the config's digest.
    pub id: Digest,
    pub steps: Vec<StepReport>,
    /// Step cache entries touched or produced during this build.
    pub cache_traces: Vec<crate::cache::ExportedTrace>,
    /// Uncompressed layer diff_ids of the exported image, bottom first.
    pub layer_diff_ids: Vec<Digest>,
    /// All unique layer diff_ids across every built stage.
    pub all_layer_diff_ids: Vec<Digest>,
    /// Built Dockerfile stages outside the exported image's `FROM` chain, in Dockerfile order.
    pub unexported_stages: Vec<BuiltStage>,
}

/// One step with a progress line: taken from the cache or run, and how long.
#[derive(Debug, Clone, PartialEq)]
pub struct StepReport {
    pub name: String,
    pub cached: bool,
    pub seconds: f64,
}

/// A build that failed, with the text people read (ERR-*) and where in
/// the Dockerfile it happened: one list of line ranges per place, for the
/// snippet clients print under the error ([`source_snippet`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String, pub Vec<Vec<crate::dockerfile::Range>>);

impl BuildError {
    pub fn msg(m: impl Into<String>) -> BuildError {
        BuildError(m.into(), Vec::new())
    }
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

impl From<Error> for BuildError {
    fn from(e: Error) -> Self {
        BuildError::msg(e.to_string())
    }
}

/// `rel` with every symlink on the way resolved inside `root`, as the
/// copy rules resolve a source path (a link that leads out is taken as
/// inside the root, never followed out); None past 40 links.
pub fn resolve_in_context(root: &crate::context::Root, rel: &str) -> Option<String> {
    files::resolve_in(root, rel)
}

/// Builds the image `dockerfile` describes from the folder `context`.
pub fn build(dockerfile: &[u8], context: &Path, opts: &Options, ports: Ports<'_>, on_event: &mut dyn FnMut(Event<'_>)) -> Result<Outcome, BuildError> {
    if !opts.work.as_os_str().is_empty() {
        std::fs::create_dir_all(&opts.work).map_err(|e| BuildError::msg(format!("the build's work folder: {e}")))?;
        return build_in(dockerfile, context, opts, ports, on_event);
    }
    let work = crate::private::dir(&std::env::temp_dir(), "kiri-forge-work").map_err(|e| BuildError::msg(format!("the build's work folder: {e}")))?;
    let _gone = RemoveOnDrop(work.clone());
    let opts = Options { work, ..opts.clone() };
    build_in(dockerfile, context, &opts, ports, on_event)
}

/// A folder removed with everything in it when this goes.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_in(dockerfile: &[u8], context: &Path, opts: &Options, ports: Ports<'_>, on_event: &mut dyn FnMut(Event<'_>)) -> Result<Outcome, BuildError> {
    let began = Instant::now();
    let seed = Seed { ports, opts, context, context_view: None, epoch: None, pruned: Default::default(), vertex: Default::default(), stages: HashMap::new(), resolved: Default::default(), announced: Default::default(), from_cached: Default::default(), exported_stages: Default::default(), traces: Default::default(), cancel: opts.cancel.clone() };
    let mut d = seed.driver(on_event);
    // BuildKit's limit on the Dockerfile, the gRPC message size it would
    // be read in (dockerui readfile.go).
    if dockerfile.len() > MAX_DOCKERFILE {
        let v = d.start(&format!("[internal] load build definition from {}", opts.dockerfile_name));
        let e = BuildError::msg(format!("failed to read dockerfile: {} exceeds maximum allowed size of {MAX_DOCKERFILE} bytes", opts.dockerfile_name));
        (d.on_event)(Event::Error { vertex: v, message: &e.0 });
        return Err(e);
    }
    // Nothing is reported before the check has passed: a build that goes
    // to BuildKit shows BuildKit's progress only.
    // The host's platform, then the others the runner runs as they are.
    let runs: Vec<ports::Platform> = std::iter::once(opts.host.clone()).chain(d.ports.runner.platforms()).collect();
    if let Some(reason) = check::before_plan(dockerfile, opts, &runs) {
        return Ok(Outcome::Unsupported(reason));
    }
    let copts = convert::Options {
        build_args: opts.build_args.clone(),
        target: opts.target.clone(),
        labels: opts.labels.clone(),
        // Given, it is the target as BuildKit takes it (no platform guessed
        // from the base image); BUILDPLATFORM stays the host's either way.
        platform: opts.platform.as_deref().filter(|p| !p.is_empty()).and_then(|p| check::target_platform(p, &runs, opts.allow_foreign_no_run)),
        // Normalized, as BuildKit's worker lists its own: an arm64 host is
        // `linux/arm64` (its v8 dropped), never `linux/arm64/v8`.
        build_platform: convert::platform::normalize(&convert::platform::Platform::new(&opts.host.os, &opts.host.architecture, &opts.host.variant)),
        multi_platform: opts.multi_platform,
        dockerignore: if opts.context_tree.is_some() { Vec::new() } else { files::dockerignore_patterns(context, &opts.dockerfile_name, opts.context_caller(), opts.context_refused()) },
        named_contexts: opts
            .named_contexts
            .iter()
            .map(|(k, v)| (k.clone(), match v {
                NamedContext::Image(r) => format!("docker-image://{r}"),
                NamedContext::Local(_) => format!("local:{k}"),
                NamedContext::Url(u) => u.clone(),
            }))
            .collect(),
        network: match opts.network {
            ports::Network::Default => plan::Network::Default,
            ports::Network::None => plan::Network::None,
            ports::Network::Host => plan::Network::Host,
        },
        shm_size: opts.shm_size,
        ulimits: opts.ulimits.clone(),
        context_epoch: opts.context_epoch,
        work: d.work(),
        fetch_limits: opts.fetch_limits,
        cancel: opts.cancel.clone(),
    };
    let resolved = Arc::clone(&d.resolved);
    // Planned first in a child: a Dockerfile that would crash or exhaust
    // the planner fails here, alone. The plan used is made here with the
    // same image answers, which the child has shown ends within limits.
    let answers = match &opts.planner {
        Some(p) => match p.check(dockerfile, &copts, ports.images) {
            Ok(a) => Some(a),
            Err(m) => {
                let v = d.start(&format!("[internal] load build definition from {}", opts.dockerfile_name));
                let e = BuildError::msg(m);
                (d.on_event)(Event::Error { vertex: v, message: &e.0 });
                return Err(e);
            }
        },
        None => None,
    };
    let replay = answers.as_ref().map(|a| crate::isolate::Replay { answers: a, inner: ports.images });
    let source: &dyn ImageSource = match &replay {
        Some(r) => r,
        None => ports.images,
    };
    let remember = Remember { inner: source, seen: &resolved };
    let planned = convert::convert(dockerfile, &copts, &remember);
    for w in &planned.lint {
        let line = w.location.first().map_or(0, |r| r.start.line);
        let text = if line > 0 { format!("{}: {} (line {line})", w.rule, w.message) } else { format!("{}: {}", w.rule, w.message) };
        (d.on_event)(Event::Warning { text: &text });
    }
    let plan = match planned.result {
        Ok(p) => p,
        Err(e) => {
            let v = d.start(&format!("[internal] load build definition from {}", opts.dockerfile_name));
            let e = BuildError(e.to_string(), e.locations.clone());
            (d.on_event)(Event::Error { vertex: v, message: &e.0 });
            return Err(e);
        }
    };
    if let Some(reason) = check::check(&plan, opts, &runs) {
        return Ok(Outcome::Unsupported(reason));
    }
    d.epoch = plan.source_date_epoch;
    let v = d.start(&format!("[internal] load build definition from {}", opts.dockerfile_name));
    (d.on_event)(Event::Status { vertex: v, text: &format!("transferring dockerfile: {}B", dockerfile.len()) });
    // LLB refuses a RUN with no arguments when the build is marshalled,
    // before anything runs.
    if plan.stages.iter().flat_map(|s| &s.steps).any(|st| matches!(&st.op, Some(plan::Op::Run(r)) if r.args.is_empty())) {
        let e = BuildError::msg("failed to marshal LLB definition: arguments are required");
        (d.on_event)(Event::Error { vertex: v, message: &e.0 });
        return Err(e);
    }
    d.done(v, began);
    for r in &plan.resolved {
        let v = d.start(&format!("[internal] load metadata for {r}"));
        d.done(v, began);
    }
    for name in &plan.context_lookups {
        let v = d.start(name);
        d.done(v, began);
    }
    let v = d.start("[internal] load .dockerignore");
    // BuildKit reads it whether or not a step copies (dockerui readfile.go).
    let local = opts.context_tree.is_none();
    if let Some(e) = files::dockerignore_too_big(context, &opts.dockerfile_name, opts.context_caller(), opts.context_refused()).filter(|_| local) {
        (d.on_event)(Event::Error { vertex: v, message: &e });
        return Err(BuildError::msg(e));
    }
    let patterns = if local { files::dockerignore_patterns(context, &opts.dockerfile_name, opts.context_caller(), opts.context_refused()) } else { Vec::new() };
    let ignore_len = patterns.iter().map(|p| p.len() + 1).sum::<usize>().max(2);
    (d.on_event)(Event::Status { vertex: v, text: &format!("transferring context: {ignore_len}B") });
    d.done(v, Instant::now());
    // The solver checks entitlements as it loads the definition, before
    // any step runs (BuildKit's entitlements.Values.Check).
    if let Some(e) = check::entitlement_missing(&plan, opts) {
        return Err(BuildError::msg(format!("failed to load LLB: {e}")));
    }
    d.announce(&plan);
    let mut exported = std::collections::HashSet::new();
    let mut cur = plan.target;
    while exported.insert(cur) {
        match plan.stages.get(cur).map(|s| &s.base) {
            Some(plan::Base::Stage(parent)) => cur = *parent,
            _ => break,
        }
    }
    d.exported_stages = Arc::new(exported);
    let built = match d.build_stages(&plan, plan.target) {
        Ok(s) => s,
        Err(Stop::Failed(e)) => return Err(e),
        Err(Stop::Unsupported(r)) => return Ok(Outcome::Unsupported(r)),
    };
    let (id, layer_diff_ids) = d.export(&plan, &built)?;
    let mut all_layer_diff_ids = layer_diff_ids.clone();
    let mut unexported_stages = Vec::new();
    for (idx, stage) in plan.stages.iter().enumerate() {
        let Some(st) = d.stages.get(&idx) else {
            continue;
        };
        let mut stage_diff_ids = Vec::with_capacity(st.layers.len());
        for l in &st.layers {
            if d.ports.store.is_ephemeral_layer(l) {
                continue;
            }
            if let Ok(diff_id) = d.ports.store.diff_id(l) {
                if !all_layer_diff_ids.contains(&diff_id) {
                    all_layer_diff_ids.push(diff_id.clone());
                }
                stage_diff_ids.push(diff_id);
            }
        }
        if stage.index.is_some() && !d.exported_stages.contains(&idx) {
            unexported_stages.push(BuiltStage { name: stage.name.clone(), layer_diff_ids: stage_diff_ids });
        }
    }
    let cache_traces = d.traces.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(Outcome::Built(Built { id, steps: d.reports, cache_traces, layer_diff_ids, all_layer_diff_ids, unexported_stages }))
}

/// BuildKit's limit on a Dockerfile (dockerui readfile.go): a caller
/// reads no more than one byte past it.
pub const MAX_DOCKERFILE: usize = 16 << 20;

/// The most stages of one build that are built at the same time (each on
/// a worker thread): the CPU count, capped at this.
pub const MAX_STAGES_AT_ONCE: usize = 8;

/// How many stages of one build are built at the same time.
fn stages_at_once() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, MAX_STAGES_AT_ONCE)
}

/// The stack of a stage worker thread, as large as the thread a build
/// starts on is given by the engine.
const WORKER_STACK: usize = 64 << 20;

/// One runnable slice of a stage in [`Schedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Task {
    Full(usize),
    /// Independent steps `0..end` before the first step that reads another stage.
    Prefix { stage: usize, end: usize },
    /// Remaining steps `start..` once both [`Task::Prefix`] and stage deps finish.
    Suffix { stage: usize, start: usize },
}

impl Task {
    fn stage(self) -> usize {
        match self {
            Task::Full(i) | Task::Prefix { stage: i, .. } | Task::Suffix { stage: i, .. } => i,
        }
    }
}

/// A stage slice sent to a worker: what it needs, built.
struct Job {
    task: Task,
    partial: Option<StageResult>,
    deps: Vec<(usize, StageResult)>,
    context_view: Option<Arc<files::ContextView>>,
}

/// What a worker sends back: progress as it happens, then the stage slice.
enum Msg {
    Event(progress::OwnedEvent),
    Done { worker: usize, task: Task, result: Result<StageResult, Stop>, reports: Vec<StepReport>, at: Instant },
}

/// A worker as the scheduler sees it.
struct Worker {
    jobs: std::sync::mpsc::Sender<Job>,
    busy: bool,
    /// The stage it built last.
    last: Option<usize>,
}

/// The stages a stage needs built before it: its base and what it reads.
fn stage_needs(stage: &plan::Stage) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    for d in check::dependencies(stage).into_iter().chain(match stage.base {
        plan::Base::Stage(j) => Some(j),
        _ => None,
    }) {
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

fn source_stage(mut s: &plan::Source) -> Option<usize> {
    while let plan::Source::Prepared { base, .. } = s {
        s = base;
    }
    match s {
        plan::Source::Stage(i) => Some(*i),
        _ => None,
    }
}

/// If `stage` has an independent base and at least one real operation before its
/// first step that reads an unbuilt stage, returns that split step index so the
/// prefix (`FROM` + `RUN apk add ...` + `COPY ...`) runs concurrently with
/// upstream builder stages, matching BuildKit's LLB vertex parallelism.
fn prefix_split_for(stage: &plan::Stage, built: &HashMap<usize, StageResult>) -> Option<usize> {
    if matches!(stage.base, plan::Base::Stage(j) if !built.contains_key(&j)) {
        return None;
    }
    let split = stage.steps.iter().position(|step| match &step.op {
        Some(plan::Op::Copy(c)) => c.actions.iter().filter_map(|a| source_stage(&a.from)).any(|d| !built.contains_key(&d)),
        Some(plan::Op::Run(r)) => r.mounts.iter().filter_map(|m| source_stage(&m.from)).any(|d| !built.contains_key(&d)),
        _ => false,
    })?;
    (split > 0 && stage.steps[..split].iter().any(|s| matches!(s.op, Some(plan::Op::Run(_))))).then_some(split)
}

/// The work list of one build: the stages the target needs that are not
/// built yet, in the order a depth-first build would take them (what a
/// stage reads, then its base, then the stage), each with the number of
/// its needs not built yet.
struct Schedule {
    /// Position in the depth-first order, by stage.
    rank: HashMap<usize, usize>,
    waiting: HashMap<usize, usize>,
    users: HashMap<usize, Vec<usize>>,
    splits: HashMap<usize, usize>,
    /// Ready to build, ordered by `(rank, is_prefix, task)`.
    ready: std::collections::BTreeSet<(usize, bool, Task)>,
}

impl Schedule {
    /// The work list for `target`; a cycle in the stage graph (which the
    /// converter refuses) is an error here too, never a loop.
    fn new(plan: &plan::Plan, target: usize, built: &HashMap<usize, StageResult>) -> Result<Schedule, Stop> {
        let n = plan.stages.len();
        if target >= n {
            return Err(Stop::Failed(BuildError::msg(format!("internal error: no stage {target}"))));
        }
        // 0: not seen, 1: on the path, 2: done
        let mut mark = vec![0u8; n];
        let mut order = Vec::new();
        let mut frames: Vec<(usize, Vec<usize>, usize)> = vec![(target, stage_needs(&plan.stages[target]), 0)];
        mark[target] = 1;
        while let Some((s, needs, k)) = frames.last_mut() {
            let Some(&d) = needs.get(*k) else {
                let s = *s;
                mark[s] = 2;
                order.push(s);
                frames.pop();
                continue;
            };
            *k += 1;
            if d >= n {
                return Err(Stop::Failed(BuildError::msg(format!("internal error: no stage {d}"))));
            }
            if built.contains_key(&d) || mark[d] == 2 {
                continue;
            }
            if mark[d] == 1 {
                let name = &plan.stages[d].name;
                return Err(Stop::Failed(BuildError::msg(format!("circular dependency detected on stage: {name}"))));
            }
            mark[d] = 1;
            frames.push((d, stage_needs(&plan.stages[d]), 0));
        }
        let mut w = Schedule { rank: HashMap::new(), waiting: HashMap::new(), users: HashMap::new(), splits: HashMap::new(), ready: Default::default() };
        for (r, &s) in order.iter().enumerate() {
            w.rank.insert(s, r);
        }
        for &s in &order {
            let needs: Vec<usize> = stage_needs(&plan.stages[s]).into_iter().filter(|d| !built.contains_key(d)).collect();
            for &d in &needs {
                w.users.entry(d).or_default().push(s);
            }
            if needs.is_empty() {
                w.ready.insert((w.rank[&s], false, Task::Full(s)));
                w.waiting.insert(s, 0);
            } else if let Some(split) = prefix_split_for(&plan.stages[s], built) {
                w.splits.insert(s, split);
                w.ready.insert((w.rank[&s], true, Task::Prefix { stage: s, end: split }));
                w.waiting.insert(s, needs.len() + 1);
            } else {
                w.waiting.insert(s, needs.len());
            }
        }
        Ok(w)
    }

    /// The next stage slice to build: the first ready in depth-first order.
    fn take(&mut self) -> Option<Task> {
        let first = *self.ready.iter().next()?;
        self.ready.remove(&first);
        Some(first.2)
    }

    fn decrement(&mut self, u: usize) {
        if let Some(n) = self.waiting.get_mut(&u) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                let task = match self.splits.get(&u) {
                    Some(&split) => Task::Suffix { stage: u, start: split },
                    None => Task::Full(u),
                };
                self.ready.insert((self.rank[&u], false, task));
            }
        }
    }

    fn prefix_done(&mut self, s: usize) {
        self.decrement(s);
    }

    fn done(&mut self, s: usize) {
        for u in self.users.remove(&s).unwrap_or_default() {
            self.decrement(u);
        }
    }
}

/// What a cancelled build and its running vertexes end with (Go's
/// `context.Canceled`, as BuildKit reports it).
const CANCELED: &str = "context canceled";

fn canceled() -> Stop {
    Stop::Failed(BuildError::msg(CANCELED))
}

/// Why a build stopped early.
enum Stop {
    Failed(BuildError),
    /// Found only once the work had started (a WORKDIR through a symlink):
    /// the build still goes to BuildKit, whole.
    Unsupported(String),
}

impl From<BuildError> for Stop {
    fn from(e: BuildError) -> Self {
        Stop::Failed(e)
    }
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        match e {
            Error::Unsupported(m) => Stop::Unsupported(m),
            e => Stop::Failed(e.into()),
        }
    }
}

/// A built stage: its root as layers, and the key of its last step.
#[derive(Debug, Clone)]
struct StageResult {
    layers: Vec<LayerId>,
    /// Per layer, when it was made, for the history; None for base layers,
    /// whose history entries carry their own time.
    created: Vec<Option<String>>,
    /// Per layer, its step's folder times ([`ports::FolderTime`]); a
    /// missing or empty one is a layer whose tar has every time.
    folder_times: Vec<Vec<ports::FolderTime>>,
    key: CacheKey,
    /// The base image vertex of the chain, reported done; reported cached
    /// too once a step on it runs, as BuildKit reports it.
    from_vertex: Option<usize>,
}

/// What a driver starts from: the build's, and what the stages built so
/// far left. Stages that do not depend on each other each get a driver
/// of their own on a thread of their own, as BuildKit runs them at once.
struct Seed<'a> {
    ports: Ports<'a>,
    opts: &'a Options,
    context: &'a Path,
    context_view: Option<Arc<files::ContextView>>,
    epoch: Option<i64>,
    pruned: Arc<Mutex<std::collections::BTreeSet<String>>>,
    vertex: Arc<AtomicUsize>,
    stages: HashMap<usize, StageResult>,
    resolved: Arc<Mutex<Vec<ResolvedImage>>>,
    announced: Arc<Mutex<HashMap<String, usize>>>,
    from_cached: Arc<Mutex<std::collections::HashSet<usize>>>,
    exported_stages: Arc<std::collections::HashSet<usize>>,
    traces: Arc<Mutex<Vec<crate::cache::ExportedTrace>>>,
    cancel: ports::Cancel,
}

impl<'a> Seed<'a> {
    fn driver<'e>(self, on_event: &'e mut dyn FnMut(Event<'_>)) -> Driver<'a, 'e> {
        // Not for a context the engine made (a URL context's download: a
        // fresh folder each build, removed after): its records, keyed by
        // that folder, could never be used again and would only pile up.
        let index = if self.opts.context_is_engines { None } else { self.ports.cache.dir().and_then(|d| crate::copyindex::CopyIndex::open(&d.join("copy-index")).ok()) };
        Driver {
            ports: self.ports,
            opts: self.opts,
            context: self.context,
            context_view: self.context_view,
            stage_views: HashMap::new(),
            empty: None,
            prepared: Vec::new(),
            downloads: HashMap::new(),
            local_views: HashMap::new(),
            filtered_context: None,
            epoch: self.epoch,
            pruned: self.pruned,
            on_event,
            vertex: self.vertex,
            reports: Vec::new(),
            stages: self.stages,
            resolved: self.resolved,
            index,
            announced: self.announced,
            from_cached: self.from_cached,
            exported_stages: self.exported_stages,
            traces: self.traces,
            current_stage: None,
            cancel: self.cancel,
            ignore_cache: false,
        }
    }
}

struct Driver<'a, 'e> {
    ports: Ports<'a>,
    opts: &'a Options,
    context: &'a Path,
    /// Read on first use: a build with no COPY never walks the context.
    context_view: Option<Arc<files::ContextView>>,
    /// Stage roots read by `COPY --from`, one per stage per build.
    stage_views: HashMap<usize, RootView>,
    empty: Option<files::Scratch>,
    /// Folders made for heredocs, kept until the build ends.
    prepared: Vec<files::Scratch>,
    /// `ADD <url>` downloads by URL and checksum, fetched once per build:
    /// the folder holding the file, and the `Last-Modified` it came with.
    downloads: HashMap<(String, String), (files::Scratch, Option<String>)>,
    /// Folders given as named contexts, read on first use.
    local_views: HashMap<String, files::ContextView>,
    /// The context filtered by its .dockerignore, as a layer, for binds.
    filtered_context: Option<LayerId>,
    epoch: Option<i64>,
    /// Cache ids already emptied by this `--no-cache` build.
    pruned: Arc<Mutex<std::collections::BTreeSet<String>>>,
    on_event: &'e mut dyn FnMut(Event<'_>),
    /// The last vertex number given, shared by the drivers of one build.
    vertex: Arc<AtomicUsize>,
    reports: Vec<StepReport>,
    stages: HashMap<usize, StageResult>,
    resolved: Arc<Mutex<Vec<ResolvedImage>>>,
    /// What each COPY from the context read last time (`copyindex`),
    /// beside the step cache; None when the cache has no folder.
    index: Option<crate::copyindex::CopyIndex>,
    /// Vertexes announced and not started yet, by name.
    announced: Arc<Mutex<HashMap<String, usize>>>,
    /// Base image vertexes already reported cached.
    from_cached: Arc<Mutex<std::collections::HashSet<usize>>>,
    /// Stages whose layers are part of `plan.target`'s exported layer chain.
    exported_stages: Arc<std::collections::HashSet<usize>>,
    /// Step cache records touched or created during this build.
    traces: Arc<Mutex<Vec<crate::cache::ExportedTrace>>>,
    /// Index of the stage currently executing steps.
    current_stage: Option<usize>,
    /// The build's cancel, or that of the stages built beside this one.
    cancel: ports::Cancel,
    /// The steps of the stage being built run again (`--no-cache`, or a
    /// stage `--no-cache-filter` names).
    ignore_cache: bool,
}

impl<'a> Driver<'a, '_> {
    fn start(&mut self, name: &str) -> usize {
        let found = self.announced.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
        let v = found.unwrap_or_else(|| self.vertex.fetch_add(1, Ordering::SeqCst) + 1);
        (self.on_event)(Event::Start { vertex: v, name });
        v
    }

    /// Builds `target` and every stage it needs, each once, from an explicit
    /// work list over the stage graph: a stage is started once all it needs
    /// is built. While only one stage can be built it is built here, on this
    /// thread, by this driver; when more than one can, they go to a pool of
    /// at most [`stages_at_once`] worker threads, each with a driver of its
    /// own, whose progress reaches this driver's events as it happens. No
    /// recursion, no thread per stage: the threads alive are bounded however
    /// the stages are wired. The first to fail cancels the others and ends
    /// the build with its error once they are done.
    fn build_stages(&mut self, plan: &plan::Plan, target: usize) -> Result<StageResult, Stop> {
        if let Some(s) = self.stages.get(&target) {
            return Ok(s.clone());
        }
        let mut work = Schedule::new(plan, target, &self.stages)?;
        let mut partials: HashMap<usize, StageResult> = HashMap::new();
        let group = self.cancel.child();
        let (tx, rx) = std::sync::mpsc::channel::<Msg>();
        let result = std::thread::scope(|s| -> Result<(), Stop> {
            let mut workers: Vec<Worker> = Vec::new();
            let mut busy = 0usize;
            let mut first_error: Option<(Instant, Stop)> = None;
            loop {
                if first_error.is_none() && !self.cancel.is_cancelled() {
                    if busy == 0 && work.ready.len() == 1 {
                        let task = work.take().unwrap_or(Task::Full(target));
                        let partial = partials.remove(&task.stage());
                        match self.run_task(plan, task, partial) {
                            Ok(st) => match task {
                                Task::Prefix { stage, .. } => {
                                    partials.insert(stage, st);
                                    work.prefix_done(stage);
                                }
                                Task::Full(i) | Task::Suffix { stage: i, .. } => {
                                    self.stages.insert(i, st);
                                    work.done(i);
                                }
                            },
                            Err(e) => first_error = Some((Instant::now(), e)),
                        }
                        continue;
                    }
                    while !work.ready.is_empty() {
                        let idle = workers.iter().position(|w| !w.busy);
                        let w = match idle {
                            Some(w) => w,
                            None if workers.len() < stages_at_once() => match spawn_worker(s, plan, self.seed(&group), tx.clone(), workers.len()) {
                                Ok(w) => {
                                    workers.push(w);
                                    workers.len() - 1
                                }
                                // No thread to be had: the work goes on with
                                // the threads there are, or here if none.
                                Err(_) if busy > 0 => break,
                                Err(_) => {
                                    let task = work.take().unwrap_or(Task::Full(target));
                                    let partial = partials.remove(&task.stage());
                                    match self.run_task(plan, task, partial) {
                                        Ok(st) => match task {
                                            Task::Prefix { stage, .. } => {
                                                partials.insert(stage, st);
                                                work.prefix_done(stage);
                                            }
                                            Task::Full(i) | Task::Suffix { stage: i, .. } => {
                                                self.stages.insert(i, st);
                                                work.done(i);
                                            }
                                        },
                                        Err(e) => first_error = Some((Instant::now(), e)),
                                    }
                                    break;
                                }
                            },
                            None => break,
                        };
                        let Some(task) = work.take() else { break };
                        let i = task.stage();
                        // Reuse the worker that built this stage's prefix or base
                        // when free so its driver's cached state stays warm.
                        let w = match workers.iter().position(|x| {
                            !x.busy
                                && x.last.is_some_and(|l| {
                                    l == i || plan.stages.get(i).is_some_and(|st| st.base == plan::Base::Stage(l))
                                })
                        }) {
                            Some(k) => k,
                            None => w,
                        };
                        // Read by more than one: the context is read once, here.
                        if self.context_view.is_none()
                            && reads_context(plan, i)
                            && let Err(e) = self.with_source(plan, &plan::Source::Context, |_| Ok(()))
                        {
                            first_error = Some((Instant::now(), e));
                            break;
                        }
                        let deps: Vec<(usize, StageResult)> = match task {
                            Task::Prefix { .. } => stage_needs(&plan.stages[i])
                                .into_iter()
                                .filter_map(|d| self.stages.get(&d).map(|r| (d, r.clone())))
                                .collect(),
                            Task::Full(_) | Task::Suffix { .. } => stage_needs(&plan.stages[i])
                                .into_iter()
                                .filter_map(|d| self.stages.get(&d).map(|r| (d, r.clone())))
                                .collect(),
                        };
                        let partial = match task {
                            Task::Suffix { stage, .. } => partials.remove(&stage),
                            _ => None,
                        };
                        let job = Job { task, partial, deps, context_view: self.context_view.clone() };
                        if workers[w].jobs.send(job).is_err() {
                            first_error = Some((Instant::now(), Stop::Failed(BuildError::msg("a build thread ended early"))));
                            break;
                        }
                        workers[w].busy = true;
                        workers[w].last = Some(i);
                        busy += 1;
                    }
                }
                if busy == 0 {
                    break;
                }
                match rx.recv() {
                    Ok(Msg::Event(e)) => (self.on_event)(e.event()),
                    Ok(Msg::Done { worker, task, result, reports, at }) => {
                        busy -= 1;
                        if let Some(w) = workers.get_mut(worker) {
                            w.busy = false;
                        }
                        self.reports.extend(reports);
                        match result {
                            Ok(st) => match task {
                                Task::Prefix { stage, .. } => {
                                    partials.insert(stage, st);
                                    work.prefix_done(stage);
                                }
                                Task::Full(stage) | Task::Suffix { stage, .. } => {
                                    self.stages.insert(stage, st);
                                    work.done(stage);
                                }
                            },
                            Err(e) => {
                                group.cancel();
                                if first_error.as_ref().is_none_or(|(t, _)| at < *t) {
                                    first_error = Some((at, e));
                                }
                            }
                        }
                    }
                    Err(_) => {
                        first_error.get_or_insert((Instant::now(), Stop::Failed(BuildError::msg("a build thread ended early"))));
                        break;
                    }
                }
            }
            drop(workers);
            match first_error {
                Some((_, e)) => Err(e),
                None if self.cancel.is_cancelled() => Err(canceled()),
                None => Ok(()),
            }
        });
        result?;
        self.stages.get(&target).cloned().ok_or_else(|| Stop::Failed(BuildError::msg(format!("internal error: stage {target} was not built"))))
    }

    fn seed(&self, cancel: &ports::Cancel) -> Seed<'a> {
        Seed { ports: self.ports, opts: self.opts, context: self.context, context_view: self.context_view.clone(), epoch: self.epoch, pruned: Arc::clone(&self.pruned), vertex: Arc::clone(&self.vertex), stages: HashMap::new(), resolved: Arc::clone(&self.resolved), announced: Arc::clone(&self.announced), from_cached: Arc::clone(&self.from_cached), exported_stages: Arc::clone(&self.exported_stages), traces: Arc::clone(&self.traces), cancel: cancel.clone() }
    }

    /// Announces the target's vertexes as BuildKit's solver loads them:
    /// each after its inputs (the stage below, then what it reads), each
    /// once, and the list sent last first.
    fn announce(&mut self, plan: &plan::Plan) {
        // What is left to announce, last first: worked through as the
        // recursion over stages would, without a frame per stage.
        enum Work<'p> {
            Stage(usize),
            Input(&'p plan::Source),
            Name(String),
        }
        let mut names = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![Work::Stage(plan.target)];
        while let Some(w) = todo.pop() {
            match w {
                Work::Name(n) => names.push(n),
                Work::Input(plan::Source::Context) => names.push("[internal] load build context".into()),
                Work::Input(plan::Source::Stage(i)) => todo.push(Work::Stage(*i)),
                Work::Input(plan::Source::Prepared { base, .. }) => todo.push(Work::Input(base)),
                Work::Input(_) => {}
                Work::Stage(i) => {
                    if !seen.insert(i) {
                        continue;
                    }
                    let st = &plan.stages[i];
                    let mut then: Vec<Work<'_>> = Vec::new();
                    match &st.base {
                        plan::Base::Image(b) => then.push(Work::Name(b.name.clone())),
                        plan::Base::Stage(j) => then.push(Work::Stage(*j)),
                        plan::Base::Local(name) => then.push(Work::Name(format!("[context {name}] load from client"))),
                        plan::Base::Scratch => {}
                    }
                    for step in &st.steps {
                        match &step.op {
                            Some(plan::Op::Copy(c)) => then.extend(c.actions.iter().map(|a| Work::Input(&a.from))),
                            Some(plan::Op::Run(r)) => then.extend(r.mounts.iter().map(|m| Work::Input(&m.from))),
                            Some(plan::Op::Mkdir(_)) => {}
                            None => continue,
                        }
                        then.push(Work::Name(step.name.clone()));
                    }
                    todo.extend(then.into_iter().rev());
                }
            }
        }
        let mut once = std::collections::HashSet::new();
        let order: Vec<String> = names.into_iter().filter(|n| once.insert(n.clone())).collect();
        for name in order.into_iter().rev() {
            let v = self.vertex.fetch_add(1, Ordering::SeqCst) + 1;
            (self.on_event)(Event::Announce { vertex: v, name: &name });
            self.announced.lock().unwrap_or_else(|e| e.into_inner()).insert(name, v);
        }
    }

    fn done(&mut self, vertex: usize, since: Instant) {
        (self.on_event)(Event::Done { vertex, seconds: since.elapsed().as_secs_f64() });
    }

    fn report(&mut self, name: &str, cached: bool, since: Instant) {
        self.reports.push(StepReport { name: name.to_owned(), cached, seconds: since.elapsed().as_secs_f64() });
    }

    /// A stage built already (the work list builds what a stage needs
    /// before it); never builds one itself.
    fn built(&self, i: usize) -> Result<StageResult, Stop> {
        self.stages.get(&i).cloned().ok_or_else(|| Stop::Failed(BuildError::msg(format!("internal error: stage {i} is needed before it is built"))))
    }

    fn run_task(&mut self, plan: &plan::Plan, task: Task, partial: Option<StageResult>) -> Result<StageResult, Stop> {
        match task {
            Task::Full(i) => self.stage_slice(plan, i, 0, None, None),
            Task::Prefix { stage, end } => self.stage_slice(plan, stage, 0, Some(end), None),
            Task::Suffix { stage, start } => {
                let st = partial.ok_or_else(|| Stop::Failed(BuildError::msg(format!("internal error: stage {stage} prefix was not built"))))?;
                self.stage_slice(plan, stage, start, None, Some(st))
            }
        }
    }

    /// Builds stage `i` (or slice `start_step..end_step`), whose base and
    /// sources for that slice are built already.
    fn stage_slice(
        &mut self,
        plan: &plan::Plan,
        i: usize,
        start_step: usize,
        end_step: Option<usize>,
        initial_st: Option<StageResult>,
    ) -> Result<StageResult, Stop> {
        if start_step == 0
            && end_step.is_none()
            && let Some(s) = self.stages.get(&i)
        {
            return Ok(s.clone());
        }
        let stage = plan.stages.get(i).ok_or_else(|| Stop::Failed(BuildError::msg(format!("internal error: no stage {i}"))))?;
        let mut st = match initial_st {
            Some(st) => st,
            None => match &stage.base {
                plan::Base::Scratch => StageResult {
                    layers: Vec::new(),
                    created: Vec::new(),
                    folder_times: Vec::new(),
                    key: stage_key(&StageBase::Scratch { platform: convert::platform::format(&stage.platform) }),
                    from_vertex: None,
                },
                plan::Base::Stage(j) => self.built(*j)?,
                plan::Base::Image(b) => self.base_image(b, &stage.platform)?,
                plan::Base::Local(name) => self.local_context(plan, name, &stage.platform)?,
            },
        };
        // dockerfile2llb's IgnoreCache: all stages for --no-cache, else the
        // stages the filter names (strings.EqualFold).
        let ignore = self.opts.no_cache || self.opts.no_cache_filter.iter().any(|n| !stage.name.is_empty() && n.eq_ignore_ascii_case(&stage.name));
        let outer = std::mem::replace(&mut self.ignore_cache, ignore);
        let prev_stage = self.current_stage.replace(i);
        let end = end_step.unwrap_or(stage.steps.len());
        for step in &stage.steps[start_step..end] {
            // A failed step points at its line in the Dockerfile.
            if let Err(e) = self.step(plan, step, &mut st).map_err(|e| match e {
                Stop::Failed(BuildError(m, s)) if s.is_empty() => Stop::Failed(BuildError(m, vec![step.location.clone()])),
                e => e,
            }) {
                self.current_stage = prev_stage;
                self.ignore_cache = outer;
                return Err(e);
            }
        }
        self.current_stage = prev_stage;
        self.ignore_cache = outer;
        if end_step.is_none() {
            self.stages.insert(i, st.clone());
        }
        Ok(st)
    }

    /// `FROM image`: its layers from the store, fetched only where missing.
    fn base_image(&mut self, b: &plan::ImageBase, platform: &convert::platform::Platform) -> Result<StageResult, Stop> {
        let began = Instant::now();
        let v = self.start(&b.name);
        let mut image = self.find_resolved(&b.reference, platform)?;
        let mut again = true;
        let (layers, fetched) = loop {
            let found = image.layers.iter().map(|blob| self.ports.store.find_layer(&blob.diff_id)).collect::<Result<Vec<_>, _>>()?;
            let fetched = found.iter().any(Option::is_none);
            match import_missing(self.ports, &image, found) {
                Ok(layers) => break (layers, fetched),
                // The source lost the layer since it resolved the image (the
                // store found it damaged and dropped the image): resolved
                // again, it is fetched anew.
                Err(Error::NotFound(m)) if again => {
                    again = false;
                    let text = format!("{m}: resolving {} again", b.reference);
                    (self.on_event)(Event::Log { vertex: v, stream: Stream::Stderr, data: format!("{text}\n").as_bytes() });
                    let p = ports::Platform { os: platform.os.clone(), architecture: platform.architecture.clone(), variant: platform.variant.clone() };
                    image = self.ports.images.resolve(&b.reference, &p)?;
                }
                Err(e) => return Err(e.into()),
            }
        };
        // BuildKit resolves the reference whether or not it pulls, and
        // reports the vertex done; one found in the store turns cached
        // only when a step on it runs (`from_vertex`).
        let text = format!("resolve {}", b.name.split_once("FROM ").map_or(b.reference.as_str(), |(_, r)| r));
        (self.on_event)(Event::Status { vertex: v, text: &text });
        self.done(v, began);
        self.report(&b.name, !fetched, began);
        let n = layers.len();
        Ok(StageResult {
            layers,
            created: vec![None; n],
            folder_times: Vec::new(),
            key: stage_key(&StageBase::Image {
                config_digest: image.config_digest.clone(),
                platform: convert::platform::format_all(platform),
            }),
            from_vertex: (!fetched).then_some(v),
        })
    }

    /// The context as BuildKit's local source sends it, .dockerignore
    /// applied, as one layer: what a bind of it shows. Made once a build.
    fn filtered_context(&mut self, plan: &plan::Plan) -> Result<LayerId, Stop> {
        if let Some(l) = &self.filtered_context {
            return Ok(l.clone());
        }
        let st = StageResult { layers: Vec::new(), created: Vec::new(), folder_times: Vec::new(), key: stage_key(&StageBase::Scratch { platform: "context".into() }), from_vertex: None };
        let action = plan::CopyAction {
            from: plan::Source::Context,
            src: "/".into(),
            dest: "/".into(),
            chown: String::new(),
            mode: None,
            follow_symlinks: true,
            dir_copy_contents: true,
            attempt_unpack: false,
            create_dest_path: true,
            allow_wildcard: false,
            allow_empty_wildcard: false,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            required_paths: Vec::new(),
        };
        let c = plan::Copy { add: false, link: false, actions: vec![action], merge_name: String::new() };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        let id = self.copy(plan, &c, &st, now)?;
        self.filtered_context = Some(id.clone());
        Ok(id)
    }

    /// A folder given as a named context: its files, as BuildKit's local
    /// source sends them, copied to the root of an empty stage, one layer.
    fn local_context(&mut self, plan: &plan::Plan, name: &str, platform: &convert::platform::Platform) -> Result<StageResult, Stop> {
        let mut st = StageResult { layers: Vec::new(), created: Vec::new(), folder_times: Vec::new(), key: stage_key(&StageBase::Scratch { platform: convert::platform::format(platform) }), from_vertex: None };
        // A URL's is its download, saved as BuildKit's HTTP source saves it.
        let (from, src, label) = match self.opts.named_contexts.get(name) {
            Some(NamedContext::Url(url)) => (plan::Source::Http { url: url.clone(), filename: "context".into(), checksum: String::new() }, "/context", files::redact(url)),
            _ => (plan::Source::Local(name.to_owned()), "/", "load from client".into()),
        };
        let action = plan::CopyAction {
            from,
            src: src.into(),
            dest: "/".into(),
            chown: String::new(),
            mode: None,
            follow_symlinks: true,
            dir_copy_contents: true,
            attempt_unpack: false,
            create_dest_path: true,
            allow_wildcard: false,
            allow_empty_wildcard: false,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            required_paths: Vec::new(),
        };
        let step = plan::Step {
            command: String::new(),
            op: Some(plan::Op::Copy(plan::Copy { add: false, link: false, actions: vec![action], merge_name: String::new() })),
            name: format!("[context {name}] {label}"),
            history: None,
            cache: plan::CacheInputs { kind: "local-context".into(), args: vec![name.to_owned()], ..Default::default() },
            onbuild: false,
            location: Vec::new(),
        };
        self.step(plan, &step, &mut st)?;
        Ok(st)
    }

    /// The image the converter resolved for `reference` (`name@root digest`).
    fn find_resolved(&self, reference: &str, platform: &convert::platform::Platform) -> Result<ResolvedImage, Error> {
        let digest = reference.rsplit_once('@').map(|(_, d)| d);
        let seen = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = seen.iter().find(|r| Some(r.root_digest.as_str()) == digest) {
            return Ok(r.clone());
        }
        drop(seen);
        let p = ports::Platform { os: platform.os.clone(), architecture: platform.architecture.clone(), variant: platform.variant.clone() };
        self.ports.images.resolve(reference, &p)
    }

    fn step(&mut self, plan: &plan::Plan, step: &plan::Step, st: &mut StageResult) -> Result<(), Stop> {
        if self.cancel.is_cancelled() {
            return Err(canceled());
        }
        // A config-only step (ENV, ARG, USER, SHELL, LABEL, CMD, ...) is no
        // link of the key chain, as it is no vertex of BuildKit's graph:
        // what of it a later step sees (environment, user, shell, expanded
        // arguments) is in that step's own inputs, and the rest (LABEL,
        // EXPOSE, CMD, ...) changes no file, so editing it keeps later
        // steps cached.
        let Some(op) = &step.op else {
            return Ok(());
        };
        // Neither a WORKDIR's folder nor a RUN's process depends on the
        // config's environment or on the SHELL: a RUN's key holds its own
        // environment and the final argv, which the SHELL already wrote. A
        // COPY doesn't depend on the user either, but it takes its working
        // folder, even for an absolute destination.
        let inputs = match op {
            plan::Op::Copy(_) => plan::CacheInputs { env: Default::default(), user: String::new(), shell: Vec::new(), ..step.cache.clone() },
            plan::Op::Mkdir(_) | plan::Op::Run(_) => plan::CacheInputs { env: Default::default(), shell: Vec::new(), ..step.cache.clone() },
        };
        let inputs = ports::hex(&inputs.encode());
        let input = match op {
            plan::Op::Run(r) => StepInput::Run(RunStep {
                mounts: match self.mount_keys(plan, r, &st.key) {
                    Ok(m) => m,
                    Err(e) => {
                        // On the RUN's vertex, started, as BuildKit reports
                        // a bind source it cannot checksum.
                        if let Stop::Failed(be) = &e
                            && self.context_view.is_some()
                        {
                            let v = self.start(&step.name);
                            (self.on_event)(Event::Error { vertex: v, message: &be.0 });
                        }
                        return Err(e);
                    }
                },
                instruction: inputs,
                argv: r.args.clone(),
                env: r.env.clone(),
                user: r.user.clone(),
                workdir: r.cwd.clone(),
                hostname: self.hostname(),
                network: match r.network {
                    plan::Network::None => "none",
                    plan::Network::Default => "default",
                    plan::Network::Host => "host",
                }
                .into(),
            }),
            plan::Op::Mkdir(_) => StepInput::Other { instruction: inputs },
            plan::Op::Copy(c) => {
                let mut sums = String::new();
                for a in &c.actions {
                    let act = files::action(a);
                    // A name needs the stage's /etc/passwd; a stage with no
                    // filesystem yet has none to read (seen on the reference).
                    if c.link && act.owner.as_ref().is_some_and(files::by_name) {
                        return Err(Stop::Failed(BuildError::msg(format!("--chown={}: user and group names can't be resolved when used with --link, use numeric uid[:gid] instead", a.chown))));
                    }
                    if st.layers.is_empty() && act.owner.as_ref().is_some_and(files::by_name) {
                        return Err(Stop::Failed(BuildError::msg("failed to load cache key: invalid user index -1")));
                    }
                    let _t = crate::timing::span("key");
                    let sum = match self.source_checksum(plan, &a.from, &act) {
                        Ok(sum) => sum,
                        Err(e) => {
                            let e = match a.from {
                                // Scratch has no content to checksum: BuildKit's copy
                                // itself fails, on the source's lstat.
                                plan::Source::Scratch => scratch_missing(e, &a.src),
                                plan::Source::Stage(i) if plan.stages[i].base == plan::Base::Scratch && plan.stages[i].steps.iter().all(|s| s.op.is_none()) => scratch_missing(e, &a.src),
                                _ => checksum_failed(e, &st.key, &a.src),
                            };
                            // BuildKit reports it on the COPY's vertex, started;
                            // a context that could not be read has said so on its own.
                            let unread = matches!(a.from, plan::Source::Context) && self.context_view.is_none();
                            if let Stop::Failed(be) = &e
                                && !unread
                            {
                                let v = self.start(&step.name);
                                (self.on_event)(Event::Error { vertex: v, message: &be.0 });
                            }
                            return Err(e);
                        }
                    };
                    sums.push_str(&sum);
                    // BuildKit keys a download by its Last-Modified too
                    // (formatCacheKey): a new time alone is a new file time.
                    if let plan::Source::Http { url, checksum, .. } = &a.from
                        && let Some((_, Some(m))) = self.downloads.get(&(url.clone(), checksum.clone()))
                    {
                        sums.push_str(&format!(";last-modified={m}"));
                    }
                    sums.push('\n');
                }
                StepInput::Copy { instruction: inputs, files: Digest::of(sums.as_bytes()) }
            }
        };
        let key = step_key(&st.key, &input);
        let began = Instant::now();
        let found = if self.opts.no_cache || self.ignore_cache {
            Lookup::Miss
        } else {
            let _t = crate::timing::span("cache");
            self.ports.cache.lookup_checked(&key, self.ports.store)?
        };
        // A step that runs makes BuildKit load its base image: the base's
        // vertex, reported done, is reported cached too, before the step
        // starts.
        if !matches!(found, Lookup::Hit(_))
            && let Some(fv) = st.from_vertex
            && self.from_cached.lock().unwrap_or_else(|e| e.into_inner()).insert(fv)
        {
            (self.on_event)(Event::Cached { vertex: fv });
        }
        let v = self.start(&step.name);
        // Damage the cache or the store had is said where it changes the
        // build: every step runs again, or this one does.
        let say = |on_event: &mut dyn FnMut(Event<'_>), text: &str| on_event(Event::Log { vertex: v, stream: Stream::Stderr, data: format!("{text}\n").as_bytes() });
        if let Some(note) = self.ports.cache.take_open_note() {
            say(self.on_event, &note);
        }
        if let Lookup::Dropped(why) = &found {
            say(self.on_event, why);
        }
        let in_target_chain = self.current_stage.is_some_and(|i| self.exported_stages.contains(&i));
        if let Lookup::Hit(hit) = found {
            self.record_trace(key, hit.entry.clone(), in_target_chain);
            self.take_hit(st, key, hit);
            (self.on_event)(Event::Cached { vertex: v });
            self.report(&step.name, true, began);
            return Ok(());
        }
        // One build at a time runs a key; builds running at once wait for
        // it and share its result or its failure (BuildKit merges their
        // vertex). A --no-cache build runs its own.
        let claim = loop {
            if self.opts.no_cache || self.ignore_cache {
                break None;
            }
            let cancel = self.cancel.clone();
            match self.ports.cache.claim(&key, &|| cancel.is_cancelled()) {
                Claim::Mine(c) => {
                    // A build that ran the key may have ended between the
                    // lookup and the claim.
                    if let Lookup::Hit(hit) = self.ports.cache.lookup_checked(&key, self.ports.store)? {
                        drop(c);
                        self.record_trace(key, hit.entry.clone(), in_target_chain);
                        self.take_hit(st, key, hit);
                        (self.on_event)(Event::Cached { vertex: v });
                        self.report(&step.name, true, began);
                        return Ok(());
                    }
                    break Some(c);
                }
                Claim::Recorded(_) => {
                    // Taken as the store has it now; a layer lost since
                    // makes this build claim the key and run it.
                    if let Lookup::Hit(hit) = self.ports.cache.lookup_checked(&key, self.ports.store)? {
                        self.record_trace(key, hit.entry.clone(), in_target_chain);
                        self.take_hit(st, key, hit);
                        self.done(v, began);
                        self.report(&step.name, false, began);
                        return Ok(());
                    }
                }
                Claim::Failed(m) => {
                    (self.on_event)(Event::Error { vertex: v, message: &m });
                    return Err(Stop::Failed(BuildError::msg(m)));
                }
                Claim::GaveUp => {
                    (self.on_event)(Event::Error { vertex: v, message: CANCELED });
                    return Err(canceled());
                }
            }
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let made = match op {
            plan::Op::Run(r) => self.run(plan, v, r, st).map(|l| (l.id, l.folder_times)),
            plan::Op::Mkdir(m) => (|| {
                let view = self.view(st)?;
                let copy = layer::mkdir(view.path(), m, now.as_secs() as i64, self.epoch())?;
                Ok((self.ports.store.take_copy_layer(copy)?.id, Vec::new()))
            })(),
            plan::Op::Copy(c) => self.copy(plan, c, st, now.as_secs() as i64).map(|l| (l, Vec::new())),
        };
        let (layer, folder_times) = match made {
            Ok(l) => l,
            Err(Stop::Failed(e)) => {
                // A step ended by this build's cancel is no failure of the
                // step: the claim is let go (dropped), so a build waiting on
                // it runs the step itself.
                if let Some(c) = claim
                    && !self.cancel.is_cancelled()
                {
                    c.failed(&e.0);
                }
                return Err(Stop::Failed(e));
            }
            Err(e) => return Err(e),
        };
        // Cancelled while it copied: nothing recorded, the claim let go.
        if self.cancel.is_cancelled() {
            (self.on_event)(Event::Error { vertex: v, message: CANCELED });
            return Err(canceled());
        }
        let created = go_time(now.as_secs() as i64, now.subsec_nanos());
        if self.opts.no_cache && claim.is_none() && !self.opts.verify_layers && !self.opts.export_cache {
            st.folder_times.resize(st.layers.len(), Vec::new());
            st.folder_times.push(folder_times);
            st.layers.push(layer);
            st.created.push(Some(created));
            st.key = key;
            self.done(v, began);
            self.report(&step.name, false, began);
            return Ok(());
        }
        let diff_id = self.ports.store.diff_id(&layer)?;
        let entry = CacheEntry { layer: Some(diff_id), config_change: config_change(&created, &folder_times) };
        let kept = {
            let _t = crate::timing::span("cache");
            if claim.is_some() {
                self.ports.cache.record_first(key, entry.clone(), self.ports.store)?
            } else {
                self.ports.cache.record(key, entry.clone())?;
                entry.clone()
            }
        };
        if let Some(c) = claim {
            c.recorded(kept.clone());
        }
        self.record_trace(key, kept.clone(), in_target_chain);
        // A result recorded first by another build is the one used.
        let kept_layer = match &kept.layer {
            Some(d) if kept != entry => self.ports.store.find_layer(d)?,
            _ => None,
        };
        st.folder_times.resize(st.layers.len(), Vec::new());
        match kept_layer {
            Some(l) => {
                st.folder_times.push(folder_times_of(&kept.config_change));
                st.layers.push(l);
                st.created.push(created_of(&kept.config_change));
            }
            None => {
                st.folder_times.push(folder_times);
                st.layers.push(layer);
                st.created.push(Some(created));
            }
        }
        st.key = key;
        self.done(v, began);
        self.report(&step.name, false, began);
        Ok(())
    }

    /// Records a step cache trace for `--cache-to` exporters.
    fn record_trace(&self, key: CacheKey, entry: CacheEntry, in_target_chain: bool) {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(crate::cache::ExportedTrace { key, entry, in_target_chain });
    }

    /// A step's result taken from the cache.
    fn take_hit(&mut self, st: &mut StageResult, key: CacheKey, hit: crate::cache::Hit) {
        if let Some(layer) = hit.layer {
            st.folder_times.resize(st.layers.len(), Vec::new());
            st.folder_times.push(folder_times_of(&hit.entry.config_change));
            st.layers.push(layer);
            st.created.push(created_of(&hit.entry.config_change));
        }
        st.key = key;
    }

    /// Calls `f` with where a copy source is read from.
    fn with_source<T>(&mut self, plan: &plan::Plan, from: &plan::Source, f: impl FnOnce(&files::Source<'_>) -> Result<T, Error>) -> Result<T, Stop> {
        match from {
            plan::Source::Context if self.opts.context_tree.is_some() => {
                let root = self.opts.context_tree.as_ref().map(|t| t.path()).unwrap_or(Path::new("/nonexistent"));
                Ok(f(&files::Source { root, ctx: None, filter: None })?)
            }
            plan::Source::Context => {
                if self.context_view.is_none() {
                    let _t = crate::timing::span("walk");
                    let began = Instant::now();
                    let v = self.start("[internal] load build context");
                    let view = files::ContextView::open(self.context, &self.opts.dockerfile_name, &plan.context.follow_paths, self.opts.context_caller(), self.opts.context_refused(), self.index.as_ref());
                    let view = match view {
                        Ok(view) => view,
                        Err(e) => {
                            let m = e.to_string();
                            (self.on_event)(Event::Error { vertex: v, message: &m });
                            return Err(e.into());
                        }
                    };
                    (self.on_event)(Event::Status { vertex: v, text: &format!("transferring context: {}B", view.bytes()) });
                    self.done(v, began);
                    self.context_view = Some(Arc::new(view));
                }
                let view = self.context_view.as_ref().ok_or_else(|| Stop::Failed(BuildError::msg("no context")))?;
                let filter = view.filter();
                Ok(f(&files::Source { root: view.root.path(), ctx: Some(&view.root), filter: Some(&*filter) })?)
            }
            plan::Source::Stage(i) => {
                if !self.stage_views.contains_key(i) {
                    let st = self.built(*i)?;
                    let _t = crate::timing::span("stage-view");
                    let v = self.view(&st)?;
                    self.stage_views.insert(*i, v);
                }
                let root = self.stage_views[i].path();
                let _t = crate::timing::span("stage-read");
                Ok(f(&files::Source { root, ctx: None, filter: None })?)
            }
            plan::Source::Scratch => {
                if self.empty.is_none() {
                    self.empty = Some(files::Scratch::new(&self.work())?);
                }
                let root = self.empty.as_ref().map(|s| s.path()).unwrap_or(Path::new("/nonexistent"));
                Ok(f(&files::Source { root, ctx: None, filter: None })?)
            }
            plan::Source::Prepared { base, actions, .. } if matches!(**base, plan::Source::Scratch) => {
                // A heredoc: its files made in a folder of their own.
                let dir = files::Scratch::new(&self.work())?;
                files::prepare(dir.path(), actions)?;
                let r = f(&files::Source { root: dir.path(), ctx: None, filter: None });
                self.prepared.push(dir);
                Ok(r?)
            }
            plan::Source::Local(name) => {
                if !self.local_views.contains_key(name) {
                    let Some(NamedContext::Local(path)) = self.opts.named_contexts.get(name) else {
                        return Err(Stop::Failed(BuildError::msg(format!("no folder for the named context {name}"))));
                    };
                    let view = files::ContextView::open(path, "", &[], self.opts.caller.clone(), &self.opts.refused, None)?;
                    self.local_views.insert(name.clone(), view);
                }
                let view = &self.local_views[name];
                let filter = view.filter();
                Ok(f(&files::Source { root: view.root.path(), ctx: Some(&view.root), filter: Some(&*filter) })?)
            }
            plan::Source::Http { url, filename, checksum } => {
                let k = (url.clone(), checksum.clone());
                if !self.downloads.contains_key(&k) {
                    let dir = files::Scratch::new(&self.work())?;
                    let modified = files::download(dir.path(), filename, url, checksum, self.ports.images, &self.opts.fetch_limits, &self.opts.cancel)?;
                    self.downloads.insert(k.clone(), (dir, modified));
                }
                let root = self.downloads[&k].0.path();
                Ok(f(&files::Source { root, ctx: None, filter: None })?)
            }
            other => Err(Stop::Unsupported(format!("COPY from {other:?}"))),
        }
    }

    /// The digest of what `act` selects in its source; for the context through the per-COPY index.
    fn source_checksum(&mut self, plan: &plan::Plan, from: &plan::Source, act: &copy::CopyAction) -> Result<String, Stop> {
        if let plan::Source::Stage(i) = from {
            // The digest is a function of the stage's content and the
            // selection alone; the stage's content is its layers' diff_ids
            // and its folder times. Kept for later builds, as BuildKit keeps
            // a snapshot's checksums: its scan walks the whole stage.
            let st = self.built(*i)?;
            let key = self.stage_sum_key(&st, act)?;
            if let Some(d) = stage_sums().get(&key) {
                crate::timing::count("key-from-stage-memo", 1);
                return Ok(d);
            }
            let d = self.with_source(plan, from, |src| files::checksum(src, act, None))?;
            stage_sums().put(key, d.clone());
            return Ok(d);
        }
        if !matches!(from, plan::Source::Context) || self.opts.context_tree.is_some() {
            return self.with_source(plan, from, |src| files::checksum(src, act, None));
        }
        self.with_source(plan, from, |_| Ok(()))?;
        let view = self.context_view.as_ref().ok_or_else(|| Stop::Failed(BuildError::msg("no context")))?;
        let filter = view.filter();
        Ok(view.checksum(act, self.index.as_ref(), &*filter)?)
    }

    /// What a `COPY --from` of stage `st` selecting with `act` is keyed by
    /// in [`stage_sums`].
    fn stage_sum_key(&self, st: &StageResult, act: &copy::CopyAction) -> Result<String, Error> {
        let mut h = sha2::Sha256::default();
        let mut put = |b: &[u8]| {
            sha2::Digest::update(&mut h, (b.len() as u64).to_le_bytes());
            sha2::Digest::update(&mut h, b);
        };
        for (i, l) in st.layers.iter().enumerate() {
            put(self.ports.store.diff_id(l)?.as_str().as_bytes());
            for t in st.folder_times.get(i).map(Vec::as_slice).unwrap_or_default() {
                put(t.path.as_bytes());
                put(&t.mtime_ns.to_le_bytes());
            }
            put(b"|");
        }
        let (sel, opts) = copy::checksum_selector(act);
        put(sel.as_bytes());
        put(format!("{opts:?}").as_bytes());
        Ok(Digest::from_hash(&sha2::Digest::finalize(h)).to_string())
    }

    /// `SOURCE_DATE_EPOCH`, when the build gives it (REPRO): the build arg
    /// or a global ARG's default, as the converter resolved it.
    fn epoch(&self) -> Option<i64> {
        self.epoch
    }

    fn work(&self) -> PathBuf {
        // Never empty here: `build` makes a private one when none is given.
        self.opts.work.clone()
    }

    /// Runs a COPY or ADD into a fresh folder and takes it as a layer.
    fn copy(&mut self, plan: &plan::Plan, c: &plan::Copy, st: &StageResult, now: i64) -> Result<LayerId, Stop> {
        // COPY --link copies onto an empty root and stacks the result:
        // nothing of the stage is seen, not its folders, links or users.
        let (lower_view, empty);
        let lower_root = if c.link {
            empty = files::Scratch::new(&self.work())?;
            empty.path().to_owned()
        } else {
            let t = crate::timing::span("root-view");
            lower_view = self.view(st)?;
            drop(t);
            lower_view.path().to_owned()
        };
        let lower_root = lower_root.as_path();
        // One COPY of the context: kept from the last build of the same
        // COPY on the same stage, with what changed placed again.
        let placed_key = match (&self.index, c.actions.as_slice(), &self.context_view) {
            (Some(_), [a], Some(view)) if matches!(a.from, plan::Source::Context) => Some(view.placed_key(&self.context_action(a), &st.key.to_string(), c.link)),
            _ => None,
        };
        if let Some(pk) = placed_key
            && let Some(id) = self.copy_patched(plan, c, lower_root, now, &pk)?
        {
            return Ok(id);
        }
        let (scratch, lower) = self.place(plan, c, lower_root, now, None)?;
        let t = crate::timing::span("layer-entries");
        let layer = self.layer_entries(c, &scratch, &lower, lower_root)?;
        drop(t);
        let mut t = crate::timing::span("layer-store");
        t.items(layer.entries.len() as u64);
        // A COPY of one context source is written from its last layer:
        // only changed files are read (`splice`).
        let record = match (&self.index, c.actions.as_slice(), &self.context_view) {
            (Some(index), [a], Some(view)) if matches!(a.from, plan::Source::Context) => Some((index, view.copy_key(&files::action(a)))),
            _ => None,
        };
        let previous = record.as_ref().and_then(|(index, key)| {
            let (diff_id, bodies) = index.previous_layer(key)?;
            let layer = self.ports.store.find_layer(&Digest::parse(&diff_id).ok()?).ok()??;
            Some(ports::PreviousLayer { layer, bodies: std::sync::Arc::new(bodies) })
        });
        // Kept for the next build when it is the walk's entries placed
        // plainly (`ContextView::placed_dest`).
        let keep = match (c.actions.as_slice(), &self.context_view, placed_key) {
            ([a], Some(view), Some(pk)) => view.placed_dest(&self.context_action(a), &layer, lower_root).map(|dest| (pk, dest, layer.entries.clone(), view.walk_id())),
            _ => None,
        };
        // A store that finds the last layer's bytes are not the recorded
        // ones (a big body is checked as it is written) refuses the layer
        // and keeps nothing of it; the layer is written again without the
        // last one, its entries made again from the placed tree.
        let from_previous = previous.is_some();
        let (made, bodies) = match self.ports.store.take_copy_layer_from(layer, previous) {
            Err(Error::Mismatch(_)) if from_previous => {
                let layer = self.layer_entries(c, &scratch, &lower, lower_root)?;
                self.ports.store.take_copy_layer_from(layer, None)?
            }
            r => r?,
        };
        drop(t);
        if let (Some((index, key)), Some(bodies)) = (record, bodies) {
            let diff_id = self.ports.store.diff_id(&made.id)?;
            // A record that cannot be written costs the next build a full
            // layer, never a wrong one.
            let _ = index.save_layer(&key, diff_id.as_str(), &bodies);
            if let Some((pk, dest, entries, walk)) = keep {
                let n = entries.len();
                index.put_memo(&pk, files::Placed { walk, entries, diff_id, bodies: std::sync::Arc::new(bodies), dest }, n);
            }
        }
        Ok(made.id)
    }

    /// The copy module's action for a planned one, as a copy runs it.
    fn context_action(&self, a: &plan::CopyAction) -> copy::CopyAction {
        let mut act = files::action(a);
        // The context is root's in the image (the client sends it so);
        // what ADD unpacks from an archive keeps the archive's owners.
        if matches!(a.from, plan::Source::Context | plan::Source::Local(_)) && act.owner.is_none() {
            act.source_owner = Some(copy::User { uid: 0, gid: 0 });
        }
        if act.attempt_unpack {
            act.unpack_limits = Some(copy::ContextLimits::of(&self.opts.fetch_limits, &self.opts.cancel));
        }
        act
    }

    /// Runs the copy rules of `c`'s actions into a fresh tree on
    /// `lower_root`'s folders; with `only`, of those context paths (and
    /// the folders that hold them) alone.
    fn place(&mut self, plan: &plan::Plan, c: &plan::Copy, lower_root: &Path, now: i64, only: Option<&[Vec<u8>]>) -> Result<(files::Scratch, files::Lower), Stop> {
        let scratch = files::Scratch::new(&self.work())?;
        let mut lower = files::Lower::default();
        for a in &c.actions {
            let act = self.context_action(a);
            if !c.link {
                lower.prepare(lower_root, &act.dest, scratch.path())?;
                lower.mirror_links(lower_root, &act.dest, scratch.path())?;
            }
            let user = copy::read_user(act.owner.as_ref(), Some(lower_root), Some(lower_root)).map_err(files::copy_err)?;
            let dest = scratch.path().to_owned();
            let t = crate::timing::span("copy-key");
            let want = self.source_checksum(plan, &a.from, &act)?;
            drop(t);
            let hashes = match (&a.from, &self.context_view, only) {
                (plan::Source::Context, Some(view), Some(only)) => view.copy_hashes_for(&act, only),
                (plan::Source::Context, Some(view), None) => view.copy_hashes(&act),
                _ => copy::HashCache::new(),
            };
            let mut t = crate::timing::span("copy-place");
            match (only, &self.context_view) {
                (Some(only), Some(view)) => {
                    let filter = view.patch_filter(&act, only);
                    let src = files::Source { root: view.root.path(), ctx: Some(&view.root), filter: Some(&*filter) };
                    files::copy_from(&src, &dest, &act, user, &hashes)?;
                    t.items(only.len() as u64);
                }
                _ => self.with_source(plan, &a.from, |src| files::copy_from(src, &dest, &act, user, &hashes))?,
            }
            drop(t);
            // The bytes copied are the bytes the key was made of (forced
            // change 2): files the copy read have the digests the key was
            // made of, and files it took by path unread are checked against
            // their sha256 when the layer is written.
            let t = crate::timing::span("copy-recheck");
            let matches = match (&a.from, &self.context_view) {
                (plan::Source::Context, Some(view)) => view.copy_matches_key(&act, &hashes),
                _ => None,
            };
            let got = match (matches, only) {
                (Some(true), _) => want.clone(),
                (Some(false), _) | (None, Some(_)) => String::new(),
                (None, None) => self.with_source(plan, &a.from, |src| files::checksum(src, &act, Some(&hashes)))?,
            };
            drop(t);
            if want != got {
                return Err(Stop::Failed(BuildError::msg(format!("{}: the build context changed while it was copied", a.src))));
            }
            if matches!(a.from, plan::Source::Context) {
                files::fresh_root_time(&act, scratch.path(), now)?;
            }
        }
        Ok((scratch, lower))
    }

    /// The placed tree as a layer's entries.
    fn layer_entries(&self, c: &plan::Copy, scratch: &files::Scratch, lower: &files::Lower, lower_root: &Path) -> Result<ports::CopyLayer, Stop> {
        // An archive ADD unpacks replaces what is in its way, as tar does.
        if !c.link && !c.actions.iter().any(|a| a.attempt_unpack) {
            files::conflicts(scratch, lower, lower_root)?;
        }
        Ok(files::layer_of(scratch, lower, lower_root)?)
    }

    /// The COPY made from the layer the last build of it made: only the
    /// paths the walk and the key found changed are placed again, the
    /// kept entries take their place, and the store copies the runs of
    /// unchanged entries from the last layer's tar. None when there is
    /// nothing kept for this walk (the whole copy is made then).
    fn copy_patched(&mut self, plan: &plan::Plan, c: &plan::Copy, lower_root: &Path, now: i64, pk: &crate::copyindex::CopyKey) -> Result<Option<LayerId>, Stop> {
        let (Some(index), [a]) = (self.index.clone(), c.actions.as_slice()) else { return Ok(None) };
        let Some(placed) = index.take_memo::<files::Placed>(pk) else { return Ok(None) };
        // The key is made first: the tree it leaves says what it read.
        let act = self.context_action(a);
        self.source_checksum(plan, &a.from, &act)?;
        let Some(view) = self.context_view.as_ref() else { return Ok(None) };
        let Some((target, only, removed)) = view.patch(&act, placed.walk) else { return Ok(None) };
        let Some(prev_layer) = self.ports.store.find_layer(&placed.diff_id)? else { return Ok(None) };
        let removed: Vec<String> = {
            let mut r: Vec<String> = removed.iter().map(|p| files::map_path(&placed.dest, &target, p)).collect();
            r.sort_by(|x, y| crate::context::walk_cmp(x.as_bytes(), y.as_bytes()));
            r
        };
        let (scratch, lower) = self.place(plan, c, lower_root, now, Some(&only))?;
        let t = crate::timing::span("layer-entries");
        let part = self.layer_entries(c, &scratch, &lower, lower_root)?;
        let (entries, runs) = files::merge(placed.entries, part.entries, &removed);
        drop(t);
        crate::timing::count("layer-placed-again", only.len() as u64);
        let layer = ports::CopyLayer { entries };
        let mut t = crate::timing::span("layer-store");
        t.items((layer.entries.len() - runs.iter().map(|r| r.len).sum::<usize>()) as u64);
        let previous = ports::PreviousLayer { layer: prev_layer, bodies: std::sync::Arc::clone(&placed.bodies) };
        // A store that finds the last layer's bytes are not the recorded
        // ones fails here; the whole copy is made instead.
        let (made, bodies) = match self.ports.store.take_copy_layer_patched(&layer, previous, &runs) {
            Ok(r) => r,
            Err(Error::Mismatch(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        drop(t);
        if let Some(bodies) = bodies {
            let diff_id = self.ports.store.diff_id(&made.id)?;
            let walk = self.context_view.as_ref().map_or(0, |v| v.walk_id());
            let n = layer.entries.len();
            index.put_memo(pk, files::Placed { walk, entries: layer.entries, diff_id, bodies: std::sync::Arc::new(bodies), dest: placed.dest }, n);
        }
        Ok(Some(made.id))
    }

    /// One line per mount for the RUN's key, as BuildKit keys a mount:
    /// target, type, what is mounted (a stage by its last key, a read-only
    /// one by the content it selects, a context path by its content), the
    /// path in it, id, sharing, owner and mode,
    /// read-only. Never a secret's
    /// bytes, only its id.
    fn mount_keys(&mut self, plan: &plan::Plan, r: &plan::Run, key: &CacheKey) -> Result<Vec<String>, Stop> {
        let mut out = Vec::new();
        for m in &r.mounts {
            let from = self.source_key(plan, &m.from, &m.selector, m.readonly).map_err(|e| match m.from {
                plan::Source::Context => checksum_failed(e, key, &m.selector),
                _ => e,
            })?;
            let kind = match &m.kind {
                plan::MountKind::Cache { id, sharing } => format!("cache;id={};sharing={sharing:?}", self.cache_id(id)),
                plan::MountKind::Tmpfs { size } => format!("tmpfs;size={size}"),
                plan::MountKind::Bind => "bind".into(),
                plan::MountKind::Secret { id, optional, uid, gid, mode } => format!("secret;id={id};optional={optional};uid={uid};gid={gid};mode={mode:o}"),
                // The id and options only: never the agent or its keys.
                plan::MountKind::Ssh { id, optional, uid, gid, mode } => format!("ssh;id={};optional={optional};uid={uid};gid={gid};mode={mode:o}", ssh_id(id)),
            };
            let mut from = from;
            if matches!(m.kind, plan::MountKind::Bind)
                && matches!(m.from, plan::Source::Context)
                && let Some((uid, gid)) = self.context_view.as_ref().and_then(|v| v.bind_owner(&m.selector))
            {
                from.push_str(&format!(";owner={uid}:{gid}"));
            }
            out.push(format!("target={};type={kind};from={from};source={};readonly={}", m.target, m.selector, m.readonly));
        }
        for e in &r.secret_env {
            out.push(format!("secret-env={};id={};optional={}", e.name, e.id, e.optional));
        }
        // Not mounts, but kept with them so a step without any keeps its key.
        for u in &r.ulimits {
            out.push(format!("ulimit={};soft={};hard={}", u.name, u.soft, u.hard));
        }
        Ok(out)
    }

    /// What a mount's source is, for the key.
    fn source_key(&mut self, plan: &plan::Plan, from: &plan::Source, selector: &str, readonly: bool) -> Result<String, Stop> {
        let selected = copy::CopyAction { src: if selector.is_empty() { "/".into() } else { selector.to_owned() }, follow_symlink: true, ..copy::CopyAction::default() };
        Ok(match from {
            // A read-only mount gives the step only the content it selects,
            // so that is all the key needs, and a stage rebuilt with the same
            // output keeps the step cached.
            plan::Source::Stage(_) if readonly => format!("stage-content:{}", self.source_checksum(plan, from, &selected)?),
            plan::Source::Stage(i) => format!("stage:{}", self.stages.get(i).map(|s| s.key.to_string()).unwrap_or_default()),
            plan::Source::Scratch => "scratch".into(),
            plan::Source::Context => format!("context:{}", self.with_source(plan, from, |src| files::checksum(src, &selected, None))?),
            plan::Source::Prepared { base, actions, .. } => format!("{}+{actions:?}", self.source_key(plan, base, "", false)?),
            _ => return Err(Stop::Unsupported("RUN --mount from this source".into())),
        })
    }

    /// The sandbox's hostname (`BUILDKIT_SANDBOX_HOSTNAME`), empty for the
    /// default. A step can read it, so it is in a RUN's key too.
    fn hostname(&self) -> String {
        self.opts.build_args.get("BUILDKIT_SANDBOX_HOSTNAME").cloned().unwrap_or_default()
    }

    /// A cache id with `BUILDKIT_CACHE_MOUNT_NS` in front, as BuildKit
    /// names cache folders.
    fn cache_id(&self, id: &str) -> String {
        match self.opts.build_args.get("BUILDKIT_CACHE_MOUNT_NS").filter(|n| !n.is_empty()) {
            Some(ns) => format!("{ns}{id}"),
            None => id.to_owned(),
        }
    }

    /// The RUN's mounts as the step runner takes them.
    fn mounts(&mut self, plan: &plan::Plan, r: &plan::Run) -> Result<Vec<ports::Mount>, Stop> {
        let mut out = Vec::new();
        for m in &r.mounts {
            let layers_of = |d: &Self, s: &plan::Source| match s {
                plan::Source::Stage(i) => Some(d.stages.get(i).map(|s| s.layers.clone()).unwrap_or_default()),
                plan::Source::Scratch => Some(Vec::new()),
                _ => None,
            };
            let unsupported = || Stop::Unsupported(format!("RUN --mount=type={}", check::mount_kind(m)));
            let kind = match &m.kind {
                plan::MountKind::Tmpfs { size } if *size > 0 => ports::MountKind::TmpfsSized { bytes: *size as u64 },
                plan::MountKind::Tmpfs { .. } => ports::MountKind::Tmpfs,
                plan::MountKind::Cache { id, sharing } => {
                    // `uid=`, `gid=`, `mode=` come as a prepared folder on
                    // the source; `from=` as a stage to seed it with.
                    let (base, perms) = match &m.from {
                        plan::Source::Prepared { base, actions, .. } => {
                            let p = actions.iter().find_map(|a| match a {
                                plan::FileAction::Mkdir { mode, uid, gid, .. } => Some((*uid, *gid, *mode)),
                                _ => None,
                            });
                            (&**base, p)
                        }
                        other => (other, None),
                    };
                    let (uid, gid, mode) = perms.unwrap_or((0, 0, 0o755));
                    // Seeding from an empty tree is no seed.
                    let seed = match base {
                        plan::Source::Scratch => None,
                        s => Some((layers_of(self, s).ok_or_else(unsupported)?, if m.selector.is_empty() { "/".into() } else { m.selector.clone() })).filter(|(l, _)| !l.is_empty()),
                    };
                    // BuildKit keys a cache by its id and the ref it starts
                    // from (getRefCacheDir: `id:ref`): with uid=, gid=, mode=
                    // or from= it is another cache than the plain one.
                    let mut id = self.cache_id(id);
                    if perms.is_some() || seed.is_some() {
                        id = format!("{id}:{}", self.source_key(plan, &m.from, &m.selector, false)?);
                    }
                    // --no-cache empties each cache once, before its first use.
                    let prune_first = self.opts.no_cache && self.pruned.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone());
                    let sharing = match sharing {
                        plan::Sharing::Shared => ports::Sharing::Shared,
                        plan::Sharing::Private => ports::Sharing::Private,
                        plan::Sharing::Locked => ports::Sharing::Locked,
                    };
                    // `source=` selects the folder of the cache the step sees. With
                    // `uid=`, `gid=`, `mode=` the selector is the prepared folder's
                    // own, and with `from=` it names the seed's folder.
                    let path = if perms.is_none() && seed.is_none() { m.selector.trim_start_matches('/').to_owned() } else { String::new() };
                    ports::MountKind::CacheFolder { id, sharing, uid, gid, mode, seed, path, prune_first }
                }
                plan::MountKind::Bind => match &m.from {
                    // A bind in place would show what .dockerignore hides:
                    // BuildKit binds the context it was sent, filtered.
                    // Whether it hides anything is what the context's view
                    // read of it, beneath the context (never by path).
                    // So does one where the folder could gain a link the
                    // caller check never saw (Options::copy_context_binds).
                    plan::Source::Context => {
                        self.with_source(plan, &plan::Source::Context, |_| Ok(()))?;
                        // A context held as a tree has no host folder to
                        // bind: its files as a layer, as a filtered one.
                        let as_layer = self.opts.copy_context_binds || self.opts.context_tree.is_some() || self.context_view.as_ref().ok_or_else(unsupported)?.ignores();
                        if as_layer {
                            let layer = self.filtered_context(plan)?;
                            ports::MountKind::Bind { layers: vec![layer], path: convert::util::clean(&format!("/{}", m.selector)) }
                        } else {
                            let view = self.context_view.as_ref().ok_or_else(unsupported)?;
                            let (path, handle) = view.host_path(&m.selector)?.ok_or_else(unsupported)?;
                            ports::MountKind::HostBind { path, handle: Some(handle) }
                        }
                    }
                    // A RUN heredoc's script: its files as a layer of
                    // their own, mounted as BuildKit mounts its mkfile.
                    plan::Source::Prepared { base, actions, .. } if matches!(**base, plan::Source::Scratch) => {
                        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
                        let layer = self.ports.store.take_copy_layer(prepared_layer(actions, now))?.id;
                        ports::MountKind::Bind { layers: vec![layer], path: m.selector.clone() }
                    }
                    s => ports::MountKind::Bind { layers: layers_of(self, s).ok_or_else(unsupported)?, path: m.selector.clone() },
                },
                plan::MountKind::Secret { id, optional, uid, gid, mode } => match self.opts.secrets.get(id) {
                    Some(data) => ports::MountKind::Secret { data: ports::SecretBytes(data.clone()), uid: *uid, gid: *gid, mode: *mode },
                    None if *optional => continue,
                    None => return Err(Stop::Failed(BuildError::msg(format!("secret {id}: not found")))),
                },
                // BuildKit's MountableSSH: an id the client forwards is
                // mounted; one it does not is skipped unless `required`.
                plan::MountKind::Ssh { id, optional, uid, gid, mode } => {
                    let id = ssh_id(id);
                    match &self.opts.ssh_ids {
                        Some(ids) if ids.contains(&id) => ports::MountKind::SshAgent { id, uid: *uid, gid: *gid, mode: *mode },
                        _ if *optional => continue,
                        Some(_) => return Err(Stop::Failed(BuildError::msg(format!("unset ssh forward key {id}")))),
                        None => return Err(Stop::Failed(BuildError::msg(format!("no SSH key {id:?} forwarded from the client")))),
                    }
                }
            };
            out.push(ports::Mount { target: m.target.clone(), kind, read_only: m.readonly });
        }
        Ok(out)
    }

    fn run(&mut self, plan: &plan::Plan, vertex: usize, r: &plan::Run, st: &StageResult) -> Result<ports::NewLayer, Stop> {
        let mounts = self.mounts(plan, r)?;
        let mut env = r.env.clone();
        // Secrets as environment variables (`--mount=type=secret,env=`).
        for e in &r.secret_env {
            match self.opts.secrets.get(&e.id) {
                Some(v) => env.push(format!("{}={}", e.name, String::from_utf8_lossy(v))),
                None if e.optional => {}
                None => return Err(Stop::Failed(BuildError::msg(format!("secret {}: not found", e.id)))),
            }
        }
        // Both spellings of each proxy arg, as BuildKit's proxyEnvList
        // gives them.
        for name in ["http_proxy", "https_proxy", "ftp_proxy", "no_proxy", "all_proxy"] {
            if let Some(v) = r.proxy_env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v).filter(|v| !v.is_empty()) {
                env.push(format!("{}={v}", name.to_ascii_uppercase()));
                env.push(format!("{name}={v}"));
            }
        }
        let req = StepRequest {
            root_layers: st.layers.clone(),
            argv: r.args.clone(),
            env,
            user: r.user.clone(),
            workdir: r.cwd.clone(),
            network: match r.network {
                plan::Network::None => ports::Network::None,
                plan::Network::Default => ports::Network::Default,
                plan::Network::Host => ports::Network::Host,
            },
            mounts,
            hostname: self.hostname(),
            ulimits: r.ulimits.clone(),
            cancel: self.cancel.clone(),
            insecure: r.security == plan::Security::Insecure,
        };
        let on_event = &mut *self.on_event;
        let t = crate::timing::span("run");
        let outcome = self.ports.runner.run(req, &mut |stream: Stream, data: &[u8]| on_event(Event::Log { vertex, stream, data }));
        drop(t);
        // A step ended by the cancel is the cancel, whatever it exited with.
        if self.cancel.is_cancelled() {
            (self.on_event)(Event::Error { vertex, message: CANCELED });
            return Err(canceled());
        }
        let outcome = outcome?;
        let why = outcome.failure.clone().unwrap_or_else(|| format!("exit code: {}", outcome.exit_code));
        let failed = || BuildError::msg(format!("process {} did not complete successfully: {why}", convert::gofmt::quote(&r.args.join(" "))));
        if outcome.exit_code != 0 {
            let e = failed();
            (self.on_event)(Event::Error { vertex, message: &e.0 });
            return Err(e.into());
        }
        let folder = outcome.changes.ok_or_else(failed)?;
        let mode = if self.opts.no_cache && !self.opts.verify_layers && !self.opts.export_cache {
            match self.current_stage {
                Some(i) if !self.exported_stages.contains(&i) && self.ports.store.can_read_ephemeral_layers() => {
                    ports::StepLayerMode::Ephemeral
                }
                Some(_) => ports::StepLayerMode::Pipelined,
                None => ports::StepLayerMode::Persistent,
            }
        } else {
            ports::StepLayerMode::Persistent
        };
        let _t = crate::timing::span("step-layer");
        Ok(self.ports.store.take_step_layer_mode(folder, &st.layers, mode)?)
    }

    fn view(&self, st: &StageResult) -> Result<RootView, Error> {
        let times: Vec<&[ports::FolderTime]> = st.folder_times.iter().map(Vec::as_slice).collect();
        self.ports.store.root_view(&st.layers, &times, &self.work())
    }

    /// `rewrite-timestamp=true`: each layer this build made, written again
    /// with no time past the epoch (the exporter's epoch, else the
    /// build's), as a layer of its own; base layers stay as they are.
    fn rewrite_times(&mut self, built: &StageResult, vertex: usize) -> Result<StageResult, BuildError> {
        let epoch = match &self.opts.exporter_epoch {
            Some(e) if e.is_empty() => None,
            Some(e) => Some(e.parse::<i64>().map_err(|_| BuildError::msg(format!("invalid source-date-epoch {e}")))?),
            None => self.epoch(),
        };
        let Some(epoch) = epoch.filter(|_| self.opts.rewrite_timestamp) else { return Ok(built.clone()) };
        (self.on_event)(Event::Status { vertex, text: &format!("rewriting layers with source-date-epoch {epoch} ({})", convert::rfc3339(epoch)) });
        let mut out = built.clone();
        let mut rewritten_diff_ids: HashMap<Digest, Digest> = HashMap::new();
        for (i, l) in built.layers.iter().enumerate() {
            if built.created[i].is_none() {
                continue;
            }
            let store = self.ports.store;
            let old_diff_id = store.diff_id(l)?;
            let mut hash = layer::RewriteTimes::new(HashSink(sha2::Sha256::default()), epoch);
            store.read_layer(l, &mut hash)?;
            let diff_id = Digest::from_hash(&sha2::Digest::finalize(hash.finish().map_err(Error::from)?.0));
            if old_diff_id != diff_id {
                rewritten_diff_ids.insert(old_diff_id, diff_id.clone());
            }
            out.layers[i] = match store.find_layer(&diff_id)? {
                Some(id) => id,
                None => store.import_layer(&diff_id, &mut |w| {
                    let mut r = layer::RewriteTimes::new(w, epoch);
                    store.read_layer(l, &mut r)?;
                    r.finish()?;
                    Ok(())
                })?,
            };
        }
        if !rewritten_diff_ids.is_empty() {
            let mut traces = self.traces.lock().unwrap_or_else(|e| e.into_inner());
            for trace in traces.iter_mut() {
                if trace.in_target_chain
                    && let Some(old_layer) = &trace.entry.layer
                    && let Some(new_layer) = rewritten_diff_ids.get(old_layer)
                {
                    trace.entry.layer = Some(new_layer.clone());
                }
            }
        }
        Ok(out)
    }

    /// The image config with its layers and times, recorded in the store.
    fn export(&mut self, plan: &plan::Plan, built: &StageResult) -> Result<(Digest, Vec<Digest>), BuildError> {
        let began = Instant::now();
        let _t = crate::timing::span("export");
        let v = self.start("exporting to image");
        let mut image = plan.image.clone();
        let built = &self.rewrite_times(built, v)?;
        let mut diff_ids = Vec::with_capacity(built.layers.len());
        let mut parsed_diff_ids = Vec::with_capacity(built.layers.len());
        for l in &built.layers {
            let d = self.ports.store.diff_id(l)?;
            diff_ids.push(d.to_string());
            parsed_diff_ids.push(d);
        }
        if self.opts.verify_layers {
            for (l, made) in built.layers.iter().zip(&built.created) {
                if made.is_none() {
                    continue;
                }
                let want = self.ports.store.diff_id(l)?;
                let mut sink = HashSink(sha2::Sha256::default());
                self.ports.store.read_layer(l, &mut sink)?;
                let got = Digest::from_hash(&sha2::Digest::finalize(sink.0));
                if got != want {
                    let e = BuildError::msg(format!("layer {}: its tar hashes to {got}, recorded as {want}; the image is not recorded", l.0));
                    (self.on_event)(Event::Error { vertex: v, message: &e.0 });
                    return Err(e);
                }
            }
        }
        image.diff_ids = Some(diff_ids);
        fill_times(&mut image.history, &built.created);
        image.created = image.history.iter().rev().find_map(|h| h.created.clone());
        // With SOURCE_DATE_EPOCH no time is later than it (exporter
        // `patchImageConfig`, `normalizeLayersAndHistory`), except in an
        // image that is its base as it was: the build made nothing to date,
        // and the base's own times keep the base's config.
        if let Some(e) = self.epoch().filter(|_| !unchanged_base(plan)) {
            let epoch = convert::rfc3339(e);
            for h in &mut image.history {
                if h.created.as_ref().is_none_or(|c| time_after(c, &epoch)) {
                    h.created = Some(epoch.clone());
                }
            }
            image.created = Some(epoch);
        }
        // The moby exporter's first line; the layers already are in the
        // store, so there is nothing more to it here.
        (self.on_event)(Event::Status { vertex: v, text: "exporting layers" });
        let config = image.to_exported_json().into_bytes();
        let id = self.ports.store.record_image(ImageRecord { config, layers: built.layers.clone(), names: self.opts.tags.clone() })?;
        (self.on_event)(Event::Status { vertex: v, text: &format!("writing image {id}") });
        for t in &self.opts.tags {
            (self.on_event)(Event::Status { vertex: v, text: &format!("naming to {t}") });
        }
        self.done(v, began);
        Ok((id, parsed_diff_ids))
    }
}

/// A writer that only hashes.
struct HashSink(sha2::Sha256);

impl std::io::Write for HashSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(&mut self.0, b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// BuildKit's `normalizeLayersAndHistory`: a layer's entry gets the time
/// its layer was made; an entry with no layer gets the time of the first
/// new layer after a run of such entries, or else the one before.
/// The digests of what `COPY --from` selected in stages built before, by
/// [`Driver::stage_sum_key`], for every build of this process. Bounded;
/// the oldest goes first.
struct StageSums {
    sums: HashMap<String, String>,
    order: std::collections::VecDeque<String>,
}

const STAGE_SUMS: usize = 4096;

struct StageSumsLock(Mutex<StageSums>);

fn stage_sums() -> &'static StageSumsLock {
    static S: std::sync::OnceLock<StageSumsLock> = std::sync::OnceLock::new();
    S.get_or_init(|| StageSumsLock(Mutex::new(StageSums { sums: HashMap::new(), order: Default::default() })))
}

impl StageSumsLock {
    fn get(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).sums.get(key).cloned()
    }

    fn put(&self, key: String, digest: String) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if s.sums.insert(key.clone(), digest).is_none() {
            s.order.push_back(key);
        }
        while s.order.len() > STAGE_SUMS {
            if let Some(old) = s.order.pop_front() {
                s.sums.remove(&old);
            }
        }
    }
}

/// The target stage and every stage it is based on run no instruction, so
/// the image is a base image or scratch as it was.
fn unchanged_base(plan: &plan::Plan) -> bool {
    let mut stage = plan.target;
    while let Some(s) = plan.stages.get(stage) {
        if !s.steps.is_empty() {
            return false;
        }
        match s.base {
            plan::Base::Stage(base) => stage = base,
            _ => return true,
        }
    }
    false
}

fn fill_times(history: &mut [convert::image::History], layer_created: &[Option<String>]) {
    let mut li = 0;
    for h in history.iter_mut() {
        if !h.empty_layer {
            if h.created.is_none() {
                h.created = layer_created.get(li).cloned().flatten();
            }
            li += 1;
        }
    }
    let mut created = None;
    let mut missing = false;
    for h in history.iter() {
        if h.created.is_some() {
            created = h.created.clone();
            if missing {
                break;
            }
        } else {
            missing = true;
        }
    }
    missing = false;
    for h in history.iter_mut() {
        if h.created.is_some() {
            if missing {
                created = h.created.clone();
            }
        } else {
            missing = true;
            h.created = created.clone();
        }
    }
}

/// Whether RFC 3339 time `a` is after `b`, both UTC with `Z`: the fields
/// are fixed-width up to the seconds, then an optional fraction.
fn time_after(a: &str, b: &str) -> bool {
    let split = |t: &str| {
        let t = t.trim_end_matches('Z');
        let (whole, frac) = t.split_once('.').unwrap_or((t, ""));
        (whole.to_owned(), format!("{frac:0<9}"))
    };
    split(a) > split(b)
}

/// A missing source of a copy from scratch: `lstat /x: no such file or
/// directory`, as the file op reports it.
/// A base image's layers, the store's lacking ones imported a few at once:
/// each import's download, decompression and the store's own work run
/// beside the others rather than after them.
fn import_missing(ports: Ports<'_>, image: &ResolvedImage, mut layers: Vec<Option<LayerId>>) -> Result<Vec<LayerId>, Error> {
    const AT_ONCE: usize = 4;
    let mut missing: Vec<&LayerBlob> = Vec::new();
    for (blob, layer) in image.layers.iter().zip(&layers) {
        if layer.is_none() && !missing.iter().any(|m| m.diff_id == blob.diff_id) {
            missing.push(blob);
        }
    }
    let mut imported = HashMap::new();
    for batch in missing.chunks(AT_ONCE) {
        let results: Vec<Result<LayerId, Error>> = std::thread::scope(|scope| {
            // Every import starts before the first is joined.
            let imports: Vec<_> = batch
                .iter()
                .map(|blob| scope.spawn(move || ports.store.import_layer(&blob.diff_id, &mut |out| ports.images.fetch_layer(image, blob, out))))
                .collect();
            imports.into_iter().map(|import| import.join().unwrap_or_else(|_| Err(Error::Refused("a base layer import panicked".into())))).collect()
        });
        for (blob, result) in batch.iter().zip(results) {
            imported.insert(&blob.diff_id, result?);
        }
    }
    for (blob, layer) in image.layers.iter().zip(&mut layers) {
        if layer.is_none() {
            *layer = imported.get(&blob.diff_id).cloned();
        }
    }
    layers.into_iter().collect::<Option<Vec<_>>>().ok_or_else(|| Error::NotFound(format!("a layer of {}", image.reference)))
}

fn scratch_missing(e: Stop, src: &str) -> Stop {
    match e {
        Stop::Failed(BuildError(m, s)) if m.ends_with(": not found") => {
            let p = format!("/{}", src.trim_start_matches('/'));
            Stop::Failed(BuildError(format!("lstat {}: no such file or directory", convert::util::clean(&p)), s))
        }
        e => e,
    }
}

/// A source the copy rules could not find or follow, as BuildKit words a
/// failure of its content checksum: under the ids of the two snapshots it
/// read (a random pair there; here made from the step, so stable).
fn checksum_failed(e: Stop, key: &CacheKey, src: &str) -> Stop {
    match e {
        Stop::Failed(BuildError(m, s)) if m.ends_with(": not found") || m == "too many links" => {
            let id = |salt: &str| {
                let d = Digest::of(format!("{key}{salt}{src}").as_bytes());
                d.hex().bytes().take(25).map(|b| char::from(b"0123456789abcdefghijklmnopqrstuvwxyz"[usize::from(b) % 36])).collect::<String>()
            };
            Stop::Failed(BuildError(format!("failed to compute cache key: failed to calculate checksum of ref {}::{}: {m}", id("a"), id("b")), s))
        }
        e => e,
    }
}

/// Prepared files (a heredoc) as a layer: root's, the folders on the way
/// 0755, every time `now`, as BuildKit's mkfile and mkdir leave them.
fn prepared_layer(actions: &[plan::FileAction], now: i64) -> ports::CopyLayer {
    let mut entries: Vec<ports::CopyEntry> = Vec::new();
    let dir = |entries: &mut Vec<ports::CopyEntry>, rel: &str, mode: u32, uid: u32, gid: u32| {
        let mut at = String::new();
        let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
        for (i, part) in parts.iter().enumerate() {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(part);
            if !entries.iter().any(|e| e.path == at) {
                let (mode, uid, gid) = if i + 1 == parts.len() { (mode, uid, gid) } else { (0o755, 0, 0) };
                entries.push(ports::CopyEntry { path: at.clone(), mode, uid, gid, mtime: now, kind: ports::CopyKind::Dir, xattrs: Vec::new() });
            }
        }
    };
    for a in actions {
        match a {
            plan::FileAction::Mkdir { path, mode, uid, gid } => dir(&mut entries, path, *mode & 0o7777, *uid, *gid),
            plan::FileAction::Mkfile { path, mode, data } => {
                let rel = path.trim_matches('/');
                if let Some((parent, _)) = rel.rsplit_once('/') {
                    dir(&mut entries, parent, 0o755, 0, 0);
                }
                entries.push(ports::CopyEntry { path: rel.to_owned(), mode: *mode & 0o7777, uid: 0, gid: 0, mtime: now, kind: ports::CopyKind::File(ports::Content::Inline(data.clone())), xattrs: Vec::new() });
            }
        }
    }
    ports::CopyLayer { entries }
}

fn created_of(change: &str) -> Option<String> {
    change.lines().next()?.strip_prefix("created=").map(str::to_owned)
}

/// A step's cache record: `created=<time>`, and for a step whose layer
/// leaves out folders it changed the time of, a second line
/// `folder-times=<hex path>:<ns>,...`. The record is the step's, not the
/// layer's (two steps can make the same tar); older records have no
/// second line and read as no folder times, the tar's times.
fn config_change(created: &str, times: &[ports::FolderTime]) -> String {
    let mut out = format!("created={created}");
    if !times.is_empty() {
        let list: Vec<String> = times.iter().map(|t| format!("{}:{}", ports::hex(t.path.as_bytes()), t.mtime_ns)).collect();
        out.push_str(&format!("\nfolder-times={}", list.join(",")));
    }
    out
}

/// The folder times of a cache record ([`config_change`]). One that does
/// not read back gives none: the view then has the tar's times, never a
/// wrong one.
fn folder_times_of(change: &str) -> Vec<ports::FolderTime> {
    let Some(list) = change.lines().find_map(|l| l.strip_prefix("folder-times=")) else { return Vec::new() };
    let parse = |item: &str| {
        let (path, ns) = item.split_once(':')?;
        Some(ports::FolderTime { path: String::from_utf8(crate::cache::unhex(path)?).ok()?, mtime_ns: ns.parse().ok()? })
    };
    list.split(',').map(parse).collect::<Option<Vec<_>>>().unwrap_or_default()
}

/// Go's `time.Time` in JSON: RFC 3339 in UTC with the nanoseconds, trailing
/// zeros dropped.
pub(crate) fn go_time(secs: i64, nanos: u32) -> String {
    let base = convert::rfc3339(secs);
    if nanos == 0 {
        return base;
    }
    let frac = format!("{nanos:09}");
    format!("{}.{}Z", base.trim_end_matches('Z'), frac.trim_end_matches('0'))
}

/// A worker thread of [`Driver::build_stages`]: a driver of its own,
/// building the stages it is sent until its channel closes. A panic in one
/// stage fails that stage, where panics unwind.
fn spawn_worker<'s, 'env: 's, 'a: 'env>(s: &'s std::thread::Scope<'s, 'env>, plan: &'env plan::Plan, seed: Seed<'a>, tx: std::sync::mpsc::Sender<Msg>, index: usize) -> std::io::Result<Worker> {
    {
        let (jobs, inbox) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new().name("kiri-forge-stage".into()).stack_size(WORKER_STACK).spawn_scoped(s, move || {
            let events = tx.clone();
            let mut send = |e: Event<'_>| {
                let _ = events.send(Msg::Event(progress::OwnedEvent::of(&e)));
            };
            let mut d = seed.driver(&mut send);
            for job in inbox {
                d.stages.extend(job.deps);
                if d.context_view.is_none() {
                    d.context_view = job.context_view;
                }
                let task = job.task;
                let partial = job.partial;
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.run_task(plan, task, partial)))
                    .unwrap_or_else(|_| Err(Stop::Failed(BuildError::msg("the build stopped on an internal error"))));
                if r.is_err() {
                    d.cancel.cancel();
                }
                let reports = std::mem::take(&mut d.reports);
                if tx.send(Msg::Done { worker: index, task, result: r, reports, at: Instant::now() }).is_err() {
                    break;
                }
            }
        })?;
        Ok(Worker { jobs, busy: false, last: None })
    }
}

/// Whether stage `i`, or a stage it is built on or reads, reads the context.
/// Whether stage `i`, or a stage it is built on or reads, reads the
/// context. The stages are followed with a list: a chain may be long.
fn reads_context(plan: &plan::Plan, i: usize) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut todo = vec![i];
    let reads = |s: &plan::Source| matches!(s, plan::Source::Context);
    while let Some(i) = todo.pop() {
        if !seen.insert(i) {
            continue;
        }
        let st = &plan.stages[i];
        if st.steps.iter().any(|step| match &step.op {
            Some(plan::Op::Copy(c)) => c.actions.iter().any(|a| reads(&a.from)),
            Some(plan::Op::Run(r)) => r.mounts.iter().any(|m| reads(&m.from)),
            _ => false,
        }) {
            return true;
        }
        if let plan::Base::Stage(j) = st.base {
            todo.push(j);
        }
        todo.extend(check::dependencies(st));
    }
    false
}

/// The base image source the converter is given: it keeps what it
/// resolved, so the driver fetches the same image without asking again.
struct Remember<'a> {
    inner: &'a dyn ImageSource,
    seen: &'a Mutex<Vec<ResolvedImage>>,
}

impl ImageSource for Remember<'_> {
    fn resolve(&self, reference: &str, platform: &ports::Platform) -> Result<ResolvedImage, Error> {
        let r = self.inner.resolve(reference, platform)?;
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).push(r.clone());
        Ok(r)
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        self.inner.fetch_config(image)
    }

    fn fetch_layer(&self, image: &ResolvedImage, layer: &LayerBlob, out: &mut dyn std::io::Write) -> Result<(), Error> {
        self.inner.fetch_layer(image, layer, out)
    }

    fn fetch_url(&self, url: &str, out: &mut dyn std::io::Write) -> Result<ports::HttpReply, Error> {
        self.inner.fetch_url(url, out)
    }
}
