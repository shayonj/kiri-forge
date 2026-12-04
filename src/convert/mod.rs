//! From a parsed Dockerfile to the image config, history and build plan.
//!
//! This is BuildKit's Dockerfile-to-LLB conversion with the LLB left out:
//! the same stage resolution, argument and environment rules, step names,
//! history texts, errors and lint warnings, ending in a plan of native steps
//! (`plan`) instead of an LLB graph. The golden vectors in
//! `golden/vectors/convert.json` (in the builder test data) check this.
//!
//! Ported from BuildKit v0.33.1 (Apache-2.0)
//! `frontend/dockerfile/dockerfile2llb/convert.go` (and, in `dispatch.rs`,
//! `convert_copy.go`, `convert_runmount.go`, `convert_secrets.go`,
//! `convert_ssh.go`, `convert_runnetwork.go`, `convert_runsecurity.go`,
//! `convert_rundevice.go`), `platform.go`, `image.go`, `defaultshell.go`,
//! `validations.go` and the SOURCE_DATE_EPOCH parts of `epoch.go`.
//!
//! Base image configs come in through the core's base image source
//! ([`crate::ports::ImageSource`]); the converter reads configs only, never a
//! layer.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

mod dispatch;
pub mod envlist;
pub mod expose;
pub mod git;
pub mod gofmt;
pub mod image;
pub mod plan;
pub mod platform;
pub mod reference;
pub mod util;

use std::collections::{BTreeMap, BTreeSet};

use crate::dockerfile::instructions::{self, ArgCommand, Command, Instruction, KeyValuePairOptional, MetaArg};
use crate::dockerfile::linter::{self, LintConfig, LintWarning, Linter};
use crate::dockerfile::parser::{self, Error, Range};
use crate::dockerfile::shell::Lex;
use crate::ports::{self, ImageSource};

use envlist::EnvList;
use image::Image;
use platform::Platform;

/// What a build asks of the converter besides the Dockerfile.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `--build-arg` values.
    pub build_args: BTreeMap<String, String>,
    /// `--target`; empty for the last stage.
    pub target: String,
    /// `--label` values, put on the result image last.
    pub labels: BTreeMap<String, String>,
    /// `--platform`; None leaves the target to the build platform and lets
    /// a base image's own platform decide.
    pub platform: Option<Platform>,
    /// The platform the steps run on.
    pub build_platform: Platform,
    /// More than one platform asked for: step names carry the platform.
    pub multi_platform: bool,
    /// The context's `.dockerignore` patterns, for the CopyIgnoredFile check.
    pub dockerignore: Vec<String>,
    /// `--build-context` values by name as given (`base`, or
    /// `base::linux/amd64`): `docker-image://<ref>` or `local:<name>`.
    pub named_contexts: BTreeMap<String, String>,
    /// `force-network-mode`: the network of each stage's RUNs that do not
    /// name one (`--network`).
    pub network: plan::Network,
    /// `shm-size` in bytes: a tmpfs of that size on every RUN's /dev/shm.
    pub shm_size: i64,
    /// `ulimit`: every RUN's resource limits.
    pub ulimits: Vec<ports::Ulimit>,
    /// The main context's own time, for `SOURCE_DATE_EPOCH=context`: a URL
    /// context's `Last-Modified`, else its archive's newest file. None for
    /// a local folder, which has none.
    pub context_epoch: Option<i64>,
    /// Where a download read while planning (a SOURCE_DATE_EPOCH source)
    /// is spooled: the build's work folder. Empty: such a download is left
    /// to BuildKit, as with no network.
    pub work: std::path::PathBuf,
    /// The bounds of that download.
    pub fetch_limits: crate::fetch::Limits,
    /// The build's cancel: downloads, conversion between instructions and
    /// long substitutions stop once it is set.
    pub cancel: crate::ports::Cancel,
}

/// What a conversion gives: the plan or the error, and the lint warnings
/// raised either way.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub result: Result<plan::Plan, Error>,
    pub lint: Vec<LintWarning>,
    /// Base image references looked up, in lookup order.
    pub resolved: Vec<String>,
}

/// The most image lookups (a base, a `COPY --from` or mount image, a named
/// context image) one conversion makes; each is a resolve and a config.
pub const MAX_IMAGE_LOOKUPS: usize = 512;

/// The most rounds of ONBUILD triggers adding stages that resolving the
/// stages goes through. Each round reads the triggers of the images the
/// last one found; real chains end in one or two. An image whose trigger
/// copies from the image itself would add a stage every round, for good.
pub const MAX_ONBUILD_ROUNDS: usize = 16;

const EMPTY_IMAGE: &str = "scratch";
const NON_ENV_ARGS: [&str; 2] = ["BUILDKIT_SBOM_SCAN_CONTEXT", "BUILDKIT_SBOM_SCAN_STAGE"];

/// Converts a Dockerfile. Never panics on bad input: every failure is an
/// `Error` with BuildKit's text and locations.
pub fn convert(dockerfile: &[u8], opts: &Options, images: &dyn ImageSource) -> Outcome {
    let _limits = crate::dockerfile::limits::scope(Some(opts.cancel.clone()));
    let mut c = Converter::new(opts, images);
    let result = c.run(dockerfile);
    Outcome { result, lint: c.lint.warnings.clone(), resolved: c.resolved.clone() }
}

/// One command of a stage, with the stages it reads from.
#[derive(Debug, Clone)]
struct Cmd {
    command: Command,
    /// Per source (COPY --from, RUN mounts in order): the state it names.
    sources: Vec<Option<usize>>,
    is_onbuild: bool,
}

/// Where a state's filesystem starts.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Root {
    Unset,
    Scratch,
    Image(plan::ImageBase),
    Local(String),
}

/// The part of BuildKit's LLB state the steps read: environment, working
/// dir, user and platform.
#[derive(Debug, Clone, Default)]
struct LState {
    env: EnvList,
    dir: String,
    user: String,
}

#[derive(Debug, Clone, Default)]
struct Tracker {
    loc: Option<Vec<Range>>,
}

/// A stage being converted (`dispatchState`).
#[derive(Debug, Clone)]
struct DState {
    stage: instructions::Stage,
    stage_name: String,
    index: Option<usize>,
    platform: Option<Platform>,
    base: Option<usize>,
    /// Stages this one reads, with the location of the command that does
    /// (later commands replace earlier ones, as in upstream's map).
    deps: Vec<(usize, Vec<Range>)>,
    commands: Vec<Cmd>,
    ctx_paths: BTreeSet<String>,
    dispatched: bool,
    resolved: bool,
    on_build_init: bool,
    unregistered: bool,
    cmd_total: usize,
    cmd_index: usize,
    cmd_is_onbuild: bool,
    image: Image,
    build_args: Vec<KeyValuePairOptional>,
    workdir_set: bool,
    cmd: Tracker,
    entrypoint: Tracker,
    healthcheck: Tracker,
    st: LState,
    root: Root,
    steps: Vec<plan::Step>,
    /// The named context that replaces this whole stage (`FROM x AS name`
    /// with `--build-context name=...`), and its key with the platform.
    named: Option<(String, String)>,
    /// How many of `image.history`'s first entries are the base image's
    /// own (`dispatchState.baseImg`).
    base_history: usize,
}

impl DState {
    fn new(stage: instructions::Stage) -> DState {
        DState {
            stage_name: stage.name.clone(),
            stage,
            index: None,
            platform: None,
            base: None,
            deps: Vec::new(),
            commands: Vec::new(),
            ctx_paths: BTreeSet::new(),
            dispatched: false,
            resolved: false,
            on_build_init: false,
            unregistered: false,
            cmd_total: 0,
            cmd_index: 0,
            cmd_is_onbuild: false,
            image: Image::default(),
            build_args: Vec::new(),
            workdir_set: false,
            cmd: Tracker::default(),
            entrypoint: Tracker::default(),
            healthcheck: Tracker::default(),
            st: LState::default(),
            root: Root::Unset,
            steps: Vec::new(),
            named: None,
            base_history: 0,
        }
    }

    fn add_dep(&mut self, dep: usize, loc: Vec<Range>) {
        match self.deps.iter_mut().find(|(d, _)| *d == dep) {
            Some(e) => e.1 = loc,
            None => self.deps.push((dep, loc)),
        }
    }
}

struct Converter<'a> {
    opts: &'a Options,
    images: &'a dyn ImageSource,
    lint: Linter,
    resolved: Vec<String>,
    shlex: Lex,
    global_args: EnvList,
    build_args: BTreeMap<String, String>,
    target_platform: Platform,
    build_platforms: Vec<Platform>,
    implicit_target: bool,
    epoch: Option<String>,
    epoch_secs: Option<i64>,
    epoch_from_stage: Option<String>,
    proxy_env: BTreeMap<String, String>,
    states: Vec<DState>,
    by_name: BTreeMap<String, usize>,
    /// Every ARG declared before the first FROM, by name (`outline.allArgs`).
    all_meta_args: BTreeSet<String>,
    /// `.dockerignore` as a matcher, when it has patterns; the error of a
    /// pattern that does not compile, which fails the build when the
    /// stages are dispatched (dispatchStages).
    ignore: Option<crate::context::PatternMatcher>,
    ignore_error: Option<String>,
    context_lookups: Vec<String>,
    /// Image lookups made so far ([`MAX_IMAGE_LOOKUPS`]).
    lookups: usize,
    /// Instructions to dispatch, ONBUILD triggers included
    /// ([`crate::dockerfile::limits::MAX_INSTRUCTIONS`]).
    instructions: usize,
}

/// What SOURCE_DATE_EPOCH resolved to.
enum Epoch {
    Secs(i64),
    /// No time: none given, `context` for a local folder, a download that
    /// is no archive.
    None,
    /// A source stage this builder leaves to BuildKit.
    FromStage,
}

/// A writer that hashes what goes through it.
struct Hashed<W> {
    inner: W,
    sha: sha2::Sha256,
}

impl<W: std::io::Write> std::io::Write for Hashed<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest as _;
        let n = self.inner.write(b)?;
        self.sha.update(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A download ended by one of the build's bounds (its size, its time, the
/// build's cancel), not by the server or the network.
fn is_bound(e: &ports::Error) -> bool {
    let m = e.to_string();
    m == crate::fetch::CANCELED || m.starts_with("the download ")
}

/// Go's `parser.WithLocation` on a plain message.
fn err_at(message: impl Into<String>, loc: &[Range]) -> Error {
    Error::new(message).with_location(loc.to_vec())
}

/// `errors.Wrap`: the text in front, the locations kept.
fn wrap(e: Error, prefix: &str) -> Error {
    Error { message: format!("{prefix}: {}", e.message), locations: e.locations }
}

/// `parser.SetLocation`: replaces the locations with this one.
fn set_location(mut e: Error, loc: &[Range]) -> Error {
    e.locations = vec![loc.to_vec()];
    e
}

/// RFC 3339 in UTC for Unix seconds, as Go's `time.Time` marshals.
pub(crate) fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil-from-days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

impl<'a> Converter<'a> {
    fn new(opts: &'a Options, images: &'a dyn ImageSource) -> Converter<'a> {
        // buildPlatformOpt
        let build_platforms = vec![opts.build_platform.clone()];
        let (target_platform, implicit_target) = match &opts.platform {
            Some(p) => (p.clone(), false),
            None => (build_platforms[0].clone(), true),
        };
        Converter {
            opts,
            images,
            lint: Linter::new(LintConfig::default()),
            resolved: Vec::new(),
            shlex: Lex::new('\\'),
            global_args: EnvList::default(),
            build_args: opts.build_args.clone(),
            target_platform,
            build_platforms,
            implicit_target,
            epoch: None,
            epoch_secs: None,
            epoch_from_stage: None,
            proxy_env: proxy_env_from_build_args(&opts.build_args),
            states: Vec::new(),
            by_name: BTreeMap::new(),
            all_meta_args: BTreeSet::new(),
            context_lookups: Vec::new(),
            lookups: 0,
            instructions: 0,
            ignore: Some(&opts.dockerignore).filter(|p| !p.is_empty()).and_then(|p| crate::context::PatternMatcher::new(p).ok()),
            ignore_error: Some(&opts.dockerignore).filter(|p| !p.is_empty()).and_then(|p| crate::context::PatternMatcher::new(p).err()).map(|e| e.to_string()),
        }
    }

    fn run(&mut self, dt: &[u8]) -> Result<plan::Plan, Error> {
        if dt.is_empty() {
            return Err(Error::new("the Dockerfile cannot be empty"));
        }
        // newRuleLinter
        // The BUILDKIT_DOCKERFILE_CHECK build arg replaces `# check=`
        // (dockerui's LinterConfig).
        let config = match self.opts.build_args.get("BUILDKIT_DOCKERFILE_CHECK") {
            Some(v) => linter::parse_lint_options(v).map_err(|e| Error::new(format!("failed to parse build-arg:BUILDKIT_DOCKERFILE_CHECK: {e}")))?,
            None => {
                let check = crate::dockerfile::directives::parse_directive("check", dt).map(|d| d.value).unwrap_or_default();
                linter::parse_lint_options(&check).map_err(|e| Error::new(format!("failed to parse check options: {e}")))?
            }
        };
        self.lint = Linter::new(config);

        let parsed = parser::parse(dt)?;
        for w in &parsed.warnings {
            if w.url == linter::NO_EMPTY_CONTINUATION.url {
                self.lint.run(&linter::NO_EMPTY_CONTINUATION, vec![w.location], Some(linter::msg::no_empty_continuation()));
            }
        }
        let df = instructions::parse(&parsed.ast, &mut self.lint)?;
        if df.stages.is_empty() {
            return Err(Error::new("dockerfile contains no stages to build"));
        }
        use crate::dockerfile::limits::{MAX_INSTRUCTIONS, MAX_STAGES};
        if df.stages.len() > MAX_STAGES {
            return Err(Error::new(format!("the Dockerfile has too many stages: {}, more than {MAX_STAGES}", df.stages.len())));
        }
        let instructions = df.meta_args.len() + df.stages.iter().map(|s| 1 + s.commands.len()).sum::<usize>();
        if instructions > MAX_INSTRUCTIONS {
            return Err(Error::new(format!("the Dockerfile has too many instructions: {instructions}, more than {MAX_INSTRUCTIONS}")));
        }
        self.instructions = instructions;
        self.validate_stage_names(&df.stages);
        self.validate_command_casing(&df.stages);
        self.shlex = Lex::new(parsed.escape_token);

        let target_name = if self.opts.target.is_empty() { df.stages[df.stages.len() - 1].name.clone() } else { self.opts.target.clone() };
        let defaults = self.default_args(&target_name);
        self.validate_base_images_with_default_args(&df.stages, &defaults, &df.meta_args);
        let (global, all) = build_meta_args(defaults, &self.shlex, &df.meta_args, &self.opts.build_args)?;
        self.global_args = global;
        self.all_meta_args = all;

        let sde = match self.build_args.get("SOURCE_DATE_EPOCH") {
            Some(v) => Some(v.clone()),
            None => self.global_args.value("SOURCE_DATE_EPOCH").filter(|v| !v.is_empty()).map(str::to_string),
        };
        if let Some(v) = sde {
            let secs = match self.resolve_source_date_epoch(&v, &df.stages)? {
                Epoch::Secs(t) => Some(t),
                Epoch::None => None,
                Epoch::FromStage => {
                    self.epoch_from_stage = Some(v.clone());
                    None
                }
            };
            self.epoch_secs = secs;
            self.epoch = secs.map(rfc3339);
            let formatted = secs.map(|s| s.to_string()).unwrap_or_default();
            if self.build_args.contains_key("SOURCE_DATE_EPOCH") {
                if formatted.is_empty() {
                    self.build_args.remove("SOURCE_DATE_EPOCH");
                } else {
                    self.build_args.insert("SOURCE_DATE_EPOCH".into(), formatted.clone());
                }
            }
            if self.global_args.value("SOURCE_DATE_EPOCH").is_some() {
                if formatted.is_empty() {
                    self.global_args.delete("SOURCE_DATE_EPOCH");
                } else {
                    self.global_args.add_or_replace("SOURCE_DATE_EPOCH", &formatted);
                }
            }
        }

        self.build_dispatch_states(df.stages)?;
        let target = self.resolve_target()?;
        self.build_stage_dependency_graph()?;
        let reachable = self.resolve_stages(target)?;
        // Triggers (from the Dockerfile and from base images) may have added
        // dependencies: the final graph is checked again before anything is
        // dispatched or built.
        self.validate_circular_dependency(true)?;
        let ctx_paths = self.dispatch_stages(&reachable)?;
        self.finalize_result_image(target)?;
        Ok(self.make_plan(target, &reachable, ctx_paths))
    }

    fn default_args(&self, target: &str) -> EnvList {
        let bp = &self.build_platforms[0];
        let tp = &self.target_platform;
        let target = if target.is_empty() { "default" } else { target };
        let mut env = EnvList::default();
        for (k, v) in [
            ("BUILDPLATFORM", platform::format(bp)),
            ("BUILDOS", bp.os.clone()),
            ("BUILDOSVERSION", bp.os_version.clone()),
            ("BUILDARCH", bp.architecture.clone()),
            ("BUILDVARIANT", bp.variant.clone()),
            ("TARGETPLATFORM", platform::format_all(tp)),
            ("TARGETOS", tp.os.clone()),
            ("TARGETOSVERSION", tp.os_version.clone()),
            ("TARGETARCH", tp.architecture.clone()),
            ("TARGETVARIANT", tp.variant.clone()),
            ("TARGETSTAGE", target.to_string()),
        ] {
            let v = self.opts.build_args.get(k).cloned().unwrap_or(v);
            env.add_or_replace(k, &v);
        }
        env
    }

    fn validate_stage_names(&mut self, stages: &[instructions::Stage]) {
        let mut seen = BTreeSet::new();
        for s in stages {
            if s.name.is_empty() {
                continue;
            }
            if s.name == "context" || s.name == "scratch" {
                self.lint.run(&linter::RESERVED_STAGE_NAME, s.location.clone(), Some(linter::msg::reserved_stage_name(&s.name)));
            }
            if !seen.insert(s.name.clone()) {
                self.lint.run(&linter::DUPLICATE_STAGE_NAME, s.location.clone(), Some(linter::msg::duplicate_stage_name(&s.name)));
            }
        }
    }

    fn validate_command_casing(&mut self, stages: &[instructions::Stage]) {
        let consistent = |s: &str| s == s.to_lowercase() || s == s.to_uppercase();
        let (mut lower, mut upper) = (0, 0);
        let mut count = |s: &str| {
            if consistent(s) {
                if s == s.to_lowercase() {
                    lower += 1;
                } else {
                    upper += 1;
                }
            }
        };
        for s in stages {
            count(&s.orig_cmd);
            for c in &s.commands {
                count(&c.info.name);
            }
        }
        let majority_lower = lower > upper;
        let check = |name: &str, loc: &[Range], lint: &mut Linter| {
            let correct = if majority_lower && name.to_lowercase() != name {
                "lowercase"
            } else if !majority_lower && name.to_uppercase() != name {
                "uppercase"
            } else {
                return;
            };
            lint.run(&linter::CONSISTENT_INSTRUCTION_CASING, loc.to_vec(), Some(linter::msg::consistent_instruction_casing(name, correct)));
        };
        for s in stages {
            check(&s.orig_cmd, &s.location, &mut self.lint);
            for c in &s.commands {
                check(&c.info.name, &c.info.location, &mut self.lint);
            }
        }
    }

    fn validate_base_images_with_default_args(&mut self, stages: &[instructions::Stage], defaults: &EnvList, metas: &[MetaArg]) {
        let Ok((args, _)) = build_meta_args(defaults.clone(), &self.shlex, metas, &BTreeMap::new()) else { return };
        for s in stages {
            let Ok(m) = self.shlex.process_word_with_matches(&s.base_name, &args) else { return };
            if reference::parse_normalized_named(&m.result).is_err() {
                self.lint.run(&linter::INVALID_DEFAULT_ARG_IN_FROM, s.location.clone(), Some(linter::msg::invalid_default_arg_in_from(&s.base_name)));
            }
        }
    }

    /// `resolveSourceDateEpochValue`: a number, `context` (the time the
    /// driver read from a URL context, none for a folder) or a source
    /// stage (checked, no time).
    fn resolve_source_date_epoch(&self, v: &str, stages: &[instructions::Stage]) -> Result<Epoch, Error> {
        if v.is_empty() {
            return Ok(Epoch::None);
        }
        let digits = v.strip_prefix(['+', '-']).unwrap_or(v);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = v.parse::<i64>() {
                return Ok(Epoch::Secs(n));
            }
        if v == "context" {
            return Ok(self.opts.context_epoch.map_or(Epoch::None, Epoch::Secs));
        }
        // A named context first, as BuildKit's client looks it up: a URL's
        // download gives its time; an image or a folder has none.
        if let Some((_, input)) = self.named_context(v, None)? {
            if git::is_http_source(&input) {
                return Ok(self.epoch_of_download(&input, "").map_err(|e| err_at(e, &[]))?.unwrap_or(Epoch::FromStage));
            }
            return Ok(Epoch::None);
        }
        for s in stages {
            if !s.name.eq_ignore_ascii_case(v) {
                continue;
            }
            let mut args = self.global_args.clone();
            args.delete("SOURCE_DATE_EPOCH");
            let add = self.check_epoch_stage(s, &args).map_err(|e| err_at(e, &s.location))?;
            let got = match add {
                Some((url, checksum)) => self.epoch_of_download(&url, &checksum).map_err(|e| err_at(e, &s.location))?,
                None => None,
            };
            return Ok(got.unwrap_or(Epoch::FromStage));
        }
        Err(Error::new(format!("invalid SOURCE_DATE_EPOCH: {v}")))
    }

    /// `sourceDateEpochStageSource`: the stage's one ADD, as an HTTP URL and
    /// its `--checksum`, both expanded with the stage's ARGs. None for
    /// anything else (a Git source, or what BuildKit refuses there with
    /// its own error), which BuildKit resolves.
    fn check_epoch_stage(&self, stage: &instructions::Stage, args: &EnvList) -> Result<Option<(String, String)>, String> {
        let (base, _) = self.shlex.process_word(&stage.base_name, args).map_err(|e| format!("failed to process source stage base name {}: {e}", gofmt::quote(&stage.base_name)))?;
        if base != EMPTY_IMAGE {
            return Err("SOURCE_DATE_EPOCH stage must use FROM scratch".into());
        }
        let mut env = args.clone();
        let mut add: Option<Option<(String, String)>> = None;
        for c in &stage.commands {
            match &c.instruction {
                // applySourceDateEpochStageArgs
                Instruction::Arg(a) => {
                    for kv in &a.args {
                        if let Some(v) = self.opts.build_args.get(&kv.key) {
                            env.add_or_replace(&kv.key, v);
                        } else if let Some(d) = &kv.value {
                            let Ok((v, _)) = self.shlex.process_word(d, &env) else { return Ok(None) };
                            env.add_or_replace(&kv.key, &v);
                        }
                    }
                }
                Instruction::Add(a) => {
                    if add.is_some() {
                        return Err("SOURCE_DATE_EPOCH stage must contain exactly one remote ADD".into());
                    }
                    add = Some((|| {
                        let [src] = a.sources.source_paths.as_slice() else { return None };
                        if !a.sources.source_contents.is_empty() {
                            return None;
                        }
                        let (src, _) = self.shlex.process_word(src, &env).ok()?;
                        let (checksum, _) = self.shlex.process_word(&a.checksum, &env).ok()?;
                        git::is_http_source(&src).then_some((src, checksum))
                    })());
                }
                _ => return Err(format!("SOURCE_DATE_EPOCH stage does not meet source-only requirements: unsupported {} instruction", c.info.name)),
            }
        }
        match add {
            Some(a) => Ok(a),
            None => Err("SOURCE_DATE_EPOCH stage must contain exactly one remote ADD".into()),
        }
    }

    /// `resolveSourceDateEpochFromState` for an HTTP source: the
    /// `Last-Modified` it is sent with, else the newest regular file of the
    /// archive it is, else no time. None where BuildKit would fail or this
    /// builder cannot read it (no network, an error status, a checksum
    /// that does not match, bzip2 or xz): BuildKit then resolves it.
    ///
    /// The body is spooled to a private file in the build's work folder
    /// and read from there, within the build's download bounds; a bound
    /// passed (size, time, cancel) fails the build.
    fn epoch_of_download(&self, url: &str, checksum: &str) -> Result<Option<Epoch>, String> {
        use sha2::Digest as _;
        use std::io::{Seek as _, Write as _};
        if self.opts.work.as_os_str().is_empty() {
            return Ok(None);
        }
        let Ok((spool, file)) = crate::private::file(&self.opts.work, "kiri-epoch-download") else { return Ok(None) };
        let mut out = Hashed { inner: std::io::BufWriter::new(file), sha: sha2::Sha256::new() };
        let reply = match crate::fetch::fetch_bounded(self.images, url, &mut out, &self.opts.fetch_limits, &self.opts.cancel) {
            Ok(r) => r,
            Err(e) if is_bound(&e) => return Err(e.to_string()),
            Err(_) => return Ok(None),
        };
        if !(200..300).contains(&reply.status) {
            return Ok(None);
        }
        let got: String = out.sha.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !checksum.is_empty() && checksum.strip_prefix("sha256:") != Some(got.as_str()) {
            return Ok(None);
        }
        if let Some(t) = reply.last_modified.as_deref().and_then(crate::build::http_time) {
            return Ok(Some(Epoch::Secs(t)));
        }
        let Ok(mut file) = out.inner.into_inner() else { return Ok(None) };
        if file.flush().and_then(|()| file.rewind()).is_err() {
            return Ok(None);
        }
        let r = crate::copy::archive_max_time(file);
        drop(spool);
        Ok(match r {
            Ok(Some(t)) => Some(Epoch::Secs(t)),
            Ok(None) => Some(Epoch::None),
            Err(_) => None,
        })
    }

    fn arg_keys_for_from(&self) -> Vec<String> {
        let mut keys: BTreeSet<String> = self.all_meta_args.clone();
        keys.extend(self.global_args.key_list());
        keys.into_iter().collect()
    }

    fn report_unused_from_args(&mut self, unmatched: &BTreeSet<String>, loc: &[Range]) {
        let keys = self.arg_keys_for_from();
        for arg in unmatched {
            if keys.contains(arg) {
                continue;
            }
            let s = util::suggest(arg, &keys, true).unwrap_or_default();
            self.lint.run(&linter::UNDEFINED_ARG_IN_FROM, loc.to_vec(), Some(linter::msg::undefined_arg_in_from(arg, &s)));
        }
    }

    fn add_state(&mut self, mut ds: DState) -> usize {
        if let Some(&b) = self.by_name.get(&ds.stage.base_name) {
            ds.base = Some(b);
        }
        if !ds.stage.name.is_empty() {
            self.by_name.insert(ds.stage.name.to_lowercase(), self.states.len());
        }
        self.states.push(ds);
        self.states.len() - 1
    }

    fn find_by_name(&self, name: &str) -> Option<usize> {
        self.by_name.get(&name.to_lowercase()).copied()
    }

    fn names(&self) -> Vec<String> {
        self.states.iter().filter(|s| !s.stage_name.is_empty()).map(|s| s.stage_name.clone()).collect()
    }

    fn build_dispatch_states(&mut self, stages: Vec<instructions::Stage>) -> Result<(), Error> {
        for (i, mut st) in stages.into_iter().enumerate() {
            crate::dockerfile::limits::check().map_err(|e| err_at(e, &st.location))?;
            let cfg = self.lint.config.for_comments(&st.comments);
            let res = self.shlex.process_word_with_matches(&st.base_name, &self.global_args);
            if let Ok(m) = &res {
                self.report_unused_from_args_with(&cfg, &m.unmatched, &st.location);
            }
            let m = res.map_err(|e| err_at(e, &st.location))?;
            if m.result.is_empty() {
                return Err(err_at(format!("base name ({}) should not be blank", st.base_name), &st.location));
            }
            st.base_name = m.result;
            let mut ds = DState::new(st);
            ds.index = Some(i);
            if !ds.stage.platform.is_empty() {
                let raw = ds.stage.platform.clone();
                let loc = ds.stage.location.clone();
                let pm = self.shlex.process_word_with_matches(&raw, &self.global_args);
                if let Ok(m) = &pm {
                    self.report_unused_from_args_with(&cfg, &m.unmatched, &loc);
                    // RedundantTargetPlatform
                    if m.matched.len() == 1 && m.unmatched.is_empty() && m.matched.contains("TARGETPLATFORM") && self.global_args.value("TARGETPLATFORM") == Some(m.result.as_str()) {
                        self.lint.run_with(&cfg, &linter::REDUNDANT_TARGET_PLATFORM, loc.clone(), Some(linter::msg::redundant_target_platform(&raw)));
                    }
                    // FromPlatformFlagConstDisallowed
                    if m.matched.is_empty() && m.unmatched.is_empty()
                        && let Ok(p) = platform::parse(&m.result)
                            && !ds.stage.name.contains(&p.os) && !ds.stage.name.contains(&p.architecture) {
                                self.lint.run_with(&cfg, &linter::FROM_PLATFORM_FLAG_CONST_DISALLOWED, loc.clone(), Some(linter::msg::from_platform_flag_const_disallowed(&m.result)));
                            }
                }
                let m = match pm {
                    Ok(m) => m,
                    Err(e) => return Err(err_at(format!("failed to process arguments for platform : {e}"), &loc)),
                };
                let keys = self.global_args.key_list();
                let suggest_any = |msg: String| {
                    for k in &m.unmatched {
                        if let Some(s) = util::suggest(k, &keys, true) {
                            return format!("{msg} (did you mean {s}?)");
                        }
                    }
                    msg
                };
                if m.result.is_empty() {
                    return Err(err_at(suggest_any(format!("empty platform value from expression {raw}")), &loc));
                }
                match platform::parse(&m.result) {
                    Ok(p) => ds.platform = Some(p),
                    Err(e) => {
                        let inner = Error { message: suggest_any(e), locations: vec![loc.clone()] };
                        return Err(wrap(inner, &format!("failed to parse platform {raw}")).with_location(loc));
                    }
                }
            }
            if !ds.stage.name.is_empty()
                && let Some(nc) = self.named_context(&ds.stage.name.clone(), ds.platform.as_ref())?
            {
                ds.named = Some(nc);
                let idx = self.add_state(ds);
                // the context is the stage: no base, no commands of its own
                self.states[idx].base = None;
                continue;
            }
            if ds.stage.name.is_empty() {
                ds.stage_name = format!("stage-{i}");
            }
            let idx = self.add_state(ds);
            let d = &mut self.states[idx];
            let mut total = usize::from(d.stage.base_name != EMPTY_IMAGE && d.base.is_none());
            for c in &d.stage.commands {
                if matches!(c.instruction, Instruction::Add(_) | Instruction::Copy(_) | Instruction::Run(_) | Instruction::Workdir(_)) {
                    total += 1;
                }
            }
            d.cmd_total = total;
        }
        Ok(())
    }

    fn report_unused_from_args_with(&mut self, cfg: &LintConfig, unmatched: &BTreeSet<String>, loc: &[Range]) {
        let saved = std::mem::replace(&mut self.lint.config, cfg.clone());
        self.report_unused_from_args(unmatched, loc);
        self.lint.config = saved;
    }

    fn resolve_target(&self) -> Result<usize, Error> {
        if self.opts.target.is_empty() {
            return Ok(self.states.len() - 1);
        }
        self.find_by_name(&self.opts.target)
            .ok_or_else(|| Error::new(util::wrap_suggest(format!("target stage {} could not be found", gofmt::quote(&self.opts.target)), &self.opts.target, &self.names(), true)))
    }

    /// `toCommand`: finds the stages a command reads, adding images named
    /// by `COPY --from` or a mount as states of their own.
    fn command_of(&mut self, command: Command) -> Result<Cmd, Error> {
        let mut cmd = Cmd { command, sources: Vec::new(), is_onbuild: false };
        let loc = cmd.command.info.location.clone();
        if let Instruction::Copy(c) = &cmd.command.instruction
            && !c.from.is_empty() {
                let from = c.from.clone();
                let m = self.shlex.process_word_with_matches(&from, &crate::dockerfile::shell::NoEnv).map_err(Error::new)?;
                if m.result != from {
                    return Err(Error::new("variable expansion is not supported for --from, define a new stage with FROM using ARG from global scope as a workaround"));
                }
                let src = match parse_go_int(&from) {
                    Some(i) => {
                        if i < 0 || i as usize >= self.states.len() {
                            return Err(Error::new(format!("invalid stage index {i}")));
                        }
                        i as usize
                    }
                    None => match self.find_by_name(&from) {
                        Some(s) => s,
                        None => self.unregistered(&from, loc.clone()),
                    },
                };
                cmd.sources = vec![Some(src)];
            }
        if let Instruction::Run(r) = &cmd.command.instruction {
            let froms: Vec<String> = r.mounts.iter().map(|m| if m.from.is_empty() { EMPTY_IMAGE.to_string() } else { m.from.clone() }).collect();
            cmd.sources = froms.iter().map(|f| Some(self.find_by_name(f).unwrap_or_else(|| self.unregistered(f, Vec::new())))).collect();
        }
        // Every image a source names is a state of its own.
        let most = crate::dockerfile::limits::MAX_STAGES * 4;
        if self.states.len() > most {
            return Err(Error::new(format!("the Dockerfile names too many stages and images: more than {most}")));
        }
        Ok(cmd)
    }

    /// A state for an image (or scratch) only named as a source. It is added
    /// to the list when the command that names it is registered.
    fn unregistered(&mut self, base: &str, loc: Vec<Range>) -> usize {
        let st = instructions::Stage { base_name: base.to_string(), location: loc, ..instructions::Stage::default() };
        let mut ds = DState::new(st);
        ds.unregistered = true;
        // upstream adds it (addState) right after; the base lookup by name
        // finds nothing for an image reference
        self.states.push(ds);
        self.states.len() - 1
    }

    fn build_stage_dependency_graph(&mut self) -> Result<(), Error> {
        let mut i = 0;
        while i < self.states.len() {
            crate::dockerfile::limits::check().map_err(Error::new)?;
            let cmds = self.states[i].stage.commands.clone();
            let mut out = Vec::with_capacity(cmds.len());
            for c in cmds {
                let loc = c.info.location.clone();
                let cmd = self.command_of(c)?;
                for s in cmd.sources.iter().flatten() {
                    self.states[i].add_dep(*s, loc.clone());
                }
                out.push(cmd);
            }
            self.states[i].commands = out;
            i += 1;
        }
        self.validate_circular_dependency(false)?;
        if self.states.len() == 1 {
            self.states[0].stage_name.clear();
        }
        Ok(())
    }

    /// `with_base`: the stages built on others count as reading them too.
    /// Before ONBUILD triggers are read a base is always an earlier stage
    /// and cannot close a cycle; a trigger can add a dependency on a later
    /// one, so the final graph is checked with both.
    fn validate_circular_dependency(&self, with_base: bool) -> Result<(), Error> {
        let edges: Vec<Vec<(usize, Vec<Range>)>> = self
            .states
            .iter()
            .map(|s| {
                let mut e = s.deps.clone();
                if let Some(b) = s.base.filter(|b| with_base && !e.iter().any(|(d, _)| d == b)) {
                    e.push((b, s.stage.location.clone()));
                }
                e
            })
            .collect();
        /// Upstream's recursive `visit`, with the path followed kept as a
        /// list: a chain of stages may be of any length.
        fn visit(states: &[Vec<(usize, Vec<Range>)>], start: usize, visited: &mut BTreeSet<usize>, path: &mut BTreeSet<usize>) -> Option<Vec<Vec<Range>>> {
            if !visited.insert(start) {
                return None;
            }
            path.insert(start);
            // each stage on the path and how many of its deps are looked at
            let mut frames = vec![(start, 0usize)];
            // the locations of the deps followed, one per stage below the first
            let mut locs: Vec<Vec<Range>> = Vec::new();
            while let Some((s, k)) = frames.last_mut() {
                let s = *s;
                let Some((dep, loc)) = states.get(s).and_then(|e| e.get(*k)) else {
                    path.remove(&s);
                    frames.pop();
                    locs.pop();
                    continue;
                };
                *k += 1;
                if path.contains(dep) {
                    let mut cycle = locs.clone();
                    cycle.push(loc.clone());
                    return Some(cycle);
                }
                if visited.insert(*dep) {
                    path.insert(*dep);
                    locs.push(loc.clone());
                    frames.push((*dep, 0));
                }
            }
            None
        }
        let mut visited = BTreeSet::new();
        let mut path = BTreeSet::new();
        for (s, state) in self.states.iter().enumerate() {
            if let Some(cmds) = visit(&edges, s, &mut visited, &mut path) {
                let mut e = Error::new(format!("circular dependency detected on stage: {}", state.stage_name));
                for l in cmds {
                    e = e.with_location(l);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    fn all_reachable(&self, target: usize) -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        let mut todo = vec![target];
        while let Some(s) = todo.pop() {
            if !out.insert(s) {
                continue;
            }
            if let Some(b) = self.states[s].base {
                todo.push(b);
            }
            todo.extend(self.states[s].deps.iter().map(|(d, _)| *d));
        }
        out
    }

    /// Counts one image lookup: past [`MAX_IMAGE_LOOKUPS`], or with the
    /// build cancelled, the error instead.
    fn count_lookup(&mut self) -> Result<(), Error> {
        crate::dockerfile::limits::check().map_err(Error::new)?;
        self.lookups += 1;
        if self.lookups > MAX_IMAGE_LOOKUPS {
            return Err(Error::new(format!("the Dockerfile needs too many image lookups: more than {MAX_IMAGE_LOOKUPS}")));
        }
        Ok(())
    }

    fn resolve_stages(&mut self, target: usize) -> Result<BTreeSet<usize>, Error> {
        for round in 0.. {
            crate::dockerfile::limits::check().map_err(Error::new)?;
            if round > MAX_ONBUILD_ROUNDS {
                let loc = self.states[target].stage.location.clone();
                return Err(err_at(format!("ONBUILD triggers keep adding stages: more than {MAX_ONBUILD_ROUNDS} rounds (an image's trigger may name the image itself)"), &loc));
            }
            let reachable = self.resolve_reachable_stages(target)?;
            let mut new_deps = false;
            for &d in &reachable {
                self.init_state(d)?;
                let mut onbuilds = self.states[d].image.config.on_build.clone();
                if let (Some(b), false) = (self.states[d].base, self.states[d].on_build_init) {
                    for c in &self.states[b].commands {
                        if let Instruction::Onbuild(o) = &c.command.instruction {
                            onbuilds.push(o.expression.clone());
                        }
                    }
                    self.states[d].on_build_init = true;
                }
                if !onbuilds.is_empty() {
                    let loc = self.states[d].stage.location.clone();
                    if self.init_on_build_triggers(d, &onbuilds).map_err(|e| set_location(e, &loc))? {
                        new_deps = true;
                    }
                    self.states[d].image.config.on_build.clear();
                }
            }
            if !new_deps {
                return Ok(reachable);
            }
        }
        unreachable!("the rounds end in a return")
    }

    /// `dispatchState.init`: a stage built on another stage starts from it.
    /// The image (its environment, labels, history...) and the build args
    /// are copied here and charged to the budget before they are; the step
    /// environment is shared until changed (EnvList counts its copy).
    fn init_state(&mut self, d: usize) -> Result<(), Error> {
        let Some(b) = self.states[d].base else { return Ok(()) };
        let (img, args) = (&self.states[b].image, &self.states[b].build_args);
        // each arg: the struct and its three strings, as the allocator rounds them
        let arg = |a: &instructions::KeyValuePairOptional| std::mem::size_of_val(a) + a.key.len() + a.value.as_ref().map_or(0, String::len) + a.doc_comment.len() + 48;
        let bytes = img.bytes() + args.iter().map(arg).sum::<usize>();
        let loc = self.states[d].stage.location.clone();
        crate::dockerfile::limits::charge(bytes).map_err(|e| err_at(e, &loc))?;
        let st = self.states[b].st.clone();
        let platform = self.states[b].platform.clone();
        let image = self.states[b].image.clone();
        let workdir_set = self.states[b].workdir_set;
        let build_args = self.states[b].build_args.clone();
        let base_history = self.states[b].base_history;
        let ds = &mut self.states[d];
        ds.st = st;
        ds.platform = platform;
        ds.image = image;
        ds.base_history = base_history;
        ds.image.config.on_build.clear();
        ds.workdir_set = workdir_set;
        ds.build_args.extend(build_args);
        Ok(())
    }

    fn init_on_build_triggers(&mut self, d: usize, triggers: &[String]) -> Result<bool, Error> {
        use crate::dockerfile::limits::MAX_INSTRUCTIONS;
        self.instructions = self.instructions.saturating_add(triggers.len());
        if self.instructions > MAX_INSTRUCTIONS {
            return Err(Error::new(format!("the Dockerfile has too many instructions with its ONBUILD triggers: more than {MAX_INSTRUCTIONS}")));
        }
        let mut new_deps = false;
        let mut cmds = Vec::new();
        let loc = self.states[d].stage.location.clone();
        let (start, end) = range_start_end(&loc);
        for t in triggers {
            crate::dockerfile::limits::check().map_err(Error::new)?;
            let parsed = parser::parse(t.as_bytes())?;
            if parsed.ast.children.len() != 1 {
                return Err(Error::new("onbuild trigger should be a single expression"));
            }
            let mut node = parsed.ast.children[0].clone();
            node.start_line = start;
            node.end_line = end;
            let mut scratch_lint = Linter::new(LintConfig { skip_all: true, ..LintConfig::default() });
            let command = match instructions::parse_instruction(&node, &mut scratch_lint)? {
                instructions::Parsed::Command(c) => c,
                instructions::Parsed::Stage(_) => return Err(Error::new("*instructions.Stage is not a command type")),
            };
            let loc = command.info.location.clone();
            let mut cmd = self.command_of(command)?;
            cmd.is_onbuild = true;
            if !cmd.sources.is_empty() {
                new_deps = true;
            }
            for s in cmd.sources.iter().flatten() {
                self.states[d].add_dep(*s, loc.clone());
            }
            cmds.push(cmd);
        }
        let ds = &mut self.states[d];
        ds.cmd_total += cmds.len();
        cmds.append(&mut ds.commands);
        ds.commands = cmds;
        Ok(new_deps)
    }

    fn resolve_reachable_stages(&mut self, target: usize) -> Result<BTreeSet<usize>, Error> {
        let reachable = self.all_reachable(target);
        let mut todo = Vec::new();
        for d in 0..self.states.len() {
            let is_reachable = reachable.contains(&d);
            let ds = &self.states[d];
            if ds.base.is_some() || ds.dispatched || ds.resolved {
                continue;
            }
            self.states[d].resolved = is_reachable;
            if self.states[d].stage.base_name == EMPTY_IMAGE && self.states[d].named.is_none() {
                let tp = self.target_platform.clone();
                let ds = &mut self.states[d];
                ds.root = Root::Scratch;
                ds.image = Image::empty(&tp);
                ds.platform = Some(tp);
                if ds.unregistered {
                    ds.dispatched = true;
                }
                continue;
            }
            todo.push((d, is_reachable));
        }
        // Upstream resolves these in goroutines and reports the first error.
        // Its vectors were made on one OS thread, where the last goroutine
        // started runs first and the rest follow in order; that order picks
        // which of two bad base names is reported.
        if let Some(last) = todo.pop() {
            todo.insert(0, last);
        }
        let mut first_err = None;
        for (d, is_reachable) in todo {
            let r = self.resolve_base_image(d, is_reachable);
            // A bound of the build (its cancel, its lookups) ends it here,
            // not after every other lookup.
            if let Err(e) = &r
                && (e.message == crate::dockerfile::limits::CANCELED || self.lookups > MAX_IMAGE_LOOKUPS)
            {
                return Err(e.clone());
            }
            if self.states[d].unregistered {
                self.states[d].dispatched = true;
            }
            let loc = self.states[d].stage.location.clone();
            if let Err(e) = r {
                first_err.get_or_insert(e.with_location(loc));
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(reachable),
        }
    }

    fn resolve_base_image(&mut self, d: usize, reachable: bool) -> Result<(), Error> {
        let orig = self.states[d].stage.base_name.clone();
        let r = reference::parse_normalized_named(&orig).map_err(|e| Error::new(format!("failed to parse stage name {}: {e}", gofmt::quote(&orig))))?;
        let platform = self.states[d].platform.clone().unwrap_or_else(|| self.target_platform.clone());
        let mut name = r.clone().tag_name_only();
        self.states[d].stage.base_name = name.to_string();
        let mut platform_used = platform.clone();
        let mut is_scratch = false;
        // A FROM pinned by digest is shown with that digest, as BuildKit's
        // resolver answers it, whatever root the image found has.
        let mut shown = None;
        if reachable {
            // A named context: the whole stage, or only its base.
            let whole = self.states[d].named.clone();
            let base = match &whole {
                Some(_) => None,
                None => self.named_context(&name.to_string(), Some(&platform))?,
            };
            if let Some((key, input)) = whole.or(base) {
                return self.load_named_context(d, &key, &input, &platform, self.states[d].named.is_some());
            }
            let lookup = name.to_string();
            self.resolved.push(lookup.clone());
            let fail = |e: ports::Error, names: Vec<String>| {
                let mut options = names;
                options.extend(common_image_names());
                Error::new(util::wrap_suggest(format!("{orig}: {e}"), &orig, &options, true))
            };
            let port_platform = ports::Platform { os: platform.os.clone(), architecture: platform.architecture.clone(), variant: platform.variant.clone() };
            self.count_lookup()?;
            let res = match self.images.resolve(&lookup, &port_platform) {
                Ok(r) => r,
                Err(e) => return Err(fail(e, self.names())),
            };
            let config = match self.images.fetch_config(&res) {
                Ok(c) => c,
                Err(e) => return Err(fail(e, self.names())),
            };
            if res.reference != lookup {
                name = reference::parse_normalized_named(&res.reference).map_err(|e| Error::new(format!("failed to parse ref {}: {e}", gofmt::quote(&res.reference))))?;
            }
            // The config's bytes and the image read from it stay with the
            // stage: charged before they are kept.
            crate::dockerfile::limits::charge(config.len()).map_err(Error::new)?;
            let mut img = Image::from_json(&config).map_err(Error::new)?;
            crate::dockerfile::limits::charge(img.bytes()).map_err(Error::new)?;
            img.created = None;
            if self.states[d].platform.is_none() && self.implicit_target {
                platform_used = self.auto_detect_platform(&img, &platform);
            }
            // the digest the reference pointed at pins the step
            name = name.with_digest(res.root_digest.as_str()).map_err(Error::new)?;
            if !r.digest.is_empty() {
                shown = Some(name.clone().with_digest(&r.digest).map_err(Error::new)?.to_string());
            }
            self.states[d].stage.base_name = name.to_string();
            if img.diff_ids.as_ref().is_none_or(|v| v.is_empty()) {
                is_scratch = !img.history.iter().any(|h| !h.empty_layer);
            }
            self.states[d].base_history = img.history.len();
            self.states[d].image = img;
        }
        let ds = &mut self.states[d];
        if is_scratch {
            ds.root = Root::Scratch;
        } else {
            let base_name = ds.stage.base_name.clone();
            let cmd_name = prefix_command(ds, &format!("FROM {}", shown.as_deref().unwrap_or(&base_name)), self.opts.multi_platform, Some(&platform_used), None);
            ds.root = Root::Image(plan::ImageBase { reference: base_name, name: cmd_name, command: ds.stage.source_code.clone() });
            if reachable {
                let img_p = &self.states[d].image.platform;
                if platform_used.os != img_p.os || platform_used.architecture != img_p.architecture {
                    let expected = platform::format_all(&platform::normalize(&platform_used));
                    let actual = platform::format_all(&platform::normalize(img_p));
                    let loc = self.states[d].stage.location.clone();
                    self.lint.run(&linter::INVALID_BASE_IMAGE_PLATFORM, loc, Some(linter::msg::invalid_base_image_platform(&orig, &expected, &actual)));
                }
            }
        }
        self.states[d].platform = Some(platform_used);
        Ok(())
    }

    /// `dockerui.Client.NamedContext`: the `--build-context` for `name`
    /// (its familiar form, `:latest` dropped), the platform's key first.
    /// `scratch` and `context` are never looked up.
    fn named_context(&self, name: &str, platform: Option<&Platform>) -> Result<Option<(String, String)>, Error> {
        if self.opts.named_contexts.is_empty() || name.eq_ignore_ascii_case(EMPTY_IMAGE) || name.eq_ignore_ascii_case("context") {
            return Ok(None);
        }
        let r = reference::parse_normalized_named(name).map_err(|e| Error::new(format!("invalid context name {name}: {e}")))?;
        let fam = r.familiar();
        let short = fam.strip_suffix(":latest").unwrap_or(&fam).to_owned();
        let p = platform.unwrap_or(&self.target_platform);
        let with_platform = format!("{short}::{}", platform::format_all(&platform::normalize(p)));
        for key in [with_platform, short] {
            if let Some(v) = self.opts.named_contexts.get(&key) {
                return Ok(Some((key, v.clone())));
            }
        }
        Ok(None)
    }

    /// `NamedContext.Load` for stage `d`: an image's root and config, an
    /// empty root, or a folder. `whole`: the context replaces the stage,
    /// which then runs none of its commands.
    fn load_named_context(&mut self, d: usize, key: &str, input: &str, platform: &Platform, whole: bool) -> Result<(), Error> {
        let (kind, rest) = input.split_once(':').ok_or_else(|| Error::new(format!("invalid context specifier {input} for {key}")))?;
        let mut image = None;
        match kind {
            "docker-image" => {
                let r = rest.trim_start_matches("//");
                if r == EMPTY_IMAGE {
                    self.states[d].root = Root::Scratch;
                } else {
                    let named = reference::parse_normalized_named(r).map_err(Error::new)?.tag_name_only();
                    let lookup = named.to_string();
                    self.context_lookups.push(format!("[context {key}] load metadata for {r}"));
                    let pp = ports::Platform { os: platform.os.clone(), architecture: platform.architecture.clone(), variant: platform.variant.clone() };
                    self.count_lookup()?;
                    let res = self.images.resolve(&lookup, &pp).map_err(|e| Error::new(e.to_string()))?;
                    let config = self.images.fetch_config(&res).map_err(|e| Error::new(e.to_string()))?;
                    crate::dockerfile::limits::charge(config.len()).map_err(Error::new)?;
                    let mut img = Image::from_json(&config).map_err(Error::new)?;
                    crate::dockerfile::limits::charge(img.bytes()).map_err(Error::new)?;
                    img.created = None;
                    let pinned = named.with_digest(res.root_digest.as_str()).map_err(Error::new)?.to_string();
                    self.states[d].root = Root::Image(plan::ImageBase { reference: pinned, name: format!("[context {key}] {r}"), command: String::new() });
                    image = Some(img);
                }
            }
            "local" => self.states[d].root = Root::Local(rest.to_owned()),
            // The driver fetches it by the name it was given under.
            "http" | "https" => self.states[d].root = Root::Local(key.to_owned()),
            _ => return Err(Error::new(format!("unsupported context source {kind} for {key}"))),
        }
        let ds = &mut self.states[d];
        if whole {
            ds.dispatched = true;
            if let Some(img) = image {
                ds.platform = Some(img.platform.clone()).filter(|p| !p.os.is_empty() && !p.architecture.is_empty()).or_else(|| Some(platform.clone()));
                ds.image = img;
            }
        } else {
            ds.image = image.unwrap_or_else(|| Image::empty(platform));
            ds.platform = Some(platform.clone());
            // A context a stage is built on is BuildKit's `baseImg`.
            ds.base_history = ds.image.history.len();
        }
        Ok(())
    }

    fn auto_detect_platform(&self, img: &Image, target: &Platform) -> Platform {
        let (os, arch) = (&img.platform.os, &img.platform.architecture);
        if &target.os == os && &target.architecture == arch {
            return target.clone();
        }
        self.build_platforms.iter().find(|p| &p.os == os && &p.architecture == arch).cloned().unwrap_or_else(|| target.clone())
    }

    fn dispatch_stages(&mut self, reachable: &BTreeSet<usize>) -> Result<BTreeSet<String>, Error> {
        if let Some(e) = &self.ignore_error {
            return Err(Error::new(e.clone()));
        }
        let mut ctx_paths = BTreeSet::new();
        for d in 0..self.states.len() {
            if !reachable.contains(&d) || self.states[d].dispatched {
                continue;
            }
            crate::dockerfile::limits::check().map_err(|e| err_at(e, &self.states[d].stage.location))?;
            self.init_state(d)?;
            let tp = self.target_platform.clone();
            let ds = &mut self.states[d];
            ds.dispatched = true;
            if ds.platform.is_none() {
                ds.platform = Some(tp);
            }
            let os = ds.platform.as_ref().map(|p| p.os.clone()).unwrap_or_default();
            if !ds.image.config.env.iter().any(|e| e.split_once('=').map_or(e.as_str(), |(k, _)| k) == "PATH") && os != "windows" {
                ds.image.config.env.push(format!("PATH={}", util::default_path_env(&os)));
            }
            for e in ds.image.config.env.clone() {
                let (k, v) = e.split_once('=').unwrap_or((&e, ""));
                ds.st.env.add_or_replace(k, v);
            }
            let loc = ds.stage.location.clone();
            if !ds.image.config.working_dir.is_empty() {
                let wd = ds.image.config.working_dir.clone();
                self.dispatch_workdir(d, &wd, false, None).map_err(|e| e.with_location(loc.clone()))?;
            }
            let user = self.states[d].image.config.user.clone();
            if !user.is_empty() {
                self.states[d].st.user = user.clone();
                self.states[d].image.config.user = user;
            }
            let cmds = self.states[d].commands.clone();
            for cmd in cmds {
                let loc = cmd.command.info.location.clone();
                crate::dockerfile::limits::check().map_err(|e| Error::new(e).with_location(loc.clone()))?;
                self.dispatch(d, cmd).map_err(|e| e.with_location(loc.clone()))?;
                let bytes = self.states[d].st.env.bytes();
                if bytes > crate::dockerfile::limits::MAX_ENV {
                    return Err(err_at(format!("the environment of the stage is too large: {bytes} bytes, more than {}", crate::dockerfile::limits::MAX_ENV), &loc));
                }
            }
            ctx_paths.extend(self.states[d].ctx_paths.iter().cloned());
        }
        Ok(ctx_paths)
    }

    fn finalize_result_image(&mut self, target: usize) -> Result<(), Error> {
        let labels = self.opts.labels.clone();
        let t = &mut self.states[target];
        for (k, v) in labels {
            t.image.config.labels.insert(k, v);
        }
        if let Some(e) = self.lint.error() {
            return Err(Error::new(e));
        }
        if !self.implicit_target {
            let tp = &self.target_platform;
            let img = &mut self.states[target].image.platform;
            let same = tp.os == img.os && tp.architecture == img.architecture;
            img.os = tp.os.clone();
            img.architecture = tp.architecture.clone();
            if !tp.variant.is_empty() || !same {
                img.variant = tp.variant.clone();
            }
            if !tp.os_version.is_empty() || !same {
                img.os_version = tp.os_version.clone();
            }
            if !tp.os_features.is_empty() {
                img.os_features = tp.os_features.clone();
            }
        }
        let p = platform::normalize(&self.states[target].image.platform);
        self.states[target].image.platform = p;
        Ok(())
    }

    fn make_plan(&mut self, target: usize, reachable: &BTreeSet<usize>, ctx_paths: BTreeSet<String>) -> plan::Plan {
        let order: Vec<usize> = (0..self.states.len()).filter(|i| reachable.contains(i)).collect();
        let at: std::collections::HashMap<usize, usize> = order.iter().enumerate().map(|(p, &i)| (i, p)).collect();
        // Every stage a reachable one names is reachable.
        let pos = |i: usize| at.get(&i).copied().unwrap_or(0);
        let mut stages = Vec::new();
        for &i in &order {
            // The plan takes the steps: the states are not used after this.
            let mut steps = std::mem::take(&mut self.states[i].steps);
            let ds = &self.states[i];
            let base = match (ds.base, &ds.root) {
                (Some(b), _) => plan::Base::Stage(pos(b)),
                (None, Root::Image(img)) => plan::Base::Image(img.clone()),
                (None, Root::Local(name)) => plan::Base::Local(name.clone()),
                (None, _) => plan::Base::Scratch,
            };
            for s in &mut steps {
                remap_sources(s, &pos);
            }
            stages.push(plan::Stage {
                name: ds.stage_name.clone(),
                index: if ds.unregistered { None } else { ds.index },
                platform: ds.platform.clone().unwrap_or_else(|| self.target_platform.clone()),
                base,
                steps,
            });
        }
        let follow_paths = if ctx_paths.contains("/") { Vec::new() } else { ctx_paths.iter().map(|p| util::join(&[".", p])).collect() };
        plan::Plan {
            stages,
            target: pos(target),
            image: self.states[target].image.clone(),
            base_history: self.states[target].base_history,
            context: plan::Context { follow_paths },
            resolved: self.resolved.clone(),
            context_lookups: self.context_lookups.clone(),
            source_date_epoch: self.epoch_secs,
            epoch_from_stage: self.epoch_from_stage.clone(),
        }
    }
}

/// Steps record sources by state index while converting; the plan numbers
/// stages by their place in `Plan::stages`.
fn remap_sources(step: &mut plan::Step, pos: &dyn Fn(usize) -> usize) {
    fn fix(s: &mut plan::Source, pos: &dyn Fn(usize) -> usize) {
        match s {
            plan::Source::Stage(i) => *i = pos(*i),
            plan::Source::Prepared { base, .. } => fix(base, pos),
            _ => {}
        }
    }
    match &mut step.op {
        Some(plan::Op::Run(r)) => r.mounts.iter_mut().for_each(|m| fix(&mut m.from, pos)),
        Some(plan::Op::Copy(c)) => c.actions.iter_mut().for_each(|a| fix(&mut a.from, pos)),
        _ => {}
    }
}

/// `strconv.Atoi`.
fn parse_go_int(s: &str) -> Option<i64> {
    let d = s.strip_prefix(['+', '-']).unwrap_or(s);
    if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn range_start_end(r: &[Range]) -> (usize, usize) {
    if r.is_empty() {
        return (0, 0);
    }
    let start = r.iter().map(|x| x.start.line).min().unwrap_or(0);
    let end = r.iter().map(|x| x.end.line).max().unwrap_or(0);
    (start, end)
}

fn common_image_names() -> Vec<String> {
    let mut out = Vec::new();
    for n in ["alpine", "busybox", "centos", "debian", "golang", "ubuntu", "fedora"] {
        // upstream leaves the slash out after docker.io/library
        out.extend([n.to_string(), format!("docker.io/library{n}"), format!("{n}:latest"), format!("docker.io/library{n}:latest")]);
    }
    out
}

fn proxy_env_from_build_args(args: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in args {
        let lk = k.to_lowercase();
        if matches!(lk.as_str(), "http_proxy" | "https_proxy" | "ftp_proxy" | "no_proxy" | "all_proxy") {
            out.insert(lk, v.clone());
        }
    }
    out
}

/// `buildMetaArgs`: the global ARGs with their values; a build arg wins
/// over the default and is not expanded.
fn build_meta_args(mut args: EnvList, shlex: &Lex, metas: &[MetaArg], build_args: &BTreeMap<String, String>) -> Result<(EnvList, BTreeSet<String>), Error> {
    let mut all = BTreeSet::new();
    for m in metas {
        let ArgCommand { args: kvs } = &m.arg;
        for kp in kvs {
            let value = match build_args.get(&kp.key) {
                Some(v) => Some(v.clone()),
                None => match &kp.value {
                    Some(v) => Some(shlex.process_word_with_matches(v, &args).map_err(|e| err_at(e, &m.info.location))?.result),
                    None => None,
                },
            };
            if let Some(v) = value {
                args.add_or_replace(&kp.key, &v);
            }
            all.insert(kp.key.clone());
        }
    }
    Ok((args, all))
}

/// `prefixCommand`: `[stage i/N] ` in front of a step name, counting the
/// step. `env` is the step's environment, for the cross-platform arrow.
fn prefix_command(ds: &mut DState, s: &str, prefix_platform: bool, platform: Option<&Platform>, env: Option<&EnvList>) -> String {
    if ds.cmd_total == 0 {
        return s.to_string();
    }
    let mut out = String::from("[");
    if let (true, Some(p)) = (prefix_platform, platform) {
        out.push_str(&platform::format_all(p));
        if let Some(env) = env {
            out.push_str(&format_target_platform(p, env));
        }
        out.push(' ');
    }
    if !ds.stage_name.is_empty() {
        out.push_str(&ds.stage_name);
        out.push(' ');
    }
    ds.cmd_index += 1;
    let width = ds.cmd_total.to_string().len();
    out.push_str(&format!("{:>width$}/{}] ", ds.cmd_index, ds.cmd_total));
    if ds.cmd_is_onbuild {
        out.push_str("ONBUILD ");
    }
    out + s
}

fn format_target_platform(base: &Platform, env: &EnvList) -> String {
    let mut t = Platform::default();
    let mut set = false;
    for k in env.key_list() {
        let v = env.value(&k).unwrap_or("").to_string();
        match k.as_str() {
            "TARGETPLATFORM" => {
                if let Ok(p) = platform::parse(&v) {
                    t = p;
                    set = true;
                    break;
                }
            }
            "TARGETOS" => {
                t.os = v;
                set = true;
            }
            "TARGETARCH" => {
                t.architecture = v;
                set = true;
            }
            "TARGETVARIANT" => {
                t.variant = v;
                set = true;
            }
            _ => {}
        }
    }
    if !set {
        return String::new();
    }
    if t.os.is_empty() {
        t.os = base.os.clone();
    }
    if t.architecture.is_empty() {
        t.architecture = base.architecture.clone();
    }
    let p = platform::normalize(&t);
    if p.os == base.os && p.architecture != base.architecture {
        let mut av = p.architecture.clone();
        if !p.variant.is_empty() {
            av = format!("{av}/{}", p.variant);
        }
        return format!("->{av}");
    }
    if p.os != base.os {
        return format!("->{}", platform::format_all(&p));
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_673_354_096), "2023-01-10T12:34:56Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }
}
