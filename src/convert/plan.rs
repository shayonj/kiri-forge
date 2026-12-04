//! The build plan: what the converter hands to the step runner. One entry
//! per stage that has to be built for the target, each a base and an
//! ordered list of steps. A step says what it does with every argument
//! already expanded, the exact process a RUN gets, its progress name, the
//! history entry it adds and the inputs its cache key is made of.
//!
//! The plan carries meaning, not LLB: there are no digests and no op
//! indexes. A stage is referred to by its position in `Plan::stages`.

use std::collections::BTreeMap;

use super::image::{History, Image};
use super::platform::Platform;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Stages to build, in the order they were dispatched (file order;
    /// images only named by `COPY --from` / `--mount from=` come after).
    pub stages: Vec<Stage>,
    /// The stage whose result is the image.
    pub target: usize,
    /// The result image config, history included.
    pub image: Image,
    /// How many of `image.history`'s first entries are the base image's
    /// own, through the stages the target is built on (BuildKit's
    /// `containerimage.base.config`). Zero for scratch, a folder or URL
    /// context, or a stage a named context replaces.
    pub base_history: usize,
    /// The build context as the steps read it.
    pub context: Context,
    /// Base image references looked up, as normalised names.
    pub resolved: Vec<String>,
    /// Named contexts loaded (`--build-context`), by progress name:
    /// `[context base] load metadata for alpine:3`.
    pub context_lookups: Vec<String>,
    /// SOURCE_DATE_EPOCH as resolved: the build arg, or the default of a
    /// global ARG, in seconds.
    pub source_date_epoch: Option<i64>,
    /// SOURCE_DATE_EPOCH names a source stage, which only a client that
    /// fetches it can turn into a time.
    pub epoch_from_stage: Option<String>,
}

/// The local build context. `follow_paths` limits what is sent to the
/// paths COPY, ADD and bind mounts use (empty: all of it).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Context {
    pub follow_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// The name in progress lines: the `AS` name, `stage-N`, or empty when
    /// the file has a single stage.
    pub name: String,
    /// Position of the FROM in the file, None for an image only used by
    /// `COPY --from` or a mount.
    pub index: Option<usize>,
    pub platform: Platform,
    pub base: Base,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// An empty root filesystem.
    Scratch,
    Image(ImageBase),
    /// The result of an earlier stage of this plan.
    Stage(usize),
    /// A folder given as a named context (`--build-context name=dir`): its
    /// files as one layer, by the name the build options give it.
    Local(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageBase {
    /// Normalised reference with the resolved digest:
    /// `docker.io/library/alpine:latest@sha256:...`.
    pub reference: String,
    /// The progress name of the FROM step (`[1/3] FROM ...`).
    pub name: String,
    /// The FROM line as written.
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The instruction as written (`RUN echo $X`), unexpanded.
    pub command: String,
    /// What the step does to the filesystem; None for steps that only
    /// change the config (ENV, LABEL, USER, ...).
    pub op: Option<Op>,
    /// The progress name (`[2/3] RUN echo hi`); empty for config-only steps.
    pub name: String,
    /// The history entry the step adds, if any (ONBUILD adds none).
    pub history: Option<History>,
    /// What the step's cache key is made of, besides the parent's key.
    pub cache: CacheInputs,
    /// Run from an ONBUILD trigger of the base.
    pub onbuild: bool,
    /// Where the instruction is in the Dockerfile, for the snippet shown
    /// under a failed step.
    pub location: Vec<crate::dockerfile::Range>,
}

/// The inputs of a step's cache key besides the parent key: the step's
/// kind and fully expanded arguments, its user and its working folder.
/// Config-only steps are not in the chain; their effect on a later step is
/// here or in its op, so `ENV X=1` then `RUN` and `ENV X=2` then `RUN`
/// never share a key, while a LABEL edit before the RUN keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheInputs {
    pub kind: String,
    /// The expanded arguments, one entry per meaningful value.
    pub args: Vec<String>,
    pub user: String,
    pub workdir: String,
}

impl CacheInputs {
    /// One unambiguous byte string: length-prefixed fields, so no value can
    /// run into the next.
    pub fn encode(&self) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, parts: &[&[u8]]) {
            out.extend_from_slice(&(parts.iter().map(|p| p.len()).sum::<usize>() as u64).to_le_bytes());
            for p in parts {
                out.extend_from_slice(p);
            }
        }
        let mut out = Vec::new();
        put(&mut out, &[self.kind.as_bytes()]);
        put(&mut out, &[self.args.len().to_string().as_bytes()]);
        for v in &self.args {
            put(&mut out, &[v.as_bytes()]);
        }
        put(&mut out, &[self.user.as_bytes()]);
        put(&mut out, &[self.workdir.as_bytes()]);
        out
    }

}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Run(Run),
    /// COPY and ADD: one or more copy actions into the stage's root.
    Copy(Copy),
    /// WORKDIR: create the directory (parents too) if missing.
    Mkdir(Mkdir),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Run {
    pub args: Vec<String>,
    /// The environment exactly as the process gets it (proxy variables apart).
    pub env: Vec<String>,
    pub cwd: String,
    /// The USER string, resolved by the runner against the root's
    /// /etc/passwd; empty means root.
    pub user: String,
    pub network: Network,
    pub security: Security,
    pub mounts: Vec<Mount>,
    /// Secrets exposed as environment variables.
    pub secret_env: Vec<SecretEnv>,
    /// Proxy build args: given to the process, kept out of the cache key.
    pub proxy_env: BTreeMap<String, String>,
    pub ignore_cache: bool,
    /// CDI devices (`--device`).
    pub devices: Vec<Device>,
    /// The build's `--ulimit` values.
    pub ulimits: Vec<crate::ports::Ulimit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    #[default]
    Default,
    None,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Security {
    #[default]
    Sandbox,
    Insecure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretEnv {
    pub id: String,
    pub name: String,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub target: String,
    pub kind: MountKind,
    /// What is mounted: for bind and cache mounts the source filesystem.
    pub from: Source,
    /// Path inside the source; empty for its root.
    pub selector: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountKind {
    /// A bind of `from`; writes go nowhere.
    Bind,
    Cache { id: String, sharing: Sharing },
    Tmpfs { size: i64 },
    Secret { id: String, optional: bool, uid: u32, gid: u32, mode: u32 },
    Ssh { id: String, optional: bool, uid: u32, gid: u32, mode: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    Shared,
    Private,
    Locked,
}

/// Where files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The build context.
    Context,
    /// The result of a stage of the plan.
    Stage(usize),
    Scratch,
    /// `base` with small file actions on top: a heredoc file on scratch, or
    /// a cache mount's root with the owner and mode asked for.
    Prepared { base: Box<Source>, actions: Vec<FileAction>, name: String },
    Http { url: String, filename: String, checksum: String },
    /// A folder given as a named context, by its name in the build
    /// options; only the driver makes these (`Base::Local`).
    Local(String),
    Git(GitSource),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitSource {
    pub remote: String,
    pub reference: String,
    pub subdir: String,
    pub keep_git_dir: bool,
    pub checksum: String,
    pub skip_submodules: bool,
    pub fetch_by_commit: bool,
}

/// A small file operation on a prepared directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAction {
    Mkdir { path: String, mode: u32, uid: u32, gid: u32 },
    Mkfile { path: String, mode: u32, data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Copy {
    pub add: bool,
    /// `--link`: the copy is made on an empty layer and stacked on top.
    pub link: bool,
    pub actions: Vec<CopyAction>,
    /// With `link`: the progress name of stacking the layer (`[2/3] LINK COPY ...`).
    pub merge_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyAction {
    pub from: Source,
    pub src: String,
    pub dest: String,
    /// `--chown` as written (expanded); the runner resolves names.
    pub chown: String,
    pub mode: Option<Mode>,
    pub follow_symlinks: bool,
    pub dir_copy_contents: bool,
    pub attempt_unpack: bool,
    pub create_dest_path: bool,
    pub allow_wildcard: bool,
    pub allow_empty_wildcard: bool,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub required_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Octal(u32),
    /// Symbolic (`u+x,g=rx`), applied per file.
    Symbolic(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mkdir {
    pub path: String,
    pub mode: u32,
    /// The USER in effect, owner of the directories it creates.
    pub user: String,
    /// SOURCE_DATE_EPOCH, when set: the time given to what is created.
    pub created: Option<String>,
}
