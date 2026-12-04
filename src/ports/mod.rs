//! The three points where the builder reaches outside itself: running a
//! step, the layer store, and the source of base images.
//!
//! The core never touches a container runtime, a store or a registry
//! directly; it calls these traits. Kiri's engine implements them, and the
//! tests of this crate carry a small local implementation (temp-folder
//! layers, a local OCI layout, a fake or plain-process runner) so the core
//! can be checked, and later run, with no engine at all.
//!
//! Everything crossing these traits is plain owned data, so an
//! implementation can hand it to another thread or process as it likes. The
//! traits take `&self` and are `Send + Sync`: independent stages run at once
//! on their own threads and share one runner, one store and one source.
//! Nothing here is async; output streams through a callback on the caller's
//! thread.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

mod view;
pub use view::{RootView, apply_layer, tree_view, unpack_view};

/// A content digest, always `sha256:` and 64 lowercase hex digits. Layers
/// are named by their diff_id: the digest of the uncompressed tar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

impl Digest {
    /// Reads a digest as an image config, manifest or index writes it.
    /// Anything else is refused rather than kept as an opaque string, since
    /// a digest ends up in file names and cache keys.
    pub fn parse(s: &str) -> Result<Digest, Error> {
        let hex = s.strip_prefix("sha256:").unwrap_or("");
        if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Digest(s.to_owned()))
        } else {
            Err(Error::Refused(format!("not a sha256 digest: {s:?}")))
        }
    }

    /// The digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Digest {
        Digest::from_hash(Sha256::digest(bytes).as_slice())
    }

    /// The digest from a finished sha256 of 32 bytes.
    pub fn from_hash(hash: &[u8]) -> Digest {
        Digest(format!("sha256:{}", hex(hash)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 64 hex digits, as blob folders name files.
    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// What can go wrong behind a plug-in point. A step that runs and exits
/// non-zero is not an error: that is [`StepOutcome::exit_code`].
#[derive(Debug)]
pub enum Error {
    /// The layer, image, reference or blob is not there.
    NotFound(String),
    /// Content a store must not take or a request a runner must not run:
    /// a `.wh.` name written by the context or by RUN, a path leaving the
    /// layer, a malformed digest.
    Refused(String),
    /// Bytes are not what they were said to be: a blob or layer whose
    /// digest differs, a context file that changed after it was hashed.
    Mismatch(String),
    /// The implementation does not do this (yet). The build falls back
    /// rather than doing something close.
    Unsupported(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Refused(m) => write!(f, "refused: {m}"),
            Error::Mismatch(m) => write!(f, "content mismatch: {m}"),
            Error::Unsupported(m) => write!(f, "not supported: {m}"),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// The store's own name for a layer, handed out the moment the layer is
/// taken. It is separate from the diff_id so a store can return before the
/// digest is known (the engine hashes in the background while the next step
/// runs) and the next step can already be rooted on it. The core treats it
/// as opaque and only passes it back to the same store and runner.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LayerId(pub String);

// ---- 1. Running a step ----

/// A build's cancel: set once, by whoever ends the build (the client went
/// away, Ctrl-C) or by the build itself when a stage running beside others
/// fails. The driver stops at the next step and stops waiting on others;
/// a runner that sees it set ends the step's process and returns.
#[derive(Debug, Clone, Default)]
pub struct Cancel(std::sync::Arc<CancelState>);

#[derive(Debug, Default)]
struct CancelState {
    set: std::sync::atomic::AtomicBool,
    parent: Option<Cancel>,
}

impl Cancel {
    /// Cancels the build, or the part of it this token is for.
    pub fn cancel(&self) {
        self.0.set.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Set here or on the token this one was made from.
    pub fn is_cancelled(&self) -> bool {
        self.0.set.load(std::sync::atomic::Ordering::SeqCst)
            || self.0.parent.as_ref().is_some_and(Cancel::is_cancelled)
    }

    /// A token cancelled with this one, and also on its own.
    pub fn child(&self) -> Cancel {
        Cancel(std::sync::Arc::new(CancelState {
            set: Default::default(),
            parent: Some(self.clone()),
        }))
    }
}

/// Tokens are equal when they are the same token: a request compares by
/// what it asks for, and every step of a build shares one.
impl PartialEq for Cancel {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Cancel {}

/// One RUN, fully resolved. The runner adds nothing of its own to the
/// process environment beyond what a default `docker run` gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRequest {
    /// The stage's layers so far, bottom first. They are the step's root,
    /// read-only; writes go to a fresh writable folder above them.
    pub root_layers: Vec<LayerId>,
    /// The final argv, after shell wrapping.
    pub argv: Vec<String>,
    /// The whole process environment as `KEY=value`: the config's Env plus
    /// declared build args with values, in order.
    pub env: Vec<String>,
    /// As written in the Dockerfile (`app`, `1000:1000`); the runner
    /// resolves names inside the stage root.
    pub user: String,
    /// Absolute path in the stage root; the runner creates it if missing.
    pub workdir: String,
    pub network: Network,
    pub mounts: Vec<Mount>,
    /// The sandbox's hostname (`BUILDKIT_SANDBOX_HOSTNAME`); empty for the default, `buildkitsandbox`.
    pub hostname: String,
    /// The process's resource limits (`--ulimit`), each replacing the
    /// runtime's own for that resource; empty keeps them all.
    pub ulimits: Vec<Ulimit>,
    /// Set when the build is cancelled: end the process and return.
    pub cancel: Cancel,
    /// `RUN --security=insecure`, with the `security.insecure` entitlement:
    /// the step runs privileged, as BuildKit's insecure mode runs it (every
    /// capability, no seccomp filter, the host's devices, /sys writable).
    pub insecure: bool,
}

/// One `--ulimit name=soft[:hard]`, as Docker's units package reads it: a
/// name of `ulimit`'s (`nofile`, `nproc`), -1 for unlimited.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ulimit {
    pub name: String,
    pub soft: i64,
    pub hard: i64,
}

impl Ulimit {
    /// `name=soft[:hard]`, with go-units' `ParseUlimit` rules and errors
    /// (the hard limit is the soft one when not given).
    ///
    /// Notice: this function is a translation into Rust of `ParseUlimit` in
    /// docker/go-units `ulimit.go`, so it is a changed version of that code
    /// and not the original. docker/go-units is licensed under the Apache
    /// License 2.0. Licence texts and upstream notices are in NOTICE,
    /// section "Code ported into Kiri".
    pub fn parse(spec: &str) -> Result<Ulimit, String> {
        const NAMES: [&str; 15] = [
            "core",
            "cpu",
            "data",
            "fsize",
            "locks",
            "memlock",
            "msgqueue",
            "nice",
            "nofile",
            "nproc",
            "rss",
            "rtprio",
            "rttime",
            "sigpending",
            "stack",
        ];
        let (name, values) = spec
            .split_once('=')
            .ok_or_else(|| format!("invalid ulimit argument: {spec}"))?;
        if !NAMES.contains(&name) {
            return Err(format!("invalid ulimit type: {name}"));
        }
        let num = |v: &str| {
            v.parse::<i64>().map_err(|_| {
                format!(
                    "strconv.ParseInt: parsing {}: invalid syntax",
                    crate::convert::gofmt::quote(v)
                )
            })
        };
        let (soft, hard) = match values.split(':').collect::<Vec<_>>().as_slice() {
            [soft] => (num(soft)?, num(soft)?),
            [soft, hard] => (num(soft)?, num(hard)?),
            _ => {
                return Err(format!(
                    "too many limit value arguments - {values}, can only have up to two, `soft[:hard]`"
                ));
            }
        };
        if hard != -1 {
            if soft == -1 {
                return Err(format!(
                    "ulimit soft limit must be less than or equal to hard limit: soft: -1 (unlimited), hard: {hard}"
                ));
            }
            if soft > hard {
                return Err(format!(
                    "ulimit soft limit must be less than or equal to hard limit: {soft} > {hard}"
                ));
            }
        }
        Ok(Ulimit {
            name: name.to_owned(),
            soft,
            hard,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Network {
    /// The sandbox network with outbound access, like the default bridge.
    #[default]
    Default,
    None,
    /// Only with the `network.host` entitlement.
    Host,
}

/// A mount a RUN asked for. Only what the plan can express today; more
/// kinds come with the `RUN --mount` lines of the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Absolute path inside the step's root.
    pub target: String,
    pub kind: MountKind,
    pub read_only: bool,
}

/// An open handle on a bind mount's source (`context::Root::open_handle`).
#[derive(Debug, Clone)]
pub struct BindHandle(pub std::sync::Arc<std::os::fd::OwnedFd>);

impl PartialEq for BindHandle {
    fn eq(&self, other: &BindHandle) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for BindHandle {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountKind {
    /// A path inside other layers (a stage, an image), seen as their merged
    /// tree. Read-only unless `read_only` is false; then writes go to a
    /// throw-away layer of the step's own and are never kept (BuildKit's
    /// `rw` bind).
    Bind { layers: Vec<LayerId>, path: String },
    /// A cache folder shared by id between builds, never volatile. As [`MountKind::CacheFolder`]
    /// with sharing shared, owned by root, 0755.
    Cache { id: String },
    /// A tmpfs with no size limit.
    Tmpfs,
    /// A tmpfs of at most `bytes` (`size=`).
    TmpfsSized { bytes: u64 },
    /// A folder or file of the host, read in place: a path of the build
    /// context, already checked readable by the calling user. Read-only
    /// unless `read_only` is false; then writes are thrown away with the
    /// step, never reaching the host folder (BuildKit's rw bind of the
    /// context). `handle`, when there is one, holds what was checked: the
    /// runner mounts from it, not from `path`, so a folder on the way
    /// swapped for a link since cannot change what the step sees.
    HostBind {
        path: PathBuf,
        handle: Option<BindHandle>,
    },
    /// A cache mount: a folder kept by the engine
    /// across builds, never in a layer, the history or the cache key.
    CacheFolder {
        /// The id, with any `BUILDKIT_CACHE_MOUNT_NS` already applied.
        id: String,
        sharing: Sharing,
        /// Owner and mode of the folder when it is first made.
        uid: u32,
        gid: u32,
        mode: u32,
        /// `from=`: what a new cache folder starts with, a path in these
        /// layers; `None` for an empty one.
        seed: Option<(Vec<LayerId>, String)>,
        /// `source=`: the folder of the cache to mount (`/sub`), empty for
        /// the whole cache. The step fails when it is missing. Only a runner
        /// whose options list `cache-source` gets a non-empty one.
        path: String,
        /// Empty the folder before this step (then seed it as if new):
        /// `--no-cache` empties the caches a build uses, as BuildKit's
        /// `PruneCacheMounts` does once before the build. The driver sets it
        /// on the first step of the build that uses the id, not on later
        /// ones, which see what the first wrote.
        prune_first: bool,
    },
    /// A secret as a file (`--mount=type=secret`): its bytes, on a tmpfs
    /// only the step sees, never in a layer, the history, the cache key or
    /// a log.
    Secret {
        data: SecretBytes,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// An SSH agent (`--mount=type=ssh`): a socket at the target, owned
    /// `uid:gid` with `mode`, that relays to the agent the client forwards
    /// as `id`, for this step alone and while it runs. The driver sets
    /// `SSH_AUTH_SOCK` as BuildKit does. The runner never opens an agent by
    /// a path the client names: the client hands each connection over.
    SshAgent {
        id: String,
        uid: u32,
        gid: u32,
        mode: u32,
    },
}

/// How steps that run at the same time share one cache folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sharing {
    /// All of them in the same folder at once.
    Shared,
    /// Each one that finds it in use gets a folder of its own.
    Private,
    /// One at a time; the others wait.
    Locked,
}

/// A secret's bytes. Printing it shows only its length, so it never
/// reaches a log through a `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(pub Vec<u8>);

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes>)", self.0.len())
    }
}

/// Which of the step's streams a chunk of output came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// How a step ended.
#[derive(Debug)]
pub struct StepOutcome {
    pub exit_code: i32,
    /// The step's writable folder, only when it exited 0. The core gives it
    /// to [`LayerStore::take_step_layer`] or, if the build stops there,
    /// drops it, and the runner's own clean-up removes it.
    pub changes: Option<WritableFolder>,
    /// Why the process did not start, in BuildKit's words (`unable to find
    /// user app: no matching entries in passwd file`). When given, the
    /// step's error says this instead of `exit code: N`.
    pub failure: Option<String>,
}

/// The files a step changed: its writable folder, where the step left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritableFolder {
    /// In the naming the runner and the store share (a host path for the
    /// local implementation; for the engine, wherever its runtime keeps
    /// uppers). The core never opens it.
    pub path: PathBuf,
    pub removals: Removals,
}

/// How the folder marks what the step removed from the layers below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removals {
    /// An overlay upper: a removed path is a 0/0 char device, an opaque
    /// directory has `trusted.overlay.opaque` or `user.overlay.opaque`, and
    /// redirects and metacopy may be present.
    Overlay,
    /// The runner lists them itself, for runners with no overlay. Paths are
    /// relative to the root, with no leading `/`. An opaque directory is one
    /// whose lower contents are all gone, its own new contents kept.
    Listed {
        removed: Vec<String>,
        opaque: Vec<String>,
    },
}

/// Runs RUN steps.
///
/// Contract:
/// - The step's root is `root_layers`, read-only, with one fresh writable
///   folder on top. The step sees only that root, the mounts asked for and
///   the builder's own /etc/hosts, /etc/resolv.conf, /dev and /proc, never
///   the engine's socket or state.
/// - Output goes to `output` as it comes, in order, on the caller's thread;
///   the call returns only when the process and everything it started are
///   gone.
/// - Nothing is made durable while the step runs: the folder is thrown away unless it becomes a layer,
///   and the store makes it durable once.
/// - On a non-zero exit, or an error, the writable folder is deleted, never
///   mounted again, and
///   `changes` is `None`.
pub trait StepRunner: Send + Sync {
    fn run(
        &self,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error>;

    /// Platforms besides the host's whose programs the runner's steps run
    /// as they are, with no emulator of the builder's: linux/amd64 on an
    /// Apple silicon engine with Rosetta. A build for one of them stays
    /// native, as BuildKit runs it there without QEMU.
    fn platforms(&self) -> Vec<Platform> {
        Vec::new()
    }
}

// ---- 2. The layer store ----

/// The files of a COPY or ADD, already selected and placed by the COPY rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyLayer {
    /// In tar order: parents before children, the root never listed.
    pub entries: Vec<CopyEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyEntry {
    /// Relative to the image root, no leading `/`, no `..`, no trailing `/`.
    pub path: String,
    /// Permission bits plus setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds since the epoch; sub-second parts never reach a layer.
    pub mtime: i64,
    pub kind: CopyKind,
    /// The source's extended attributes, sorted by name. Of these only
    /// `security.capability` is written into a layer; the rest are for stores that keep files in place.
    pub xattrs: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyKind {
    Dir,
    File(Content),
    Symlink {
        target: String,
    },
    /// To an earlier entry of the same layer.
    Hardlink {
        target: String,
    },
    /// A character (`block` false) or block device node.
    Device {
        block: bool,
        major: u32,
        minor: u32,
    },
    /// A named pipe, size 0.
    Fifo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A file of the build context, read by the store when it writes the
    /// layer. `sha256` is the hash the cache key was made from: the store
    /// hashes the bytes it copies in the same read and refuses the layer
    /// with [`Error::Mismatch`] if they differ.
    Context { path: PathBuf, sha256: Digest },
    /// A file of an open [`crate::context::Root`], read beneath its handle as
    /// the build's caller rather than by host path.
    InContext {
        root: crate::context::Root,
        rel: PathBuf,
        sha256: Digest,
    },
    /// Bytes the build made itself (heredocs).
    Inline(Vec<u8>),
}

/// The last layer a COPY made, and where its bodies sit in its tar.
#[derive(Debug, Clone)]
pub struct PreviousLayer {
    pub layer: LayerId,
    pub bodies: std::sync::Arc<crate::splice::Bodies>,
}

/// How a finished `RUN` step's layer will be used by the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StepLayerMode {
    /// Normal cached build: ingest tar and record in step cache synchronously.
    #[default]
    Persistent,
    /// Exported `--no-cache` stage: adopt `upper` immediately so the next step
    /// starts at once while the tar digest & blob are materialized in background.
    Pipelined,
    /// Unexported `--no-cache` builder stage: adopt `upper` in place without
    /// reading file bodies or writing a tar blob, cleaning up on build end.
    Ephemeral,
}

/// A layer the store has just taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLayer {
    pub id: LayerId,
    /// For a step's layer, the folders it leaves out whose time the step
    /// changed (see [`FolderTime`]); empty for any other.
    pub folder_times: Vec<FolderTime>,
}

impl NewLayer {
    pub fn new(id: LayerId) -> NewLayer {
        NewLayer {
            id,
            folder_times: Vec::new(),
        }
    }
}

/// A folder of the layers below a step whose mtime the step changed while
/// its layer leaves it out (a folder whose time alone changed is no change
/// to a layer, BuildKit's `sameDirent`). BuildKit's snapshot of the step
/// still has the new time, and a `COPY --from` of the stage reads that
/// snapshot, so the time is kept with the step, not the
/// layer: two steps with the same tar keep their own times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderTime {
    /// Relative to the root, `/`-separated, no leading `/`.
    pub path: String,
    /// Nanoseconds since the epoch.
    pub mtime_ns: i64,
}

/// What a built image is: the exact config bytes (their digest is the image
/// id) and its layers, bottom first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRecord {
    pub config: Vec<u8>,
    pub layers: Vec<LayerId>,
    /// Names to give it (`app:latest`); empty for an untagged build.
    pub names: Vec<String>,
}

/// Where layers live and images are recorded.
///
/// Contract:
/// - A layer's diff_id is the sha256 of the one tar stream this store would
///   write for it on `read_layer`, push or save: one tar writer makes both,
///   and the digest is checked again when the tar is made. The tar follows the OCI
///   layer format (ustar/PAX headers, whole second mtimes, empty user names,
///   depth-first bytewise order).
/// - Taking a step's layer translates its removals into the whiteouts
///   BuildKit writes: `.wh.<name>`, mode 0, owner 0, time 0, never the opaque
///   marker; an opaque directory becomes one `.wh.` per lower entry that is
///   gone. A
///   `.wh.` name that comes from the step's own files or from the context is
///   refused. Overlay redirects are refused.
/// - The step's writable folder becomes the layer in place, by rename; no
///   archive is written on the build's path, and the digest is made by one read of the files,
///   streamed into the hash.
///   The tar is made later, when something asks for it.
/// - A layer exists for `find_layer`, and for the core's cache, only after
///   its data is durable: one syncfs of the folder's own file system, the
///   rename, an fsync of the store folder, then the record written as temp
///   file, fsync, rename, fsync of its folder. After a crash, a layer without its record is not a
///   layer. A store may instead defer this to one flush after the build, if it
///   then distrusts, across a boot, every layer it did not flush, and the
///   caller flushes the store's layers before `StepCache::flush` (the step
///   cache's deferred mode; every hit is checked against the store and a
///   torn record is an empty cache).
/// - `record_image` is always durable before it returns (temp file, fsync,
///   rename, fsync of its folder), and only names layers whose data is
///   already durable in the store and whose diff_ids are the config's
///   `rootfs.diff_ids`.
pub trait LayerStore: Send + Sync {
    /// The layer with this diff_id, if the store still has it whole.
    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error>;

    /// The diff_id of a layer this store gave out. May wait for a digest
    /// still being computed.
    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error>;

    /// Streams the layer's uncompressed tar, exactly the bytes of its
    /// diff_id. Returns the number of bytes written.
    fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error>;

    /// Takes a finished step's writable folder as a new layer on `lower`
    /// (the step's root layers, needed to expand opaque directories).
    fn take_step_layer(&self, folder: WritableFolder, lower: &[LayerId])
    -> Result<NewLayer, Error>;

    /// [`LayerStore::take_step_layer`] with a [`StepLayerMode`] hint.
    fn take_step_layer_mode(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
        mode: StepLayerMode,
    ) -> Result<NewLayer, Error> {
        let _ = mode;
        self.take_step_layer(folder, lower)
    }

    /// Makes a new layer from the files of a COPY or ADD.
    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error>;

    /// [`LayerStore::take_copy_layer`] with the bodies `previous` (the
    /// last layer of the same COPY) already holds copied from it, each
    /// checked against its sha256, so only changed files are read
    /// (`crate::splice`). Returns where the new tar's bodies sit, for the
    /// next build; `None` from a store that does not splice. Bytes of
    /// `previous` that are not the recorded ones may fail the layer with
    /// [`Error::Mismatch`]: the store keeps nothing of it, and the core
    /// takes the layer again without `previous`.
    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<crate::splice::Bodies>), Error> {
        let _ = previous;
        Ok((self.take_copy_layer(copy)?, None))
    }

    /// [`LayerStore::take_copy_layer_from`] for a layer most of whose
    /// entries are the previous layer's, unchanged: `runs` names them
    /// (`crate::splice::Run`). A store that splices copies their bytes
    /// from the previous tar, each entry checked against the sha256s
    /// recorded for it, and writes only the other entries; the tar is the
    /// same bytes either way. The default writes the whole layer.
    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[crate::splice::Run],
    ) -> Result<(NewLayer, Option<crate::splice::Bodies>), Error> {
        let _ = runs;
        self.take_copy_layer_from(copy.clone(), Some(previous))
    }

    /// Takes a base image layer whose diff_id is known: `fill` writes its
    /// uncompressed tar. The store hashes what it is given and refuses it on
    /// a mismatch. The core calls this
    /// only after `find_layer` said no, so nothing is fetched twice.
    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error>;

    /// Records a built image. Returns its id, the config's digest.
    fn record_image(&self, image: ImageRecord) -> Result<Digest, Error>;

    /// A file holding exactly the layer's uncompressed tar (the bytes of its
    /// diff_id), when the store keeps one, so a caller can read headers and
    /// bodies in place instead of through [`LayerStore::read_layer`]. None
    /// when the store keeps the layer otherwise (compressed). Every view
    /// of a stage reads its layers' headers, so a store that keeps a layer
    /// compressed should keep an unpacked copy made once (Kiri's engine
    /// does), or each view decompresses the whole layer again.
    fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        let _ = layer;
        None
    }

    /// Returns `true` if `layer` is an ephemeral unarchived layer (for example an
    /// unarchived overlay upperdir from a single-use `--no-cache` builder stage)
    /// that must be skipped by cache exporters collecting layer `diff_id`s.
    fn is_ephemeral_layer(&self, layer: &LayerId) -> bool {
        let _ = layer;
        false
    }

    /// Returns `false` when [`StepLayerMode::Ephemeral`] step layers cannot yet
    /// be read or viewed outside the step runner.
    fn can_read_ephemeral_layers(&self) -> bool {
        true
    }

    /// The merged root of `layers` (bottom first) as a folder to read. The
    /// default holds it as a manifest built from the layer tars' headers
    /// ([`tree_view`]): owners, modes, times, xattrs and special files whole
    /// on any host and as any user; a store that keeps layers unpacked
    /// gives a view of those instead.
    ///
    /// `times` holds, per layer (it may be shorter than `layers`), the
    /// [`FolderTime`]s of the step that made it, put on the view right
    /// after that layer, as the step's snapshot has them.
    ///
    /// `work` is the build's private work folder: whatever the view keeps
    /// on the host (spooled layers, file bodies) goes under it, in a
    /// folder of its own with a random name, never in a shared one.
    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[FolderTime]],
        work: &Path,
    ) -> Result<RootView, Error> {
        tree_view(self, layers, times, work)
    }
}

// ---- 3. The source of base images ----

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    /// Empty when there is none (`amd64`), `v8` style otherwise.
    pub variant: String,
}

/// A layer of a base image as its manifest lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerBlob {
    /// Digest of the blob as stored, compressed or not.
    pub digest: Digest,
    pub media_type: String,
    pub size: u64,
    /// The digest of its uncompressed tar, from the config's `rootfs.diff_ids`.
    pub diff_id: Digest,
}

/// A reference resolved to one image for one platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedImage {
    /// The reference as asked for.
    pub reference: String,
    /// What the reference pointed at: the index for a multi-platform image,
    /// else the manifest.
    pub root_digest: Digest,
    /// The platform manifest.
    pub manifest_digest: Digest,
    pub config_digest: Digest,
    /// Bottom first.
    pub layers: Vec<LayerBlob>,
}

/// Where `FROM image` comes from.
///
/// Contract:
/// - `resolve` picks the manifest for `platform` and fills `layers` with
///   their diff_ids from the config; it reads no layer.
/// - Every blob is checked against its digest before any of it is used:
///   the config's bytes hash to `config_digest`, a layer's blob to its
///   `digest`. The source never trusts
///   a name for content.
/// - Nothing is fetched that the store already has: the core asks the
///   store for each diff_id first and calls `fetch_layer` only for the rest.
pub trait ImageSource: Send + Sync {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error>;

    /// The config's exact bytes.
    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error>;

    /// Writes the layer's uncompressed tar to `out`, decompressing if the
    /// blob is compressed.
    fn fetch_layer(
        &self,
        image: &ResolvedImage,
        layer: &LayerBlob,
        out: &mut dyn Write,
    ) -> Result<(), Error>;

    /// `ADD <url>`: the core's one way to fetch anything from outside
    /// besides base images, so it lives with them here rather than in a
    /// port of its own. One GET of `url`, as BuildKit's HTTP source makes it:
    /// redirects followed as Go's client does, no retry, the
    /// body as sent (no decoding). The body goes to `out` only for a 2xx
    /// answer. A source with no network says so with
    /// [`Error::Unsupported`], the default; the core then never plans one
    /// (`build::Options::fetch_urls`).
    fn fetch_url(&self, url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
        let _ = (url, out);
        Err(Error::Unsupported("ADD of a URL".into()))
    }
}

/// What an HTTP GET answered, besides the body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpReply {
    pub status: u16,
    /// The `Last-Modified` header as sent.
    pub last_modified: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::Ulimit;

    #[test]
    fn ulimits_read_as_go_units_reads_them() {
        let u = |name: &str, soft, hard| Ulimit {
            name: name.into(),
            soft,
            hard,
        };
        assert_eq!(
            Ulimit::parse("nofile=1062:1062"),
            Ok(u("nofile", 1062, 1062))
        );
        assert_eq!(Ulimit::parse("nproc=10"), Ok(u("nproc", 10, 10)));
        assert_eq!(Ulimit::parse("memlock=-1:-1"), Ok(u("memlock", -1, -1)));
        assert_eq!(Ulimit::parse("core=5:-1"), Ok(u("core", 5, -1)));
        assert_eq!(
            Ulimit::parse("nofile"),
            Err("invalid ulimit argument: nofile".into())
        );
        assert_eq!(Ulimit::parse("as=1"), Err("invalid ulimit type: as".into()));
        assert_eq!(
            Ulimit::parse("nofile=2:1"),
            Err("ulimit soft limit must be less than or equal to hard limit: 2 > 1".into())
        );
        assert!(
            Ulimit::parse("nofile=-1:5")
                .unwrap_err()
                .contains("soft: -1 (unlimited), hard: 5")
        );
        assert!(
            Ulimit::parse("nofile=1:2:3")
                .unwrap_err()
                .starts_with("too many limit value arguments")
        );
        assert!(Ulimit::parse("nofile=x").is_err());
    }
}
