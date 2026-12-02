//! Standalone build backends and OCI / Docker image exporters for `kiri-forge`.
//!
//! Supports three ways to run `kiri-forge build`:
//! 1. Standalone file/directory export (`-o type=oci,dest=...`, `-o type=tar,dest=...`,
//!    `--oci-dir`, `--standalone`) using [`LocalStore`], local OCI layouts or an
//!    available Docker/Kiri socket for base images, and either a container socket
//!    or the Linux namespace + `pivot_root` + `overlayfs` sandbox (`crate::sandbox`)
//!    for `RUN` steps (refusing unsandboxed execution on non-Linux).
//! 2. Native Kiri daemon build (`POST /kiri/build` with `"builder": "forge"` and
//!    optional `/kiri/build/ssh` agent forwarding).
//! 3. Standard `dockerd` build when the socket returns 404 on `/kiri/build`:
//!    resolves base images and runs `RUN` steps through the standard Docker Engine
//!    HTTP API, then loads the built image tar via `POST /images/load`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
    PermissionsExt as _,
};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Condvar;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::layertar::{self, Entry, Kind};
use crate::ports::{
    CopyLayer, Digest, Error, FolderTime, HttpReply, ImageRecord, ImageSource, LayerBlob, LayerId,
    LayerStore, MountKind, Network, NewLayer, Platform, PreviousLayer, Removals, ResolvedImage,
    RootView, StepLayerMode, StepOutcome, StepRequest, StepRunner, Stream, WritableFolder,
};
use crate::splice::{Bodies, Previous, Run};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const REF_ANNOTATION: &str = "org.opencontainers.image.ref.name";

// ---- 1. Local content-addressed layer & image store ----

/// Cached file metadata for fast O(1) layer existence checks on warm builds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LayerStat {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
}

impl LayerStat {
    fn of(meta: &fs::Metadata) -> Self {
        LayerStat {
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            ino: meta.ino(),
        }
    }

    fn parse(line: &str) -> Option<(Digest, LayerStat)> {
        let mut parts = line.split_whitespace();
        let d = Digest::parse(parts.next()?).ok()?;
        let stat = LayerStat {
            size: parts.next()?.parse().ok()?,
            mtime_sec: parts.next()?.parse().ok()?,
            mtime_nsec: parts.next()?.parse().ok()?,
            ctime_sec: parts.next()?.parse().ok()?,
            ctime_nsec: parts.next()?.parse().ok()?,
            ino: parts.next()?.parse().ok()?,
        };
        if parts.next().is_some() {
            return None;
        }
        Some((d, stat))
    }

    fn format(&self, d: &Digest) -> String {
        format!(
            "{} {} {} {} {} {} {}\n",
            d.as_str(),
            self.size,
            self.mtime_sec,
            self.mtime_nsec,
            self.ctime_sec,
            self.ctime_nsec,
            self.ino
        )
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn verify_layers_env() -> bool {
    matches!(
        std::env::var("KIRI_BUILD_VERIFY").as_deref(),
        Ok("1" | "true")
    )
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct EphemeralLayer {
    unpacked_dir: PathBuf,
    has_wh: bool,
    tar_info: Mutex<Option<(PathBuf, Digest)>>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PipelinedLayer {
    temp_unpacked_dir: PathBuf,
    unpacked_root: PathBuf,
    has_wh: bool,
    state: Mutex<Option<Result<Digest, String>>>,
    cv: Condvar,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Local content-addressed layer and image store backed by a folder on disk.
#[derive(Debug)]
pub struct LocalStore {
    root: PathBuf,
    index: Arc<Mutex<BTreeSet<Digest>>>,
    stats: Arc<Mutex<HashMap<Digest, LayerStat>>>,
    removed: Arc<Mutex<BTreeSet<Digest>>>,
    dirty: Arc<AtomicBool>,
    images: Mutex<HashMap<Digest, ImageRecord>>,
    tmp_n: Arc<AtomicU64>,
    _active_build_lock: Option<File>,
    #[cfg(target_os = "linux")]
    ephemeral: Mutex<HashMap<Digest, Arc<EphemeralLayer>>>,
    #[cfg(target_os = "linux")]
    pipelined: Mutex<HashMap<Digest, Arc<PipelinedLayer>>>,
}

impl Drop for LocalStore {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let piped: Vec<Arc<PipelinedLayer>> = self
                .pipelined
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, v)| v)
                .collect();
            for p in piped {
                if let Some(jh) = p.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = jh.join();
                }
                let res = p.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                match res {
                    Some(Ok(real_d)) => {
                        crate::sandbox::finalize_pipelined_dir(
                            &p.unpacked_root,
                            &real_d,
                            &p.temp_unpacked_dir,
                        );
                    }
                    _ => {
                        crate::sandbox::force_remove_all(&p.temp_unpacked_dir);
                    }
                }
            }

            let ephs: Vec<Arc<EphemeralLayer>> = self
                .ephemeral
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, v)| v)
                .collect();
            for e in ephs {
                crate::sandbox::force_remove_all(&e.unpacked_dir);
                if let Some((tar, _)) = e.tar_info.lock().unwrap_or_else(|x| x.into_inner()).take()
                {
                    let _ = fs::remove_file(tar);
                }
            }
        }
        let _ = self.flush();
        if let Some(f) = &self._active_build_lock {
            // Explicitly unlock the open file description before closing so a
            // concurrent `fork()` in another thread before `execve` never holds `LOCK_SH`.
            // SAFETY: `f` is a valid open descriptor owned by `self`.
            unsafe {
                let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} is not a directory", path.display()),
                ));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
    }
}

fn flock_blocking(file: &File, op: libc::c_int) -> io::Result<()> {
    loop {
        // SAFETY: `file` holds a valid open descriptor for `flock`.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn store_lock(root: &Path) -> io::Result<File> {
    let lock_path = root.join("store.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    flock_blocking(&file, libc::LOCK_EX)?;
    Ok(file)
}

fn open_active_builds_lock(root: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(root.join("active-builds.lock"))
}

fn try_flock_nb(file: &File, op: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: `file` holds a valid open FD for `flock`.
        if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Ok(false);
        }
        return Err(e);
    }
}

fn acquire_shared_build_lock(root: &Path) -> io::Result<Option<File>> {
    let f = open_active_builds_lock(root)?;
    flock_blocking(&f, libc::LOCK_SH)?;
    Ok(Some(f))
}

/// Attempts a non-blocking exclusive `flock` on `<store>/active-builds.lock`.
/// Returns `Ok(Some(file))` when no live `LocalStore` holds `LOCK_SH`, or
/// `Ok(None)` when at least one active build/store is currently running.
pub(crate) fn try_exclusive_build_lock(root: &Path) -> io::Result<Option<File>> {
    let f = open_active_builds_lock(root)?;
    if try_flock_nb(&f, libc::LOCK_EX)? {
        Ok(Some(f))
    } else {
        Ok(None)
    }
}

impl LocalStore {
    /// Opens or initializes a [`LocalStore`] at `root`, acquiring a shared
    /// `flock(LOCK_SH)` on `active-builds.lock` for concurrent GC coordination.
    pub fn open(root: &Path) -> Result<LocalStore, Error> {
        Self::open_inner(root, true)
    }

    /// Opens `root` without holding `active-builds.lock` so `prune_store` can probe
    /// `try_exclusive_build_lock` against genuinely external concurrent builds.
    pub(crate) fn open_for_prune(root: &Path) -> Result<LocalStore, Error> {
        Self::open_inner(root, false)
    }

    fn open_inner(root: &Path, take_build_lock: bool) -> Result<LocalStore, Error> {
        create_private_dir(root)?;
        for sub in ["layers", "unpacked", "images", "refs", "tmp", "sandboxes"] {
            create_private_dir(&root.join(sub))?;
        }
        for opt in ["compressed", "registry-cache", "indexes"] {
            let p = root.join(opt);
            if p.is_dir() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
            }
        }
        let active_build_lock = if take_build_lock {
            acquire_shared_build_lock(root)?
        } else {
            None
        };
        sweep_stale_sandboxes(&root.join("sandboxes"), "step-");
        sweep_stale_sandboxes(&root.join("tmp"), "step-upper-");
        let mut index = BTreeSet::new();
        match fs::read_to_string(root.join("layers.index")) {
            Ok(text) => {
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(d) = Digest::parse(line.trim()) {
                        index.insert(d);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut stats = HashMap::new();
        if let Ok(text) = fs::read_to_string(root.join("layers.stats")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Some((d, st)) = LayerStat::parse(line)
                    && index.contains(&d)
                {
                    stats.insert(d, st);
                }
            }
        }
        Ok(LocalStore {
            root: root.to_path_buf(),
            index: Arc::new(Mutex::new(index)),
            stats: Arc::new(Mutex::new(stats)),
            removed: Arc::new(Mutex::new(BTreeSet::new())),
            dirty: Arc::new(AtomicBool::new(false)),
            images: Mutex::new(HashMap::new()),
            tmp_n: Arc::new(AtomicU64::new(0)),
            _active_build_lock: active_build_lock,
            #[cfg(target_os = "linux")]
            ephemeral: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            pipelined: Mutex::new(HashMap::new()),
        })
    }

    /// Root directory of this [`LocalStore`] on disk.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Root directory of this [`LocalStore`].
    pub fn root_path(&self) -> &Path {
        &self.root
    }

    /// Mounts a read-only `overlayfs` view of `layers` backed by `<store>/unpacked/`
    /// on Linux when running as root.
    #[cfg(target_os = "linux")]
    pub fn mount_view(&self, layers: &[LayerId], work: &Path) -> Result<RootView, Error> {
        crate::sandbox::mount_readonly_view(self, layers, work)
    }

    /// Every layer digest currently indexed in the store.
    pub fn layers_list(&self) -> Vec<Digest> {
        self.index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Byte size on disk of the layer identified by `diff_id`, if present.
    pub fn layer_size(&self, diff_id: &Digest) -> Option<u64> {
        if !self
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(diff_id)
        {
            return None;
        }
        fs::metadata(self.layer_path(diff_id)).ok().map(|m| m.len())
    }

    /// Streams and verifies the uncompressed tar of layer `diff_id` into `out`.
    pub fn read_layer_by_digest(&self, diff_id: &Digest, out: &mut dyn Write) -> Result<u64, Error> {
        self.read_layer(&LayerId(diff_id.to_string()), out)
    }

    /// Flushes any buffered layer index and stat changes to disk under `<root>/store.lock`
    /// with a single durability `sync_all`.
    pub fn flush(&self) -> io::Result<()> {
        if !self.dirty.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = store_lock(&self.root)?;
        let mut idx = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let mut sts = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        let mut rem = self.removed.lock().unwrap_or_else(|e| e.into_inner());
        if !self.dirty.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Ok(text) = fs::read_to_string(self.root.join("layers.index")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(d) = Digest::parse(line.trim())
                    && !rem.contains(&d)
                    && Self::layer_path_in(&self.root, &d).is_file()
                {
                    idx.insert(d);
                }
            }
        }
        if let Ok(text) = fs::read_to_string(self.root.join("layers.stats")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Some((d, st)) = LayerStat::parse(line)
                    && idx.contains(&d)
                    && !sts.contains_key(&d)
                {
                    sts.insert(d, st);
                }
            }
        }
        sts.retain(|d, _| idx.contains(d));
        Self::write_index_in(&self.root, &idx)?;
        Self::write_stats_in(&self.root, &sts)?;
        rem.clear();
        self.dirty.store(false, Ordering::Release);
        for d in [&self.root, &self.root.join("layers")] {
            if let Ok(f) = File::open(d) {
                let _ = f.sync_all();
            }
        }
        Ok(())
    }

    /// Removes `digests` from the layer index and deletes their files and any unpacked caches.
    pub fn remove_layers(&self, digests: &[Digest]) -> Result<usize, Error> {
        if digests.is_empty() {
            return Ok(0);
        }
        let _guard = store_lock(&self.root)?;
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed_set = self.removed.lock().unwrap_or_else(|e| e.into_inner());
        let unpacked_roots: Vec<PathBuf> = fs::read_dir(&self.root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let s = name.to_str()?;
                ((s == "unpacked" || s.starts_with("unpacked-")) && e.path().is_dir())
                    .then(|| e.path())
            })
            .collect();
        let comp_dir = self.root.join("compressed");
        let mut removed = 0usize;
        for d in digests {
            let had = index.remove(d);
            stats.remove(d);
            removed_set.insert(d.clone());
            let hex = d.hex();
            let tar = self.layer_path(d);
            if fs::remove_file(&tar).is_ok() || had {
                removed += 1;
            }
            for uroot in &unpacked_roots {
                let unpacked = uroot.join(hex);
                if unpacked.exists() {
                    #[cfg(target_os = "linux")]
                    crate::sandbox::force_remove_all(&unpacked);
                    #[cfg(not(target_os = "linux"))]
                    let _ = fs::remove_dir_all(&unpacked);
                }
                for ext in ["done", "wh", "lock"] {
                    let _ = fs::remove_file(uroot.join(format!("{hex}.{ext}")));
                }
            }
            let _ = fs::remove_file(comp_dir.join(format!("{hex}.tgz")));
            let _ = fs::remove_file(comp_dir.join(format!("{hex}.json")));
        }
        if let Ok(text) = fs::read_to_string(self.root.join("layers.index")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(d) = Digest::parse(line.trim())
                    && !removed_set.contains(&d)
                    && Self::layer_path_in(&self.root, &d).is_file()
                {
                    index.insert(d);
                }
            }
        }
        if let Ok(text) = fs::read_to_string(self.root.join("layers.stats")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Some((d, st)) = LayerStat::parse(line)
                    && index.contains(&d)
                    && !stats.contains_key(&d)
                {
                    stats.insert(d, st);
                }
            }
        }
        stats.retain(|d, _| index.contains(d));
        self.write_index(&index)?;
        self.write_stats(&stats)?;
        removed_set.clear();
        self.dirty.store(false, Ordering::Release);
        for d in [&self.root, &self.root.join("layers")] {
            if let Ok(f) = File::open(d) {
                let _ = f.sync_all();
            }
        }
        Ok(removed)
    }

    /// Records a named reference (`refs/<sha256>.json`) pointing to an image or multi-platform index.
    pub fn record_ref(
        &self,
        reference: &str,
        id: &Digest,
        manifests: &[Digest],
    ) -> Result<(), Error> {
        let familiar = familiar_tags(&[reference.to_owned()])
            .into_iter()
            .next()
            .unwrap_or_else(|| reference.to_owned());
        let key = Digest::of(reference.as_bytes());
        let ref_path = self.root.join("refs").join(format!("{}.json", key.hex()));
        let manifest_list: Vec<&str> = manifests.iter().map(Digest::as_str).collect();
        if let Ok(existing) = fs::read(&ref_path)
            && let Ok(v) = serde_json::from_slice::<Value>(&existing)
            && v["id"].as_str() == Some(id.as_str())
            && v["ref"].as_str() == Some(reference)
            && v["manifests"]
                .as_array()
                .is_some_and(|a| a.iter().filter_map(|x| x.as_str()).eq(manifest_list.iter().copied()))
        {
            return Ok(());
        }
        let disk = json!({
            "ref": reference,
            "familiar": familiar,
            "id": id.as_str(),
            "manifests": manifest_list,
            "updated_at": now_secs(),
        });
        fs::create_dir_all(self.root.join("refs"))?;
        write_atomic(&ref_path, disk.to_string().as_bytes())?;
        Ok(())
    }

    /// Records a multi-platform OCI Image Index metadata file and its tag references.
    pub fn record_multi_index(
        &self,
        index_id: &Digest,
        index_bytes: &[u8],
        platform_ids: &[Digest],
        names: &[String],
    ) -> Result<(), Error> {
        let indexes_dir = self.root.join("indexes");
        create_private_dir(&indexes_dir)?;
        let disk = json!({
            "id": index_id.as_str(),
            "index_b64": crate::rpc::b64::encode(index_bytes),
            "manifests": platform_ids.iter().map(Digest::as_str).collect::<Vec<_>>(),
            "names": names,
            "updated_at": now_secs(),
        });
        write_atomic(
            &indexes_dir.join(format!("{}.json", index_id.hex())),
            disk.to_string().as_bytes(),
        )?;
        for name in names {
            self.record_ref(name, index_id, platform_ids)?;
        }
        Ok(())
    }
    /// Retrieves a locally built/tagged image from `refs/` + `images/` matching
    /// `reference` and `platform`, verifying all layer tar files are present.
    pub fn resolve_local_image(
        &self,
        reference: &str,
        platform: &Platform,
    ) -> Option<(ResolvedImage, Vec<u8>, HashMap<String, PathBuf>)> {
        let mut candidates = vec![reference.to_owned()];
        if let Ok(r) = crate::convert::reference::parse_normalized_named(reference) {
            let full = r.clone().tag_name_only().to_string();
            let fam = r.tag_name_only().familiar();
            if !candidates.contains(&full) {
                candidates.push(full);
            }
            if !candidates.contains(&fam) {
                candidates.push(fam);
            }
        }
        for cand in &candidates {
            let key = Digest::of(cand.as_bytes());
            let Ok(bytes) = fs::read(self.root.join("refs").join(format!("{}.json", key.hex())))
            else {
                continue;
            };
            let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let mut image_ids = Vec::new();
            if let Some(id_str) = v["id"].as_str()
                && let Ok(id) = Digest::parse(id_str)
            {
                image_ids.push(id);
            }
            if let Some(arr) = v["manifests"].as_array() {
                for m in arr {
                    if let Some(s) = m.as_str()
                        && let Ok(id) = Digest::parse(s)
                        && !image_ids.contains(&id)
                    {
                        image_ids.push(id);
                    }
                }
            }
            for id in image_ids {
                if let Some(found) = self.match_local_image(&id, reference, platform) {
                    return Some(found);
                }
            }
        }
        None
    }

    fn match_local_image(
        &self,
        id: &Digest,
        reference: &str,
        platform: &Platform,
    ) -> Option<(ResolvedImage, Vec<u8>, HashMap<String, PathBuf>)> {
        let rec = self.recorded_image(id)?;
        let cfg_val = serde_json::from_slice::<Value>(&rec.config).ok()?;
        if cfg_val["os"].as_str() != Some(platform.os.as_str())
            || cfg_val["architecture"].as_str() != Some(platform.architecture.as_str())
        {
            return None;
        }
        if let Some(cfg_var) = cfg_val["variant"].as_str().filter(|s| !s.is_empty())
            && !platform.variant.is_empty()
            && cfg_var != platform.variant
        {
            return None;
        }
        let mut layers = Vec::with_capacity(rec.layers.len());
        let mut layer_files = HashMap::with_capacity(rec.layers.len());
        for l in &rec.layers {
            let diff_id = self.diff_id(l).ok()?;
            let path = self.layer_file(l)?;
            let meta = fs::metadata(&path).ok()?;
            layers.push(LayerBlob {
                digest: diff_id.clone(),
                media_type: OCI_LAYER_TAR.to_owned(),
                size: meta.len(),
                diff_id: diff_id.clone(),
            });
            layer_files.insert(diff_id.to_string(), path);
        }
        let config_digest = Digest::of(&rec.config);
        Some((
            ResolvedImage {
                reference: reference.to_owned(),
                root_digest: id.clone(),
                manifest_digest: id.clone(),
                config_digest,
                layers,
            },
            rec.config,
            layer_files,
        ))
    }

    /// Retrieves a recorded image by its config digest.
    pub fn recorded_image(&self, id: &Digest) -> Option<ImageRecord> {
        if let Some(rec) = self
            .images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
        {
            return Some(rec);
        }
        let bytes = fs::read(self.root.join("images").join(format!("{}.json", id.hex()))).ok()?;
        let v: Value = serde_json::from_slice(&bytes).ok()?;
        let config = crate::rpc::b64::decode(v["config_b64"].as_str()?)?;
        let layers = v["layers"]
            .as_array()?
            .iter()
            .filter_map(|x| x.as_str().map(|s| LayerId(s.to_owned())))
            .collect();
        let names = v["names"]
            .as_array()?
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect();
        Some(ImageRecord {
            config,
            layers,
            names,
        })
    }

    fn layer_path(&self, d: &Digest) -> PathBuf {
        Self::layer_path_in(&self.root, d)
    }

    fn layer_path_in(root: &Path, d: &Digest) -> PathBuf {
        root.join("layers").join(format!("{}.tar", d.hex()))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn layer_unpacked_hint(&self, layer: &LayerId) -> Option<(PathBuf, bool)> {
        let d = Digest::parse(&layer.0).ok()?;
        if let Some(eph) = self
            .ephemeral
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&d)
            .cloned()
        {
            return Some((eph.unpacked_dir.clone(), eph.has_wh));
        }
        if let Some(pipe) = self
            .pipelined
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&d)
            .cloned()
            && pipe.temp_unpacked_dir.is_dir()
        {
            return Some((pipe.temp_unpacked_dir.clone(), pipe.has_wh));
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn wait_pipelined(pipe: &PipelinedLayer) -> Result<Digest, Error> {
        let mut guard = pipe.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            guard = pipe.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        match guard.as_ref() {
            Some(Ok(d)) => Ok(d.clone()),
            Some(Err(m)) => Err(Error::Io(io::Error::other(m.clone()))),
            None => Err(Error::Io(io::Error::other("pipelined layer incomplete"))),
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_ephemeral_tar(&self, eph: &EphemeralLayer) -> Result<(PathBuf, Digest), Error> {
        let mut guard = eph.tar_info.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref path, ref dig)) = *guard
            && path.is_file()
        {
            return Ok((path.clone(), dig.clone()));
        }
        let tmp = self.root.join("tmp").join(format!(
            "eph-tar-{}-{}.tar",
            std::process::id(),
            self.tmp_n.fetch_add(1, Ordering::Relaxed)
        ));
        let mut hw = HashingWriter {
            inner: File::create(&tmp)?,
            hash: Sha256::new(),
            bytes: 0,
        };
        let res = crate::sandbox::write_overlay_upper_tar(&eph.unpacked_dir, &mut hw)
            .map(|()| Digest::from_hash(&hw.hash.finalize()));
        let d = match res {
            Ok(d) => d,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        *guard = Some((tmp.clone(), d.clone()));
        Ok((tmp, d))
    }

    fn id_digest(&self, layer: &LayerId) -> Result<Digest, Error> {
        let d =
            Digest::parse(&layer.0).map_err(|_| Error::NotFound(format!("layer {}", layer.0)))?;
        #[cfg(target_os = "linux")]
        {
            if self
                .ephemeral
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&d)
            {
                return Ok(d);
            }
            if let Some(pipe) = self
                .pipelined
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&d)
                .cloned()
            {
                return Self::wait_pipelined(&pipe);
            }
        }
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        if index.contains(&d) {
            return Ok(d);
        }
        if let Ok(text) = fs::read_to_string(self.root.join("layers.index")) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(parsed) = Digest::parse(line.trim()) {
                    index.insert(parsed);
                }
            }
        }
        if index.contains(&d) {
            Ok(d)
        } else {
            Err(Error::NotFound(format!("layer {d}")))
        }
    }

    fn write_index(&self, index: &BTreeSet<Digest>) -> io::Result<()> {
        Self::write_index_in(&self.root, index)
    }

    fn write_index_in(root: &Path, index: &BTreeSet<Digest>) -> io::Result<()> {
        let text: String = index.iter().map(|d| format!("{d}\n")).collect();
        write_atomic(&root.join("layers.index"), text.as_bytes())
    }

    fn write_stats(&self, stats: &HashMap<Digest, LayerStat>) -> io::Result<()> {
        Self::write_stats_in(&self.root, stats)
    }

    fn write_stats_in(root: &Path, stats: &HashMap<Digest, LayerStat>) -> io::Result<()> {
        let mut keys: Vec<&Digest> = stats.keys().collect();
        keys.sort();
        let text: String = keys.into_iter().map(|d| stats[d].format(d)).collect();
        write_atomic(&root.join("layers.stats"), text.as_bytes())
    }

    fn commit(
        &self,
        write: impl FnOnce(&mut HashingWriter<File>) -> Result<(), Error>,
    ) -> Result<Digest, Error> {
        Self::commit_in(
            &self.root,
            &self.index,
            &self.stats,
            &self.removed,
            &self.dirty,
            &self.tmp_n,
            write,
        )
    }

    fn commit_in(
        root: &Path,
        index: &Mutex<BTreeSet<Digest>>,
        stats: &Mutex<HashMap<Digest, LayerStat>>,
        removed: &Mutex<BTreeSet<Digest>>,
        dirty: &AtomicBool,
        tmp_n: &AtomicU64,
        write: impl FnOnce(&mut HashingWriter<File>) -> Result<(), Error>,
    ) -> Result<Digest, Error> {
        let tmp = root.join("tmp").join(format!(
            "{}-{}.tar",
            std::process::id(),
            tmp_n.fetch_add(1, Ordering::Relaxed)
        ));
        let mut hw = HashingWriter {
            inner: File::create(&tmp)?,
            hash: Sha256::new(),
            bytes: 0,
        };
        let res = write(&mut hw).map(|()| Digest::from_hash(&hw.hash.finalize()));
        let d = match res {
            Ok(d) => d,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        Self::publish_in(root, index, stats, removed, dirty, &tmp, &d)?;
        Ok(d)
    }

    fn publish(&self, tmp: &Path, d: &Digest) -> Result<(), Error> {
        Self::publish_in(
            &self.root,
            &self.index,
            &self.stats,
            &self.removed,
            &self.dirty,
            tmp,
            d,
        )
    }

    fn publish_in(
        root: &Path,
        index: &Mutex<BTreeSet<Digest>>,
        stats: &Mutex<HashMap<Digest, LayerStat>>,
        removed: &Mutex<BTreeSet<Digest>>,
        dirty: &AtomicBool,
        tmp: &Path,
        d: &Digest,
    ) -> Result<(), Error> {
        let dst = Self::layer_path_in(root, d);
        fs::rename(tmp, &dst)?;
        let stat = fs::metadata(&dst).ok().map(|m| LayerStat::of(&m));
        let mut idx = index.lock().unwrap_or_else(|e| e.into_inner());
        let inserted = idx.insert(d.clone());
        drop(idx);
        let mut stat_changed = false;
        if let Some(st) = stat {
            let mut sts = stats.lock().unwrap_or_else(|e| e.into_inner());
            if sts.get(d) != Some(&st) {
                sts.insert(d.clone(), st);
                stat_changed = true;
            }
        }
        let unremoved = removed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(d);
        if inserted || stat_changed || unremoved {
            dirty.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn copy_spliced(
        &self,
        copy: &CopyLayer,
        previous: Option<(&LayerId, &Bodies)>,
        runs: &[Run],
    ) -> Result<(NewLayer, Bodies), Error> {
        let prev_file = match previous {
            Some((l, _)) => Some(File::open(self.layer_path(&self.id_digest(l)?))?),
            None => None,
        };
        let mut out_bodies = Bodies::default();
        let d = self.commit(|f| {
            let prev = prev_file
                .as_ref()
                .zip(previous)
                .map(|(tar, (_, bodies))| Previous { tar, bodies });
            let (bodies, _) = layertar::write_spliced(copy, f, prev, runs)?;
            out_bodies = bodies;
            Ok(())
        })?;
        Ok((NewLayer::new(LayerId(d.to_string())), out_bodies))
    }

    fn lower_children(&self, lower: &[LayerId], dir: &str) -> Result<BTreeSet<String>, Error> {
        let mut names = BTreeSet::new();
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        for l in lower {
            let d = self.id_digest(l)?;
            let f = File::open(self.layer_path(&d))?;
            let mut archive = tar::Archive::new(f);
            for e in archive.entries()? {
                let e = e?;
                let path = String::from_utf8_lossy(&e.path_bytes())
                    .trim_end_matches('/')
                    .to_owned();
                let rest = if prefix.is_empty() {
                    path.as_str()
                } else {
                    match path.strip_prefix(&prefix) {
                        Some(r) => r,
                        None => continue,
                    }
                };
                let child = rest.split('/').next().unwrap_or_default();
                if child == ".wh..wh..opq" {
                    names.clear();
                } else if let Some(gone) = child.strip_prefix(".wh.") {
                    names.remove(gone);
                } else if !child.is_empty() {
                    names.insert(child.to_owned());
                }
            }
        }
        Ok(names)
    }
}

impl LayerStore for LocalStore {
    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        let mut has = self
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(diff_id);
        if !has {
            let intentionally_removed = self
                .removed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(diff_id);
            if !intentionally_removed
                && let Ok(text) = fs::read_to_string(self.root.join("layers.index"))
            {
                let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(parsed) = Digest::parse(line.trim()) {
                        index.insert(parsed);
                    }
                }
                has = index.contains(diff_id);
            }
            if has && let Ok(text) = fs::read_to_string(self.root.join("layers.stats")) {
                let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    if let Some((d, st)) = LayerStat::parse(line) {
                        stats.entry(d).or_insert(st);
                    }
                }
            }
        }
        if !has {
            return Ok(None);
        }
        let p = self.layer_path(diff_id);
        let mark_removed = |d: &Digest, rm_file: bool| {
            if rm_file {
                let _ = fs::remove_file(&p);
            }
            self.index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(d);
            self.stats
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(d);
            self.removed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(d.clone());
            self.dirty.store(true, Ordering::Release);
        };
        let Ok(meta) = fs::metadata(&p) else {
            mark_removed(diff_id, false);
            return Ok(None);
        };
        if !meta.is_file() {
            return Ok(None);
        }
        let cur_stat = LayerStat::of(&meta);
        if !verify_layers_env() {
            let matched = self
                .stats
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(diff_id)
                .is_some_and(|s| s == &cur_stat);
            if matched {
                return Ok(Some(LayerId(diff_id.to_string())));
            }
        }
        match File::open(&p) {
            Ok(mut f) => {
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 256 << 10];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                }
                if &Digest::from_hash(&h.finalize()) == diff_id {
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    if stats.get(diff_id) != Some(&cur_stat) {
                        stats.insert(diff_id.clone(), cur_stat);
                        self.dirty.store(true, Ordering::Release);
                    }
                    Ok(Some(LayerId(diff_id.to_string())))
                } else {
                    mark_removed(diff_id, true);
                    Ok(None)
                }
            }
            Err(_) => {
                mark_removed(diff_id, false);
                Ok(None)
            }
        }
    }

    fn is_ephemeral_layer(&self, layer: &LayerId) -> bool {
        #[cfg(target_os = "linux")]
        if let Ok(parsed) = Digest::parse(&layer.0) {
            return self
                .ephemeral
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&parsed);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = layer;
        false
    }

    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        self.id_digest(layer)
    }

    fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        if let Ok(parsed) = Digest::parse(&layer.0)
            && let Some(eph) = self
                .ephemeral
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&parsed)
                .cloned()
        {
            return self.ensure_ephemeral_tar(&eph).ok().map(|(p, _)| p);
        }
        let d = self.id_digest(layer).ok()?;
        let p = self.layer_path(&d);
        p.is_file().then_some(p)
    }

    fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
        #[cfg(target_os = "linux")]
        let (path, expect_digest) = {
            if let Ok(parsed) = Digest::parse(&layer.0)
                && let Some(eph) = self
                    .ephemeral
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&parsed)
                    .cloned()
            {
                self.ensure_ephemeral_tar(&eph)?
            } else {
                let d = self.id_digest(layer)?;
                (self.layer_path(&d), d)
            }
        };
        #[cfg(not(target_os = "linux"))]
        let (path, expect_digest) = {
            let d = self.id_digest(layer)?;
            (self.layer_path(&d), d)
        };
        let mut f = File::open(path)?;
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 256 << 10];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        let got = Digest::from_hash(&hash.finalize());
        if got != expect_digest {
            return Err(Error::Mismatch(format!(
                "layer {expect_digest} reads back as {got}"
            )));
        }
        Ok(total)
    }

    fn take_step_layer(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
    ) -> Result<NewLayer, Error> {
        self.take_step_layer_mode(folder, lower, StepLayerMode::Persistent)
    }

    fn take_step_layer_mode(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
        mode: StepLayerMode,
    ) -> Result<NewLayer, Error> {
        let (removed, opaque) = match &folder.removals {
            Removals::Overlay => {
                #[cfg(target_os = "linux")]
                {
                    if let Some(staged) = crate::sandbox::take_staged_upper(&folder.path) {
                        match mode {
                            StepLayerMode::Ephemeral => {
                                let n = self.tmp_n.fetch_add(1, Ordering::Relaxed);
                                let synth = Digest::of(
                                    format!(
                                        "kiri-forge-ephemeral:{}:{n}:{}",
                                        std::process::id(),
                                        self.root.display()
                                    )
                                    .as_bytes(),
                                );
                                let (dir, has_wh) = crate::sandbox::adopt_staged_dir(
                                    &staged.unpacked_root,
                                    &format!("eph-{}", synth.hex()),
                                    &staged.upper_dir,
                                )?;
                                crate::sandbox::force_remove_all(&folder.path);
                                self.ephemeral
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(
                                        synth.clone(),
                                        Arc::new(EphemeralLayer {
                                            unpacked_dir: dir,
                                            has_wh,
                                            tar_info: Mutex::new(None),
                                        }),
                                    );
                                return Ok(NewLayer::new(LayerId(synth.to_string())));
                            }
                            StepLayerMode::Pipelined => {
                                let n = self.tmp_n.fetch_add(1, Ordering::Relaxed);
                                let pend = Digest::of(
                                    format!(
                                        "kiri-forge-pipelined:{}:{n}:{}",
                                        std::process::id(),
                                        self.root.display()
                                    )
                                    .as_bytes(),
                                );
                                let (temp_dir, has_wh) = crate::sandbox::adopt_staged_dir(
                                    &staged.unpacked_root,
                                    &format!("pend-{}", pend.hex()),
                                    &staged.upper_dir,
                                )?;
                                crate::sandbox::force_remove_all(&folder.path);
                                let pipe = Arc::new(PipelinedLayer {
                                    temp_unpacked_dir: temp_dir,
                                    unpacked_root: staged.unpacked_root,
                                    has_wh,
                                    state: Mutex::new(None),
                                    cv: Condvar::new(),
                                    worker: Mutex::new(None),
                                });
                                let root_c = self.root.clone();
                                let index_c = Arc::clone(&self.index);
                                let stats_c = Arc::clone(&self.stats);
                                let removed_c = Arc::clone(&self.removed);
                                let dirty_c = Arc::clone(&self.dirty);
                                let tmp_n_c = Arc::clone(&self.tmp_n);
                                let pipe_c = Arc::clone(&pipe);
                                let jh = std::thread::Builder::new()
                                    .name("kiri-layer-pipe".into())
                                    .spawn(move || {
                                        struct AbortGuard<'a>(&'a PipelinedLayer);
                                        impl Drop for AbortGuard<'_> {
                                            fn drop(&mut self) {
                                                let mut st = self
                                                    .0
                                                    .state
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                if st.is_none() {
                                                    *st = Some(Err(
                                                        "pipelined layer worker exited unexpectedly"
                                                            .into(),
                                                    ));
                                                    self.0.cv.notify_all();
                                                }
                                            }
                                        }
                                        let _guard = AbortGuard(&pipe_c);
                                        let res = Self::commit_in(
                                            &root_c,
                                            &index_c,
                                            &stats_c,
                                            &removed_c,
                                            &dirty_c,
                                            &tmp_n_c,
                                            |f| {
                                                crate::sandbox::write_overlay_upper_tar(
                                                    &pipe_c.temp_unpacked_dir,
                                                    f,
                                                )
                                            },
                                        )
                                        .map_err(|e| e.to_string());
                                        let mut st = pipe_c
                                            .state
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        *st = Some(res);
                                        pipe_c.cv.notify_all();
                                    })
                                    .map_err(Error::Io)?;
                                *pipe.worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(jh);
                                self.pipelined
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(pend.clone(), pipe);
                                return Ok(NewLayer::new(LayerId(pend.to_string())));
                            }
                            StepLayerMode::Persistent => {
                                let d = self.commit(|f| {
                                    crate::sandbox::write_overlay_upper_tar(&staged.upper_dir, f)
                                })?;
                                crate::sandbox::adopt_upper_into_unpacked_root(
                                    &staged.unpacked_root,
                                    &d,
                                    &staged.upper_dir,
                                );
                                crate::sandbox::force_remove_all(&folder.path);
                                return Ok(NewLayer::new(LayerId(d.to_string())));
                            }
                        }
                    }
                    if let Some((prebuilt_tar, d)) =
                        crate::sandbox::take_prebuilt_step_tar(&folder.path)
                    {
                        let dst_tmp = self.root.join("tmp").join(format!(
                            "{}-{}.tar",
                            std::process::id(),
                            self.tmp_n.fetch_add(1, Ordering::Relaxed)
                        ));
                        if fs::rename(&prebuilt_tar, &dst_tmp).is_err() {
                            fs::copy(&prebuilt_tar, &dst_tmp)?;
                        }
                        self.publish(&dst_tmp, &d)?;
                        crate::sandbox::force_remove_all(&folder.path);
                        return Ok(NewLayer::new(LayerId(d.to_string())));
                    }
                    let d =
                        self.commit(|f| crate::sandbox::write_overlay_upper_tar(&folder.path, f))?;
                    crate::sandbox::adopt_upper_into_unpacked(&self.root, &d, &folder.path);
                    return Ok(NewLayer::new(LayerId(d.to_string())));
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = mode;
                    return Err(Error::Unsupported(
                        "overlay uppers require Linux".into(),
                    ));
                }
            }
            Removals::Listed { removed, opaque } => (removed, opaque),
        };
        let _ = mode;
        let mut items: BTreeMap<Vec<Vec<u8>>, StepItem> = BTreeMap::new();
        walk_step_upper(&folder.path, "", &mut items)?;
        for r in removed {
            check_rel_path(r)?;
            items.insert(path_sort_key(r), StepItem::Whiteout(r.clone()));
        }
        for dir in opaque {
            if !dir.is_empty() {
                check_rel_path(dir)?;
            }
            for child in self.lower_children(lower, dir)? {
                let path = if dir.is_empty() {
                    child
                } else {
                    format!("{dir}/{child}")
                };
                items
                    .entry(path_sort_key(&path))
                    .or_insert(StepItem::Whiteout(path));
            }
        }
        let d = self.commit(|f| {
            let mut head = Vec::with_capacity(3 * layertar::BLOCK);
            for item in items.values() {
                item.write_to(f, &mut head)?;
            }
            f.write_all(&layertar::END)?;
            Ok(())
        })?;
        let _ = fs::remove_dir_all(&folder.path);
        Ok(NewLayer::new(LayerId(d.to_string())))
    }

    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error> {
        Ok(self.copy_spliced(&copy, None, &[])?.0)
    }

    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        let (layer, bodies) = self.copy_spliced(
            &copy,
            previous.as_ref().map(|p| (&p.layer, &*p.bodies)),
            &[],
        )?;
        Ok((layer, Some(bodies)))
    }

    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        let (layer, bodies) =
            self.copy_spliced(copy, Some((&previous.layer, &previous.bodies)), runs)?;
        Ok((layer, Some(bodies)))
    }

    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error> {
        let tmp = self.root.join("tmp").join(format!(
            "{}-{}.tar",
            std::process::id(),
            self.tmp_n.fetch_add(1, Ordering::Relaxed)
        ));
        let mut hw = HashingWriter {
            inner: File::create(&tmp)?,
            hash: Sha256::new(),
            bytes: 0,
        };
        let checked = fill(&mut hw).and_then(|()| {
            let got = Digest::from_hash(&hw.hash.finalize());
            if &got != diff_id {
                return Err(Error::Mismatch(format!(
                    "layer said to be {diff_id} hashed to {got}"
                )));
            }
            Ok(())
        });
        if let Err(e) = checked {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        self.publish(&tmp, diff_id)?;
        Ok(LayerId(diff_id.to_string()))
    }

    fn record_image(&self, mut image: ImageRecord) -> Result<Digest, Error> {
        let mut diff_ids = Vec::with_capacity(image.layers.len());
        let mut normalized_layers = Vec::with_capacity(image.layers.len());
        for l in &image.layers {
            let d = self.id_digest(l)?;
            diff_ids.push(d.to_string());
            normalized_layers.push(LayerId(d.to_string()));
        }
        image.layers = normalized_layers;
        let cfg: Value = serde_json::from_slice(&image.config)
            .map_err(|e| Error::Refused(format!("image config: {e}")))?;
        let want: Vec<String> = cfg["rootfs"]["diff_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if want != diff_ids {
            return Err(Error::Mismatch(
                "the config's diff_ids do not match the image's layers".into(),
            ));
        }
        self.flush()?;
        let id = Digest::of(&image.config);
        let img_path = self.root.join("images").join(format!("{}.json", id.hex()));
        if !img_path.is_file() {
            let disk = json!({
                "id": id.as_str(),
                "config_b64": crate::rpc::b64::encode(&image.config),
                "layers": image.layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
                "names": image.names,
                "created_at": now_secs(),
            });
            write_atomic(&img_path, disk.to_string().as_bytes())?;
            if let Ok(f) = File::open(self.root.join("images")) {
                let _ = f.sync_all();
            }
        }
        for name in &image.names {
            self.record_ref(name, &id, std::slice::from_ref(&id))?;
        }
        if !image.names.is_empty()
            && let Ok(f) = File::open(self.root.join("refs"))
        {
            let _ = f.sync_all();
        }
        self.images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), image);
        Ok(id)
    }

    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[FolderTime]],
        work: &Path,
    ) -> Result<RootView, Error> {
        #[cfg(target_os = "linux")]
        if !layers.is_empty()
            && times.iter().all(|t| t.is_empty())
            && let Ok(v) = crate::sandbox::mount_readonly_view(self, layers, work)
        {
            return Ok(v);
        }
        crate::ports::tree_view(self, layers, times, work)
    }
}

pub(crate) fn sweep_stale_sandboxes(dir: &Path, prefix: &str) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let self_pid = std::process::id() as libc::pid_t;
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(rest) = s.strip_prefix(prefix) else {
            continue;
        };
        if let Some(dir_name) = s.strip_suffix(".lock") {
            if !dir.join(dir_name).exists()
                && let Ok(f) = File::open(e.path())
            {
                // SAFETY: non-blocking `flock` check on stale orphan lock file.
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    let _ = fs::remove_file(e.path());
                }
            }
            continue;
        }
        let lock_path = dir.join(format!("{s}.lock"));
        if lock_path.is_file()
            && let Ok(lock_f) = OpenOptions::new().read(true).write(true).open(&lock_path)
        {
            // SAFETY: non-blocking `flock` reliably detects live holders without PID reuse risk.
            if unsafe { libc::flock(lock_f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                #[cfg(target_os = "linux")]
                crate::sandbox::force_remove_all(&e.path());
                #[cfg(not(target_os = "linux"))]
                let _ = fs::remove_dir_all(e.path());
                drop(lock_f);
                let _ = fs::remove_file(&lock_path);
            }
            continue;
        }
        let Some((pid_s, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<libc::pid_t>() else {
            continue;
        };
        if pid <= 0 || pid == self_pid {
            continue;
        }
        // SAFETY: `kill(pid, 0)` probes process existence without sending a signal.
        let dead = unsafe { libc::kill(pid, 0) } != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if dead {
            #[cfg(target_os = "linux")]
            crate::sandbox::force_remove_all(&e.path());
            #[cfg(not(target_os = "linux"))]
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

struct HashingWriter<W> {
    inner: W,
    hash: Sha256,
    bytes: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", crate::private::random_hex(6)));
    let tmp = path.with_file_name(tmp_name);
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    drop(f);
    fs::rename(&tmp, path)
}

fn check_rel_path(p: &str) -> Result<(), Error> {
    if p.is_empty() || p.starts_with('/') || p.ends_with('/') {
        return Err(Error::Refused(format!("bad layer path {p:?}")));
    }
    for part in p.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::Refused(format!("bad layer path {p:?}")));
        }
        if part.starts_with(".wh.") {
            return Err(Error::Refused(format!(
                "/{p}: names starting .wh. cannot be kept in a layer"
            )));
        }
    }
    Ok(())
}

fn path_sort_key(p: &str) -> Vec<Vec<u8>> {
    p.split('/').map(|s| s.as_bytes().to_vec()).collect()
}

enum StepItem {
    Dir {
        path: String,
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: i64,
    },
    File {
        path: String,
        host: PathBuf,
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: i64,
    },
    Symlink {
        path: String,
        target: String,
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: i64,
    },
    Whiteout(String),
}

impl StepItem {
    fn write_to(&self, out: &mut dyn Write, head: &mut Vec<u8>) -> Result<(), Error> {
        head.clear();
        match self {
            StepItem::Dir {
                path,
                mode,
                uid,
                gid,
                mtime,
            } => {
                let name = format!("{path}/");
                layertar::header(
                    head,
                    &Entry {
                        name: name.as_bytes(),
                        kind: Kind::Dir,
                        link: b"",
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        size: 0,
                        mtime: *mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    },
                );
                out.write_all(head)?;
            }
            StepItem::File {
                path,
                host,
                mode,
                uid,
                gid,
                mtime,
            } => {
                let mut f = File::open(host)?;
                let size = f.metadata()?.len();
                layertar::header(
                    head,
                    &Entry {
                        name: path.as_bytes(),
                        kind: Kind::File,
                        link: b"",
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        size,
                        mtime: *mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    },
                );
                out.write_all(head)?;
                let copied = io::copy(&mut f, out)?;
                if copied != size {
                    return Err(Error::Mismatch(format!(
                        "step file {path} changed size while archiving"
                    )));
                }
                out.write_all(&[0u8; layertar::BLOCK][..layertar::padding(size)])?;
            }
            StepItem::Symlink {
                path,
                target,
                mode,
                uid,
                gid,
                mtime,
            } => {
                layertar::header(
                    head,
                    &Entry {
                        name: path.as_bytes(),
                        kind: Kind::Symlink,
                        link: target.as_bytes(),
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        size: 0,
                        mtime: *mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    },
                );
                out.write_all(head)?;
            }
            StepItem::Whiteout(p) => {
                let (dir, base) = p.rsplit_once('/').unwrap_or(("", p.as_str()));
                let wh = if dir.is_empty() {
                    format!(".wh.{base}")
                } else {
                    format!("{dir}/.wh.{base}")
                };
                layertar::header(head, &Entry::whiteout(wh.as_bytes()));
                out.write_all(head)?;
            }
        }
        Ok(())
    }
}

fn walk_step_upper(
    root: &Path,
    rel: &str,
    items: &mut BTreeMap<Vec<Vec<u8>>, StepItem>,
) -> Result<(), Error> {
    let cur = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    for e in fs::read_dir(cur)? {
        let e = e?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|n| Error::Unsupported(format!("non-UTF-8 name {n:?}")))?;
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        check_rel_path(&path)?;
        let m = fs::symlink_metadata(e.path())?;
        let mode = m.permissions().mode() & 0o7777;
        let (uid, gid, mtime) = (u64::from(m.uid()), u64::from(m.gid()), m.mtime());
        let ft = m.file_type();
        if ft.is_dir() {
            items.insert(
                path_sort_key(&path),
                StepItem::Dir {
                    path: path.clone(),
                    mode,
                    uid,
                    gid,
                    mtime,
                },
            );
            walk_step_upper(root, &path, items)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(e.path())?
                .into_os_string()
                .into_string()
                .map_err(|_| Error::Unsupported("non-UTF-8 symlink target".into()))?;
            items.insert(
                path_sort_key(&path),
                StepItem::Symlink {
                    path: path.clone(),
                    target,
                    mode,
                    uid,
                    gid,
                    mtime,
                },
            );
        } else if ft.is_file() {
            items.insert(
                path_sort_key(&path),
                StepItem::File {
                    path: path.clone(),
                    host: e.path(),
                    mode,
                    uid,
                    gid,
                    mtime,
                },
            );
        } else {
            return Err(Error::Unsupported(format!(
                "{path}: special device or fifo"
            )));
        }
    }
    Ok(())
}

// ---- 2. Exporters: Docker image tar (`manifest.json`), OCI layout tar (`index.json`), OCI dir ----

fn append_tar_bytes(out: &mut dyn Write, name: &str, mode: u32, bytes: &[u8]) -> io::Result<()> {
    let mut head = Vec::with_capacity(layertar::BLOCK);
    layertar::header(
        &mut head,
        &Entry {
            name: name.as_bytes(),
            kind: Kind::File,
            link: b"",
            mode,
            uid: 0,
            gid: 0,
            size: bytes.len() as u64,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            records: &[],
        },
    );
    out.write_all(&head)?;
    out.write_all(bytes)?;
    out.write_all(&[0u8; layertar::BLOCK][..layertar::padding(bytes.len() as u64)])
}

fn append_tar_dir(out: &mut dyn Write, name: &str) -> io::Result<()> {
    let dir_name = if name.ends_with('/') {
        name.to_owned()
    } else {
        format!("{name}/")
    };
    let mut head = Vec::with_capacity(layertar::BLOCK);
    layertar::header(
        &mut head,
        &Entry {
            name: dir_name.as_bytes(),
            kind: Kind::Dir,
            link: b"",
            mode: 0o755,
            uid: 0,
            gid: 0,
            size: 0,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            records: &[],
        },
    );
    out.write_all(&head)
}

fn append_tar_layer_from_store(
    store: &LocalStore,
    layer: &LayerId,
    entry_name: &str,
    out: &mut dyn Write,
) -> Result<(Digest, u64), Error> {
    let diff_id = store.diff_id(layer)?;
    let path = store
        .layer_file(layer)
        .ok_or_else(|| Error::NotFound(format!("layer {}", layer.0)))?;
    let mut f = File::open(&path)?;
    let size = f.metadata()?.len();
    let mut head = Vec::with_capacity(layertar::BLOCK);
    layertar::header(
        &mut head,
        &Entry {
            name: entry_name.as_bytes(),
            kind: Kind::File,
            link: b"",
            mode: 0o644,
            uid: 0,
            gid: 0,
            size,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            records: &[],
        },
    );
    out.write_all(&head)?;
    let copied = io::copy(&mut f, out)?;
    if copied != size {
        return Err(Error::Mismatch(format!(
            "layer {diff_id} changed size while exporting"
        )));
    }
    out.write_all(&[0u8; layertar::BLOCK][..layertar::padding(size)])?;
    Ok((diff_id, size))
}

fn familiar_tags(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|n| {
            crate::convert::reference::parse_normalized_named(n)
                .map(|r| r.tag_name_only().familiar())
                .unwrap_or_else(|_| n.clone())
        })
        .collect()
}

/// Writes a Docker `manifest.json` image tar (`docker load` compatible) to `out`.
pub fn write_docker_tar(
    store: &LocalStore,
    image_id: &Digest,
    out: &mut dyn Write,
) -> Result<(), Error> {
    write_docker_tar_with_tags(store, image_id, None, out)
}

pub fn write_docker_tar_with_tags(
    store: &LocalStore,
    image_id: &Digest,
    override_tags: Option<&[String]>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let rec = store
        .recorded_image(image_id)
        .ok_or_else(|| Error::NotFound(format!("image {image_id}")))?;
    append_tar_bytes(out, "config.json", 0o644, &rec.config)?;
    if !rec.layers.is_empty() {
        append_tar_dir(out, "layers/")?;
    }
    let mut written = BTreeSet::new();
    let mut layer_paths = Vec::with_capacity(rec.layers.len());
    for l in &rec.layers {
        let d = store.diff_id(l)?;
        let entry_path = format!("layers/{}.tar", d.hex());
        if written.insert(d.clone()) {
            append_tar_layer_from_store(store, l, &entry_path, out)?;
        }
        layer_paths.push(entry_path);
    }
    let repo_tags = match override_tags {
        Some(tags) => familiar_tags(tags),
        None => familiar_tags(&rec.names),
    };
    let manifest = json!([{
        "Config": "config.json",
        "RepoTags": repo_tags,
        "Layers": layer_paths,
    }]);
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| io::Error::other(e.to_string()))?;
    append_tar_bytes(out, "manifest.json", 0o644, &manifest_bytes)?;
    out.write_all(&layertar::END)?;
    out.flush()?;
    Ok(())
}

/// Exports a Docker `manifest.json` image tar to `dest` atomically.
pub fn export_docker_tar(store: &LocalStore, image_id: &Digest, dest: &Path) -> Result<(), Error> {
    export_docker_tar_with_tags(store, image_id, None, dest)
}

/// Exports a Docker `manifest.json` image tar with explicit `RepoTags` to `dest` atomically.
pub fn export_docker_tar_with_tags(
    store: &LocalStore,
    image_id: &Digest,
    override_tags: Option<&[String]>,
    dest: &Path,
) -> Result<(), Error> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", crate::private::random_hex(6)));
    let tmp = PathBuf::from(tmp_os);
    let r = (|| -> Result<(), Error> {
        let mut f = io::BufWriter::with_capacity(256 << 10, File::create(&tmp)?);
        write_docker_tar_with_tags(store, image_id, override_tags, &mut f)?;
        let inner = f.into_inner().map_err(io::IntoInnerError::into_error)?;
        inner.sync_all()?;
        fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

struct BuiltOciManifest {
    image_id: Digest,
    rec: ImageRecord,
    manifest_bytes: Vec<u8>,
    manifest_digest: Digest,
    platform: serde_json::Map<String, Value>,
}

fn build_oci_manifest_part(
    store: &LocalStore,
    image_id: &Digest,
    manifest_annotations: &BTreeMap<String, String>,
) -> Result<BuiltOciManifest, Error> {
    let rec = store
        .recorded_image(image_id)
        .ok_or_else(|| Error::NotFound(format!("image {image_id}")))?;
    let mut layer_descs = Vec::with_capacity(rec.layers.len());
    for l in &rec.layers {
        let d = store.diff_id(l)?;
        let p = store
            .layer_file(l)
            .ok_or_else(|| Error::NotFound(format!("layer {}", l.0)))?;
        let size = fs::metadata(&p)?.len();
        layer_descs.push(json!({
            "mediaType": OCI_LAYER_TAR,
            "digest": d.as_str(),
            "size": size,
        }));
    }
    let config_desc = json!({
        "mediaType": OCI_CONFIG,
        "digest": image_id.as_str(),
        "size": rec.config.len(),
    });
    let mut manifest_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": config_desc,
        "layers": layer_descs,
    });
    if !manifest_annotations.is_empty() {
        let ann: serde_json::Map<String, Value> = manifest_annotations
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        manifest_val["annotations"] = Value::Object(ann);
    }
    let manifest_bytes =
        serde_json::to_vec(&manifest_val).map_err(|e| io::Error::other(e.to_string()))?;
    let manifest_digest = Digest::of(&manifest_bytes);

    let cfg_json: Value = serde_json::from_slice(&rec.config).unwrap_or(Value::Null);
    let mut platform = serde_json::Map::new();
    if let Some(os) = cfg_json["os"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("os".into(), json!(os));
    }
    if let Some(arch) = cfg_json["architecture"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("architecture".into(), json!(arch));
    }
    if let Some(var) = cfg_json["variant"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("variant".into(), json!(var));
    }
    if let Some(os_ver) = cfg_json["os.version"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("os.version".into(), json!(os_ver));
    }
    if let Some(feats) = cfg_json["os.features"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        platform.insert("os.features".into(), Value::Array(feats.clone()));
    }

    Ok(BuiltOciManifest {
        image_id: image_id.clone(),
        rec,
        manifest_bytes,
        manifest_digest,
        platform,
    })
}

fn build_oci_metadata(
    store: &LocalStore,
    image_id: &Digest,
    manifest_annotations: &BTreeMap<String, String>,
) -> Result<(BuiltOciManifest, Vec<u8>), Error> {
    let part = build_oci_manifest_part(store, image_id, manifest_annotations)?;
    let tags = familiar_tags(&part.rec.names);
    let manifests: Vec<Value> = if tags.is_empty() {
        let mut desc = json!({
            "mediaType": OCI_MANIFEST,
            "digest": part.manifest_digest.as_str(),
            "size": part.manifest_bytes.len(),
        });
        if !part.platform.is_empty() {
            desc["platform"] = Value::Object(part.platform.clone());
        }
        vec![desc]
    } else {
        tags.into_iter()
            .map(|t| {
                let mut desc = json!({
                    "mediaType": OCI_MANIFEST,
                    "digest": part.manifest_digest.as_str(),
                    "size": part.manifest_bytes.len(),
                    "annotations": {
                        REF_ANNOTATION: t,
                        "io.containerd.image.name": t,
                    },
                });
                if !part.platform.is_empty() {
                    desc["platform"] = Value::Object(part.platform.clone());
                }
                desc
            })
            .collect()
    };

    let index_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": manifests,
    });
    let index_bytes =
        serde_json::to_vec(&index_val).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((part, index_bytes))
}

/// Assembled multi-platform OCI Image Index (`application/vnd.oci.image.index.v1+json`)
/// ready for OCI layout export or registry push.
#[derive(Debug)]
pub struct MultiOciIndex {
    /// `(manifest_digest, manifest_json_bytes)` for each target platform.
    pub manifests: Vec<(Digest, Vec<u8>)>,
    /// Canonical JSON bytes of the OCI Image Index referencing each platform manifest.
    pub index_bytes: Vec<u8>,
    /// SHA-256 digest of [`MultiOciIndex::index_bytes`].
    pub index_digest: Digest,
}

struct MultiLayoutParts {
    parts: Vec<BuiltOciManifest>,
    index_bytes: Vec<u8>,
    index_digest: Digest,
    top_index_bytes: Vec<u8>,
    has_tagged_wrapper: bool,
}

fn assemble_multi_oci_parts(
    store: &LocalStore,
    image_ids: &[Digest],
    per_platform_annotations: &[BTreeMap<String, String>],
) -> Result<(Vec<BuiltOciManifest>, Vec<u8>, Digest), Error> {
    if image_ids.is_empty() {
        return Err(Error::Refused(
            "multi-platform OCI index requires at least one platform image".into(),
        ));
    }
    let empty = BTreeMap::new();
    let mut parts = Vec::with_capacity(image_ids.len());
    let mut platform_descs = Vec::with_capacity(image_ids.len());
    for (idx, id) in image_ids.iter().enumerate() {
        let ann = per_platform_annotations.get(idx).unwrap_or(&empty);
        let part = build_oci_manifest_part(store, id, ann)?;
        let mut desc = json!({
            "mediaType": OCI_MANIFEST,
            "digest": part.manifest_digest.as_str(),
            "size": part.manifest_bytes.len(),
        });
        if !part.platform.is_empty() {
            desc["platform"] = Value::Object(part.platform.clone());
        }
        platform_descs.push(desc);
        parts.push(part);
    }
    let index_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": platform_descs,
    });
    let index_bytes =
        serde_json::to_vec(&index_val).map_err(|e| io::Error::other(e.to_string()))?;
    let index_digest = Digest::of(&index_bytes);
    Ok((parts, index_bytes, index_digest))
}

/// Assembles a multi-platform OCI Image Index (`application/vnd.oci.image.index.v1+json`)
/// from multiple built single-platform images in `store`.
pub fn build_multi_oci_index(
    store: &LocalStore,
    image_ids: &[Digest],
    per_platform_annotations: &[BTreeMap<String, String>],
) -> Result<MultiOciIndex, Error> {
    let (parts, index_bytes, index_digest) =
        assemble_multi_oci_parts(store, image_ids, per_platform_annotations)?;
    let manifests = parts
        .into_iter()
        .map(|p| (p.manifest_digest, p.manifest_bytes))
        .collect();
    Ok(MultiOciIndex {
        manifests,
        index_bytes,
        index_digest,
    })
}

/// Exports an OCI Image Layout 1.0.0 tar archive (`oci-layout`, `index.json`, `blobs/sha256/...`) to `dest`.
pub fn export_oci_tar(store: &LocalStore, image_id: &Digest, dest: &Path) -> Result<(), Error> {
    export_oci_tar_with_annotations(store, image_id, dest, &BTreeMap::new())
}

/// Exports an OCI Image Layout 1.0.0 tar archive with optional manifest annotations (e.g. inline cache).
pub fn export_oci_tar_with_annotations(
    store: &LocalStore,
    image_id: &Digest,
    dest: &Path,
    manifest_annotations: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let (part, index_bytes) = build_oci_metadata(store, image_id, manifest_annotations)?;
    write_oci_tar_parts(store, &[part], &index_bytes, None, dest)
}

/// Exports a multi-platform OCI Image Layout 1.0.0 tar archive with an OCI Image Index to `dest`.
pub fn export_multi_oci_tar(
    store: &LocalStore,
    image_ids: &[Digest],
    tags: &[String],
    dest: &Path,
    per_platform_annotations: &[BTreeMap<String, String>],
) -> Result<Digest, Error> {
    let layout = build_multi_layout_parts(store, image_ids, tags, per_platform_annotations)?;
    let extra_blob = layout
        .has_tagged_wrapper
        .then_some((&layout.index_digest, layout.index_bytes.as_slice()));
    write_oci_tar_parts(store, &layout.parts, &layout.top_index_bytes, extra_blob, dest)?;
    Ok(layout.index_digest)
}

fn build_multi_layout_parts(
    store: &LocalStore,
    image_ids: &[Digest],
    tags: &[String],
    per_platform_annotations: &[BTreeMap<String, String>],
) -> Result<MultiLayoutParts, Error> {
    let (parts, index_bytes, index_digest) =
        assemble_multi_oci_parts(store, image_ids, per_platform_annotations)?;

    let fam = familiar_tags(tags);
    let has_tagged_wrapper = !fam.is_empty();
    let top_index_bytes = if !has_tagged_wrapper {
        index_bytes.clone()
    } else {
        let entries: Vec<Value> = fam
            .into_iter()
            .map(|t| {
                json!({
                    "mediaType": OCI_INDEX,
                    "digest": index_digest.as_str(),
                    "size": index_bytes.len(),
                    "annotations": {
                        REF_ANNOTATION: t,
                        "io.containerd.image.name": t,
                    },
                })
            })
            .collect();
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": entries,
        }))
        .map_err(|e| io::Error::other(e.to_string()))?
    };
    Ok(MultiLayoutParts {
        parts,
        index_bytes,
        index_digest,
        top_index_bytes,
        has_tagged_wrapper,
    })
}

fn write_oci_tar_parts(
    store: &LocalStore,
    parts: &[BuiltOciManifest],
    top_index_bytes: &[u8],
    extra_blob: Option<(&Digest, &[u8])>,
    dest: &Path,
) -> Result<(), Error> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", crate::private::random_hex(6)));
    let tmp = PathBuf::from(tmp_os);
    let r = (|| -> Result<(), Error> {
        let mut out = io::BufWriter::with_capacity(256 << 10, File::create(&tmp)?);
        append_tar_bytes(
            &mut out,
            "oci-layout",
            0o644,
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        append_tar_dir(&mut out, "blobs/")?;
        append_tar_dir(&mut out, "blobs/sha256/")?;
        let mut written = BTreeSet::new();
        for part in parts {
            for l in &part.rec.layers {
                let d = store.diff_id(l)?;
                if written.insert(d.clone()) {
                    append_tar_layer_from_store(
                        store,
                        l,
                        &format!("blobs/sha256/{}", d.hex()),
                        &mut out,
                    )?;
                }
            }
            if written.insert(part.image_id.clone()) {
                append_tar_bytes(
                    &mut out,
                    &format!("blobs/sha256/{}", part.image_id.hex()),
                    0o644,
                    &part.rec.config,
                )?;
            }
            if written.insert(part.manifest_digest.clone()) {
                append_tar_bytes(
                    &mut out,
                    &format!("blobs/sha256/{}", part.manifest_digest.hex()),
                    0o644,
                    &part.manifest_bytes,
                )?;
            }
        }
        if let Some((d, bytes)) = extra_blob
            && written.insert(d.clone())
        {
            append_tar_bytes(
                &mut out,
                &format!("blobs/sha256/{}", d.hex()),
                0o644,
                bytes,
            )?;
        }
        append_tar_bytes(&mut out, "index.json", 0o644, top_index_bytes)?;
        out.write_all(&layertar::END)?;
        out.flush()?;
        let inner = out.into_inner().map_err(io::IntoInnerError::into_error)?;
        inner.sync_all()?;
        fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Writes or merges the built image into a local OCI Image Layout folder `oci_dir`.
pub fn export_oci_dir(store: &LocalStore, image_id: &Digest, oci_dir: &Path) -> Result<(), Error> {
    export_oci_dir_with_annotations(store, image_id, oci_dir, &BTreeMap::new())
}

/// Writes or merges the built image into a local OCI Image Layout folder `oci_dir` with manifest annotations.
pub fn export_oci_dir_with_annotations(
    store: &LocalStore,
    image_id: &Digest,
    oci_dir: &Path,
    manifest_annotations: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let (part, new_index_bytes) = build_oci_metadata(store, image_id, manifest_annotations)?;
    write_oci_dir_parts(store, &[part], &new_index_bytes, None, oci_dir)
}

/// Writes or merges a multi-platform OCI Image Index into a local OCI Image Layout folder `oci_dir`.
pub fn export_multi_oci_dir(
    store: &LocalStore,
    image_ids: &[Digest],
    tags: &[String],
    oci_dir: &Path,
    per_platform_annotations: &[BTreeMap<String, String>],
) -> Result<Digest, Error> {
    let layout = build_multi_layout_parts(store, image_ids, tags, per_platform_annotations)?;
    let extra_blob = layout
        .has_tagged_wrapper
        .then_some((&layout.index_digest, layout.index_bytes.as_slice()));
    write_oci_dir_parts(
        store,
        &layout.parts,
        &layout.top_index_bytes,
        extra_blob,
        oci_dir,
    )?;
    Ok(layout.index_digest)
}

fn write_oci_dir_parts(
    store: &LocalStore,
    parts: &[BuiltOciManifest],
    new_index_bytes: &[u8],
    extra_blob: Option<(&Digest, &[u8])>,
    oci_dir: &Path,
) -> Result<(), Error> {
    store.flush()?;
    let blobs = oci_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs)?;
    for part in parts {
        for l in &part.rec.layers {
            let d = store.diff_id(l)?;
            let dst = blobs.join(d.hex());
            if !dst.is_file() {
                let src = store
                    .layer_file(l)
                    .ok_or_else(|| Error::NotFound(format!("layer {}", l.0)))?;
                let link_res = match fs::hard_link(&src, &dst) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let _ = fs::remove_file(&dst);
                        fs::hard_link(&src, &dst)
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = link_res {
                    if matches!(e.raw_os_error(), Some(libc::EXDEV | libc::EPERM)) {
                        fs::copy(&src, &dst)?;
                    } else {
                        return Err(e.into());
                    }
                }
            }
        }
        write_atomic(&blobs.join(part.image_id.hex()), &part.rec.config)?;
        write_atomic(
            &blobs.join(part.manifest_digest.hex()),
            &part.manifest_bytes,
        )?;
    }
    if let Some((d, bytes)) = extra_blob {
        write_atomic(&blobs.join(d.hex()), bytes)?;
    }
    write_atomic(
        &oci_dir.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;

    // Preserve existing unrelated manifests in `index.json` if `oci_dir` already had some.
    let new_idx: Value = serde_json::from_slice(new_index_bytes).unwrap_or_default();
    let new_entries = new_idx["manifests"].as_array().cloned().unwrap_or_default();
    let new_refs: BTreeSet<String> = new_entries
        .iter()
        .filter_map(|m| m["annotations"][REF_ANNOTATION].as_str().map(str::to_owned))
        .collect();
    let mut merged = Vec::new();
    if let Ok(existing_bytes) = fs::read(oci_dir.join("index.json"))
        && let Ok(existing_val) = serde_json::from_slice::<Value>(&existing_bytes)
    {
        for m in existing_val["manifests"].as_array().into_iter().flatten() {
            let r = m["annotations"][REF_ANNOTATION]
                .as_str()
                .unwrap_or_default();
            if r.is_empty() || !new_refs.contains(r) {
                merged.push(m.clone());
            }
        }
    }
    merged.extend(new_entries);
    let final_idx = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": merged,
    });
    let final_bytes =
        serde_json::to_vec(&final_idx).map_err(|e| io::Error::other(e.to_string()))?;
    write_atomic(&oci_dir.join("index.json"), &final_bytes)?;
    for d in [&blobs, oci_dir] {
        if let Ok(f) = File::open(d) {
            let _ = f.sync_all();
        }
    }
    Ok(())
}

/// Exports the merged root filesystem of `image_id` to local folder `dest_dir` (`-o type=local,dest=...`).
pub fn export_local_dir(
    store: &LocalStore,
    image_id: &Digest,
    dest_dir: &Path,
) -> Result<(), Error> {
    let rec = store
        .recorded_image(image_id)
        .ok_or_else(|| Error::NotFound(format!("image {image_id}")))?;
    fs::create_dir_all(dest_dir)?;
    for l in &rec.layers {
        let p = store
            .layer_file(l)
            .ok_or_else(|| Error::NotFound(format!("layer {}", l.0)))?;
        crate::ports::apply_layer(dest_dir, File::open(&p)?)?;
    }
    Ok(())
}

// ---- 3. Image sources: local OCI layout + Docker/Kiri socket + HTTPS/HTTP OCI Registry ----

/// Resolves and reads base images from a local OCI layout folder (`--oci-dir`),
/// an optional Docker/Kiri daemon socket, and the built-in HTTPS/HTTP OCI
/// Registry v2 client ([`crate::registry::RegistrySource`]).
#[derive(Debug)]
pub struct StandaloneImageSource {
    oci_dir: Option<PathBuf>,
    daemon: Option<UnixHttpClient>,
    store: Option<Arc<LocalStore>>,
    always_pull: bool,
    imported_images: Mutex<HashMap<String, CachedDaemonImage>>,
    registry: crate::registry::RegistrySource,
}

#[derive(Debug, Clone)]
struct CachedDaemonImage {
    resolved: ResolvedImage,
    config: Vec<u8>,
    /// Map from layer blob digest (`sha256:...`) to temp file path holding uncompressed tar.
    layer_files: HashMap<String, PathBuf>,
}

impl StandaloneImageSource {
    pub fn new(oci_dir: Option<PathBuf>, daemon: Option<UnixHttpClient>) -> Self {
        Self::with_registry(
            oci_dir,
            daemon,
            crate::registry::RegistrySource::new(crate::registry::RegistryClient::default(), None),
        )
    }

    /// Creates a [`StandaloneImageSource`] with an explicit [`crate::registry::RegistrySource`].
    pub fn with_registry(
        oci_dir: Option<PathBuf>,
        daemon: Option<UnixHttpClient>,
        registry: crate::registry::RegistrySource,
    ) -> Self {
        StandaloneImageSource {
            oci_dir,
            daemon,
            store: None,
            always_pull: false,
            imported_images: Mutex::new(HashMap::new()),
            registry,
        }
    }

    /// Attaches a [`LocalStore`] so locally built/tagged base images resolve offline
    /// without hitting remote registries unless `always_pull` (`--pull`) is set.
    pub fn with_store(mut self, store: Arc<LocalStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Forces remote registry resolution even when a local or cached tag exists (`--pull`).
    pub fn with_always_pull(mut self, always_pull: bool) -> Self {
        self.always_pull = always_pull;
        self
    }

    fn read_oci_blob(root: &Path, d: &Digest) -> Result<Vec<u8>, Error> {
        let bytes = match fs::read(root.join("blobs/sha256").join(d.hex())) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NotFound(format!("blob {d}")));
            }
            Err(e) => return Err(e.into()),
        };
        let got = Digest::of(&bytes);
        if &got != d {
            return Err(Error::Mismatch(format!("blob {d} holds {got}")));
        }
        Ok(bytes)
    }

    fn resolve_in_oci(
        root: &Path,
        reference: &str,
        platform: &Platform,
    ) -> Result<ResolvedImage, Error> {
        let index_bytes = match fs::read(root.join("index.json")) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NotFound(format!("image {reference}")));
            }
            Err(e) => return Err(e.into()),
        };
        let index: Value = serde_json::from_slice(&index_bytes)
            .map_err(|e| Error::Refused(format!("index.json: {e}")))?;

        let mut candidates = vec![reference.to_owned()];
        if let Ok(r) = crate::convert::reference::parse_normalized_named(reference) {
            let full = r.clone().tag_name_only().to_string();
            let fam = r.tag_name_only().familiar();
            if !candidates.contains(&full) {
                candidates.push(full);
            }
            if !candidates.contains(&fam) {
                candidates.push(fam);
            }
        }

        let top = index["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| {
                let a = &d["annotations"];
                let r1 = a[REF_ANNOTATION].as_str().unwrap_or_default();
                let r2 = a["io.containerd.image.name"].as_str().unwrap_or_default();
                candidates.iter().any(|c| c == r1 || c == r2)
            })
            .ok_or_else(|| Error::NotFound(format!("image {reference}")))?;

        let desc_digest = |v: &Value| Digest::parse(v["digest"].as_str().unwrap_or_default());
        let root_digest = desc_digest(top)?;
        let manifest_digest = match top["mediaType"].as_str() {
            Some(OCI_INDEX | DOCKER_LIST) => {
                let list_bytes = Self::read_oci_blob(root, &root_digest)?;
                let list: Value = serde_json::from_slice(&list_bytes)
                    .map_err(|e| Error::Refused(format!("manifest list: {e}")))?;
                let entries = list["manifests"].as_array().map_or(&[][..], Vec::as_slice);
                let matched = crate::registry::select_platform_manifest(entries, platform)
                    .ok_or_else(|| {
                        Error::NotFound(format!(
                            "{reference} for {}/{}",
                            platform.os, platform.architecture
                        ))
                    })?;
                desc_digest(matched)?
            }
            _ => root_digest.clone(),
        };

        let manifest_bytes = Self::read_oci_blob(root, &manifest_digest)?;
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| Error::Refused(format!("manifest: {e}")))?;
        let config_digest = desc_digest(&manifest["config"])?;
        let config_bytes = Self::read_oci_blob(root, &config_digest)?;
        let config: Value = serde_json::from_slice(&config_bytes)
            .map_err(|e| Error::Refused(format!("config: {e}")))?;
        let diff_ids: Vec<&Value> = config["rootfs"]["diff_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .collect();
        let blobs: Vec<&Value> = manifest["layers"]
            .as_array()
            .into_iter()
            .flatten()
            .collect();
        if diff_ids.len() != blobs.len() {
            return Err(Error::Mismatch(format!(
                "{reference}: {} layers in manifest, {} diff_ids in config",
                blobs.len(),
                diff_ids.len()
            )));
        }
        let mut layers = Vec::with_capacity(blobs.len());
        for (b, d) in blobs.into_iter().zip(diff_ids) {
            layers.push(LayerBlob {
                digest: desc_digest(b)?,
                media_type: b["mediaType"].as_str().unwrap_or(OCI_LAYER_TAR).to_owned(),
                size: b["size"].as_u64().unwrap_or(0),
                diff_id: Digest::parse(d.as_str().unwrap_or_default())?,
            });
        }
        Ok(ResolvedImage {
            reference: reference.to_owned(),
            root_digest,
            manifest_digest,
            config_digest,
            layers,
        })
    }
}

impl ImageSource for StandaloneImageSource {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error> {
        if let Some(dir) = &self.oci_dir {
            match Self::resolve_in_oci(dir, reference, platform) {
                Ok(r) => return Ok(r),
                Err(Error::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let key = format!(
            "{reference}\n{}/{}/{}",
            platform.os, platform.architecture, platform.variant
        );
        if let Some(cached) = self
            .imported_images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(cached.resolved.clone());
        }
        if !self.always_pull
            && let Some(store) = &self.store
            && let Some((resolved, config, layer_files)) =
                store.resolve_local_image(reference, platform)
        {
            let out = resolved.clone();
            self.imported_images
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    key,
                    CachedDaemonImage {
                        resolved,
                        config,
                        layer_files,
                    },
                );
            return Ok(out);
        }
        if !self.always_pull
            && let Some(daemon) = &self.daemon
            && let Ok(exported) = daemon.export_existing_base_image(reference)
        {
            let resolved = exported.resolved.clone();
            self.imported_images
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, exported);
            return Ok(resolved);
        }
        match self.registry.resolve(reference, platform) {
            Ok(r) => Ok(r),
            Err(reg_err) => {
                if let Some(daemon) = &self.daemon
                    && let Ok(exported) = daemon.export_base_image(reference, platform)
                {
                    let resolved = exported.resolved.clone();
                    self.imported_images
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, exported);
                    return Ok(resolved);
                }
                Err(reg_err)
            }
        }
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        if let Some(dir) = &self.oci_dir
            && let Ok(b) = Self::read_oci_blob(dir, &image.config_digest)
        {
            return Ok(b);
        }
        if let Some(found) = self
            .imported_images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|c| c.resolved.config_digest == image.config_digest)
        {
            return Ok(found.config.clone());
        }
        self.registry.fetch_config(image)
    }

    fn fetch_layer(
        &self,
        image: &ResolvedImage,
        layer: &LayerBlob,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        if let Some(dir) = &self.oci_dir
            && let Ok(blob) = Self::read_oci_blob(dir, &layer.digest)
        {
            return crate::registry::decompress_blob_slice(&layer.media_type, &blob, out);
        }
        let path = {
            let map = self
                .imported_images
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.values()
                .find(|c| c.resolved.config_digest == image.config_digest)
                .and_then(|c| c.layer_files.get(layer.digest.as_str()).cloned())
        };
        if let Some(p) = path {
            let mut f = File::open(p)?;
            io::copy(&mut f, out)?;
            return Ok(());
        }
        self.registry.fetch_layer(image, layer, out)
    }

    fn fetch_url(&self, url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
        self.registry.fetch_url(url, out)
    }
}

/// Fetches an `https://` or `http://` URL (following up to 10 redirects) using
/// the built-in pure-Rust TLS/HTTP client.
pub fn fetch_http_url(url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
    crate::registry::fetch_url(url, out)
}

// ---- 4. Step runners: Docker/Kiri container API runner & Linux namespace sandbox ----

/// Runs `RUN` steps either via a Docker/Kiri daemon socket's `/containers/*` API
/// or, when running standalone without a daemon socket, inside the self-contained
/// Linux namespace + `pivot_root` + `overlayfs` container sandbox (`crate::sandbox`).
///
/// On non-Linux hosts without an active Kiri or Docker socket, `RUN` steps are
/// cleanly refused (`Error::Refused`) and never executed on the host.
#[derive(Debug)]
pub struct StandaloneStepRunner {
    work: PathBuf,
    store: Arc<LocalStore>,
    daemon: Option<UnixHttpClient>,
    host: Platform,
    shm_size: i64,
    ssh_sockets: BTreeMap<String, PathBuf>,
    mounts_cache: Option<PathBuf>,
    macos_engine_fallback: bool,
    step_n: AtomicU64,
}

impl StandaloneStepRunner {
    pub fn new(
        work: PathBuf,
        store: Arc<LocalStore>,
        daemon: Option<UnixHttpClient>,
        host: Platform,
    ) -> Self {
        StandaloneStepRunner {
            work,
            store,
            daemon,
            host,
            shm_size: 0,
            ssh_sockets: BTreeMap::new(),
            mounts_cache: None,
            macos_engine_fallback: false,
            step_n: AtomicU64::new(0),
        }
    }

    pub fn with_macos_engine_fallback(mut self, enabled: bool) -> Self {
        self.macos_engine_fallback = enabled;
        self
    }

    pub fn with_shm_size(mut self, shm_size: i64) -> Self {
        self.shm_size = shm_size;
        self
    }

    pub fn with_ssh_sockets(mut self, ssh_sockets: BTreeMap<String, PathBuf>) -> Self {
        self.ssh_sockets = ssh_sockets;
        self
    }

    /// Configures the persistent `mounts-cache/` directory for `RUN --mount=type=cache`.
    pub fn with_mounts_cache(mut self, dir: PathBuf) -> Self {
        self.mounts_cache = Some(dir);
        self
    }

    /// Returns the persistent `mounts-cache/` directory if configured.
    pub fn mounts_cache_dir(&self) -> Option<&Path> {
        self.mounts_cache.as_deref()
    }
}

impl StepRunner for StandaloneStepRunner {
    fn run(
        &self,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let n = self.step_n.fetch_add(1, Ordering::Relaxed);
        if let Some(daemon) = &self.daemon {
            return daemon.run_step_container(
                &self.work,
                &self.store,
                &self.host,
                self.mounts_cache.as_deref(),
                self.shm_size,
                n,
                step,
                output,
            );
        }
        #[cfg(target_os = "linux")]
        {
            crate::sandbox::run_step(
                crate::sandbox::SandboxStepEnv {
                    work: &self.work,
                    store: &self.store,
                    seq: n,
                    shm_size: self.shm_size,
                    ssh_sockets: &self.ssh_sockets,
                    mounts_cache_dir: self.mounts_cache.as_deref(),
                },
                step,
                output,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.ssh_sockets;
            if self.macos_engine_fallback
                && let Some(sock) = discover_engine_socket_or_wake()
            {
                let daemon = UnixHttpClient::new(sock, self.work.clone());
                if daemon.ping() {
                    return daemon.run_step_container(
                        &self.work,
                        &self.store,
                        &self.host,
                        self.mounts_cache.as_deref(),
                        self.shm_size,
                        n,
                        step,
                        output,
                    );
                }
            }
            Err(Error::Refused(
                "running RUN steps without a Kiri or Docker engine requires Linux namespaces"
                    .into(),
            ))
        }
    }

    fn platforms(&self) -> Vec<Platform> {
        #[cfg(target_os = "linux")]
        {
            if self.daemon.is_none() {
                return linux_binfmt_platforms();
            }
        }
        // On Apple silicon the steps run in the engine's Linux VM, which
        // runs linux/amd64 programs (Rosetta or QEMU), as Kiri's engine
        // reports for its own builds.
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            if self.daemon.is_some() || self.macos_engine_fallback {
                return vec![Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() }];
            }
        }
        Vec::new()
    }
}

/// Parses a `/proc/sys/fs/binfmt_misc/<entry>` descriptor, returning the target
/// [`Platform`] only when the entry is enabled, carries the `F` (`fix-binary`) flag
/// required after `pivot_root`, and matches a known multi-arch ELF binary format.
#[cfg(any(target_os = "linux", test))]
pub fn parse_binfmt_platform(entry_name: &str, content: &str) -> Option<Platform> {
    let mut enabled = false;
    let mut has_fix_binary = false;
    let mut magic_hex = None;
    let mut interp_name = None;

    for line in content.lines() {
        let t = line.trim();
        if t == "enabled" {
            enabled = true;
        } else if let Some(flags) = t.strip_prefix("flags:") {
            has_fix_binary = flags.trim().contains('F');
        } else if let Some(m) = t.strip_prefix("magic ") {
            magic_hex = Some(m.trim().to_ascii_lowercase());
        } else if let Some(ip) = t.strip_prefix("interpreter ")
            && let Some(base) = Path::new(ip.trim()).file_name().and_then(|s| s.to_str())
        {
            interp_name = Some(base.to_owned());
        }
    }
    if !enabled || !has_fix_binary {
        return None;
    }

    if let Some(hex) = magic_hex.as_deref()
        && hex.starts_with("7f454c46")
        && hex.len() >= 40
    {
        let ei_class = &hex[8..10];
        let ei_data = &hex[10..12];
        let em = &hex[36..40];
        let matched = match (ei_class, ei_data, em) {
            ("02", "01", "3e00") => Some(("amd64", "")),
            ("02", "01", "b700") => Some(("arm64", "")),
            ("01", "01", "2800") => Some(("arm", "v7")),
            ("02", "01", "f300") => Some(("riscv64", "")),
            ("02", "01", "1500") => Some(("ppc64le", "")),
            ("02", "02", "0016") => Some(("s390x", "")),
            _ => None,
        };
        if let Some((arch, var)) = matched {
            return Some(Platform {
                os: "linux".into(),
                architecture: arch.into(),
                variant: var.into(),
            });
        }
    }

    let match_name = |raw: &str| -> Option<Platform> {
        let lower = raw.to_ascii_lowercase();
        let trimmed = lower
            .strip_suffix("-static")
            .unwrap_or(&lower);
        let arch = trimmed
            .strip_prefix("qemu-")
            .or_else(|| trimmed.strip_prefix("binfmt-"))
            .unwrap_or(trimmed);
        let (a, v) = match arch {
            "x86_64" | "amd64" | "rosetta" => ("amd64", ""),
            "aarch64" | "arm64" => ("arm64", ""),
            "arm" | "armv7" | "armv7l" | "armhf" => ("arm", "v7"),
            "riscv64" => ("riscv64", ""),
            "ppc64le" => ("ppc64le", ""),
            "s390x" => ("s390x", ""),
            _ => return None,
        };
        Some(Platform {
            os: "linux".into(),
            architecture: a.into(),
            variant: v.into(),
        })
    };

    match_name(entry_name).or_else(|| interp_name.as_deref().and_then(match_name))
}

#[cfg(target_os = "linux")]
fn linux_binfmt_platforms() -> Vec<Platform> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/proc/sys/fs/binfmt_misc") else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), "register" | "status") {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(p) = parse_binfmt_platform(&name, &content)
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    out
}

// ---- 5. Unix Socket HTTP/1.1 Client for Kiri & Docker Engine ----

fn parse_unix_endpoint(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim();
    if let Some(p) = raw.strip_prefix("unix://") {
        return (!p.is_empty()).then(|| PathBuf::from(p));
    }
    raw.starts_with('/').then(|| PathBuf::from(raw))
}

fn resolve_docker_context_socket(docker_config_dir: &Path, context_override: Option<&str>) -> Option<PathBuf> {
    let ctx_name = match context_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => name.to_owned(),
        None => {
            let cfg_bytes = fs::read(docker_config_dir.join("config.json")).ok()?;
            let cfg: Value = serde_json::from_slice(&cfg_bytes).ok()?;
            cfg["currentContext"].as_str()?.trim().to_owned()
        }
    };
    if ctx_name.is_empty() || ctx_name == "default" {
        return None;
    }
    let meta_root = docker_config_dir.join("contexts/meta");
    for entry in fs::read_dir(meta_root).ok()?.flatten() {
        let meta_path = entry.path().join("meta.json");
        let Ok(bytes) = fs::read(&meta_path) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if v["Name"].as_str() != Some(ctx_name.as_str()) {
            continue;
        }
        if let Some(host) = v["Endpoints"]["docker"]["Host"].as_str()
            && let Some(sock) = parse_unix_endpoint(host)
        {
            return Some(sock);
        }
    }
    None
}

fn socket_is_alive(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

pub(crate) fn discover_engine_socket_in(
    docker_host: Option<&str>,
    kiri_socket: Option<&str>,
    docker_context: Option<&str>,
    docker_config_dir: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dh) = docker_host.filter(|s| !s.trim().is_empty())
        && let Some(p) = parse_unix_endpoint(dh)
    {
        return Some(p);
    }
    if let Some(ks) = kiri_socket.filter(|s| !s.trim().is_empty())
        && let Some(p) = parse_unix_endpoint(ks)
    {
        return Some(p);
    }
    if let Some(cfg_dir) = docker_config_dir
        && let Some(ctx_sock) = resolve_docker_context_socket(cfg_dir, docker_context)
        && socket_is_alive(&ctx_sock)
    {
        return Some(ctx_sock);
    }
    engine_socket_candidates(home).into_iter().find(|p| socket_is_alive(p))
}

fn engine_socket_candidates(home: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "linux")]
    candidates.push(PathBuf::from("/run/kiri/docker.sock"));
    if let Some(h) = home {
        candidates.push(h.join(".kiri/run/docker.sock"));
        candidates.push(h.join(".kiri/docker.sock"));
    }
    candidates.push(PathBuf::from("/var/run/docker.sock"));
    candidates.push(PathBuf::from("/run/docker.sock"));
    if let Some(h) = home {
        candidates.push(h.join(".orbstack/run/docker.sock"));
        candidates.push(h.join(".docker/run/docker.sock"));
        candidates.push(h.join(".colima/default/docker.sock"));
        candidates.push(h.join(".rd/docker.sock"));
        candidates.push(h.join(".lima/default/sock/docker.sock"));
        candidates.push(h.join(".kiri-dev/run/docker.sock"));
    }
    candidates
}

/// Lists, for an error message, the places `discover_engine_socket_in` looks
/// for an engine, in the order it looks: `DOCKER_HOST`, `KIRI_SOCKET` and the
/// docker context by name, then the usual sockets as `/var/run/docker.sock`
/// and a count of the others.
pub(crate) fn engine_search_places_in(
    docker_host: Option<&str>,
    kiri_socket: Option<&str>,
    docker_context: Option<&str>,
    docker_config_dir: Option<&Path>,
    home: Option<&Path>,
) -> String {
    let mut places = Vec::new();
    for (name, value) in [("DOCKER_HOST", docker_host), ("KIRI_SOCKET", kiri_socket)] {
        if let Some(v) = value.map(str::trim).filter(|s| !s.is_empty()) {
            match parse_unix_endpoint(v) {
                Some(p) => places.push(p.display().to_string()),
                None => places.push(format!("{name}={v} (not a Unix socket)")),
            }
        }
    }
    if let Some(sock) = docker_config_dir.and_then(|d| resolve_docker_context_socket(d, docker_context)) {
        places.push(format!("{} (docker context)", sock.display()));
    }
    // The usual sockets are many: name the one people know and count the rest.
    let usual = engine_socket_candidates(home);
    let known = Path::new("/var/run/docker.sock");
    if usual.len() > 1 && usual.iter().any(|p| p == known) {
        let others = usual.len() - 1;
        let noun = if others == 1 { "socket" } else { "sockets" };
        places.push(format!("{} and {others} other usual {noun}", known.display()));
    } else {
        places.extend(usual.iter().map(|p| p.display().to_string()));
    }
    places.join(", ")
}

/// Lists every place `discover_engine_socket` looks for an engine, for an
/// error message when none answers.
pub fn engine_search_places() -> String {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let docker_config = std::env::var_os("DOCKER_CONFIG")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".docker")));
    engine_search_places_in(
        std::env::var("DOCKER_HOST").ok().as_deref(),
        std::env::var("KIRI_SOCKET").ok().as_deref(),
        std::env::var("DOCKER_CONTEXT").ok().as_deref(),
        docker_config.as_deref(),
        home.as_deref(),
    )
}

#[cfg(target_os = "macos")]
fn wake_installed_kiri_macos() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let app_bin = Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
    let kiri_dir = home.join(".kiri");
    if !app_bin.is_file() || !kiri_dir.is_dir() {
        return None;
    }
    let sock = kiri_dir.join("run/docker.sock");
    if socket_is_alive(&sock) {
        return Some(sock);
    }
    let uid = unsafe { libc::geteuid() };
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["kickstart", &format!("gui/{uid}/dev.kiri.daemon")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !socket_is_alive(&sock) {
        let _ = std::process::Command::new(app_bin)
            .arg("daemon")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    for _ in 0..120 {
        if socket_is_alive(&sock) {
            return Some(sock);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Discovers an active engine socket, or wakes Kiri's daemon on macOS if installed and no engine is up.
pub fn discover_engine_socket_or_wake() -> Option<PathBuf> {
    if let Some(s) = discover_engine_socket() {
        return Some(s);
    }
    #[cfg(target_os = "macos")]
    {
        if std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty())
            || std::env::var_os("KIRI_SOCKET").is_some_and(|v| !v.is_empty())
        {
            return None;
        }
        wake_installed_kiri_macos()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Discovers the active Docker, OrbStack, Colima, or Kiri Engine Unix socket path.
pub fn discover_engine_socket() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let docker_config = std::env::var_os("DOCKER_CONFIG")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".docker")));
    discover_engine_socket_in(
        std::env::var("DOCKER_HOST").ok().as_deref(),
        std::env::var("KIRI_SOCKET").ok().as_deref(),
        std::env::var("DOCKER_CONTEXT").ok().as_deref(),
        docker_config.as_deref(),
        home.as_deref(),
    )
}

/// HTTP/1.1 client over a Kiri or Docker Engine Unix domain socket.
#[derive(Debug, Clone)]
pub struct UnixHttpClient {
    socket: PathBuf,
    temp_dir: PathBuf,
}

pub struct HttpResp {
    pub status: u16,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResp")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl UnixHttpClient {
    pub fn new(socket: PathBuf, temp_dir: PathBuf) -> Self {
        UnixHttpClient { socket, temp_dir }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub fn ping(&self) -> bool {
        self.request("GET", "/_ping", "application/json", &[])
            .is_ok_and(|r| (200..300).contains(&r.status))
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> io::Result<HttpResp> {
        let mut s = UnixStream::connect(&self.socket)?;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )?;
        if !body.is_empty() {
            s.write_all(body)?;
        }
        s.flush()?;
        let mut r = BufReader::new(s);
        let (status, headers) = read_http_headers(&mut r)?;
        let mut out = Vec::new();
        if status != 204 && status != 304 {
            read_http_body(&mut r, &headers, &mut out)?;
        }
        Ok(HttpResp { status, body: out })
    }

    /// Streams JSON lines from `POST <path>` (used for Kiri's `POST /kiri/build`).
    pub fn post_json_lines(
        &self,
        path: &str,
        body: &Value,
        mut on_line: impl FnMut(Value),
    ) -> io::Result<u16> {
        let mut s = UnixStream::connect(&self.socket)?;
        let payload = body.to_string();
        write!(
            s,
            "POST {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )?;
        s.flush()?;
        let mut r = BufReader::new(s);
        let (status, headers) = read_http_headers(&mut r)?;
        let chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
        let mut pending = Vec::new();
        let mut drain_lines = |pending: &mut Vec<u8>| {
            while let Some(i) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                    on_line(v);
                }
            }
        };
        let body_res = if chunked {
            (|| -> io::Result<()> {
                while let Some(c) = read_chunk(&mut r)? {
                    pending.extend_from_slice(&c);
                    drain_lines(&mut pending);
                }
                Ok(())
            })()
        } else if let Some(len) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            pending.resize(len, 0);
            r.read_exact(&mut pending)
        } else if status != 204 {
            r.read_to_end(&mut pending).map(|_| ())
        } else {
            Ok(())
        };
        if let Err(e) = body_res
            && (!(400..600).contains(&status)
                || !matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                ))
        {
            return Err(e);
        }
        pending.push(b'\n');
        drain_lines(&mut pending);
        Ok(status)
    }

    /// Loads a Docker image archive file into the daemon via `POST /images/load?quiet=1`.
    pub fn load_image_tar_file(&self, tar_path: &Path) -> io::Result<()> {
        let mut f = File::open(tar_path)?;
        let len = f.metadata()?.len();
        let mut s = UnixStream::connect(&self.socket)?;
        write!(
            s,
            "POST /images/load?quiet=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/x-tar\r\nContent-Length: {len}\r\n\r\n"
        )?;
        io::copy(&mut f, &mut s)?;
        s.flush()?;
        let mut r = BufReader::new(s);
        let (status, headers) = read_http_headers(&mut r)?;
        let mut resp = Vec::new();
        if status != 204 {
            read_http_body(&mut r, &headers, &mut resp)?;
        }
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "POST /images/load failed ({status}): {}",
                String::from_utf8_lossy(&resp)
            )));
        }
        Ok(())
    }

    /// Exports `reference` from the daemon only when already present locally (never triggers `/images/create`).
    fn export_existing_base_image(&self, reference: &str) -> Result<CachedDaemonImage, Error> {
        let encoded = url_encode(reference);
        let inspect = self.request("GET", &format!("/images/{encoded}/json"), "application/json", &[])?;
        if !(200..300).contains(&inspect.status) {
            return Err(Error::NotFound(reference.to_owned()));
        }
        let get_path = format!("/images/{encoded}/get");
        let resp = self.request("GET", &get_path, "application/json", &[])?;
        if !(200..300).contains(&resp.status) {
            return Err(Error::NotFound(reference.to_owned()));
        }
        self.unpack_daemon_image_tar(reference, &resp.body)
    }

    /// Exports `reference` from the daemon (pulling via `/images/create` first if missing).
    fn export_base_image(
        &self,
        reference: &str,
        platform: &Platform,
    ) -> Result<CachedDaemonImage, Error> {
        let encoded = url_encode(reference);
        let mut get_path = format!("/images/{encoded}/get");
        let resp = self.request("GET", &get_path, "application/json", &[])?;
        let tar_bytes = if resp.status == 404 {
            let plat = if platform.variant.is_empty() {
                format!("{}/{}", platform.os, platform.architecture)
            } else {
                format!(
                    "{}/{}/{}",
                    platform.os, platform.architecture, platform.variant
                )
            };
            let pull_path = format!(
                "/images/create?fromImage={encoded}&platform={}",
                url_encode(&plat)
            );
            let pull = self.request("POST", &pull_path, "application/json", &[])?;
            if !(200..300).contains(&pull.status) {
                return Err(Error::NotFound(format!(
                    "pull {reference}: {}",
                    String::from_utf8_lossy(&pull.body)
                )));
            }
            get_path = format!("/images/{encoded}/get");
            let r2 = self.request("GET", &get_path, "application/json", &[])?;
            if !(200..300).contains(&r2.status) {
                return Err(Error::NotFound(format!(
                    "export {reference}: {}",
                    String::from_utf8_lossy(&r2.body)
                )));
            }
            r2.body
        } else if (200..300).contains(&resp.status) {
            resp.body
        } else {
            return Err(Error::Io(io::Error::other(format!(
                "GET {get_path} ({}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ))));
        };
        self.unpack_daemon_image_tar(reference, &tar_bytes)
    }

    fn unpack_daemon_image_tar(
        &self,
        reference: &str,
        tar_bytes: &[u8],
    ) -> Result<CachedDaemonImage, Error> {
        let unpack_dir = crate::private::dir(&self.temp_dir, "kiri-forge-base")?;
        let mut files: HashMap<String, PathBuf> = HashMap::new();
        let mut archive = tar::Archive::new(tar_bytes);
        let mut idx = 0u64;
        for entry in archive.entries()? {
            let mut entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let rel = entry
                .path()?
                .to_string_lossy()
                .trim_start_matches("./")
                .to_owned();
            let dst = unpack_dir.join(format!("blob-{idx}"));
            idx += 1;
            let mut f = File::create(&dst)?;
            io::copy(&mut entry, &mut f)?;
            files.insert(rel, dst);
        }

        let manifest_path = files.get("manifest.json").ok_or_else(|| {
            Error::Mismatch(format!("{reference}: no manifest.json in daemon export"))
        })?;
        let manifest_arr: Value = serde_json::from_slice(&fs::read(manifest_path)?)
            .map_err(|e| Error::Refused(format!("manifest.json: {e}")))?;
        let first = manifest_arr
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| Error::Mismatch(format!("{reference}: empty manifest.json")))?;
        let cfg_rel = first["Config"].as_str().unwrap_or_default();
        let cfg_file = files
            .get(cfg_rel)
            .ok_or_else(|| Error::Mismatch(format!("{reference}: missing config {cfg_rel}")))?;
        let config = fs::read(cfg_file)?;
        let config_digest = Digest::of(&config);
        let cfg_val: Value =
            serde_json::from_slice(&config).map_err(|e| Error::Refused(format!("config: {e}")))?;
        let diff_ids: Vec<Digest> = cfg_val["rootfs"]["diff_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| Digest::parse(v.as_str().unwrap_or_default()))
            .collect::<Result<_, _>>()?;
        let layer_rels: Vec<&str> = first["Layers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if diff_ids.len() != layer_rels.len() {
            return Err(Error::Mismatch(format!(
                "{reference}: {} layers in manifest.json, {} diff_ids",
                layer_rels.len(),
                diff_ids.len()
            )));
        }

        let mut layers = Vec::with_capacity(layer_rels.len());
        let mut layer_files = HashMap::new();
        for (rel, diff_id) in layer_rels.into_iter().zip(diff_ids) {
            let p = files
                .get(rel)
                .ok_or_else(|| Error::Mismatch(format!("{reference}: missing layer {rel}")))?;
            let bytes = fs::read(p)?;
            // `docker save` layers may be plain tar or gzip-compressed.
            let tar_path = if bytes.starts_with(&[0x1f, 0x8b]) {
                let unpacked = unpack_dir.join(format!("unpacked-{}.tar", diff_id.hex()));
                let mut out = File::create(&unpacked)?;
                io::copy(&mut MultiGzDecoder::new(bytes.as_slice()), &mut out)?;
                unpacked
            } else {
                p.clone()
            };
            let size = fs::metadata(&tar_path)?.len();
            let digest = Digest::of(&fs::read(&tar_path)?);
            layer_files.insert(digest.to_string(), tar_path);
            layers.push(LayerBlob {
                digest,
                media_type: OCI_LAYER_TAR.into(),
                size,
                diff_id,
            });
        }

        let synth_manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": DOCKER_MANIFEST,
            "config": {"digest": config_digest.as_str(), "size": config.len()},
            "layers": layers.iter().map(|l| json!({"digest": l.digest.as_str(), "size": l.size})).collect::<Vec<_>>(),
        }))
        .unwrap_or_default();
        let manifest_digest = Digest::of(&synth_manifest);

        Ok(CachedDaemonImage {
            resolved: ResolvedImage {
                reference: reference.to_owned(),
                root_digest: manifest_digest.clone(),
                manifest_digest,
                config_digest,
                layers,
            },
            config,
            layer_files,
        })
    }

    /// Executes one `RUN` step against a standard `dockerd` / OrbStack / Colima daemon via `/containers/*`.
    #[allow(clippy::too_many_arguments)]
    fn run_step_container(
        &self,
        work: &Path,
        store: &LocalStore,
        host: &Platform,
        mounts_cache: Option<&Path>,
        shm_size: i64,
        n: u64,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let diff_ids: Vec<String> = step
            .root_layers
            .iter()
            .map(|l| store.diff_id(l).map(|d| d.to_string()))
            .collect::<Result<_, _>>()?;
        let base_cfg = serde_json::to_vec(&json!({
            "os": host.os,
            "architecture": host.architecture,
            "config": {},
            "rootfs": {
                "type": "layers",
                "diff_ids": diff_ids,
            }
        }))
        .map_err(|e| io::Error::other(e.to_string()))?;
        let base_id = store.record_image(ImageRecord {
            config: base_cfg,
            layers: step.root_layers.clone(),
            names: Vec::new(),
        })?;
        // Tag the temporary step archive explicitly so engines backed by the
        // containerd image store (Docker Engine 29+, OrbStack, Docker Desktop)
        // register a lookupable name rather than indexing only by manifest digest.
        let temp_tag = format!(
            "kiri-forge-step-{}-{n}-{}:tmp",
            std::process::id(),
            crate::private::random_hex(4)
        );
        let base_tar = work.join(format!("step-base-{n}.tar"));
        export_docker_tar_with_tags(store, &base_id, Some(std::slice::from_ref(&temp_tag)), &base_tar)?;
        self.load_image_tar_file(&base_tar)?;
        let _ = fs::remove_file(&base_tar);

        struct ImageCleanup<'a>(&'a UnixHttpClient, String);
        impl Drop for ImageCleanup<'_> {
            fn drop(&mut self) {
                let _ = self.0.request(
                    "DELETE",
                    &format!("/images/{}?force=1&noprune=1", url_encode(&self.1)),
                    "application/json",
                    &[],
                );
            }
        }
        let _img_cleanup = ImageCleanup(self, temp_tag.clone());

        let mut binds = Vec::new();
        let mut tmpfs = serde_json::Map::new();
        let mut mount_targets = BTreeSet::new();
        let mut secret_files = Vec::new();

        for (idx, m) in step.mounts.iter().enumerate() {
            let clean_target = m.target.trim_start_matches('/').trim_end_matches('/').to_owned();
            if !clean_target.is_empty() {
                mount_targets.insert(clean_target);
            }
            match &m.kind {
                MountKind::HostBind { path, .. } => {
                    let mode = if m.read_only { "ro" } else { "rw" };
                    binds.push(format!("{}:{}:{mode}", path.display(), m.target));
                }
                MountKind::Tmpfs => {
                    tmpfs.insert(m.target.clone(), Value::String(String::new()));
                }
                MountKind::TmpfsSized { bytes } => {
                    tmpfs.insert(m.target.clone(), Value::String(format!("size={bytes}")));
                }
                MountKind::CacheFolder { path, .. } if !path.is_empty() => {
                    return Err(Error::Unsupported("RUN --mount=type=cache,source= in this engine".into()));
                }
                MountKind::Cache { id } | MountKind::CacheFolder { id, .. } => {
                    let digest = Sha256::digest(id.as_bytes());
                    let key_hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
                    let cache_base = mounts_cache
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| work.join("mounts-cache"));
                    let dir = cache_base.join(key_hex);
                    fs::create_dir_all(&dir)?;
                    let mode = if m.read_only { "ro" } else { "rw" };
                    binds.push(format!("{}:{}:{mode}", dir.display(), m.target));
                }
                MountKind::Secret { data, mode, .. } => {
                    let sec_path = work.join(format!("step-{n}-secret-{idx}"));
                    let mut f = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .mode(if *mode == 0 { 0o400 } else { *mode & 0o777 })
                        .open(&sec_path)?;
                    f.write_all(&data.0)?;
                    f.sync_all()?;
                    binds.push(format!("{}:{}:ro", sec_path.display(), m.target));
                    secret_files.push(sec_path);
                }
                MountKind::Bind { layers, path } => {
                    let stage_dir = work.join(format!("step-{n}-bind-{idx}"));
                    fs::create_dir_all(&stage_dir)?;
                    for l in layers {
                        if let Some(lp) = store.layer_file(l) {
                            crate::ports::apply_layer(&stage_dir, File::open(&lp)?)?;
                        }
                    }
                    let sub = path.trim_start_matches('/');
                    let src = if sub.is_empty() {
                        stage_dir
                    } else {
                        stage_dir.join(sub)
                    };
                    let mode = if m.read_only { "ro" } else { "rw" };
                    binds.push(format!("{}:{}:{mode}", src.display(), m.target));
                }
                MountKind::SshAgent { .. } => {}
            }
        }

        struct SecretCleanup(Vec<PathBuf>);
        impl Drop for SecretCleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let _sec_cleanup = SecretCleanup(secret_files);

        let net_mode = match step.network {
            Network::Default => "bridge",
            Network::None => "none",
            Network::Host => "host",
        };
        let ulimits: Vec<Value> = step
            .ulimits
            .iter()
            .map(|u| json!({"Name": u.name, "Soft": u.soft, "Hard": u.hard}))
            .collect();
        let mut host_cfg = json!({
            "Binds": binds,
            "NetworkMode": net_mode,
            "Privileged": step.insecure,
            "Ulimits": ulimits,
        });
        if !tmpfs.is_empty() {
            host_cfg["Tmpfs"] = Value::Object(tmpfs);
        }
        if shm_size > 0 {
            host_cfg["ShmSize"] = json!(shm_size);
        }
        let create_body = serde_json::to_vec(&json!({
            "Image": temp_tag.as_str(),
            "Cmd": step.argv,
            "Entrypoint": [],
            "Env": step.env,
            "User": step.user,
            "WorkingDir": step.workdir,
            "Hostname": if step.hostname.is_empty() { "buildkitsandbox" } else { step.hostname.as_str() },
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": false,
            "HostConfig": host_cfg,
        }))
        .map_err(|e| io::Error::other(e.to_string()))?;

        let created = self.request(
            "POST",
            "/containers/create",
            "application/json",
            &create_body,
        )?;
        if !(200..300).contains(&created.status) {
            return Err(Error::Io(io::Error::other(format!(
                "container create failed ({}): {}",
                created.status,
                String::from_utf8_lossy(&created.body)
            ))));
        }
        let cid = serde_json::from_slice::<Value>(&created.body)
            .ok()
            .and_then(|v| v["Id"].as_str().map(str::to_owned))
            .ok_or_else(|| Error::Io(io::Error::other("missing container Id")))?;

        struct Cleanup<'a>(&'a UnixHttpClient, String);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = self.0.request(
                    "DELETE",
                    &format!("/containers/{}?force=1", self.1),
                    "application/json",
                    &[],
                );
            }
        }
        let _cleanup = Cleanup(self, cid.clone());

        let started = self.request(
            "POST",
            &format!("/containers/{cid}/start"),
            "application/json",
            &[],
        )?;
        if !(200..300).contains(&started.status) {
            return Err(Error::Io(io::Error::other(format!(
                "container start failed ({}): {}",
                started.status,
                String::from_utf8_lossy(&started.body)
            ))));
        }

        // Kill container on cancellation while logs stream.
        let cancel = step.cancel.clone();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_k = Arc::clone(&done);
        let client_k = self.clone();
        let cid_k = cid.clone();
        let killer = std::thread::spawn(move || {
            while !done_k.load(Ordering::Relaxed) {
                if cancel.is_cancelled() {
                    let _ = client_k.request(
                        "POST",
                        &format!("/containers/{cid_k}/kill"),
                        "application/json",
                        &[],
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });

        let _ = self.stream_container_logs(&cid, output);
        let waited = self.request(
            "POST",
            &format!("/containers/{cid}/wait"),
            "application/json",
            &[],
        );
        done.store(true, Ordering::Relaxed);
        let _ = killer.join();

        let waited = waited?;
        let exit_code = serde_json::from_slice::<Value>(&waited.body)
            .ok()
            .and_then(|v| v["StatusCode"].as_i64())
            .unwrap_or(1) as i32;
        if exit_code != 0 {
            return Ok(StepOutcome {
                exit_code,
                changes: None,
                failure: None,
            });
        }

        let changes_resp = self.request(
            "GET",
            &format!("/containers/{cid}/changes"),
            "application/json",
            &[],
        )?;
        let changes_arr: Vec<Value> =
            serde_json::from_slice(&changes_resp.body).unwrap_or_default();
        let is_under_mount = |rel: &str| -> bool {
            mount_targets
                .iter()
                .any(|mt| rel == mt || rel.starts_with(&format!("{mt}/")))
        };
        let mut modified_or_added = BTreeSet::new();
        let mut removed = Vec::new();
        for item in &changes_arr {
            let Some(p) = item["Path"].as_str().map(|s| s.trim_start_matches('/')) else {
                continue;
            };
            if p.is_empty() || is_under_mount(p) {
                continue;
            }
            match item["Kind"].as_u64() {
                Some(2) => removed.push(p.to_owned()),
                Some(0 | 1) => {
                    modified_or_added.insert(p.to_owned());
                }
                _ => {}
            }
        }

        let upper = work.join(format!("docker-step-{n}.upper"));
        fs::create_dir_all(&upper)?;
        if !modified_or_added.is_empty() {
            let exp = self.request(
                "GET",
                &format!("/containers/{cid}/export"),
                "application/json",
                &[],
            )?;
            if (200..300).contains(&exp.status) {
                let mut archive = tar::Archive::new(exp.body.as_slice());
                for entry in archive.entries()? {
                    let mut entry = entry?;
                    let rel = entry
                        .path()?
                        .to_string_lossy()
                        .trim_start_matches("./")
                        .trim_end_matches('/')
                        .to_owned();
                    if modified_or_added.contains(&rel) {
                        entry.unpack_in(&upper)?;
                    }
                }
            }
        }

        Ok(StepOutcome {
            exit_code: 0,
            changes: Some(WritableFolder {
                path: upper,
                removals: Removals::Listed {
                    removed,
                    opaque: Vec::new(),
                },
            }),
            failure: None,
        })
    }

    fn stream_container_logs(
        &self,
        cid: &str,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> io::Result<()> {
        let mut s = UnixStream::connect(&self.socket)?;
        write!(
            s,
            "GET /containers/{cid}/logs?follow=1&stdout=1&stderr=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )?;
        s.flush()?;
        let mut r = BufReader::new(s);
        let (status, headers) = read_http_headers(&mut r)?;
        if !(200..300).contains(&status) {
            return Ok(());
        }
        let mut raw = Vec::new();
        read_http_body(&mut r, &headers, &mut raw)?;
        let mut at = 0usize;
        while at + 8 <= raw.len() {
            let kind = raw[at];
            let frame_len =
                u32::from_be_bytes([raw[at + 4], raw[at + 5], raw[at + 6], raw[at + 7]]) as usize;
            if at + 8 + frame_len > raw.len() {
                break;
            }
            let payload = &raw[at + 8..at + 8 + frame_len];
            output(
                if kind == 1 {
                    Stream::Stdout
                } else {
                    Stream::Stderr
                },
                payload,
            );
            at += 8 + frame_len;
        }
        Ok(())
    }

    /// Opens an SSH agent forwarding session on Kiri's `/kiri/build/ssh` endpoint
    /// for `--ssh` socket specs (`default` or `id=/path/to/agent.sock`).
    pub fn open_ssh_session(&self, specs: &[(String, Vec<PathBuf>)]) -> Result<String, String> {
        let sockets = resolve_ssh_specs(specs)?;

        let mut s = UnixStream::connect(&self.socket).map_err(|e| e.to_string())?;
        let body = json!({ "ids": sockets.keys().collect::<Vec<_>>() }).to_string();
        write!(
            s,
            "POST /kiri/build/ssh HTTP/1.1\r\nHost: kiri\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .map_err(|e| e.to_string())?;
        let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
        let (status, headers) = read_http_headers(&mut r).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        read_http_body(&mut r, &headers, &mut resp).map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_slice(&resp).unwrap_or_default();
        let token = match (status, v["session"].as_str()) {
            (200, Some(t)) => t.to_owned(),
            _ => return Err(format!("the engine did not open an ssh session ({status})")),
        };
        std::thread::Builder::new()
            .name("kiri-forge-ssh".into())
            .spawn(move || serve_ssh_session(r, s, &sockets))
            .map_err(|e| e.to_string())?;
        Ok(token)
    }
}

/// Resolves `--ssh` specs (`default` or `id=/path/to/agent.sock`) into validated
/// local Unix domain socket paths.
pub fn resolve_ssh_specs(
    specs: &[(String, Vec<PathBuf>)],
) -> Result<BTreeMap<String, PathBuf>, String> {
    let auth_sock = std::env::var("SSH_AUTH_SOCK").ok();
    let mut sockets: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (id, paths) in specs {
        if paths.is_empty() {
            let s = auth_sock
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "invalid empty ssh agent socket: make sure SSH_AUTH_SOCK is set".to_owned()
                })?;
            let p = PathBuf::from(s);
            let m = fs::metadata(&p)
                .map_err(|e| format!("failed to stat {}: {e}", p.display()))?;
            if !m.file_type().is_socket() {
                return Err(format!(
                    "{}: standalone ssh forwarding requires an SSH agent socket",
                    p.display()
                ));
            }
            sockets.insert(id.clone(), p);
        } else if paths.len() == 1 {
            let m = fs::metadata(&paths[0])
                .map_err(|e| format!("failed to stat {}: {e}", paths[0].display()))?;
            if !m.file_type().is_socket() {
                return Err(format!(
                    "{}: standalone ssh forwarding requires an SSH agent socket",
                    paths[0].display()
                ));
            }
            sockets.insert(id.clone(), paths[0].clone());
        } else {
            return Err("a socket path can not be combined with other paths".into());
        }
    }
    Ok(sockets)
}

fn serve_ssh_session(mut r: impl BufRead, s: UnixStream, sockets: &BTreeMap<String, PathBuf>) {
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let id = line.trim_end_matches(['\n', '\r']);
        let sent = match sockets.get(id).and_then(|p| filtered_ssh_agent(p).ok()) {
            Some(fd) => send_one_byte_fd(&s, b'1', Some(fd.as_raw_fd())),
            None => send_one_byte_fd(&s, b'0', None),
        };
        if sent.is_err() {
            return;
        }
    }
}

/// Read-only SSH agent proxy allowing only `REQUEST_IDENTITIES` (11) and `SIGN_REQUEST` (13).
fn filtered_ssh_agent(agent_sock: &Path) -> io::Result<OwnedFd> {
    const FAILURE: u8 = 5;
    const REQUEST_IDENTITIES: u8 = 11;
    const SIGN_REQUEST: u8 = 13;
    const MAX_MSG: usize = 256 << 10;

    fn read_ssh_msg(c: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
        let mut len_b = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            match c.read(&mut len_b[got..]) {
                Ok(0) if got == 0 => return Ok(None),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let len = u32::from_be_bytes(len_b) as usize;
        if len == 0 || len > MAX_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad ssh agent frame",
            ));
        }
        let mut m = vec![0u8; len];
        c.read_exact(&mut m)?;
        Ok(Some(m))
    }

    fn write_ssh_msg(c: &mut UnixStream, m: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(4 + m.len());
        out.extend_from_slice(&(m.len() as u32).to_be_bytes());
        out.extend_from_slice(m);
        c.write_all(&out)
    }

    let mut agent = UnixStream::connect(agent_sock)?;
    let (mut mine, theirs) = UnixStream::pair()?;
    std::thread::Builder::new()
        .name("kiri-forge-ssh-filter".into())
        .spawn(move || {
            while let Ok(Some(req)) = read_ssh_msg(&mut mine) {
                let ans = if matches!(req[0], REQUEST_IDENTITIES | SIGN_REQUEST) {
                    if write_ssh_msg(&mut agent, &req).is_err() {
                        break;
                    }
                    match read_ssh_msg(&mut agent) {
                        Ok(Some(a)) => a,
                        _ => break,
                    }
                } else {
                    vec![FAILURE]
                };
                if write_ssh_msg(&mut mine, &ans).is_err() {
                    break;
                }
            }
        })?;
    Ok(theirs.into())
}

fn send_one_byte_fd(sock: &UnixStream, byte: u8, fd: Option<RawFd>) -> io::Result<()> {
    let data = [byte];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: CMSG_SPACE is a pure size calculation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: `iov` and `control` live for the call.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        }
        if libc::sendmsg(sock.as_raw_fd(), &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---- HTTP/1.1 parsing helpers ----

fn read_http_headers(r: &mut impl BufRead) -> io::Result<(u16, BTreeMap<String, String>)> {
    let mut line = String::new();
    r.read_line(&mut line)?;
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad HTTP status line"))?;
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers))
}

fn read_chunk(r: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let hex = line.trim().split(';').next().unwrap_or("");
    let len = usize::from_str_radix(hex, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP chunk size"))?;
    if len == 0 {
        // Consume trailing CRLF after 0-chunk.
        let mut tail = String::new();
        let _ = r.read_line(&mut tail);
        return Ok(None);
    }
    let mut buf = vec![0u8; len + 2];
    r.read_exact(&mut buf)?;
    buf.truncate(len);
    Ok(Some(buf))
}

fn read_http_body(
    r: &mut impl BufRead,
    headers: &BTreeMap<String, String>,
    out: &mut dyn Write,
) -> io::Result<()> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        while let Some(c) = read_chunk(r)? {
            out.write_all(&c)?;
        }
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
    {
        io::copy(&mut r.take(len), out)?;
    } else {
        io::copy(r, out)?;
    }
    Ok(())
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "kf-st-test-{name}-{}-{}",
                std::process::id(),
                crate::private::random_hex(4)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn minimal_tar(path: &str, data: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, data).unwrap();
        b.into_inner().unwrap()
    }

    #[test]
    fn parse_binfmt_platform_requires_enabled_and_fix_binary_flag() {
        let arm64_magic =
            "7f454c460201010000000000000000000200b700";
        let valid_qemu = format!(
            "enabled\ninterpreter /usr/bin/qemu-aarch64-static\nflags: OCF\noffset 0\nmagic {arm64_magic}\n"
        );
        assert_eq!(
            parse_binfmt_platform("qemu-aarch64", &valid_qemu).map(|p| (p.os, p.architecture, p.variant)),
            Some(("linux".into(), "arm64".into(), String::new()))
        );

        // Missing 'F' flag must be rejected (`OC` cannot run inside `pivot_root` chroot without binary in rootfs, H6).
        let no_f = format!(
            "enabled\ninterpreter /usr/bin/qemu-aarch64-static\nflags: OC\noffset 0\nmagic {arm64_magic}\n"
        );
        assert!(parse_binfmt_platform("qemu-aarch64", &no_f).is_none());

        // Disabled entry with F flag must be rejected (H6).
        let disabled = format!(
            "disabled\ninterpreter /usr/bin/qemu-aarch64-static\nflags: F\noffset 0\nmagic {arm64_magic}\n"
        );
        assert!(parse_binfmt_platform("qemu-aarch64", &disabled).is_none());

        // Rosetta / binfmt-* names + ELF magic detection (H6).
        let rosetta = format!(
            "enabled\ninterpreter /run/rosetta/rosetta\nflags: PF\noffset 0\nmagic {arm64_magic}\n"
        );
        assert_eq!(
            parse_binfmt_platform("rosetta", &rosetta).map(|p| p.architecture),
            Some("arm64".into())
        );

        let riscv = "enabled\ninterpreter /usr/bin/qemu-riscv64\nflags: F\noffset 0\nmagic 7f454c46\n";
        assert_eq!(
            parse_binfmt_platform("binfmt-riscv64", riscv).map(|p| p.architecture),
            Some("riscv64".into())
        );

        let arm_magic = "7f454c4601010100000000000000000002002800";
        let arm_custom = format!(
            "enabled\ninterpreter /custom/emulator\nflags: F\noffset 0\nmagic {arm_magic}\n"
        );
        assert_eq!(
            parse_binfmt_platform("custom-arm", &arm_custom).map(|p| (p.architecture, p.variant)),
            Some(("arm".into(), "v7".into()))
        );
    }

    #[test]
    fn local_store_open_enforces_0700_permissions() {
        let dir = TempDir::new("m1-perms");
        let root = dir.0.join("store");
        let _store = LocalStore::open(&root).unwrap();
        for sub in [
            "",
            "layers",
            "unpacked",
            "images",
            "refs",
            "tmp",
            "sandboxes",
        ] {
            let p = if sub.is_empty() {
                root.clone()
            } else {
                root.join(sub)
            };
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 on {}", p.display());
        }
        // Loose existing optional dirs are hardened back to 0700 on reopen (M1).
        for opt in ["compressed", "registry-cache", "indexes"] {
            let p = root.join(opt);
            fs::create_dir_all(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _reopened = LocalStore::open(&root).unwrap();
        for opt in ["compressed", "registry-cache", "indexes"] {
            let mode = fs::metadata(root.join(opt)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 after reopen on {opt}");
        }
    }

    #[test]
    fn local_store_ephemeral_layer_flag_and_concurrent_flush_merge() {
        let dir = TempDir::new("m2-m3");
        let store_path = dir.0.join("store");
        let s1 = LocalStore::open(&store_path).unwrap();
        let s2 = LocalStore::open(&store_path).unwrap();

        let tar1 = minimal_tar("one.txt", b"one");
        let d1 = Digest::of(&tar1);
        s1.import_layer(&d1, &mut |out| {
            out.write_all(&tar1)?;
            Ok(())
        })
        .unwrap();
        s1.flush().unwrap();

        let tar2 = minimal_tar("two.txt", b"two");
        let d2 = Digest::of(&tar2);
        s2.import_layer(&d2, &mut |out| {
            out.write_all(&tar2)?;
            Ok(())
        })
        .unwrap();
        s2.flush().unwrap();

        // Opening a fresh store sees layers flushed by BOTH concurrent instances (M3).
        let s3 = LocalStore::open(&store_path).unwrap();
        let l1 = s3.find_layer(&d1).unwrap().unwrap();
        assert!(s3.find_layer(&d2).unwrap().is_some());
        assert!(!s3.is_ephemeral_layer(&l1));

        // Ephemeral step layer mode marks the layer as ephemeral (M2).
        #[cfg(target_os = "linux")]
        {
            let eph_upper = dir.0.join("eph-upper");
            let eph_out = dir.0.join("eph-out");
            let eph_unpacked = store_path.join("unpacked");
            fs::create_dir_all(&eph_upper).unwrap();
            fs::create_dir_all(&eph_out).unwrap();
            fs::create_dir_all(&eph_unpacked).unwrap();
            fs::write(eph_upper.join("ephemeral.txt"), b"scratch").unwrap();
            fs::write(
                eph_out.join(".staged_upper.json"),
                serde_json::to_vec(&serde_json::json!({
                    "upper": eph_upper.to_string_lossy(),
                    "unpacked_root": eph_unpacked.to_string_lossy(),
                }))
                .unwrap(),
            )
            .unwrap();
            let eph_new = s3
                .take_step_layer_mode(
                    WritableFolder {
                        path: eph_out,
                        removals: Removals::Overlay,
                    },
                    &[],
                    StepLayerMode::Ephemeral,
                )
                .unwrap();
            assert!(s3.is_ephemeral_layer(&eph_new.id));
        }
    }

    #[test]
    fn sweep_stale_sandboxes_respects_flock() {
        let dir = TempDir::new("m3-flock");
        let sb_root = dir.0.join("sandboxes");
        fs::create_dir_all(&sb_root).unwrap();

        // Active sandbox with synthetic non-existent PID `999999` MUST be preserved while flock is held.
        let active_dir = sb_root.join("step-999999-1");
        fs::create_dir_all(&active_dir).unwrap();
        let active_lock_path = sb_root.join("step-999999-1.lock");
        let active_lock = File::options()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&active_lock_path)
            .unwrap();
        // SAFETY: valid open file descriptor.
        assert_eq!(
            unsafe { libc::flock(active_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        // Dead sandbox whose lock is NOT held MUST be removed cleanly.
        let dead_dir = sb_root.join("step-999999-2");
        fs::create_dir_all(&dead_dir).unwrap();
        fs::write(dead_dir.join("leftover"), b"x").unwrap();
        let dead_lock_path = sb_root.join("step-999999-2.lock");
        File::create(&dead_lock_path).unwrap();

        sweep_stale_sandboxes(&sb_root, "step-");
        assert!(
            active_dir.exists(),
            "held flock must protect active sandbox dir even with un-reused/synthetic PID"
        );
        assert!(!dead_dir.exists(), "unlocked stale sandbox dir must be removed");
        assert!(!dead_lock_path.exists());
        drop(active_lock);
    }

    #[test]
    fn export_oci_dir_hardlinks_layers_without_copy() {
        let dir = TempDir::new("h10e-hardlink");
        let store = LocalStore::open(&dir.0.join("store")).unwrap();
        let tar_bytes = minimal_tar("payload.txt", b"zero-copy-hardlink");
        let diff_id = Digest::of(&tar_bytes);
        let lid = store
            .import_layer(&diff_id, &mut |out| {
                out.write_all(&tar_bytes)?;
                Ok(())
            })
            .unwrap();
        let cfg = serde_json::to_vec(&json!({
            "os": "linux",
            "architecture": "amd64",
            "rootfs": { "type": "layers", "diff_ids": [diff_id.as_str()] }
        }))
        .unwrap();
        let img_id = store
            .record_image(ImageRecord {
                config: cfg,
                layers: vec![lid.clone()],
                names: vec!["hl:test".into()],
            })
            .unwrap();

        let oci_out = dir.0.join("oci-out");
        export_oci_dir(&store, &img_id, &oci_out).unwrap();
        let src_meta = fs::metadata(store.layer_file(&lid).unwrap()).unwrap();
        let dst_meta = fs::metadata(oci_out.join("blobs/sha256").join(diff_id.hex())).unwrap();
        assert_eq!(src_meta.ino(), dst_meta.ino(), "expected hardlink to share inode");
        assert!(dst_meta.nlink() >= 2);
    }

    #[test]
    fn discover_engine_socket_honors_docker_context_and_skips_dead_sockets() {
        use std::os::unix::net::UnixListener;

        let short = PathBuf::from(format!(
            "/tmp/kfg-sd-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&short);
        let home = short.join("h");
        let cfg_dir = home.join(".docker");
        let meta_dir = cfg_dir.join("contexts/meta/a");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(home.join(".kiri/run")).unwrap();
        fs::create_dir_all(home.join(".orbstack/run")).unwrap();

        // Stale non-listening socket file in ~/.kiri/run/docker.sock must NOT shadow a live engine.
        let stale_kiri = home.join(".kiri/run/docker.sock");
        {
            let l = UnixListener::bind(&stale_kiri).unwrap();
            drop(l);
        }
        assert!(stale_kiri.exists());

        let live_orb = home.join(".orbstack/run/docker.sock");
        let _orb_listener = UnixListener::bind(&live_orb).unwrap();

        fs::write(
            cfg_dir.join("config.json"),
            r#"{"currentContext":"orbstack"}"#,
        )
        .unwrap();
        fs::write(
            meta_dir.join("meta.json"),
            serde_json::to_vec(&json!({
                "Name": "orbstack",
                "Endpoints": {
                    "docker": {
                        "Host": format!("unix://{}", live_orb.display())
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let got = discover_engine_socket_in(None, None, None, Some(&cfg_dir), Some(&home));
        assert_eq!(got.as_deref(), Some(live_orb.as_path()));

        // Even with no currentContext set, live fallback scan skips dead stale_kiri and finds live_orb
        // when no system /var/run/docker.sock is listening.
        fs::write(cfg_dir.join("config.json"), r#"{}"#).unwrap();
        if !socket_is_alive(Path::new("/var/run/docker.sock"))
            && !socket_is_alive(Path::new("/run/docker.sock"))
        {
            let fallback = discover_engine_socket_in(None, None, None, Some(&cfg_dir), Some(&home));
            assert_eq!(fallback.as_deref(), Some(live_orb.as_path()));
        }
        drop(_orb_listener);
        let _ = fs::remove_dir_all(&short);
    }

    #[test]
    fn run_step_container_tags_temp_image_for_containerd_store_and_cleans_up() {
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new("docker29-step");
        let store = Arc::new(LocalStore::open(&dir.0.join("store")).unwrap());
        let base_bytes = minimal_tar("base.txt", b"hello");
        let diff_id = Digest::of(&base_bytes);
        let lid = store
            .import_layer(&diff_id, &mut |out| {
                out.write_all(&base_bytes)?;
                Ok(())
            })
            .unwrap();

        let sock_path = PathBuf::from(format!(
            "/tmp/kfg-d29-{}-{}.sock",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let seen_create_image = Arc::new(Mutex::new(String::new()));
        let seen_deleted_image = Arc::new(Mutex::new(String::new()));
        let loaded_repo_tags = Arc::new(Mutex::new(Vec::<String>::new()));

        let seen_c = Arc::clone(&seen_create_image);
        let seen_d = Arc::clone(&seen_deleted_image);
        let seen_tags = Arc::clone(&loaded_repo_tags);

        let srv = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let (method, path) = (parts[0], parts[1]);
                let mut content_len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).unwrap();
                }
                let mut out = stream;
                match (method, path) {
                    ("POST", p) if p.starts_with("/images/load") => {
                        let mut ar = tar::Archive::new(body.as_slice());
                        for e in ar.entries().unwrap().flatten() {
                            if e.path().unwrap().to_str() == Some("manifest.json") {
                                let mut m = Vec::new();
                                let mut e = e;
                                e.read_to_end(&mut m).unwrap();
                                let v: Value = serde_json::from_slice(&m).unwrap();
                                let tags: Vec<String> = v[0]["RepoTags"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .filter_map(|x| x.as_str().map(str::to_owned))
                                    .collect();
                                *seen_tags.lock().unwrap() = tags;
                            }
                        }
                        write!(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{{}}").unwrap();
                    }
                    ("POST", "/containers/create") => {
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        *seen_c.lock().unwrap() = v["Image"].as_str().unwrap_or_default().to_owned();
                        let b = br#"{"Id":"cid123"}"#;
                        write!(
                            out,
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n",
                            b.len()
                        )
                        .unwrap();
                        out.write_all(b).unwrap();
                    }
                    ("POST", "/containers/cid123/start") => {
                        write!(out, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
                    }
                    ("GET", p) if p.starts_with("/containers/cid123/logs") => {
                        write!(out, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
                    }
                    ("POST", "/containers/cid123/wait") => {
                        let b = br#"{"StatusCode":0}"#;
                        write!(
                            out,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            b.len()
                        )
                        .unwrap();
                        out.write_all(b).unwrap();
                    }
                    ("GET", "/containers/cid123/changes") => {
                        let b = br#"[{"Path":"/added.txt","Kind":1}]"#;
                        write!(
                            out,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            b.len()
                        )
                        .unwrap();
                        out.write_all(b).unwrap();
                    }
                    ("GET", "/containers/cid123/export") => {
                        let exp_tar = minimal_tar("added.txt", b"built");
                        write!(
                            out,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            exp_tar.len()
                        )
                        .unwrap();
                        out.write_all(&exp_tar).unwrap();
                    }
                    ("DELETE", "/containers/cid123?force=1") => {
                        write!(out, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
                    }
                    ("DELETE", p) if p.starts_with("/images/") => {
                        *seen_d.lock().unwrap() = p.to_owned();
                        write!(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]").unwrap();
                        break;
                    }
                    _ => {
                        write!(out, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").unwrap();
                    }
                }
            }
        });

        let client = UnixHttpClient::new(sock_path.clone(), dir.0.clone());
        let host = Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: String::new(),
        };
        let step = StepRequest {
            root_layers: vec![lid],
            argv: vec!["/bin/sh".into(), "-c".into(), "echo built > /added.txt".into()],
            env: Vec::new(),
            user: String::new(),
            workdir: "/".into(),
            network: Network::Default,
            mounts: Vec::new(),
            hostname: String::new(),
            ulimits: Vec::new(),
            cancel: crate::ports::Cancel::default(),
            insecure: false,
        };
        let work = dir.0.join("work");
        fs::create_dir_all(&work).unwrap();
        let outcome = client
            .run_step_container(&work, &store, &host, None, 0, 0, step, &mut |_, _| {})
            .unwrap();
        srv.join().unwrap();
        let _ = fs::remove_file(&sock_path);

        assert_eq!(outcome.exit_code, 0);
        let tags = loaded_repo_tags.lock().unwrap().clone();
        assert_eq!(tags.len(), 1);
        assert!(tags[0].starts_with("kiri-forge-step-"), "{tags:?}");
        assert!(tags[0].ends_with(":tmp"), "{tags:?}");
        assert_eq!(*seen_create_image.lock().unwrap(), tags[0]);
        assert!(
            seen_deleted_image.lock().unwrap().contains("kiri-forge-step-"),
            "expected temp image DELETE call"
        );
        // Temporary step tag must never leak into LocalStore's named images!
        let rec = store.recorded_image(&Digest::of(
            &serde_json::to_vec(&json!({
                "os": "linux",
                "architecture": "amd64",
                "config": {},
                "rootfs": { "type": "layers", "diff_ids": [diff_id.as_str()] }
            }))
            .unwrap(),
        ));
        assert!(rec.unwrap().names.is_empty());
    }
}
