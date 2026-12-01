//! The step cache: which steps a build can skip, and what they made.
//!
//! A step's key is a hash of its parent's key and everything of its own that
//! can change its result, so a key names a whole chain from the stage's base
//! up to that step. The first key of a stage is its base: the base image's
//! config digest, or scratch for a platform. Steps that only change the
//! image config (ENV, ARG, USER, LABEL, CMD, ...) are not links of the
//! chain, as they are no vertex of BuildKit's graph: what of them a later
//! step sees (its environment, user, shell, expanded arguments) is in that
//! step's own inputs, and the rest changes no file.
//!
//! The value is the layer the step made, if any, and the config change it
//! made, opaque here. A hit only counts while the layer store still has the
//! layer; an entry whose layer is gone is dropped and the step runs again.
//!
//! Each entry also has when it was last recorded or hit (for prune's
//! `until` and `keep-storage`, and `system df`), and the cache lists the
//! layers it named once and names no more (retired), so a prune can remove
//! those no image names either. A hit changes the time in memory only; it
//! is written with the next write, so a lookup never writes the file.
//!
//! The whole cache is one small file, replaced whole by a temp file and a
//! rename. By default each write is also fsynced (file, then its folder), so
//! after a crash it is the old file or the new one. A caller that makes its
//! own state durable once per build turns on deferred durability: writes
//! then skip the fsync and `flush` makes the file and its folder durable
//! once, after the build. A crash before the flush may leave the old file,
//! or a new one whose data did not reach the disk. That is safe: a file that
//! does not read back (torn, damaged, or from another version) fails its
//! sum and is an empty cache, every step runs again, which is slow but never
//! wrong, and the next build says so; and a whole file that names a layer
//! the store lost never gives a hit, because every hit is checked against
//! the store first.
//!
//! What deferred durability needs from its caller: layers are made durable
//! before `flush` (flush the store's layers, then the cache), and a store
//! that defers the durability of its layers must distrust, across a boot,
//! any layer it did not flush, so that a record which survived a crash
//! never gives a hit on a layer whose data did not. The cost of a torn or
//! zeroed record is also a leak: it loses the `retired` lines (and entries)
//! of earlier builds, so the layers those named stay in the store until a
//! store sweep removes layers nothing references; the cache alone no longer
//! knows them.
//!
//! Builds running at once share one step cache, and a key is run by one of
//! them at a time, as BuildKit merges the same vertex of builds solving at
//! once: the first to miss claims the key and runs the step, the others
//! wait and take its result, or its failure. A key keeps the first result
//! recorded for it, so images built from it keep their ids.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use sha2::{Digest as _, Sha256};

use crate::ports::{Digest, Error, LayerId, LayerStore};

/// A step's cache key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheKey(pub [u8; 32]);

impl CacheKey {
    /// Parses a 64-character lowercase/uppercase hex string into a [`CacheKey`].
    pub fn from_hex(s: &str) -> Option<CacheKey> {
        let bytes = unhex(s)?;
        Some(CacheKey(bytes.try_into().ok()?))
    }

    /// Raw 32-byte key digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::ports::hex(&self.0))
    }
}

/// What a stage starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageBase {
    /// `FROM scratch`. The platform is in the key because scratch's config
    /// carries it.
    Scratch { platform: String },
    /// `FROM image`: the resolved config digest and target platform. The config
    /// names every layer by diff_id; including `platform` prevents multi-platform
    /// builds from colliding on empty or shared base configs.
    Image { config_digest: Digest, platform: String },
}

/// One step's own inputs, after expansion.
///
/// The planner decides what a step is. An `ARG` line takes part only by
/// name, never by value: a build arg reaches the key only where it is in a
/// RUN's environment, so an ENV that overrides it with a constant keeps
/// later steps cached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepInput {
    Run(RunStep),
    /// COPY or ADD from the context.
    Copy {
        instruction: String,
        /// The digest of the selected files: content, mode, owner, link
        /// targets and names, never mtimes.
        files: Digest,
    },
    /// `COPY --from`: the source stage is in the key by its last key, and
    /// the paths by the instruction. This misses where BuildKit hits on a
    /// rebuilt stage with the same output; it never hits where BuildKit misses. Keying on the copied files'
    /// digest instead is the later step.
    CopyFrom { instruction: String, source: CacheKey },
    /// Anything else: WORKDIR, ENV, LABEL, USER, CMD, an ARG by name.
    Other { instruction: String },
}

/// A RUN's inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStep {
    /// The instruction after expansion, as the history shows it.
    pub instruction: String,
    /// The final argv, after shell wrapping.
    pub argv: Vec<String>,
    /// The process environment as `KEY=value`, in order: the config's Env
    /// plus declared build args with values. Undeclared proxy args are left
    /// out.
    pub env: Vec<String>,
    pub user: String,
    pub workdir: String,
    /// `BUILDKIT_SANDBOX_HOSTNAME`, empty for the default.
    pub hostname: String,
    /// `default`, `none` or `host`.
    pub network: String,
    /// One line per mount, with every option and the digest of its source.
    pub mounts: Vec<String>,
}

/// The first key of a stage. The labels hashed into the keys and the cache
/// file's header keep the library's first name (`kiri-build`): they are
/// part of the key and of the file format, so a cache made before the
/// rename keeps its keys.
pub fn stage_key(base: &StageBase) -> CacheKey {
    let mut h = KeyHasher::new(b"kiri-build stage key 1");
    match base {
        StageBase::Scratch { platform } => {
            h.tag(1);
            h.field(platform.as_bytes());
        }
        StageBase::Image { config_digest, platform } => {
            h.tag(2);
            h.field(config_digest.as_str().as_bytes());
            h.field(platform.as_bytes());
        }
    }
    h.finish()
}

/// The key of a step on `parent`.
pub fn step_key(parent: &CacheKey, step: &StepInput) -> CacheKey {
    let mut h = KeyHasher::new(b"kiri-build step key 1");
    h.field(&parent.0);
    match step {
        StepInput::Run(r) => {
            h.tag(1);
            h.field(r.instruction.as_bytes());
            h.list(&r.argv);
            h.list(&r.env);
            h.field(r.user.as_bytes());
            h.field(r.workdir.as_bytes());
            h.field(r.hostname.as_bytes());
            h.field(r.network.as_bytes());
            h.list(&r.mounts);
        }
        StepInput::Copy { instruction, files } => {
            h.tag(2);
            h.field(instruction.as_bytes());
            h.field(files.as_str().as_bytes());
        }
        StepInput::CopyFrom { instruction, source } => {
            h.tag(3);
            h.field(instruction.as_bytes());
            h.field(&source.0);
        }
        StepInput::Other { instruction } => {
            h.tag(4);
            h.field(instruction.as_bytes());
        }
    }
    h.finish()
}

/// Every field goes in with its length and every list with its count, so
/// no two different inputs make the same bytes: `["a b"]` and `["a", "b"]`,
/// or a value moving from one field into the next, hash apart.
struct KeyHasher(Sha256);

impl KeyHasher {
    fn new(domain: &[u8]) -> KeyHasher {
        let mut h = KeyHasher(Sha256::new());
        h.field(domain);
        h
    }

    fn tag(&mut self, t: u8) {
        self.0.update([t]);
    }

    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    fn list(&mut self, items: &[String]) {
        self.0.update((items.len() as u64).to_le_bytes());
        for i in items {
            self.field(i.as_bytes());
        }
    }

    fn finish(self) -> CacheKey {
        CacheKey(self.0.finalize().into())
    }
}

/// What a cached step made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    /// The diff_id of its layer, or `None` for a step that makes none.
    pub layer: Option<Digest>,
    /// The step's change to the image config, as the planner wrote it.
    pub config_change: String,
}

/// A hit: the entry and the store's layer for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub entry: CacheEntry,
    pub layer: Option<LayerId>,
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Hit(Hit),
    Miss,
    /// There was an entry, but its layer is missing or damaged in the
    /// store: it is dropped and the step must run again. The text says so,
    /// naming the layer, for the build's output.
    Dropped(String),
}

/// An entry as prune and `system df` see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRecord {
    pub key: CacheKey,
    pub entry: CacheEntry,
    /// When it was last recorded or hit, in seconds since 1970; `None` for
    /// an entry from a file of the version before, not used since.
    pub last_used: Option<u64>,
}

/// One step cache record produced or reused during a build, ready for export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedTrace {
    pub key: CacheKey,
    pub entry: CacheEntry,
    pub in_target_chain: bool,
}

/// What the file holds.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Book {
    entries: BTreeMap<CacheKey, CacheEntry>,
    used: BTreeMap<CacheKey, u64>,
    /// Layers an entry named once: replaced, removed, or recorded second.
    /// Only those no entry names now count as retired.
    retired: BTreeSet<Digest>,
}

impl Book {
    fn names(&self, layer: &Digest) -> bool {
        self.entries.values().any(|e| e.layer.as_ref() == Some(layer))
    }

    /// Puts an entry in; the layer of the one it replaces is retired, and
    /// its own layer is not.
    fn put(&mut self, key: CacheKey, entry: CacheEntry, now: u64) -> Option<CacheEntry> {
        let new_layer = entry.layer.clone();
        self.used.insert(key, now);
        let old = self.entries.insert(key, entry);
        if let Some(l) = old.as_ref().and_then(|o| o.layer.clone()) {
            self.retired.insert(l);
        }
        if let Some(l) = &new_layer {
            self.retired.remove(l);
        }
        old
    }

    fn take(&mut self, key: &CacheKey) -> Option<CacheEntry> {
        self.used.remove(key);
        let old = self.entries.remove(key)?;
        if let Some(l) = &old.layer {
            self.retired.insert(l.clone());
        }
        Some(old)
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The step cache of one engine, shared by its builds and their stages.
#[derive(Debug)]
pub struct StepCache {
    path: PathBuf,
    entries: Mutex<Book>,
    /// Why the file was not used when opened, until a build has said so.
    open_note: Mutex<Option<String>>,
    /// Keys being run now, by the build that claimed each.
    in_flight: Mutex<HashMap<CacheKey, Arc<Flight>>>,
    /// The caller flushes once after the build (see `set_deferred_durability`).
    deferred: AtomicBool,
    /// A deferred write that no `flush` has made durable yet.
    dirty: AtomicBool,
    /// How many fsyncs the cache has made, for the tests that count them.
    syncs: AtomicU64,
}

/// One run of a key that other builds may be waiting on.
#[derive(Debug, Default)]
struct Flight {
    state: Mutex<FlightState>,
    ended: Condvar,
}

#[derive(Debug, Default, Clone)]
enum FlightState {
    #[default]
    Running,
    Recorded(CacheEntry),
    Failed(String),
    /// The build that claimed it stopped without a result (cancelled, or
    /// handed to BuildKit): a waiter claims the key itself.
    Abandoned,
}

/// What [`StepCache::claim`] gave.
#[derive(Debug)]
pub enum Claim<'a> {
    /// This build runs the step, and says how it ended through the claim.
    Mine(RunClaim<'a>),
    /// Another build ran it meanwhile and recorded this.
    Recorded(CacheEntry),
    /// Another build ran it and it failed with this message.
    Failed(String),
    /// Waiting was given up (the build was cancelled).
    GaveUp,
}

/// The right to run a key; waiters are released when it is used or dropped.
#[derive(Debug)]
pub struct RunClaim<'a> {
    cache: &'a StepCache,
    key: CacheKey,
    flight: Arc<Flight>,
}

impl RunClaim<'_> {
    /// The step ran and its entry is recorded: waiters take it.
    pub fn recorded(self, entry: CacheEntry) {
        self.end(FlightState::Recorded(entry));
    }

    /// The step failed: waiters fail with the same message.
    pub fn failed(self, message: &str) {
        self.end(FlightState::Failed(message.to_owned()));
    }

    fn end(&self, state: FlightState) {
        let mut s = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*s, FlightState::Running) {
            *s = state;
        }
        drop(s);
        let mut m = self.cache.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if m.get(&self.key).is_some_and(|f| Arc::ptr_eq(f, &self.flight)) {
            m.remove(&self.key);
        }
        drop(m);
        self.flight.ended.notify_all();
    }
}

impl Drop for RunClaim<'_> {
    fn drop(&mut self) {
        self.end(FlightState::Abandoned);
    }
}

/// Version 3 adds each entry's last use and the retired layers; a version-2
/// file reads (no times, nothing retired). Version 2: entries from version
/// 1 may hold amd64 step layers made on Apple silicon before Rosetta's
/// folder was left out of them (kiri-init `rosetta`); a key has no version
/// of its own, so those would be reused for ever.
const HEADER: &str = "kiri-build step cache 3\n";
/// The version before, whose files read as they are.
const HEADER_2: &str = "kiri-build step cache 2\n";
/// The headers of older versions, whose files are dropped whole with a note.
const OLD_HEADERS: &[&str] = &["kiri-build step cache 1\n"];

impl StepCache {
    /// The folder the cache file is in, where other per-build records
    /// (the per-COPY index) are kept beside it.
    pub fn dir(&self) -> Option<&Path> {
        self.path.parent()
    }

    /// The path to the step cache file itself.
    pub fn file_path(&self) -> &Path {
        &self.path
    }

    /// Opens the cache kept in `path`. A missing or unreadable file is an
    /// empty cache; a temp file left by a write that never finished is
    /// removed.
    pub fn open(path: &Path) -> Result<StepCache, Error> {
        let cache = StepCache { path: path.to_owned(), entries: Mutex::new(Book::default()), open_note: Mutex::new(None), in_flight: Mutex::new(HashMap::new()), deferred: AtomicBool::new(false), dirty: AtomicBool::new(false), syncs: AtomicU64::new(0) };
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        match fs::remove_file(cache.temp_path()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(cache),
            Err(e) => return Err(e.into()),
        };
        if OLD_HEADERS.iter().any(|h| bytes.starts_with(h.as_bytes())) {
            let _ = fs::remove_file(path);
            *cache.open_note.lock().unwrap_or_else(|e| e.into_inner()) = Some("step cache from an older Kiri: rebuilding".into());
            return Ok(cache);
        }
        match parse(&bytes) {
            Ok(book) => *cache.lock() = book,
            Err(why) => {
                // Nothing of it is used, and it goes: the next record
                // writes a whole file, and a restart before that does not
                // report the same damage twice.
                let _ = fs::remove_file(path);
                *cache.open_note.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(format!("the step cache was damaged ({why}) and has been reset: every step runs again"));
            }
        }
        Ok(cache)
    }

    /// The entry for `key`, if its layer still exists in `store`. An entry
    /// whose layer is gone is dropped.
    pub fn lookup(&self, key: &CacheKey, store: &dyn LayerStore) -> Result<Option<Hit>, Error> {
        Ok(match self.lookup_checked(key, store)? {
            Lookup::Hit(h) => Some(h),
            Lookup::Miss | Lookup::Dropped(_) => None,
        })
    }

    /// As [`StepCache::lookup`], telling a miss from an entry dropped
    /// because the store no longer has its layer whole.
    pub fn lookup_checked(&self, key: &CacheKey, store: &dyn LayerStore) -> Result<Lookup, Error> {
        let Some(entry) = self.lock().entries.get(key).cloned() else {
            return Ok(Lookup::Miss);
        };
        // The store is asked without the lock held: it may be slow (it may
        // hash the layer), and other stages look up and record meanwhile.
        let layer = match &entry.layer {
            None => None,
            Some(d) => match store.find_layer(d)? {
                Some(id) => Some(id),
                None => {
                    let mut book = self.lock();
                    if book.entries.get(key) == Some(&entry) {
                        // Its layer is gone: nothing to retire.
                        book.entries.remove(key);
                        book.used.remove(key);
                        self.write(&book)?;
                    }
                    return Ok(Lookup::Dropped(format!(
                        "the cached result of this step was dropped: its layer {d} is missing or damaged in the store; running the step again"
                    )));
                }
            },
        };
        {
            let mut book = self.lock();
            if book.entries.get(key) == Some(&entry) {
                book.used.insert(*key, now_secs());
            }
        }
        Ok(Lookup::Hit(Hit { entry, layer }))
    }

    /// Why the cache file could not be used when it was opened; given once,
    /// to the first build that asks, for its output.
    pub fn take_open_note(&self) -> Option<String> {
        self.open_note.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Claims `key` for this build to run, or waits while another build
    /// runs it and gives what that one ended with. Call after a miss, and
    /// look the key up again once claimed: a build that ran it may have
    /// finished in between. Hold no other claim while waiting here.
    /// `give_up` is asked while waiting, every tenth of a second.
    pub fn claim(&self, key: &CacheKey, give_up: &dyn Fn() -> bool) -> Claim<'_> {
        loop {
            let flight = {
                let mut m = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                match m.get(key) {
                    Some(f) => f.clone(),
                    None => {
                        let flight = Arc::new(Flight::default());
                        m.insert(*key, flight.clone());
                        return Claim::Mine(RunClaim { cache: self, key: *key, flight });
                    }
                }
            };
            let mut s = flight.state.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*s, FlightState::Running) {
                if give_up() {
                    return Claim::GaveUp;
                }
                s = flight.ended.wait_timeout(s, std::time::Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
            }
            match s.clone() {
                FlightState::Recorded(e) => return Claim::Recorded(e),
                FlightState::Failed(m) => return Claim::Failed(m),
                FlightState::Running | FlightState::Abandoned => {}
            }
        }
    }

    /// Records a step unless the key already has a result whose layer the
    /// store still has: that first result stays, and is what is returned
    /// for the caller to use in place of its own, so every image built on
    /// the key has the same layer and time. Durable before returning (or at
    /// the next `flush` in deferred mode). In the default mode call only once
    /// the step's layer is durable in the store; in deferred mode the caller
    /// flushes its layers before `flush` (see `set_deferred_durability`).
    pub fn record_first(&self, key: CacheKey, entry: CacheEntry, store: &dyn LayerStore) -> Result<CacheEntry, Error> {
        // Read apart: the lock is not held while the store is asked.
        let current = self.lock().entries.get(&key).cloned();
        if let Some(old) = current
            && old != entry
        {
            let kept = match &old.layer {
                None => true,
                Some(d) => store.find_layer(d)?.is_some(),
            };
            if kept {
                // This build's own layer is no entry's: retired, so a prune
                // can take it once no image names it.
                if let Some(l) = entry.layer.filter(|l| old.layer.as_ref() != Some(l)) {
                    let mut book = self.lock();
                    if !book.names(&l) && book.retired.insert(l.clone()) && let Err(e) = self.write(&book) {
                        book.retired.remove(&l);
                        return Err(e);
                    }
                }
                return Ok(old);
            }
        }
        self.record(key, entry.clone())?;
        Ok(entry)
    }

    /// Records a step and makes the record durable before returning (or at
    /// the next `flush` in deferred mode). In the default mode call only once
    /// the step's layer is durable in the store; in deferred mode the caller
    /// flushes its layers before `flush` (see `set_deferred_durability`).
    pub fn record(&self, key: CacheKey, entry: CacheEntry) -> Result<(), Error> {
        let mut book = self.lock();
        let before = book.clone();
        book.put(key, entry, now_secs());
        if let Err(e) = self.write(&book) {
            // What is in memory stays what is on disk.
            *book = before;
            return Err(e);
        }
        Ok(())
    }

    /// Imports external cache entries (for `--cache-from`) as one write.
    /// Existing keys whose layers are still in `store` are kept; returns how
    /// many entries were recorded. Durable before returning unless deferred
    /// durability is on, when [`StepCache::flush`] makes it durable.
    pub fn record_imported(
        &self,
        items: &[(CacheKey, CacheEntry, Option<u64>)],
        store: &dyn LayerStore,
    ) -> Result<usize, Error> {
        if items.is_empty() {
            return Ok(0);
        }
        // Snapshot existing keys & layers without holding the lock across `store.find_layer`.
        let existing: HashMap<CacheKey, Option<Digest>> = {
            let book = self.lock();
            items
                .iter()
                .filter_map(|(k, _, _)| book.entries.get(k).map(|e| (*k, e.layer.clone())))
                .collect()
        };
        let mut keep_existing = BTreeSet::new();
        for (k, layer) in existing {
            let valid = match layer {
                None => true,
                Some(ref d) => store.find_layer(d)?.is_some(),
            };
            if valid {
                keep_existing.insert(k);
            }
        }
        let now = now_secs();
        let mut book = self.lock();
        let before = book.clone();
        let mut added = 0usize;
        for (key, entry, last_used) in items {
            if keep_existing.contains(key) {
                continue;
            }
            if let Some(old) = book.entries.get(key) {
                let valid = match &old.layer {
                    None => true,
                    Some(d) => book.names(d),
                };
                if valid && old == entry {
                    continue;
                }
            }
            book.put(*key, entry.clone(), last_used.unwrap_or(now));
            added += 1;
        }
        if added > 0
            && let Err(e) = self.write(&book)
        {
            *book = before;
            return Err(e);
        }
        Ok(added)
    }

    /// Every entry, with when it was last used.
    pub fn records(&self) -> Vec<CacheRecord> {
        let book = self.lock();
        book.entries.iter().map(|(k, e)| CacheRecord { key: *k, entry: e.clone(), last_used: book.used.get(k).copied() }).collect()
    }

    /// The layers the cache named once and no entry names now.
    pub fn retired(&self) -> Vec<Digest> {
        let book = self.lock();
        book.retired.iter().filter(|l| !book.names(l)).cloned().collect()
    }

    /// Removes the entries of `keys` (their layers retired) and returns the
    /// keys it had. Durable before returning unless deferred durability is
    /// on, when [`StepCache::flush`] makes it durable.
    pub fn remove(&self, keys: &[CacheKey]) -> Result<Vec<CacheKey>, Error> {
        let mut book = self.lock();
        let before = book.clone();
        let removed: Vec<CacheKey> = keys.iter().filter(|k| book.take(k).is_some()).copied().collect();
        if removed.is_empty() {
            return Ok(removed);
        }
        if let Err(e) = self.write(&book) {
            *book = before;
            return Err(e);
        }
        Ok(removed)
    }

    /// Stops listing `layers` as retired (removed from the store, or kept
    /// by an image). Durable before returning unless deferred durability is
    /// on, when [`StepCache::flush`] makes it durable.
    pub fn forget_retired(&self, layers: &[Digest]) -> Result<(), Error> {
        let mut book = self.lock();
        let before = book.clone();
        if !layers.iter().fold(false, |any, l| book.retired.remove(l) | any) {
            return Ok(());
        }
        if let Err(e) = self.write(&book) {
            *book = before;
            return Err(e);
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Turns deferred durability on or off for this cache. On, every write
    /// (`record`, `record_first`, `record_imported`, `remove`,
    /// `forget_retired`, and dropping a missing layer on lookup) writes a
    /// temp file and renames it without fsync, and the caller calls
    /// [`StepCache::flush`] to make it durable. Off (the default), every
    /// write is durable before it returns. A crash before the flush costs at
    /// most cache hits, never a wrong result: see the module text.
    ///
    /// Set this once for the whole [`StepCache`], not per build across
    /// concurrent builds sharing it. While it is on, the caller must flush
    /// the store's layers before [`StepCache::flush`], a store that defers
    /// layer durability must distrust unflushed layers across boots, and the
    /// caller should call [`StepCache::flush`] after each build (including
    /// one that fails or is cancelled after recording steps, or that imported
    /// entries with `--cache-from`) and after pruning (`remove` or
    /// `forget_retired`). Turning it off does not flush earlier deferred
    /// writes on its own: calling [`StepCache::flush`], or making the next
    /// durable write, makes them durable, since the file holds the whole
    /// book.
    pub fn set_deferred_durability(&self, on: bool) {
        self.deferred.store(on, Ordering::SeqCst);
    }

    /// Makes the file and its folder durable, once, if a deferred write is
    /// waiting. Does nothing when none is.
    pub fn flush(&self) -> Result<(), Error> {
        // Under the lock, so no write renames a new file between the two syncs.
        let _book = self.lock();
        if !self.dirty.load(Ordering::SeqCst) {
            return Ok(());
        }
        match File::open(&self.path) {
            Ok(f) => {
                f.sync_all()?;
                self.syncs.fetch_add(1, Ordering::SeqCst);
            }
            // If `self.path` was removed outside the cache after a deferred
            // write, syncing the folder below makes that removal durable too.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.sync_dir()?;
        self.dirty.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// How many fsyncs the cache has made since it was opened.
    pub fn sync_count(&self) -> u64 {
        self.syncs.load(Ordering::SeqCst)
    }

    fn sync_dir(&self) -> Result<(), Error> {
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()?;
        self.syncs.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// The temp file a write goes through, next to the cache file.
    pub fn temp_path(&self) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_owned();
        name.push(".tmp");
        self.path.with_file_name(name)
    }

    fn lock(&self) -> MutexGuard<'_, Book> {
        // A stage that panicked mid-record left the map as it was before or
        // after one insert; both are valid caches.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replaces the file whole. Called with the lock held, so writes of
    /// stages running at once go one after the other and none is lost. One
    /// fixed temp name is enough for that reason: one engine owns the file.
    fn write(&self, book: &Book) -> Result<(), Error> {
        let bytes = serialize(book);
        let tmp = self.temp_path();
        let deferred = self.deferred.load(Ordering::SeqCst);
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        if !deferred {
            f.sync_all()?;
            self.syncs.fetch_add(1, Ordering::SeqCst);
        }
        drop(f);
        crate::fault::point("cache-tmp");
        fs::rename(&tmp, &self.path)?;
        crate::fault::point("cache-renamed");
        if deferred {
            self.dirty.store(true, Ordering::SeqCst);
        } else {
            // The rename is only durable once the folder is. The file is
            // the whole book, so earlier deferred writes are durable too.
            self.sync_dir()?;
            self.dirty.store(false, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// One line per entry, `<key> <diff_id or -> <config change in hex> <last
/// use or ->`, one `retired <diff_id>` line per retired layer, and a last
/// line with the sha256 of all before it. Hex keeps any config change
/// (newlines, quotes) on one line with no escaping rules to get wrong; the
/// sum catches a file damaged after it was written, which the rename alone
/// cannot.
fn serialize(book: &Book) -> Vec<u8> {
    let mut out = String::from(HEADER);
    for (k, e) in &book.entries {
        let layer = e.layer.as_ref().map_or("-", |d| d.as_str());
        let used = book.used.get(k).map_or_else(|| "-".to_owned(), u64::to_string);
        out.push_str(&format!("{k} {layer} {} {used}\n", crate::ports::hex(e.config_change.as_bytes())));
    }
    for l in book.retired.iter().filter(|l| !book.names(l)) {
        out.push_str(&format!("retired {}\n", l.as_str()));
    }
    let sum = crate::ports::hex(&Sha256::digest(out.as_bytes()));
    out.push_str(&format!("sum {sum}\n"));
    out.into_bytes()
}

/// The entries, or why the file cannot be used.
fn parse(bytes: &[u8]) -> Result<Book, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "it is not text")?;
    if text.is_empty() {
        return Err("it is empty");
    }
    let body_end = text.strip_suffix('\n').and_then(|t| t.rfind('\n')).ok_or("it is cut short")? + 1;
    let (body, last) = text.split_at(body_end);
    let sum = last.strip_prefix("sum ").and_then(|l| l.strip_suffix('\n')).ok_or("it is cut short")?;
    if sum != crate::ports::hex(&Sha256::digest(body.as_bytes())) {
        return Err("its checksum does not match");
    }
    let (lines, v2) = match (body.strip_prefix(HEADER), body.strip_prefix(HEADER_2)) {
        (Some(l), _) => (l, false),
        (None, Some(l)) => (l, true),
        (None, None) => return Err("it is from another version"),
    };
    let mut book = Book::default();
    for line in lines.lines() {
        if !v2 && let Some(d) = line.strip_prefix("retired ") {
            book.retired.insert(Digest::parse(d).map_err(|_| "a retired layer does not read back")?);
            continue;
        }
        let (key, entry, used) = parse_line(line, v2).ok_or("an entry does not read back")?;
        if let Some(t) = used {
            book.used.insert(key, t);
        }
        book.entries.insert(key, entry);
    }
    Ok(book)
}

fn parse_line(line: &str, v2: bool) -> Option<(CacheKey, CacheEntry, Option<u64>)> {
    let mut parts = line.split(' ');
    let (k, layer, change) = (parts.next()?, parts.next()?, parts.next()?);
    let used = if v2 {
        None
    } else {
        match parts.next()? {
            "-" => None,
            t => Some(t.parse::<u64>().ok()?),
        }
    };
    if parts.next().is_some() {
        return None;
    }
    let key = CacheKey(unhex(k)?.try_into().ok()?);
    let layer = match layer {
        "-" => None,
        d => Some(Digest::parse(d).ok()?),
    };
    let config_change = String::from_utf8(unhex(change)?).ok()?;
    Some((key, CacheEntry { layer, config_change }, used))
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}
