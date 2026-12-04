//! BuildKit-compatible build cache import/export (`--cache-from` / `--cache-to`)
//! and remote registry push interface hooks.
//!
//! Supports:
//! - `--cache-from type=local,src=<dir>` and `--cache-to type=local,dest=<dir>[,mode=min|max]`
//!   using an OCI Image Layout (`oci-layout`, `index.json`, `blobs/sha256/...`) with
//!   `application/vnd.buildkit.cacheconfig.v0` (`dev.kiri.forge.cache.v1`) config and
//!   gzip-compressed layer blobs.
//! - `--cache-to type=inline` embedding `dev.kiri.forge.cache.v1` step records as OCI
//!   manifest annotations (supported on both `type=oci` / `--oci-dir` / registry push,
//!   and readable by `--cache-from`!).
//! - Clean trait hooks (`RegistryCacheBackend` and `RegistryImageBackend`) for Track A's
//!   OCI registry client (`type=registry,ref=<ref>[,mode=min|max]`, `--push`, `-o type=registry`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::cache::{CacheEntry, CacheKey, StepCache};
pub use crate::cache::ExportedTrace;
use crate::ports::{
    CopyLayer, Digest, Error, FolderTime, ImageRecord, LayerBlob, LayerId, LayerStore, NewLayer,
    Platform, PreviousLayer, RootView, StepLayerMode, WritableFolder,
};
use crate::registry::{PARALLEL_LAYERS, ensure_compressed_layer, stream_verify_and_decompress_layer};
use crate::splice::{Bodies, Run};
use crate::standalone::{LocalStore, create_private_dir, write_atomic};

pub const MAX_CACHE_METADATA_BYTES: u64 = 16 << 20;

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const CACHE_CONFIG_MEDIA_TYPE: &str = "application/vnd.buildkit.cacheconfig.v0";
pub const FORGE_CACHE_SCHEMA: &str = "dev.kiri.forge.cache.v1";
pub const INLINE_CACHE_ANNOTATION: &str = "dev.kiri.forge.cache.v1";
pub const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
pub const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const DIFF_ID_ANNOTATION: &str = "org.opencontainers.image.layer.diff_id";

/// BuildKit cache export mode (`mode=min` vs `mode=max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheMode {
    #[default]
    Min,
    Max,
}

/// Parsed `--cache-from` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheImportSpec {
    Local {
        src: PathBuf,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
    Registry {
        reference: String,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
}

/// Parsed `--cache-to` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheExportSpec {
    Local {
        dest: PathBuf,
        mode: CacheMode,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
    Inline {
        attrs: BTreeMap<String, String>,
    },
    Registry {
        reference: String,
        mode: CacheMode,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
}

/// Parses a BuildKit/Buildx `--cache-from` flag value.
///
/// Accepts `type=local,src=<dir>`, `type=registry,ref=<ref>`, or bare `<ref>` shorthand.
pub fn parse_cache_from(spec: &str) -> Result<CacheImportSpec, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("--cache-from cannot be empty".into());
    }
    if !spec.contains('=') {
        return Ok(CacheImportSpec::Registry {
            reference: spec.to_owned(),
            ignore_error: false,
            attrs: BTreeMap::new(),
        });
    }
    let mut kvs = parse_csv_kvs(spec)?;
    let kind = kvs
        .remove("type")
        .ok_or_else(|| format!("--cache-from {spec:?}: missing type="))?;
    let ignore_error = parse_bool_opt(kvs.remove("ignore-error").as_deref(), "ignore-error")?;
    match kind.as_str() {
        "local" => {
            let src = kvs
                .remove("src")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-from {spec:?}: type=local requires src=<dir>"))?;
            Ok(CacheImportSpec::Local {
                src: PathBuf::from(src),
                ignore_error,
                attrs: kvs,
            })
        }
        "registry" => {
            let reference = kvs
                .remove("ref")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-from {spec:?}: type=registry requires ref=<ref>"))?;
            Ok(CacheImportSpec::Registry {
                reference,
                ignore_error,
                attrs: kvs,
            })
        }
        "inline" => Err("--cache-from does not support type=inline".into()),
        other => Err(format!("unsupported --cache-from type {other:?}")),
    }
}

/// Parses a BuildKit/Buildx `--cache-to` flag value.
///
/// Accepts `type=local,dest=<dir>[,mode=min|max]`, `type=inline`,
/// `type=registry,ref=<ref>[,mode=min|max]`, or shorthand `inline` / `<ref>`.
pub fn parse_cache_to(spec: &str) -> Result<CacheExportSpec, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("--cache-to cannot be empty".into());
    }
    if !spec.contains('=') {
        if spec == "inline" {
            return Ok(CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            });
        }
        return Ok(CacheExportSpec::Registry {
            reference: spec.to_owned(),
            mode: CacheMode::Min,
            ignore_error: false,
            attrs: BTreeMap::new(),
        });
    }
    let mut kvs = parse_csv_kvs(spec)?;
    let kind = kvs
        .remove("type")
        .ok_or_else(|| format!("--cache-to {spec:?}: missing type="))?;
    let ignore_error = parse_bool_opt(kvs.remove("ignore-error").as_deref(), "ignore-error")?;
    let mode = match kvs.remove("mode").as_deref() {
        None | Some("min") => CacheMode::Min,
        Some("max") => CacheMode::Max,
        Some(other) => return Err(format!("invalid cache mode {other:?} (expected min or max)")),
    };
    match kind.as_str() {
        "local" => {
            let dest = kvs
                .remove("dest")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-to {spec:?}: type=local requires dest=<dir>"))?;
            Ok(CacheExportSpec::Local {
                dest: PathBuf::from(dest),
                mode,
                ignore_error,
                attrs: kvs,
            })
        }
        "inline" => {
            if mode == CacheMode::Max {
                return Err("--cache-to type=inline only supports mode=min".into());
            }
            Ok(CacheExportSpec::Inline { attrs: kvs })
        }
        "registry" => {
            let reference = kvs
                .remove("ref")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-to {spec:?}: type=registry requires ref=<ref>"))?;
            Ok(CacheExportSpec::Registry {
                reference,
                mode,
                ignore_error,
                attrs: kvs,
            })
        }
        other => Err(format!("unsupported --cache-to type {other:?}")),
    }
}

fn parse_csv_kvs(spec: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid cache option {part:?} in {spec:?}"))?;
        out.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    Ok(out)
}

fn parse_bool_opt(val: Option<&str>, key: &str) -> Result<bool, String> {
    match val {
        None => Ok(false),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => Err(format!("invalid boolean {other:?} for {key}")),
    }
}

/// Collected build cache outputs passed to `--cache-to` exporters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheBuildData {
    pub traces: Vec<ExportedTrace>,
    pub target_layers: Vec<Digest>,
    pub all_layers: Vec<Digest>,
}

/// Summary returned by cache import operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportStats {
    pub imported_records: usize,
    pub imported_layers: usize,
    pub skipped_existing_layers: usize,
    pub missing_source: bool,
}

/// Summary returned by cache export operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportStats {
    pub exported_records: usize,
    pub exported_blobs: usize,
    pub reused_blobs: usize,
    pub manifest_digest: Option<Digest>,
}

struct BoundedHashingVecWriter {
    buf: Vec<u8>,
    hasher: Sha256,
    max_bytes: u64,
}

impl BoundedHashingVecWriter {
    fn new(max_bytes: u64) -> Self {
        Self {
            buf: Vec::new(),
            hasher: Sha256::new(),
            max_bytes,
        }
    }
}

impl Write for BoundedHashingVecWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = (self.buf.len() as u64).saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cache metadata blob exceeds {} byte limit",
                    self.max_bytes
                ),
            ));
        }
        self.buf.extend_from_slice(buf);
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Trait hook for `--cache-from` / `--cache-to` with `type=registry,ref=...`.
///
/// Track A's pure-Rust OCI registry client implements this trait so cache manifests
/// and compressed layer blobs round-trip directly with remote OCI registries.
pub trait RegistryCacheBackend: Send + Sync {
    /// Pulls a manifest or index JSON blob by reference (tag or `@sha256:...`).
    /// Returns `Ok(None)` when the reference does not exist (`404`).
    fn fetch_manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, Error>;

    /// Pulls and verifies a small metadata/config JSON blob capped at
    /// [`MAX_CACHE_METADATA_BYTES`].
    fn fetch_metadata_blob(
        &self,
        reference: &str,
        digest: &Digest,
        expected_size: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        if let Some(sz) = expected_size.filter(|&s| s > MAX_CACHE_METADATA_BYTES) {
            return Err(Error::Refused(format!(
                "cache metadata blob {digest} size {sz} exceeds {MAX_CACHE_METADATA_BYTES} byte limit"
            )));
        }
        let mut w = BoundedHashingVecWriter::new(MAX_CACHE_METADATA_BYTES);
        self.fetch_blob(reference, digest, &mut w)?;
        if let Some(sz) = expected_size.filter(|&s| s > 0)
            && w.buf.len() as u64 != sz
        {
            return Err(Error::Mismatch(format!(
                "cache metadata blob {digest} size mismatch: got {}, expected {sz}",
                w.buf.len()
            )));
        }
        let got = Digest::from_hash(&w.hasher.finalize());
        if &got != digest {
            return Err(Error::Mismatch(format!(
                "registry cache blob {digest} hashed to {got}"
            )));
        }
        Ok(w.buf)
    }

    /// Streams a blob identified by `digest` from `reference`'s repository into `out`.
    fn fetch_blob(
        &self,
        reference: &str,
        digest: &Digest,
        out: &mut dyn Write,
    ) -> Result<(), Error>;

    /// Streams and verifies a compressed/uncompressed layer blob directly into `out`
    /// (verifying compressed SHA-256 `digest`, framing, and uncompressed `diff_id`)
    /// without buffering the layer in memory.
    fn fetch_layer_decompressed(
        &self,
        reference: &str,
        digest: &Digest,
        diff_id: &Digest,
        media_type: &str,
        expected_size: u64,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let (_spool, mut f) = crate::private::file(&std::env::temp_dir(), "kf-cache-spool")?;
        self.fetch_blob(reference, digest, &mut f)?;
        f.seek(SeekFrom::Start(0))?;
        let layer = LayerBlob {
            digest: digest.clone(),
            media_type: media_type.to_owned(),
            size: expected_size,
            diff_id: diff_id.clone(),
        };
        stream_verify_and_decompress_layer(f, &layer, out)
    }

    /// Checks whether a blob with `digest` already exists in `reference`'s repository.
    fn has_blob(&self, reference: &str, digest: &Digest) -> Result<bool, Error>;

    /// Uploads a blob with precomputed `digest`, `size`, and `media_type`.
    fn push_blob(
        &self,
        reference: &str,
        digest: &Digest,
        size: u64,
        media_type: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error>;

    /// Uploads a blob directly from `path` on disk without spooling.
    fn push_blob_file(
        &self,
        reference: &str,
        digest: &Digest,
        size: u64,
        media_type: &str,
        path: &Path,
    ) -> Result<(), Error> {
        let mut f = File::open(path)?;
        self.push_blob(reference, digest, size, media_type, &mut f)
    }

    /// Uploads a manifest or index JSON under `reference`.
    fn push_manifest(
        &self,
        reference: &str,
        media_type: &str,
        manifest_bytes: &[u8],
    ) -> Result<(), Error>;
}

/// Trait hook for pushing single-platform or multi-platform built images (`--push` / `-o type=registry`).
///
/// Track A's registry client implements this trait.
pub trait RegistryImageBackend: Send + Sync {
    /// Pushes one or more built platform images in `store` to each reference in `tags`.
    ///
    /// When `image_ids.len() > 1`, implementations assemble or push the multi-platform
    /// OCI Image Index (using [`crate::standalone::build_multi_oci_index`]).
    fn push_images(
        &self,
        store: &LocalStore,
        image_ids: &[Digest],
        tags: &[String],
        per_platform_annotations: &[BTreeMap<String, String>],
    ) -> Result<Digest, Error>;
}

// ---- Inline cache helpers ----

/// Builds the compact JSON payload for `--cache-to type=inline` (`dev.kiri.forge.cache.v1` annotation).
pub fn build_inline_cache_annotation(traces: &[ExportedTrace]) -> Result<String, Error> {
    let selected = select_traces(traces, CacheMode::Min);
    let recs: Vec<Value> = selected
        .iter()
        .map(|t| {
            json!({
                "key": t.key.to_string(),
                "layer_diff_id": t.entry.layer.as_ref().map(Digest::as_str),
                "config_change": t.entry.config_change,
            })
        })
        .collect();
    let payload = json!({
        "schema": FORGE_CACHE_SCHEMA,
        "records": recs,
    });
    serde_json::to_string(&payload).map_err(|e| Error::Io(io::Error::other(e.to_string())))
}

// ---- Local OCI Layout Cache Export (`--cache-to type=local,dest=...`) ----

#[derive(Debug, Clone)]
struct BlobMeta {
    diff_id: Digest,
    digest: Digest,
    size: u64,
    media_type: String,
    temp_path: Option<PathBuf>,
}

fn collect_export_plan(mode: CacheMode, data: &CacheBuildData) -> (Vec<ExportedTrace>, BTreeSet<Digest>) {
    let selected = select_traces(&data.traces, mode);
    let mut needed_diff_ids: BTreeSet<Digest> = BTreeSet::new();
    for t in &selected {
        if let Some(d) = &t.entry.layer {
            needed_diff_ids.insert(d.clone());
        }
    }
    let extra = match mode {
        CacheMode::Min => &data.target_layers,
        CacheMode::Max => &data.all_layers,
    };
    for d in extra {
        needed_diff_ids.insert(d.clone());
    }
    (selected, needed_diff_ids)
}

/// Exports build cache records and layer blobs to an OCI Layout directory (`--cache-to type=local,dest=...`).
pub fn export_cache_to_local(
    dest: &Path,
    mode: CacheMode,
    data: &CacheBuildData,
    store: &LocalStore,
) -> Result<ExportStats, Error> {
    let blobs_dir = dest.join("blobs/sha256");
    fs::create_dir_all(&blobs_dir)?;
    let (selected, needed_diff_ids) = collect_export_plan(mode, data);

    let mut layer_metas: BTreeMap<Digest, BlobMeta> = BTreeMap::new();
    let mut exported_blobs = 0usize;
    let mut reused_blobs = 0usize;

    for diff_id in &needed_diff_ids {
        let tmp_blob = blobs_dir.join(format!(
            ".cache-blob-{}-{}.tmp",
            std::process::id(),
            crate::private::random_hex(6)
        ));
        let write_res = (|| -> Result<(Digest, u64), Error> {
            let f = File::create(&tmp_blob)?;
            let mut hw = HashingGzWriter::new(f);
            store.read_layer_by_digest(diff_id, &mut hw)?;
            hw.finish()
        })();
        let (blob_digest, size) = match write_res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&tmp_blob);
                return Err(e);
            }
        };
        let final_blob = blobs_dir.join(blob_digest.hex());
        if final_blob.is_file() && fs::metadata(&final_blob).is_ok_and(|m| m.len() == size) {
            let _ = fs::remove_file(&tmp_blob);
            reused_blobs += 1;
        } else {
            fs::rename(&tmp_blob, &final_blob)?;
            exported_blobs += 1;
        }
        layer_metas.insert(
            diff_id.clone(),
            BlobMeta {
                diff_id: diff_id.clone(),
                digest: blob_digest,
                size,
                media_type: OCI_LAYER_GZIP.to_owned(),
                temp_path: None,
            },
        );
    }

    let (config_bytes, manifest_bytes, manifest_digest) =
        build_cache_manifest_payload(&selected, &layer_metas)?;
    let config_digest = Digest::of(&config_bytes);

    write_atomic(&blobs_dir.join(config_digest.hex()), &config_bytes)?;
    write_atomic(&blobs_dir.join(manifest_digest.hex()), &manifest_bytes)?;
    write_atomic(
        &dest.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;

    let new_entry = json!({
        "mediaType": OCI_MANIFEST,
        "digest": manifest_digest.as_str(),
        "size": manifest_bytes.len(),
        "annotations": {
            FORGE_CACHE_SCHEMA: "1",
        }
    });
    let mut all_manifests: Vec<Value> = Vec::new();
    if let Ok(existing_bytes) = fs::read(dest.join("index.json"))
        && let Ok(existing_idx) = serde_json::from_slice::<Value>(&existing_bytes)
    {
        for entry in existing_idx["manifests"].as_array().into_iter().flatten() {
            if entry["digest"].as_str() != Some(manifest_digest.as_str()) {
                all_manifests.push(entry.clone());
            }
        }
    }
    all_manifests.push(new_entry);

    let index_json = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": all_manifests,
    });
    let index_bytes =
        serde_json::to_vec(&index_json).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    write_atomic(&dest.join("index.json"), &index_bytes)?;

    // Prune only truly unreferenced blobs across ALL manifests/tags in `dest/index.json` (M6).
    let mut keep_hex: BTreeSet<String> = layer_metas
        .values()
        .map(|m| m.digest.hex().to_owned())
        .collect();
    keep_hex.insert(config_digest.hex().to_owned());
    keep_hex.insert(manifest_digest.hex().to_owned());
    let mut visited_indexes = BTreeSet::new();
    collect_kept_blobs_from_index(dest, &index_json, &mut keep_hex, &mut visited_indexes, 0);
    if let Ok(rd) = fs::read_dir(&blobs_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !keep_hex.contains(&name) && entry.path().is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    Ok(ExportStats {
        exported_records: selected.len(),
        exported_blobs,
        reused_blobs,
        manifest_digest: Some(manifest_digest),
    })
}

fn collect_kept_blobs_from_index(
    dest: &Path,
    index: &Value,
    keep_hex: &mut BTreeSet<String>,
    visited_indexes: &mut BTreeSet<String>,
    depth: usize,
) {
    const MAX_INDEX_DEPTH: usize = 8;
    if depth > MAX_INDEX_DEPTH {
        return;
    }
    for desc in index["manifests"].as_array().into_iter().flatten() {
        let Ok(d) = Digest::parse(desc["digest"].as_str().unwrap_or_default()) else {
            continue;
        };
        let hex = d.hex().to_owned();
        keep_hex.insert(hex.clone());
        let blob_path = dest.join("blobs/sha256").join(&hex);
        let Ok(bytes) = fs::read(&blob_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if val.get("manifests").and_then(Value::as_array).is_some() {
            if visited_indexes.insert(hex) {
                collect_kept_blobs_from_index(dest, &val, keep_hex, visited_indexes, depth + 1);
            }
        } else {
            if let Ok(cfg_d) = Digest::parse(val["config"]["digest"].as_str().unwrap_or_default()) {
                keep_hex.insert(cfg_d.hex().to_owned());
            }
            for l in val["layers"].as_array().into_iter().flatten() {
                if let Ok(ld) = Digest::parse(l["digest"].as_str().unwrap_or_default()) {
                    keep_hex.insert(ld.hex().to_owned());
                }
            }
        }
    }
}

// ---- Local OCI Layout Cache Import (`--cache-from type=local,src=...`) ----

fn default_host_platform() -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: if arch == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    }
}

fn is_attestation_descriptor(desc: &Value) -> bool {
    desc["annotations"]["vnd.docker.reference.type"].as_str() == Some("attestation-manifest")
        || desc["platform"]["os"].as_str() == Some("unknown")
        || desc["platform"]["architecture"].as_str() == Some("unknown")
}

fn normalize_variant<'a>(arch: &str, variant: &'a str) -> &'a str {
    match (arch, variant) {
        ("arm64", "" | "8") => "v8",
        ("arm", "" | "7") => "v7",
        ("amd64", "v1") => "",
        (_, v) => v,
    }
}

fn platform_matches_any(os: &str, arch: &str, variant: &str, targets: &[Platform]) -> bool {
    if targets.is_empty() {
        return true;
    }
    let norm = normalize_variant(arch, variant);
    targets.iter().any(|t| {
        if t.os != os || t.architecture != arch {
            return false;
        }
        let t_norm = normalize_variant(&t.architecture, &t.variant);
        t_norm == norm || (t.variant.is_empty() && !variant.is_empty())
    })
}

fn descriptor_matches_platforms(desc: &Value, targets: &[Platform]) -> bool {
    if is_attestation_descriptor(desc) {
        return false;
    }
    if targets.is_empty() {
        return true;
    }
    let Some(p) = desc.get("platform").filter(|v| v.is_object()) else {
        return true;
    };
    let Some(os) = p["os"].as_str().filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(arch) = p["architecture"].as_str().filter(|s| !s.is_empty()) else {
        return true;
    };
    let var = p["variant"].as_str().unwrap_or_default();
    platform_matches_any(os, arch, var, targets)
}

/// Imports build cache records and layer blobs from an OCI Layout directory
/// (`--cache-from type=local,src=...`), preferring manifests matching the host platform.
pub fn import_cache_from_local(
    src: &Path,
    store: &LocalStore,
    cache: &StepCache,
) -> Result<ImportStats, Error> {
    import_cache_from_local_for_platforms(src, store, cache, &[default_host_platform()])
}

/// Imports build cache records and layer blobs from an OCI Layout directory
/// filtered to `target_platforms` (pass `&[]` to import all platforms).
pub fn import_cache_from_local_for_platforms(
    src: &Path,
    store: &LocalStore,
    cache: &StepCache,
    target_platforms: &[Platform],
) -> Result<ImportStats, Error> {
    let index_path = src.join("index.json");
    let index_bytes = match fs::read(&index_path) {
        Ok(b) => {
            if b.len() as u64 > MAX_CACHE_METADATA_BYTES {
                return Err(Error::Refused(format!(
                    "cache index.json exceeds {MAX_CACHE_METADATA_BYTES} byte limit"
                )));
            }
            b
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ImportStats {
                missing_source: true,
                ..ImportStats::default()
            });
        }
        Err(e) => return Err(e.into()),
    };
    let index: Value = serde_json::from_slice(&index_bytes)
        .map_err(|e| Error::Refused(format!("cache index.json: {e}")))?;

    let mut stats = ImportStats::default();
    let mut manifest_digests = Vec::new();
    let mut visited_indexes = BTreeSet::new();
    collect_local_manifest_digests(
        src,
        &index,
        target_platforms,
        &mut manifest_digests,
        &mut visited_indexes,
        0,
    )?;

    for m_digest in manifest_digests {
        let m_bytes = read_verified_local_blob(src, &m_digest, None)?;
        let manifest: Value = serde_json::from_slice(&m_bytes)
            .map_err(|e| Error::Refused(format!("cache manifest {m_digest}: {e}")))?;
        import_one_manifest(
            &manifest,
            target_platforms,
            &mut |d, exp| read_verified_local_blob(src, d, exp),
            &mut |diff_id, desc, out| {
                let p = src.join("blobs/sha256").join(desc.digest.hex());
                let f = match File::open(&p) {
                    Ok(f) => f,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(Error::NotFound(format!("cache blob {}", desc.digest)));
                    }
                    Err(e) => return Err(e.into()),
                };
                let layer = LayerBlob {
                    digest: desc.digest.clone(),
                    media_type: desc.media_type.clone(),
                    size: desc.size,
                    diff_id: diff_id.clone(),
                };
                stream_verify_and_decompress_layer(f, &layer, out)
            },
            store,
            cache,
            &mut stats,
        )?;
    }

    if stats.imported_layers > 0 {
        store.flush()?;
    }
    Ok(stats)
}

fn collect_local_manifest_digests(
    src: &Path,
    index: &Value,
    target_platforms: &[Platform],
    out: &mut Vec<Digest>,
    visited_indexes: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(), Error> {
    const MAX_INDEX_DEPTH: usize = 8;
    if depth > MAX_INDEX_DEPTH {
        return Ok(());
    }
    for desc in index["manifests"].as_array().into_iter().flatten() {
        let d = Digest::parse(desc["digest"].as_str().unwrap_or_default())?;
        match desc["mediaType"].as_str() {
            Some(OCI_INDEX | DOCKER_LIST) => {
                if is_attestation_descriptor(desc) {
                    continue;
                }
                if !visited_indexes.insert(d.hex().to_owned()) {
                    continue;
                }
                let bytes = read_verified_local_blob(src, &d, desc["size"].as_u64())?;
                let sub: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Refused(format!("nested cache index {d}: {e}")))?;
                collect_local_manifest_digests(
                    src,
                    &sub,
                    target_platforms,
                    out,
                    visited_indexes,
                    depth + 1,
                )?;
            }
            _ => {
                if descriptor_matches_platforms(desc, target_platforms) && !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    Ok(())
}

fn read_verified_local_blob(
    root: &Path,
    digest: &Digest,
    expected_size: Option<u64>,
) -> Result<Vec<u8>, Error> {
    if let Some(sz) = expected_size.filter(|&s| s > MAX_CACHE_METADATA_BYTES) {
        return Err(Error::Refused(format!(
            "cache metadata blob {digest} size {sz} exceeds {MAX_CACHE_METADATA_BYTES} byte limit"
        )));
    }
    let p = root.join("blobs/sha256").join(digest.hex());
    let meta = match fs::metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("cache blob {digest}")));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.len() > MAX_CACHE_METADATA_BYTES {
        return Err(Error::Refused(format!(
            "cache metadata blob {digest} exceeds {MAX_CACHE_METADATA_BYTES} byte limit"
        )));
    }
    if let Some(sz) = expected_size.filter(|&s| s > 0)
        && meta.len() != sz
    {
        return Err(Error::Mismatch(format!(
            "cache blob {digest} size mismatch: got {}, expected {sz}",
            meta.len()
        )));
    }
    let bytes = match fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("cache blob {digest}")));
        }
        Err(e) => return Err(e.into()),
    };
    let got = Digest::of(&bytes);
    if &got != digest {
        return Err(Error::Mismatch(format!(
            "cache blob {digest} hashed to {got}"
        )));
    }
    Ok(bytes)
}

// ---- Registry Cache Import & Export (`--cache-from/to type=registry,ref=...`) ----

/// Exports build cache records and compressed layer blobs to a remote registry backend.
pub fn export_cache_to_registry(
    reference: &str,
    mode: CacheMode,
    data: &CacheBuildData,
    store: &LocalStore,
    backend: &dyn RegistryCacheBackend,
) -> Result<ExportStats, Error> {
    let (selected, needed_diff_ids) = collect_export_plan(mode, data);

    let spool_dir = store.root().join("tmp");
    create_private_dir(&spool_dir)?;
    let temp_files: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    let result = (|| -> Result<ExportStats, Error> {
        let diff_vec: Vec<Digest> = needed_diff_ids.into_iter().collect();
        let layer_entries: Mutex<Vec<(Digest, Digest, u64, PathBuf)>> =
            Mutex::new(Vec::with_capacity(diff_vec.len()));

        if !diff_vec.is_empty() {
            let next_comp = AtomicUsize::new(0);
            let failed_comp = AtomicBool::new(false);
            let comp_err: Mutex<Option<Error>> = Mutex::new(None);
            let workers = PARALLEL_LAYERS.min(diff_vec.len());

            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            if failed_comp.load(Ordering::Relaxed) {
                                return;
                            }
                            let idx = next_comp.fetch_add(1, Ordering::Relaxed);
                            let Some(diff_id) = diff_vec.get(idx) else {
                                return;
                            };
                            let res = (|| -> Result<(Digest, u64, PathBuf), Error> {
                                if let Some(lid) = store.find_layer(diff_id)?
                                    && let Some(tar_path) = store.layer_file(&lid)
                                {
                                    return ensure_compressed_layer(store, diff_id, &tar_path);
                                }
                                let tmp_blob = spool_dir.join(format!(
                                    "reg-cache-{}-{}.tar.gz",
                                    std::process::id(),
                                    crate::private::random_hex(6)
                                ));
                                temp_files
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .push(tmp_blob.clone());
                                let f = File::create(&tmp_blob)?;
                                let mut hw = HashingGzWriter::new(f);
                                store.read_layer_by_digest(diff_id, &mut hw)?;
                                let (blob_digest, size) = hw.finish()?;
                                Ok((blob_digest, size, tmp_blob))
                            })();
                            match res {
                                Ok((blob_digest, size, path)) => {
                                    layer_entries
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .push((diff_id.clone(), blob_digest, size, path));
                                }
                                Err(e) => {
                                    failed_comp.store(true, Ordering::Relaxed);
                                    comp_err
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get_or_insert(e);
                                    return;
                                }
                            }
                        }
                    });
                }
            });
            if let Some(e) = comp_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
                return Err(e);
            }
        }

        let entries = layer_entries
            .into_inner()
            .unwrap_or_else(|p| p.into_inner());
        let mut layer_metas: BTreeMap<Digest, BlobMeta> = BTreeMap::new();
        let mut unique_uploads: Vec<(Digest, u64, PathBuf)> = Vec::new();
        let mut seen_digests = BTreeSet::new();
        for (diff_id, blob_digest, size, path) in entries {
            if seen_digests.insert(blob_digest.clone()) {
                unique_uploads.push((blob_digest.clone(), size, path));
            }
            layer_metas.insert(
                diff_id.clone(),
                BlobMeta {
                    diff_id,
                    digest: blob_digest,
                    size,
                    media_type: OCI_LAYER_GZIP.to_owned(),
                    temp_path: None,
                },
            );
        }

        let exported_blobs = AtomicUsize::new(0);
        let reused_blobs = AtomicUsize::new(0);
        if !unique_uploads.is_empty() {
            let next_up = AtomicUsize::new(0);
            let failed_up = AtomicBool::new(false);
            let up_err: Mutex<Option<Error>> = Mutex::new(None);
            let workers = PARALLEL_LAYERS.min(unique_uploads.len());
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            if failed_up.load(Ordering::Relaxed) {
                                return;
                            }
                            let idx = next_up.fetch_add(1, Ordering::Relaxed);
                            let Some((digest, size, path)) = unique_uploads.get(idx) else {
                                return;
                            };
                            let res = (|| -> Result<(), Error> {
                                if backend.has_blob(reference, digest)? {
                                    reused_blobs.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    backend.push_blob_file(
                                        reference,
                                        digest,
                                        *size,
                                        OCI_LAYER_GZIP,
                                        path,
                                    )?;
                                    exported_blobs.fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(())
                            })();
                            if let Err(e) = res {
                                failed_up.store(true, Ordering::Relaxed);
                                up_err
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .get_or_insert(e);
                                return;
                            }
                        }
                    });
                }
            });
            if let Some(e) = up_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
                return Err(e);
            }
        }
        let mut exported_blobs = exported_blobs.load(Ordering::Relaxed);
        let mut reused_blobs = reused_blobs.load(Ordering::Relaxed);

        let (config_bytes, manifest_bytes, manifest_digest) =
            build_cache_manifest_payload(&selected, &layer_metas)?;
        let config_digest = Digest::of(&config_bytes);
        if !backend.has_blob(reference, &config_digest)? {
            let mut cursor = io::Cursor::new(&config_bytes);
            backend.push_blob(
                reference,
                &config_digest,
                config_bytes.len() as u64,
                CACHE_CONFIG_MEDIA_TYPE,
                &mut cursor,
            )?;
            exported_blobs += 1;
        } else {
            reused_blobs += 1;
        }
        backend.push_manifest(reference, OCI_MANIFEST, &manifest_bytes)?;

        Ok(ExportStats {
            exported_records: selected.len(),
            exported_blobs,
            reused_blobs,
            manifest_digest: Some(manifest_digest),
        })
    })();

    for p in temp_files.into_inner().unwrap_or_else(|p| p.into_inner()) {
        let _ = fs::remove_file(p);
    }
    result
}

fn fetch_registry_cache_manifests(
    reference: &str,
    backend: &dyn RegistryCacheBackend,
) -> Result<Option<Vec<Value>>, Error> {
    let Some(root_bytes) = backend.fetch_manifest(reference)? else {
        return Ok(None);
    };
    let root_val: Value = serde_json::from_slice(&root_bytes)
        .map_err(|e| Error::Refused(format!("registry cache manifest {reference}: {e}")))?;

    let mut manifests = Vec::new();
    match root_val["mediaType"].as_str() {
        Some(OCI_INDEX | DOCKER_LIST) => {
            for desc in root_val["manifests"].as_array().into_iter().flatten() {
                if is_attestation_descriptor(desc) {
                    continue;
                }
                let d = Digest::parse(desc["digest"].as_str().unwrap_or_default())?;
                let base_ref = reference.split('@').next().unwrap_or(reference);
                let sub_ref = format!("{base_ref}@{d}");
                if let Some(bytes) = backend.fetch_manifest(&sub_ref)? {
                    if Digest::of(&bytes) != d {
                        return Err(Error::Mismatch(format!(
                            "registry cache manifest {d} digest mismatch"
                        )));
                    }
                    let v: Value = serde_json::from_slice(&bytes)
                        .map_err(|e| Error::Refused(format!("cache manifest {d}: {e}")))?;
                    manifests.push(v);
                }
            }
        }
        _ => manifests.push(root_val),
    }
    Ok(Some(manifests))
}

/// Imports build cache records and layer blobs eagerly from a remote registry backend.
pub fn import_cache_from_registry(
    reference: &str,
    backend: &dyn RegistryCacheBackend,
    store: &LocalStore,
    cache: &StepCache,
) -> Result<ImportStats, Error> {
    let Some(manifests) = fetch_registry_cache_manifests(reference, backend)? else {
        return Ok(ImportStats {
            missing_source: true,
            ..ImportStats::default()
        });
    };

    let mut stats = ImportStats::default();
    for manifest in &manifests {
        import_one_manifest(
            manifest,
            &[],
            &mut |d, exp| backend.fetch_metadata_blob(reference, d, exp),
            &mut |diff_id, desc, out| {
                backend.fetch_layer_decompressed(
                    reference,
                    &desc.digest,
                    diff_id,
                    &desc.media_type,
                    desc.size,
                    out,
                )
            },
            store,
            cache,
            &mut stats,
        )?;
    }
    if stats.imported_layers > 0 {
        store.flush()?;
    }
    Ok(stats)
}

/// A remote registry cache layer deferred until [`LazyCacheStore::find_layer`] hits it.
#[derive(Clone)]
pub struct PendingRemoteLayer {
    pub reference: String,
    pub digest: Digest,
    pub media_type: String,
    pub size: u64,
    pub backend: Arc<dyn RegistryCacheBackend>,
}

impl fmt::Debug for PendingRemoteLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRemoteLayer")
            .field("reference", &self.reference)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// Pulls ONLY the cache manifest(s) and config from `reference`, recording step
/// cache entries in `cache` and queueing missing layer descriptors in `pending`
/// so [`LazyCacheStore`] downloads only matched layers lazily on cache hit.
pub fn import_cache_metadata_from_registry(
    reference: &str,
    backend: Arc<dyn RegistryCacheBackend>,
    store: &LocalStore,
    cache: &StepCache,
    pending: &mut HashMap<Digest, PendingRemoteLayer>,
) -> Result<ImportStats, Error> {
    let Some(manifests) = fetch_registry_cache_manifests(reference, &*backend)? else {
        return Ok(ImportStats {
            missing_source: true,
            ..ImportStats::default()
        });
    };

    let mut stats = ImportStats::default();
    for manifest in &manifests {
        let Some(plan) = parse_manifest_cache_plan(manifest, &[], &mut |d, exp| {
            backend.fetch_metadata_blob(reference, d, exp)
        })?
        else {
            continue;
        };

        for diff_id in &plan.needed_diff_ids {
            if store.find_layer(diff_id)?.is_some() {
                stats.skipped_existing_layers += 1;
                continue;
            }
            let Some(desc) = plan.blob_by_diff_id.get(diff_id) else {
                return Err(Error::NotFound(format!(
                    "cache manifest missing blob descriptor for layer {diff_id}"
                )));
            };
            pending
                .entry(diff_id.clone())
                .or_insert_with(|| PendingRemoteLayer {
                    reference: reference.to_owned(),
                    digest: desc.digest.clone(),
                    media_type: desc.media_type.clone(),
                    size: desc.size,
                    backend: Arc::clone(&backend),
                });
        }
        stats.imported_records += cache.record_imported(&plan.records, store)?;
    }
    Ok(stats)
}

/// [`LayerStore`] wrapper around [`LocalStore`] that lazily downloads, verifies,
/// and unpacks matched `--cache-from type=registry` layers only when a step
/// cache hit actually asks for them via [`LayerStore::find_layer`].
pub struct LazyCacheStore {
    inner: Arc<LocalStore>,
    remote: Mutex<HashMap<Digest, PendingRemoteLayer>>,
    inflight: Mutex<HashMap<Digest, Arc<Mutex<()>>>>,
}

impl fmt::Debug for LazyCacheStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self
            .remote
            .lock()
            .map_or(0, |m| m.len());
        f.debug_struct("LazyCacheStore")
            .field("inner", &self.inner)
            .field("pending_layers", &pending)
            .finish()
    }
}

impl LazyCacheStore {
    pub fn new(inner: Arc<LocalStore>, remote: HashMap<Digest, PendingRemoteLayer>) -> Self {
        LazyCacheStore {
            inner,
            remote: Mutex::new(remote),
            inflight: Mutex::new(HashMap::new()),
        }
    }
}

impl LayerStore for LazyCacheStore {
    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        if let Some(found) = self.inner.find_layer(diff_id)? {
            return Ok(Some(found));
        }
        let pending = self
            .remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(diff_id)
            .cloned();
        let Some(remote_layer) = pending else {
            return Ok(None);
        };

        let layer_lock = {
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                map.entry(diff_id.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _guard = layer_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = self.inner.find_layer(diff_id)? {
            self.remote
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(diff_id);
            return Ok(Some(found));
        }

        let imported = self.inner.import_layer(diff_id, &mut |out| {
            remote_layer.backend.fetch_layer_decompressed(
                &remote_layer.reference,
                &remote_layer.digest,
                diff_id,
                &remote_layer.media_type,
                remote_layer.size,
                out,
            )
        })?;
        let _ = self.inner.flush();
        self.remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(diff_id);
        Ok(Some(imported))
    }

    fn is_ephemeral_layer(&self, layer: &LayerId) -> bool {
        self.inner.is_ephemeral_layer(layer)
    }

    fn can_read_ephemeral_layers(&self) -> bool {
        self.inner.can_read_ephemeral_layers()
    }

    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        self.inner.diff_id(layer)
    }

    fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
        self.inner.read_layer(layer, out)
    }

    fn take_step_layer(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
    ) -> Result<NewLayer, Error> {
        self.inner.take_step_layer(folder, lower)
    }

    fn take_step_layer_mode(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
        mode: StepLayerMode,
    ) -> Result<NewLayer, Error> {
        self.inner.take_step_layer_mode(folder, lower, mode)
    }

    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error> {
        self.inner.take_copy_layer(copy)
    }

    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.inner.take_copy_layer_from(copy, previous)
    }

    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.inner.take_copy_layer_patched(copy, previous, runs)
    }

    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error> {
        self.inner.import_layer(diff_id, fill)
    }

    fn record_image(&self, image: ImageRecord) -> Result<Digest, Error> {
        self.inner.record_image(image)
    }

    fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        self.inner.layer_file(layer)
    }

    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[FolderTime]],
        work: &Path,
    ) -> Result<RootView, Error> {
        self.inner.root_view(layers, times, work)
    }
}

// ---- Shared manifest serialization & import core ----

fn select_traces(traces: &[ExportedTrace], mode: CacheMode) -> Vec<ExportedTrace> {
    let mut by_key: BTreeMap<CacheKey, ExportedTrace> = BTreeMap::new();
    for t in traces {
        match by_key.get_mut(&t.key) {
            Some(existing) => {
                if t.in_target_chain {
                    existing.in_target_chain = true;
                }
            }
            None => {
                by_key.insert(t.key, t.clone());
            }
        }
    }
    by_key
        .into_values()
        .filter(|t| mode == CacheMode::Max || t.in_target_chain)
        .collect()
}

fn build_cache_manifest_payload(
    selected: &[ExportedTrace],
    layer_metas: &BTreeMap<Digest, BlobMeta>,
) -> Result<(Vec<u8>, Vec<u8>, Digest), Error> {
    let layers_cfg: Vec<Value> = layer_metas
        .values()
        .map(|m| {
            json!({
                "diff_id": m.diff_id.as_str(),
                "digest": m.digest.as_str(),
                "size": m.size,
                "media_type": m.media_type,
            })
        })
        .collect();
    let records_cfg: Vec<Value> = selected
        .iter()
        .map(|t| {
            let blob_digest = t
                .entry
                .layer
                .as_ref()
                .and_then(|d| layer_metas.get(d))
                .map(|m| m.digest.as_str());
            json!({
                "key": t.key.to_string(),
                "layer_diff_id": t.entry.layer.as_ref().map(Digest::as_str),
                "blob_digest": blob_digest,
                "config_change": t.entry.config_change,
            })
        })
        .collect();

    let config_val = json!({
        "schema": FORGE_CACHE_SCHEMA,
        "layers": layers_cfg,
        "records": records_cfg,
    });
    let config_bytes =
        serde_json::to_vec(&config_val).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    let config_digest = Digest::of(&config_bytes);

    let layer_descs: Vec<Value> = layer_metas
        .values()
        .map(|m| {
            let _ = &m.temp_path;
            json!({
                "mediaType": m.media_type,
                "digest": m.digest.as_str(),
                "size": m.size,
                "annotations": {
                    DIFF_ID_ANNOTATION: m.diff_id.as_str(),
                }
            })
        })
        .collect();

    let manifest_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {
            "mediaType": CACHE_CONFIG_MEDIA_TYPE,
            "digest": config_digest.as_str(),
            "size": config_bytes.len(),
        },
        "layers": layer_descs,
        "annotations": {
            FORGE_CACHE_SCHEMA: "1",
        }
    });
    let manifest_bytes =
        serde_json::to_vec(&manifest_val).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    let manifest_digest = Digest::of(&manifest_bytes);
    Ok((config_bytes, manifest_bytes, manifest_digest))
}

#[derive(Debug, Clone)]
struct BlobDescriptor {
    digest: Digest,
    media_type: String,
    size: u64,
}

struct ParsedCacheManifestPlan {
    blob_by_diff_id: HashMap<Digest, BlobDescriptor>,
    records: Vec<(CacheKey, CacheEntry, Option<u64>)>,
    needed_diff_ids: BTreeSet<Digest>,
}

type SmallBlobReader<'a> = &'a mut dyn FnMut(&Digest, Option<u64>) -> Result<Vec<u8>, Error>;
type LayerStreamFn<'a> =
    &'a mut dyn FnMut(&Digest, &BlobDescriptor, &mut dyn Write) -> Result<(), Error>;

fn parse_manifest_cache_plan(
    manifest: &Value,
    target_platforms: &[Platform],
    read_small_blob: SmallBlobReader<'_>,
) -> Result<Option<ParsedCacheManifestPlan>, Error> {
    let cfg_digest = Digest::parse(manifest["config"]["digest"].as_str().unwrap_or_default())?;
    let cfg_size = manifest["config"]["size"].as_u64();
    let cfg_bytes = read_small_blob(&cfg_digest, cfg_size)?;
    let cfg_val: Value = serde_json::from_slice(&cfg_bytes)
        .map_err(|e| Error::Refused(format!("cache config {cfg_digest}: {e}")))?;

    let mut manifest_sizes: HashMap<Digest, (u64, String)> = HashMap::new();
    for l in manifest["layers"].as_array().into_iter().flatten() {
        if let Ok(d) = Digest::parse(l["digest"].as_str().unwrap_or_default()) {
            manifest_sizes.insert(
                d,
                (
                    l["size"].as_u64().unwrap_or(0),
                    l["mediaType"].as_str().unwrap_or(OCI_LAYER_GZIP).to_owned(),
                ),
            );
        }
    }

    let mut blob_by_diff_id: HashMap<Digest, BlobDescriptor> = HashMap::new();
    let records_arr: Vec<Value>;

    if manifest["config"]["mediaType"].as_str() == Some(CACHE_CONFIG_MEDIA_TYPE)
        || cfg_val["schema"].as_str() == Some(FORGE_CACHE_SCHEMA)
    {
        for l in cfg_val["layers"].as_array().into_iter().flatten() {
            if let (Ok(diff_id), Ok(digest)) = (
                Digest::parse(l["diff_id"].as_str().unwrap_or_default()),
                Digest::parse(l["digest"].as_str().unwrap_or_default()),
            ) {
                let media_type = l["media_type"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_GZIP)
                    .to_owned();
                let size = l["size"]
                    .as_u64()
                    .or_else(|| manifest_sizes.get(&digest).map(|(s, _)| *s))
                    .unwrap_or(0);
                blob_by_diff_id.insert(
                    diff_id,
                    BlobDescriptor {
                        digest,
                        media_type,
                        size,
                    },
                );
            }
        }
        // Fallback: check manifest layer annotations if `layers` array was absent in config.
        for l in manifest["layers"].as_array().into_iter().flatten() {
            if let Some(diff_str) = l["annotations"][DIFF_ID_ANNOTATION].as_str()
                && let (Ok(diff_id), Ok(digest)) = (
                    Digest::parse(diff_str),
                    Digest::parse(l["digest"].as_str().unwrap_or_default()),
                )
            {
                let media_type = l["mediaType"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_GZIP)
                    .to_owned();
                let size = l["size"].as_u64().unwrap_or(0);
                blob_by_diff_id.entry(diff_id).or_insert(BlobDescriptor {
                    digest,
                    media_type,
                    size,
                });
            }
        }
        records_arr = cfg_val["records"].as_array().cloned().unwrap_or_default();
    } else if let Some(inline_str) = manifest["annotations"][INLINE_CACHE_ANNOTATION].as_str() {
        if !target_platforms.is_empty()
            && let (Some(os), Some(arch)) = (
                cfg_val["os"].as_str().filter(|s| !s.is_empty()),
                cfg_val["architecture"].as_str().filter(|s| !s.is_empty()),
            )
            && !platform_matches_any(
                os,
                arch,
                cfg_val["variant"].as_str().unwrap_or_default(),
                target_platforms,
            )
        {
            return Ok(None);
        }
        let inline_val: Value = serde_json::from_str(inline_str)
            .map_err(|e| Error::Refused(format!("inline cache annotation: {e}")))?;
        let diff_ids = cfg_val["rootfs"]["diff_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().and_then(|s| Digest::parse(s).ok()));
        let layers = manifest["layers"].as_array().into_iter().flatten();
        for (diff_id, desc) in diff_ids.zip(layers) {
            if let Ok(digest) = Digest::parse(desc["digest"].as_str().unwrap_or_default()) {
                let media_type = desc["mediaType"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_TAR)
                    .to_owned();
                let size = desc["size"].as_u64().unwrap_or(0);
                blob_by_diff_id.insert(
                    diff_id,
                    BlobDescriptor {
                        digest,
                        media_type,
                        size,
                    },
                );
            }
        }
        records_arr = inline_val["records"].as_array().cloned().unwrap_or_default();
    } else {
        // Not a Forge cache manifest (no cache config or inline cache annotation).
        return Ok(None);
    }

    let mut parsed_records: Vec<(CacheKey, CacheEntry, Option<u64>)> = Vec::new();
    let mut needed_diff_ids: BTreeSet<Digest> = blob_by_diff_id.keys().cloned().collect();

    for r in &records_arr {
        let Some(key) = r["key"].as_str().and_then(CacheKey::from_hex) else {
            continue;
        };
        let layer = match r["layer_diff_id"].as_str() {
            Some(s) if !s.is_empty() => {
                let d = Digest::parse(s)?;
                if let Some(bd_str) = r["blob_digest"].as_str()
                    && let Ok(bd) = Digest::parse(bd_str)
                {
                    let (sz, mt) = manifest_sizes
                        .get(&bd)
                        .cloned()
                        .unwrap_or_else(|| (0, OCI_LAYER_GZIP.to_owned()));
                    blob_by_diff_id.entry(d.clone()).or_insert(BlobDescriptor {
                        digest: bd,
                        media_type: mt,
                        size: sz,
                    });
                }
                needed_diff_ids.insert(d.clone());
                Some(d)
            }
            _ => None,
        };
        let config_change = r["config_change"].as_str().unwrap_or_default().to_owned();
        let last_used = r["last_used"].as_u64();
        parsed_records.push((key, CacheEntry { layer, config_change }, last_used));
    }

    Ok(Some(ParsedCacheManifestPlan {
        blob_by_diff_id,
        records: parsed_records,
        needed_diff_ids,
    }))
}

fn import_one_manifest(
    manifest: &Value,
    target_platforms: &[Platform],
    read_small_blob: SmallBlobReader<'_>,
    stream_layer: LayerStreamFn<'_>,
    store: &LocalStore,
    cache: &StepCache,
    stats: &mut ImportStats,
) -> Result<(), Error> {
    let Some(plan) = parse_manifest_cache_plan(manifest, target_platforms, read_small_blob)? else {
        return Ok(());
    };

    for diff_id in &plan.needed_diff_ids {
        if store.find_layer(diff_id)?.is_some() {
            stats.skipped_existing_layers += 1;
            continue;
        }
        let Some(desc) = plan.blob_by_diff_id.get(diff_id) else {
            return Err(Error::NotFound(format!(
                "cache manifest missing blob descriptor for layer {diff_id}"
            )));
        };
        store.import_layer(diff_id, &mut |out| stream_layer(diff_id, desc, out))?;
        stats.imported_layers += 1;
    }

    stats.imported_records += cache.record_imported(&plan.records, store)?;
    Ok(())
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct HashingGzWriter {
    encoder: GzEncoder<HashingWriter<File>>,
}

impl HashingGzWriter {
    fn new(file: File) -> Self {
        let hw = HashingWriter {
            inner: file,
            hasher: Sha256::new(),
            bytes: 0,
        };
        HashingGzWriter {
            encoder: GzEncoder::new(hw, Compression::fast()),
        }
    }

    fn finish(self) -> Result<(Digest, u64), Error> {
        let mut hw = self.encoder.finish()?;
        hw.flush()?;
        let digest = Digest::from_hash(&hw.hasher.finalize());
        Ok((digest, hw.bytes))
    }
}

impl Write for HashingGzWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.encoder.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.encoder.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cache_from_specs() {
        assert_eq!(
            parse_cache_from("type=local,src=/tmp/cache").unwrap(),
            CacheImportSpec::Local {
                src: PathBuf::from("/tmp/cache"),
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_from("type=registry,ref=ghcr.io/org/app:cache,ignore-error=true").unwrap(),
            CacheImportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                ignore_error: true,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_from("ghcr.io/org/app:cache").unwrap(),
            CacheImportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert!(parse_cache_from("type=local").is_err());
        assert!(parse_cache_from("type=inline").is_err());
        assert!(parse_cache_from("type=registry").is_err());
        assert!(parse_cache_from("type=bogus").is_err());
    }

    #[test]
    fn parse_cache_to_specs() {
        assert_eq!(
            parse_cache_to("type=local,dest=/tmp/out,mode=max").unwrap(),
            CacheExportSpec::Local {
                dest: PathBuf::from("/tmp/out"),
                mode: CacheMode::Max,
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("type=inline").unwrap(),
            CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("inline").unwrap(),
            CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("type=registry,ref=ghcr.io/org/app:cache,mode=min").unwrap(),
            CacheExportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                mode: CacheMode::Min,
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert!(parse_cache_to("type=local").is_err());
        assert!(parse_cache_to("type=local,dest=/tmp/x,mode=full").is_err());
        assert!(parse_cache_to("type=inline,mode=max").is_err());
    }

    struct StubBackend {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        manifests: Mutex<HashMap<String, Vec<u8>>>,
    }
    impl StubBackend {
        fn new() -> Self {
            Self {
                blobs: Mutex::new(HashMap::new()),
                manifests: Mutex::new(HashMap::new()),
            }
        }
    }
    impl RegistryCacheBackend for StubBackend {
        fn fetch_manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, Error> {
            Ok(self.manifests.lock().unwrap().get(reference).cloned())
        }
        fn fetch_blob(
            &self,
            _reference: &str,
            digest: &Digest,
            out: &mut dyn Write,
        ) -> Result<(), Error> {
            let b = self
                .blobs
                .lock()
                .unwrap()
                .get(digest.as_str())
                .cloned()
                .ok_or_else(|| Error::NotFound(digest.to_string()))?;
            out.write_all(&b)?;
            Ok(())
        }
        fn has_blob(&self, _reference: &str, digest: &Digest) -> Result<bool, Error> {
            Ok(self.blobs.lock().unwrap().contains_key(digest.as_str()))
        }
        fn push_blob(
            &self,
            _reference: &str,
            digest: &Digest,
            _size: u64,
            _media_type: &str,
            data: &mut dyn Read,
        ) -> Result<(), Error> {
            let mut v = Vec::new();
            data.read_to_end(&mut v)?;
            self.blobs.lock().unwrap().insert(digest.to_string(), v);
            Ok(())
        }
        fn push_manifest(
            &self,
            reference: &str,
            _media_type: &str,
            manifest_bytes: &[u8],
        ) -> Result<(), Error> {
            self.manifests
                .lock()
                .unwrap()
                .insert(reference.to_owned(), manifest_bytes.to_vec());
            Ok(())
        }
    }

    struct CeTempDir(PathBuf);
    impl CeTempDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "kf-ce-test-{name}-{}-{}",
                std::process::id(),
                crate::private::random_hex(4)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for CeTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn simple_tar_bytes(path: &str, payload: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(payload.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, payload).unwrap();
        b.into_inner().unwrap()
    }

    #[test]
    fn metadata_blob_enforces_16mib_limit_and_lazy_store_rejects_corrupt_layer() {
        let backend = Arc::new(StubBackend::new());
        let huge = vec![b'x'; (MAX_CACHE_METADATA_BYTES as usize) + 16];
        let huge_dig = Digest::of(&huge);
        backend
            .blobs
            .lock()
            .unwrap()
            .insert(huge_dig.to_string(), huge);

        // Even when manifest claims `expected_size = None`, BoundedHashingVecWriter stops at 16 MiB (C4).
        assert!(
            backend
                .fetch_metadata_blob("reg.test/o/a:c", &huge_dig, None)
                .is_err()
        );
        // With declared oversized config, fails immediately as Refused (C4).
        let err = backend
            .fetch_metadata_blob("reg.test/o/a:c", &huge_dig, Some(MAX_CACHE_METADATA_BYTES + 1))
            .unwrap_err();
        assert!(matches!(err, Error::Refused(_)), "got {err:?}");

        // Corrupted gzip layer with trailing garbage must fail strict decompression in LazyCacheStore (C4).
        let dir = CeTempDir::new("lazy-corrupt");
        let store = Arc::new(LocalStore::open(&dir.0.join("store")).unwrap());
        let tar_data = simple_tar_bytes("f.txt", b"hello");
        let diff_id = Digest::of(&tar_data);
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&tar_data).unwrap();
        let mut bad_gz = enc.finish().unwrap();
        bad_gz.extend_from_slice(b"TRAILING_CORRUPT_BYTES");
        let bad_digest = Digest::of(&bad_gz);
        backend
            .blobs
            .lock()
            .unwrap()
            .insert(bad_digest.to_string(), bad_gz.clone());

        let mut pending = HashMap::new();
        pending.insert(
            diff_id.clone(),
            PendingRemoteLayer {
                reference: "reg.test/o/a:c".into(),
                digest: bad_digest,
                media_type: OCI_LAYER_GZIP.into(),
                size: bad_gz.len() as u64,
                backend,
            },
        );
        let lazy = LazyCacheStore::new(store, pending);
        let res = lazy.find_layer(&diff_id);
        assert!(res.is_err(), "expected corrupt trailing bytes to fail: {res:?}");
    }

    #[test]
    fn local_cache_export_preserves_other_tags_and_import_filters_foreign_arch() {
        let dir = CeTempDir::new("m6-local");
        let store = LocalStore::open(&dir.0.join("store")).unwrap();

        let tar_keep = simple_tar_bytes("other-tag.txt", b"keep-me");
        let keep_diff = Digest::of(&tar_keep);
        let lid_keep = store
            .import_layer(&keep_diff, &mut |w| {
                w.write_all(&tar_keep)?;
                Ok(())
            })
            .unwrap();
        let mut build_tar = simple_tar_bytes("amd64.txt", b"built");
        let build_diff = Digest::of(&build_tar);
        store
            .import_layer(&build_diff, &mut |w| {
                w.write_all(&build_tar)?;
                Ok(())
            })
            .unwrap();
        let _ = (&lid_keep, &mut build_tar);

        // Pre-populate an existing foreign-arch manifest + tag in `cache_dest` (M6).
        let cache_dest = dir.0.join("oci-cache");
        let blobs = cache_dest.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let foreign_layer_gz = {
            let mut e = GzEncoder::new(Vec::new(), Compression::fast());
            e.write_all(&simple_tar_bytes("s390x.txt", b"foreign-arch-blob"))
                .unwrap();
            e.finish().unwrap()
        };
        let foreign_blob_dig = Digest::of(&foreign_layer_gz);
        let foreign_diff = Digest::of(&simple_tar_bytes("s390x.txt", b"foreign-arch-blob"));
        fs::write(blobs.join(foreign_blob_dig.hex()), &foreign_layer_gz).unwrap();

        let foreign_key = CacheKey::from_hex(&"11".repeat(32)).unwrap();
        let foreign_cfg = serde_json::to_vec(&json!({
            "schema": FORGE_CACHE_SCHEMA,
            "layers": [{
                "diff_id": foreign_diff.as_str(),
                "digest": foreign_blob_dig.as_str(),
                "size": foreign_layer_gz.len(),
                "media_type": OCI_LAYER_GZIP,
            }],
            "records": [{
                "key": foreign_key.to_string(),
                "layer_diff_id": foreign_diff.as_str(),
                "blob_digest": foreign_blob_dig.as_str(),
                "config_change": "",
            }],
        }))
        .unwrap();
        let foreign_cfg_dig = Digest::of(&foreign_cfg);
        fs::write(blobs.join(foreign_cfg_dig.hex()), &foreign_cfg).unwrap();

        let foreign_manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": CACHE_CONFIG_MEDIA_TYPE,
                "digest": foreign_cfg_dig.as_str(),
                "size": foreign_cfg.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP,
                "digest": foreign_blob_dig.as_str(),
                "size": foreign_layer_gz.len(),
            }],
        }))
        .unwrap();
        let foreign_m_dig = Digest::of(&foreign_manifest);
        fs::write(blobs.join(foreign_m_dig.hex()), &foreign_manifest).unwrap();

        let pre_index = json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [{
                "mediaType": OCI_MANIFEST,
                "digest": foreign_m_dig.as_str(),
                "size": foreign_manifest.len(),
                "platform": { "os": "linux", "architecture": "s390x" },
                "annotations": { "org.opencontainers.image.ref.name": "cache:s390x" }
            }]
        });
        fs::write(
            cache_dest.join("index.json"),
            serde_json::to_vec(&pre_index).unwrap(),
        )
        .unwrap();

        // Exporting a new cache to `cache_dest` must NOT erase `cache:s390x` manifest OR its blobs!
        let host_key = CacheKey::from_hex(&"22".repeat(32)).unwrap();
        let data = CacheBuildData {
            traces: vec![ExportedTrace {
                key: host_key,
                entry: CacheEntry {
                    layer: Some(build_diff.clone()),
                    config_change: String::new(),
                },
                in_target_chain: true,
            }],
            target_layers: vec![build_diff],
            all_layers: Vec::new(),
        };
        export_cache_to_local(&cache_dest, CacheMode::Min, &data, &store).unwrap();

        let post_idx: Value =
            serde_json::from_slice(&fs::read(cache_dest.join("index.json")).unwrap()).unwrap();
        assert_eq!(post_idx["manifests"].as_array().unwrap().len(), 2);
        assert!(
            blobs.join(foreign_blob_dig.hex()).is_file(),
            "existing s390x blob must NOT be garbage-collected by export_cache_to_local"
        );
        assert!(blobs.join(foreign_cfg_dig.hex()).is_file());
        assert!(blobs.join(foreign_m_dig.hex()).is_file());

        // Importing into a clean store for linux/amd64 must NOT decompress the s390x layer (M6).
        let imp_store = LocalStore::open(&dir.0.join("imp-store")).unwrap();
        let imp_steps = StepCache::open(&dir.0.join("imp-steps")).unwrap();
        let stats = import_cache_from_local_for_platforms(
            &cache_dest,
            &imp_store,
            &imp_steps,
            &[Platform {
                os: "linux".into(),
                architecture: "amd64".into(),
                variant: String::new(),
            }],
        )
        .unwrap();
        assert!(stats.imported_layers >= 1);
        assert!(
            imp_store.find_layer(&foreign_diff).unwrap().is_none(),
            "foreign s390x layer must NOT be eagerly decompressed"
        );
    }

    #[test]
    fn collect_kept_blobs_from_index_handles_cycles_and_max_depth() {
        let dir = CeTempDir::new("l-p2-1-cycle");
        let blobs = dir.0.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let self_hex = "a".repeat(64);
        let cyclic_idx = json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [{
                "mediaType": OCI_INDEX,
                "digest": format!("sha256:{self_hex}"),
                "size": 100
            }]
        });
        fs::write(blobs.join(&self_hex), serde_json::to_vec(&cyclic_idx).unwrap()).unwrap();

        let mut keep = BTreeSet::new();
        let mut visited = BTreeSet::new();
        collect_kept_blobs_from_index(&dir.0, &cyclic_idx, &mut keep, &mut visited, 0);
        assert!(keep.contains(&self_hex));
        assert!(visited.contains(&self_hex));
    }
}
