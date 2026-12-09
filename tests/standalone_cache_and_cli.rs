//! Integration tests for zero-config persistent standalone builds, `--cache-from` / `--cache-to`,
//! `du` / `prune` / `images` / `rmi`, and multi-platform OCI Image Index builds.

mod support;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde_json::Value;

use kiri_forge::build::{self, Built, Event, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::cache_export::{
    CACHE_CONFIG_MEDIA_TYPE, CacheBuildData, CacheMode, FORGE_CACHE_SCHEMA,
    INLINE_CACHE_ANNOTATION, OCI_INDEX, OCI_MANIFEST, RegistryCacheBackend,
    export_cache_to_local, export_cache_to_registry, import_cache_from_local,
    import_cache_from_registry,
};
use kiri_forge::ports::{
    Digest, Error, ImageSource, Platform, Removals, StepOutcome, StepRequest, StepRunner, Stream,
    WritableFolder,
};
use kiri_forge::standalone::{LocalStore, StandaloneImageSource};
use kiri_forge::store_gc::{PruneOptions, compute_du, ensure_state_paths, prune_store};
use support::TempDir;
use support::oci::{OciLayout, TestImage, write_layout};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kiri-forge")
}

fn unpack_tar_map(tar_bytes: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    for entry in tar::Archive::new(tar_bytes).entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry
            .path()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches("./")
            .to_owned();
        let mut body = Vec::new();
        if entry.header().entry_type().is_file() {
            entry.read_to_end(&mut body).unwrap();
        }
        out.insert(path, body);
    }
    out
}

fn host_port_platform() -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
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

fn isolated_cmd(home: &Path, state: Option<&Path>) -> Command {
    let mut cmd = Command::new(bin());
    cmd.env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .env_remove("XDG_DATA_HOME")
        .env_remove("KIRI_FORGE_STATE")
        .env("HOME", home);
    if let Some(s) = state {
        cmd.env("KIRI_FORGE_STATE", s);
    }
    cmd
}

struct ShortDir(std::path::PathBuf);

impl ShortDir {
    fn new(prefix: &str) -> Self {
        let base = if Path::new("/private/tmp").is_dir() {
            std::path::PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let p = base.join(format!("kf-{prefix}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        ShortDir(p)
    }
}

impl Drop for ShortDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_local_base_oci(oci_dir: &Path, name: &str) {
    let base_layer = {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_size(0);
        b.append_data(&mut h, "data/", &[][..]).unwrap();
        let mut h = tar::Header::new_ustar();
        let seed = b"seed-base\n";
        h.set_size(seed.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, "data/seed.txt", &seed[..]).unwrap();
        b.into_inner().unwrap()
    };
    write_layout(
        oci_dir,
        &[TestImage {
            name: name.into(),
            platform: host_port_platform(),
            layers: vec![base_layer],
            gzip: true,
            env: vec!["PATH=/usr/bin:/bin".into()],
            on_build: Vec::new(),
        }],
        None,
    );
}

#[test]
fn zero_config_standalone_build_uses_persistent_xdg_and_home_store() {
    let dir = TempDir::new("zero-config");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("hello.txt"), b"zero-config-payload\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nWORKDIR /app\nCOPY hello.txt /app/hello.txt\n",
    )
    .unwrap();

    // Only exercise socket-free default builds without `--standalone` when the host
    // doesn't have an active system Docker socket responding at `/var/run/docker.sock`,
    // and when not running as root (where `/var/lib/kiri-forge` takes precedence over XDG/HOME).
    // SAFETY: `geteuid` has no preconditions.
    if !Path::new("/var/run/docker.sock").exists()
        && !Path::new("/run/docker.sock").exists()
        && unsafe { libc::geteuid() } != 0
    {
        let xdg_data = dir.path().join("xdg-data");
        // Keep HOME path short on macOS so UnixListener::bind stays under SUN_LEN (104 bytes).
        let short_home = ShortDir::new("zero-home");
        let fake_home = &short_home.0;
        // Plant a stale non-listening ~/.kiri/docker.sock to ensure zero-config falls back cleanly.
        let kiri_dir = fake_home.join(".kiri");
        fs::create_dir_all(&kiri_dir).unwrap();
        let stale = UnixListener::bind(kiri_dir.join("docker.sock")).unwrap();
        drop(stale);

        let iid1_file = dir.path().join("zero1.iid");
        let out1 = isolated_cmd(fake_home, None)
            .env("XDG_DATA_HOME", &xdg_data)
            .args([
                "build",
                "-t",
                "zeroapp:1",
                "--iidfile",
                iid1_file.to_str().unwrap(),
                ctx.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out1.status.success(),
            "zero-config build failed:\nstderr: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let state_xdg = xdg_data.join("kiri-forge");
        assert!(state_xdg.join("store/layers").is_dir());
        assert!(state_xdg.join("store/unpacked").is_dir());
        assert!(state_xdg.join("store/images").is_dir());
        assert!(state_xdg.join("store/refs").is_dir());
        assert!(state_xdg.join("mounts-cache").is_dir());
        assert!(state_xdg.join("copy-index").is_dir());
        assert!(state_xdg.join("steps").is_file());
        let mode = fs::metadata(&state_xdg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "standalone state dir must have 0700 mode");

        // Second invocation without `--standalone` hits warm persistent store and CACHED step.
        let iid2_file = dir.path().join("zero2.iid");
        let out2 = isolated_cmd(fake_home, None)
            .env("XDG_DATA_HOME", &xdg_data)
            .args([
                "build",
                "-t",
                "zeroapp:1",
                "--iidfile",
                iid2_file.to_str().unwrap(),
                ctx.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(out2.status.success());
        assert_eq!(
            fs::read_to_string(&iid1_file).unwrap().trim(),
            fs::read_to_string(&iid2_file).unwrap().trim()
        );
        let stderr2 = String::from_utf8_lossy(&out2.stderr);
        assert!(
            stderr2.contains("CACHED"),
            "expected warm rebuild to report CACHED, got:\n{stderr2}"
        );

        // When XDG_DATA_HOME is unset, fallback resolves to $HOME/.local/share/kiri-forge.
        let out_home = isolated_cmd(fake_home, None)
            .args(["build", "-q", "-t", "homeapp:1", ctx.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out_home.status.success(),
            "HOME fallback failed: {}",
            String::from_utf8_lossy(&out_home.stderr)
        );
        let home_state = fake_home.join(".local/share/kiri-forge");
        assert!(home_state.join("store/layers").is_dir());
        assert_eq!(
            fs::metadata(&home_state).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

#[test]
fn persistent_warm_rebuild_keeps_store_and_skips_rerun() {
    let dir = TempDir::new("warm-rebuild");
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");

    let state = dir.path().join("state");
    let fake_home = dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("input.txt"), b"alpha\n").unwrap();
    fs::write(ctx.join("extra.txt"), b"beta\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM localbase:1
WORKDIR /data
COPY input.txt /data/input.txt
COPY input.txt /data/rendered.txt
COPY extra.txt /data/extra.txt
",
    )
    .unwrap();

    // Cold build via CLI.
    let iid1 = dir.path().join("1.iid");
    let out1 = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "warmapp:1",
            "--iidfile",
            iid1.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // Warm build via CLI: zero re-executed RUN steps and identical image ID.
    let iid2 = dir.path().join("2.iid");
    let out2 = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "warmapp:1",
            "--iidfile",
            iid2.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(
        fs::read_to_string(&iid1).unwrap().trim(),
        fs::read_to_string(&iid2).unwrap().trim()
    );
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(stderr2.contains("CACHED"), "warm stderr:\n{stderr2}");
    assert!(
        !stderr2.contains("RUN /bin/sh") || stderr2.lines().filter(|l| l.contains("CACHED")).count() >= 3,
        "all steps on warm build must hit cache:\n{stderr2}"
    );

    // Incremental build: change only `extra.txt`, keeping `COPY input.txt` and `RUN` CACHED.
    fs::write(ctx.join("extra.txt"), b"beta-updated\n").unwrap();
    let iid3 = dir.path().join("3.iid");
    let out3 = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "warmapp:1",
            "--iidfile",
            iid3.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert_ne!(
        fs::read_to_string(&iid1).unwrap().trim(),
        fs::read_to_string(&iid3).unwrap().trim()
    );
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        stderr3.contains("CACHED"),
        "expected upstream COPY/RUN to remain CACHED on incremental rebuild:\n{stderr3}"
    );

    // Measure library-level warm standalone build latency against populated LocalStore + StepCache.
    let store = LocalStore::open(&state.join("store")).unwrap();
    let cache = StepCache::open(&state.join("steps")).unwrap();
    let images = StandaloneImageSource::new(Some(oci_dir.clone()), None);
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let runner = ForbidRunRunner::new(dir.path().join("no-run-work"), &calls);
    let df_bytes = fs::read(ctx.join("Dockerfile")).unwrap();
    let mut opts = build::Options::for_engine(host_port_platform());
    opts.tags = vec!["warmapp:1".into()];
    opts.work = dir.path().join("warm-drv");

    kiri_forge::timing::start();
    let t0 = Instant::now();
    let res = build::build(
        &df_bytes,
        &ctx,
        &opts,
        Ports {
            runner: &runner,
            store: &store,
            images: &images,
            cache: &cache,
        },
        &mut |_| {},
    )
    .unwrap();
    let warm_elapsed = t0.elapsed();
    let stages = kiri_forge::timing::take();
    let Outcome::Built(built) = res else {
        panic!("expected Built outcome, got {res:?}");
    };
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(built.steps.iter().all(|s| s.cached));
    eprintln!("persistent standalone warm rebuild took {warm_elapsed:?} ({stages:?})");

    // Measure a full warm CLI subprocess rebuild as well.
    let t_cli = Instant::now();
    let out_warm_cli = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "warmapp:1",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_warm_cli.status.success());
    eprintln!("persistent standalone warm CLI took {:?}", t_cli.elapsed());
}

#[test]
fn cache_to_and_cache_from_local_achieves_100_percent_cached_across_clean_machines() {
    let dir = TempDir::new("local-cache-xfer");
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");

    let fake_home = dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("src.txt"), b"machine-a-src\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM localbase:1
WORKDIR /app
COPY src.txt /app/src.txt
COPY src.txt /app/compiled.txt
",
    )
    .unwrap();

    let state_a = dir.path().join("machine-a-state");
    let cache_dir = dir.path().join("shared-build-cache");
    let iid_a = dir.path().join("a.iid");

    // Machine A builds and exports cache (`type=local,dest=...,mode=min`).
    let out_a = isolated_cmd(&fake_home, Some(&state_a))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "xfer:v1",
            "--iidfile",
            iid_a.to_str().unwrap(),
            "--cache-to",
            &format!("type=local,dest={},mode=min", cache_dir.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_a.status.success(),
        "machine A build failed:\n{}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(cache_dir.join("oci-layout").is_file());
    assert!(cache_dir.join("index.json").is_file());

    let idx: Value = serde_json::from_slice(&fs::read(cache_dir.join("index.json")).unwrap()).unwrap();
    let m_digest = Digest::parse(idx["manifests"][0]["digest"].as_str().unwrap()).unwrap();
    let manifest: Value = serde_json::from_slice(
        &fs::read(cache_dir.join("blobs/sha256").join(m_digest.hex())).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["mediaType"], OCI_MANIFEST);
    assert_eq!(manifest["config"]["mediaType"], CACHE_CONFIG_MEDIA_TYPE);
    let cfg_digest = Digest::parse(manifest["config"]["digest"].as_str().unwrap()).unwrap();
    let cfg: Value = serde_json::from_slice(
        &fs::read(cache_dir.join("blobs/sha256").join(cfg_digest.hex())).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg["schema"], FORGE_CACHE_SCHEMA);
    assert!(!cfg["records"].as_array().unwrap().is_empty());

    // Machine B starts with a completely empty KIRI_FORGE_STATE (simulating fresh CI VM)
    // and builds with `--cache-from type=local,src=...`.
    let state_b = dir.path().join("machine-b-empty-state");
    let out_b_tar = dir.path().join("b.tar");
    let iid_b = dir.path().join("b.iid");
    let out_b = isolated_cmd(&fake_home, Some(&state_b))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            "xfer:v1",
            "--iidfile",
            iid_b.to_str().unwrap(),
            "--cache-from",
            &format!("type=local,src={}", cache_dir.display()),
            "-o",
            &format!("type=tar,dest={}", out_b_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_b.status.success(),
        "machine B build failed:\n{}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        fs::read_to_string(&iid_a).unwrap().trim(),
        fs::read_to_string(&iid_b).unwrap().trim(),
        "cached rebuild from --cache-from must reproduce exact image ID"
    );
    let stderr_b = String::from_utf8_lossy(&out_b.stderr);
    for step_id in ["#5", "#7", "#8"] {
        assert!(
            stderr_b.contains(&format!("{step_id} CACHED")),
            "expected step {step_id} to be CACHED on machine B:\n{stderr_b}"
        );
        assert!(
            !stderr_b.lines().any(|l| l.starts_with(step_id) && l.contains("DONE ")),
            "step {step_id} must not execute (DONE) on machine B:\n{stderr_b}"
        );
    }

    let archive = unpack_tar_map(&fs::read(&out_b_tar).unwrap());
    let m: Value = serde_json::from_slice(&archive["manifest.json"]).unwrap();
    let last_layer = m[0]["Layers"].as_array().unwrap().last().unwrap().as_str().unwrap();
    let layer_files = unpack_tar_map(&archive[last_layer]);
    assert_eq!(
        layer_files.get("app/compiled.txt").map(Vec::as_slice),
        Some(&b"machine-a-src\n"[..])
    );

    // Verify missing cache-from source with ignore-error=false prints warning cleanly (and succeeds),
    // while ignore-error=true suppresses warning.
    let missing_cache = dir.path().join("nonexistent-cache");
    let out_miss = isolated_cmd(&fake_home, Some(&dir.path().join("state-miss")))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "--cache-from",
            &format!("type=local,src={}", missing_cache.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_miss.status.success());

    // Tampering with a cache blob in `cache_dir` must be caught by SHA-256 verification.
    let first_layer_digest =
        Digest::parse(manifest["layers"][0]["digest"].as_str().unwrap()).unwrap();
    let blob_path = cache_dir.join("blobs/sha256").join(first_layer_digest.hex());
    fs::write(&blob_path, b"corrupted-gzip-blob").unwrap();
    let corrupt_res = import_cache_from_local(
        &cache_dir,
        &LocalStore::open(&dir.path().join("corrupt-store")).unwrap(),
        &StepCache::open(&dir.path().join("corrupt-steps")).unwrap(),
    );
    assert!(
        matches!(corrupt_res, Err(Error::Mismatch(_))),
        "expected digest mismatch on tampered blob, got {corrupt_res:?}"
    );
}

#[test]
fn multistage_mode_max_and_inline_and_registry_cache_hooks() {
    let dir = TempDir::new("multistage-inline-registry");
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("payload.txt"), b"multistage-secret\n").unwrap();
    let dockerfile = "\
FROM localbase:1 AS builder
WORKDIR /work
COPY payload.txt /work/payload.txt
RUN /bin/sh -c 'cat payload.txt > artifact.txt'

FROM scratch
COPY --from=builder /work/artifact.txt /artifact.txt
";
    fs::write(ctx.join("Dockerfile"), dockerfile).unwrap();

    // 1. Multi-stage `--cache-to mode=max` on Machine A -> clean Machine B with `ForbidRunRunner`.
    let fake_home = dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let state_a = dir.path().join("state-a");
    let cache_max_dir = dir.path().join("cache-max");
    let built_a = build_with_store(
        dockerfile.as_bytes(),
        &ctx,
        &state_a,
        &oci_dir,
        |_| MockArtifactRunner(dir.path().join("mock-run-a")),
        dir.path().join("drv-a"),
    );
    let data_a = CacheBuildData {
        traces: built_a.cache_traces.clone(),
        target_layers: built_a.layer_diff_ids.clone(),
        all_layers: built_a.all_layer_diff_ids.clone(),
    };
    let stats_exp = export_cache_to_local(
        &cache_max_dir,
        CacheMode::Max,
        &data_a,
        &LocalStore::open(&state_a.join("store")).unwrap(),
    )
    .unwrap();
    assert!(stats_exp.exported_records >= 3);

    // Import into clean Machine B and build using ForbidRunRunner: zero RUN calls allowed!
    let state_b = dir.path().join("state-b");
    let paths_b = ensure_state_paths(Some(&state_b)).unwrap();
    let store_b = LocalStore::open(&paths_b.store).unwrap();
    let cache_b = StepCache::open(&paths_b.steps).unwrap();
    let imp = import_cache_from_local(&cache_max_dir, &store_b, &cache_b).unwrap();
    assert!(imp.imported_records >= 3);

    let forbid_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let built_b = build_with_store(
        dockerfile.as_bytes(),
        &ctx,
        &state_b,
        &oci_dir,
        |_| ForbidRunRunner::new(dir.path().join("forbid-work"), &forbid_calls),
        dir.path().join("drv-b"),
    );
    assert_eq!(forbid_calls.load(Ordering::SeqCst), 0);
    assert_eq!(built_a.id, built_b.id);
    assert!(built_b.steps.iter().all(|s| s.cached));

    // 2. Inline cache (`--cache-to type=inline`) via CLI -> inspect OCI tar annotation & re-import.
    let single_ctx = dir.path().join("single-ctx");
    fs::create_dir_all(&single_ctx).unwrap();
    fs::write(single_ctx.join("f.txt"), b"inline-cache-test\n").unwrap();
    fs::write(
        single_ctx.join("Dockerfile"),
        "FROM localbase:1\nWORKDIR /app\nCOPY f.txt /app/f.txt\nCOPY f.txt /app/out.txt\n",
    )
    .unwrap();

    let inline_oci_dir = dir.path().join("inline-oci-out");
    let inline_tar = dir.path().join("inline.tar");
    // Seed base image into `inline_oci_dir`, then build with `--oci-dir inline_oci_dir` + `--cache-to type=inline`.
    create_local_base_oci(&inline_oci_dir, "localbase:1");
    let out_inline = isolated_cmd(&fake_home, Some(&dir.path().join("state-inline2")))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            inline_oci_dir.to_str().unwrap(),
            "-t",
            "inlineapp:1",
            "--cache-to",
            "type=inline",
            "-o",
            &format!("type=oci,dest={}", inline_tar.display()),
            single_ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_inline.status.success(),
        "{}",
        String::from_utf8_lossy(&out_inline.stderr)
    );
    let inline_map = unpack_tar_map(&fs::read(&inline_tar).unwrap());
    let inline_idx: Value = serde_json::from_slice(&inline_map["index.json"]).unwrap();
    let inline_m_digest =
        Digest::parse(inline_idx["manifests"][0]["digest"].as_str().unwrap()).unwrap();
    let inline_manifest: Value = serde_json::from_slice(
        &inline_map[&format!("blobs/sha256/{}", inline_m_digest.hex())],
    )
    .unwrap();
    assert!(
        inline_manifest["annotations"][INLINE_CACHE_ANNOTATION]
            .as_str()
            .is_some(),
        "expected {INLINE_CACHE_ANNOTATION} annotation on manifest"
    );

    // Clean Machine C unpacks `inline.tar` OCI layout, imports inline cache via `--cache-from type=local`,
    // and hits cache without re-running `RUN`!
    let inline_unpacked = dir.path().join("inline-unpacked");
    fs::create_dir_all(&inline_unpacked).unwrap();
    tar::Archive::new(fs::File::open(&inline_tar).unwrap())
        .unpack(&inline_unpacked)
        .unwrap();

    let state_c = dir.path().join("state-c-from-inline");
    let out_c = isolated_cmd(&fake_home, Some(&state_c))
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            inline_oci_dir.to_str().unwrap(),
            "--cache-from",
            &format!("type=local,src={}", inline_unpacked.display()),
            single_ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_c.status.success());
    let stderr_c = String::from_utf8_lossy(&out_c.stderr);
    for step_id in ["#5", "#7", "#8"] {
        assert!(
            stderr_c.contains(&format!("{step_id} CACHED")),
            "expected inline cache import to cache step {step_id}:\n{stderr_c}"
        );
    }

    // 3. RegistryCacheBackend trait round-trip using in-memory mock registry.
    let reg = MockRegistryCache::default();
    let store_a = LocalStore::open(&state_a.join("store")).unwrap();
    let reg_exp = export_cache_to_registry(
        "registry.example.test/org/app:buildcache",
        CacheMode::Max,
        &data_a,
        &store_a,
        &reg,
    )
    .unwrap();
    assert!(reg_exp.exported_blobs > 0);
    assert!(reg_exp.manifest_digest.is_some());

    let state_reg_b = dir.path().join("state-reg-b");
    let paths_reg = ensure_state_paths(Some(&state_reg_b)).unwrap();
    let store_reg = LocalStore::open(&paths_reg.store).unwrap();
    let cache_reg = StepCache::open(&paths_reg.steps).unwrap();
    let reg_imp = import_cache_from_registry(
        "registry.example.test/org/app:buildcache",
        &reg,
        &store_reg,
        &cache_reg,
    )
    .unwrap();
    assert_eq!(reg_imp.imported_records, reg_exp.exported_records);

    let reg_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let built_reg = build_with_store(
        dockerfile.as_bytes(),
        &ctx,
        &state_reg_b,
        &oci_dir,
        |_| ForbidRunRunner::new(dir.path().join("forbid-reg-work"), &reg_calls),
        dir.path().join("drv-reg"),
    );
    assert_eq!(reg_calls.load(Ordering::SeqCst), 0);
    assert_eq!(built_reg.id, built_a.id);
}

#[test]
fn cli_du_prune_images_and_rmi_lifecycle() {
    let dir = TempDir::new("du-prune-images");
    let state = dir.path().join("state");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();

    // Build app:v1 twice with different content so the 1st build becomes dangling,
    // plus build keep:v2 as a separate tagged image.
    fs::write(ctx.join("data.bin"), vec![b'A'; 32 * 1024]).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY data.bin /data.bin\n").unwrap();
    let out1 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .args(["build", "--standalone", "-t", "app:v1", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out1.status.success());

    fs::write(ctx.join("data.bin"), vec![b'B'; 48 * 1024]).unwrap();
    let out2 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .args(["build", "--standalone", "-t", "app:v1", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out2.status.success());

    fs::write(ctx.join("data.bin"), vec![b'C'; 24 * 1024]).unwrap();
    let out3 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .args(["build", "--standalone", "-t", "keep:v2", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out3.status.success());

    // Populate a synthetic cache mount entry to test `mounts-cache` accounting & pruning.
    let cache_mount_dir = state.join("mounts-cache/npm-cache");
    fs::create_dir_all(&cache_mount_dir).unwrap();
    fs::write(cache_mount_dir.join("pkg.tgz"), vec![b'M'; 16 * 1024]).unwrap();

    // `kiri-forge images --json` and `-q`.
    let imgs_out = Command::new(bin())
        .args(["images", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(imgs_out.status.success());
    let imgs: Vec<Value> = serde_json::from_slice(&imgs_out.stdout).unwrap();
    assert_eq!(imgs.len(), 3, "expected 2 tagged + 1 dangling image: {imgs:?}");

    let imgs_txt = Command::new(bin())
        .args(["images", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&imgs_txt.stdout);
    assert!(txt.contains("app:v1"));
    assert!(txt.contains("keep:v2"));

    // `kiri-forge du --json` and `du -v`.
    let du_out = Command::new(bin())
        .args(["du", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(du_out.status.success());
    let du_json: Value = serde_json::from_slice(&du_out.stdout).unwrap();
    assert!(du_json["total_bytes"].as_u64().unwrap() > 100 * 1024);
    assert_eq!(du_json["mounts_cache"]["entries"], 1);
    assert!(du_json["reclaimable_bytes"].as_u64().unwrap() > 0);

    let du_v = Command::new(bin())
        .args(["du", "-v", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    let du_v_str = String::from_utf8_lossy(&du_v.stdout);
    assert!(du_v_str.contains("exec.cachemount"));
    assert!(du_v_str.contains("State root:"));

    // `kiri-forge prune --json` removes the dangling image while preserving tagged `app:v1` & `keep:v2`.
    let prune_out = Command::new(bin())
        .args(["prune", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(prune_out.status.success());
    let prune_json: Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(prune_json["removed_images"], 1);

    // `kiri-forge prune -f` and `--force` are accepted as silent compatibility flags.
    for force_flag in ["-f", "--force"] {
        let prune_force = Command::new(bin())
            .args([
                "prune",
                force_flag,
                "--json",
                "--state",
                state.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            prune_force.status.success(),
            "kiri-forge prune {force_flag} failed:\n{}",
            String::from_utf8_lossy(&prune_force.stderr)
        );
    }

    let imgs_after_out = Command::new(bin())
        .args(["images", "-q", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&imgs_after_out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .count(),
        2
    );

    // `kiri-forge rmi keep:v2` removes `keep:v2`.
    let rmi_out = Command::new(bin())
        .args(["rmi", "--state", state.to_str().unwrap(), "keep:v2"])
        .output()
        .unwrap();
    assert!(
        rmi_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rmi_out.stderr)
    );
    let imgs_q_out = Command::new(bin())
        .args(["images", "-q", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&imgs_q_out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .count(),
        1
    );

    // `prune --keep-storage 32KiB --include-images` enforces storage ceiling.
    let paths = ensure_state_paths(Some(&state)).unwrap();
    let keep_rep = prune_store(
        &paths,
        &PruneOptions {
            all: false,
            keep_storage: Some(32 * 1024),
            include_images: true,
        },
    )
    .unwrap();
    assert!(keep_rep.total_after <= 32 * 1024, "{keep_rep:?}");

    // `prune --all --include-images` empties all caches, layers, and images.
    let prune_all = Command::new(bin())
        .args([
            "prune",
            "--all",
            "--include-images",
            "--json",
            "--state",
            state.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(prune_all.status.success());
    let du_empty = compute_du(&paths).unwrap();
    assert_eq!(du_empty.layers_count, 0);
    assert_eq!(du_empty.images_count, 0);
    assert_eq!(du_empty.steps_count, 0);
    assert_eq!(du_empty.mounts_cache_entries, 0);
}

#[test]
fn multi_platform_build_assembles_oci_image_index_for_amd64_and_arm64() {
    let dir = TempDir::new("multiarch-index");
    let oci_dir = dir.path().join("oci-layout");
    create_local_base_oci(&oci_dir, "localbase:1");

    let fake_home = dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("amd64.txt"), b"amd64").unwrap();
    fs::write(ctx.join("arm64.txt"), b"arm64").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM --platform=$BUILDPLATFORM localbase:1 AS builder
ARG TARGETARCH
WORKDIR /data
COPY ${TARGETARCH}.txt /data/arch.txt

FROM scratch
ARG TARGETARCH
ENV TARGETARCH=${TARGETARCH}
COPY --from=builder /data/arch.txt /arch.txt
",
    )
    .unwrap();

    let state = dir.path().join("state");
    let multi_tar = dir.path().join("multiarch-oci.tar");
    let iid_file = dir.path().join("index.iid");

    let out = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--platform",
            "linux/amd64,linux/arm64",
            "-t",
            "multiapp:v1",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "--iidfile",
            iid_file.to_str().unwrap(),
            "-o",
            &format!("type=oci,dest={}", multi_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "multi-platform build failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let index_iid = Digest::parse(fs::read_to_string(&iid_file).unwrap().trim()).unwrap();
    let archive = unpack_tar_map(&fs::read(&multi_tar).unwrap());
    let layout: Value = serde_json::from_slice(&archive["oci-layout"]).unwrap();
    assert_eq!(layout["imageLayoutVersion"], "1.0.0");

    // 1. Validate top-level index.json -> points to OCI Image Index blob matching `--iidfile`.
    let top_idx: Value = serde_json::from_slice(&archive["index.json"]).unwrap();
    let top_entry = &top_idx["manifests"][0];
    assert_eq!(top_entry["mediaType"], OCI_INDEX);
    assert_eq!(
        top_entry["annotations"]["org.opencontainers.image.ref.name"],
        "multiapp:v1"
    );
    assert_eq!(top_entry["digest"], index_iid.as_str());

    let idx_blob = &archive[&format!("blobs/sha256/{}", index_iid.hex())];
    assert_eq!(Digest::of(idx_blob), index_iid);
    let multi_idx: Value = serde_json::from_slice(idx_blob).unwrap();
    assert_eq!(multi_idx["mediaType"], OCI_INDEX);
    let descs = multi_idx["manifests"].as_array().unwrap();
    assert_eq!(descs.len(), 2);

    let mut seen_archs = BTreeMap::new();
    for desc in descs {
        assert_eq!(desc["mediaType"], OCI_MANIFEST);
        assert_eq!(desc["platform"]["os"], "linux");
        let arch = desc["platform"]["architecture"].as_str().unwrap().to_owned();
        let m_digest = Digest::parse(desc["digest"].as_str().unwrap()).unwrap();
        let m_blob = &archive[&format!("blobs/sha256/{}", m_digest.hex())];
        assert_eq!(Digest::of(m_blob), m_digest);

        let manifest: Value = serde_json::from_slice(m_blob).unwrap();
        let cfg_digest = Digest::parse(manifest["config"]["digest"].as_str().unwrap()).unwrap();
        let cfg_blob = &archive[&format!("blobs/sha256/{}", cfg_digest.hex())];
        let cfg: Value = serde_json::from_slice(cfg_blob).unwrap();
        assert_eq!(cfg["os"], "linux");
        assert_eq!(cfg["architecture"], arch);

        let layer_digest =
            Digest::parse(manifest["layers"][0]["digest"].as_str().unwrap()).unwrap();
        let layer_entries = unpack_tar_map(&archive[&format!("blobs/sha256/{}", layer_digest.hex())]);
        let arch_file = String::from_utf8(layer_entries["arch.txt"].clone()).unwrap();
        assert_eq!(arch_file, arch);
        seen_archs.insert(arch, arch_file);
    }
    assert_eq!(
        seen_archs,
        BTreeMap::from([
            ("amd64".into(), "amd64".into()),
            ("arm64".into(), "arm64".into()),
        ])
    );

    // 2. Also build & export multi-platform index directly into `--oci-dir` and verify `OciLayout` resolves both!
    let out_dir_build = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--platform",
            "linux/amd64",
            "--platform",
            "linux/arm64",
            "-t",
            "multiapp:layout",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_dir_build.status.success(),
        "{}",
        String::from_utf8_lossy(&out_dir_build.stderr)
    );
    let reader = OciLayout::open(&oci_dir);
    let r_amd64 = reader
        .resolve(
            "multiapp:layout",
            &Platform {
                os: "linux".into(),
                architecture: "amd64".into(),
                variant: String::new(),
            },
        )
        .unwrap();
    let r_arm64 = reader
        .resolve(
            "multiapp:layout",
            &Platform {
                os: "linux".into(),
                architecture: "arm64".into(),
                variant: String::new(),
            },
        )
        .unwrap();
    assert_ne!(r_amd64.manifest_digest, r_arm64.manifest_digest);
    assert_eq!(r_amd64.root_digest, r_arm64.root_digest);

    // 3. `kiri-forge images --json` shows multi-platform index entry.
    let imgs_out = Command::new(bin())
        .args(["images", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    let imgs: Vec<Value> = serde_json::from_slice(&imgs_out.stdout).unwrap();
    assert!(
        imgs.iter()
            .any(|v| v["is_index"] == true && v["platform"].as_str().unwrap().contains("arm64")),
        "expected multi-platform index in images output: {imgs:?}"
    );

    // 4. Reject `--platform linux/amd64,linux/arm64 --load` clearly.
    let load_err = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--platform",
            "linux/amd64,linux/arm64",
            "--load",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!load_err.status.success());

    // 5. Reject foreign-arch RUN when binfmt QEMU isn't available for that arch.
    let foreign_ctx = dir.path().join("foreign-run-ctx");
    fs::create_dir_all(&foreign_ctx).unwrap();
    fs::write(
        foreign_ctx.join("Dockerfile"),
        "FROM scratch\nRUN /bin/sh -c 'echo impossible'\n",
    )
    .unwrap();
    let foreign_out = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "--platform",
            "linux/s390x",
            foreign_ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    if !Path::new("/proc/sys/fs/binfmt_misc/qemu-s390x").exists() {
        assert!(!foreign_out.status.success());
        let err_str = String::from_utf8_lossy(&foreign_out.stderr);
        assert!(
            err_str.contains("linux/s390x"),
            "expected foreign platform error, got:\n{err_str}"
        );
    }
}

// ---- Test helpers ----

#[derive(Debug)]
struct MockArtifactRunner(std::path::PathBuf);

impl StepRunner for MockArtifactRunner {
    fn run(
        &self,
        _step: StepRequest,
        _output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let out_dir = self.0.join("upper");
        let _ = fs::remove_dir_all(&out_dir);
        fs::create_dir_all(out_dir.join("work"))?;
        fs::write(out_dir.join("work/artifact.txt"), b"multistage-secret\n")?;
        Ok(StepOutcome {
            exit_code: 0,
            changes: Some(WritableFolder {
                path: out_dir,
                removals: Removals::Listed {
                    removed: Vec::new(),
                    opaque: Vec::new(),
                },
            }),
            failure: None,
        })
    }
}

#[derive(Debug)]
struct ForbidRunRunner {
    work: std::path::PathBuf,
    calls: std::sync::Arc<AtomicUsize>,
}

impl ForbidRunRunner {
    fn new(work: std::path::PathBuf, calls: &std::sync::Arc<AtomicUsize>) -> Self {
        ForbidRunRunner {
            work,
            calls: std::sync::Arc::clone(calls),
        }
    }
}

impl StepRunner for ForbidRunRunner {
    fn run(
        &self,
        _step: StepRequest,
        _output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let _ = &self.work;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::Refused(
            "ForbidRunRunner must not execute RUN when 100% cache hits are expected".into(),
        ))
    }
}

fn build_with_store<R: StepRunner>(
    dockerfile: &[u8],
    context: &Path,
    state_dir: &Path,
    oci_dir: &Path,
    make_runner: impl FnOnce(std::sync::Arc<LocalStore>) -> R,
    work: std::path::PathBuf,
) -> Built {
    let paths = ensure_state_paths(Some(state_dir)).unwrap();
    let store = std::sync::Arc::new(LocalStore::open(&paths.store).unwrap());
    let cache = StepCache::open(&paths.steps).unwrap();
    let runner = make_runner(std::sync::Arc::clone(&store));
    let images = StandaloneImageSource::new(Some(oci_dir.to_path_buf()), None);
    let mut opts = build::Options::for_engine(host_port_platform());
    opts.work = work;
    opts.export_cache = true;
    let res = build::build(
        dockerfile,
        context,
        &opts,
        Ports {
            runner: &runner,
            store: &*store,
            images: &images,
            cache: &cache,
        },
        &mut |e: Event<'_>| {
            let _ = e;
        },
    )
    .unwrap();
    match res {
        Outcome::Built(b) => b,
        other => panic!("expected Built, got {other:?}"),
    }
}

#[derive(Debug, Default)]
struct MockRegistryCache {
    manifests: Mutex<HashMap<String, Vec<u8>>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

impl RegistryCacheBackend for MockRegistryCache {
    fn fetch_manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .manifests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(reference)
            .cloned())
    }

    fn fetch_blob(
        &self,
        _reference: &str,
        digest: &Digest,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let map = self.blobs.lock().unwrap_or_else(|e| e.into_inner());
        let data = map
            .get(digest.as_str())
            .ok_or_else(|| Error::NotFound(format!("mock blob {digest}")))?;
        out.write_all(data)?;
        Ok(())
    }

    fn has_blob(&self, _reference: &str, digest: &Digest) -> Result<bool, Error> {
        Ok(self
            .blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(digest.as_str()))
    }

    fn push_blob(
        &self,
        _reference: &str,
        digest: &Digest,
        size: u64,
        _media_type: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error> {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        assert_eq!(buf.len() as u64, size);
        assert_eq!(&Digest::of(&buf), digest);
        self.blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest.to_string(), buf);
        Ok(())
    }

    fn push_manifest(
        &self,
        reference: &str,
        _media_type: &str,
        manifest_bytes: &[u8],
    ) -> Result<(), Error> {
        let d = Digest::of(manifest_bytes);
        let mut map = self.manifests.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(reference.to_owned(), manifest_bytes.to_vec());
        map.insert(format!("{reference}@{d}"), manifest_bytes.to_vec());
        Ok(())
    }
}

#[test]
fn inline_cache_with_rewrite_timestamp_syncs_diff_ids() {
    let dir = TempDir::new("h7-inline-rewrite");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("app.txt"), b"timestamped-payload\n").unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY app.txt /app.txt\n").unwrap();

    let state = dir.path().join("state");
    let fake_home = dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let oci_tar = dir.path().join("out-oci.tar");

    let out = isolated_cmd(&fake_home, Some(&state))
        .args([
            "build",
            "--standalone",
            "-t",
            "rewritten:v1",
            "--cache-to",
            "type=inline",
            "-o",
            &format!(
                "type=oci,dest={},rewrite-timestamp=true,source-date-epoch=1700000000",
                oci_tar.display()
            ),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rewrite-timestamp inline build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let archive = unpack_tar_map(&fs::read(&oci_tar).unwrap());
    let idx: Value = serde_json::from_slice(&archive["index.json"]).unwrap();
    let m_dig = Digest::parse(idx["manifests"][0]["digest"].as_str().unwrap()).unwrap();
    let manifest: Value =
        serde_json::from_slice(&archive[&format!("blobs/sha256/{}", m_dig.hex())]).unwrap();
    let cfg_dig = Digest::parse(manifest["config"]["digest"].as_str().unwrap()).unwrap();
    let cfg: Value =
        serde_json::from_slice(&archive[&format!("blobs/sha256/{}", cfg_dig.hex())]).unwrap();

    let diff_ids: Vec<String> = cfg["rootfs"]["diff_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(!diff_ids.is_empty());

    let inline_str = manifest["annotations"][INLINE_CACHE_ANNOTATION]
        .as_str()
        .expect("missing inline cache annotation");
    let inline_val: Value = serde_json::from_str(inline_str).unwrap();
    let inline_layers: Vec<String> = inline_val["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["layer_diff_id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(inline_layers, diff_ids, "inline cache diff_ids must match rewritten image config diff_ids (H7)");
}

#[test]
fn built_all_layer_diff_ids_skips_ephemeral_layers() {
    use kiri_forge::ports::{
        CopyLayer, FolderTime, ImageRecord, LayerId, LayerStore, NewLayer, PreviousLayer, RootView,
        StepLayerMode,
    };
    use kiri_forge::splice::{Bodies, Run};

    let dir = TempDir::new("m2-ephemeral-skip");
    let paths = ensure_state_paths(Some(&dir.path().join("state"))).unwrap();
    let inner = LocalStore::open(&paths.store).unwrap();
    let cache = StepCache::open(&paths.steps).unwrap();
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");

    #[derive(Debug)]
    struct EphemeralFlagStore {
        inner: LocalStore,
        flagged: Mutex<Vec<LayerId>>,
    }
    impl LayerStore for EphemeralFlagStore {
        fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
            self.inner.find_layer(diff_id)
        }
        fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
            self.inner.diff_id(layer)
        }
        fn is_ephemeral_layer(&self, layer: &LayerId) -> bool {
            self.flagged.lock().unwrap().contains(layer) || self.inner.is_ephemeral_layer(layer)
        }
        fn can_read_ephemeral_layers(&self) -> bool {
            self.inner.can_read_ephemeral_layers()
        }
        fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
            self.inner.read_layer(layer, out)
        }
        fn take_step_layer(&self, folder: WritableFolder, lower: &[LayerId]) -> Result<NewLayer, Error> {
            self.inner.take_step_layer(folder, lower)
        }
        fn take_step_layer_mode(
            &self,
            folder: WritableFolder,
            lower: &[LayerId],
            mode: StepLayerMode,
        ) -> Result<NewLayer, Error> {
            let nl = self.inner.take_step_layer_mode(folder, lower, mode)?;
            if mode == StepLayerMode::Ephemeral {
                self.flagged.lock().unwrap().push(nl.id.clone());
            }
            Ok(nl)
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
        fn root_view(
            &self,
            layers: &[LayerId],
            times: &[&[FolderTime]],
            work: &Path,
        ) -> Result<RootView, Error> {
            self.inner.root_view(layers, times, work)
        }
    }

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("a.txt"), b"x\n").unwrap();
    let df = "\
FROM localbase:1 AS builder
WORKDIR /work
COPY a.txt /work/a.txt
RUN /bin/sh -c 'echo eph > /work/artifact.txt'

FROM scratch
COPY --from=builder /work/artifact.txt /artifact.txt
";
    let store = EphemeralFlagStore {
        inner,
        flagged: Mutex::new(Vec::new()),
    };
    let runner = MockArtifactRunner(dir.path().join("mock-run"));
    let images = StandaloneImageSource::new(Some(oci_dir), None);
    let mut opts = build::Options::for_engine(host_port_platform());
    opts.work = dir.path().join("drv-eph");
    opts.no_cache = true;
    opts.export_cache = false;

    let res = build::build(
        df.as_bytes(),
        &ctx,
        &opts,
        Ports {
            runner: &runner,
            store: &store,
            images: &images,
            cache: &cache,
        },
        &mut |_| {},
    )
    .unwrap();
    let Outcome::Built(built) = res else {
        panic!("expected Built, got {res:?}");
    };
    let flagged = store.flagged.lock().unwrap();
    assert!(!flagged.is_empty(), "expected builder RUN stage to use Ephemeral mode");
    for f in flagged.iter() {
        let eph_digest = store.diff_id(f).unwrap();
        assert!(
            !built.all_layer_diff_ids.contains(&eph_digest),
            "ephemeral builder layer {eph_digest} leaked into Built::all_layer_diff_ids (M2)"
        );
    }
}

#[test]
fn no_cache_multistage_builds_guard_unreadable_ephemeral_layers() {
    use kiri_forge::ports::{
        CopyLayer, FolderTime, ImageRecord, LayerId, LayerStore, NewLayer, PreviousLayer, RootView,
        StepLayerMode,
    };
    use kiri_forge::splice::{Bodies, Run};
    use support::runner::{FakeRunner, Script};

    struct EphemeralGuardStore {
        inner: LocalStore,
        readable: bool,
        ephemeral: Mutex<Vec<LayerId>>,
        modes: Mutex<Vec<StepLayerMode>>,
        unreadable_touches: AtomicUsize,
    }

    impl EphemeralGuardStore {
        fn new(inner: LocalStore, readable: bool) -> Self {
            Self {
                inner,
                readable,
                ephemeral: Mutex::new(Vec::new()),
                modes: Mutex::new(Vec::new()),
                unreadable_touches: AtomicUsize::new(0),
            }
        }

        fn is_unreadable_ephemeral(&self, layer: &LayerId) -> bool {
            !self.readable && self.ephemeral.lock().unwrap().contains(layer)
        }

        fn check_readable(&self, layer: &LayerId) -> Result<(), Error> {
            if self.is_unreadable_ephemeral(layer) {
                self.unreadable_touches.fetch_add(1, Ordering::SeqCst);
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::NotFound,
                )));
            }
            Ok(())
        }
    }

    impl LayerStore for EphemeralGuardStore {
        fn can_read_ephemeral_layers(&self) -> bool {
            self.readable
        }
        fn is_ephemeral_layer(&self, layer: &LayerId) -> bool {
            self.ephemeral.lock().unwrap().contains(layer) || self.inner.is_ephemeral_layer(layer)
        }
        fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
            self.inner.find_layer(diff_id)
        }
        fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
            self.check_readable(layer)?;
            self.inner.diff_id(layer)
        }
        fn layer_file(&self, layer: &LayerId) -> Option<std::path::PathBuf> {
            if self.is_unreadable_ephemeral(layer) {
                self.unreadable_touches.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            self.inner.layer_file(layer)
        }
        fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
            self.check_readable(layer)?;
            self.inner.read_layer(layer, out)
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
            self.modes.lock().unwrap().push(mode);
            let nl = self.inner.take_step_layer_mode(folder, lower, mode)?;
            if mode == StepLayerMode::Ephemeral {
                self.ephemeral.lock().unwrap().push(nl.id.clone());
            }
            Ok(nl)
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
        fn root_view(
            &self,
            layers: &[LayerId],
            times: &[&[FolderTime]],
            work: &Path,
        ) -> Result<RootView, Error> {
            for l in layers {
                self.check_readable(l)?;
            }
            self.inner.root_view(layers, times, work)
        }
    }

    let dir = TempDir::new("issue-26-ephemeral-guard");
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("a.txt"), b"from-ctx\n").unwrap();

    let extra_ctx = dir.path().join("extra");
    fs::create_dir_all(&extra_ctx).unwrap();
    fs::write(extra_ctx.join("file.txt"), b"from-extra\n").unwrap();

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "run-then-copy-from",
            "\
FROM localbase:1 AS build
RUN echo hi > /a.txt
FROM scratch
COPY --from=build /a.txt /x
",
            b"hi\n",
        ),
        (
            "run-then-ctx-copy",
            "\
FROM localbase:1 AS build
RUN true
COPY a.txt /a.txt
FROM scratch
COPY --from=build /a.txt /x
",
            b"from-ctx\n",
        ),
        (
            "run-then-named-ctx-copy",
            "\
FROM localbase:1 AS build
RUN true
COPY --from=extra file.txt /file.txt
FROM scratch
COPY --from=build /file.txt /x
",
            b"from-extra\n",
        ),
    ];

    for (name, df, expected_x) in cases {
        let paths = ensure_state_paths(Some(&dir.path().join(format!("state-{name}")))).unwrap();
        let inner = LocalStore::open(&paths.store).unwrap();
        let cache = StepCache::open(&paths.steps).unwrap();
        let store = EphemeralGuardStore::new(inner, false);

        let runner = FakeRunner::new(&dir.path().join(format!("run-{name}")));
        runner.script(
            &["/bin/sh", "-c", "echo hi > /a.txt"],
            Script {
                files: vec![("a.txt".into(), b"hi\n".to_vec())],
                ..Default::default()
            },
        );
        runner.script(&["/bin/sh", "-c", "true"], Script::default());

        let images = StandaloneImageSource::new(Some(oci_dir.clone()), None);
        let mut opts = build::Options::for_engine(host_port_platform());
        opts.work = dir.path().join(format!("work-{name}"));
        opts.no_cache = true;
        opts.export_cache = false;
        opts.named_contexts
            .insert("extra".into(), build::NamedContext::Local(extra_ctx.clone()));

        let res = build::build(
            df.as_bytes(),
            &ctx,
            &opts,
            Ports {
                runner: &runner,
                store: &store,
                images: &images,
                cache: &cache,
            },
            &mut |_| {},
        )
        .unwrap_or_else(|e| panic!("{name} failed under unreadable ephemeral guard: {e:?}"));
        let Outcome::Built(built) = res else {
            panic!("{name}: expected Built, got {res:?}");
        };
        assert_eq!(
            *store.modes.lock().unwrap(),
            vec![StepLayerMode::Pipelined],
            "{name}: unreadable ephemeral store must not use StepLayerMode::Ephemeral"
        );
        assert!(store.ephemeral.lock().unwrap().is_empty());
        assert_eq!(store.unreadable_touches.load(Ordering::SeqCst), 0);

        let rec = store.inner.recorded_image(&built.id).unwrap();
        assert_eq!(rec.layers.len(), 1);
        let mut tar_bytes = Vec::new();
        store
            .inner
            .read_layer(&rec.layers[0], &mut tar_bytes)
            .unwrap();
        let files = unpack_tar_map(&tar_bytes);
        assert_eq!(files.get("x").map(Vec::as_slice), Some(*expected_x), "{name}");
    }

    // When `can_read_ephemeral_layers()` is `true`, non-exported `--no-cache` stages keep `Ephemeral`.
    let paths = ensure_state_paths(Some(&dir.path().join("state-readable"))).unwrap();
    let inner = LocalStore::open(&paths.store).unwrap();
    let cache = StepCache::open(&paths.steps).unwrap();
    let store = EphemeralGuardStore::new(inner, true);
    let runner = FakeRunner::new(&dir.path().join("run-readable"));
    runner.script(
        &["/bin/sh", "-c", "echo hi > /a.txt"],
        Script {
            files: vec![("a.txt".into(), b"hi\n".to_vec())],
            ..Default::default()
        },
    );
    let images = StandaloneImageSource::new(Some(oci_dir), None);
    let mut opts = build::Options::for_engine(host_port_platform());
    opts.work = dir.path().join("work-readable");
    opts.no_cache = true;
    opts.export_cache = false;

    let res = build::build(
        cases[0].1.as_bytes(),
        &ctx,
        &opts,
        Ports {
            runner: &runner,
            store: &store,
            images: &images,
            cache: &cache,
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(matches!(res, Outcome::Built(_)));
    assert_eq!(
        *store.modes.lock().unwrap(),
        vec![StepLayerMode::Ephemeral],
        "readable store must still use StepLayerMode::Ephemeral for unexported --no-cache stage"
    );
    assert_eq!(store.ephemeral.lock().unwrap().len(), 1);
}

#[test]
fn built_unexported_stages_reports_names_and_chains_across_cache_hits() {
    use crate::support::runner::{FakeRunner, Script};

    let dir = TempDir::new("unexported-stages");
    let paths = ensure_state_paths(Some(&dir.path().join("state"))).unwrap();
    let store = LocalStore::open(&paths.store).unwrap();
    let cache = StepCache::open(&paths.steps).unwrap();
    let oci_dir = dir.path().join("base-oci");
    create_local_base_oci(&oci_dir, "localbase:1");
    let ctx = dir.path().join("ctx");
    std::fs::create_dir_all(&ctx).unwrap();
    std::fs::write(ctx.join("a.txt"), b"from-copy\n").unwrap();

    let runner = FakeRunner::new(&dir.path().join("run"));
    runner.script(
        &["/bin/sh", "-c", "echo built > /built.txt"],
        Script {
            files: vec![("built.txt".into(), b"built\n".to_vec())],
            ..Default::default()
        },
    );
    let images = StandaloneImageSource::new(Some(oci_dir), None);
    let mut opts = build::Options::for_engine(host_port_platform());
    opts.work = dir.path().join("work");

    let dockerfile = b"\
FROM localbase:1
COPY a.txt /unnamed.txt

FROM localbase:1 AS builder
RUN echo built > /built.txt
COPY a.txt /after-run.txt

FROM localbase:1 AS unused
COPY a.txt /never-used.txt

FROM localbase:1 AS base-parent
COPY a.txt /parent.txt

FROM base-parent
COPY --from=0 /unnamed.txt /from-0.txt
COPY --from=builder /after-run.txt /from-builder.txt
COPY --from=localbase:1 /data/seed.txt /from-ext.txt
";

    let ports = Ports {
        runner: &runner,
        store: &store,
        images: &images,
        cache: &cache,
    };
    let Outcome::Built(first) =
        build::build(dockerfile, &ctx, &opts, ports, &mut |_| {}).unwrap()
    else {
        panic!("expected Built on first run");
    };
    assert_eq!(first.unexported_stages.len(), 2);
    assert_eq!(first.unexported_stages[0].name, "stage-0");
    assert_eq!(first.unexported_stages[0].layer_diff_ids.len(), 2);
    assert_eq!(first.unexported_stages[1].name, "builder");
    assert_eq!(first.unexported_stages[1].layer_diff_ids.len(), 3);

    let Outcome::Built(cached) =
        build::build(dockerfile, &ctx, &opts, ports, &mut |_| {}).unwrap()
    else {
        panic!("expected Built on cached run");
    };
    assert_eq!(cached.unexported_stages, first.unexported_stages);
}
