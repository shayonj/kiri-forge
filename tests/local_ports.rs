//! The local implementation of the plug-in points, and a small build driven
//! through them.

mod support;

use std::fs;
use std::io::Read as _;
use std::sync::Arc;

use kiri_forge::cache::{CacheEntry, RunStep, StageBase, StepCache, StepInput, stage_key, step_key};
use kiri_forge::ports::{
    Content, CopyEntry, CopyKind, CopyLayer, Digest, Error, ImageRecord, ImageSource, LayerId, LayerStore, Network,
    Platform, Removals, StepRequest, StepRunner, Stream, WritableFolder,
};
use support::TempDir;
use support::oci::{OciLayout, TestImage, write_layout};
use support::runner::{FakeRunner, LocalRunner, Script};
use support::store::DirStore;

/// The tar of an empty layer: two zero blocks.
const EMPTY_LAYER: &str = "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef";

fn amd64() -> Platform {
    Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() }
}

fn listed(path: std::path::PathBuf, removed: &[&str]) -> WritableFolder {
    WritableFolder { path, removals: Removals::Listed { removed: removed.iter().map(|s| s.to_string()).collect(), opaque: vec![] } }
}

/// A tar made the way a test layout's layer is.
fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, name, *data).unwrap();
    }
    b.into_inner().unwrap()
}

/// (name, entry type, mode, size, contents) of each tar entry.
fn entries(tar_bytes: &[u8]) -> Vec<(String, tar::EntryType, u32, Vec<u8>)> {
    let mut a = tar::Archive::new(tar_bytes);
    a.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let name = String::from_utf8(e.path_bytes().into_owned()).unwrap();
            let (t, mode) = (e.header().entry_type(), e.header().mode().unwrap());
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            (name, t, mode, data)
        })
        .collect()
}

fn read(store: &dyn LayerStore, id: &LayerId) -> Vec<u8> {
    let mut out = Vec::new();
    let n = store.read_layer(id, &mut out).unwrap();
    assert_eq!(n, out.len() as u64);
    out
}

#[test]
fn a_step_layer_goes_in_and_comes_back_as_its_digest_says() {
    let dir = TempDir::new("store-roundtrip");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let upper = dir.path().join("upper");
    fs::create_dir_all(upper.join("etc/app")).unwrap();
    fs::write(upper.join("etc/app/conf"), b"x=1\n").unwrap();
    fs::write(upper.join("hello"), b"hi\n").unwrap();
    fs::create_dir_all(upper.join("var")).unwrap();
    let layer = store.take_step_layer(listed(upper.clone(), &["var/old", "bin"]), &[]).unwrap();
    let diff_id = store.diff_id(&layer.id).unwrap();
    let bytes = read(&store, &layer.id);
    assert_eq!(Digest::of(&bytes), diff_id);
    let names: Vec<_> = entries(&bytes).into_iter().map(|e| (e.0, e.1, e.2)).collect();
    use tar::EntryType::{Directory, Regular};
    assert_eq!(
        names,
        [
            (".wh.bin".to_string(), Regular, 0),
            ("etc/".into(), Directory, 0o755),
            ("etc/app/".into(), Directory, 0o755),
            ("etc/app/conf".into(), Regular, 0o644),
            ("hello".into(), Regular, 0o644),
            ("var/".into(), Directory, 0o755),
            ("var/.wh.old".into(), Regular, 0),
        ]
    );

    // Another handle on the same folder finds it by diff_id; a digest it
    // never took is not there.
    let again = DirStore::open(&dir.path().join("store")).unwrap();
    assert_eq!(again.find_layer(&diff_id).unwrap(), Some(layer.id.clone()));
    assert_eq!(again.find_layer(&Digest::of(b"nothing")).unwrap(), None);

    let empty = dir.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let e = store.take_step_layer(listed(empty, &[]), &[]).unwrap();
    assert_eq!(store.diff_id(&e.id).unwrap().as_str(), EMPTY_LAYER);
}

#[test]
fn whiteout_names_from_the_step_are_refused() {
    let dir = TempDir::new("store-wh");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let upper = dir.path().join("upper");
    fs::create_dir_all(upper.join("d")).unwrap();
    fs::write(upper.join("d/.wh.evil"), b"").unwrap();
    let err = store.take_step_layer(listed(upper, &[]), &[]).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");

    let copy = CopyLayer {
        entries: vec![CopyEntry { path: ".wh..wh..opq".into(), mode: 0o644, uid: 0, gid: 0, mtime: 0, kind: CopyKind::File(Content::Inline(vec![])), xattrs: vec![] }],
    };
    assert!(matches!(store.take_copy_layer(copy).unwrap_err(), Error::Refused(_)));
}

#[test]
fn an_opaque_directory_hides_every_lower_entry() {
    let dir = TempDir::new("store-opaque");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let lower = store
        .import_layer(&Digest::of(&tar_of(&[("d/a", b"1"), ("d/b", b"2"), ("e", b"3")])), &mut |w| {
            w.write_all(&tar_of(&[("d/a", b"1"), ("d/b", b"2"), ("e", b"3")]))?;
            Ok(())
        })
        .unwrap();
    let upper = dir.path().join("upper");
    fs::create_dir_all(upper.join("d")).unwrap();
    fs::write(upper.join("d/b"), b"new").unwrap();
    let folder = WritableFolder { path: upper, removals: Removals::Listed { removed: vec![], opaque: vec!["d".into()] } };
    let layer = store.take_step_layer(folder, &[lower]).unwrap();
    let names: Vec<_> = entries(&read(&store, &layer.id)).into_iter().map(|e| e.0).collect();
    // `d/b` is new content, so only `d/a` needs hiding; never the marker.
    assert_eq!(names, ["d/", "d/.wh.a", "d/b"]);
}

#[test]
fn a_copy_layer_takes_only_the_bytes_that_were_hashed() {
    let dir = TempDir::new("store-copy");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let src = dir.path().join("ctx-file");
    fs::write(&src, b"context bytes").unwrap();
    let entry = |sha256| CopyEntry {
        path: "app/file".into(),
        mode: 0o640,
        uid: 1000,
        gid: 1000,
        mtime: 1_700_000_000,
        kind: CopyKind::File(Content::Context { path: src.clone(), sha256 }),
        xattrs: vec![],
    };
    let dir_entry = CopyEntry { path: "app".into(), mode: 0o755, uid: 0, gid: 0, mtime: 0, kind: CopyKind::Dir, xattrs: vec![] };
    let link = CopyEntry { path: "app/link".into(), mode: 0o777, uid: 0, gid: 0, mtime: 0, kind: CopyKind::Symlink { target: "file".into() }, xattrs: vec![] };

    let good = store.take_copy_layer(CopyLayer { entries: vec![dir_entry.clone(), entry(Digest::of(b"context bytes")), link] }).unwrap();
    let got = entries(&read(&store, &good.id));
    assert_eq!(got[1].0, "app/file");
    assert_eq!((got[1].2, got[1].3.as_slice()), (0o640, b"context bytes".as_slice()));
    assert_eq!(got[2].1, tar::EntryType::Symlink);

    // The file changed after its hash was taken: refused, not stored.
    let err = store.take_copy_layer(CopyLayer { entries: vec![dir_entry, entry(Digest::of(b"older bytes"))] }).unwrap_err();
    assert!(matches!(err, Error::Mismatch(_)), "{err}");
}

#[test]
fn an_import_must_match_its_diff_id_and_an_image_its_layers() {
    let dir = TempDir::new("store-import");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let tar = tar_of(&[("f", b"x")]);
    let err = store.import_layer(&Digest::of(b"something else"), &mut |w| Ok(w.write_all(&tar)?)).unwrap_err();
    assert!(matches!(err, Error::Mismatch(_)), "{err}");
    assert_eq!(store.find_layer(&Digest::of(b"something else")).unwrap(), None);

    let id = store.import_layer(&Digest::of(&tar), &mut |w| Ok(w.write_all(&tar)?)).unwrap();
    let config = format!(r#"{{"rootfs":{{"type":"layers","diff_ids":["{}"]}}}}"#, Digest::of(&tar)).into_bytes();
    let image = store.record_image(ImageRecord { config: config.clone(), layers: vec![id], names: vec!["app:latest".into()] }).unwrap();
    assert_eq!(image, Digest::of(&config));
    let rec = store.image(&image).expect("recorded");
    assert_eq!(rec["names"][0], "app:latest");

    let unknown = ImageRecord { config, layers: vec![LayerId("sha256:nope".into())], names: vec![] };
    assert!(matches!(store.record_image(unknown).unwrap_err(), Error::NotFound(_)));
}

fn test_image(name: &str, platform: Platform, gzip: bool) -> TestImage {
    TestImage {
        name: name.into(),
        platform,
        layers: vec![tar_of(&[("etc/os-release", b"ID=test\n")]), tar_of(&[("bin/sh", b"#!\n")])],
        gzip,
        env: vec!["PATH=/usr/bin:/bin".into()],
        on_build: vec![],
    }
}

#[test]
fn base_images_come_from_an_oci_layout() {
    let dir = TempDir::new("oci");
    let img = test_image("base:1", amd64(), true);
    let configs = write_layout(dir.path(), std::slice::from_ref(&img), None);
    let src = OciLayout::open(dir.path());

    let r = src.resolve("base:1", &amd64()).unwrap();
    assert_eq!(r.config_digest, configs[0]);
    assert_eq!(r.root_digest, r.manifest_digest);
    assert_eq!(r.layers.len(), 2);
    assert!(r.layers[0].media_type.ends_with("+gzip"));
    let config = src.fetch_config(&r).unwrap();
    assert_eq!(Digest::of(&config), r.config_digest);
    for (blob, tar) in r.layers.iter().zip(&img.layers) {
        assert_eq!(blob.diff_id, Digest::of(tar));
        assert_ne!(blob.digest, blob.diff_id, "stored compressed");
        let mut out = Vec::new();
        src.fetch_layer(&r, blob, &mut out).unwrap();
        assert_eq!(&out, tar);
    }

    assert!(matches!(src.resolve("base:2", &amd64()).unwrap_err(), Error::NotFound(_)));

    // A blob whose bytes are not its name is refused before use.
    let blob = dir.path().join("blobs/sha256").join(r.layers[1].digest.hex());
    let mut bytes = fs::read(&blob).unwrap();
    bytes.push(0);
    fs::write(&blob, bytes).unwrap();
    let err = src.fetch_layer(&r, &r.layers[1], &mut Vec::new()).unwrap_err();
    assert!(matches!(err, Error::Mismatch(_)), "{err}");
}

#[test]
fn a_multi_platform_image_resolves_to_its_platform() {
    let dir = TempDir::new("oci-index");
    let arm = Platform { os: "linux".into(), architecture: "arm64".into(), variant: "v8".into() };
    let images = [test_image("a", amd64(), false), TestImage { env: vec!["ARM=1".into()], ..test_image("b", arm.clone(), false) }];
    let configs = write_layout(dir.path(), &images, Some("multi:latest"));
    let src = OciLayout::open(dir.path());
    let a = src.resolve("multi:latest", &amd64()).unwrap();
    let b = src.resolve("multi:latest", &arm).unwrap();
    assert_eq!((&a.config_digest, &b.config_digest), (&configs[0], &configs[1]));
    assert_eq!(a.root_digest, b.root_digest);
    assert_ne!(a.root_digest, a.manifest_digest);
    assert_eq!(a.layers[0].digest, a.layers[0].diff_id, "stored as plain tar");
    let s390 = Platform { os: "linux".into(), architecture: "s390x".into(), variant: String::new() };
    assert!(matches!(src.resolve("multi:latest", &s390).unwrap_err(), Error::NotFound(_)));
}

fn request(argv: &[&str]) -> StepRequest {
    StepRequest {
        root_layers: vec![],
        argv: argv.iter().map(|s| s.to_string()).collect(),
        env: vec!["PATH=/usr/bin:/bin".into()],
        user: String::new(),
        workdir: "/".into(),
        network: Network::Default,
        mounts: vec![],
        hostname: String::new(),
        ulimits: vec![],
        cancel: Default::default(),
        insecure: false,
    }
}

#[test]
fn the_fake_runner_plays_back_its_script() {
    let dir = TempDir::new("fake");
    let runner = FakeRunner::new(dir.path());
    runner.script(
        &["build"],
        Script {
            output: vec![(Stream::Stdout, b"compiling\n".to_vec()), (Stream::Stderr, b"warning\n".to_vec())],
            files: vec![("out/app".into(), b"binary".to_vec())],
            removed: vec!["tmp/x".into()],
            ..Script::default()
        },
    );
    runner.script(&["fail"], Script { exit_code: 2, files: vec![("junk".into(), vec![])], ..Script::default() });

    let mut seen = Vec::new();
    let out = runner.run(request(&["build"]), &mut |s, b| seen.push((s, b.to_vec()))).unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(seen, [(Stream::Stdout, b"compiling\n".to_vec()), (Stream::Stderr, b"warning\n".to_vec())]);
    let changes = out.changes.expect("changes on exit 0");
    assert_eq!(fs::read(changes.path.join("out/app")).unwrap(), b"binary");
    assert_eq!(changes.removals, Removals::Listed { removed: vec!["tmp/x".into()], opaque: vec![] });

    let failed = runner.run(request(&["fail"]), &mut |_, _| {}).unwrap();
    assert_eq!(failed.exit_code, 2);
    assert!(failed.changes.is_none());

    assert!(runner.run(request(&["unscripted"]), &mut |_, _| {}).is_err());
    assert_eq!(runner.calls(), 3);
    assert_eq!(runner.requests()[0].argv, ["build"]);
}

#[test]
fn the_local_runner_runs_a_process_and_finds_its_changes() {
    let dir = TempDir::new("local");
    let store = Arc::new(DirStore::open(&dir.path().join("store")).unwrap());
    let base = tar_of(&[("old", b"gone soon"), ("keep", b"kept")]);
    let base_id = store.import_layer(&Digest::of(&base), &mut |w| Ok(w.write_all(&base)?)).unwrap();
    let runner = LocalRunner::new(&dir.path().join("work"), store.clone());

    let mut req = request(&["/bin/sh", "-c", "echo hi; echo oops >&2; cat ../keep; echo new > ../new; rm ../old; mkdir -p ../d && echo x > ../d/f"]);
    req.root_layers = vec![base_id.clone()];
    req.workdir = "/work".into();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let out = runner
        .run(req, &mut |s, b| match s {
            Stream::Stdout => stdout.extend_from_slice(b),
            Stream::Stderr => stderr.extend_from_slice(b),
        })
        .unwrap();
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"hi\nkept");
    assert_eq!(stderr, b"oops\n");
    let changes = out.changes.unwrap();
    assert_eq!(changes.removals, Removals::Listed { removed: vec!["old".into()], opaque: vec![] });
    let layer = store.take_step_layer(changes, &[base_id]).unwrap();
    let names: Vec<_> = entries(&read(&*store, &layer.id)).into_iter().map(|e| e.0).collect();
    assert_eq!(names, ["d/", "d/f", "new", ".wh.old", "work/"]);

    let out = runner.run(request(&["/bin/sh", "-c", "exit 3"]), &mut |_, _| {}).unwrap();
    assert_eq!(out.exit_code, 3);
    assert!(out.changes.is_none());
}

// ---- A small build driven through the plug-in points ----

/// One step of a hand-made plan.
enum PlanStep {
    Run(RunStep),
    /// A config-only step: ENV and the like.
    Config { instruction: String, change: String },
}

struct Built {
    image: Digest,
    hits: usize,
}

/// What a planner and driver will do, at the smallest: key each step, take
/// hits from the cache, run the misses, record the image.
fn build(
    cache: &StepCache,
    store: &dyn LayerStore,
    source: &dyn ImageSource,
    runner: &dyn StepRunner,
    from: &str,
    steps: &[PlanStep],
) -> Built {
    let base = source.resolve(from, &amd64()).unwrap();
    let mut layers = Vec::new();
    for blob in &base.layers {
        let id = match store.find_layer(&blob.diff_id).unwrap() {
            Some(id) => id,
            None => store.import_layer(&blob.diff_id, &mut |w| source.fetch_layer(&base, blob, w)).unwrap(),
        };
        layers.push(id);
    }
    let mut key = stage_key(&StageBase::Image {
        config_digest: base.config_digest.clone(),
        platform: "linux/amd64".into(),
    });
    let mut changes = Vec::new();
    let mut hits = 0;
    for step in steps {
        let input = match step {
            PlanStep::Run(r) => StepInput::Run(r.clone()),
            PlanStep::Config { instruction, .. } => StepInput::Other { instruction: instruction.clone() },
        };
        key = step_key(&key, &input);
        if let Some(hit) = cache.lookup(&key, store).unwrap() {
            hits += 1;
            layers.extend(hit.layer);
            changes.push(hit.entry.config_change);
            continue;
        }
        let entry = match step {
            PlanStep::Run(r) => {
                let req = StepRequest {
                    root_layers: layers.clone(),
                    argv: r.argv.clone(),
                    env: r.env.clone(),
                    user: r.user.clone(),
                    workdir: r.workdir.clone(),
                    network: Network::Default,
                    mounts: vec![],
                    hostname: String::new(),
                    ulimits: vec![],
                    cancel: Default::default(),
                    insecure: false,
                };
                let out = runner.run(req, &mut |_, _| {}).unwrap();
                assert_eq!(out.exit_code, 0);
                let layer = store.take_step_layer(out.changes.unwrap(), &layers).unwrap();
                let diff_id = store.diff_id(&layer.id).unwrap();
                layers.push(layer.id);
                CacheEntry { layer: Some(diff_id), config_change: String::new() }
            }
            PlanStep::Config { change, .. } => CacheEntry { layer: None, config_change: change.clone() },
        };
        changes.push(entry.config_change.clone());
        cache.record(key, entry).unwrap();
    }
    let diff_ids: Vec<String> = layers.iter().map(|l| format!("\"{}\"", store.diff_id(l).unwrap())).collect();
    let config = format!(
        r#"{{"config":{{"Env":[{}]}},"rootfs":{{"type":"layers","diff_ids":[{}]}}}}"#,
        changes.iter().filter(|c| !c.is_empty()).map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(","),
        diff_ids.join(",")
    );
    let image = store.record_image(ImageRecord { config: config.into_bytes(), layers, names: vec!["app:latest".into()] }).unwrap();
    Built { image, hits }
}

#[test]
fn a_rebuild_with_nothing_changed_runs_nothing() {
    let dir = TempDir::new("e2e");
    write_layout(&dir.path().join("layout"), &[test_image("base:1", amd64(), true)], None);
    let source = OciLayout::open(&dir.path().join("layout"));
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let cache_file = dir.path().join("steps");
    let runner = FakeRunner::new(&dir.path().join("work"));
    let argv = ["/bin/sh", "-c", "echo hi > /hello"];
    runner.script(&argv, Script { files: vec![("hello".into(), b"hi\n".to_vec())], ..Script::default() });
    let plan = [
        PlanStep::Run(RunStep {
            instruction: "RUN echo hi > /hello".into(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            env: vec!["PATH=/usr/bin:/bin".into()],
            user: String::new(),
            workdir: "/".into(),
            hostname: String::new(),
            network: "default".into(),
            mounts: vec![],
        }),
        PlanStep::Config { instruction: "ENV GREETING=hi".into(), change: "GREETING=hi".into() },
    ];

    let first = build(&StepCache::open(&cache_file).unwrap(), &store, &source, &runner, "base:1", &plan);
    assert_eq!((first.hits, runner.calls()), (0, 1));
    let rec = store.image(&first.image).unwrap();
    assert_eq!(rec["layers"].as_array().unwrap().len(), 3);

    // As after an engine restart: the cache is read back from its file.
    let second = build(&StepCache::open(&cache_file).unwrap(), &store, &source, &runner, "base:1", &plan);
    assert_eq!(second.hits, 2);
    assert_eq!(runner.calls(), 1, "no step ran again");
    assert_eq!(second.image, first.image);

    // The store lost the RUN's layer: that hit is no longer one.
    let run_layer = store.diff_id(&LayerId(rec["layers"][2].as_str().unwrap().into())).unwrap();
    store.forget_layer(&run_layer);
    let third = build(&StepCache::open(&cache_file).unwrap(), &store, &source, &runner, "base:1", &plan);
    assert_eq!((third.hits, runner.calls()), (1, 2));
    assert_eq!(third.image, first.image);
}

/// A time of 0 in a layer is 0 in the view a step runs on, as BuildKit's
/// unpack keeps it; the tar crate alone makes it 1.
#[test]
fn a_zero_time_in_a_layer_stays_zero_in_the_view() {
    use std::os::unix::fs::MetadataExt as _;
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind, data, mtime) in [("f", tar::EntryType::Regular, &b"x"[..], 0u64), ("l", tar::EntryType::Symlink, b"", 0), ("g", tar::EntryType::Regular, b"y", 5)] {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        // Owners as every layer has them (a new header leaves the fields
        // empty, which the tar crate refuses when root unpacks with owners).
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(mtime);
        h.set_size(data.len() as u64);
        if kind == tar::EntryType::Symlink {
            h.set_link_name("f").unwrap();
        }
        h.set_cksum();
        b.append_data(&mut h, name, data).unwrap();
    }
    let bytes = b.into_inner().unwrap();
    let dir = TempDir::new("zero-time");
    kiri_forge::ports::apply_layer(dir.path(), &bytes[..]).unwrap();
    let t = |p: &str| fs::symlink_metadata(dir.path().join(p)).unwrap().mtime();
    assert_eq!((t("f"), t("l"), t("g")), (0, 0, 5));
}
