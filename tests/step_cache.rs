//! The step cache: what changes a key, what must not, and that the cache
//! file survives a write cut short.

mod support;

use std::fs;

use kiri_forge::cache::{CacheEntry, CacheKey, RunStep, StageBase, StepCache, StepInput, stage_key, step_key};
use kiri_forge::ports::{Digest, LayerStore, Removals, WritableFolder};
use support::TempDir;
use support::store::DirStore;

fn base() -> CacheKey {
    stage_key(&StageBase::Image {
        config_digest: Digest::of(b"config"),
        platform: "linux/amd64".into(),
    })
}

fn run_step() -> RunStep {
    RunStep {
        instruction: "RUN make".into(),
        argv: vec!["/bin/sh".into(), "-c".into(), "make".into()],
        env: vec!["PATH=/usr/bin:/bin".into(), "V=1".into()],
        user: "app".into(),
        workdir: "/src".into(),
        hostname: String::new(),
        network: "default".into(),
        mounts: vec![],
    }
}

fn run() -> StepInput {
    StepInput::Run(run_step())
}

fn copy(files: &[u8]) -> StepInput {
    StepInput::Copy { instruction: "COPY . /src".into(), files: Digest::of(files) }
}

fn other(i: &str) -> StepInput {
    StepInput::Other { instruction: i.into() }
}

fn chain(base: CacheKey, steps: &[StepInput]) -> CacheKey {
    steps.iter().fold(base, |k, s| step_key(&k, s))
}

#[test]
fn every_run_input_changes_the_key() {
    let variants = [
        RunStep { instruction: "RUN make all".into(), ..run_step() },
        RunStep { argv: vec!["/bin/sh".into(), "-c".into(), "make all".into()], ..run_step() },
        RunStep { env: vec!["PATH=/usr/bin:/bin".into(), "V=2".into()], ..run_step() },
        RunStep { env: vec!["V=1".into(), "PATH=/usr/bin:/bin".into()], ..run_step() },
        RunStep { user: "root".into(), ..run_step() },
        RunStep { workdir: "/".into(), ..run_step() },
        RunStep { hostname: "other".into(), ..run_step() },
        RunStep { network: "none".into(), ..run_step() },
        RunStep { mounts: vec!["type=cache,target=/root/.cache".into()], ..run_step() },
    ];
    let mut seen = vec![step_key(&base(), &run())];
    for v in variants {
        let k = step_key(&base(), &StepInput::Run(v.clone()));
        assert!(!seen.contains(&k), "{v:?} gave a key already seen");
        seen.push(k);
    }
}

#[test]
fn the_parent_and_the_base_change_the_key() {
    let a = stage_key(&StageBase::Image {
        config_digest: Digest::of(b"a"),
        platform: "linux/amd64".into(),
    });
    let b = stage_key(&StageBase::Image {
        config_digest: Digest::of(b"b"),
        platform: "linux/amd64".into(),
    });
    let a_arm = stage_key(&StageBase::Image {
        config_digest: Digest::of(b"a"),
        platform: "linux/arm64".into(),
    });
    let s1 = stage_key(&StageBase::Scratch { platform: "linux/amd64".into() });
    let s2 = stage_key(&StageBase::Scratch { platform: "linux/arm64".into() });
    let all = [a, b, a_arm, s1, s2];
    for (i, x) in all.iter().enumerate() {
        for y in &all[i + 1..] {
            assert_ne!(x, y);
        }
    }
    assert_ne!(step_key(&a, &run()), step_key(&b, &run()));
    assert_ne!(step_key(&a, &other("ENV A=1")), step_key(&b, &other("ENV A=1")));
}

#[test]
fn copy_keys_follow_the_selected_files_and_the_source_stage() {
    assert_ne!(step_key(&base(), &copy(b"one")), step_key(&base(), &copy(b"two")));
    let copy_dest = StepInput::Copy { instruction: "COPY . /other".into(), files: Digest::of(b"one") };
    assert_ne!(step_key(&base(), &copy(b"one")), step_key(&base(), &copy_dest));

    let s1 = chain(base(), &[run()]);
    let s2 = chain(base(), &[other("ENV X=1"), run()]);
    let from = |source| StepInput::CopyFrom { instruction: "COPY --from=build /out /out".into(), source };
    assert_ne!(step_key(&base(), &from(s1)), step_key(&base(), &from(s2)));
    // Same instruction text and a key that happens to equal the files
    // digest's bytes must still not collide across kinds.
    let other_kind = StepInput::Other { instruction: "COPY --from=build /out /out".into() };
    assert_ne!(step_key(&base(), &from(s1)), step_key(&base(), &other_kind));
}

#[test]
fn a_step_with_no_layer_still_feeds_the_chain() {
    // The COPY's own inputs are the same; only the ENV before it differs.
    let a = chain(base(), &[other("ENV A=1"), copy(b"files")]);
    let b = chain(base(), &[other("ENV A=2"), copy(b"files")]);
    assert_ne!(a, b);
    let without = chain(base(), &[copy(b"files")]);
    assert_ne!(a, without);
}

#[test]
fn what_must_not_change_the_key_does_not() {
    // Built twice from separate values: no address, time or order of
    // construction gets in.
    assert_eq!(chain(base(), &[run(), copy(b"x"), other("CMD [\"a\"]")]), chain(base(), &[run(), copy(b"x"), other("CMD [\"a\"]")]));

    // A build arg overridden by an ENV constant: the ARG line takes part by
    // name only and the RUN sees the constant, so the arg's value is not an
    // input anywhere.
    let with_arg = |_value: &str| {
        chain(base(), &[other("ARG V"), other("ENV V=const"), StepInput::Run(RunStep { env: vec!["V=const".into()], ..run_step() })])
    };
    assert_eq!(with_arg("1"), with_arg("2"));

    // The base is its config digest: two references to the same config
    // (a tag and a digest, or another index) are one base.
    let d = Digest::of(b"same config");
    assert_eq!(
        stage_key(&StageBase::Image {
            config_digest: d.clone(),
            platform: "linux/amd64".into(),
        }),
        stage_key(&StageBase::Image {
            config_digest: d,
            platform: "linux/amd64".into(),
        })
    );
}

#[test]
fn fields_do_not_run_into_each_other() {
    let argv = |a: &[&str]| StepInput::Run(RunStep { argv: a.iter().map(|s| s.to_string()).collect(), ..run_step() });
    assert_ne!(step_key(&base(), &argv(&["a b"])), step_key(&base(), &argv(&["a", "b"])));
    assert_ne!(step_key(&base(), &argv(&["ab", ""])), step_key(&base(), &argv(&["a", "b"])));
    let env = |e: &[&str]| StepInput::Run(RunStep { env: e.iter().map(|s| s.to_string()).collect(), ..run_step() });
    assert_ne!(step_key(&base(), &env(&["A=1", "B=2"])), step_key(&base(), &env(&["A=1B=2"])));
    // A value moving from one field to the next.
    let uw = |u: &str, w: &str| StepInput::Run(RunStep { user: u.into(), workdir: w.into(), ..run_step() });
    assert_ne!(step_key(&base(), &uw("ab", "/")), step_key(&base(), &uw("a", "b/")));
}

/// A store holding one real layer, and its diff_id.
fn store_with_layer(dir: &TempDir) -> (DirStore, Digest) {
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let upper = dir.path().join("upper");
    fs::create_dir_all(&upper).unwrap();
    fs::write(upper.join("hello"), b"hi\n").unwrap();
    let layer = store.take_step_layer(WritableFolder { path: upper, removals: Removals::Listed { removed: vec![], opaque: vec![] } }, &[]).unwrap();
    let d = store.diff_id(&layer.id).unwrap();
    (store, d)
}

#[test]
fn records_come_back_after_reopening() {
    let dir = TempDir::new("cache-reopen");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k1 = step_key(&base(), &run());
    let k2 = step_key(&k1, &other("ENV A=\"x y\"\nB"));
    {
        let cache = StepCache::open(&path).unwrap();
        assert!(cache.lookup(&k1, &store).unwrap().is_none());
        cache.record(k1, CacheEntry { layer: Some(layer.clone()), config_change: "{\"x\":1}".into() }).unwrap();
        cache.record(k2, CacheEntry { layer: None, config_change: "Env: \"A=x y\"\n\ttab".into() }).unwrap();
    }
    let cache = StepCache::open(&path).unwrap();
    assert_eq!(cache.len(), 2);
    let hit = cache.lookup(&k1, &store).unwrap().expect("hit");
    assert_eq!(hit.entry.layer.as_ref(), Some(&layer));
    assert_eq!(hit.layer, store.find_layer(&layer).unwrap());
    let hit2 = cache.lookup(&k2, &store).unwrap().expect("no-layer hit");
    assert_eq!(hit2.entry.config_change, "Env: \"A=x y\"\n\ttab");
    assert_eq!(hit2.layer, None);
}

#[test]
fn a_hit_needs_the_layer_to_still_exist() {
    let dir = TempDir::new("cache-gone");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k = step_key(&base(), &run());
    let cache = StepCache::open(&path).unwrap();
    cache.record(k, CacheEntry { layer: Some(layer.clone()), config_change: String::new() }).unwrap();
    store.forget_layer(&layer);
    assert!(cache.lookup(&k, &store).unwrap().is_none());
    // The stale entry is gone for good, not only for this lookup.
    assert!(cache.is_empty());
}

#[test]
fn a_write_cut_short_leaves_the_old_cache() {
    let dir = TempDir::new("cache-torn");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k1 = step_key(&base(), &run());
    let k2 = step_key(&k1, &other("ENV A=1"));
    let cache = StepCache::open(&path).unwrap();
    cache.record(k1, CacheEntry { layer: Some(layer.clone()), config_change: "one".into() }).unwrap();
    let good = fs::read(&path).unwrap();

    // A crash in the middle of the next write: half a temp file, never renamed.
    let tmp = cache.temp_path();
    let mut torn = good.clone();
    torn.extend_from_slice(b"deadbeef");
    torn.truncate(torn.len() / 2);
    fs::write(&tmp, &torn).unwrap();
    drop(cache);

    let cache = StepCache::open(&path).unwrap();
    assert!(!tmp.exists(), "the leftover temp file is cleaned up");
    assert_eq!(cache.len(), 1);
    assert!(cache.lookup(&k1, &store).unwrap().is_some());
    cache.record(k2, CacheEntry { layer: None, config_change: "two".into() }).unwrap();
    assert_eq!(StepCache::open(&path).unwrap().len(), 2);
}

#[test]
fn a_damaged_cache_file_is_an_empty_cache() {
    let dir = TempDir::new("cache-damaged");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k = step_key(&base(), &run());
    let cache = StepCache::open(&path).unwrap();
    cache.record(k, CacheEntry { layer: Some(layer), config_change: "x".into() }).unwrap();
    drop(cache);
    let mut bytes = fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let cache = StepCache::open(&path).unwrap();
    assert!(cache.is_empty());
    assert!(cache.lookup(&k, &store).unwrap().is_none());
    fs::write(&path, b"").unwrap();
    assert!(StepCache::open(&path).unwrap().is_empty());
}

#[test]
fn stages_recording_at_once_lose_nothing() {
    let dir = TempDir::new("cache-threads");
    let path = dir.path().join("steps");
    let cache = StepCache::open(&path).unwrap();
    std::thread::scope(|s| {
        for t in 0..4 {
            let cache = &cache;
            s.spawn(move || {
                for i in 0..10 {
                    let k = step_key(&base(), &other(&format!("ENV T{t}={i}")));
                    cache.record(k, CacheEntry { layer: None, config_change: format!("{t}/{i}") }).unwrap();
                }
            });
        }
    });
    assert_eq!(StepCache::open(&path).unwrap().len(), 40);
}

// ---- Damage is detected, repaired and reported ----

use kiri_forge::cache::Lookup;

#[test]
fn a_damaged_cache_file_is_reset_and_says_so() {
    for how in ["flip", "truncate", "garbage", "empty"] {
        let dir = TempDir::new("cache-reset");
        let (store, layer) = store_with_layer(&dir);
        let path = dir.path().join("steps");
        let k = step_key(&base(), &run());
        let cache = StepCache::open(&path).unwrap();
        assert_eq!(cache.take_open_note(), None, "a missing file is no damage");
        cache.record(k, CacheEntry { layer: Some(layer), config_change: "x".into() }).unwrap();
        drop(cache);
        assert_eq!(StepCache::open(&path).unwrap().take_open_note(), None, "{how}: a whole file is no damage");
        let mut bytes = fs::read(&path).unwrap();
        match how {
            "flip" => {
                let mid = bytes.len() / 2;
                bytes[mid] ^= 1;
            }
            "truncate" => bytes.truncate(bytes.len() - 10),
            "garbage" => bytes = b"\x00\x01garbage\xff".to_vec(),
            _ => bytes.clear(),
        }
        fs::write(&path, &bytes).unwrap();
        let cache = StepCache::open(&path).unwrap();
        assert!(cache.is_empty(), "{how}");
        let note = cache.take_open_note().unwrap_or_else(|| panic!("{how}: the reset is reported"));
        assert!(note.contains("step cache") && note.contains("reset"), "{how}: {note}");
        assert_eq!(cache.take_open_note(), None, "{how}: reported once");
        assert!(matches!(cache.lookup_checked(&k, &store).unwrap(), Lookup::Miss), "{how}");
        // The next record writes a whole file again.
        cache.record(k, CacheEntry { layer: None, config_change: "y".into() }).unwrap();
        let again = StepCache::open(&path).unwrap();
        assert_eq!((again.len(), again.take_open_note()), (1, None), "{how}");
    }
}

/// A version-1 file was written by a Kiri whose amd64 steps on Apple
/// silicon kept Rosetta's folder in their layers: its entries are not
/// used, the build says why, and the file is rebuilt.
#[test]
fn a_cache_file_from_an_older_kiri_is_an_empty_cache_and_says_so() {
    let dir = TempDir::new("cache-v1");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k = step_key(&base(), &run());
    let body = format!("kiri-build step cache 1\n{k} {} {}\n", layer.as_str(), "78");
    let sum = sha256_hex(body.as_bytes());
    fs::write(&path, format!("{body}sum {sum}\n")).unwrap();
    let cache = StepCache::open(&path).unwrap();
    assert!(cache.is_empty());
    assert!(matches!(cache.lookup_checked(&k, &store).unwrap(), Lookup::Miss));
    assert_eq!(cache.take_open_note().as_deref(), Some("step cache from an older Kiri: rebuilding"));
    assert_eq!(cache.take_open_note(), None, "said once");
    cache.record(k, CacheEntry { layer: None, config_change: "y".into() }).unwrap();
    let again = StepCache::open(&path).unwrap();
    assert_eq!((again.len(), again.take_open_note()), (1, None), "the new file is this version's");
}

#[test]
fn a_hit_whose_layer_is_missing_is_dropped_with_its_reason() {
    let dir = TempDir::new("cache-missing-why");
    let (store, layer) = store_with_layer(&dir);
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let k = step_key(&base(), &run());
    cache.record(k, CacheEntry { layer: Some(layer.clone()), config_change: String::new() }).unwrap();
    assert!(matches!(cache.lookup_checked(&k, &store).unwrap(), Lookup::Hit(_)));
    store.forget_layer(&layer);
    match cache.lookup_checked(&k, &store).unwrap() {
        Lookup::Dropped(why) => assert!(why.contains(layer.as_str()), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(cache.is_empty());
    assert!(matches!(cache.lookup_checked(&k, &store).unwrap(), Lookup::Miss));
}

#[test]
fn a_hit_whose_layer_is_damaged_is_dropped() {
    for truncate in [false, true] {
        let dir = TempDir::new("cache-damaged-layer");
        let (store, layer) = store_with_layer(&dir);
        let path = dir.path().join("steps");
        let cache = StepCache::open(&path).unwrap();
        let k = step_key(&base(), &run());
        cache.record(k, CacheEntry { layer: Some(layer.clone()), config_change: String::new() }).unwrap();
        store.damage_layer(&layer, truncate);
        match cache.lookup_checked(&k, &store).unwrap() {
            Lookup::Dropped(why) => assert!(why.contains(layer.as_str()), "{why}"),
            other => panic!("truncate={truncate}: a damaged layer is no hit: {other:?}"),
        }
        assert!(StepCache::open(&path).unwrap().is_empty(), "the drop is on disk too");
    }
}

// ---- What prune and df see of the step cache ----

fn layer_digest(n: u8) -> Digest {
    Digest::of(&[n])
}

/// Every entry is listed with when it was last recorded or hit; a file of
/// the version before reads, its entries with no time until used.
#[test]
fn records_list_every_entry_and_when_it_was_last_used() {
    let dir = TempDir::new("cache-records");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k1 = step_key(&base(), &run());
    let k2 = step_key(&k1, &other("ENV A=1"));
    // A version-2 file, as the Kiri before this one wrote it.
    let body = format!("kiri-build step cache 2\n{k1} {} {}\n{k2} - 78\n", layer.as_str(), "79");
    fs::write(&path, format!("{body}sum {}\n", sha256_hex(body.as_bytes()))).unwrap();
    let cache = StepCache::open(&path).unwrap();
    assert_eq!(cache.take_open_note(), None, "a version-2 file is no damage");
    let records = cache.records();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.last_used.is_none()), "{records:?}");
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(cache.lookup(&k1, &store).unwrap().is_some());
    let used = |c: &StepCache, k: CacheKey| c.records().into_iter().find(|r| r.key == k).and_then(|r| r.last_used);
    assert!(used(&cache, k1).is_some_and(|t| t >= before), "a hit is a use");
    assert_eq!(used(&cache, k2), None);
    // Written with the next write, never by a hit alone.
    let k3 = step_key(&k2, &other("ENV B=1"));
    cache.record(k3, CacheEntry { layer: None, config_change: "c".into() }).unwrap();
    drop(cache);
    let cache = StepCache::open(&path).unwrap();
    assert!(used(&cache, k1).is_some_and(|t| t >= before));
    assert!(used(&cache, k3).is_some_and(|t| t >= before));
    assert_eq!(used(&cache, k2), None);
    assert!(fs::read_to_string(&path).unwrap().starts_with("kiri-build step cache 3\n"));
}

/// A layer the cache names no more is listed as retired, across a
/// reopen, until it is forgotten; one an entry names again is not.
#[test]
fn layers_the_cache_stops_naming_are_retired_until_forgotten() {
    let dir = TempDir::new("cache-retired");
    let path = dir.path().join("steps");
    let (a, b, c) = (step_key(&base(), &run()), step_key(&base(), &other("ENV A=1")), step_key(&base(), &other("ENV B=1")));
    let cache = StepCache::open(&path).unwrap();
    cache.record(a, CacheEntry { layer: Some(layer_digest(1)), config_change: "a".into() }).unwrap();
    cache.record(b, CacheEntry { layer: Some(layer_digest(2)), config_change: "b".into() }).unwrap();
    cache.record(c, CacheEntry { layer: Some(layer_digest(2)), config_change: "c".into() }).unwrap();
    assert!(cache.retired().is_empty());
    // Replaced: the old layer is retired.
    cache.record(a, CacheEntry { layer: Some(layer_digest(3)), config_change: "a2".into() }).unwrap();
    assert_eq!(cache.retired(), [layer_digest(1)]);
    // Removed: its layer is retired only once no entry names it.
    assert_eq!(cache.remove(&[b]).unwrap(), [b]);
    assert_eq!(cache.retired(), [layer_digest(1)], "layer 2 is still named by c");
    assert_eq!(cache.remove(&[c, c, step_key(&c, &run())]).unwrap(), [c], "only keys it had");
    assert_eq!(cache.retired(), [layer_digest(1), layer_digest(2)]);
    drop(cache);
    let cache = StepCache::open(&path).unwrap();
    assert_eq!(cache.retired(), [layer_digest(1), layer_digest(2)], "kept across a reopen");
    assert_eq!(cache.len(), 1);
    // Named again: not retired.
    cache.record(b, CacheEntry { layer: Some(layer_digest(2)), config_change: "b".into() }).unwrap();
    assert_eq!(cache.retired(), [layer_digest(1)]);
    cache.forget_retired(&[layer_digest(1)]).unwrap();
    assert!(cache.retired().is_empty());
    assert!(StepCache::open(&path).unwrap().retired().is_empty());
}

/// The layer of a result another build recorded first is no entry's:
/// retired, so prune can take it.
#[test]
fn a_result_recorded_second_retires_its_layer() {
    let dir = TempDir::new("cache-second");
    let (store, layer) = store_with_layer(&dir);
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let k = step_key(&base(), &run());
    let first = CacheEntry { layer: Some(layer.clone()), config_change: "first".into() };
    cache.record(k, first.clone()).unwrap();
    let kept = cache.record_first(k, CacheEntry { layer: Some(layer_digest(9)), config_change: "second".into() }, &store).unwrap();
    assert_eq!(kept, first);
    assert_eq!(cache.retired(), [layer_digest(9)]);
}

/// The kill tests run the write in a child process (this test binary again,
/// one test selected) that dies at the kill point, then look at what it left.
#[cfg(feature = "fault-inject")]
mod kill_points {
    use super::*;
    use std::process::Command;

    const CHILD: &str = "KIRI_TEST_CACHE_CHILD";

    fn in_child(dir: &std::path::Path, test: &str, point: &str) {
        let st = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("kill_points::{test}"), "--test-threads=1", "--nocapture"])
            .env(CHILD, dir)
            .env("KIRI_TEST_FAULT", point)
            .status()
            .unwrap();
        // Killed by the point, not ended by a panic or by running through.
            assert_eq!(std::os::unix::process::ExitStatusExt::signal(&st), Some(6), "the child died at {point}: {st}");
    }

    fn key(i: u32) -> CacheKey {
        step_key(&base(), &other(&format!("ENV K={i}")))
    }

    #[test]
    fn child_records() {
        let Some(dir) = std::env::var_os(CHILD) else { return };
        let cache = StepCache::open(&std::path::Path::new(&dir).join("steps")).unwrap();
        cache.record(key(2), CacheEntry { layer: None, config_change: "two".into() }).unwrap();
        unreachable!("the kill point was not reached");
    }

    #[test]
    fn child_records_deferred() {
        let Some(dir) = std::env::var_os(CHILD) else { return };
        let cache = StepCache::open(&std::path::Path::new(&dir).join("steps")).unwrap();
        cache.set_deferred_durability(true);
        cache.record(key(2), CacheEntry { layer: None, config_change: "two".into() }).unwrap();
        if std::env::var("KIRI_TEST_FAULT").as_deref() == Ok("before-flush") {
            assert_eq!(cache.sync_count(), 0);
            std::process::abort();
        }
        unreachable!("the kill point was not reached");
    }

    #[test]
    fn a_kill_at_any_point_of_a_cache_write_leaves_a_whole_cache() {
        if std::env::var_os(CHILD).is_some() {
            return;
        }
        for (point, has_new) in [("cache-tmp", false), ("cache-renamed", true)] {
            let dir = TempDir::new("cache-kill");
            let path = dir.path().join("steps");
            StepCache::open(&path).unwrap().record(key(1), CacheEntry { layer: None, config_change: "one".into() }).unwrap();
            in_child(dir.path(), "child_records", point);
            let cache = StepCache::open(&path).unwrap();
            assert_eq!(cache.take_open_note(), None, "{point}: the file is whole");
            assert!(!cache.temp_path().exists(), "{point}: the temp file is gone");
            assert_eq!(cache.len(), if has_new { 2 } else { 1 }, "{point}");
        }
    }

    #[test]
    fn a_kill_at_any_point_or_before_flush_in_deferred_mode_leaves_a_whole_cache() {
        if std::env::var_os(CHILD).is_some() {
            return;
        }
        for (point, has_new) in [("cache-tmp", false), ("cache-renamed", true), ("before-flush", true)] {
            let dir = TempDir::new("cache-kill-deferred");
            let path = dir.path().join("steps");
            StepCache::open(&path).unwrap().record(key(1), CacheEntry { layer: None, config_change: "one".into() }).unwrap();
            in_child(dir.path(), "child_records_deferred", point);
            let cache = StepCache::open(&path).unwrap();
            assert_eq!(cache.take_open_note(), None, "{point}: the file is whole");
            assert!(!cache.temp_path().exists(), "{point}: the temp file is gone");
            assert_eq!(cache.len(), if has_new { 2 } else { 1 }, "{point}");
        }
    }
}

/// The sum line of a cache file, as the cache writes it.
fn sha256_hex(b: &[u8]) -> String {
    <sha2::Sha256 as sha2::Digest>::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn entry(layer: &Digest) -> CacheEntry {
    CacheEntry { layer: Some(layer.clone()), config_change: "x".into() }
}

#[test]
fn by_default_every_write_syncs_the_file_and_its_folder() {
    let dir = TempDir::new("cache-sync-default");
    let (_store, layer) = store_with_layer(&dir);
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    assert_eq!(cache.sync_count(), 0);
    cache.record(step_key(&base(), &run()), entry(&layer)).unwrap();
    assert_eq!(cache.sync_count(), 2);
    cache.record(step_key(&base(), &other("ENV A=1")), entry(&layer)).unwrap();
    assert_eq!(cache.sync_count(), 4);
    // Nothing is left to flush in the default mode.
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 4);
}

#[test]
fn deferred_writes_do_not_sync_and_flush_syncs_once() {
    let dir = TempDir::new("cache-sync-deferred");
    let (_store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let cache = StepCache::open(&path).unwrap();
    cache.set_deferred_durability(true);
    for i in 0..5 {
        cache.record(step_key(&base(), &other(&format!("ENV A={i}"))), entry(&layer)).unwrap();
    }
    assert_eq!(cache.sync_count(), 0, "no fsync per step");
    // The file is whole and readable meanwhile.
    assert_eq!(StepCache::open(&path).unwrap().len(), 5);
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 2, "one fsync of the file, one of its folder");
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 2, "a second flush with nothing new does nothing");
    cache.record(step_key(&base(), &run()), entry(&layer)).unwrap();
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 4);
}

#[test]
fn a_torn_deferred_record_resets_to_empty_and_a_hit_is_checked_against_the_store() {
    let dir = TempDir::new("cache-deferred-torn");
    let (store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let k = step_key(&base(), &run());
    let cache = StepCache::open(&path).unwrap();
    cache.set_deferred_durability(true);
    cache.record(k, entry(&layer)).unwrap();
    // A crash before the flush may leave a rename without its data: cut the file short.
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    drop(cache);
    let cache = StepCache::open(&path).unwrap();
    assert!(cache.is_empty(), "a torn record fails its sum and is an empty cache");
    assert!(cache.take_open_note().is_some());
    assert!(cache.lookup(&k, &store).unwrap().is_none());

    // A whole record naming a layer the store lost across a boot is dropped, never used.
    cache.set_deferred_durability(true);
    cache.record(k, entry(&layer)).unwrap();
    drop(cache);
    store.forget_layer(&layer);
    let reopened = StepCache::open(&path).unwrap();
    assert_eq!(reopened.len(), 1);
    assert!(matches!(reopened.lookup_checked(&k, &store).unwrap(), Lookup::Dropped(_)));
    assert!(reopened.is_empty());
}

#[test]
fn an_empty_or_zeroed_record_resets_to_empty_and_says_so() {
    // After a power cut with the temp file not fsynced, the renamed file is
    // typically 0 bytes long or full of NULs.
    for (name, bytes) in [("empty", Vec::new()), ("zeroed", vec![0u8; 4096])] {
        let dir = TempDir::new(&format!("cache-{name}"));
        let path = dir.path().join("steps");
        fs::write(&path, &bytes).unwrap();
        let cache = StepCache::open(&path).expect("no error");
        assert!(cache.is_empty(), "{name}");
        assert!(cache.take_open_note().is_some(), "{name}: the reset is said");
    }
}

#[test]
fn a_durable_write_after_deferred_ones_clears_what_was_waiting_for_a_flush() {
    let dir = TempDir::new("cache-sync-toggle");
    let (_store, layer) = store_with_layer(&dir);
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    cache.set_deferred_durability(true);
    cache.record(step_key(&base(), &run()), entry(&layer)).unwrap();
    // Turning it off does not flush by itself; the next durable write syncs the whole book.
    cache.set_deferred_durability(false);
    assert_eq!(cache.sync_count(), 0);
    cache.record(step_key(&base(), &other("ENV A=1")), entry(&layer)).unwrap();
    assert_eq!(cache.sync_count(), 2);
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 2, "nothing was left to flush");
}

#[test]
fn turning_deferred_off_then_flushing_syncs_pending_writes_and_toggling_mid_build_stays_sound() {
    let dir = TempDir::new("cache-sync-toggle-flush");
    let (_store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let cache = StepCache::open(&path).unwrap();

    // Deferred write -> turn off -> flush directly with no further write.
    cache.set_deferred_durability(true);
    cache.record(step_key(&base(), &run()), entry(&layer)).unwrap();
    cache.set_deferred_durability(false);
    assert_eq!(cache.sync_count(), 0);
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 2, "flush syncs the pending deferred write");
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 2);

    // Durable write -> turn deferred back on mid-build -> deferred write -> flush.
    cache.record(step_key(&base(), &other("ENV A=1")), entry(&layer)).unwrap();
    assert_eq!(cache.sync_count(), 4);
    cache.set_deferred_durability(true);
    cache.record(step_key(&base(), &other("ENV A=2")), entry(&layer)).unwrap();
    assert_eq!(cache.sync_count(), 4);
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 6);
    assert_eq!(StepCache::open(&path).unwrap().len(), 3);
}

#[test]
fn flush_handles_missing_file_and_keeps_dirty_set_when_sync_fails() {
    let dir = TempDir::new("cache-flush-errors");
    let (_store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let cache = StepCache::open(&path).unwrap();
    cache.set_deferred_durability(true);

    // Missing file on flush: syncs the folder and clears dirty.
    cache.record(step_key(&base(), &run()), entry(&layer)).unwrap();
    fs::remove_file(&path).unwrap();
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 1, "folder synced when file was removed");
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 1, "dirty was cleared");

    // Non-NotFound error (symlink loop) keeps dirty set so a retry syncs the restored file.
    cache.record(step_key(&base(), &other("ENV B=1")), entry(&layer)).unwrap();
    let saved = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&path, &path).unwrap();
    assert!(cache.flush().is_err(), "ELOOP propagates");
    assert_eq!(cache.sync_count(), 1);
    fs::remove_file(&path).unwrap();
    fs::write(&path, &saved).unwrap();
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), 3, "retry syncs file and folder because dirty stayed set");
}

#[test]
fn concurrent_deferred_writes_and_flushes_keep_every_recorded_step() {
    let dir = TempDir::new("cache-concurrent-flush");
    let (_store, layer) = store_with_layer(&dir);
    let path = dir.path().join("steps");
    let cache = StepCache::open(&path).unwrap();
    cache.set_deferred_durability(true);

    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..2 {
            let c = &cache;
            let done = &done;
            s.spawn(move || {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    c.flush().unwrap();
                    std::thread::yield_now();
                }
            });
        }
        let mut writers = Vec::new();
        for w in 0..4u32 {
            let c = &cache;
            let l = layer.clone();
            writers.push(s.spawn(move || {
                for i in 0..20u32 {
                    let k = step_key(&base(), &other(&format!("ENV W={w}_{i}")));
                    c.record(k, entry(&l)).unwrap();
                }
            }));
        }
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });

    cache.flush().unwrap();
    let after = cache.sync_count();
    cache.flush().unwrap();
    assert_eq!(cache.sync_count(), after, "nothing left unsynced after final flush");
    assert_eq!(StepCache::open(&path).unwrap().len(), 80);
}
