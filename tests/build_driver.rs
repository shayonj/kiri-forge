//! The build driver end to end, on the local implementation of the plug-in
//! points: no engine, steps scripted.

mod support;

use std::fs;
use std::io::Read as _;

use kiri_forge::build::{self, BuildError, Event, Options, Outcome, Plain, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::ports::{Digest, LayerId, LayerStore, Platform, Stream};
use support::TempDir;
use support::oci::{OciLayout, TestImage, write_layout};
use support::runner::{FakeRunner, Script};
use support::store::DirStore;

fn amd64() -> Platform {
    Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() }
}

fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(if name.ends_with('/') { 0o755 } else { 0o644 });
        h.set_mtime(1_700_000_000);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(if name.ends_with('/') { tar::EntryType::Directory } else { tar::EntryType::Regular });
        b.append_data(&mut h, name, *data).unwrap();
    }
    b.into_inner().unwrap()
}

fn base(name: &str) -> TestImage {
    TestImage {
        name: name.into(),
        platform: amd64(),
        layers: vec![tar_of(&[("etc/", b""), ("etc/passwd", b"root:x:0:0::/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n"), ("etc/group", b"root:x:0:\napp:x:1000:\n")]), tar_of(&[("bin/", b""), ("bin/sh", b"#!\n")])],
        gzip: true,
        env: vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()],
        on_build: vec![],
    }
}

/// A test engine: an OCI layout of base images, a store, a cache file, a
/// scripted runner and a context folder.
struct Bench {
    dir: TempDir,
    source: OciLayout,
    store: DirStore,
    runner: FakeRunner,
}

impl Bench {
    fn new(images: &[TestImage]) -> Bench {
        let dir = TempDir::new("driver");
        write_layout(&dir.path().join("layout"), images, None);
        let source = OciLayout::open(&dir.path().join("layout"));
        let store = DirStore::open(&dir.path().join("store")).unwrap();
        let runner = FakeRunner::new(&dir.path().join("work"));
        fs::create_dir_all(dir.path().join("ctx")).unwrap();
        fs::create_dir_all(dir.path().join("copies")).unwrap();
        Bench { dir, source, store, runner }
    }

    fn ctx(&self) -> std::path::PathBuf {
        self.dir.path().join("ctx")
    }

    fn file(&self, rel: &str, data: &[u8]) {
        let p = self.ctx().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    fn script(&self, cmd: &str, files: &[(&str, &[u8])]) {
        let argv = ["/bin/sh", "-c", cmd];
        self.runner.script(&argv, Script { files: files.iter().map(|(p, d)| (p.to_string(), d.to_vec())).collect(), ..Script::default() });
    }

    fn opts(&self) -> Options {
        Options {
            host: amd64(),
            dockerfile_name: "Dockerfile".into(),
            tags: vec!["docker.io/library/app:latest".into()],
            work: self.dir.path().join("copies"),
            ..Options::default()
        }
    }

    /// Builds; the outcome and the plain progress text.
    fn build_with(&self, dockerfile: &str, opts: &Options) -> (Result<Outcome, BuildError>, String) {
        // As after an engine restart, every build reads the cache file back.
        let cache = StepCache::open(&self.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &self.runner, store: &self.store, images: &self.source, cache: &cache };
        let mut plain = Plain::new();
        let mut text = String::new();
        let r = build::build(dockerfile.as_bytes(), &self.ctx(), opts, ports, &mut |e: Event<'_>| text.push_str(&plain.render(&e)));
        text.push_str(&plain.finish());
        (r, text)
    }

    /// As `build_with`, on another context.
    fn build_with_in(&self, dockerfile: &str, context: &std::path::Path, opts: &Options) -> (Result<Outcome, BuildError>, String) {
        let cache = StepCache::open(&self.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &self.runner, store: &self.store, images: &self.source, cache: &cache };
        let mut plain = Plain::new();
        let mut text = String::new();
        let r = build::build(dockerfile.as_bytes(), context, opts, ports, &mut |e: Event<'_>| text.push_str(&plain.render(&e)));
        text.push_str(&plain.finish());
        (r, text)
    }

    fn build(&self, dockerfile: &str) -> (build::Built, String) {
        match self.build_with(dockerfile, &self.opts()) {
            (Ok(Outcome::Built(b)), text) => (b, text),
            (other, text) => panic!("{other:?}\n{text}"),
        }
    }

    fn config(&self, id: &Digest) -> serde_json::Value {
        let rec = self.store.image(id).expect("image recorded");
        serde_json::from_str(rec["config"].as_str().unwrap()).unwrap()
    }

    fn layer_files(&self, id: &Digest, n: usize) -> Vec<(String, Vec<u8>)> {
        let rec = self.store.image(id).unwrap();
        let layer = LayerId(rec["layers"][n].as_str().unwrap().into());
        let mut tar_bytes = Vec::new();
        self.store.read_layer(&layer, &mut tar_bytes).unwrap();
        let mut a = tar::Archive::new(tar_bytes.as_slice());
        a.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = String::from_utf8(e.path_bytes().into_owned()).unwrap();
                let mut data = Vec::new();
                e.read_to_end(&mut data).unwrap();
                (name, data)
            })
            .collect()
    }
}

const APP: &str = "FROM base:1
ENV GREETING=hi
WORKDIR /app
COPY a.txt .
RUN echo hi > /hello
COPY b.txt /app/
CMD [\"sh\"]
";

fn app_bench() -> Bench {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("a.txt", b"A\n");
    b.file("b.txt", b"B\n");
    b.script("echo hi > /hello", &[("hello", b"hi\n")]);
    b
}

#[test]
fn a_small_dockerfile_builds_into_an_image() {
    let b = app_bench();
    let (built, text) = b.build(APP);
    let config = b.config(&built.id);
    assert_eq!(config["config"]["Env"][1], "GREETING=hi", "{config}");
    assert_eq!(config["config"]["WorkingDir"], "/app");
    assert_eq!(config["config"]["Cmd"], serde_json::json!(["sh"]));
    let diff_ids = config["rootfs"]["diff_ids"].as_array().unwrap();
    // Two base layers, then WORKDIR, COPY, RUN, COPY.
    assert_eq!(diff_ids.len(), 6, "{config}");
    let history = config["history"].as_array().unwrap();
    assert!(history.iter().all(|h| h["created"].is_string()), "every entry has a time: {config}");
    assert_eq!(config["created"], history.last().unwrap()["created"]);
    assert_eq!(b.layer_files(&built.id, 2), vec![("app/".to_string(), vec![])]);
    assert_eq!(b.layer_files(&built.id, 3), vec![("app/".to_string(), vec![]), ("app/a.txt".to_string(), b"A\n".to_vec())]);
    assert_eq!(b.layer_files(&built.id, 4), vec![("hello".to_string(), b"hi\n".to_vec())]);
    assert_eq!(b.runner.calls(), 1);
    assert!(built.steps.iter().all(|s| !s.cached || s.name.contains("FROM")), "{:?}", built.steps);
    assert!(text.contains("[2/5] WORKDIR /app"), "{text}");
    assert!(text.contains("[4/5] RUN echo hi > /hello"), "{text}");
    assert!(!text.contains("CACHED\n\n#7"), "{text}");
    // The RUN saw the stage's state.
    let req = &b.runner.requests()[0];
    assert_eq!(req.workdir, "/app");
    assert!(req.env.contains(&"GREETING=hi".to_string()), "{:?}", req.env);
    assert_eq!(req.root_layers.len(), 4);
}

/// The events of a build as `kind vertex name` lines.
fn events(b: &Bench, dockerfile: &str) -> (Result<Outcome, BuildError>, Vec<String>) {
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: &b.source, cache: &cache };
    let mut names = std::collections::HashMap::new();
    let mut out = Vec::new();
    let r = build::build(dockerfile.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |e: Event<'_>| {
        let line = match e {
            Event::Announce { vertex, name } => {
                names.insert(vertex, name.to_owned());
                format!("announce {vertex} {name}")
            }
            Event::Start { vertex, name } => {
                names.insert(vertex, name.to_owned());
                format!("start {vertex} {name}")
            }
            Event::Cached { vertex } => format!("cached {vertex} {}", names[&vertex]),
            Event::Done { vertex, .. } => format!("done {vertex} {}", names[&vertex]),
            Event::Error { vertex, message } => format!("error {vertex} {}: {message}", names[&vertex]),
            Event::Status { vertex, text } => format!("status {vertex} {text}"),
            Event::Log { .. } | Event::Warning { .. } => return,
        };
        out.push(line);
    });
    (r, out)
}

#[test]
fn progress_comes_in_buildkits_order() {
    let b = app_bench();
    let df = "FROM base:1\nCOPY a.txt /a\nRUN echo hi > /hello\n";
    let from = "[1/3] FROM docker.io/library/base:1@sha256:";
    // Cold: every vertex of the target announced, last first, once the
    // .dockerignore is read; each starts under its announced number.
    let (r, ev) = events(&b, df);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let at = |p: &str| ev.iter().position(|l| l.starts_with(p)).unwrap_or_else(|| panic!("no {p}: {ev:#?}"));
    let announced: Vec<&str> = ev.iter().filter(|l| l.starts_with("announce ")).map(|l| l.splitn(3, ' ').nth(2).unwrap()).collect();
    assert_eq!(announced.len(), 4, "{ev:#?}");
    assert_eq!(&announced[..3], ["[3/3] RUN echo hi > /hello", "[2/3] COPY a.txt /a", "[internal] load build context"], "{ev:#?}");
    assert!(announced[3].starts_with(from), "{ev:#?}");
    assert!(at("done 3 [internal] load .dockerignore") < at("announce "), "{ev:#?}");
    for l in ev.iter().filter(|l| l.starts_with("announce ")) {
        let (n, name) = l["announce ".len()..].split_once(' ').unwrap();
        assert!(ev.contains(&format!("start {n} {name}")), "{name} started under {n}: {ev:#?}");
    }
    // The base: resolved and done (pulled here, so never cached).
    let start_from = at(&format!("start 7 {from}"));
    assert!(ev[start_from + 1].starts_with("status 7 resolve docker.io/library/base:1@sha256:"), "{ev:#?}");
    assert!(ev[start_from + 2].starts_with("done 7 "), "{ev:#?}");
    assert!(!ev.iter().any(|l| l.starts_with("cached ")), "{ev:#?}");
    // Nothing changed: the base stays done, never cached.
    let (_, ev) = events(&b, df);
    assert!(!ev.iter().any(|l| l.starts_with("cached ") && l.contains(from)), "{ev:#?}");
    assert!(ev.iter().any(|l| l.starts_with("done ") && l.contains(from)), "{ev:#?}");
    // One changed file: the base, found in the store, is reported cached
    // once the COPY runs, before it starts.
    b.file("a.txt", b"A2\n");
    let (_, ev) = events(&b, df);
    let cached_from = ev.iter().position(|l| l.starts_with("cached ") && l.contains(from)).unwrap_or_else(|| panic!("{ev:#?}"));
    assert!(cached_from > ev.iter().position(|l| l.starts_with("done ") && l.contains(from)).unwrap(), "{ev:#?}");
    assert!(cached_from < at_of(&ev, "start ", "[2/3] COPY a.txt /a"), "{ev:#?}");
    // A COPY whose source is missing fails on its own vertex, started.
    let (r, ev) = events(&b, "FROM base:1\nCOPY missing.txt /m\nRUN echo hi > /hello\n");
    assert!(r.is_err());
    let copy = at_of(&ev, "start ", "[2/3] COPY missing.txt /m");
    assert!(ev[copy + 1].starts_with("error ") && ev[copy + 1].contains("\"/missing.txt\": not found"), "{ev:#?}");
    // The RUN after it was announced and never started.
    assert!(ev.iter().any(|l| l.starts_with("announce ") && l.ends_with("[3/3] RUN echo hi > /hello")), "{ev:#?}");
    assert!(!ev.iter().any(|l| l.starts_with("start ") && l.ends_with("[3/3] RUN echo hi > /hello")), "{ev:#?}");
}

fn at_of(ev: &[String], kind: &str, name: &str) -> usize {
    ev.iter().position(|l| l.starts_with(kind) && l.ends_with(name)).unwrap_or_else(|| panic!("no {kind}{name}: {ev:#?}"))
}

#[test]
fn plain_progress_shows_a_base_once_as_cached_when_a_step_runs() {
    let b = app_bench();
    let df = "FROM base:1\nWORKDIR /w\nCOPY a.txt /a\n";
    b.build(df);
    b.file("a.txt", b"A2\n");
    let (_, text) = b.build(df);
    // As BuildKit's printer shows it: the resolve, CACHED, then the rest.
    let i = text.find("[1/3] FROM").unwrap();
    let rest = &text[i..];
    let lines: Vec<&str> = rest.lines().take(4).collect();
    assert!(lines[1].starts_with("#4 resolve ") && lines[2] == "#4 CACHED" && lines[3].is_empty(), "{text}");
    assert_eq!(text.matches("[1/3] FROM").count(), 1, "{text}");
    assert!(text.contains("#5 [2/3] WORKDIR /w\n#5 CACHED"), "{text}");
    // Numbers go in the order vertexes start, with no gaps.
    let nums: Vec<usize> = text.lines().filter_map(|l| l.strip_prefix('#')?.split(' ').next()?.parse().ok()).collect();
    let mut seen = Vec::new();
    for n in nums {
        if !seen.contains(&n) {
            assert_eq!(n, seen.len() + 1, "{text}");
            seen.push(n);
        }
    }
}

#[test]
fn a_rebuild_with_nothing_changed_runs_nothing_and_gives_the_same_id() {
    let b = app_bench();
    let (first, _) = b.build(APP);
    let (second, text) = b.build(APP);
    assert_eq!(b.runner.calls(), 1, "no step ran again");
    assert!(second.steps.iter().all(|s| s.cached), "{:?}", second.steps);
    assert_eq!(second.id, first.id);
    // The base image is DONE: no step needed it loaded (BuildKit's plain-cached capture).
    assert_eq!(text.matches("CACHED").count(), 4, "{text}");
    assert!(text.contains("#4 resolve docker.io/library/base:1@sha256:") && text.contains(" done\n#4 DONE"), "{text}");
}

/// Builds at once on one engine (one step cache), as compose builds its
/// services: each Dockerfile, its id, and the plain progress.
fn build_at_once(b: &Bench, cache: &StepCache, dockerfiles: &[String]) -> Vec<Result<Digest, BuildError>> {
    std::thread::scope(|s| {
        let runs: Vec<_> = dockerfiles
            .iter()
            .map(|df| {
                s.spawn(move || {
                    let ports = Ports { runner: &b.runner, store: &b.store, images: &b.source, cache };
                    match build::build(df.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |_| {}) {
                        Ok(Outcome::Built(built)) => Ok(built.id),
                        Ok(other) => panic!("{other:?}"),
                        Err(e) => Err(e),
                    }
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    })
}

fn services(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("FROM base:1\nRUN slow-shared\nENV SERVICE={i}\nRUN echo hi > /hello\n")).collect()
}

/// Steps named `meet` wait (up to 5 s) until `n` of them run at once.
struct Meeting<'a> {
    inner: &'a FakeRunner,
    n: usize,
    here: std::sync::Mutex<usize>,
    all: std::sync::Condvar,
}

impl kiri_forge::ports::StepRunner for Meeting<'_> {
    fn run(&self, step: kiri_forge::ports::StepRequest, output: &mut dyn FnMut(Stream, &[u8])) -> Result<kiri_forge::ports::StepOutcome, kiri_forge::ports::Error> {
        if step.argv.last().is_some_and(|a| a.starts_with("meet")) {
            let mut here = self.here.lock().unwrap();
            *here += 1;
            self.all.notify_all();
            let (here, t) = self.all.wait_timeout_while(here, std::time::Duration::from_secs(5), |h| *h < self.n).unwrap();
            if t.timed_out() {
                return Ok(kiri_forge::ports::StepOutcome { exit_code: 1, changes: None, failure: Some(format!("only {} of {} at once", *here, self.n)) });
            }
        }
        self.inner.run(step, output)
    }
}

#[test]
fn stages_that_do_not_need_each_other_build_at_once() {
    let b = app_bench();
    b.script("meet a", &[("r", b"a")]);
    b.script("meet b", &[("r", b"b")]);
    let runner = Meeting { inner: &b.runner, n: 2, here: Default::default(), all: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let df = "FROM base:1 AS a\nRUN meet a\nFROM base:1 AS b\nRUN meet b\nFROM base:1\nCOPY a.txt /x\nCOPY --from=a /r /a\nCOPY --from=b /r /b\n";
    let mut plain = Plain::new();
    let mut text = String::new();
    let r = build::build(df.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |e: Event<'_>| text.push_str(&plain.render(&e)));
        text.push_str(&plain.finish());
    let built = match r {
        Ok(Outcome::Built(built)) => built,
        other => panic!("{other:?}\n{text}"),
    };
    let files: Vec<_> = (0..3).flat_map(|i| b.layer_files(&built.id, 2 + i)).collect();
    assert!(files.contains(&("a".to_string(), b"a".to_vec())) && files.contains(&("b".to_string(), b"b".to_vec())), "{files:?}");
    // Every vertex has its own number, and the context is read once.
    assert_eq!(text.matches("[internal] load build context\n").count(), 1, "{text}");
    for n in 1..=9 {
        assert!(text.matches(&format!("\n#{n} [")).count() <= 1, "#{n} twice: {text}");
    }
    // One that fails fails the build with its error.
    let b2 = app_bench();
    b2.script("meet a", &[]);
    b2.runner.script(&["/bin/sh", "-c", "meet b"], Script { exit_code: 7, ..Script::default() });
    let runner = Meeting { inner: &b2.runner, n: 2, here: Default::default(), all: Default::default() };
    let cache = StepCache::open(&b2.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b2.store, images: &b2.source, cache: &cache };
    let e = build::build(df.as_bytes(), &b2.ctx(), &b2.opts(), ports, &mut |_| {}).unwrap_err();
    assert!(e.0.contains("\"/bin/sh -c meet b\" did not complete successfully: exit code: 7"), "{e:?}");
    assert_eq!(e.1.first().and_then(|r| r.first()).map(|r| r.start.line), Some(4), "{e:?}");
}

#[test]
fn a_stages_prefix_before_copy_from_runs_at_once_with_its_source_stage() {
    let b = app_bench();
    b.script("meet builder", &[("built.txt", b"artifact")]);
    b.script("meet runtime-deps", &[("deps.txt", b"installed")]);
    let runner = Meeting { inner: &b.runner, n: 2, here: Default::default(), all: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let df = "FROM base:1 AS builder\nRUN meet builder\nFROM base:1\nRUN meet runtime-deps\nCOPY a.txt /cfg\nCOPY --from=builder /built.txt /app/built.txt\n";
    let mut opts = b.opts();
    opts.no_cache = true;
    let built = match build::build(df.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {}) {
        Ok(Outcome::Built(built)) => built,
        other => panic!("{other:?}"),
    };
    let files: Vec<_> = (0..3).flat_map(|i| b.layer_files(&built.id, 2 + i)).collect();
    assert!(files.contains(&("deps.txt".to_string(), b"installed".to_vec())), "{files:?}");
    assert!(files.contains(&("cfg".to_string(), b"A\n".to_vec())), "{files:?}");
    assert!(files.contains(&("app/built.txt".to_string(), b"artifact".to_vec())), "{files:?}");
}

/// Steps named `hang` run until their build is cancelled (at most 10 s);
/// the rest go to the fake runner. `started` is set when one starts.
struct Hanging<'a>(&'a FakeRunner, std::sync::atomic::AtomicBool);

impl<'a> Hanging<'a> {
    fn new(inner: &'a FakeRunner) -> Hanging<'a> {
        Hanging(inner, std::sync::atomic::AtomicBool::new(false))
    }

    fn started(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl kiri_forge::ports::StepRunner for Hanging<'_> {
    fn run(&self, step: kiri_forge::ports::StepRequest, output: &mut dyn FnMut(Stream, &[u8])) -> Result<kiri_forge::ports::StepOutcome, kiri_forge::ports::Error> {
        if step.argv.last().is_some_and(|a| a.starts_with("hang")) {
            self.1.store(true, std::sync::atomic::Ordering::SeqCst);
            let t = std::time::Instant::now();
            while !step.cancel.is_cancelled() && t.elapsed() < std::time::Duration::from_secs(10) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            return Ok(kiri_forge::ports::StepOutcome { exit_code: 137, changes: None, failure: None });
        }
        self.0.run(step, output)
    }
}

#[test]
fn a_cancelled_build_ends_its_running_step_and_stops() {
    let b = app_bench();
    let runner = Hanging::new(&b.runner);
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let opts = b.opts();
    let cancel = opts.cancel.clone();
    let t = std::time::Instant::now();
    let mut ev = Vec::new();
    let r = std::thread::scope(|s| {
        // Cancelled once the step runs (a fixed wait raced a slow start
        // under load: the build was cancelled before the step began).
        s.spawn(|| {
            let t = std::time::Instant::now();
            while !runner.started() && t.elapsed() < std::time::Duration::from_secs(5) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            cancel.cancel();
        });
        build::build(b"FROM base:1\nRUN hang\nRUN echo hi > /hello\n", &b.ctx(), &opts, ports, &mut |e: Event<'_>| {
            if let Event::Error { message, .. } = e {
                ev.push(message.to_owned());
            }
        })
    });
    assert_eq!(r.unwrap_err().0, "context canceled");
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
    assert_eq!(ev, ["context canceled"], "the running step ends cancelled");
    assert_eq!(b.runner.calls(), 0, "nothing after it ran");
    // Nothing of it was kept: the next build runs the step.
    b.script("hang", &[]);
    let r = build::build(b"FROM base:1\nRUN hang\n", &b.ctx(), &b.opts(), Ports { runner: &b.runner, store: &b.store, images: &b.source, cache: &cache }, &mut |_| {});
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    assert_eq!(b.runner.calls(), 1);
}

#[test]
fn a_stage_that_fails_cancels_the_stages_beside_it() {
    let b = app_bench();
    b.runner.script(&["/bin/sh", "-c", "fail"], Script { exit_code: 4, millis: 200, ..Script::default() });
    let runner = Hanging::new(&b.runner);
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let t = std::time::Instant::now();
    let df = "FROM base:1 AS a\nRUN hang\nFROM base:1 AS b\nRUN fail\nFROM base:1\nCOPY --from=a / /a\nCOPY --from=b / /b\n";
    let e = build::build(df.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |_| {}).unwrap_err();
    assert!(e.0.contains("\"/bin/sh -c fail\" did not complete successfully: exit code: 4"), "{e:?}");
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
}

#[test]
fn a_cancelled_build_stops_waiting_for_a_step_another_build_runs() {
    let b = app_bench();
    let runner = Hanging::new(&b.runner);
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let (first, second) = (b.opts(), b.opts());
    let df = b"FROM base:1\nRUN hang\n";
    std::thread::scope(|s| {
        let running = s.spawn(|| build::build(df, &b.ctx(), &first, ports, &mut |_| {}));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let waiting = s.spawn(|| build::build(df, &b.ctx(), &second, ports, &mut |_| {}));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let t = std::time::Instant::now();
        second.cancel.cancel();
        assert_eq!(waiting.join().unwrap().unwrap_err().0, "context canceled");
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        first.cancel.cancel();
        assert_eq!(running.join().unwrap().unwrap_err().0, "context canceled");
    });
}

#[test]
fn a_cache_with_an_owner_is_another_cache_than_the_plain_one() {
    let b = app_bench();
    b.script("true", &[]);
    b.script("stat /c", &[]);
    let mut opts = b.opts();
    opts.mount_kinds = ["cache"].map(String::from).into();
    let id_of = |df: &str| {
        let r = b.build_with(df, &opts).0;
        assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
        match &b.runner.requests().pop().unwrap().mounts[0].kind {
            kiri_forge::ports::MountKind::CacheFolder { id, .. } => id.clone(),
            other => panic!("{other:?}"),
        }
    };
    let plain = id_of("FROM base:1\nRUN --mount=type=cache,target=/c true\n");
    let owned = id_of("FROM base:1\nRUN --mount=type=cache,target=/c,uid=1001,gid=1002,mode=0751 stat /c\n");
    let again = id_of("FROM base:1\nRUN --mount=type=cache,target=/c,uid=1001,gid=1002,mode=0751,id=/c true\n");
    assert_eq!(plain, "//c", "the id as the converter names it, with nothing added");
    assert!(owned.starts_with("//c:") && owned != plain, "{owned}");
    assert_eq!(again, owned, "the same id and owner is the same cache");
}

#[test]
fn builds_at_once_with_a_shared_step_run_it_once_and_keep_their_ids() {
    for n in [2, 3] {
        let b = app_bench();
        b.runner.script(&["/bin/sh", "-c", "slow-shared"], support::runner::Script { files: vec![("shared".into(), b"s\n".to_vec())], millis: 1500, ..Default::default() });
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let first: Vec<Digest> = build_at_once(&b, &cache, &services(n)).into_iter().map(Result::unwrap).collect();
        let shared = b.runner.requests().iter().filter(|r| r.argv.last().is_some_and(|a| a == "slow-shared")).count();
        assert_eq!(shared, 1, "{n} builds at once ran the shared step {shared} times");
        // A no-change rebuild, at once again: every image keeps its id.
        let again: Vec<Digest> = build_at_once(&b, &cache, &services(n)).into_iter().map(Result::unwrap).collect();
        assert_eq!(again, first, "{n} builds");
        let cold = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let after_restart: Vec<Digest> = build_at_once(&b, &cold, &services(n)).into_iter().map(Result::unwrap).collect();
        assert_eq!(after_restart, first, "{n} builds, after a restart");
    }
}

#[test]
fn a_shared_step_that_fails_fails_every_build_waiting_on_it() {
    let b = app_bench();
    b.runner.script(&["/bin/sh", "-c", "slow-shared"], support::runner::Script { exit_code: 3, millis: 800, ..Default::default() });
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let results = build_at_once(&b, &cache, &services(3));
    assert_eq!(b.runner.calls(), 1, "one run, its failure shared");
    for r in results {
        let e = r.unwrap_err();
        assert!(e.0.contains("did not complete successfully: exit code: 3"), "{e:?}");
    }
    // A failure is not remembered: the next build runs the step.
    let _ = build_at_once(&b, &cache, &services(1));
    assert_eq!(b.runner.calls(), 2);
}

#[test]
fn one_file_changed_reruns_only_the_steps_after_its_copy() {
    let b = app_bench();
    let (first, _) = b.build(APP);
    b.file("b.txt", b"B2\n");
    let (second, _) = b.build(APP);
    assert_eq!(b.runner.calls(), 1, "the RUN before the changed COPY stays cached");
    let ran: Vec<_> = second.steps.iter().filter(|s| !s.cached).map(|s| s.name.as_str()).collect();
    assert_eq!(ran, ["[5/5] COPY b.txt /app/"]);
    assert_ne!(second.id, first.id);
    assert_eq!(b.layer_files(&second.id, 5)[1], ("app/b.txt".to_string(), b"B2\n".to_vec()));

    // A file changed before the RUN: the COPY and everything after it run.
    b.file("a.txt", b"A2\n");
    let (third, _) = b.build(APP);
    assert_eq!(b.runner.calls(), 2);
    let ran: Vec<_> = third.steps.iter().filter(|s| !s.cached).map(|s| s.name.as_str()).collect();
    assert_eq!(ran, ["[3/5] COPY a.txt .", "[4/5] RUN echo hi > /hello", "[5/5] COPY b.txt /app/"]);
}

#[test]
fn a_touched_file_with_the_same_bytes_keeps_its_copy_cached() {
    let b = app_bench();
    b.build(APP);
    b.file("a.txt", b"A\n");
    let (again, _) = b.build(APP);
    assert!(again.steps.iter().all(|s| s.cached), "{:?}", again.steps);
}

#[test]
fn dockerignore_hides_files_from_copy_and_from_the_key() {
    let b = app_bench();
    b.file(".dockerignore", b"secret.txt\n");
    b.file("secret.txt", b"s\n");
    let df = "FROM base:1\nCOPY . /src/\n";
    let (built, _) = b.build(df);
    let names: Vec<String> = b.layer_files(&built.id, 2).into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&"src/a.txt".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains("secret")), "{names:?}");
    // Changing an ignored file changes nothing.
    b.file("secret.txt", b"other\n");
    let (again, _) = b.build(df);
    assert_eq!(again.id, built.id);
    assert!(again.steps.iter().all(|s| s.cached));
}

#[test]
fn no_cache_runs_every_step() {
    let b = app_bench();
    b.build(APP);
    let opts = Options { no_cache: true, ..b.opts() };
    match b.build_with(APP, &opts) {
        (Ok(Outcome::Built(built)), _) => assert!(built.steps.iter().filter(|s| !s.name.contains("FROM")).all(|s| !s.cached)),
        other => panic!("{other:?}"),
    }
    assert_eq!(b.runner.calls(), 2);
}

#[test]
fn a_build_arg_change_misses_at_the_first_run_that_sees_it() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("echo one", &[]);
    b.script("echo two", &[]);
    let df = "FROM base:1\nRUN echo one\nARG V\nRUN echo two\n";
    let mut opts = b.opts();
    opts.build_args.insert("V".into(), "1".into());
    b.build_with(df, &opts).0.unwrap();
    opts.build_args.insert("V".into(), "2".into());
    match b.build_with(df, &opts) {
        (Ok(Outcome::Built(built)), _) => {
            let ran: Vec<_> = built.steps.iter().filter(|s| !s.cached).map(|s| s.name.as_str()).collect();
            assert_eq!(ran, ["[3/3] RUN echo two"]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn stages_build_on_and_copy_from_each_other() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make", &[("out/app", b"binary")]);
    let df = "FROM base:1 AS build\nRUN make\nFROM scratch\nCOPY --from=build /out/app /app\n";
    let (built, text) = b.build(df);
    let config = b.config(&built.id);
    assert_eq!(config["rootfs"]["diff_ids"].as_array().unwrap().len(), 1, "{config}");
    assert_eq!(b.layer_files(&built.id, 0), vec![("app".to_string(), b"binary".to_vec())]);
    assert!(text.contains("[build 2/2] RUN make"), "{text}");
    assert!(text.contains("[stage-1 1/1] COPY --from=build /out/app /app"), "{text}");
    // A stage on a stage gets its layers.
    let df2 = "FROM base:1 AS build\nRUN make\nFROM build\nCMD [\"/out/app\"]\n";
    let (built2, _) = b.build(df2);
    assert_eq!(b.config(&built2.id)["rootfs"]["diff_ids"].as_array().unwrap().len(), 3);
    assert_eq!(b.runner.calls(), 1, "the build stage came from the cache");
}

/// A rebuild with nothing changed takes a `COPY --from`'s key from what an
/// earlier build found for the same stage content, not from a new view of
/// the source stage: the key's scan walks the whole stage (BuildKit's scan
/// of the parent folder, which BuildKit keeps per snapshot), 120 ms on
/// every build for a stage on a Go base. A stage whose content changed
/// gets its key again.
#[test]
fn a_rebuild_with_nothing_changed_reads_no_view_of_a_stage_it_copies_from() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("a.txt", b"one");
    let df = "FROM base:1 AS build\nCOPY a.txt /out/app\nFROM scratch\nCOPY --from=build /out/app /app\n";
    let (first, _) = b.build(df);
    let views = b.store.views();
    let (second, _) = b.build(df);
    assert_eq!(second.id, first.id);
    assert_eq!(b.store.views(), views, "the rebuild read a view");
    b.file("a.txt", b"two");
    let (third, _) = b.build(df);
    assert_ne!(third.id, first.id);
    assert_eq!(b.layer_files(&third.id, 0), vec![("app".to_string(), b"two".to_vec())]);
    // Back to the first content: every step cached, the first image.
    b.file("a.txt", b"one");
    let views = b.store.views();
    let (fourth, _) = b.build(df);
    assert_eq!(fourth.id, first.id);
    assert_eq!(b.layer_files(&fourth.id, 0), vec![("app".to_string(), b"one".to_vec())]);
    assert_eq!(b.store.views(), views);
}

#[test]
fn a_failing_run_fails_the_build_with_buildkits_words() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.runner.script(&["/bin/sh", "-c", "exit 3"], Script { exit_code: 3, output: vec![(Stream::Stderr, b"boom\n".to_vec())], ..Script::default() });
    let (r, text) = b.build_with("FROM base:1\nRUN exit 3\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "process \"/bin/sh -c exit 3\" did not complete successfully: exit code: 3");
    assert!(text.contains(" boom\n"), "{text}");
    // Nothing was recorded for it.
    b.runner.script(&["/bin/sh", "-c", "exit 3"], Script { exit_code: 3, ..Script::default() });
    let _ = b.build_with("FROM base:1\nRUN exit 3\n", &b.opts());
    assert_eq!(b.runner.calls(), 2);
}

#[test]
fn chown_by_name_on_an_empty_scratch_stage_fails_as_buildkit_does() {
    let b = app_bench();
    let (r, _) = b.build_with("FROM scratch\nCOPY --chown=app a.txt /a\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "failed to load cache key: invalid user index -1");
}

#[test]
fn a_dockerfile_error_is_buildkits() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let (r, _) = b.build_with("FROM base:1\nFNTRYPOINT x\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "dockerfile parse error on line 2: unknown instruction: FNTRYPOINT (did you mean ENTRYPOINT?)");
}

/// Every reason the driver hands a build to BuildKit, with nothing run.
#[test]
fn unsupported_features_fall_back_with_their_reason() {
    let mut onbuild_base = base("docker.io/library/onbuild:1");
    onbuild_base.on_build = vec!["RUN --mount=type=cache,target=/c true".into()];
    let b = Bench::new(&[base("docker.io/library/base:1"), onbuild_base]);
    b.file("a.txt", b"A\n");
    let cases: &[(&str, &str)] = &[
        ("# syntax=docker/dockerfile:1.28\nFROM base:1\n", "# syntax=docker/dockerfile:1.28"),
        ("# syntax=example/frontend:1\nFROM base:1\n", "# syntax=example/frontend:1"),
        ("# syntax=example/frontend:1 a b\nFROM base:1\n", "# syntax=example/frontend:1"),
        ("FROM base:1\nRUN --mount=type=cache,target=/c true\n", "RUN --mount=type=cache"),
        ("FROM base:1\nRUN --mount=type=secret,id=s true\n", "RUN --mount=type=secret"),
        ("FROM base:1\nRUN --mount=type=ssh true\n", "RUN --mount=type=ssh"),
        ("FROM base:1\nRUN --mount=type=bind,target=/x true\n", "RUN --mount=type=bind"),
        ("FROM base:1\nRUN --mount=type=tmpfs,target=/t true\n", "RUN --mount=type=tmpfs"),
        ("FROM base:1\nRUN --security=insecure true\n", "RUN --security=insecure"),
        ("FROM base:1\nADD https://example.com/x /x\n", "ADD of a URL"),
        ("FROM base:1\nADD https://github.com/moby/buildkit.git /src\n", "ADD of a git repository"),
        ("FROM --platform=linux/arm64 base:1\n", "FROM --platform=linux/arm64"),
        // A trigger from the base image is checked like the file's own steps.
        ("FROM onbuild:1\n", "RUN --mount=type=cache"),
    ];
    for (df, want) in cases {
        match b.build_with(df, &b.opts()) {
            (Ok(Outcome::Unsupported(r)), text) => {
                assert_eq!(&r, want, "{df}");
                assert_eq!(text, "", "no progress before a fallback: {df}");
            }
            other => panic!("{df}: {other:?}"),
        }
    }
    let mut opts = b.opts();
    opts.build_args.insert("BUILDKIT_SYNTAX".into(), "example/arg:1 x".into());
    assert!(matches!(b.build_with("# syntax=example/frontend:1\nFROM base:1\n", &opts).0, Ok(Outcome::Unsupported(r)) if r == "BUILDKIT_SYNTAX=example/arg:1"));
    let opts = Options { platform: Some("linux/arm64".into()), ..b.opts() };
    assert!(matches!(b.build_with("FROM base:1\n", &opts).0, Ok(Outcome::Unsupported(r)) if r == "--platform=linux/arm64"));
    assert_eq!(b.runner.calls(), 0, "nothing ran");
    assert!(fs::read_dir(b.dir.path().join("store/images")).unwrap().next().is_none(), "nothing recorded");
}

/// Kiri's builder fetches no git repository in this release: every form
/// of `ADD <git address>` goes to BuildKit with one reason, before
/// anything runs, with the engine's own options too (they fetch URLs).
#[test]
fn every_add_of_a_git_repository_goes_to_buildkit() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let sources = [
        "https://example.invalid/o/r.git",
        "http://example.invalid/o/r.git#main",
        "https://example.invalid/o/r.git#v1.0:sub/dir",
        "https://example.invalid/o/r.git?ref=main&subdir=sub",
        "https://example.invalid/o/r.git?tag=v1&keep-git-dir=true",
        "git@example.invalid:o/r.git",
        "git@example.invalid:o/r.git#main:sub",
        "ssh://git@example.invalid/o/r.git",
        "git://example.invalid/o/r.git",
    ];
    let engine = Options { tags: vec!["docker.io/library/app:latest".into()], work: b.dir.path().join("copies"), ..Options::for_engine(amd64()) };
    assert!(engine.fetch_urls, "the engine's options fetch URLs");
    for src in sources {
        for add in [format!("ADD {src} /s"), format!("ADD --keep-git-dir=true {src} /s"), format!("ADD --checksum={commit} {src} /s"), format!("ADD --link {src} /s")] {
            for opts in [&b.opts(), &engine] {
                let df = format!("FROM base:1\n{add}\nRUN true\n");
                match b.build_with(&df, opts) {
                    (Ok(Outcome::Unsupported(r)), text) => {
                        assert_eq!(r, "ADD of a git repository", "{df}");
                        assert_eq!(text, "", "no progress before a fallback: {df}");
                    }
                    other => panic!("{df}: {other:?}"),
                }
            }
        }
    }
    assert_eq!(b.runner.calls(), 0, "nothing ran");
    assert!(fs::read_dir(b.dir.path().join("store/images")).unwrap().next().is_none(), "nothing recorded");
}

#[test]
fn an_explicit_platform_the_runner_runs_stays_native() {
    // An Apple silicon engine: arm64 steps, and amd64 ones through Rosetta.
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let arm64 = Platform { os: "linux".into(), architecture: "arm64".into(), variant: "v8".into() };
    let df = "FROM base:1\nARG TARGETPLATFORM BUILDPLATFORM\nRUN echo $TARGETPLATFORM\n";
    b.script("echo $TARGETPLATFORM", &[("t", b"x")]);
    let opts = Options { host: arm64.clone(), platform: Some("linux/amd64".into()), ..b.opts() };
    // Without the runner saying so, it is a foreign platform.
    assert!(matches!(b.build_with(df, &opts).0, Ok(Outcome::Unsupported(r)) if r == "--platform=linux/amd64"));
    *b.runner.also_runs.lock().unwrap() = vec![amd64()];
    let built = match b.build_with(df, &opts) {
        (Ok(Outcome::Built(built)), _) => built,
        other => panic!("{other:?}"),
    };
    assert_eq!(b.config(&built.id)["architecture"], "amd64");
    let env = &b.runner.requests()[0].env;
    assert!(env.iter().any(|e| e == "TARGETPLATFORM=linux/amd64"), "{env:?}");
    assert!(env.iter().any(|e| e == "BUILDPLATFORM=linux/arm64"), "the build platform stays the host's: {env:?}");
    // A platform it does not run, or two, still go to BuildKit.
    for (p, want) in [("linux/riscv64", "--platform=linux/riscv64"), ("linux/amd64,linux/arm64", "--platform=linux/amd64,linux/arm64")] {
        let opts = Options { platform: Some(p.into()), ..opts.clone() };
        assert!(matches!(b.build_with(df, &opts).0, Ok(Outcome::Unsupported(r)) if r == want), "{p}");
    }
    let opts = Options { platform: None, ..opts.clone() };
    assert!(matches!(b.build_with("FROM --platform=linux/riscv64 base:1\n", &opts).0, Ok(Outcome::Unsupported(r)) if r == "FROM --platform=linux/riscv64"));
}

#[test]
fn lint_warnings_come_out_in_buildkits_short_form() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: &b.source, cache: &cache };
    let mut warnings = Vec::new();
    let r = build::build(b"FROM base:1 as b\nENV A=1\n", &b.ctx(), &b.opts(), ports, &mut |e: Event<'_>| {
        if let Event::Warning { text } = e {
            warnings.push(text.to_owned());
        }
    });
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    assert_eq!(warnings, ["FromAsCasing: 'as' and 'FROM' keywords' casing do not match (line 1)"]);
    assert_eq!(
        build::warnings_summary(&warnings),
        "\n 1 warning found (use docker --debug to expand):\n - FromAsCasing: 'as' and 'FROM' keywords' casing do not match (line 1)\n"
    );
}

#[test]
fn copying_the_whole_context_gives_its_folder_the_build_time() {
    let b = app_bench();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_934_245);
    fs::File::open(b.ctx()).unwrap().set_modified(old).unwrap();
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (built, _) = b.build("FROM base:1\nCOPY . /d/\n");
    let rec = b.store.image(&built.id).unwrap();
    let layer = LayerId(rec["layers"][2].as_str().unwrap().into());
    let mut t = Vec::new();
    b.store.read_layer(&layer, &mut t).unwrap();
    let mut a = tar::Archive::new(t.as_slice());
    let e = a.entries().unwrap().next().unwrap().unwrap();
    assert_eq!(e.path().unwrap().to_str().unwrap(), "d/");
    assert!(e.header().mtime().unwrap() >= before, "the folder has the build's time, not the context root's");
}

#[test]
fn a_failed_step_points_at_its_line() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.runner.script(&["/bin/sh", "-c", "false"], Script { exit_code: 1, ..Script::default() });
    let df = "FROM base:1\nENV A=1\nRUN false\nCMD x\n";
    let (r, _) = b.build_with(df, &b.opts());
    let e = r.unwrap_err();
    assert_eq!(e.1.len(), 1, "{e:?}");
    assert_eq!(
        build::source_snippet(df.as_bytes(), "Dockerfile", &e.1[0]),
        "Dockerfile:3\n--------------------\n   1 |     FROM base:1\n   2 |     ENV A=1\n   3 | >>> RUN false\n   4 |     CMD x\n   5 |     \n--------------------\n"
    );
    // A parse error carries its own.
    let (r, _) = b.build_with("FROM base:1\nFNTRYPOINT x\n", &b.opts());
    let e = r.unwrap_err();
    assert!(build::source_snippet(b"FROM base:1\nFNTRYPOINT x\n", "Dockerfile", &e.1[0]).starts_with("Dockerfile:2\n"), "{e:?}");
}

/// (path, mtime) of each entry of layer `n` of the image.
fn layer_times(b: &Bench, id: &Digest, n: usize) -> Vec<(String, u64)> {
    let rec = b.store.image(id).unwrap();
    let layer = LayerId(rec["layers"][n].as_str().unwrap().into());
    let mut t = Vec::new();
    b.store.read_layer(&layer, &mut t).unwrap();
    let mut a = tar::Archive::new(t.as_slice());
    a.entries().unwrap().map(|e| {
        let e = e.unwrap();
        (e.path().unwrap().to_str().unwrap().to_owned(), e.header().mtime().unwrap())
    }).collect()
}

#[test]
fn folders_copied_from_a_stage_keep_their_times() {
    let b = app_bench();
    let (built, _) = b.build("FROM base:1 AS b\nFROM scratch\nCOPY --from=b /etc /etc\n");
    let times = layer_times(&b, &built.id, 0);
    assert_eq!(times[0], ("etc/".to_string(), 1_700_000_000), "{times:?}");
}

#[test]
fn a_folder_copied_into_an_existing_one_gives_it_its_time() {
    let b = app_bench();
    b.file("d/x", b"x");
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    fs::File::open(b.ctx().join("d")).unwrap().set_modified(t).unwrap();
    let (built, _) = b.build("FROM base:1\nCOPY d /etc/\n");
    let times = layer_times(&b, &built.id, 2);
    assert_eq!(times[0], ("etc/".to_string(), 1_000_000_000), "{times:?}");
}

/// An image whose `/var/run` is a symlink to `../run`.
fn linked_image() -> TestImage {
    let mut img = base("docker.io/library/linked:1");
    img.layers.push(tar_of(&[("run/", b"")]));
    let mut b2 = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    h.set_mode(0o777);
    h.set_mtime(1_700_000_000);
    h.set_uid(0);
    h.set_gid(0);
    b2.append_link(&mut h, "var/run", "../run").unwrap();
    let mut layer = tar_of(&[("var/", b"")]);
    layer.truncate(layer.len() - 1024);
    layer.extend(b2.into_inner().unwrap());
    img.layers.push(layer);
    img
}

#[test]
fn a_copy_through_a_symlinked_folder_lands_where_the_link_points() {
    let b = Bench::new(&[linked_image()]);
    b.file("a.txt", b"A\n");
    let (built, _) = b.build("FROM linked:1\nCOPY a.txt /var/run/\n");
    let names: Vec<String> = b.layer_files(&built.id, 4).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["run/", "run/a.txt"], "the link itself is no change");
}

#[test]
fn a_run_heredoc_with_a_shebang_runs_its_script_from_a_bind_natively() {
    let b = app_bench();
    b.runner.script(&["/bin/sh", "-c", "/dev/pipes/EOF"], Script { files: vec![("out".into(), b"o".to_vec())], ..Script::default() });
    let mut opts = b.opts();
    opts.mount_kinds = ["bind"].map(String::from).into();
    let df = "FROM base:1\nRUN <<EOF\n#!/bin/sh -e\necho hi > /out\nEOF\n";
    let r = b.build_with(df, &opts).0;
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let req = b.runner.requests().pop().unwrap();
    assert_eq!(req.argv, ["/bin/sh", "-c", "/dev/pipes/EOF"]);
    let [m] = req.mounts.as_slice() else { panic!("{:?}", req.mounts) };
    assert_eq!((m.target.as_str(), m.read_only), ("/dev/pipes/", true));
    let kiri_forge::ports::MountKind::Bind { layers, path } = &m.kind else { panic!("{m:?}") };
    assert_eq!(path, "/");
    // The script as BuildKit's mkfile leaves it: root's, 0755, the heredoc's bytes.
    let [layer] = layers.as_slice() else { panic!("{layers:?}") };
    let mut tar_bytes = Vec::new();
    b.store.read_layer(layer, &mut tar_bytes).unwrap();
    let mut a = tar::Archive::new(tar_bytes.as_slice());
    let entries: Vec<(String, u32, u64, Vec<u8>)> = a
        .entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            (String::from_utf8(e.path_bytes().into_owned()).unwrap(), e.header().mode().unwrap(), e.header().uid().unwrap(), data)
        })
        .collect();
    assert_eq!(entries, vec![("EOF".to_string(), 0o755, 0, b"#!/bin/sh -e\necho hi > /out\n".to_vec())]);
    // The script is part of the key: another script is another step.
    let n = b.runner.calls();
    assert!(matches!(b.build_with(df, &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), n, "cached");
    assert!(matches!(b.build_with(&df.replace("hi", "ho"), &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), n + 1);
}

#[test]
fn heredocs_copy_parents_and_exclude_build_natively() {
    // ADD of an archive unpacks with the archive's owners, which needs
    // root; the engine runs it.
    let b = app_bench();
    b.file("p/q/r.txt", b"R\n");
    let (built, _) = b.build("FROM base:1\nCOPY <<EOF /h.txt\nhello\nEOF\nADD a.txt /x/\nCOPY --parents p/q/r.txt /dst/\nCOPY --exclude=b.txt --exclude=p . /only/\n");
    let files = |n| b.layer_files(&built.id, n).into_iter().filter(|(p, _)| !p.ends_with('/')).collect::<Vec<_>>();
    assert_eq!(files(2), vec![("h.txt".to_string(), b"hello\n".to_vec())]);
    assert_eq!(files(3), vec![("x/a.txt".to_string(), b"A\n".to_vec())]);
    assert_eq!(files(4), vec![("dst/p/q/r.txt".to_string(), b"R\n".to_vec())]);
    assert_eq!(files(5), vec![("only/a.txt".to_string(), b"A\n".to_vec())]);
}

#[test]
fn source_date_epoch_sets_every_new_time() {
    let b = app_bench();
    let mut opts = b.opts();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "1000000000".into());
    let id = match b.build_with("FROM base:1\nWORKDIR /w\nRUN echo hi > /hello\n", &opts) {
        (Ok(Outcome::Built(built)), _) => built.id,
        other => panic!("{other:?}"),
    };
    let config = b.config(&id);
    assert_eq!(config["created"], "2001-09-09T01:46:40Z");
    for h in config["history"].as_array().unwrap() {
        assert_eq!(h["created"], "2001-09-09T01:46:40Z", "{config}");
    }
    assert_eq!(layer_times(&b, &id, 2)[0], ("w/".to_string(), 1_000_000_000));
}

/// The test layout's images, with a history in their configs, as a
/// registry's images have.
struct WithHistory<'a> {
    inner: &'a OciLayout,
    history: serde_json::Value,
}

impl kiri_forge::ports::ImageSource for WithHistory<'_> {
    fn resolve(&self, r: &str, p: &Platform) -> Result<kiri_forge::ports::ResolvedImage, kiri_forge::ports::Error> {
        self.inner.resolve(r, p)
    }
    fn fetch_config(&self, i: &kiri_forge::ports::ResolvedImage) -> Result<Vec<u8>, kiri_forge::ports::Error> {
        let mut config: serde_json::Value = serde_json::from_slice(&self.inner.fetch_config(i)?).unwrap();
        config["history"] = self.history.clone();
        Ok(serde_json::to_vec(&config).unwrap())
    }
    fn fetch_layer(&self, i: &kiri_forge::ports::ResolvedImage, l: &kiri_forge::ports::LayerBlob, out: &mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error> {
        self.inner.fetch_layer(i, l, out)
    }
}

/// SOURCE_DATE_EPOCH leaves the entries that are still the base image's as
/// they were, as BuildKit's exporter does, and clamps the rest to the epoch.
/// A `FROM` with nothing after it keeps the base's times.
#[test]
fn source_date_epoch_keeps_the_base_images_history_times() {
    let b = app_bench();
    let (t1, t2, epoch) = ("2024-05-01T00:00:00Z", "2024-05-02T00:00:00Z", "2001-09-09T01:46:40Z");
    let times = |history: serde_json::Value, df: &str, named: Option<(&str, &str)>| {
        let images = WithHistory { inner: &b.source, history };
        let mut opts = b.opts();
        opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "1000000000".into());
        if let Some((name, image)) = named {
            opts.named_contexts.insert(name.into(), build::NamedContext::Image(image.into()));
        }
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &b.runner, store: &b.store, images: &images, cache: &cache };
        let c = match build::build(df.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {}) {
            Ok(Outcome::Built(built)) => b.config(&built.id),
            other => panic!("{df}: {other:?}"),
        };
        let mut t: Vec<String> = c["history"].as_array().unwrap().iter().map(|h| h["created"].as_str().unwrap().to_owned()).collect();
        t.push(c["created"].as_str().unwrap().to_owned());
        t
    };
    let history = serde_json::json!([{"created": t1, "created_by": "ADD etc /"}, {"created": t2, "created_by": "ADD bin /"}]);
    assert_eq!(times(history.clone(), "FROM base:1 AS a\nFROM a\n", None), [t1, t2, t2]);
    assert_eq!(times(history.clone(), "FROM base:1\nLABEL l=1\n", None), [t1, t2, epoch, epoch]);
    assert_eq!(times(history.clone(), "FROM base:1\nCOPY a.txt /\n", None), [t1, t2, epoch, epoch]);
    // A named context the stage is built on is a base image, and one that
    // replaces the whole stage is not, as in BuildKit's `resolveBaseImage`.
    assert_eq!(times(history.clone(), "FROM alias\nLABEL l=1\n", Some(("alias", "base:1"))), [t1, t2, epoch, epoch]);
    assert_eq!(times(history.clone(), "FROM scratch AS a\nFROM a\nLABEL l=1\n", Some(("a", "base:1"))), [epoch, epoch, epoch, epoch]);
    // An entry without a time is filled in, so it and every entry after it
    // are the build's.
    let gap = serde_json::json!([{"created": t1, "created_by": "ADD etc /"}, {"created_by": "ENV A=1", "empty_layer": true}, {"created": t2, "created_by": "ADD bin /"}]);
    assert_eq!(times(gap, "FROM base:1\n", None), [t1, epoch, epoch, epoch]);
    // `created` is the last entry's time, as BuildKit fills it in, also
    // when that is before the epoch.
    let old = serde_json::json!([{"created": "1999-01-01T00:00:00Z", "created_by": "ADD etc /"}, {"created": "1999-01-02T00:00:00Z", "created_by": "ADD bin /"}]);
    assert_eq!(times(old, "FROM base:1\n", None), ["1999-01-01T00:00:00Z", "1999-01-02T00:00:00Z", "1999-01-02T00:00:00Z"]);
}

/// An image with no history has a null `created`, as BuildKit's exporter
/// writes it for `FROM scratch` alone.
#[test]
fn source_date_epoch_leaves_scratch_alone_without_a_time() {
    let b = app_bench();
    let mut opts = b.opts();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "1000000000".into());
    match b.build_with("FROM scratch\n", &opts) {
        (Ok(Outcome::Built(built)), _) => assert!(b.config(&built.id)["created"].is_null(), "{}", b.config(&built.id)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn run_failures_quote_the_command_and_proxies_and_network_none_reach_the_step() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.runner.script(&["/bin/sh", "-c", "echo \"q\" && false"], Script { exit_code: 1, ..Script::default() });
    let (r, _) = b.build_with("FROM base:1\nRUN echo \"q\" && false\n", &b.opts());
    assert_eq!(r.unwrap_err().0, r#"process "/bin/sh -c echo \"q\" && false" did not complete successfully: exit code: 1"#);

    b.script("true", &[]);
    let mut opts = b.opts();
    opts.build_args.insert("http_proxy".into(), "hp".into());
    opts.build_args.insert("NO_PROXY".into(), "np".into());
    assert!(matches!(b.build_with("FROM base:1\nRUN --network=none true\n", &opts).0, Ok(Outcome::Built(_))));
    let req = b.runner.requests().pop().unwrap();
    assert_eq!(req.network, kiri_forge::ports::Network::None);
    for e in ["HTTP_PROXY=hp", "http_proxy=hp", "NO_PROXY=np", "no_proxy=np"] {
        assert!(req.env.contains(&e.to_string()), "{e}: {:?}", req.env);
    }
}

#[test]
fn onbuild_triggers_run_and_onbuild_lines_are_kept() {
    let mut img = base("docker.io/library/onbuild:1");
    img.on_build = vec!["RUN echo triggered".into()];
    let b = Bench::new(&[img]);
    b.script("echo triggered", &[("t", b"1")]);
    let (built, text) = b.build("FROM onbuild:1\nONBUILD RUN echo later\n");
    assert_eq!(b.runner.calls(), 1, "{text}");
    assert!(text.contains("ONBUILD RUN echo triggered"), "{text}");
    let config = b.config(&built.id);
    assert_eq!(config["config"]["OnBuild"], serde_json::json!(["RUN echo later"]), "{config}");
}

// ---- A damaged store or cache file is repaired and said ----

#[test]
fn a_damaged_layer_of_a_cached_step_reruns_the_step_and_says_so() {
    let b = app_bench();
    let (first, _) = b.build(APP);
    let rec = b.store.image(&first.id).unwrap();
    let run_layer = Digest::parse(rec["layers"][4].as_str().unwrap()).unwrap();
    b.store.damage_layer(&run_layer, false);
    let (second, text) = b.build(APP);
    assert_eq!(b.runner.calls(), 2, "the RUN whose layer was damaged ran again");
    assert!(text.contains(&format!("its layer {run_layer}")), "the output names the layer: {text}");
    assert_eq!(second.id, first.id, "the same image again");
    assert_eq!(b.layer_files(&second.id, 4), vec![("hello".to_string(), b"hi\n".to_vec())]);
}

#[test]
fn a_damaged_cache_file_is_reset_and_the_build_says_so() {
    let b = app_bench();
    b.build(APP);
    let p = b.dir.path().join("steps");
    let mut bytes = fs::read(&p).unwrap();
    bytes.truncate(bytes.len() / 2);
    fs::write(&p, bytes).unwrap();
    let (_, text) = b.build(APP);
    assert_eq!(b.runner.calls(), 2, "every step ran again");
    assert!(text.contains("step cache") && text.contains("reset"), "{text}");
}

#[test]
fn a_cache_file_from_an_older_kiri_is_rebuilt_and_the_build_says_so() {
    let b = app_bench();
    b.build(APP);
    let p = b.dir.path().join("steps");
    let text = fs::read_to_string(&p).unwrap();
    let body = text.replacen("kiri-build step cache 3\n", "kiri-build step cache 1\n", 1);
    let body = &body[..body.rfind("sum ").unwrap()];
    let sum = sha256_hex(body.as_bytes());
    fs::write(&p, format!("{body}sum {sum}\n")).unwrap();
    let (_, text) = b.build(APP);
    assert_eq!(b.runner.calls(), 2, "every step ran again");
    assert!(text.contains("step cache from an older Kiri: rebuilding"), "{text}");
}

#[test]
fn a_source_through_a_context_symlink_is_its_target() {
    let b = app_bench();
    fs::create_dir_all(b.ctx().join("foo")).unwrap();
    std::os::unix::fs::symlink("../b.txt", b.ctx().join("foo/sub")).unwrap();
    let (built, _) = b.build("FROM scratch\nCOPY foo/sub bar\n");
    assert_eq!(b.layer_files(&built.id, 0), vec![("bar".to_string(), b"B\n".to_vec())]);
}

#[test]
fn copying_the_same_files_again_is_no_change() {
    // The view of the stage needs its owners, so this runs as root.
    if !support::as_root("copying_the_same_files_again_is_no_change") {
        return;
    }
    let b = app_bench();
    let (built, _) = b.build("FROM scratch\nCOPY a.txt /x/a\nCOPY a.txt /x/a\n");
    assert_eq!(b.layer_files(&built.id, 1), vec![], "BuildKit's differ finds nothing changed");
}

#[test]
fn run_mounts_reach_the_runner_when_it_takes_them_and_are_in_the_key() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make", &[("out/x", b"x")]);
    b.script("ls /src /c /t", &[]);
    let df = "FROM base:1 AS s\nRUN make\nFROM base:1\nRUN --mount=type=bind,from=s,source=/out,target=/src --mount=type=cache,id=c1,target=/c --mount=type=tmpfs,target=/t ls /src /c /t\n";
    // Not taken by the runner: BuildKit builds it.
    assert!(matches!(b.build_with(df, &b.opts()).0, Ok(Outcome::Unsupported(r)) if r == "RUN --mount=type=bind"));
    let mut opts = b.opts();
    opts.mount_kinds = ["bind", "cache", "tmpfs"].map(String::from).into();
    let r = b.build_with(df, &opts).0;
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let req = b.runner.requests().pop().unwrap();
    let kinds: Vec<_> = req.mounts.iter().map(|m| (m.target.as_str(), &m.kind)).collect();
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    assert!(matches!(kinds[0], ("/src", kiri_forge::ports::MountKind::Bind { layers, path }) if layers.len() == 3 && path == "/out"), "{kinds:?}");
    assert!(matches!(kinds[1], ("/c", kiri_forge::ports::MountKind::CacheFolder { id, seed: None, prune_first: false, uid: 0, gid: 0, mode: 0o755, .. }) if id == "/c1"), "{kinds:?}");
    assert!(matches!(kinds[2], ("/t", kiri_forge::ports::MountKind::Tmpfs)), "{kinds:?}");
    // Another cache id is another step.
    let n = b.runner.calls();
    assert!(matches!(b.build_with(&df.replace("id=c1", "id=c2"), &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), n + 1);
}

/// A RUN mount from a stage is keyed by the content it selects, as BuildKit
/// also keys a mount that is read-only or keeps no output. The stage built
/// again with the same files there keeps the step cached, and other files
/// there run it again.
#[test]
fn a_mount_from_a_stage_is_keyed_by_the_content_it_selects() {
    for mount in ["type=bind", "type=bind,rw", "type=cache"] {
        let b = Bench::new(&[base("docker.io/library/base:1")]);
        b.script("make 1", &[("out/x", b"x"), ("other", b"1")]);
        b.script("make 2", &[("out/x", b"x"), ("other", b"2")]);
        b.script("make 3", &[("out/x", b"y"), ("other", b"2")]);
        b.script("use", &[]);
        let opts = Options { mount_kinds: ["bind", "cache", "cache-source"].map(String::from).into(), ..b.opts() };
        let calls = |v: u32| {
            let df = format!("FROM base:1 AS a\nRUN make {v}\nFROM base:1\nRUN --mount={mount},from=a,source=/out,target=/in use\n");
            let r = b.build_with(&df, &opts).0;
            assert!(matches!(r, Ok(Outcome::Built(_))), "{mount}: {r:?}");
            b.runner.calls()
        };
        assert_eq!(calls(1), 2, "{mount}");
        assert_eq!(calls(2), 3, "{mount}: only the stage runs again");
        assert_eq!(calls(3), 5, "{mount}: new content under source= runs the step");
    }
}

/// A mount's `source=` missing from a stage fails as BuildKit fails to
/// compute the step's key.
#[test]
fn a_mount_source_missing_from_a_stage_fails_under_buildkits_checksum_words() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make", &[("out/x", b"x")]);
    let opts = Options { mount_kinds: ["bind"].map(String::from).into(), ..b.opts() };
    let (r, text) = b.build_with("FROM base:1 AS a\nRUN make\nFROM base:1\nRUN --mount=type=bind,from=a,source=/missing,target=/in use\n", &opts);
    let m = r.unwrap_err().0;
    assert!(m.starts_with("failed to compute cache key: failed to calculate checksum of ref "), "{m}");
    assert!(m.ends_with(": \"/missing\": not found"), "{m}");
    assert!(text.contains("ERROR: failed to compute cache key"), "said on the RUN's vertex: {text}");
}

/// Through a context read as a tree, as `kiri-forge worker` reads it, a
/// missing `source=` is said on the RUN's vertex too.
#[test]
fn a_mount_source_missing_from_a_context_tree_is_said_on_the_runs_vertex() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let mut t = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(1);
    h.set_mode(0o644);
    t.append_data(&mut h, "a", &b"a"[..]).unwrap();
    let archive = b.dir.path().join("context");
    fs::write(&archive, t.into_inner().unwrap()).unwrap();
    let tree = kiri_forge::copy::Tree::new(&b.dir.path().join("copies"));
    kiri_forge::copy::unpack_context(&archive, &tree, &kiri_forge::copy::ContextLimits { bytes: 1 << 20, entries: 100, time: std::time::Duration::from_secs(600), cancel: Default::default() }).unwrap();
    let opts = Options { context_tree: Some(tree.clone()), context_is_engines: true, mount_kinds: ["bind-context"].map(String::from).into(), ..b.opts() };
    let (r, text) = b.build_with_in("FROM base:1\nRUN --mount=type=bind,source=missing,target=/in use\n", tree.path(), &opts);
    assert!(r.unwrap_err().0.starts_with("failed to compute cache key: "), "{text}");
    assert!(text.contains("ERROR: failed to compute cache key"), "said on the RUN's vertex: {text}");
}

/// A cache mount without `from=` starts from nothing BuildKit could hash,
/// so its `source=` is never looked up in a stage for the key.
#[test]
fn a_cache_mount_without_from_is_keyed_without_its_source_in_a_stage() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("use", &[]);
    let opts = Options { mount_kinds: ["cache", "cache-source"].map(String::from).into(), ..b.opts() };
    let r = b.build_with("FROM base:1\nRUN --mount=type=cache,source=/x,target=/c use\n", &opts).0;
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    assert_eq!(b.runner.calls(), 1);
}

/// A mount of a whole stage is keyed by all of it.
#[test]
fn a_mount_of_a_whole_stage_is_keyed_by_all_of_it() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make a", &[("out/x", b"x")]);
    b.script("make b", &[("out/x", b"x")]);
    b.script("make c", &[("out/x", b"y")]);
    b.script("use", &[]);
    let opts = Options { mount_kinds: ["bind"].map(String::from).into(), ..b.opts() };
    let calls = |v: &str| {
        let df = format!("FROM base:1 AS a\nRUN make {v}\nFROM base:1\nRUN --mount=type=bind,from=a,target=/in use\n");
        let r = b.build_with(&df, &opts).0;
        assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
        b.runner.calls()
    };
    assert_eq!(calls("a"), 2);
    assert_eq!(calls("b"), 3, "only the stage runs again");
    assert_eq!(calls("c"), 5);
}

/// A mode changed under the selection, or the one file a mount selects,
/// runs the step again too.
#[test]
fn a_mount_from_a_stage_follows_modes_and_single_files() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("x", b"x");
    b.file("y", b"y");
    b.script("use", &[]);
    let opts = Options { mount_kinds: ["bind"].map(String::from).into(), ..b.opts() };
    let calls = |copies: &str, source: &str| {
        let df = format!("FROM scratch AS a\n{copies}FROM base:1\nRUN --mount=type=bind,from=a,source={source},target=/in use\n");
        let r = b.build_with(&df, &opts).0;
        assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
        b.runner.calls()
    };
    assert_eq!(calls("COPY --chmod=644 x /out/x\n", "/out"), 1);
    assert_eq!(calls("COPY --chmod=755 x /out/x\n", "/out"), 2, "a new mode runs the step");
    let one = "COPY --chmod=755 x /out/x\nCOPY y /out/y\n";
    assert_eq!(calls(one, "/out/x"), 3);
    assert_eq!(calls(&one.replace("COPY y", "COPY x"), "/out/x"), 3, "a change beside the one file keeps it cached");
}

#[test]
fn a_dockerignore_over_16_mib_fails_the_build() {
    let b = app_bench();
    let f = fs::File::create(b.ctx().join(".dockerignore")).unwrap();
    f.set_len((16 << 20) + 1).unwrap();
    let (r, _) = b.build_with("FROM base:1\nENV A=1\n", &b.opts());
    assert_eq!(r.unwrap_err().0, ".dockerignore exceeds maximum allowed size of 16777216 bytes");
}

#[test]
fn copy_dot_into_a_workdir() {
    let b = app_bench();
    let (built, _) = b.build("FROM base:1\nWORKDIR /test4\nCOPY . .\n");
    let names: Vec<String> = b.layer_files(&built.id, 3).into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&"test4/a.txt".to_string()), "{names:?}");
}

#[test]
fn an_archive_unpacked_over_a_symlinked_folder_follows_the_link() {
    // Unpacking gives the archive's owners, which needs root.
    if !support::as_root("an_archive_unpacked_over_a_symlinked_folder_follows_the_link") {
        return;
    }
    let b = Bench::new(&[linked_image()]);
    fs::write(b.ctx().join("a.tar"), tar_of(&[("var/run/x", b"X\n")])).unwrap();
    let (built, _) = b.build("FROM linked:1\nADD a.tar /\n");
    let files: Vec<String> = b.layer_files(&built.id, 4).into_iter().map(|(n, _)| n).collect();
    assert!(files.contains(&"run/x".to_string()), "{files:?}");
    assert!(!files.iter().any(|f| f.starts_with("var/run")), "the link stays a link: {files:?}");
}

#[test]
fn secrets_context_binds_and_no_cache_pruning_reach_the_runner() {
    let b = app_bench();
    b.script("a", &[]);
    b.script("b", &[]);
    b.script("c", &[]);
    let mut opts = b.opts();
    opts.mount_kinds = ["bind", "bind-context", "cache", "tmpfs", "secret"].map(String::from).into();
    opts.secrets.insert("tok".into(), b"s3cret".to_vec());
    opts.no_cache = true;
    let df = "FROM base:1\nRUN --mount=type=secret,id=tok --mount=type=cache,target=/c a\nRUN --mount=type=bind,source=a.txt,target=/in --mount=type=cache,target=/c b\nRUN --mount=type=secret,id=gone,required=true c\n";
    let (r, text) = b.build_with(df, &opts);
    assert_eq!(r.unwrap_err().0, "secret gone: not found");
    assert!(!text.contains("s3cret"), "a secret never reaches the output");
    let reqs = b.runner.requests();
    assert!(matches!(&reqs[0].mounts[0], kiri_forge::ports::Mount { target, kind: kiri_forge::ports::MountKind::Secret { data, mode: 0o400, .. }, .. } if target == "/run/secrets/tok" && data.0 == b"s3cret"), "{:?}", reqs[0].mounts);
    let prunes: Vec<bool> = reqs.iter().take(2).map(|r| r.mounts.iter().find_map(|m| match &m.kind {
        kiri_forge::ports::MountKind::CacheFolder { prune_first, .. } => Some(*prune_first),
        _ => None,
    }).unwrap()).collect();
    assert_eq!(prunes, [true, false], "emptied once, before its first use");
    assert!(matches!(&reqs[1].mounts[0].kind, kiri_forge::ports::MountKind::HostBind { path, .. } if path.ends_with("a.txt")), "{:?}", reqs[1].mounts);

    // A .dockerignore that is a link out of the context gives no patterns,
    // as BuildKit reads it inside what it was sent: the engine (root) never
    // follows it out to decide how to bind.
    let outside = b.ctx().parent().unwrap().join("outside-ignore");
    std::fs::write(&outside, b"a.txt\n").unwrap();
    std::os::unix::fs::symlink(&outside, b.ctx().join(".dockerignore")).unwrap();
    let (r, text) = b.build_with("FROM base:1\nRUN --mount=type=bind,source=a.txt,target=/in b\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let req = b.runner.requests().pop().unwrap();
    assert!(matches!(&req.mounts[0].kind, kiri_forge::ports::MountKind::HostBind { .. }), "{:?}", req.mounts);
    std::fs::remove_file(b.ctx().join(".dockerignore")).unwrap();

    // Where a hard link to a file the caller may not read can be made in
    // the context after the check (the host's fs.protected_hardlinks off),
    // a live bind would show the step, run as root, that file: the context
    // is copied as the caller instead, as BuildKit's client sends it.
    let mut copied = opts.clone();
    copied.copy_context_binds = true;
    let (r, text) = b.build_with("FROM base:1\nRUN --mount=type=bind,source=a.txt,target=/in b\n", &copied);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let req = b.runner.requests().pop().unwrap();
    assert!(matches!(&req.mounts[0].kind, kiri_forge::ports::MountKind::Bind { path, .. } if path == "/a.txt"), "{:?}", req.mounts);

    // With a .dockerignore the step sees the context BuildKit sends: the
    // files it leaves out are not there, and naming one fails its key.
    b.file(".dockerignore", b"b.txt\n");
    b.file("b.txt", b"hidden\n");
    b.file("d/c.txt", b"C\n");
    let (r, text) = b.build_with("FROM base:1\nRUN --mount=type=bind,target=/in a\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let req = b.runner.requests().pop().unwrap();
    let kiri_forge::ports::MountKind::Bind { layers, path } = &req.mounts[0].kind else { panic!("{:?}", req.mounts) };
    assert!(req.mounts[0].read_only);
    assert_eq!(path, "/");
    let mut files = Vec::new();
    for l in layers {
        let mut t = Vec::new();
        b.store.read_layer(l, &mut t).unwrap();
        files.extend(tar::Archive::new(t.as_slice()).entries().unwrap().map(|e| e.unwrap().path().unwrap().to_str().unwrap().trim_end_matches('/').to_owned()));
    }
    assert!(files.contains(&"a.txt".to_string()) && files.contains(&"d/c.txt".to_string()), "{files:?}");
    assert!(!files.iter().any(|f| f.contains("b.txt")), "{files:?}");
    let (r, _) = b.build_with("FROM base:1\nRUN --mount=type=bind,source=d,target=/in a\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    assert!(matches!(&b.runner.requests().pop().unwrap().mounts[0].kind, kiri_forge::ports::MountKind::Bind { path, .. } if path == "/d"));
    let (r, text) = b.build_with("FROM base:1\nRUN --mount=type=bind,source=b.txt,target=/in a\n", &opts);
    let m = r.unwrap_err().0;
    assert!(m.starts_with("failed to compute cache key: failed to calculate checksum of ref ") && m.ends_with(": \"/b.txt\": not found"), "{m}");
    assert!(text.contains("ERROR: failed to compute cache key"), "said on the RUN's vertex: {text}");
}

/// A store that keeps every COPY layer it is given, then hands it on.
struct Recording<'a> {
    inner: &'a DirStore,
    copies: std::sync::Mutex<Vec<kiri_forge::ports::CopyLayer>>,
}

impl kiri_forge::ports::LayerStore for Recording<'_> {
    fn find_layer(&self, d: &Digest) -> Result<Option<LayerId>, kiri_forge::ports::Error> {
        self.inner.find_layer(d)
    }
    fn diff_id(&self, l: &LayerId) -> Result<Digest, kiri_forge::ports::Error> {
        self.inner.diff_id(l)
    }
    fn read_layer(&self, l: &LayerId, out: &mut dyn std::io::Write) -> Result<u64, kiri_forge::ports::Error> {
        self.inner.read_layer(l, out)
    }
    fn take_step_layer(&self, f: kiri_forge::ports::WritableFolder, lower: &[LayerId]) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        self.inner.take_step_layer(f, lower)
    }
    fn take_copy_layer(&self, c: kiri_forge::ports::CopyLayer) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        self.copies.lock().unwrap().push(c.clone());
        self.inner.take_copy_layer(c)
    }
    fn import_layer(&self, d: &Digest, fill: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error>) -> Result<LayerId, kiri_forge::ports::Error> {
        self.inner.import_layer(d, fill)
    }
    fn record_image(&self, i: kiri_forge::ports::ImageRecord) -> Result<Digest, kiri_forge::ports::Error> {
        self.inner.record_image(i)
    }
}

/// Sets an extended attribute on the path itself, not a link's target.
fn set_xattr(path: &std::ffi::CStr, name: &std::ffi::CStr, value: &[u8]) -> bool {
    // SAFETY: valid C strings and a value of the stated length.
    #[cfg(target_os = "linux")]
    let r = unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
    // SAFETY: as above; macOS takes a position and the no-follow flag.
    #[cfg(target_os = "macos")]
    let r = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0, libc::XATTR_NOFOLLOW) };
    r == 0
}

#[test]
fn a_copied_files_xattrs_reach_the_layer_entry() {
    let b = app_bench();
    let c = std::ffi::CString::new(b.ctx().join("a.txt").to_str().unwrap()).unwrap();
    if !set_xattr(&c, c"user.kiri", b"v") {
        return; // no user xattrs on this file system
    }
    let store = Recording { inner: &b.store, copies: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
    let r = build::build(b"FROM base:1\nCOPY a.txt /x\n", &b.ctx(), &b.opts(), ports, &mut |_| {});
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let copies = store.copies.lock().unwrap();
    assert_eq!(copies[0].entries[0].xattrs, vec![("user.kiri".to_string(), b"v".to_vec())]);
}

#[test]
fn a_big_label_is_kept() {
    let b = app_bench();
    let big = "x".repeat(60_000);
    let (built, _) = b.build(&format!("FROM base:1\nLABEL big={big} small=1\n"));
    let config = b.config(&built.id);
    assert_eq!(config["config"]["Labels"]["small"], "1", "{}", &config.to_string()[..300]);
    assert_eq!(config["config"]["Labels"]["big"].as_str().map(str::len), Some(60_000));
}

/// Makes `rel` in the context unreadable (mode bits): the tests run as a
/// plain user, so the kernel refuses it to the build as to a client.
fn deny(b: &Bench, rel: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(b.ctx().join(rel), fs::Permissions::from_mode(mode)).unwrap();
}

/// Gives the context back its modes, so the temp folder can go.
fn allow_all(b: &Bench) {
    let _ = std::process::Command::new("chmod").args(["-R", "u+rwx"]).arg(b.ctx()).status();
}

fn as_root() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0")))
}

#[test]
fn a_context_entry_the_user_cannot_read_fails_as_the_clients_read_does() {
    if as_root() {
        return;
    }
    // BK FAIL: the reference copies
    // the file as an empty one; here it fails as the client's own open does.
    let b = app_bench();
    b.file("secret", b"SECRET");
    deny(&b, "secret", 0o000);
    let (r, _) = b.build_with("FROM base:1\nCOPY . /app/\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "error from sender: open secret: permission denied");
    allow_all(&b);
    // a folder: as the reference prints it
    let b = app_bench();
    b.file("d/x/f", b"SECRET");
    deny(&b, "d", 0o000);
    let (r, _) = b.build_with("FROM base:1\nCOPY . /app/\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "error from sender: open d: permission denied");
    allow_all(&b);
    let b = app_bench();
    b.file("d/f", b"SECRET");
    deny(&b, "d", 0o600);
    let (r, _) = b.build_with("FROM base:1\nCOPY . /app/\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "error from sender: lstat d/f: permission denied");
    allow_all(&b);
    // BK FAIL: the reference takes
    // it as absent
    let b = app_bench();
    b.file("secret", b"SECRET");
    b.file(".dockerignore", b"secret\n");
    deny(&b, ".dockerignore", 0o000);
    let (r, _) = b.build_with("FROM base:1\nCOPY . /app/\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "error from sender: open .dockerignore: permission denied");
    allow_all(&b);
}

#[test]
fn what_the_build_never_reads_may_be_unreadable() {
    if as_root() {
        return;
    }
    // as on the reference: left out by .dockerignore, or not named by COPY
    let b = app_bench();
    b.file("secret", b"SECRET");
    b.file("d/f", b"SECRET");
    b.file(".dockerignore", b"secret\nd\n");
    deny(&b, "secret", 0o000);
    deny(&b, "d", 0o000);
    let (r, text) = b.build_with("FROM base:1\nCOPY . /app/\n", &b.opts());
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    allow_all(&b);
    let b = app_bench();
    b.file("d/f", b"SECRET");
    deny(&b, "d", 0o000);
    let (r, text) = b.build_with("FROM base:1\nCOPY a.txt /app/\n", &b.opts());
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    allow_all(&b);
}

#[test]
fn a_context_bind_of_what_the_user_cannot_read_fails_as_a_copy_of_it_does() {
    if as_root() {
        return;
    }
    let b = app_bench();
    b.script("ls /in", &[]);
    b.file("d/ok", b"ok");
    b.file("d/secret", b"SECRET");
    deny(&b, "d/secret", 0o000);
    let mut opts = b.opts();
    opts.mount_kinds = ["bind", "bind-context"].map(String::from).into();
    let (r, _) = b.build_with("FROM base:1\nRUN --mount=type=bind,source=d,target=/in ls /in\n", &opts);
    assert_eq!(r.unwrap_err().0, "error from sender: open d/secret: permission denied");
    assert!(b.runner.requests().is_empty(), "the step never ran with the folder mounted");
    allow_all(&b);
}

/// The first macOS run: a RUN makes a user, and a COPY gives a file to it
/// with a mode. The daemon there runs as the user and could not chown a
/// file staged on the Mac's disk. A copy's owners never touch the host:
/// this runs as an ordinary user too.
#[test]
fn copy_chown_to_a_user_a_run_made_needs_no_privilege() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("f.txt", b"F\n");
    b.script("adduser -D -u 1234 app", &[("etc/passwd", b"root:x:0:0::/root:/bin/sh\napp:x:1234:1234::/home/app:/bin/sh\n"), ("etc/group", b"root:x:0:\napp:x:1234:\n")]);
    let store = Recording { inner: &b.store, copies: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
    let df = b"FROM base:1\nRUN adduser -D -u 1234 app\nCOPY --chown=app:app --chmod=640 f.txt /home/app/f.txt\n";
    let r = build::build(df, &b.ctx(), &b.opts(), ports, &mut |_| {});
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let copies = store.copies.lock().unwrap();
    let got: Vec<(&str, u32, u32, u32)> = copies[0].entries.iter().map(|e| (e.path.as_str(), e.mode, e.uid, e.gid)).collect();
    assert_eq!(got, vec![("home", 0o640, 1234, 1234), ("home/app", 0o640, 1234, 1234), ("home/app/f.txt", 0o640, 1234, 1234)]);
}

/// A stage's device node, fifo and file capability reach a COPY --from:
/// the stage's root is read from its layer tars' headers, not from a
/// folder an ordinary user could not make them in.
#[test]
fn copy_from_a_stage_keeps_devices_fifos_and_capabilities() {
    let mut t = tar::Builder::new(Vec::new());
    let mut dir = tar::Header::new_ustar();
    dir.set_entry_type(tar::EntryType::Directory);
    dir.set_mode(0o755);
    dir.set_size(0);
    t.append_data(&mut dir, "dev/", &[][..]).unwrap();
    let mut dev = tar::Header::new_ustar();
    dev.set_entry_type(tar::EntryType::Char);
    dev.set_mode(0o666);
    dev.set_device_major(1).unwrap();
    dev.set_device_minor(3).unwrap();
    dev.set_size(0);
    t.append_data(&mut dev, "dev/null", &[][..]).unwrap();
    let mut fifo = tar::Header::new_ustar();
    fifo.set_entry_type(tar::EntryType::Fifo);
    fifo.set_mode(0o600);
    fifo.set_size(0);
    t.append_data(&mut fifo, "dev/pipe", &[][..]).unwrap();
    let cap: &[u8] = &[1, 0, 0, 2, 0x00, 0x20, 0, 0];
    let mut rec = b"SCHILY.xattr.security.capability=".to_vec();
    rec.extend_from_slice(cap);
    rec.push(b'\n');
    let mut len = rec.len() + 3;
    while len.to_string().len() + 1 + rec.len() != len {
        len = len.to_string().len() + 1 + rec.len();
    }
    let mut pax_data = format!("{len} ").into_bytes();
    pax_data.extend_from_slice(&rec);
    let mut pax = tar::Header::new_ustar();
    pax.set_entry_type(tar::EntryType::XHeader);
    pax.set_size(pax_data.len() as u64);
    t.append_data(&mut pax, "PaxHeaders/ping", &pax_data[..]).unwrap();
    let mut f = tar::Header::new_ustar();
    f.set_mode(0o755);
    f.set_size(4);
    t.append_data(&mut f, "ping", &b"elf\n"[..]).unwrap();
    let mut img = base("docker.io/library/dev:1");
    img.layers.push(t.into_inner().unwrap());
    let b = Bench::new(&[base("docker.io/library/base:1"), img]);
    let store = Recording { inner: &b.store, copies: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
    let df = b"FROM dev:1 AS d\nFROM base:1\nCOPY --from=d /dev/null /dev/pipe /ping /x/\n";
    let r = build::build(df, &b.ctx(), &b.opts(), ports, &mut |_| {});
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let copies = store.copies.lock().unwrap();
    let by: std::collections::HashMap<&str, &kiri_forge::ports::CopyEntry> = copies[0].entries.iter().map(|e| (e.path.as_str(), e)).collect();
    assert_eq!(by["x/null"].kind, kiri_forge::ports::CopyKind::Device { block: false, major: 1, minor: 3 });
    assert_eq!((by["x/null"].mode, by["x/null"].uid), (0o666, 0));
    assert_eq!(by["x/pipe"].kind, kiri_forge::ports::CopyKind::Fifo);
    assert_eq!(by["x/ping"].xattrs, vec![("security.capability".to_string(), cap.to_vec())]);
}

#[test]
fn engine_options_take_every_planned_mount_kind() {
    let o = Options::for_engine(amd64());
    for k in ["tmpfs", "cache", "bind", "bind-context", "secret", "ssh"] {
        assert!(o.mount_kinds.contains(k), "{k}");
    }
    // No runner in the crate mounts a folder of a cache yet.
    assert!(!o.mount_kinds.contains("cache-source"));
    assert_eq!(o.dockerfile_name, "Dockerfile");
}

#[test]
fn owners_in_a_stage_survive_copy_from() {
    // A stage's file owned by uid 1 keeps that owner through COPY --from;
    // giving it needs root.
    if !support::as_root("owners_in_a_stage_survive_copy_from") {
        return;
    }
    let mut img = base("docker.io/library/owned:1");
    let mut b2 = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(2);
    h.set_mode(0o644);
    h.set_mtime(1_700_000_000);
    h.set_uid(1);
    h.set_gid(1);
    b2.append_data(&mut h, "daemonfile", &b"d\n"[..]).unwrap();
    img.layers.push(b2.into_inner().unwrap());
    let b = Bench::new(&[img]);
    let (built, _) = b.build("FROM owned:1 AS s\nFROM scratch\nCOPY --from=s /daemonfile /f\n");
    let rec = b.store.image(&built.id).unwrap();
    let layer = LayerId(rec["layers"][0].as_str().unwrap().into());
    let mut t = Vec::new();
    b.store.read_layer(&layer, &mut t).unwrap();
    let mut a = tar::Archive::new(t.as_slice());
    let e = a.entries().unwrap().next().unwrap().unwrap();
    assert_eq!((e.header().uid().unwrap(), e.header().gid().unwrap()), (1, 1));
}

#[test]
fn a_copy_into_a_deep_existing_folder_changes_only_that_folders_time() {
    let mut img = base("docker.io/library/deep:1");
    img.layers.push(tar_of(&[("usr/", b""), ("usr/local/", b""), ("usr/local/bin/", b"")]));
    let b = Bench::new(&[img]);
    b.file("run.sh", b"echo hi\n");
    let (built, _) = b.build("FROM deep:1\nCOPY run.sh /usr/local/bin/\n");
    let times = layer_times(&b, &built.id, 3);
    let of = |p: &str| times.iter().find(|(n, _)| n == p).map(|(_, t)| *t);
    assert_eq!(of("usr/"), Some(1_700_000_000), "{times:?}");
    assert_eq!(of("usr/local/"), Some(1_700_000_000), "{times:?}");
    assert_ne!(of("usr/local/bin/"), Some(1_700_000_000), "{times:?}");
}

#[test]
fn source_date_epoch_dates_only_the_workdir_itself() {
    let b = app_bench();
    let mut opts = b.opts();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "1600000000".into());
    let id = match b.build_with("FROM scratch\nWORKDIR /w/x\n", &opts) {
        (Ok(Outcome::Built(built)), _) => built.id,
        other => panic!("{other:?}"),
    };
    let times = layer_times(&b, &id, 0);
    assert_eq!(times[1], ("w/x/".to_string(), 1_600_000_000), "{times:?}");
    assert_ne!(times[0].1, 1_600_000_000, "{times:?}");
}

#[test]
fn a_dockerfile_over_16_mib_fails_as_buildkit_reads_it() {
    let b = app_bench();
    let big = format!("FROM base:1\n#{}\n", "x".repeat(16 << 20));
    let (r, _) = b.build_with(&big, &b.opts());
    assert_eq!(r.unwrap_err().0, "failed to read dockerfile: Dockerfile exceeds maximum allowed size of 16777216 bytes");
}

#[test]
fn a_missing_source_fails_under_buildkits_checksum_words() {
    let b = app_bench();
    let (r, _) = b.build_with("FROM base:1\nCOPY missing.txt /\n", &b.opts());
    let m = r.unwrap_err().0;
    assert!(m.starts_with("failed to compute cache key: failed to calculate checksum of ref "), "{m}");
    assert!(m.ends_with(": \"/missing.txt\": not found"), "{m}");
}

#[test]
fn copying_a_path_dockerignore_hides_warns_as_buildkit_does() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file(".dockerignore", b"secret.txt\n");
    b.file("secret.txt", b"s");
    b.file("a.txt", b"a");
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: &b.source, cache: &cache };
    let mut warnings = Vec::new();
    let r = build::build(b"FROM base:1\nCOPY a.txt /\nCOPY secret.txt /\n", &b.ctx(), &b.opts(), ports, &mut |e: Event<'_>| {
        if let Event::Warning { text } = e {
            warnings.push(text.to_owned());
        }
    });
    assert!(r.is_err(), "{r:?}");
    assert_eq!(warnings, ["CopyIgnoredFile: Attempting to Copy file \"secret.txt\" that is excluded by .dockerignore (line 3)"]);
}

/// The test layout's images, and URLs answered from a table: status,
/// Last-Modified, body.
struct WithUrls<'a> {
    inner: &'a OciLayout,
    urls: Vec<(&'static str, u16, Option<&'static str>, &'static [u8])>,
}

impl kiri_forge::ports::ImageSource for WithUrls<'_> {
    fn resolve(&self, r: &str, p: &Platform) -> Result<kiri_forge::ports::ResolvedImage, kiri_forge::ports::Error> {
        self.inner.resolve(r, p)
    }
    fn fetch_config(&self, i: &kiri_forge::ports::ResolvedImage) -> Result<Vec<u8>, kiri_forge::ports::Error> {
        self.inner.fetch_config(i)
    }
    fn fetch_layer(&self, i: &kiri_forge::ports::ResolvedImage, l: &kiri_forge::ports::LayerBlob, out: &mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error> {
        self.inner.fetch_layer(i, l, out)
    }
    fn fetch_url(&self, url: &str, out: &mut dyn std::io::Write) -> Result<kiri_forge::ports::HttpReply, kiri_forge::ports::Error> {
        let (_, status, lm, body) = self.urls.iter().find(|u| u.0 == url).copied().unwrap_or(("", 404, None, b""));
        if (200..300).contains(&status) {
            out.write_all(body)?;
        }
        Ok(kiri_forge::ports::HttpReply { status, last_modified: lm.map(str::to_owned) })
    }
}

fn build_with_urls(b: &Bench, dockerfile: &str, urls: &WithUrls<'_>) -> Result<Outcome, BuildError> {
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: urls, cache: &cache };
    let opts = Options { fetch_urls: true, ..b.opts() };
    build::build(dockerfile.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {})
}

#[test]
fn a_source_date_epoch_stage_takes_the_time_of_its_download_as_buildkit_does() {
    let b = app_bench();
    b.script("cat /etc/e", &[]);
    // A tar whose newest regular file is 1700000402 (a folder newer still does not count).
    let mut t = tar::Builder::new(Vec::new());
    for (name, mtime, dir) in [("d/", 1_800_000_000u64, true), ("d/a", 1_700_000_402, false), ("d/b", 1_600_000_000, false)] {
        let mut h = tar::Header::new_ustar();
        h.set_size(if dir { 0 } else { 1 });
        h.set_mode(0o644);
        h.set_mtime(mtime);
        h.set_entry_type(if dir { tar::EntryType::Directory } else { tar::EntryType::Regular });
        t.append_data(&mut h, name, if dir { &b""[..] } else { &b"x"[..] }).unwrap();
    }
    let plain: &'static [u8] = Box::leak(t.into_inner().unwrap().into_boxed_slice());
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, plain).unwrap();
    let gzipped: &'static [u8] = Box::leak(gz.finish().unwrap().into_boxed_slice());
    let urls = WithUrls {
        inner: &b.source,
        urls: vec![
            ("http://h/lm.tar", 200, Some("Thu, 02 Jan 2020 03:04:05 GMT"), plain),
            ("http://h/v2/src.tar", 200, None, plain),
            ("http://h/src.tar.gz", 200, None, gzipped),
            ("http://h/notes.txt", 200, None, b"not an archive"),
        ],
    };
    let build = |df: &str, sde: &str| {
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &b.runner, store: &b.store, images: &urls, cache: &cache };
        let mut opts = Options { fetch_urls: true, no_cache: true, ..b.opts() };
        opts.build_args.insert("SOURCE_DATE_EPOCH".into(), sde.into());
        match build::build(df.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {}) {
            Ok(Outcome::Built(built)) => (b.config(&built.id), b.runner.requests().pop().unwrap()),
            other => panic!("{df}: {other:?}"),
        }
    };
    let run = "FROM base:1\nARG SOURCE_DATE_EPOCH\nRUN cat /etc/e\n";
    // The Last-Modified it was sent with.
    let (config, req) = build(&format!("FROM scratch AS src\nADD http://h/lm.tar /\n{run}"), "src");
    assert_eq!(config["created"], "2020-01-02T03:04:05Z", "{config}");
    assert!(req.env.contains(&"SOURCE_DATE_EPOCH=1577934245".to_string()), "{:?}", req.env);
    // Else the newest regular file of the archive, plain or compressed; the
    // stage's own ARG names the URL, and a stage name matches in any case.
    let (config, req) = build(&format!("FROM scratch AS Src\nARG V=v2\nADD http://h/${{V}}/src.tar /\n{run}"), "src");
    assert_eq!(config["created"], "2023-11-14T22:20:02Z", "{config}");
    assert!(req.env.contains(&"SOURCE_DATE_EPOCH=1700000402".to_string()), "{:?}", req.env);
    let (config, _) = build(&format!("FROM scratch AS src\nADD http://h/src.tar.gz /\n{run}"), "src");
    assert_eq!(config["created"], "2023-11-14T22:20:02Z", "{config}");
    // A file that is no archive gives no time: no SOURCE_DATE_EPOCH at all.
    let (config, req) = build(&format!("FROM scratch AS src\nADD http://h/notes.txt /\n{run}"), "src");
    assert_ne!(config["created"], "1970-01-01T00:00:00Z", "{config}");
    assert!(!req.env.iter().any(|e| e.starts_with("SOURCE_DATE_EPOCH=")), "{:?}", req.env);
    // A download that fails, and a git source, still go to BuildKit.
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: &urls, cache: &cache };
    let mut opts = Options { fetch_urls: true, ..b.opts() };
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "src".into());
    for df in ["FROM scratch AS src\nADD http://h/missing.tar /\nFROM base:1\n", "FROM scratch AS src\nADD https://h/r.git#main /\nFROM base:1\n"] {
        let r = build::build(df.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {});
        assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m == "SOURCE_DATE_EPOCH"), "{df}: {r:?}");
    }
}

#[test]
fn add_of_a_url_is_the_download_as_buildkit_saves_it() {
    let b = app_bench();
    let urls = WithUrls {
        inner: &b.source,
        urls: vec![("http://h/d/foo", 200, Some("Thu, 02 Jan 2020 03:04:05 GMT"), b"content1"), ("http://h/plain", 200, None, b"p")],
    };
    let built = match build_with_urls(&b, "FROM base:1\nADD http://h/d/foo /dest/\nADD --chmod=644 http://h/plain /p\n", &urls) {
        Ok(Outcome::Built(built)) => built,
        other => panic!("{other:?}"),
    };
    let rec = b.store.image(&built.id).unwrap();
    let entries = |n: usize| {
        let mut t = Vec::new();
        b.store.read_layer(&LayerId(rec["layers"][n].as_str().unwrap().into()), &mut t).unwrap();
        tar::Archive::new(std::io::Cursor::new(t)).entries().unwrap().map(|e| {
            let e = e.unwrap();
            let h = e.header();
            (e.path().unwrap().to_str().unwrap().to_owned(), h.mode().unwrap(), h.mtime().unwrap(), h.uid().unwrap())
        }).collect::<Vec<_>>()
    };
    assert!(entries(2).contains(&("dest/foo".to_string(), 0o600, 1_577_934_245, 0)), "{:?}", entries(2));
    assert!(entries(3).contains(&("p".to_string(), 0o644, 0, 0)), "{:?}", entries(3));
    // the same again: answered from the cache, the same image
    let again = match build_with_urls(&b, "FROM base:1\nADD http://h/d/foo /dest/\nADD --chmod=644 http://h/plain /p\n", &urls) {
        Ok(Outcome::Built(x)) => x,
        other => panic!("{other:?}"),
    };
    assert_eq!(again.id, built.id);
    assert!(again.steps.iter().all(|s| s.cached), "{:?}", again.steps);
}

#[test]
fn add_of_a_url_fails_as_buildkit_does() {
    let b = app_bench();
    let urls = WithUrls { inner: &b.source, urls: vec![("http://h/foo", 200, None, b"content1")] };
    let e = build_with_urls(&b, "FROM base:1\nADD http://h/missing /x\n", &urls).unwrap_err();
    assert_eq!(e.0, "invalid response status 404");
    let e = build_with_urls(&b, "FROM base:1\nADD --checksum=sha256:0000000000000000000000000000000000000000000000000000000000000000 http://h/foo /x\n", &urls).unwrap_err();
    assert_eq!(e.0, "digest mismatch for http://h/foo: sha256:d0b425e00e15a0d36b9b361f02bab63563aed6cb4665083905386c55d5b679fa (expected: sha256:0000000000000000000000000000000000000000000000000000000000000000)");
    let ok = build_with_urls(&b, "FROM base:1\nADD --checksum=sha256:d0b425e00e15a0d36b9b361f02bab63563aed6cb4665083905386c55d5b679fa http://h/foo /x\n", &urls);
    assert!(matches!(ok, Ok(Outcome::Built(_))), "{ok:?}");
}

#[test]
fn add_of_a_url_falls_back_when_the_source_cannot_fetch() {
    let b = app_bench();
    let (r, _) = b.build_with("FROM base:1\nADD http://h/foo /x\n", &b.opts());
    assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m == "ADD of a URL"), "{r:?}");
}

#[test]
fn a_named_image_context_replaces_the_stage_of_that_name() {
    let b = Bench::new(&[base("docker.io/library/base:1"), base("docker.io/library/other:2")]);
    let mut opts = b.opts();
    opts.named_contexts.insert("busy".into(), build::NamedContext::Image("other:2".into()));
    // the stage's own RUN never runs: the runner has no script for it
    let (r, text) = b.build_with("FROM base:1 AS busy\nRUN exit 1\nFROM scratch\nCOPY --from=busy /etc/passwd /p\n", &opts);
    let Ok(Outcome::Built(built)) = r else { panic!("{r:?}\n{text}") };
    assert!(text.contains("[context busy] load metadata for other:2"), "{text}");
    let files = b.layer_files(&built.id, 0);
    assert!(files.iter().any(|(n, d)| n == "p" && d.starts_with(b"root:")), "{files:?}");
}

#[test]
fn a_named_context_folder_is_a_stage_of_its_files_with_its_own_dockerignore() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let dir = b.dir.path().join("named");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("out"), b"named").unwrap();
    fs::write(dir.join("out2"), b"hidden").unwrap();
    fs::write(dir.join(".dockerignore"), b"out2\n").unwrap();
    let mut opts = b.opts();
    opts.named_contexts.insert("base".into(), build::NamedContext::Local(dir));
    let (r, text) = b.build_with("FROM busybox AS base\nRUN exit 1\nFROM scratch\nCOPY --from=base /o* /\n", &opts);
    let Ok(Outcome::Built(built)) = r else { panic!("{r:?}\n{text}") };
    let files = b.layer_files(&built.id, 0);
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["out"], "{files:?}");
}

#[test]
fn copy_link_copies_onto_an_empty_root_and_stacks_it() {
    let b = app_bench();
    b.file("f", b"F\n");
    // the stage's /etc is a folder; with --link a file named /etc replaces it
    let (built, _) = b.build("FROM base:1\nCOPY --link f /etc\nCOPY --link --chown=7:8 f /new/dir/g\n");
    let rec = b.store.image(&built.id).unwrap();
    let entries = |n: usize| {
        let mut t = Vec::new();
        b.store.read_layer(&LayerId(rec["layers"][n].as_str().unwrap().into()), &mut t).unwrap();
        tar::Archive::new(std::io::Cursor::new(t)).entries().unwrap().map(|e| {
            let e = e.unwrap();
            let h = e.header();
            (e.path().unwrap().to_str().unwrap().to_owned(), h.entry_type().is_file(), h.mode().unwrap(), h.uid().unwrap())
        }).collect::<Vec<_>>()
    };
    assert_eq!(entries(2), [("etc".to_string(), true, 0o644, 0)]);
    // parents made on scratch: 0755, owned as --chown says
    assert_eq!(entries(3), [("new/".to_string(), false, 0o755, 7), ("new/dir/".to_string(), false, 0o755, 7), ("new/dir/g".to_string(), true, 0o644, 7)]);
    let (r, _) = b.build_with("FROM base:1\nCOPY --link --chown=app f /f\n", &b.opts());
    assert!(r.unwrap_err().0.contains("can't be resolved when used with --link"));
}

#[test]
fn copies_buildkit_refuses_and_their_words() {
    let b = app_bench();
    b.file("d/x", b"x");
    b.file("src/f", b"f");
    b.script("echo f > /x", &[("x", b"f\n")]);
    b.script("mkdir -p /d/f/sub", &[("d/f/sub/.keep", b"")]);
    let (r, _) = b.build_with("FROM base:1\nRUN echo f > /x\nCOPY d /x\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "cannot copy to non-directory: /x");
    let (r, _) = b.build_with("FROM base:1\nRUN mkdir -p /d/f/sub\nCOPY src /d\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "cannot replace to directory /d/f with file");
    let (r, _) = b.build_with("FROM base:1\nRUN []\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "failed to marshal LLB definition: arguments are required");
    let (r, _) = b.build_with("FROM base:1\nCOPY --from=scratch /etc/hostname /h\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "lstat /etc/hostname: no such file or directory");
}

#[test]
fn progress_names_the_transfers_as_buildkit_does() {
    let b = app_bench();
    let (_, text) = b.build("FROM base:1\nCOPY a.txt /\n");
    for want in ["#1 transferring dockerfile: 25B done\n", "[internal] load .dockerignore\n", "#3 transferring context: 2B done\n", "[internal] load build context\n#5 transferring context: 2B done\n"] {
        assert!(text.contains(want), "{want:?} in\n{text}");
    }
}

#[test]
fn a_bad_dockerignore_pattern_fails_where_buildkit_fails_it() {
    let b = app_bench();
    b.file(".dockerignore", b"[\n");
    let (r, text) = b.build_with("FROM base:1\nCOPY a.txt /\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "syntax error in pattern");
    assert!(!text.contains("load build context"), "{text}");
    b.file(".dockerignore", b"[z-a]\n");
    let (r, _) = b.build_with("FROM base:1\nCOPY a.txt /\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "error from sender: failed to match excludepatterns: syntax error in pattern");
}

#[test]
fn a_workdir_made_in_a_setgid_folder_takes_its_bit_and_group() {
    let mut img = base("docker.io/library/sg:1");
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(0);
    h.set_mode(0o2755);
    h.set_mtime(1_700_000_000);
    h.set_uid(1000);
    h.set_gid(1000);
    h.set_entry_type(tar::EntryType::Directory);
    b.append_data(&mut h, "s/", &b""[..]).unwrap();
    img.layers.push(b.into_inner().unwrap());
    let b = Bench::new(&[img]);
    let (built, _) = b.build("FROM sg:1\nWORKDIR /s/bar\n");
    let rec = b.store.image(&built.id).unwrap();
    let mut t = Vec::new();
    b.store.read_layer(&LayerId(rec["layers"][3].as_str().unwrap().into()), &mut t).unwrap();
    let got: Vec<(String, u32, u64)> = tar::Archive::new(std::io::Cursor::new(t)).entries().unwrap().map(|e| {
        let e = e.unwrap();
        (e.path().unwrap().to_str().unwrap().to_owned(), e.header().mode().unwrap(), e.header().gid().unwrap())
    }).collect();
    assert!(got.contains(&("s/bar/".to_string(), 0o2755, 1000)), "{got:?}");
}

/// The diff_id each layer of an image is recorded with, against the
/// sha256 of the tar the store gives for it.
fn diff_ids_match(b: &Bench, id: &Digest) {
    let rec = b.store.image(id).unwrap();
    let config: serde_json::Value = serde_json::from_str(rec["config"].as_str().unwrap()).unwrap();
    for (i, l) in rec["layers"].as_array().unwrap().iter().enumerate() {
        let mut t = Vec::new();
        b.store.read_layer(&LayerId(l.as_str().unwrap().into()), &mut t).unwrap();
        assert_eq!(config["rootfs"]["diff_ids"][i].as_str().unwrap(), Digest::of(&t).as_str(), "layer {i}");
    }
}

#[test]
fn a_context_file_hard_linked_outside_the_context_is_a_plain_file() {
    let b = app_bench();
    b.file("h", b"linked\n");
    fs::hard_link(b.ctx().join("h"), b.dir.path().join("outside-h")).unwrap();
    b.file("d/x", b"x\n");
    fs::hard_link(b.ctx().join("d/x"), b.ctx().join("d/y")).unwrap();
    let (built, _) = b.build("FROM base:1\nCOPY h /h\nCOPY h /h2\nCOPY d /d\nCOPY . /all/\n");
    diff_ids_match(&b, &built.id);
}

#[test]
fn the_check_build_arg_replaces_the_check_directive() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let mut opts = b.opts();
    opts.build_args.insert("BUILDKIT_DOCKERFILE_CHECK".into(), "skip=all".into());
    let (r, _) = b.build_with("#check=error=true\nFROM base:1 as b\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    opts.build_args.insert("BUILDKIT_DOCKERFILE_CHECK".into(), "error=true".into());
    let (r, _) = b.build_with("#check=skip=all\nFROM base:1 as b\n", &opts);
    assert!(r.unwrap_err().0.contains("lint violation found for rules: FromAsCasing"));
}

/// A store that gives a wrong diff_id for the copy layers it takes.
struct Lying<'a> {
    inner: &'a DirStore,
    made: std::sync::Mutex<Vec<LayerId>>,
}

impl kiri_forge::ports::LayerStore for Lying<'_> {
    fn find_layer(&self, d: &Digest) -> Result<Option<LayerId>, kiri_forge::ports::Error> {
        self.inner.find_layer(d)
    }
    fn diff_id(&self, l: &LayerId) -> Result<Digest, kiri_forge::ports::Error> {
        if self.made.lock().unwrap().contains(l) {
            return Ok(Digest::of(b"not this layer"));
        }
        self.inner.diff_id(l)
    }
    fn read_layer(&self, l: &LayerId, out: &mut dyn std::io::Write) -> Result<u64, kiri_forge::ports::Error> {
        self.inner.read_layer(l, out)
    }
    fn take_step_layer(&self, f: kiri_forge::ports::WritableFolder, lower: &[LayerId]) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        self.inner.take_step_layer(f, lower)
    }
    fn take_copy_layer(&self, c: kiri_forge::ports::CopyLayer) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        let l = self.inner.take_copy_layer(c)?;
        self.made.lock().unwrap().push(l.id.clone());
        Ok(l)
    }
    fn import_layer(&self, d: &Digest, fill: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error>) -> Result<LayerId, kiri_forge::ports::Error> {
        self.inner.import_layer(d, fill)
    }
    fn record_image(&self, i: kiri_forge::ports::ImageRecord) -> Result<Digest, kiri_forge::ports::Error> {
        self.inner.record_image(i)
    }
}

#[test]
fn verify_mode_refuses_a_layer_whose_tar_is_not_its_diff_id() {
    let b = app_bench();
    let store = Lying { inner: &b.store, made: Default::default() };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
    let opts = Options { verify_layers: true, no_cache: true, ..b.opts() };
    let r = build::build(b"FROM base:1\nCOPY a.txt /a\n", &b.ctx(), &opts, ports, &mut |_| {});
    let e = r.unwrap_err().0;
    assert!(e.contains("its tar hashes to sha256:") && e.ends_with("the image is not recorded"), "{e}");
}

#[test]
fn a_global_arg_default_is_the_source_date_epoch_and_context_is_none_for_a_folder() {
    let b = app_bench();
    let id = match b.build_with("ARG SOURCE_DATE_EPOCH=1000000000\nFROM base:1\nWORKDIR /w\n", &b.opts()) {
        (Ok(Outcome::Built(built)), _) => built.id,
        other => panic!("{other:?}"),
    };
    assert_eq!(b.config(&id)["created"], "2001-09-09T01:46:40Z");
    let mut opts = b.opts();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "context".into());
    assert!(matches!(b.build_with("FROM base:1\nWORKDIR /w\n", &opts).0, Ok(Outcome::Built(_))));
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "src".into());
    let (r, _) = b.build_with("FROM scratch AS src\nADD https://example.invalid/x.tar /\nFROM base:1\n", &opts);
    assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m == "SOURCE_DATE_EPOCH"), "{r:?}");
}

#[test]
fn a_linked_dockerignore_is_read_and_a_non_utf8_name_goes_to_buildkit() {
    let b = app_bench();
    b.file("ignore.list", b"/big\n");
    b.file("big/x", b"x");
    b.file("keep.txt", b"k");
    std::os::unix::fs::symlink("ignore.list", b.ctx().join(".dockerignore")).unwrap();
    let (built, _) = b.build("FROM scratch\nCOPY . /ctx/\n");
    let names: Vec<String> = b.layer_files(&built.id, 0).into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&"ctx/keep.txt".to_string()) && !names.iter().any(|n| n.starts_with("ctx/big")), "{names:?}");
    use std::os::unix::ffi::OsStrExt as _;
    match fs::write(b.ctx().join(std::ffi::OsStr::from_bytes(b"n\xff")), b"x") {
        Ok(()) => {}
        // macOS's file systems (APFS) refuse a name that is not UTF-8, so no
        // context there can hold one: nothing to check.
        Err(e) if e.raw_os_error() == Some(libc::EILSEQ) => return,
        Err(e) => panic!("{e}"),
    }
    let (r, _) = b.build_with("FROM scratch\nCOPY . /ctx/\n", &b.opts());
    assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m.contains("UTF-8")), "{r:?}");
}

#[test]
fn rewrite_timestamp_clamps_the_new_layers_times_to_the_epoch() {
    let b = app_bench();
    let mut opts = b.opts();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "1000000000".into());
    opts.rewrite_timestamp = true;
    let long = format!("d/{}/{}", "n".repeat(90), "m".repeat(60));
    b.file(&long, b"long name\n");
    let id = match b.build_with("FROM base:1\nCOPY a.txt /a\nCOPY d /d\n", &opts) {
        (Ok(Outcome::Built(built)), _) => built.id,
        other => panic!("{other:?}"),
    };
    diff_ids_match(&b, &id);
    for n in [2, 3] {
        for (p, t) in layer_times(&b, &id, n) {
            assert_eq!(t, 1_000_000_000, "{p}");
        }
    }
    // base layers stay as they are
    assert_eq!(layer_times(&b, &id, 0)[0].1, 1_700_000_000);
    // the exporter's own empty epoch: no rewrite
    opts.exporter_epoch = Some(String::new());
    let id = match b.build_with("FROM base:1\nCOPY a.txt /a\n", &opts) {
        (Ok(Outcome::Built(built)), _) => built.id,
        other => panic!("{other:?}"),
    };
    assert!(layer_times(&b, &id, 2)[0].1 > 1_000_000_000);
}

#[test]
fn a_cache_mount_with_owner_and_mode_builds_natively() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("true", &[]);
    let opts = Options { mount_kinds: ["cache"].map(String::from).into(), ..b.opts() };
    let r = b.build_with("FROM base:1\nRUN --mount=type=cache,target=/c,uid=1001,gid=1002,mode=0751 true\n", &opts).0;
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let req = b.runner.requests().pop().unwrap();
    assert!(matches!(&req.mounts[0].kind, kiri_forge::ports::MountKind::CacheFolder { uid: 1001, gid: 1002, mode: 0o751, seed: None, .. }), "{:?}", req.mounts);
}

/// A cache mount's `source=` is a folder of the cache, as BuildKit mounts
/// it, so a runner that doesn't take `cache-source` never gets the step,
/// with `from=` or without. The build goes to BuildKit before any step runs.
#[test]
fn a_cache_mounts_source_folder_goes_to_buildkit_unless_the_runner_takes_it() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    let opts = Options { mount_kinds: ["cache"].map(String::from).into(), ..b.opts() };
    for from in ["", ",from=scratch", ",from=e", ",from=s"] {
        let df = format!("FROM scratch AS e\nENV E=1\nFROM base:1 AS s\nRUN make\nFROM base:1\nRUN true\nRUN --mount=type=cache,id=c,source=/sub,target=/c{from} true\n");
        let r = b.build_with(&df, &opts).0;
        assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m == "RUN --mount=type=cache,source="), "{from}: {r:?}");
    }
    assert_eq!(b.runner.calls(), 0);
}

/// A runner that takes `cache-source` gets the folder, and with `from=` the
/// whole stage to seed the cache with, as BuildKit does. With `uid=` the
/// folder wins over the owner, as in BuildKit's `dispatchRunMounts`.
#[test]
fn a_cache_mounts_source_folder_reaches_a_runner_that_takes_it() {
    use kiri_forge::ports::MountKind;
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make", &[("out/x", b"x")]);
    b.script("true", &[]);
    b.script("echo uid", &[]);
    let opts = Options { mount_kinds: ["cache", "cache-source"].map(String::from).into(), ..b.opts() };
    let r = b.build_with("FROM base:1 AS s\nRUN make\nFROM base:1\nRUN --mount=type=cache,from=s,source=/out,target=/c true\n", &opts).0;
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let req = b.runner.requests().pop().unwrap();
    assert!(matches!(&req.mounts[0].kind, MountKind::CacheFolder { path, seed: Some((_, from)), .. } if path == "/out" && from == "/"), "{:?}", req.mounts);
    for df in ["FROM base:1\nRUN --mount=type=cache,id=c,source=/sub,target=/c true\n", "FROM base:1\nRUN --mount=type=cache,id=c,source=/sub,target=/c,uid=1000 echo uid\n"] {
        let calls = b.runner.calls();
        let r = b.build_with(df, &opts).0;
        assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
        assert_eq!(b.runner.calls(), calls + 1, "{df}");
        let req = b.runner.requests().pop().unwrap();
        assert!(matches!(&req.mounts[0].kind, MountKind::CacheFolder { path, seed: None, uid: 0, .. } if path == "/sub"), "{df}: {:?}", req.mounts);
    }
}

/// A store that gives each step's layer the folder times it is told to,
/// in order, as Kiri's guest reports the folders a step's tar leaves out.
struct Timed<'a> {
    inner: &'a DirStore,
    times: std::sync::Mutex<std::collections::VecDeque<Vec<kiri_forge::ports::FolderTime>>>,
    by_file: Vec<(&'static str, Vec<kiri_forge::ports::FolderTime>)>,
}

impl kiri_forge::ports::LayerStore for Timed<'_> {
    fn find_layer(&self, d: &Digest) -> Result<Option<LayerId>, kiri_forge::ports::Error> {
        self.inner.find_layer(d)
    }
    fn diff_id(&self, l: &LayerId) -> Result<Digest, kiri_forge::ports::Error> {
        self.inner.diff_id(l)
    }
    fn read_layer(&self, l: &LayerId, out: &mut dyn std::io::Write) -> Result<u64, kiri_forge::ports::Error> {
        self.inner.read_layer(l, out)
    }
    fn take_step_layer(&self, f: kiri_forge::ports::WritableFolder, lower: &[LayerId]) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        // By the file the step wrote, when one is named; else in turn.
        let named = self.by_file.iter().find(|(name, _)| f.path.join(name).exists()).map(|(_, t)| t.clone());
        let mut l = self.inner.take_step_layer(f, lower)?;
        l.folder_times = named.unwrap_or_else(|| self.times.lock().unwrap().pop_front().unwrap_or_default());
        Ok(l)
    }
    fn take_copy_layer(&self, c: kiri_forge::ports::CopyLayer) -> Result<kiri_forge::ports::NewLayer, kiri_forge::ports::Error> {
        self.inner.take_copy_layer(c)
    }
    fn import_layer(&self, d: &Digest, fill: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error>) -> Result<LayerId, kiri_forge::ports::Error> {
        self.inner.import_layer(d, fill)
    }
    fn record_image(&self, i: kiri_forge::ports::ImageRecord) -> Result<Digest, kiri_forge::ports::Error> {
        self.inner.record_image(i)
    }
}

/// A folder a step's tar leaves out but whose time the step changed has
/// that time in a `COPY --from` of the stage, as BuildKit's snapshot gives
/// it. The time is the step's: two steps with the same tar
/// keep their own, and a rebuild from the cache gives them back.
#[test]
fn a_copy_from_a_stage_sees_the_folder_times_of_its_steps() {
    let b = app_bench();
    // b on a, so the steps run in this order (the store hands out times in turn).
    let df = "FROM base:1 AS a\nRUN echo hi > /hello\nFROM a AS b\nENV X=1\nRUN echo hi > /hello\nFROM scratch\nCOPY --from=a /etc /a\nCOPY --from=b /etc /b\n";
    let ft = |s: i64| vec![kiri_forge::ports::FolderTime { path: "etc".into(), mtime_ns: s * 1_000_000_000 }];
    let build = |times: Vec<Vec<kiri_forge::ports::FolderTime>>| {
        let store = Timed { inner: &b.store, times: std::sync::Mutex::new(times.into()), by_file: Vec::new() };
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
        match build::build(df.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |_| {}) {
            Ok(Outcome::Built(built)) => built,
            other => panic!("{other:?}"),
        }
    };
    let built = build(vec![ft(1_100_000_000), ft(1_200_000_000)]);
    let rec = b.store.image(&built.id).unwrap();
    let layers: Vec<&str> = rec["layers"].as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
    assert_eq!(b.runner.calls(), 2);
    assert_eq!(layer_times(&b, &built.id, 0)[0], ("a/".to_string(), 1_100_000_000));
    assert_eq!(layer_times(&b, &built.id, 1)[0], ("b/".to_string(), 1_200_000_000));
    // Answered from the cache, with no times from the store: the same image.
    let again = build(Vec::new());
    assert_eq!(b.runner.calls(), 2);
    assert_eq!(again.id, built.id, "{layers:?}");
}

/// As above, with the two stages built at once on threads of their own:
/// each step's folder times reach the COPY --from of its stage, and a
/// rebuild from the cache gives the same image.
#[test]
fn stages_built_at_once_keep_the_folder_times_of_their_steps() {
    let b = app_bench();
    b.script("echo a > /etc/a", &[("etc/a", b"a\n")]);
    b.script("echo b > /etc/b", &[("etc/b", b"b\n")]);
    let df = "FROM base:1 AS a\nRUN echo a > /etc/a\nFROM base:1 AS b\nRUN echo b > /etc/b\nFROM scratch\nCOPY --from=a /etc /a\nCOPY --from=b /etc /b\n";
    let ft = |s: i64| vec![kiri_forge::ports::FolderTime { path: "etc".into(), mtime_ns: s * 1_000_000_000 }];
    let build = |by_file: Vec<(&'static str, Vec<kiri_forge::ports::FolderTime>)>| {
        let store = Timed { inner: &b.store, times: Default::default(), by_file };
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &b.runner, store: &store, images: &b.source, cache: &cache };
        match build::build(df.as_bytes(), &b.ctx(), &b.opts(), ports, &mut |_| {}) {
            Ok(Outcome::Built(built)) => built,
            other => panic!("{other:?}"),
        }
    };
    let built = build(vec![("etc/a", ft(1_100_000_000)), ("etc/b", ft(1_200_000_000))]);
    assert_eq!(b.runner.calls(), 2);
    assert_eq!(layer_times(&b, &built.id, 0)[0], ("a/".to_string(), 1_100_000_000));
    assert_eq!(layer_times(&b, &built.id, 1)[0], ("b/".to_string(), 1_200_000_000));
    let again = build(Vec::new());
    assert_eq!(b.runner.calls(), 2);
    assert_eq!(again.id, built.id);
}

// ---- Build-wide RUN options ----

#[test]
fn global_network_shm_size_and_ulimits_reach_every_run() {
    use kiri_forge::ports::{MountKind, Network, Ulimit};
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("one", &[]);
    b.script("two", &[]);
    let mut opts = b.opts();
    opts.mount_kinds.insert("tmpfs".into());
    // buildx's `--network host` grants network.host along with it.
    opts.network = Network::Host;
    opts.shm_size = 134_217_728;
    opts.ulimits = vec![Ulimit { name: "nofile".into(), soft: 1062, hard: 1062 }];
    let (r, text) = b.build_with("FROM base:1\nRUN one\nRUN --network=none two\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let reqs = b.runner.requests();
    assert_eq!(reqs.iter().map(|r| r.network).collect::<Vec<_>>(), [Network::Host, Network::None]);
    for req in &reqs {
        assert_eq!(req.ulimits, opts.ulimits);
        let shm: Vec<_> = req.mounts.iter().filter(|m| m.target == "/dev/shm").collect();
        assert_eq!(shm.len(), 1, "{:?}", req.mounts);
        assert_eq!(shm[0].kind, MountKind::TmpfsSized { bytes: 134_217_728 });
    }
    // Each is part of the step's key, as in BuildKit's ExecOp.
    let calls = b.runner.calls();
    opts.ulimits[0].soft = 1000;
    assert!(matches!(b.build_with("FROM base:1\nRUN one\nRUN --network=none two\n", &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), calls + 2, "a new ulimit runs the steps again");
    opts.shm_size = 0;
    assert!(matches!(b.build_with("FROM base:1\nRUN one\nRUN --network=none two\n", &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), calls + 4, "so does a new shm size");
    assert!(b.runner.requests().last().unwrap().mounts.is_empty());
    opts.build_args.insert("BUILDKIT_SANDBOX_HOSTNAME".into(), "one".into());
    assert!(matches!(b.build_with("FROM base:1\nRUN one\nRUN --network=none two\n", &opts).0, Ok(Outcome::Built(_))));
    assert_eq!(b.runner.calls(), calls + 6, "and a new sandbox hostname");
}

#[test]
fn a_host_network_step_needs_the_entitlement() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("ip link", &[]);
    let (r, text) = b.build_with("FROM base:1\nRUN --network=host ip link\n", &b.opts());
    assert_eq!(r.unwrap_err().0, "failed to load LLB: network.host is not allowed", "{text}");
    assert_eq!(b.runner.calls(), 0);
    let mut opts = b.opts();
    opts.entitlements.insert("network.host".into());
    let (r, text) = b.build_with("FROM base:1\nRUN --network=host ip link\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    assert_eq!(b.runner.requests().pop().unwrap().network, kiri_forge::ports::Network::Host);
}

#[test]
fn a_url_named_context_gives_its_time_to_source_date_epoch_and_its_file_to_a_stage() {
    let b = app_bench();
    b.script("cat /etc/e", &[]);
    let mut t = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(1);
    h.set_mode(0o644);
    h.set_mtime(1_700_000_602);
    t.append_data(&mut h, "foo", &b"x"[..]).unwrap();
    let tarball: &'static [u8] = Box::leak(t.into_inner().unwrap().into_boxed_slice());
    let urls = WithUrls {
        inner: &b.source,
        urls: vec![("http://h/lm.tar", 200, Some("Tue, 14 Nov 2023 22:23:21 GMT"), tarball), ("http://h/src.tar", 200, None, tarball)],
    };
    let build = |df: &str, url: &str, sde: Option<&str>| {
        let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
        let ports = Ports { runner: &b.runner, store: &b.store, images: &urls, cache: &cache };
        let mut opts = Options { fetch_urls: true, no_cache: true, ..b.opts() };
        opts.named_contexts.insert("mysource".into(), build::NamedContext::Url(url.into()));
        if let Some(s) = sde {
            opts.build_args.insert("SOURCE_DATE_EPOCH".into(), s.into());
        }
        match build::build(df.as_bytes(), &b.ctx(), &opts, ports, &mut |_| {}) {
            Ok(Outcome::Built(built)) => built,
            other => panic!("{df}: {other:?}"),
        }
    };
    // dockerfile2llb's resolveSourceDateEpochState: a named context first,
    // its Last-Modified, else the newest file of the archive it is.
    let df = "ARG SOURCE_DATE_EPOCH=mysource\nFROM base:1\nARG SOURCE_DATE_EPOCH\nRUN cat /etc/e\n";
    let built = build(df, "http://h/lm.tar", None);
    assert_eq!(b.config(&built.id)["created"], "2023-11-14T22:23:21Z");
    assert!(b.runner.requests().pop().unwrap().env.contains(&"SOURCE_DATE_EPOCH=1700000601".to_string()));
    let built = build(df, "http://h/src.tar", None);
    assert_eq!(b.config(&built.id)["created"], "2023-11-14T22:23:22Z");
    // Used as a stage, it is the download as one file named `context`,
    // as BuildKit's HTTP source saves it (0600, Last-Modified as its time).
    let built = build("FROM mysource\n", "http://h/lm.tar", None);
    let rec = b.store.image(&built.id).unwrap();
    let mut tar_bytes = Vec::new();
    b.store.read_layer(&LayerId(rec["layers"][0].as_str().unwrap().into()), &mut tar_bytes).unwrap();
    let files: Vec<_> = tar::Archive::new(tar_bytes.as_slice())
        .entries()
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.path().unwrap().to_str().unwrap().to_owned(), e.header().mode().unwrap(), e.header().mtime().unwrap())
        })
        .filter(|(p, _, _)| p != "./" && p != "/")
        .collect();
    assert_eq!(files, [("context".to_string(), 0o600, 1_700_000_601)]);
}

/// A named context's URL is shown with its password as `xxxxx`, as
/// BuildKit shows it, wherever the build names it; and the build's
/// options never print a secret's value or a URL's password.
#[test]
fn a_named_context_url_is_shown_without_its_password() {
    let b = app_bench();
    let mut t = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(1);
    h.set_mode(0o644);
    t.append_data(&mut h, "foo", &b"x"[..]).unwrap();
    let tarball: &'static [u8] = Box::leak(t.into_inner().unwrap().into_boxed_slice());
    let urls = WithUrls { inner: &b.source, urls: vec![("http://me:hunter2@h/src.tar", 200, None, tarball)] };
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &b.runner, store: &b.store, images: &urls, cache: &cache };
    let mut opts = Options { fetch_urls: true, no_cache: true, ..b.opts() };
    opts.named_contexts.insert("mysource".into(), build::NamedContext::Url("http://me:hunter2@h/src.tar".into()));
    opts.secrets.insert("tok".into(), b"s3cr3t-value".to_vec());
    let mut names = Vec::new();
    let r = build::build(b"FROM mysource\n", &b.ctx(), &opts, ports, &mut |e| {
        if let Event::Start { name, .. } = e {
            names.push(name.to_owned());
        }
    });
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    assert!(names.iter().any(|n| n == "[context mysource] http://me:xxxxx@h/src.tar"), "{names:?}");
    assert!(!names.iter().any(|n| n.contains("hunter2")), "{names:?}");
    let shown = format!("{opts:?}");
    assert!(!shown.contains("hunter2") && !shown.contains("s3cr3t-value"), "{shown}");
    assert!(shown.contains("tok"), "the secret's id is shown: {shown}");
}

/// `RUN --security=insecure` with the `security.insecure` entitlement
/// granted runs natively and asks the runner for an insecure step; the next
/// RUN, without the flag, is a sandboxed one. Without the entitlement the
/// build goes to BuildKit, which refuses it.
#[test]
fn an_insecure_run_is_native_only_with_its_entitlement() {
    let b = app_bench();
    b.script("id", &[("x", b"x")]);
    b.script("true", &[]);
    let df = "FROM base:1\nRUN --security=insecure id\nRUN true\n";
    let mut opts = b.opts();
    let (r, _) = b.build_with(df, &opts);
    assert!(matches!(r, Ok(Outcome::Unsupported(ref m)) if m == "RUN --security=insecure"), "{r:?}");
    opts.entitlements.insert("security.insecure".into());
    let (r, text) = b.build_with(df, &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let insecure: Vec<bool> = b.runner.requests().iter().map(|r| r.insecure).collect();
    assert_eq!(insecure, [true, false]);
}

/// The sum line of a cache file, as the cache writes it.
fn sha256_hex(b: &[u8]) -> String {
    <sha2::Sha256 as sha2::Digest>::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// The steps of a build that ran, by progress name.
fn ran(built: &build::Built) -> Vec<&str> {
    built.steps.iter().filter(|s| !s.cached).map(|s| s.name.as_str()).collect()
}

/// An ENV that overrides a build arg with a constant keeps the RUN after it
/// cached when only the arg's value changes: the RUN sees the same
/// environment, and BuildKit's exec vertex is the same.
#[test]
fn an_env_over_a_build_arg_keeps_the_run_cached() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("echo $V > /v", &[("v", b"const\n")]);
    let df = "FROM base:1\nARG V=1\nENV V=const\nRUN echo $V > /v\n";
    let mut opts = b.opts();
    opts.build_args.insert("V".into(), "1".into());
    b.build_with(df, &opts).0.unwrap();
    opts.build_args.insert("V".into(), "2".into());
    match b.build_with(df, &opts) {
        (Ok(Outcome::Built(built)), text) => assert!(ran(&built).is_empty(), "{:?}\n{text}", ran(&built)),
        other => panic!("{other:?}"),
    }
    assert_eq!(b.runner.calls(), 1);
}

/// LABEL, EXPOSE, CMD, ENTRYPOINT and the other instructions that only
/// change the image config are not in a later step's key: editing them
/// keeps the RUN after them cached, and the image takes the new config.
#[test]
fn config_only_edits_before_a_run_keep_it_cached() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("make", &[("out", b"x")]);
    let df = |v: &str, port: u32| {
        let sig = if port == 80 { "SIGTERM" } else { "SIGINT" };
        format!(
            "FROM base:1\nLABEL l={v}\nEXPOSE {port}\nCMD [\"echo\", \"{v}\"]\nENTRYPOINT [\"/bin/sh\", \"-c\", \"{v}\"]\n\
             STOPSIGNAL {sig}\nHEALTHCHECK CMD {v}\nVOLUME /{v}\nMAINTAINER {v}\nONBUILD RUN {v}\nRUN make\n"
        )
    };
    let (first, _) = b.build(&df("one", 80));
    let (second, text) = b.build(&df("two", 81));
    assert!(ran(&second).is_empty(), "{:?}\n{text}", ran(&second));
    assert_eq!(b.runner.calls(), 1);
    assert_ne!(second.id, first.id);
    let c = b.config(&second.id);
    assert_eq!(c["config"]["Labels"]["l"], "two");
    assert_eq!(c["config"]["Cmd"][1], "two");
    assert!(c["config"]["ExposedPorts"].get("81/tcp").is_some(), "{c}");
}

/// An ENV or SHELL change keeps the steps that don't read it cached, as in
/// BuildKit. A WORKDIR's mkdir and a COPY take no environment, and an
/// exec-form RUN doesn't use the shell. A shell-form RUN still runs again.
#[test]
fn env_and_shell_edits_keep_the_steps_that_dont_read_them_cached() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("a", b"a\n");
    b.script("make", &[("out", b"x")]);
    b.runner.script(&["/bin/bash", "-c", "make"], Script { files: vec![("out".into(), b"x".to_vec())], ..Script::default() });
    b.runner.script(&["/bin/make", "all"], Script::default());
    let df = |env: &str, shell: &str| format!("FROM base:1\nENV E={env}\nSHELL [\"{shell}\", \"-c\"]\nWORKDIR /w\nCOPY a .\nRUN [\"/bin/make\", \"all\"]\nRUN make\n");
    b.build(&df("1", "/bin/sh"));
    // Both RUNs read the environment.
    let (built, text) = b.build(&df("2", "/bin/sh"));
    assert_eq!(ran(&built).len(), 2, "{text}");
    assert!(ran(&built).iter().all(|s| s.contains("] RUN ")), "{text}");
    let (built, text) = b.build(&df("2", "/bin/bash"));
    assert_eq!(ran(&built), ["[5/5] RUN make"], "{text}");
}

/// SOURCE_DATE_EPOCH dates the folder a WORKDIR makes, so a new one makes
/// it again, whether or not the stage declares the ARG.
#[test]
fn a_new_source_date_epoch_makes_the_workdir_again() {
    for df in ["FROM base:1\nWORKDIR /w\n", "FROM base:1\nARG SOURCE_DATE_EPOCH\nWORKDIR /w\n"] {
        let b = Bench::new(&[base("docker.io/library/base:1")]);
        let mut opts = b.opts();
        let mut built = |epoch: &str| {
            opts.build_args.insert("SOURCE_DATE_EPOCH".into(), epoch.into());
            match b.build_with(df, &opts) {
                (Ok(Outcome::Built(built)), _) => built,
                other => panic!("{other:?}"),
            }
        };
        built("1000000000");
        let second = built("1000000001");
        assert_eq!(ran(&second).len(), 1, "{df}");
        assert_eq!(layer_times(&b, &second.id, 2)[0], ("w/".to_string(), 1_000_000_001), "{df}");
    }
}

/// What a config-only instruction changes that a later step does see still
/// misses it: an ENV the RUN reads, a USER, a SHELL, an ARG with no ENV over
/// it, a WORKDIR; and an ENV a COPY's arguments expand. So do the USER that
/// owns the folder a WORKDIR makes and an ENV its path expands.
#[test]
fn state_a_later_step_sees_still_misses_it() {
    let bench = || {
        let b = Bench::new(&[base("docker.io/library/base:1")]);
        b.file("a", b"a\n");
        b.file("b", b"b\n");
        b.script("make", &[("out", b"x")]);
        b.runner.script(&["/bin/bash", "-c", "make"], Script { files: vec![("out".into(), b"x".to_vec())], ..Script::default() });
        b
    };
    let cases: &[(&str, &str, &str)] = &[
        ("ENV", "FROM base:1\nENV X=1\nRUN make\n", "FROM base:1\nENV X=2\nRUN make\n"),
        ("USER", "FROM base:1\nUSER root\nRUN make\n", "FROM base:1\nUSER app\nRUN make\n"),
        ("SHELL", "FROM base:1\nSHELL [\"/bin/sh\", \"-c\"]\nRUN make\n", "FROM base:1\nSHELL [\"/bin/bash\", \"-c\"]\nRUN make\n"),
        ("ARG", "FROM base:1\nARG X=1\nRUN make\n", "FROM base:1\nARG X=2\nRUN make\n"),
        ("WORKDIR", "FROM base:1\nWORKDIR /x\nRUN make\n", "FROM base:1\nWORKDIR /y\nRUN make\n"),
        ("COPY", "FROM base:1\nENV F=a\nCOPY $F /f\n", "FROM base:1\nENV F=b\nCOPY $F /f\n"),
        ("USER before WORKDIR", "FROM base:1\nUSER root\nWORKDIR /w\n", "FROM base:1\nUSER app\nWORKDIR /w\n"),
        ("ENV in WORKDIR", "FROM base:1\nENV D=/x\nWORKDIR $D\n", "FROM base:1\nENV D=/y\nWORKDIR $D\n"),
    ];
    // A fresh engine each: `ARG X=2` and `ENV X=2` give a RUN the same
    // environment, so BuildKit (and this) answer one from the other.
    for (what, one, two) in cases {
        let b = bench();
        b.build(one);
        let (second, text) = b.build(two);
        let last = second.steps.last().unwrap();
        assert!(!last.cached, "{what}: the last step was answered from cache\n{text}");
    }
}

/// A checkout chowned to someone else: a COPY of it stays cached, as BuildKit's client sends every context
/// file as 0:0, and the image's files are still root's. A bind of the folder in
/// place shows the host's owners to the step, so that step runs again. Needs
/// root to give files another owner; as another user it checks nothing.
#[test]
fn a_chowned_context_keeps_its_copy_cached_and_reruns_an_in_place_bind() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not root: no other owner can be given, nothing checked");
        return;
    }
    let b = app_bench();
    b.script("ls -n /in > /owners", &[("owners", b"x")]);
    let mut opts = b.opts();
    opts.mount_kinds = ["bind", "bind-context"].map(String::from).into();
    let df = "FROM base:1\nCOPY . /d/\nRUN --mount=type=bind,target=/in ls -n /in > /owners\n";
    let built = |opts: &Options| match b.build_with(df, opts) {
        (Ok(Outcome::Built(built)), _) => built,
        other => panic!("{other:?}"),
    };
    built(&opts);
    let chown = |p: &std::path::Path| std::os::unix::fs::lchown(p, Some(1234), Some(5678)).unwrap();
    chown(&b.ctx());
    for f in ["a.txt", "b.txt"] {
        chown(&b.ctx().join(f));
    }
    let second = built(&opts);
    let ran = ran(&second);
    assert!(matches!(ran.as_slice(), [one] if one.ends_with(" 3/3] RUN --mount=type=bind,target=/in ls -n /in > /owners")), "the COPY stays cached, the bind's RUN runs: {ran:?}");
    let owners: Vec<(String, u64, u64)> = {
        let rec = b.store.image(&second.id).unwrap();
        let mut tar_bytes = Vec::new();
        b.store.read_layer(&LayerId(rec["layers"][2].as_str().unwrap().into()), &mut tar_bytes).unwrap();
        tar::Archive::new(tar_bytes.as_slice()).entries().unwrap().map(|e| {
            let e = e.unwrap();
            (e.path().unwrap().to_str().unwrap().to_owned(), e.header().uid().unwrap(), e.header().gid().unwrap())
        }).collect()
    };
    assert!(owners.iter().all(|(_, u, g)| (*u, *g) == (0, 0)), "{owners:?}");
}

/// Every flag that changes what a COPY makes is in its key: switching
/// `--link`, `--chmod`, `--chown`, `--exclude`, `--parents`, the
/// destination, or COPY for ADD runs the step again.
#[test]
fn every_copy_option_is_in_its_key() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("a.txt", b"A\n");
    b.file("d/x.txt", b"X\n");
    b.file("d/y.txt", b"Y\n");
    let lines = [
        "COPY a.txt /etc/",
        "COPY --link a.txt /etc/",
        "COPY --chmod=600 a.txt /etc/",
        "COPY --chown=1:1 a.txt /etc/",
        "ADD a.txt /etc/",
        "COPY a.txt /etc/b/",
        "COPY d /etc/",
        "COPY --exclude=y.txt d /etc/",
        "COPY --parents d/x.txt /etc/",
    ];
    for line in lines {
        let (built, text) = b.build(&format!("FROM base:1\n{line}\n"));
        let copies: Vec<_> = ran(&built).into_iter().filter(|n| !n.contains("FROM")).collect();
        assert_eq!(copies.len(), 1, "{line}: answered from another line's cache\n{text}");
    }
}

/// The first step named `hang` runs until its build is cancelled; every
/// later one goes to the fake runner.
struct HangOnce<'a>(&'a FakeRunner, std::sync::atomic::AtomicUsize);

impl kiri_forge::ports::StepRunner for HangOnce<'_> {
    fn run(&self, step: kiri_forge::ports::StepRequest, output: &mut dyn FnMut(Stream, &[u8])) -> Result<kiri_forge::ports::StepOutcome, kiri_forge::ports::Error> {
        if step.argv.last().is_some_and(|a| a == "hang") && self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            let t = std::time::Instant::now();
            while !step.cancel.is_cancelled() && t.elapsed() < std::time::Duration::from_secs(10) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            return Ok(kiri_forge::ports::StepOutcome { exit_code: 137, changes: None, failure: None });
        }
        self.0.run(step, output)
    }
}

/// A build cancelled while it runs a step another build waits on hands the
/// step over: the waiting build runs it itself and succeeds, rather than
/// failing with the first build's "context canceled" (a build stopped with
/// Ctrl-C and the same build started again at once).
#[test]
fn a_cancelled_build_hands_its_step_to_a_build_waiting_on_it() {
    let b = app_bench();
    b.script("hang", &[("h", b"h\n")]);
    let runner = HangOnce(&b.runner, std::sync::atomic::AtomicUsize::new(0));
    let cache = StepCache::open(&b.dir.path().join("steps")).unwrap();
    let ports = Ports { runner: &runner, store: &b.store, images: &b.source, cache: &cache };
    let (first, second) = (b.opts(), b.opts());
    let df = b"FROM base:1\nRUN hang\n";
    std::thread::scope(|s| {
        let running = s.spawn(|| build::build(df, &b.ctx(), &first, ports, &mut |_| {}));
        let t = std::time::Instant::now();
        while runner.1.load(std::sync::atomic::Ordering::SeqCst) == 0 && t.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let waiting = s.spawn(|| build::build(df, &b.ctx(), &second, ports, &mut |_| {}));
        std::thread::sleep(std::time::Duration::from_millis(300));
        first.cancel.cancel();
        assert_eq!(running.join().unwrap().unwrap_err().0, "context canceled");
        let r = waiting.join().unwrap();
        assert!(matches!(r, Ok(Outcome::Built(_))), "the waiting build: {r:?}");
    });
    assert_eq!(b.runner.calls(), 1, "the waiting build ran the step");
}

/// The export vertex's lines as BuildKit's moby exporter prints them for
/// the engine's image store: exporting layers, writing image, naming to.
#[test]
fn the_export_says_exporting_layers_then_writing_image() {
    let b = app_bench();
    let (r, ev) = events(&b, "FROM base:1\nCOPY a.txt /a\n");
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
    let v = ev.iter().find_map(|l| l.strip_prefix("start ")?.strip_suffix(" exporting to image")).expect("an export vertex");
    let prefix = format!("status {v} ");
    let export: Vec<&str> = ev.iter().filter_map(|l| l.strip_prefix(prefix.as_str())).collect();
    assert_eq!(export.len(), 3, "{ev:#?}");
    assert_eq!(export[0], "exporting layers", "{ev:#?}");
    assert!(export[1].starts_with("writing image sha256:"), "{ev:#?}");
    assert_eq!(export[2], "naming to docker.io/library/app:latest", "{ev:#?}");
}

/// `--no-cache-filter`: the steps of the stages it names (by name, any
/// case) run again, every other stage's steps stay cached; a name of no
/// stage changes nothing.
#[test]
fn a_no_cache_filter_runs_only_the_named_stages_again() {
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.script("sa", &[("sa", b"a")]);
    b.script("sb", &[("sb", b"b")]);
    let df = "FROM base:1 AS a\nRUN sa\nFROM a AS Bee\nRUN sb\n";
    b.build_with(df, &b.opts()).0.unwrap();
    let with = |filter: &[&str]| {
        let mut opts = b.opts();
        opts.no_cache_filter = filter.iter().map(|s| s.to_string()).collect();
        match b.build_with(df, &opts) {
            (Ok(Outcome::Built(built)), _) => ran(&built).into_iter().map(str::to_owned).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        }
    };
    assert!(with(&["nope"]).is_empty(), "a filter naming no stage");
    assert_eq!(with(&["bee"]), ["[bee 1/1] RUN sb"]);
    assert_eq!(with(&["A"]), ["[a 2/2] RUN sa"]);
    assert_eq!(b.runner.calls(), 4);
}

/// A build whose main context is the engine's own folder (a URL
/// context's download, 0700, root's) reads that folder as the engine and
/// every named context as the caller: a folder the caller may not read
/// fails the build, never lands in the image. Root only (the engine's
/// case on Linux); as anyone else there is no switch to test.
#[test]
#[cfg(target_os = "linux")]
fn a_build_reads_only_its_engine_made_context_as_the_engine() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let b = Bench::new(&[base("docker.io/library/base:1")]);
    b.file("in-checkout", b"c");
    fs::set_permissions(b.ctx(), fs::Permissions::from_mode(0o700)).unwrap();
    let private = b.dir.path().join("rootonly");
    fs::create_dir_all(&private).unwrap();
    fs::write(private.join("secret"), b"root:$6$").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(b.dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let mut opts = b.opts();
    opts.caller = Some(kiri_forge::context::Caller { uid: 4243, gid: 4243, groups: vec![] });
    opts.context_is_engines = true;
    let (r, text) = b.build_with("FROM scratch\nCOPY in-checkout /\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "the engine's own folder is read: {r:?}\n{text}");
    opts.named_contexts.insert("s".into(), build::NamedContext::Local(private));
    let (r, text) = b.build_with("FROM scratch\nCOPY --from=s . /\n", &opts);
    match r {
        Ok(Outcome::Built(built)) => panic!("a root-only folder was copied for the caller: {:?}", b.layer_files(&built.id, 0)),
        other => assert!(format!("{other:?}{text}").contains("permission denied"), "{other:?}\n{text}"),
    }
}

/// What a bind of the whole context became: filtered (a .dockerignore
/// with patterns), in place, or the build's error.
fn bind_outcome(b: &Bench, opts: &Options) -> String {
    let (r, _) = b.build_with("FROM base:1\nRUN --mount=type=bind,target=/in a\n", opts);
    match r {
        Ok(Outcome::Built(_)) => match &b.runner.requests().pop().unwrap().mounts[0].kind {
            kiri_forge::ports::MountKind::Bind { .. } => "filtered".into(),
            kiri_forge::ports::MountKind::HostBind { .. } => "in-place".into(),
            k => format!("{k:?}"),
        },
        Ok(o) => format!("{o:?}"),
        Err(e) => format!("error: {}", e.0),
    }
}

fn engine_made_opts(b: &Bench, engine_made: bool) -> Options {
    let mut opts = b.opts();
    opts.mount_kinds = ["bind", "bind-context", "cache", "tmpfs", "secret"].map(String::from).into();
    opts.no_cache = true;
    opts.context_is_engines = engine_made;
    opts
}

/// A `.dockerignore` that is a link out of the context is never read
/// by path as the engine: what the file outside holds changes nothing.
#[test]
fn a_dockerignore_link_out_of_the_context_tells_nothing_of_its_target() {
    for engine_made in [false, true] {
        let b = app_bench();
        b.script("a", &[]);
        let outside = b.dir.path().join("o");
        std::os::unix::fs::symlink("../o", b.ctx().join(".dockerignore")).unwrap();
        let opts = engine_made_opts(&b, engine_made);
        fs::write(&outside, b"").unwrap();
        let empty = bind_outcome(&b, &opts);
        fs::write(&outside, b"root:$6$hash:19000:0:99999:7:::\n").unwrap();
        let full = bind_outcome(&b, &opts);
        assert_eq!(empty, full, "engine_made={engine_made}: the file outside the context was read");
    }
}

/// A `.dockerignore` that is a fifo (a link to one outside the
/// context, or one in it) or a link to /dev/zero never holds the build: it
/// ends at once. /dev/zero comes last: a build that read it would grow
/// without end, and a fifo that held the build has failed the test first.
#[test]
fn a_dockerignore_fifo_or_device_never_holds_the_build() {
    for target in ["../fifo", "pipe", "/dev/zero"] {
        for engine_made in [false, true] {
            let (tx, rx) = std::sync::mpsc::channel();
            // Not joined on failure: a build blocked for good is left behind.
            std::thread::spawn(move || {
                let b = app_bench();
                b.script("a", &[]);
                for f in [b.dir.path().join("fifo"), b.ctx().join("pipe")] {
                    let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }
                std::os::unix::fs::symlink(target, b.ctx().join(".dockerignore")).unwrap();
                let opts = engine_made_opts(&b, engine_made);
                let _ = tx.send(bind_outcome(&b, &opts));
            });
            // A guard against a hang (a build blocked on the fifo never
            // ends); generous for a loaded machine.
            let got = rx.recv_timeout(std::time::Duration::from_secs(120));
            assert!(got.is_ok(), "{target} (engine_made={engine_made}): the build did not end");
        }
    }
}

/// A build of an engine-made context (a URL context's download, a
/// fresh folder each time, removed after) leaves no copy-index records
/// behind: they could never be used again.
#[test]
fn an_engine_made_context_build_leaves_no_copy_index_records() {
    let b = app_bench();
    let index = b.dir.path().join("copy-index");
    let size = |p: &std::path::Path| -> (usize, u64) {
        let mut n = (0, 0);
        let mut stack = vec![p.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                let m = e.metadata().unwrap();
                if m.is_dir() {
                    stack.push(e.path());
                } else {
                    n.0 += 1;
                    n.1 += m.len();
                }
            }
        }
        n
    };
    // Files settled long ago, as a download's are once written: an index
    // keeps what it can trust.
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for f in ["a.txt", "b.txt"] {
        fs::File::options().write(true).open(b.ctx().join(f)).unwrap().set_modified(old).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let before = size(&index);
    let mut opts = b.opts();
    opts.context_is_engines = true;
    opts.no_cache = true;
    let (r, text) = b.build_with(APP, &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let after = size(&index);
    println!("copy-index after one engine-made-context build: {} files, {} bytes (before: {} files, {} bytes)", after.0, after.1, before.0, before.1);
    assert_eq!(after, before, "records of a context that is gone");
}

/// The step-key rules against the stage-checksum memo: a no-change rebuild
/// takes the `COPY --from` key from the memo (no view of the stage read)
/// and runs nothing; a config-only edit in either stage changes nothing;
/// every real input of the COPY still misses: `--link`, `--chmod`,
/// `--chown`, the destination, and the stage's files.
#[test]
fn the_stage_memo_and_the_copy_key_rules_agree() {
    let b = app_bench();
    b.script("make", &[("out/f", b"one\n")]);
    b.script("make2", &[("out/f", b"two\n")]);
    let df = |label: &str, make: &str, copy: &str| format!("FROM base:1 AS s\nLABEL l={label}\nRUN {make}\nFROM base:1\nLABEL t={label}\n{copy}\n");
    let plain = "COPY --from=s /out /o";
    let build = |df: &str| {
        kiri_forge::timing::start();
        let (built, text) = b.build(df);
        let st = kiri_forge::timing::take().unwrap();
        (ran(&built).into_iter().filter(|n| !n.contains("] FROM ")).map(str::to_owned).collect::<Vec<_>>(), st, text)
    };
    let (first, _, _) = build(&df("a", "make", plain));
    assert_eq!(first.len(), 2, "{first:?}");
    let (again, st, text) = build(&df("a", "make", plain));
    assert!(again.is_empty(), "{again:?}\n{text}");
    assert_eq!(st.get("key-from-stage-memo").map(|s| s.count), Some(1), "{st}");
    let (edited, _, text) = build(&df("b", "make", plain));
    assert!(edited.is_empty(), "config-only edits: {edited:?}\n{text}");
    for copy in ["COPY --link --from=s /out /o", "COPY --chmod=0700 --from=s /out /o", "COPY --chown=1:1 --from=s /out /o", "COPY --from=s /out /p"] {
        let (r, _, text) = build(&df("a", "make", copy));
        assert_eq!(r.len(), 1, "{copy}: {r:?}\n{text}");
        assert!(r[0].contains("COPY"), "{copy}: {r:?}");
    }
    let (r, _, text) = build(&df("a", "make2", plain));
    assert_eq!(r.len(), 2, "new stage files: {r:?}\n{text}");
}

/// `--no-cache-filter` through the iterative building of a long stage
/// chain: the named stage, deep down, runs its step again, no other does.
#[test]
fn a_no_cache_filter_reaches_a_stage_deep_in_a_chain() {
    let b = app_bench();
    b.script("t", &[("t", b"t")]);
    let mut df = String::from("FROM base:1 AS s0\nRUN t\n");
    for i in 1..300 {
        df.push_str(&format!("FROM s{} AS s{i}\nRUN t\n", i - 1));
    }
    b.build_with(&df, &b.opts()).0.unwrap();
    let mut opts = b.opts();
    opts.no_cache_filter = vec!["S7".into()];
    match b.build_with(&df, &opts) {
        (Ok(Outcome::Built(built)), _) => assert_eq!(ran(&built), ["[s7 1/1] RUN t"]),
        other => panic!("{other:?}"),
    }
}

/// What the reference keys a COPY or ADD on, checked on BuildKit v0.33.1:
/// an ENV, USER or SHELL change before it keeps COPY, COPY --chown and ADD
/// of a context file cached (their file op does not take them); a WORKDIR
/// change misses them all, even with an absolute destination.
#[test]
fn a_copy_is_keyed_on_workdir_but_not_on_env_user_or_shell() {
    let df = |state: &str| format!("FROM base:1\n{state}\nCOPY a.txt /f\nCOPY --chown=1:1 a.txt /g\nADD a.txt /h\n");
    let copies = |built: &build::Built| built.steps.iter().filter(|s| !s.cached && (s.name.contains("COPY") || s.name.contains("ADD"))).count();
    for (what, one, two, misses) in [
        ("ENV", "ENV A=1", "ENV A=2", 0),
        ("USER", "USER root", "USER nobody", 0),
        ("SHELL", "SHELL [\"/bin/sh\", \"-c\"]", "SHELL [\"/bin/ash\", \"-c\"]", 0),
        ("WORKDIR", "WORKDIR /x", "WORKDIR /y", 3),
    ] {
        let b = app_bench();
        b.build(&df(one));
        let (second, text) = b.build(&df(two));
        assert_eq!(copies(&second), misses, "{what}\n{text}");
    }
}

/// A URL context that is an archive: its files, unpacked into a tree as
/// ADD unpacks, are the context. COPY and a bind of the context read it
/// through the copy rules (the bind as a layer: there is no host folder),
/// no `.dockerignore` applies (BuildKit applies none to a remote context),
/// and `SOURCE_DATE_EPOCH=context` takes the time the driver read from it.
#[test]
fn an_archive_url_context_is_read_from_its_tree() {
    let b = app_bench();
    b.script("cat /m/sub/foo", &[]);
    let mut t = tar::Builder::new(Vec::new());
    for (name, data, uid) in [(".dockerignore", &b"sub\n"[..], 0), ("sub/foo", &b"bar"[..], 7)] {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o640);
        h.set_mtime(1_700_000_302);
        h.set_uid(uid);
        h.set_gid(uid);
        t.append_data(&mut h, name, data).unwrap();
    }
    let archive = b.dir.path().join("context");
    fs::write(&archive, t.into_inner().unwrap()).unwrap();
    let tree = kiri_forge::copy::Tree::new(&b.dir.path().join("copies"));
    let newest = kiri_forge::copy::unpack_context(&archive, &tree, &kiri_forge::copy::ContextLimits { bytes: 1 << 20, entries: 100, time: std::time::Duration::from_secs(600), cancel: Default::default() }).unwrap();
    assert_eq!(newest, Some(1_700_000_302));
    let mut opts = Options { context_tree: Some(tree.clone()), context_epoch: newest, context_is_engines: true, no_cache: true, ..b.opts() };
    opts.mount_kinds = ["bind", "bind-context"].map(String::from).into();
    opts.build_args.insert("SOURCE_DATE_EPOCH".into(), "context".into());
    let df = "FROM base:1\nARG SOURCE_DATE_EPOCH\nCOPY sub/foo /foo\nRUN --mount=type=bind,target=/m cat /m/sub/foo\n";
    let built = match b.build_with_in(df, tree.path(), &opts) {
        (Ok(Outcome::Built(built)), _) => built,
        (other, text) => panic!("{other:?}\n{text}"),
    };
    assert_eq!(b.config(&built.id)["created"], "2023-11-14T22:18:22Z");
    let files = b.layer_files(&built.id, 2);
    assert!(files.iter().any(|(n, d)| n == "foo" && d == b"bar"), "{:?}", files.iter().map(|f| &f.0).collect::<Vec<_>>());
    let step = b.runner.requests().pop().unwrap();
    assert!(step.env.contains(&"SOURCE_DATE_EPOCH=1700000302".to_string()), "{:?}", step.env);
    assert!(matches!(&step.mounts[..], [m] if m.target == "/m" && matches!(m.kind, kiri_forge::ports::MountKind::Bind { .. })), "{:?}", step.mounts);
}

/// `RUN --mount=type=ssh` (BuildKit's MountableSSH): an id the client
/// forwards is the runner's agent socket at the target, with the mount's
/// owner and mode and `SSH_AUTH_SOCK` at the first one; an id it does not
/// forward is skipped unless `required`, which fails with BuildKit's words.
/// The step's key holds the id and options only.
#[test]
fn an_ssh_mount_asks_the_runner_for_the_forwarded_agent() {
    use kiri_forge::ports::MountKind;
    let b = app_bench();
    for cmd in ["a", "b", "c", "d"] {
        b.script(cmd, &[]);
    }
    let mut opts = Options { no_cache: true, ..b.opts() };
    opts.mount_kinds = ["ssh"].map(String::from).into();
    opts.ssh_ids = Some(vec!["default".into(), "other".into()]);
    let df = "FROM base:1\nRUN --mount=type=ssh,mode=741,uid=100,gid=102 --mount=type=ssh,id=other,target=/o --mount=type=ssh,id=gone,target=/g a\n";
    let (r, text) = b.build_with(df, &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    let step = b.runner.requests().pop().unwrap();
    let mounts: Vec<(String, MountKind)> = step.mounts.iter().map(|m| (m.target.clone(), m.kind.clone())).collect();
    assert_eq!(mounts.len(), 2, "{mounts:?}");
    assert!(matches!(&mounts[0], (t, MountKind::SshAgent { id, uid: 100, gid: 102, mode: 0o741 }) if t == "/run/buildkit/ssh_agent.0" && id == "default"), "{mounts:?}");
    assert!(matches!(&mounts[1], (t, MountKind::SshAgent { id, uid: 0, gid: 0, mode: 0o600 }) if t == "/o" && id == "other"), "{mounts:?}");
    assert!(step.env.contains(&"SSH_AUTH_SOCK=/run/buildkit/ssh_agent.0".to_string()), "{:?}", step.env);
    let (r, _) = b.build_with("FROM base:1\nRUN --mount=type=ssh,id=gone,required b\n", &opts);
    assert_eq!(r.unwrap_err().0, "unset ssh forward key gone");
    opts.ssh_ids = None;
    let (r, _) = b.build_with("FROM base:1\nRUN --mount=type=ssh,required=true c\n", &opts);
    assert_eq!(r.unwrap_err().0, "no SSH key \"default\" forwarded from the client");
    let (r, text) = b.build_with("FROM base:1\nRUN --mount=type=ssh d\n", &opts);
    assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}\n{text}");
    assert!(b.runner.requests().pop().unwrap().mounts.is_empty());
}

/// The ssh mount's key (`ssh;id=…`) under the config-only rule: a
/// LABEL, EXPOSE or STOPSIGNAL before the RUN keeps it cached, and so does
/// forwarding the agent or not (the key holds the id and options only);
/// another id, mode or owner misses.
#[test]
fn an_ssh_mounts_key_ignores_config_only_edits_and_follows_its_options() {
    let b = app_bench();
    b.script("a", &[]);
    let mut opts = b.opts();
    opts.mount_kinds = ["ssh"].map(String::from).into();
    opts.ssh_ids = Some(vec!["default".into(), "k".into()]);
    let run = |opts: &Options, pre: &str, mount: &str| {
        let df = format!("FROM base:1\n{pre}RUN --mount=type=ssh{mount} a\n");
        match b.build_with(&df, opts) {
            (Ok(Outcome::Built(built)), _) => built.steps.iter().any(|s| !s.cached && s.name.contains("RUN")),
            (other, text) => panic!("{other:?}\n{text}"),
        }
    };
    assert!(run(&opts, "", ",id=k"), "the first build runs");
    assert!(!run(&opts, "", ",id=k"), "nothing changed");
    for pre in ["LABEL l=1\n", "EXPOSE 80\nLABEL l=2\n", "STOPSIGNAL SIGINT\n"] {
        assert!(!run(&opts, pre, ",id=k"), "a config-only edit misses: {pre:?}");
    }
    let mut unforwarded = opts.clone();
    unforwarded.ssh_ids = Some(vec!["default".into()]);
    assert!(!run(&unforwarded, "LABEL l=3\n", ",id=k"), "an agent not forwarded is not in the key");
    for mount in ["", ",id=other", ",id=k,mode=0644", ",id=k,uid=1", ",id=k,required"] {
        assert!(run(&opts, "LABEL l=1\n", mount), "an ssh option is not in the key: {mount:?}");
    }
}
