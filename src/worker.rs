//! Persistent `kiri-forge worker` daemon speaking the framed JSON + `SCM_RIGHTS`
//! protocol (`crate::rpc`) with Kiri's daemon.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::admit::Slots;
use crate::build::{self, Event, NamedContext, Outcome, Plain};
use crate::cache::{CacheKey, StepCache};
use crate::context::{self, Caller};
use crate::copyindex::{self, CopyIndex};
use crate::isolate::Planner;
use crate::ports::{
    Cancel, CopyLayer, Digest, Error, FolderTime, HttpReply, ImageRecord, ImageSource, LayerBlob,
    LayerId, LayerStore, MountKind, Network, NewLayer, Platform, PreviousLayer, Removals,
    ResolvedImage, RootView, Sharing, StepLayerMode, StepOutcome, StepRequest, StepRunner, Stream,
    Ulimit, WritableFolder,
};
use crate::rpc::{self, PROTOCOL_VERSION, RpcChannel, b64};
use crate::splice::{Bodies, Previous, Run};

/// Stack size of every build worker thread (64 MiB, matching Kiri's engine).
pub const BUILD_STACK: usize = 64 << 20;

/// Shared state across all connections served by one `kiri-forge worker` process.
#[derive(Debug)]
pub struct WorkerState {
    state_dir: PathBuf,
    steps: StepCache,
    slots: Slots,
    planner: Arc<Planner>,
    shutting_down: AtomicBool,
    in_flight: Mutex<usize>,
    drained: Condvar,
    wake_w: Mutex<Option<UnixStream>>,
}

struct InFlightGuard<'a>(&'a WorkerState);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut n = self.0.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        if *n == 0 {
            self.0.drained.notify_all();
        }
    }
}

/// Runs the persistent worker daemon listening on `socket_path` with state in `state_dir`.
pub fn serve(socket_path: &Path, state_dir: &Path) -> io::Result<()> {
    create_private_dir(state_dir)?;
    create_private_dir(&state_dir.join("tmp"))?;
    let reg_cache = state_dir.join("registry-cache");
    create_private_dir(&reg_cache)?;
    create_private_dir(&reg_cache.join("blobs"))?;
    create_private_dir(&reg_cache.join("origins"))?;
    create_private_dir(&reg_cache.join("tags"))?;
    sweep_build_folders(state_dir);
    copyindex::forget_memos(state_dir);

    let steps = StepCache::open(&state_dir.join("steps"))
        .map_err(|e| io::Error::other(format!("step cache: {e}")))?;
    let _ = CopyIndex::open(&state_dir.join("copy-index"))?;
    let cap = std::env::var("KIRI_NATIVE_BUILDS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(crate::admit::default_cap);
    let planner = Planner::this_binary()?;

    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut new_os = socket_path.as_os_str().to_os_string();
    new_os.push(".new");
    let new_path = PathBuf::from(new_os);
    let _ = fs::remove_file(&new_path);

    let listener = UnixListener::bind(&new_path)?;
    fs::set_permissions(&new_path, fs::Permissions::from_mode(0o600))?;
    let _ = fs::remove_file(socket_path);
    fs::rename(&new_path, socket_path)?;
    let bound_id = fs::symlink_metadata(socket_path)
        .map(|m| (m.dev(), m.ino()))
        .ok();
    listener.set_nonblocking(true)?;

    let (wake_r, wake_w) = UnixStream::pair()?;
    wake_r.set_nonblocking(true)?;

    let state = Arc::new(WorkerState {
        state_dir: state_dir.to_path_buf(),
        steps,
        slots: Slots::new(cap),
        planner,
        shutting_down: AtomicBool::new(false),
        in_flight: Mutex::new(0),
        drained: Condvar::new(),
        wake_w: Mutex::new(Some(wake_w)),
    });

    while !state.shutting_down.load(Ordering::SeqCst) {
        let mut fds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_r.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` holds two valid open descriptors for the duration of `poll`.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if state.shutting_down.load(Ordering::SeqCst) {
            break;
        }
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    {
                        let mut n = state.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                        if state.shutting_down.load(Ordering::SeqCst) {
                            break;
                        }
                        *n += 1;
                    }
                    let st = Arc::clone(&state);
                    let spawned = std::thread::Builder::new()
                        .name("kiri-forge-conn".into())
                        .stack_size(BUILD_STACK)
                        .spawn(move || {
                            let _guard = InFlightGuard(&st);
                            let _ = handle_connection(&st, stream);
                        });
                    if spawned.is_err() {
                        let _guard = InFlightGuard(&state);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    drop(listener);
    {
        let mut n = state.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            n = state.drained.wait(n).unwrap_or_else(|e| e.into_inner());
        }
    }
    // Unlink `socket_path` only if it is still the socket we bound (never a
    // newer worker's socket swapped in during `kiri builder update`).
    if let (Some(ours), Ok(now)) = (bound_id, fs::symlink_metadata(socket_path))
        && (now.dev(), now.ino()) == ours
    {
        let _ = fs::remove_file(socket_path);
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> io::Result<()> {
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

/// Sweeps stale `tmp` and `binds` entries left by an aborted worker, staying
/// on the same filesystem and detaching any leftover Linux mounts first.
pub fn sweep_build_folders(build: &Path) {
    let tmp = build.join("tmp");
    if let (Ok(top), Ok(rd)) = (fs::symlink_metadata(&tmp), fs::read_dir(&tmp)) {
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = p.symlink_metadata() else {
                continue;
            };
            if m.is_dir() && m.dev() != top.dev() {
                detach(&p);
                if p.symlink_metadata().is_ok_and(|n| n.dev() != top.dev()) {
                    continue;
                }
            }
            let _ = if m.is_dir() {
                remove_tree_on(&p, top.dev())
            } else {
                fs::remove_file(&p)
            };
        }
    }
    let binds = build.join("binds");
    if let Ok(rd) = fs::read_dir(&binds) {
        for e in rd.flatten() {
            let p = e.path();
            if !e.file_name().to_string_lossy().starts_with("bind-") {
                continue;
            }
            detach(&p);
            let _ = fs::remove_dir(&p).or_else(|_| match p.symlink_metadata() {
                Ok(m) if !m.is_dir() => fs::remove_file(&p),
                _ => Ok(()),
            });
        }
    }
}

fn detach(p: &Path) {
    #[cfg(target_os = "linux")]
    if let Ok(c) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())) {
        // SAFETY: `c` is NUL-terminated; return value only checked for 0.
        while unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } == 0 {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = p;
}

fn remove_tree_on(dir: &Path, dev: u64) -> io::Result<()> {
    let mut todo = vec![(dir.to_path_buf(), false)];
    while let Some((d, listed)) = todo.pop() {
        if listed {
            let _ = fs::remove_dir(&d);
            continue;
        }
        todo.push((d.clone(), true));
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            match p.symlink_metadata() {
                Ok(m) if m.is_dir() && m.dev() == dev => todo.push((p, false)),
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    let _ = fs::remove_file(&p);
                }
                Err(_) => {}
            }
        }
    }
    if dir.exists() {
        Err(io::Error::other("not all removed"))
    } else {
        Ok(())
    }
}

fn handle_connection(state: &WorkerState, sock: UnixStream) -> io::Result<()> {
    loop {
        let Some((req, mut fds)) = rpc::recv_frame(&sock)? else {
            return Ok(());
        };
        match req["op"].as_str() {
            Some("ping") => {
                rpc::send_frame(
                    &sock,
                    &json!({
                        "ok": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "pid": std::process::id(),
                        "protocol": PROTOCOL_VERSION,
                    }),
                    &[],
                )?;
            }
            Some("shutdown") => {
                state.shutting_down.store(true, Ordering::SeqCst);
                let _ = rpc::send_frame(&sock, &json!({"ok": true}), &[]);
                // Drop `wake_w` to wake the main accept loop immediately.
                let _ = state
                    .wake_w
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                return Ok(());
            }
            Some("cache_records") => {
                let entries: Vec<Value> = state
                    .steps
                    .records()
                    .into_iter()
                    .map(|r| {
                        let created = r
                            .entry
                            .config_change
                            .lines()
                            .next()
                            .and_then(|l| l.strip_prefix("created="))
                            .and_then(parse_rfc3339_secs)
                            .filter(|&t| t > 0);
                        let description = match &r.entry.layer {
                            Some(l) => format!("kiri build step, layer {}", &l.hex()[..12]),
                            None => "kiri build step, no layer".to_owned(),
                        };
                        json!({
                            "key": r.key.to_string(),
                            "layer": r.entry.layer.as_ref().map(Digest::as_str),
                            "description": description,
                            "created": created,
                            "last_used": r.last_used.map(|t| t as i64),
                        })
                    })
                    .collect();
                let retired: Vec<String> = state
                    .steps
                    .retired()
                    .into_iter()
                    .map(|d| d.as_str().to_owned())
                    .collect();
                rpc::send_frame(
                    &sock,
                    &json!({"ok": true, "entries": entries, "retired": retired}),
                    &[],
                )?;
            }
            Some("cache_prune") => {
                let reply = match prune_cache(&state.steps, &req) {
                    Ok(removed) => json!({"ok": true, "removed": removed}),
                    Err(e) => json!({"ok": false, "err": rpc::error_to_json(&e)}),
                };
                rpc::send_frame(&sock, &reply, &[])?;
            }
            Some("build") => {
                let cancel_fd = if fds.is_empty() {
                    None
                } else {
                    Some(fds.remove(0))
                };
                return run_build_op(state, sock, &req, cancel_fd);
            }
            Some("golden_build") => {
                let cancel_fd = if fds.is_empty() {
                    None
                } else {
                    Some(fds.remove(0))
                };
                return run_golden_op(state, sock, &req, cancel_fd);
            }
            other => {
                rpc::send_frame(
                    &sock,
                    &json!({
                        "ok": false,
                        "err": { "kind": "unsupported", "message": format!("unknown worker op {other:?}") }
                    }),
                    &[],
                )?;
            }
        }
    }
}

fn prune_cache(steps: &StepCache, req: &Value) -> Result<Vec<String>, Error> {
    let mut keys = Vec::new();
    for s in req["remove_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let raw: [u8; 32] = crate::cache::unhex(s)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Refused(format!("bad cache key {s:?}")))?;
        keys.push(CacheKey(raw));
    }
    let mut retired = Vec::new();
    for s in req["forget_retired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let full = if s.starts_with("sha256:") {
            s.to_owned()
        } else {
            format!("sha256:{s}")
        };
        retired.push(Digest::parse(&full)?);
    }
    let removed = if keys.is_empty() {
        Vec::new()
    } else {
        steps.remove(&keys)?
    };
    if !retired.is_empty() {
        steps.forget_retired(&retired)?;
    }
    Ok(removed.into_iter().map(|k| k.to_string()).collect())
}

// ---- Cancel descriptor watcher ----

struct CancelWatch {
    stop_w: Option<UnixStream>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CancelWatch {
    fn start(cancel_r: OwnedFd, cancel: Cancel) -> io::Result<CancelWatch> {
        let (stop_r, stop_w) = UnixStream::pair()?;
        let thread = std::thread::Builder::new()
            .name("kiri-forge-cancel".into())
            .spawn(move || {
                let mut fds = [
                    libc::pollfd {
                        fd: cancel_r.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: stop_r.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                loop {
                    // SAFETY: `fds` references `cancel_r` and `stop_r`, both owned by this closure.
                    let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                    if n < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return;
                    }
                    if fds[1].revents != 0 {
                        return;
                    }
                    if fds[0].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                        != 0
                    {
                        cancel.cancel();
                        return;
                    }
                }
            })?;
        Ok(CancelWatch {
            stop_w: Some(stop_w),
            thread: Some(thread),
        })
    }
}

impl Drop for CancelWatch {
    fn drop(&mut self) {
        drop(self.stop_w.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---- Parsing `build` requests ----

#[derive(Debug)]
struct BuildAsk {
    context: PathBuf,
    dockerfile: String,
    dockerfile_text: Option<String>,
    context_url: Option<String>,
    timing: bool,
    engine_context: bool,
    url: Option<String>,
    opts: build::Options,
}

fn git_fallback(ask: &Value) -> Option<&'static str> {
    let git = |u: &str| !matches!(crate::convert::git::parse_git_ref(u), Ok(None));
    if ask["context_url"].as_str().is_some_and(git) {
        return Some("a remote context");
    }
    ask["build_contexts"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, c)| c["url"].as_str().is_some_and(git))
        .then_some("--build-context")
}

fn parse_platform(v: &Value) -> Platform {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let os = s("os");
    let arch = s("architecture");
    if os.is_empty() && arch.is_empty() {
        default_host_platform()
    } else {
        Platform {
            os: if os.is_empty() { "linux".into() } else { os },
            architecture: arch,
            variant: s("variant"),
        }
    }
}

pub(crate) fn default_host_platform() -> Platform {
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

fn parse_caller(v: &Value) -> Option<Caller> {
    if v.is_null() || !v.is_object() {
        return None;
    }
    let uid = v["uid"].as_u64()? as u32;
    let gid = v["gid"].as_u64()? as u32;
    let groups = v["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g.as_u64().map(|n| n as u32))
        .collect();
    Some(Caller { uid, gid, groups })
}

fn parse_build_ask(op_req: &Value) -> Result<BuildAsk, String> {
    let v = &op_req["ask"];
    if !v.is_object() {
        return Err("invalid JSON: missing ask object".into());
    }
    let context = v["context"]
        .as_str()
        .filter(|c| c.starts_with('/'))
        .ok_or_else(|| "context must be an absolute path".to_owned())?;
    let pairs = |k: &str| -> BTreeMap<String, String> {
        v[k].as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect()
    };
    let strings = |k: &str| -> Vec<String> {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    };
    let dockerfile = v["dockerfile"]
        .as_str()
        .filter(|d| !d.is_empty())
        .unwrap_or("Dockerfile")
        .to_owned();
    let mut tags = Vec::new();
    for t in strings("tags") {
        let r = crate::convert::reference::parse_normalized_named(&t)
            .map_err(|_| format!("invalid reference format: {t}"))?;
        if !r.digest.is_empty() {
            return Err("build tag cannot contain a digest".into());
        }
        tags.push(r.tag_name_only().to_string());
    }
    let name = Path::new(&dockerfile)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Dockerfile")
        .to_owned();

    let allowed = match op_req["allowed_entitlements"].as_array() {
        Some(arr) => arr
            .iter()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect::<Vec<_>>(),
        None => {
            let mut out = vec!["network.host".to_owned()];
            if let Ok(env_e) = std::env::var("KIRI_BUILD_ENTITLEMENTS") {
                out.extend(
                    env_e
                        .split(',')
                        .map(str::trim)
                        .filter(|e| !e.is_empty())
                        .map(str::to_owned),
                );
            }
            out
        }
    };
    let mut entitlements = BTreeSet::new();
    for e in strings("allow") {
        if !matches!(e.as_str(), "network.host" | "security.insecure") {
            return Err(format!("invalid entitlement: {e}"));
        }
        if !allowed.contains(&e) {
            return Err(format!(
                "granting entitlement {e} is not allowed by build daemon configuration"
            ));
        }
        entitlements.insert(e);
    }

    let mut secrets = BTreeMap::new();
    for (id, data) in v["secrets"].as_object().into_iter().flatten() {
        let bytes = data
            .as_str()
            .and_then(b64::decode)
            .ok_or_else(|| format!("secret {id}: not base64"))?;
        if bytes.len() > 256 << 10 {
            return Err(format!("secret {id}: larger than 256 KiB"));
        }
        secrets.insert(id.clone(), bytes);
    }

    let mut ulimits = Vec::new();
    for u in v["ulimits"].as_array().into_iter().flatten() {
        match (u["name"].as_str(), u["soft"].as_i64(), u["hard"].as_i64()) {
            (Some(name), Some(soft), Some(hard)) => ulimits.push(Ulimit {
                name: name.to_owned(),
                soft,
                hard,
            }),
            _ => return Err(format!("invalid ulimit {u}")),
        }
    }

    let mut named_contexts = BTreeMap::new();
    for (cname, c) in v["build_contexts"].as_object().into_iter().flatten() {
        let nc = match (c["image"].as_str(), c["local"].as_str(), c["url"].as_str()) {
            (Some(r), None, None) => NamedContext::Image(r.to_owned()),
            (None, Some(p), None) if p.starts_with('/') => NamedContext::Local(PathBuf::from(p)),
            (None, None, Some(u))
                if crate::convert::git::is_http_source(u)
                    && matches!(crate::convert::git::parse_git_ref(u), Ok(None)) =>
            {
                NamedContext::Url(u.to_owned())
            }
            _ => {
                return Err(format!(
                    "build context {cname}: an image, a URL or an absolute path"
                ));
            }
        };
        named_contexts.insert(cname.clone(), nc);
    }

    let network = match v["network"].as_str().unwrap_or_default() {
        "" | "default" | "sandbox" => Network::Default,
        "none" => Network::None,
        "host" => Network::Host,
        n => return Err(format!("invalid netmode {n}")),
    };

    let host = parse_platform(&op_req["host"]);
    let ssh_ids = op_req["ssh_ids"]
        .as_array()
        .or_else(|| v["ssh"]["ids"].as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        });
    let refused: Vec<PathBuf> = op_req["refused"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(PathBuf::from))
        .collect();
    let verify_layers = op_req["verify_layers"].as_bool().unwrap_or_else(|| {
        matches!(
            std::env::var("KIRI_BUILD_VERIFY").as_deref(),
            Ok("1" | "true")
        )
    });
    let copy_context_binds = op_req["copy_context_binds"].as_bool().unwrap_or(false);

    Ok(BuildAsk {
        context: PathBuf::from(context),
        dockerfile_text: v["dockerfile_text"].as_str().map(str::to_owned),
        context_url: v["context_url"]
            .as_str()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .map(str::to_owned),
        timing: v["timing"].as_bool().unwrap_or(false),
        engine_context: false,
        url: None,
        opts: build::Options {
            target: v["target"].as_str().unwrap_or_default().to_owned(),
            build_args: pairs("build_args"),
            labels: pairs("labels"),
            tags,
            no_cache: v["no_cache"].as_bool().unwrap_or(false),
            no_cache_filter: strings("no_cache_filter"),
            platform: v["platform"]
                .as_str()
                .filter(|p| !p.is_empty())
                .map(str::to_owned),
            dockerfile_name: if v["dockerfile_text"].is_string() {
                "Dockerfile".into()
            } else {
                name
            },
            secrets,
            ssh_ids,
            named_contexts,
            rewrite_timestamp: v["rewrite_timestamp"].as_bool().unwrap_or(false),
            exporter_epoch: v["exporter_epoch"].as_str().map(str::to_owned),
            verify_layers,
            network,
            entitlements,
            shm_size: v["shm_size"].as_i64().unwrap_or(0),
            ulimits,
            copy_context_binds,
            refused,
            ..build::Options::for_engine(host)
        },
        dockerfile,
    })
}

fn go_errno(e: &io::Error) -> String {
    let s = e.to_string();
    let s = s.split(" (os error ").next().unwrap_or(&s).to_owned();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => s,
    }
}

fn read_beneath(root: &context::Root, rel: &Path) -> io::Result<Vec<u8>> {
    let f = root.open_file(rel)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    let mut out = Vec::new();
    io::Read::read_to_end(
        &mut io::Read::take(&f, build::MAX_DOCKERFILE as u64 + 1),
        &mut out,
    )?;
    Ok(out)
}

struct Failed {
    message: String,
    source: String,
}

impl From<String> for Failed {
    fn from(message: String) -> Failed {
        Failed {
            message,
            source: String::new(),
        }
    }
}

fn read_context(
    ask: &mut BuildAsk,
    caller: Option<Caller>,
    refused: &[PathBuf],
) -> Result<(PathBuf, Vec<u8>), Failed> {
    let engine_made = ask.engine_context;
    let check_refused: &[PathBuf] = if engine_made { &[] } else { refused };
    let root = context::Root::open(
        &ask.context,
        if engine_made { None } else { caller.clone() },
        check_refused,
    )
    .map_err(|e| match e {
        context::ContextError::Io(p, e) => {
            format!(
                "unable to prepare context: {}: {}",
                p.display(),
                go_errno(&e)
            )
        }
        e => e.to_string(),
    })?;
    let root_path = root.path().to_path_buf();
    let dockerfile = match ask.dockerfile_text.take() {
        Some(t) => t.into_bytes(),
        None => {
            let absolute = ask.dockerfile.starts_with('/');
            let p = if absolute {
                PathBuf::from(&ask.dockerfile)
            } else {
                root_path.join(&ask.dockerfile)
            };
            let read = |p: &Path, name: &str| {
                let got = if engine_made && !absolute {
                    let rel = p.strip_prefix(&root_path).unwrap_or(p);
                    match build::resolve_in_context(&root, &rel.to_string_lossy()) {
                        Some(r) if !r.is_empty() => read_beneath(&root, Path::new(&r)),
                        Some(_) => Err(io::Error::from_raw_os_error(libc::EISDIR)),
                        None => Err(io::Error::from_raw_os_error(libc::ELOOP)),
                    }
                } else {
                    context::read_as(caller.as_ref(), p, build::MAX_DOCKERFILE as u64)
                };
                got.map_err(|e| {
                    (
                        e.kind(),
                        format!("failed to read dockerfile: open {name}: {}", go_errno(&e)),
                    )
                })
            };
            match read(&p, &ask.dockerfile) {
                Ok(d) => d,
                Err((io::ErrorKind::NotFound, m))
                    if p.file_name().is_some_and(|n| n == "Dockerfile") =>
                {
                    let lower = ask
                        .dockerfile
                        .strip_suffix("Dockerfile")
                        .map(|d| format!("{d}dockerfile"))
                        .unwrap_or_default();
                    let d = read(&p.with_file_name("dockerfile"), &lower)
                        .map_err(|(k, m2)| if k == io::ErrorKind::NotFound { m } else { m2 })?;
                    ask.opts.dockerfile_name = "dockerfile".into();
                    d
                }
                Err((_, m)) => return Err(m.into()),
            }
        }
    };
    drop(root);
    ask.opts.caller = caller;
    ask.opts.context_is_engines = engine_made;
    ask.opts.refused = refused.to_vec();
    Ok((root_path, dockerfile))
}

fn url_body(body: Vec<u8>) -> Result<Option<String>, String> {
    if crate::copy::is_archive(&body) {
        return Ok(None);
    }
    String::from_utf8(body)
        .map(Some)
        .map_err(|_| "the context URL's Dockerfile is not UTF-8".into())
}

fn tree_dockerfile(tree: &crate::copy::Tree, ask: &mut BuildAsk) -> Result<Vec<u8>, String> {
    let name = ask.dockerfile.clone();
    let fail =
        |e: &io::Error, n: &str| format!("failed to read dockerfile: open {n}: {}", go_errno(e));
    let max = build::MAX_DOCKERFILE as u64 + 1;
    match tree.read_file_max(&name, max) {
        Ok(d) => Ok(d),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && Path::new(&name)
                    .file_name()
                    .is_some_and(|n| n == "Dockerfile") =>
        {
            let lower = name
                .strip_suffix("Dockerfile")
                .map(|d| format!("{d}dockerfile"))
                .unwrap_or_default();
            let d = tree.read_file_max(&lower, max).map_err(|e2| {
                if e2.kind() == io::ErrorKind::NotFound {
                    fail(&e, &name)
                } else {
                    fail(&e2, &lower)
                }
            })?;
            ask.opts.dockerfile_name = "dockerfile".into();
            Ok(d)
        }
        Err(e) => Err(fail(&e, &name)),
    }
}

fn fetch_url_context(
    ask: &mut BuildAsk,
    url: &str,
    ports: &RpcPorts,
    emit: &mut dyn FnMut(Event<'_>),
) -> Result<(), String> {
    let v = usize::MAX;
    let began = Instant::now();
    emit(Event::Start {
        vertex: v,
        name: "[internal] load remote build context",
    });
    let r = (|| -> Result<(), String> {
        let file = ask.context.join("context");
        let l = ask.opts.fetch_limits;
        let mut f = File::create_new(&file).map_err(|e| e.to_string())?;
        let reply = ports
            .fetch_url_bounded(url, &mut f, l.response, l.total_time, l.read_time)
            .map_err(|e| e.to_string())?;
        drop(f);
        if !(200..400).contains(&reply.status) {
            return Err(format!("invalid response status {}", reply.status));
        }
        let last_modified = reply.last_modified.as_deref().and_then(build::http_time);
        let mut head = Vec::with_capacity(1024);
        File::open(&file)
            .and_then(|f| f.take(1024).read_to_end(&mut head))
            .map_err(|e| e.to_string())?;
        if !crate::copy::is_archive(&head) {
            let max = build::MAX_DOCKERFILE;
            let mut body = Vec::new();
            File::open(&file)
                .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut body))
                .map_err(|e| e.to_string())?;
            let _ = fs::remove_file(&file);
            ask.dockerfile_text = if body.len() > max {
                Some(String::from_utf8_lossy(&body).into_owned())
            } else {
                url_body(body)?
            };
            ask.opts.context_epoch = last_modified;
            return Ok(());
        }
        let tree = crate::copy::Tree::new(&ask.context);
        let limits = crate::copy::ContextLimits {
            bytes: l.bytes,
            entries: l.entries,
            time: l.total_time,
            cancel: ask.opts.cancel.clone(),
        };
        let newest =
            crate::copy::unpack_context(&file, &tree, &limits).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&file);
        ask.opts.context_epoch = last_modified.or(newest);
        ask.opts.context_tree = Some(tree);
        Ok(())
    })();
    match &r {
        Ok(()) => emit(Event::Done {
            vertex: v,
            seconds: began.elapsed().as_secs_f64(),
        }),
        Err(m) => emit(Event::Error {
            vertex: v,
            message: m,
        }),
    }
    r
}

fn finish_arc(chan: Arc<RpcChannel>, done_frame: &Value) -> io::Result<()> {
    match Arc::try_unwrap(chan) {
        Ok(c) => c.finish(done_frame),
        Err(_) => Err(io::Error::other("RpcChannel still referenced at finish")),
    }
}

fn run_build_op(
    state: &WorkerState,
    sock: UnixStream,
    op_req: &Value,
    cancel_fd: Option<OwnedFd>,
) -> io::Result<()> {
    let chan = Arc::new(RpcChannel::start(sock)?);
    if let Some(reason) = git_fallback(&op_req["ask"]) {
        return finish_arc(chan, &json!({"done": "fallback", "reason": reason}));
    }
    let mut ask = match parse_build_ask(op_req) {
        Ok(a) => a,
        Err(m) => {
            return finish_arc(chan, &json!({"done": "error", "message": m, "source": ""}));
        }
    };
    let caller = parse_caller(&op_req["caller"]);
    if cfg!(target_os = "linux")
        && unsafe { libc::geteuid() } == 0
        && caller.is_none()
        && op_req.get("caller").is_some_and(Value::is_null)
    {
        return finish_arc(
            chan,
            &json!({
                "done": "error",
                "message": "the engine cannot tell which user asked for this build",
                "source": "",
            }),
        );
    }
    let extra_platforms: Vec<Platform> = op_req["extra_platforms"]
        .as_array()
        .into_iter()
        .flatten()
        .map(parse_platform)
        .collect();

    // Always refuse the worker's own state folder in addition to Kiri's state folder.
    let mut refused = ask.opts.refused.clone();
    if !refused.contains(&state.state_dir) {
        refused.push(state.state_dir.clone());
    }

    let _watch = cancel_fd
        .map(|fd| CancelWatch::start(fd, ask.opts.cancel.clone()))
        .transpose()?;

    let mut url_dir: Option<PathBuf> = None;
    if let Some(url) = ask.context_url.clone() {
        match crate::private::dir(&state.state_dir.join("tmp"), "kiri-url-context") {
            Ok(d) => {
                ask.context = d.clone();
                ask.url = Some(url);
                ask.engine_context = true;
                url_dir = Some(d);
            }
            Err(e) => {
                return finish_arc(
                    chan,
                    &json!({
                        "done": "error",
                        "message": e.to_string(),
                        "source": "",
                    }),
                );
            }
        }
    }

    if !ask.engine_context
        && let Err(context::ContextError::Refused(p)) = context::check_root(&ask.context, &refused)
    {
        if let Some(d) = &url_dir {
            let _ = fs::remove_dir_all(d);
        }
        return finish_arc(
            chan,
            &json!({
                "done": "error",
                "message": format!("{} cannot be a build context", p.display()),
                "source": "",
            }),
        );
    }

    // SAFETY: `geteuid` has no preconditions and is thread-safe.
    let current_euid = unsafe { libc::geteuid() };
    let registry = caller
        .as_ref()
        .is_none_or(|c| c.uid == current_euid)
        .then(|| {
            let mut cfg = crate::registry::RegistryConfig::from_env();
            if let Some(parent) = state.state_dir.parent() {
                cfg.add_daemon_json(&parent.join("daemon.json"));
            }
            crate::registry::RegistryClient::new(cfg)
        });
    let ports = RpcPorts {
        chan: Arc::clone(&chan),
        extra_platforms,
        can_read_ephemeral_layers: can_read_ephemeral_layers(op_req),
        diff_ids: Mutex::new(HashMap::new()),
        registry,
        registry_cache_dir: state.state_dir.join("registry-cache"),
        direct_images: Mutex::new(HashMap::new()),
    };
    let done = execute_build(state, &mut ask, caller, &refused, &ports);
    drop(ports);
    if let Some(d) = &url_dir {
        let _ = fs::remove_dir_all(d);
    }
    let final_frame = match done {
        Ok(Outcome::Built(b)) => json!({"done": "built", "id": b.id.as_str()}),
        Ok(Outcome::Unsupported(reason)) => json!({"done": "fallback", "reason": reason}),
        Err(Failed { message, source }) => {
            json!({"done": "error", "message": message, "source": source})
        }
    };
    finish_arc(chan, &final_frame)
}

fn execute_build(
    state: &WorkerState,
    ask: &mut BuildAsk,
    caller: Option<Caller>,
    refused: &[PathBuf],
    ports: &RpcPorts,
) -> Result<Outcome, Failed> {
    let began = Instant::now();
    let mut plain = Plain::new();
    let send_stream = |text: &str| {
        if !text.is_empty() {
            let _ = ports
                .chan
                .send_event(&json!({"event": "stream", "text": text}));
        }
    };

    let _slot = state.slots.take(&ask.opts.cancel, &mut |running| {
        send_stream(&format!(
            "waiting for a build slot: {running} builds running\n"
        ));
    })?;

    let work = state.state_dir.join("tmp");
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;

    if let Some(url) = ask.url.take() {
        let mut emit = |e: Event<'_>| {
            let text = plain.render(&e);
            send_stream(&text);
        };
        fetch_url_context(ask, &url, ports, &mut emit)?;
    }

    let (root_path, dockerfile) = match ask.opts.context_tree.clone() {
        Some(tree) => {
            let d = match ask.dockerfile_text.take() {
                Some(t) => t.into_bytes(),
                None => tree_dockerfile(&tree, ask)?,
            };
            ask.opts.caller = caller;
            ask.opts.context_is_engines = true;
            ask.opts.refused = refused.to_vec();
            (tree.path().to_path_buf(), d)
        }
        None => read_context(ask, caller, refused)?,
    };

    crate::timing::start();
    ask.opts.work = work;
    ask.opts.planner = Some(Arc::clone(&state.planner));

    let mut warnings = Vec::new();
    let p = build::Ports {
        runner: ports,
        store: ports,
        images: ports,
        cache: &state.steps,
    };
    let outcome = build::build(&dockerfile, &root_path, &ask.opts, p, &mut |e: Event<
        '_,
    >| {
        if let Event::Warning { text } = e {
            warnings.push(text.to_owned());
            return;
        }
        let text = plain.render(&e);
        send_stream(&text);
    });
    let rest = plain.finish();
    send_stream(&rest);

    if let Some(st) = crate::timing::take()
        && ask.timing
    {
        let ms = began.elapsed().as_millis();
        send_stream(&format!("build stages: {st} total={ms}ms\n"));
    }
    if !warnings.is_empty() && !matches!(outcome, Ok(Outcome::Unsupported(_))) {
        let _ = ports
            .chan
            .send_event(&json!({"event": "warnings", "warnings": warnings}));
    }

    match outcome {
        Ok(o) => Ok(o),
        Err(e) => {
            let source: String =
                e.1.iter()
                    .map(|r| build::source_snippet(&dockerfile, &ask.opts.dockerfile_name, r))
                    .collect();
            Err(Failed {
                message: e.0,
                source,
            })
        }
    }
}

fn run_golden_op(
    state: &WorkerState,
    sock: UnixStream,
    op_req: &Value,
    cancel_fd: Option<OwnedFd>,
) -> io::Result<()> {
    let chan = Arc::new(RpcChannel::start(sock)?);
    let v = &op_req["ask"];
    let host = parse_platform(&op_req["host"]);
    let caller = parse_caller(&op_req["caller"]);
    let extra_platforms: Vec<Platform> = op_req["extra_platforms"]
        .as_array()
        .into_iter()
        .flatten()
        .map(parse_platform)
        .collect();

    let work = match crate::private::dir(&state.state_dir.join("tmp"), "kiri-golden") {
        Ok(w) => w,
        Err(e) => {
            return finish_arc(chan, &json!({"done": "error", "message": e.to_string(), "source": ""}));
        }
    };
    let cache = match StepCache::open(&work.join("cache.json")) {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(&work);
            return finish_arc(chan, &json!({"done": "error", "message": e.to_string(), "source": ""}));
        }
    };
    let opts = build::Options {
        target: v["target"].as_str().unwrap_or_default().to_owned(),
        build_args: v["build_args"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect(),
        no_cache: true,
        work: work.join("copy"),
        caller,
        planner: Some(Arc::clone(&state.planner)),
        ..build::Options::for_engine(host)
    };
    let _watch = cancel_fd
        .map(|fd| CancelWatch::start(fd, opts.cancel.clone()))
        .transpose()?;

    let context = PathBuf::from(v["context"].as_str().unwrap_or_default());
    let dockerfile = v["dockerfile"]
        .as_str()
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let ports = RpcPorts {
        chan: Arc::clone(&chan),
        extra_platforms,
        can_read_ephemeral_layers: can_read_ephemeral_layers(op_req),
        diff_ids: Mutex::new(HashMap::new()),
        registry: None,
        registry_cache_dir: PathBuf::new(),
        direct_images: Mutex::new(HashMap::new()),
    };
    let mut names: HashMap<usize, String> = HashMap::new();
    let mut steps: BTreeMap<String, Value> = BTreeMap::new();
    let mut on_event = |e: Event<'_>| match e {
        Event::Start { vertex, name } => {
            names.insert(vertex, name.to_owned());
            steps
                .entry(name.to_owned())
                .or_insert_with(|| json!({"name": name, "stdout": "", "stderr": ""}));
        }
        Event::Log {
            vertex,
            stream,
            data,
        } => {
            if let Some(s) = names.get(&vertex).and_then(|n| steps.get_mut(n)) {
                let key = if stream == Stream::Stdout {
                    "stdout"
                } else {
                    "stderr"
                };
                let text = format!(
                    "{}{}",
                    s[key].as_str().unwrap_or_default(),
                    String::from_utf8_lossy(data)
                );
                s[key] = json!(text);
            }
        }
        Event::Error { vertex, message } => {
            if let Some(s) = names.get(&vertex).and_then(|n| steps.get_mut(n)) {
                s["error"] = json!(message);
            }
        }
        _ => {}
    };
    let result = build::build(
        &dockerfile,
        &context,
        &opts,
        build::Ports {
            runner: &ports,
            store: &ports,
            images: &ports,
            cache: &cache,
        },
        &mut on_event,
    );
    drop(ports);
    let _ = fs::remove_dir_all(&work);
    let steps_vec: Vec<Value> = steps.into_values().collect();
    let payload = match result {
        Err(e) => json!({"steps": steps_vec, "error": e.0}),
        Ok(Outcome::Unsupported(why)) => json!({"steps": steps_vec, "unsupported": why}),
        Ok(Outcome::Built(b)) => json!({"steps": steps_vec, "image": b.id.as_str()}),
    };
    finish_arc(chan, &json!({"done": "golden", "result": payload}))
}

// ---- Port implementations over `RpcChannel` ----

struct HashingOut<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: io::Write> io::Write for HashingOut<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn can_read_ephemeral_layers(op_req: &Value) -> bool {
    op_req["ephemeral_layer_files"]
        .as_bool()
        .unwrap_or(cfg!(target_os = "linux"))
}

#[derive(Clone)]
struct DirectResolved {
    rref: crate::registry::RegistryRef,
    config_bytes: Vec<u8>,
}

struct RpcPorts {
    chan: Arc<RpcChannel>,
    extra_platforms: Vec<Platform>,
    can_read_ephemeral_layers: bool,
    diff_ids: Mutex<HashMap<String, Digest>>,
    registry: Option<crate::registry::RegistryClient>,
    registry_cache_dir: PathBuf,
    direct_images: Mutex<HashMap<Digest, DirectResolved>>,
}

impl RpcPorts {
    fn copy_layer(
        &self,
        copy: &CopyLayer,
        previous: Option<PreviousLayer>,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        let base_id = previous.as_ref().map(|p| p.layer.0.clone());
        let (ok, mut fds) =
            self.chan
                .call("begin_copy_layer", json!({"previous": base_id}), &[])?;
        let ingest_token = ok["ingest_token"].as_u64().unwrap_or(0);
        if fds.is_empty() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "begin_copy_layer returned no ingest_fd",
            )));
        }
        let ingest_file = File::from(fds.remove(0));
        let has_prev = ok["has_prev"].as_bool().unwrap_or(false);
        let prev_pair = if has_prev && !fds.is_empty() {
            previous.map(|p| (File::from(fds.remove(0)), p.bodies))
        } else {
            None
        };
        let effective_runs = if prev_pair.is_some() { runs } else { &[] };

        let t = crate::timing::span("tar+digest");
        let spliced = {
            let mut out = HashingOut {
                inner: BufWriter::with_capacity(256 << 10, ingest_file),
                hasher: Sha256::new(),
                written: 0,
            };
            let prev_ref = prev_pair
                .as_ref()
                .map(|(tar, bodies)| Previous { tar, bodies });
            let r = crate::layertar::write_spliced(copy, &mut out, prev_ref, effective_runs);
            let flush_r = out.flush();
            r.and_then(|v| {
                flush_r
                    .map(|()| {
                        let digest = Digest::from_hash(&out.hasher.finalize());
                        (v, digest, out.written)
                    })
                    .map_err(Error::Io)
            })
        };
        drop(t);

        let ((bodies, stats), computed_digest, computed_size) = match spliced {
            Ok(done) => done,
            Err(e) => {
                drop(prev_pair);
                let _ = self
                    .chan
                    .call("abort_ingest", json!({"ingest_token": ingest_token}), &[]);
                return Err(e);
            }
        };
        crate::timing::count("bodies-reused", stats.reused);
        crate::timing::count("bodies-read", stats.read);
        crate::timing::count("bodies-held", stats.held);

        let delta = prev_pair.as_ref().and_then(|(_, prev_bodies)| {
            if effective_runs.is_empty() {
                crate::splice::delta(prev_bodies, &bodies)
            } else {
                crate::splice::delta_runs(prev_bodies, &bodies, effective_runs)
            }
        });
        drop(prev_pair);

        let (delta_ranges, delta_removed) = match delta {
            Some(d) => (
                Value::Array(d.ranges.into_iter().map(|(a, b)| json!([a, b])).collect()),
                d.removed,
            ),
            None => (Value::Null, Vec::new()),
        };
        let xattr_lines = crate::layertar::non_cap_xattr_lines(copy);

        let (fin, _) = self.chan.call(
            "finish_copy_layer",
            json!({
                "ingest_token": ingest_token,
                "computed_digest": computed_digest.as_str(),
                "computed_size": computed_size,
                "base": base_id,
                "delta_ranges": delta_ranges,
                "delta_removed": delta_removed,
                "xattr_lines": xattr_lines,
            }),
            &[],
        )?;
        let layer = fin["layer"]
            .as_str()
            .ok_or_else(|| Error::Io(io::Error::other("finish_copy_layer missing layer")))?
            .to_owned();
        if let Ok(d) = Digest::parse(&layer) {
            self.diff_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(layer.clone(), d);
        }
        Ok((NewLayer::new(LayerId(layer)), Some(bodies)))
    }

    fn fetch_url_bounded(
        &self,
        url: &str,
        out: &mut dyn io::Write,
        max_bytes: u64,
        total_time: Duration,
        read_time: Duration,
    ) -> Result<HttpReply, Error> {
        let (ok, mut fds) = self.chan.call(
            "fetch_url",
            json!({
                "url": url,
                "max_bytes": max_bytes,
                "total_ms": total_time.as_millis() as u64,
                "read_ms": read_time.as_millis() as u64,
            }),
            &[],
        )?;
        let status = ok["status"].as_u64().unwrap_or(0) as u16;
        let last_modified = ok["last_modified"].as_str().map(str::to_owned);
        if (200..400).contains(&status)
            && let Some(fd) = fds.drain(..).next()
        {
            let mut f = File::from(fd);
            io::copy(&mut (&mut f).take(max_bytes), out)?;
        }
        Ok(HttpReply {
            status,
            last_modified,
        })
    }
}

impl StepRunner for RpcPorts {
    fn platforms(&self) -> Vec<Platform> {
        self.extra_platforms.clone()
    }

    fn run(
        &self,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let mut fds: Vec<RawFd> = Vec::new();
        let mut mounts_json = Vec::with_capacity(step.mounts.len());
        for m in &step.mounts {
            let mut obj = serde_json::Map::new();
            obj.insert("target".into(), json!(m.target));
            obj.insert("read_only".into(), json!(m.read_only));
            match &m.kind {
                MountKind::Tmpfs => {
                    obj.insert("kind".into(), json!("tmpfs"));
                }
                MountKind::TmpfsSized { bytes } => {
                    obj.insert("kind".into(), json!("tmpfs_sized"));
                    obj.insert("bytes".into(), json!(bytes));
                }
                MountKind::HostBind { path, handle } => {
                    obj.insert("kind".into(), json!("host_bind"));
                    obj.insert("path".into(), json!(path.to_string_lossy()));
                    if let Some(h) = handle {
                        let idx = fds.len();
                        fds.push(h.0.as_raw_fd());
                        obj.insert("handle_idx".into(), json!(idx));
                    }
                }
                MountKind::Bind { layers, path } => {
                    obj.insert("kind".into(), json!("bind"));
                    obj.insert(
                        "layers".into(),
                        json!(layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>()),
                    );
                    obj.insert("path".into(), json!(path));
                }
                MountKind::Cache { id } => {
                    obj.insert("kind".into(), json!("cache"));
                    obj.insert("id".into(), json!(id));
                }
                MountKind::CacheFolder {
                    id,
                    sharing,
                    uid,
                    gid,
                    mode,
                    seed,
                    path,
                    prune_first,
                } => {
                    obj.insert("kind".into(), json!("cache_folder"));
                    obj.insert("id".into(), json!(id));
                    obj.insert("path".into(), json!(path));
                    obj.insert(
                        "sharing".into(),
                        json!(match sharing {
                            Sharing::Shared => "shared",
                            Sharing::Private => "private",
                            Sharing::Locked => "locked",
                        }),
                    );
                    obj.insert("uid".into(), json!(uid));
                    obj.insert("gid".into(), json!(gid));
                    obj.insert("mode".into(), json!(mode));
                    obj.insert(
                        "seed".into(),
                        match seed {
                            Some((layers, path)) => json!({
                                "layers": layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
                                "path": path,
                            }),
                            None => Value::Null,
                        },
                    );
                    obj.insert("prune_first".into(), json!(prune_first));
                }
                MountKind::Secret {
                    data,
                    uid,
                    gid,
                    mode,
                } => {
                    obj.insert("kind".into(), json!("secret"));
                    obj.insert("data_b64".into(), json!(b64::encode(&data.0)));
                    obj.insert("uid".into(), json!(uid));
                    obj.insert("gid".into(), json!(gid));
                    obj.insert("mode".into(), json!(mode));
                }
                MountKind::SshAgent { id, uid, gid, mode } => {
                    obj.insert("kind".into(), json!("ssh_agent"));
                    obj.insert("id".into(), json!(id));
                    obj.insert("uid".into(), json!(uid));
                    obj.insert("gid".into(), json!(gid));
                    obj.insert("mode".into(), json!(mode));
                }
            }
            mounts_json.push(Value::Object(obj));
        }

        let step_json = json!({
            "root_layers": step.root_layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
            "argv": step.argv,
            "env": step.env,
            "user": step.user,
            "workdir": step.workdir,
            "network": match step.network {
                Network::Default => "default",
                Network::None => "none",
                Network::Host => "host",
            },
            "mounts": mounts_json,
            "hostname": step.hostname,
            "ulimits": step.ulimits.iter().map(|u| json!({"name": u.name, "soft": u.soft, "hard": u.hard})).collect::<Vec<_>>(),
            "insecure": step.insecure,
        });

        let (ok, _) =
            self.chan
                .call_streaming("run_step", json!({"step": step_json}), &fds, output)?;
        let exit_code = ok["exit_code"].as_i64().unwrap_or(1) as i32;
        let changes = match &ok["changes"] {
            Value::String(s) => Some(WritableFolder {
                path: PathBuf::from(s),
                removals: Removals::Overlay,
            }),
            Value::Object(m) => {
                let path = PathBuf::from(m.get("path").and_then(Value::as_str).unwrap_or_default());
                let removals = match m.get("removals") {
                    Some(r) if r.is_object() => Removals::Listed {
                        removed: r["removed"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect(),
                        opaque: r["opaque"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect(),
                    },
                    _ => Removals::Overlay,
                };
                Some(WritableFolder { path, removals })
            }
            _ => None,
        };
        let failure = ok["failure"].as_str().map(str::to_owned);
        Ok(StepOutcome {
            exit_code,
            changes,
            failure,
        })
    }
}

impl LayerStore for RpcPorts {
    fn can_read_ephemeral_layers(&self) -> bool {
        self.can_read_ephemeral_layers
    }

    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        let (ok, _) = self
            .chan
            .call("find_layer", json!({"diff_id": diff_id.as_str()}), &[])?;
        Ok(ok["layer"].as_str().map(|s| LayerId(s.to_owned())))
    }

    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        if let Some(d) = self
            .diff_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&layer.0)
            .cloned()
        {
            return Ok(d);
        }
        let (ok, _) = self.chan.call("diff_id", json!({"layer": layer.0}), &[])?;
        let d = Digest::parse(ok["diff_id"].as_str().unwrap_or_default())?;
        self.diff_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(layer.0.clone(), d.clone());
        Ok(d)
    }

    fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        let (ok, _) = self
            .chan
            .call("layer_file", json!({"layer": layer.0}), &[])
            .ok()?;
        ok["path"].as_str().map(PathBuf::from)
    }

    fn read_layer(&self, layer: &LayerId, out: &mut dyn io::Write) -> Result<u64, Error> {
        let (ok, mut fds) = self
            .chan
            .call("open_layer", json!({"layer": layer.0}), &[])?;
        let Some(fd) = fds.drain(..).next() else {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "open_layer returned no descriptor",
            )));
        };
        let mut f = File::from(fd);
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 256 << 10];
        let mut copied = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            copied += n as u64;
        }
        drop(f);
        if let Some(token) = ok["stream_token"].as_u64() {
            self.chan
                .call("finish_open_layer", json!({"stream_token": token}), &[])?;
        }
        if let Some(want_diff) = ok["diff_id"].as_str() {
            let want = Digest::parse(want_diff)?;
            let got = Digest::from_hash(&hash.finalize());
            if got != want {
                return Err(Error::Mismatch(format!(
                    "layer {} unpacks to {got}, not {want}",
                    layer.0
                )));
            }
        } else if let Some(want_size) = ok["size"].as_u64()
            && copied != want_size
        {
            return Err(Error::Mismatch(format!(
                "layer {} read {copied} bytes, expected {want_size}",
                layer.0
            )));
        }
        Ok(copied)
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
        let removals = match &folder.removals {
            Removals::Overlay => json!("overlay"),
            Removals::Listed { removed, opaque } => json!({"removed": removed, "opaque": opaque}),
        };
        let mode_str = match mode {
            StepLayerMode::Persistent => "persistent",
            StepLayerMode::Pipelined => "pipelined",
            StepLayerMode::Ephemeral => "ephemeral",
        };
        let (ok, _) = self.chan.call(
            "take_step_layer",
            json!({
                "folder": folder.path.to_string_lossy(),
                "removals": removals,
                "lower": lower.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
                "mode": mode_str,
            }),
            &[],
        )?;
        let id = ok["layer"]
            .as_str()
            .ok_or_else(|| Error::Io(io::Error::other("take_step_layer missing layer")))?
            .to_owned();
        let folder_times = ok["folder_times"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|ft| {
                Some(FolderTime {
                    path: ft["path"].as_str()?.to_owned(),
                    mtime_ns: ft["mtime_ns"].as_i64()?,
                })
            })
            .collect();
        Ok(NewLayer {
            id: LayerId(id),
            folder_times,
        })
    }

    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[FolderTime]],
        work: &Path,
    ) -> Result<RootView, Error> {
        #[cfg(target_os = "linux")]
        {
            let timed_layers: Vec<&str> = layers
                .iter()
                .enumerate()
                .filter(|(i, _)| times.get(*i).is_some_and(|t| !t.is_empty()))
                .map(|(_, l)| l.0.as_str())
                .collect();
            if let Ok((ok, _)) = self.chan.call(
                "mount_view",
                json!({
                    "layers": layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
                    "timed_layers": timed_layers,
                }),
                &[],
            ) && let Some(path) = ok["path"].as_str()
            {
                let token = ok["token"].as_u64();
                let chan = Arc::clone(&self.chan);
                return Ok(RootView::new(
                    PathBuf::from(path),
                    Box::new(move || {
                        if let Some(t) = token {
                            let _ = chan.call("release_view", json!({"token": t}), &[]);
                        }
                    }),
                ));
            }
        }
        crate::ports::tree_view(self, layers, times, work)
    }

    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error> {
        Ok(self.copy_layer(&copy, None, &[])?.0)
    }

    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.copy_layer(&copy, previous, &[])
    }

    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.copy_layer(copy, Some(previous), runs)
    }

    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn io::Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error> {
        let (ok, mut fds) = self.chan.call(
            "begin_import_layer",
            json!({"diff_id": diff_id.as_str()}),
            &[],
        )?;
        let ingest_token = ok["ingest_token"].as_u64().unwrap_or(0);
        let Some(fd) = fds.drain(..).next() else {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "begin_import_layer returned no ingest_fd",
            )));
        };
        let filled = {
            let mut w = HashingOut {
                inner: BufWriter::with_capacity(256 << 10, File::from(fd)),
                hasher: Sha256::new(),
                written: 0,
            };
            let r = fill(&mut w);
            let flush_r = w.flush();
            r.and_then(|()| {
                flush_r
                    .map(|()| (Digest::from_hash(&w.hasher.finalize()), w.written))
                    .map_err(Error::Io)
            })
        };
        let (computed_digest, computed_size) = match filled {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self
                    .chan
                    .call("abort_ingest", json!({"ingest_token": ingest_token}), &[]);
                return Err(e);
            }
        };
        let (fin, _) = self.chan.call(
            "finish_import_layer",
            json!({
                "ingest_token": ingest_token,
                "diff_id": diff_id.as_str(),
                "computed_digest": computed_digest.as_str(),
                "computed_size": computed_size,
            }),
            &[],
        )?;
        let layer = fin["layer"]
            .as_str()
            .ok_or_else(|| Error::Io(io::Error::other("finish_import_layer missing layer")))?
            .to_owned();
        self.diff_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(layer.clone(), diff_id.clone());
        Ok(LayerId(layer))
    }

    fn record_image(&self, image: ImageRecord) -> Result<Digest, Error> {
        let (ok, _) = self.chan.call(
            "record_image",
            json!({
                "config_b64": b64::encode(&image.config),
                "layers": image.layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
                "names": image.names,
            }),
            &[],
        )?;
        Digest::parse(ok["id"].as_str().unwrap_or_default())
    }
}

fn resolved_to_json(img: &ResolvedImage) -> Value {
    json!({
        "reference": img.reference,
        "root_digest": img.root_digest.as_str(),
        "manifest_digest": img.manifest_digest.as_str(),
        "config_digest": img.config_digest.as_str(),
        "layers": img.layers.iter().map(layer_blob_to_json).collect::<Vec<_>>(),
    })
}

fn layer_blob_to_json(l: &LayerBlob) -> Value {
    json!({
        "digest": l.digest.as_str(),
        "media_type": l.media_type,
        "size": l.size,
        "diff_id": l.diff_id.as_str(),
    })
}

fn resolved_from_json(v: &Value) -> Result<ResolvedImage, Error> {
    let mut layers = Vec::new();
    for l in v["layers"].as_array().into_iter().flatten() {
        layers.push(LayerBlob {
            digest: Digest::parse(l["digest"].as_str().unwrap_or_default())?,
            media_type: l["media_type"].as_str().unwrap_or_default().to_owned(),
            size: l["size"].as_u64().unwrap_or(0),
            diff_id: Digest::parse(l["diff_id"].as_str().unwrap_or_default())?,
        });
    }
    Ok(ResolvedImage {
        reference: v["reference"].as_str().unwrap_or_default().to_owned(),
        root_digest: Digest::parse(v["root_digest"].as_str().unwrap_or_default())?,
        manifest_digest: Digest::parse(v["manifest_digest"].as_str().unwrap_or_default())?,
        config_digest: Digest::parse(v["config_digest"].as_str().unwrap_or_default())?,
        layers,
    })
}

fn err_looks_like_auth_failure(err: &Error) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("denied")
        || lower.contains("authentication required")
        || lower.contains("forbidden")
}

fn should_fallback_to_registry(
    client: &crate::registry::RegistryClient,
    rref: &crate::registry::RegistryRef,
    engine_err: &Error,
) -> bool {
    err_looks_like_auth_failure(engine_err)
        || client.has_credentials_for(&rref.registry)
        || client.config().is_insecure(&rref.registry)
}

impl RpcPorts {
    fn direct_entry(&self, image: &ResolvedImage) -> Option<DirectResolved> {
        let guard = self
            .direct_images
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .get(&image.config_digest)
            .or_else(|| guard.get(&image.manifest_digest))
            .or_else(|| guard.get(&image.root_digest))
            .cloned()
    }
}

impl ImageSource for RpcPorts {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error> {
        let rpc_res = self.chan.call(
            "resolve_image",
            json!({
                "reference": reference,
                "platform": {
                    "os": platform.os,
                    "architecture": platform.architecture,
                    "variant": platform.variant,
                },
            }),
            &[],
        );
        match rpc_res {
            Ok((ok, _)) => {
                let img = resolved_from_json(&ok)?;
                let mut cache = self.diff_ids.lock().unwrap_or_else(|e| e.into_inner());
                for l in &img.layers {
                    cache.insert(l.digest.as_str().to_owned(), l.diff_id.clone());
                }
                Ok(img)
            }
            Err(engine_err) => {
                let Some(client) = &self.registry else {
                    return Err(engine_err);
                };
                let Ok(rref) = crate::registry::RegistryRef::parse(reference) else {
                    return Err(engine_err);
                };
                if !should_fallback_to_registry(client, &rref, &engine_err) {
                    return Err(engine_err);
                }
                let cache_dir = (!self.registry_cache_dir.as_os_str().is_empty())
                    .then_some(self.registry_cache_dir.as_path());
                match client.resolve_image(reference, platform, cache_dir) {
                    Ok((img, config_bytes)) => {
                        {
                            let mut cache =
                                self.diff_ids.lock().unwrap_or_else(|e| e.into_inner());
                            for l in &img.layers {
                                cache.insert(l.digest.as_str().to_owned(), l.diff_id.clone());
                            }
                        }
                        {
                            let entry = DirectResolved { rref, config_bytes };
                            let mut direct =
                                self.direct_images.lock().unwrap_or_else(|e| e.into_inner());
                            direct.insert(img.config_digest.clone(), entry.clone());
                            direct.insert(img.manifest_digest.clone(), entry.clone());
                            direct.insert(img.root_digest.clone(), entry);
                        }
                        Ok(img)
                    }
                    Err(direct_err @ Error::Refused(_)) => Err(direct_err),
                    Err(_) => Err(engine_err),
                }
            }
        }
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        if let Some(found) = self.direct_entry(image) {
            if Digest::of(&found.config_bytes) != image.config_digest {
                return Err(Error::Mismatch(format!("config {}", image.config_digest)));
            }
            return Ok(found.config_bytes);
        }
        let (ok, _) = self.chan.call(
            "fetch_config",
            json!({"image": resolved_to_json(image)}),
            &[],
        )?;
        let bytes = ok["config_b64"]
            .as_str()
            .and_then(b64::decode)
            .ok_or_else(|| Error::Io(io::Error::other("fetch_config invalid base64")))?;
        if Digest::of(&bytes) != image.config_digest {
            return Err(Error::Mismatch(format!("config {}", image.config_digest)));
        }
        Ok(bytes)
    }

    fn fetch_layer(
        &self,
        image: &ResolvedImage,
        layer: &LayerBlob,
        out: &mut dyn io::Write,
    ) -> Result<(), Error> {
        if let (Some(client), Some(found)) = (&self.registry, self.direct_entry(image)) {
            return client.download_layer_to(&found.rref, layer, out);
        }
        let (ok, mut fds) = match self.chan.call(
            "fetch_layer",
            json!({
                "image": resolved_to_json(image),
                "layer": layer_blob_to_json(layer),
            }),
            &[],
        ) {
            Ok(res) => res,
            Err(engine_err) => {
                if let Some(client) = &self.registry
                    && let Ok(rref) = crate::registry::RegistryRef::parse(&image.reference)
                    && should_fallback_to_registry(client, &rref, &engine_err)
                {
                    return client.download_layer_to(&rref, layer, out);
                }
                return Err(engine_err);
            }
        };
        let Some(fd) = fds.drain(..).next() else {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "fetch_layer returned no descriptor",
            )));
        };
        let mut f = File::from(fd);
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 256 << 10];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        drop(f);
        if let Some(token) = ok["stream_token"].as_u64() {
            self.chan
                .call("finish_fetch_layer", json!({"stream_token": token}), &[])?;
        }
        let got = Digest::from_hash(&hash.finalize());
        if got != layer.diff_id {
            return Err(Error::Mismatch(format!(
                "layer {} unpacks to {got}, not {}",
                layer.digest, layer.diff_id
            )));
        }
        Ok(())
    }

    fn fetch_url(&self, url: &str, out: &mut dyn io::Write) -> Result<HttpReply, Error> {
        let (ok, mut fds) = self.chan.call("fetch_url", json!({"url": url}), &[])?;
        let status = ok["status"].as_u64().unwrap_or(0) as u16;
        let last_modified = ok["last_modified"].as_str().map(str::to_owned);
        if (200..300).contains(&status)
            && let Some(fd) = fds.drain(..).next()
        {
            let mut f = File::from(fd);
            io::copy(&mut f, out)?;
        }
        Ok(HttpReply {
            status,
            last_modified,
        })
    }
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into Unix seconds.
pub(crate) fn parse_rfc3339_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 20 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    if s.as_bytes().get(4) != Some(&b'-')
        || s.as_bytes().get(7) != Some(&b'-')
        || !matches!(s.as_bytes().get(10), Some(b'T' | b't' | b' '))
    {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let rest = s.get(19..)?;
    let tz = match rest.strip_prefix('.') {
        Some(after_dot) => {
            let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            after_dot.get(digits..)?
        }
        None => rest,
    };
    let offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else {
        let off = tz.strip_prefix('+').or_else(|| tz.strip_prefix('-'))?;
        let sign = if tz.starts_with('-') { -1 } else { 1 };
        let (oh, om) = off.split_once(':')?;
        let oh: i64 = oh.parse().ok()?;
        let om: i64 = om.parse().ok()?;
        sign * (oh * 3600 + om * 60)
    };
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_timestamps_parse_accurately() {
        assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_secs("2023-11-14T22:13:20Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_rfc3339_secs("2023-11-14T23:13:20.123456789+01:00"),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn parse_build_ask_normalizes_tags_and_refuses_digests() {
        let req = json!({
            "ask": {
                "context": "/w/app",
                "tags": ["app", "ghcr.io/o/r:1"],
                "build_args": {"A": "1"},
                "allow": ["network.host"],
            },
            "host": {"os": "linux", "architecture": "amd64", "variant": ""},
        });
        let ask = parse_build_ask(&req).unwrap();
        assert_eq!(
            ask.opts.tags,
            ["docker.io/library/app:latest", "ghcr.io/o/r:1"]
        );
        let bad = json!({
            "ask": {
                "context": "/w",
                "tags": [format!("x@sha256:{}", "0".repeat(64))],
            }
        });
        assert_eq!(
            parse_build_ask(&bad).unwrap_err(),
            "build tag cannot contain a digest"
        );
    }

    #[test]
    fn ephemeral_layer_files_flag_defaults_by_host_os_and_honours_override() {
        assert_eq!(
            can_read_ephemeral_layers(&json!({})),
            cfg!(target_os = "linux")
        );
        assert!(can_read_ephemeral_layers(&json!({
            "ephemeral_layer_files": true,
        })));
        assert!(!can_read_ephemeral_layers(&json!({
            "ephemeral_layer_files": false,
        })));
    }
}
