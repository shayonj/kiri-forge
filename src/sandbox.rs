//! Self-contained Linux namespace + `pivot_root` + `overlayfs` container sandbox
//! for standalone `RUN` steps.
//!
//! When `kiri-forge` runs standalone on Linux without a Kiri or Docker daemon
//! socket, each `RUN` step executes inside a fresh child process
//! (`kiri-forge __run-step`) that unshares mount, PID, UTS, IPC (and optionally
//! user and network) namespaces before any threads exist, mounts an isolated
//! root filesystem (`overlayfs` with automatic option negotiation and clean
//! hardlink-tree fallback inside the mount namespace), populates `/proc`,
//! minimal `/dev`, read-only `/sys`, `/etc/{resolv.conf,hosts,hostname}` and
//! requested `RUN --mount` targets, calls `pivot_root` + `umount2(MNT_DETACH)`
//! so the host filesystem is completely unreachable, masks sensitive `/proc`
//! paths, applies ulimits, drops dangerous bounding capabilities, switches to
//! the image's `USER` and `WORKDIR`, and supervises the step as PID 1.
//!
//! If namespace creation or mount isolation is blocked by the host kernel,
//! seccomp or AppArmor (such as `kernel.apparmor_restrict_unprivileged_userns=1`
//! without a profile), execution is **refused** — `kiri-forge` never falls back
//! to unsandboxed host command execution.

/// Internal CLI flag dispatching the single-threaded Linux sandbox child.
pub const SANDBOX_ARG: &str = "__run-step";

#[cfg(not(target_os = "linux"))]
pub fn serve() -> ! {
    eprintln!("kiri-forge: {SANDBOX_ARG} is only supported on Linux");
    std::process::exit(2);
}

#[cfg(any(target_os = "linux", test))]
mod portable {
    use std::collections::{BTreeSet, VecDeque};
    use std::ffi::OsString;
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::path::{Component, Path, PathBuf};

    use crate::ports::Network;

    pub(super) fn parse_initial_userns_root(euid: u32, uid_map: &str, proc_status: &str) -> bool {
        if euid != 0 {
            return false;
        }
        let full_map = uid_map.lines().any(|line| {
            let mut tok = line.split_whitespace();
            matches!(
                (tok.next(), tok.next(), tok.next(), tok.next()),
                (Some("0"), Some("0"), Some("4294967295"), None)
            )
        });
        if !full_map {
            return false;
        }
        let Some(eff_hex) = proc_status
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:").map(str::trim))
        else {
            return false;
        };
        let Ok(cap_eff) = u64::from_str_radix(eff_hex, 16) else {
            return false;
        };
        const CAP_DAC_OVERRIDE_BIT: u64 = 1 << 1;
        const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
        const CAP_MKNOD_BIT: u64 = 1 << 27;
        let required = CAP_DAC_OVERRIDE_BIT | CAP_SYS_ADMIN_BIT | CAP_MKNOD_BIT;
        (cap_eff & required) == required
    }

    pub(super) fn unescape_mountinfo_path(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\'
                && i + 3 < bytes.len()
                && bytes[i + 1..i + 4]
                    .iter()
                    .all(|b| matches!(b, b'0'..=b'7'))
            {
                let val = ((bytes[i + 1] - b'0') << 6)
                    | ((bytes[i + 2] - b'0') << 3)
                    | (bytes[i + 3] - b'0');
                out.push(val);
                i += 4;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    pub(super) fn parse_mountinfo_targets(
        mountinfo: &str,
        root: &Path,
        root_canon: Option<&Path>,
    ) -> Vec<PathBuf> {
        let mut seen = BTreeSet::new();
        let mut targets = Vec::new();
        for line in mountinfo.lines() {
            let Some(field) = line.split(' ').nth(4) else {
                continue;
            };
            let mp = PathBuf::from(unescape_mountinfo_path(field));
            let matches_root = mp == root
                || mp.starts_with(root)
                || root_canon.is_some_and(|c| mp == c || mp.starts_with(c));
            if matches_root && seen.insert(mp.clone()) {
                targets.push(mp);
            }
        }
        if seen.insert(root.to_path_buf()) {
            targets.push(root.to_path_buf());
        }
        // Remount deepest submounts before parents.
        targets.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        targets
    }

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub(super) struct MountOptFlags {
        pub ro: bool,
        pub nosuid: bool,
        pub nodev: bool,
        pub noexec: bool,
        pub noatime: bool,
        pub nodiratime: bool,
        pub relatime: bool,
        pub strictatime: bool,
        pub synchronous: bool,
        pub nosymfollow: bool,
    }

    pub(super) fn parse_mountinfo_options_for_target(
        mountinfo: &str,
        target: &Path,
        target_canon: Option<&Path>,
    ) -> Option<MountOptFlags> {
        let mut best: Option<(usize, MountOptFlags)> = None;
        for line in mountinfo.lines() {
            let mut fields = line.split(' ');
            let Some(mp_raw) = fields.nth(4) else {
                continue;
            };
            let Some(opts_raw) = fields.next() else {
                continue;
            };
            let mp = PathBuf::from(unescape_mountinfo_path(mp_raw));
            let matches = mp == target
                || target.starts_with(&mp)
                || target_canon.is_some_and(|c| mp == c || c.starts_with(&mp));
            if !matches {
                continue;
            }
            let score = mp.as_os_str().len();
            if best.is_some_and(|(b, _)| score < b) {
                continue;
            }
            let mut parsed = MountOptFlags::default();
            for opt in opts_raw.split(',') {
                match opt.trim() {
                    "ro" => parsed.ro = true,
                    "nosuid" => parsed.nosuid = true,
                    "nodev" => parsed.nodev = true,
                    "noexec" => parsed.noexec = true,
                    "noatime" => parsed.noatime = true,
                    "nodiratime" => parsed.nodiratime = true,
                    "relatime" => parsed.relatime = true,
                    "strictatime" => parsed.strictatime = true,
                    "sync" => parsed.synchronous = true,
                    "nosymfollow" => parsed.nosymfollow = true,
                    _ => {}
                }
            }
            // Prefer later stacked mount entries on exact tie (`>=`).
            best = Some((score, parsed));
        }
        best.map(|(_, f)| f)
    }

    pub(super) fn resolv_conf_nameservers(content: &str) -> Vec<&str> {
        content
            .lines()
            .filter_map(|line| {
                let code = line.split(['#', ';']).next().unwrap_or("").trim();
                code.strip_prefix("nameserver")
                    .and_then(|rest| {
                        let rest = rest.trim_start();
                        (!rest.is_empty()).then(|| rest.split_whitespace().next().unwrap_or(""))
                    })
                    .filter(|ip| !ip.is_empty())
            })
            .collect()
    }

    pub(super) fn resolv_conf_for_network(
        host_resolv: &str,
        systemd_resolv: Option<&str>,
        net: Network,
    ) -> String {
        if net == Network::None {
            let ns = resolv_conf_nameservers(host_resolv);
            let only_stub = !ns.is_empty()
                && ns
                    .iter()
                    .all(|ip| matches!(*ip, "127.0.0.53" | "127.0.0.1" | "::1"));
            if only_stub
                && let Some(real) = systemd_resolv
                && !real.trim().is_empty()
            {
                return real.to_owned();
            }
            return host_resolv.to_owned();
        }
        if !host_resolv.trim().is_empty() {
            return host_resolv.to_owned();
        }
        if let Some(real) = systemd_resolv
            && !real.trim().is_empty()
        {
            return real.to_owned();
        }
        "nameserver 1.1.1.1\nnameserver 8.8.8.8\n".into()
    }

    pub(super) fn resolve_user_from_files(
        user: &str,
        passwd: &str,
        group_file: &str,
    ) -> Result<(u32, u32, Vec<u32>), String> {
        if user.is_empty() {
            let mut groups = vec![0u32];
            if let Some(uname) = passwd.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() >= 3 && f[2].parse::<u32>().ok() == Some(0)).then(|| f[0].to_owned())
            }) {
                for l in group_file.lines() {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.len() >= 4
                        && f[3].split(',').any(|m| m.trim() == uname)
                        && let Ok(g) = f[2].parse::<u32>()
                    {
                        groups.push(g);
                    }
                }
            }
            groups.sort_unstable();
            groups.dedup();
            return Ok((0, 0, groups));
        }
        let (u_part, g_part) = match user.split_once(':') {
            Some((u, g)) => (u, (!g.is_empty()).then_some(g)),
            None => (user, None),
        };

        let (uid, primary_gid, resolved_uname) = if let Ok(id) = u_part.parse::<u32>() {
            let found = passwd.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() >= 4 && f[2].parse::<u32>().ok() == Some(id))
                    .then(|| (f[3].parse::<u32>().unwrap_or(0), f[0].to_owned()))
            });
            match found {
                Some((pgid, name)) => (id, pgid, Some(name)),
                None => (id, 0, None),
            }
        } else {
            let found = passwd.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() >= 4 && f[0] == u_part {
                    let id = f[2].parse::<u32>().ok()?;
                    let pgid = f[3].parse::<u32>().unwrap_or(id);
                    Some((id, pgid))
                } else {
                    None
                }
            });
            let Some((id, pgid)) = found else {
                return Err(format!(
                    "unable to find user {u_part}: no matching entries in passwd file"
                ));
            };
            (id, pgid, Some(u_part.to_owned()))
        };

        let gid = match g_part {
            None => primary_gid,
            Some(g) => match g.parse::<u32>() {
                Ok(id) => id,
                Err(_) => group_file
                    .lines()
                    .find_map(|l| {
                        let f: Vec<&str> = l.split(':').collect();
                        (f.len() >= 3 && f[0] == g).then(|| f[2].parse::<u32>().ok())?
                    })
                    .ok_or_else(|| {
                        format!("unable to find group {g}: no matching entries in group file")
                    })?,
            },
        };

        let mut groups = vec![gid];
        if g_part.is_none()
            && let Some(uname) = resolved_uname
        {
            for l in group_file.lines() {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() >= 4
                    && f[3].split(',').any(|m| m.trim() == uname)
                    && let Ok(g_id) = f[2].parse::<u32>()
                {
                    groups.push(g_id);
                }
            }
        }
        groups.sort_unstable();
        groups.dedup();
        Ok((uid, gid, groups))
    }

    pub(super) fn ensure_confined_mountpoint_inner(
        merged: &Path,
        target: &str,
        want_dir: bool,
        stubs: &mut Vec<(String, bool)>,
    ) -> io::Result<PathBuf> {
        let mut todo: VecDeque<OsString> = Path::new(target)
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_owned()),
                Component::ParentDir => Some(OsString::from("..")),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            })
            .collect();
        if todo.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mount target {target:?} cannot be container root"),
            ));
        }

        let mut stack: Vec<OsString> = Vec::new();
        let mut hops = 0u32;

        while let Some(part) = todo.pop_front() {
            if part == ".." {
                stack.pop();
                continue;
            }
            let is_last = todo.is_empty();
            let mut cur = merged.to_path_buf();
            for s in &stack {
                cur.push(s);
            }
            cur.push(&part);

            match cur.symlink_metadata() {
                Ok(m) if m.file_type().is_symlink() => {
                    hops += 1;
                    if hops > 40 {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let link_target = fs::read_link(&cur)?;
                    if link_target.is_absolute() {
                        stack.clear();
                    }
                    let extra: Vec<OsString> = link_target
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(n) => Some(n.to_owned()),
                            Component::ParentDir => Some(OsString::from("..")),
                            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                        })
                        .collect();
                    for comp in extra.into_iter().rev() {
                        todo.push_front(comp);
                    }
                }
                Ok(m) => {
                    if !is_last && !m.is_dir() {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    if is_last {
                        if want_dir && !m.is_dir() {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        if !want_dir && m.is_dir() {
                            return Err(io::Error::from_raw_os_error(libc::EISDIR));
                        }
                    }
                    stack.push(part);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let rel_str = stack
                        .iter()
                        .chain(std::iter::once(&part))
                        .map(|s| s.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if !is_last || want_dir {
                        fs::create_dir(&cur)?;
                        fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
                        stubs.push((rel_str, true));
                    } else {
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o644)
                            .open(&cur)?;
                        stubs.push((rel_str, false));
                    }
                    stack.push(part);
                }
                Err(e) => return Err(e),
            }
        }

        if stack.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mount target {target:?} resolves to container root"),
            ));
        }
        let mut final_path = merged.to_path_buf();
        for s in &stack {
            final_path.push(s);
        }
        let final_meta = final_path.symlink_metadata()?;
        if want_dir && !final_meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        if !want_dir && final_meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        Ok(final_path)
    }

    pub(super) fn should_stage_upper_outside_userns(
        used_overlay: bool,
        in_userns: bool,
        init_root: bool,
    ) -> bool {
        used_overlay && !in_userns && init_root
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufWriter, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{
        DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    };
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::Duration;

    use super::portable::*;

    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};

    use crate::layertar::{self, Entry, Kind};
    use crate::ports::{
        Digest, Error, LayerId, LayerStore, MountKind, Network, Removals, RootView, Sharing,
        StepOutcome, StepRequest, Stream, Ulimit, WritableFolder,
    };
    use crate::rpc::b64;
    use crate::standalone::LocalStore;

    const RESULT_FD_ENV: &str = "KIRI_SANDBOX_RESULT_FD";
    const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    const DEFAULT_SHM_BYTES: u64 = 64 << 20;
    const PREBUILT_TAR: &str = ".prebuilt.tar";
    const PREBUILT_DIFF_ID: &str = ".prebuilt.diff_id";
    const STAGED_UPPER_META: &str = ".staged_upper.json";

    /// Staged overlayfs `upperdir` handed back by `kiri-forge __run-step` for O(1)
    /// `Ephemeral` / `Pipelined` / `Persistent` adoption inside `LocalStore`.
    #[derive(Debug, Clone)]
    pub struct StagedUpper {
        pub upper_dir: PathBuf,
        pub unpacked_root: PathBuf,
    }

    /// Standard Docker/BuildKit bounding capability keep-list; all other caps
    /// (including `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`,
    /// `CAP_SYS_TIME`, `CAP_SYS_BOOT`, `CAP_SYSLOG`, `CAP_MAC_ADMIN`,
    /// `CAP_MAC_OVERRIDE`, `CAP_LINUX_IMMUTABLE`, `CAP_SYS_PTRACE`, `CAP_BPF`)
    /// are dropped from `PR_CAPBSET` before `execve`.
    const KEEP_CAPS: [u32; 14] = [
        0,  // CAP_CHOWN
        1,  // CAP_DAC_OVERRIDE
        3,  // CAP_FOWNER
        4,  // CAP_FSETID
        5,  // CAP_KILL
        6,  // CAP_SETGID
        7,  // CAP_SETUID
        8,  // CAP_SETPCAP
        10, // CAP_NET_BIND_SERVICE
        13, // CAP_NET_RAW
        18, // CAP_SYS_CHROOT
        27, // CAP_MKNOD
        29, // CAP_AUDIT_WRITE
        31, // CAP_SETFCAP
    ];
    const LAST_CAP: u32 = 40;

    /// Signals left to their default disposition in container PID 1.
    const PID1_NOT_FORWARDED: [libc::c_int; 9] = [
        libc::SIGFPE,
        libc::SIGILL,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGABRT,
        libc::SIGTRAP,
        libc::SIGSYS,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ];

    #[derive(Debug, Clone)]
    struct LayerSpec {
        diff_id: String,
        tar_path: PathBuf,
        unpacked_dir: Option<PathBuf>,
        has_wh: bool,
    }

    #[derive(Debug)]
    enum SpecMount {
        Tmpfs {
            target: String,
            read_only: bool,
            size_bytes: Option<u64>,
        },
        Cache {
            target: String,
            read_only: bool,
            id: String,
            sharing: Sharing,
            uid: u32,
            gid: u32,
            mode: u32,
            seed: Option<(Vec<LayerSpec>, String)>,
            prune_first: bool,
        },
        Secret {
            target: String,
            read_only: bool,
            data: Vec<u8>,
            uid: u32,
            gid: u32,
            mode: u32,
        },
        Ssh {
            target: String,
            sock_path: PathBuf,
            uid: u32,
            gid: u32,
            mode: u32,
        },
        HostBind {
            target: String,
            read_only: bool,
            path: PathBuf,
            inherited_fd: Option<RawFd>,
        },
        LayerBind {
            target: String,
            read_only: bool,
            layers: Vec<LayerSpec>,
            selector: String,
        },
    }

    fn default_mounts_cache_dir(store_root: &Path) -> PathBuf {
        if store_root.file_name() == Some(OsStr::new("store"))
            && let Some(parent) = store_root.parent()
        {
            return parent.join("mounts-cache");
        }
        store_root.join("mounts-cache")
    }

    #[derive(Debug)]
    struct SandboxSpec {
        store_root: PathBuf,
        mounts_cache_dir: PathBuf,
        sandbox_dir: PathBuf,
        out_dir: PathBuf,
        parent_pid: u32,
        root_layers: Vec<LayerSpec>,
        argv: Vec<String>,
        env: Vec<String>,
        user: String,
        workdir: String,
        network: Network,
        hostname: String,
        shm_size: u64,
        ulimits: Vec<Ulimit>,
        insecure: bool,
        mounts: Vec<SpecMount>,
    }

    impl SandboxSpec {
        fn to_json(&self) -> Value {
            let layer_json = |l: &LayerSpec| {
                json!({
                    "diff_id": l.diff_id,
                    "tar_path": l.tar_path.to_string_lossy(),
                    "unpacked_dir": l.unpacked_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "has_wh": l.has_wh,
                })
            };
            let mounts: Vec<Value> = self
                .mounts
                .iter()
                .map(|m| match m {
                    SpecMount::Tmpfs {
                        target,
                        read_only,
                        size_bytes,
                    } => json!({
                        "kind": "tmpfs",
                        "target": target,
                        "read_only": read_only,
                        "size_bytes": size_bytes,
                    }),
                    SpecMount::Cache {
                        target,
                        read_only,
                        id,
                        sharing,
                        uid,
                        gid,
                        mode,
                        seed,
                        prune_first,
                    } => json!({
                        "kind": "cache",
                        "target": target,
                        "read_only": read_only,
                        "id": id,
                        "sharing": match sharing {
                            Sharing::Shared => "shared",
                            Sharing::Private => "private",
                            Sharing::Locked => "locked",
                        },
                        "uid": uid,
                        "gid": gid,
                        "mode": mode,
                        "seed": seed.as_ref().map(|(ls, sel)| json!({
                            "layers": ls.iter().map(layer_json).collect::<Vec<_>>(),
                            "selector": sel,
                        })),
                        "prune_first": prune_first,
                    }),
                    SpecMount::Secret {
                        target,
                        read_only,
                        data,
                        uid,
                        gid,
                        mode,
                    } => json!({
                        "kind": "secret",
                        "target": target,
                        "read_only": read_only,
                        "data_b64": b64::encode(data),
                        "uid": uid,
                        "gid": gid,
                        "mode": mode,
                    }),
                    SpecMount::Ssh {
                        target,
                        sock_path,
                        uid,
                        gid,
                        mode,
                    } => json!({
                        "kind": "ssh",
                        "target": target,
                        "sock_path": sock_path.to_string_lossy(),
                        "uid": uid,
                        "gid": gid,
                        "mode": mode,
                    }),
                    SpecMount::HostBind {
                        target,
                        read_only,
                        path,
                        inherited_fd,
                    } => json!({
                        "kind": "host_bind",
                        "target": target,
                        "read_only": read_only,
                        "path": path.to_string_lossy(),
                        "inherited_fd": inherited_fd,
                    }),
                    SpecMount::LayerBind {
                        target,
                        read_only,
                        layers,
                        selector,
                    } => json!({
                        "kind": "layer_bind",
                        "target": target,
                        "read_only": read_only,
                        "layers": layers.iter().map(layer_json).collect::<Vec<_>>(),
                        "selector": selector,
                    }),
                })
                .collect();

            json!({
                "store_root": self.store_root.to_string_lossy(),
                "mounts_cache_dir": self.mounts_cache_dir.to_string_lossy(),
                "sandbox_dir": self.sandbox_dir.to_string_lossy(),
                "out_dir": self.out_dir.to_string_lossy(),
                "parent_pid": self.parent_pid,
                "root_layers": self.root_layers.iter().map(layer_json).collect::<Vec<_>>(),
                "argv": self.argv,
                "env": self.env,
                "user": self.user,
                "workdir": self.workdir,
                "network": match self.network {
                    Network::Default => "default",
                    Network::None => "none",
                    Network::Host => "host",
                },
                "hostname": self.hostname,
                "shm_size": self.shm_size,
                "ulimits": self.ulimits.iter().map(|u| json!({
                    "name": u.name,
                    "soft": u.soft,
                    "hard": u.hard,
                })).collect::<Vec<_>>(),
                "insecure": self.insecure,
                "mounts": mounts,
            })
        }

        fn from_json(v: &Value) -> io::Result<Self> {
            let s = |x: &Value, k: &str| x[k].as_str().unwrap_or_default().to_owned();
            let parse_layers = |arr: &Value| -> Vec<LayerSpec> {
                arr.as_array()
                    .into_iter()
                    .flatten()
                    .map(|l| LayerSpec {
                        diff_id: s(l, "diff_id"),
                        tar_path: PathBuf::from(s(l, "tar_path")),
                        unpacked_dir: l["unpacked_dir"]
                            .as_str()
                            .filter(|x| !x.is_empty())
                            .map(PathBuf::from),
                        has_wh: l["has_wh"].as_bool().unwrap_or(false),
                    })
                    .collect()
            };
            let mut mounts = Vec::new();
            for m in v["mounts"].as_array().into_iter().flatten() {
                let target = s(m, "target");
                let read_only = m["read_only"].as_bool().unwrap_or(false);
                match m["kind"].as_str().unwrap_or_default() {
                    "tmpfs" => mounts.push(SpecMount::Tmpfs {
                        target,
                        read_only,
                        size_bytes: m["size_bytes"].as_u64(),
                    }),
                    "cache" => {
                        let seed = m
                            .get("seed")
                            .filter(|x| !x.is_null())
                            .map(|sd| (parse_layers(&sd["layers"]), s(sd, "selector")));
                        mounts.push(SpecMount::Cache {
                            target,
                            read_only,
                            id: s(m, "id"),
                            sharing: match m["sharing"].as_str() {
                                Some("private") => Sharing::Private,
                                Some("locked") => Sharing::Locked,
                                _ => Sharing::Shared,
                            },
                            uid: m["uid"].as_u64().unwrap_or(0) as u32,
                            gid: m["gid"].as_u64().unwrap_or(0) as u32,
                            mode: m["mode"].as_u64().unwrap_or(0o755) as u32,
                            seed,
                            prune_first: m["prune_first"].as_bool().unwrap_or(false),
                        });
                    }
                    "secret" => {
                        let data = b64::decode(m["data_b64"].as_str().unwrap_or_default())
                            .ok_or_else(|| {
                                io::Error::new(io::ErrorKind::InvalidData, "bad secret b64")
                            })?;
                        mounts.push(SpecMount::Secret {
                            target,
                            read_only,
                            data,
                            uid: m["uid"].as_u64().unwrap_or(0) as u32,
                            gid: m["gid"].as_u64().unwrap_or(0) as u32,
                            mode: m["mode"].as_u64().unwrap_or(0o400) as u32,
                        });
                    }
                    "ssh" => mounts.push(SpecMount::Ssh {
                        target,
                        sock_path: PathBuf::from(s(m, "sock_path")),
                        uid: m["uid"].as_u64().unwrap_or(0) as u32,
                        gid: m["gid"].as_u64().unwrap_or(0) as u32,
                        mode: m["mode"].as_u64().unwrap_or(0o600) as u32,
                    }),
                    "host_bind" => mounts.push(SpecMount::HostBind {
                        target,
                        read_only,
                        path: PathBuf::from(s(m, "path")),
                        inherited_fd: m["inherited_fd"].as_i64().map(|n| n as RawFd),
                    }),
                    "layer_bind" => mounts.push(SpecMount::LayerBind {
                        target,
                        read_only,
                        layers: parse_layers(&m["layers"]),
                        selector: s(m, "selector"),
                    }),
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown mount kind {other:?}"),
                        ));
                    }
                }
            }
            let store_root = PathBuf::from(s(v, "store_root"));
            let mounts_cache_dir = v["mounts_cache_dir"]
                .as_str()
                .filter(|x| !x.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| default_mounts_cache_dir(&store_root));
            Ok(SandboxSpec {
                store_root,
                mounts_cache_dir,
                sandbox_dir: PathBuf::from(s(v, "sandbox_dir")),
                out_dir: PathBuf::from(s(v, "out_dir")),
                parent_pid: v["parent_pid"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or_else(std::process::id),
                root_layers: parse_layers(&v["root_layers"]),
                argv: v["argv"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect(),
                env: v["env"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect(),
                user: s(v, "user"),
                workdir: s(v, "workdir"),
                network: match v["network"].as_str() {
                    Some("none") => Network::None,
                    Some("host") => Network::Host,
                    _ => Network::Default,
                },
                hostname: s(v, "hostname"),
                shm_size: v["shm_size"].as_u64().unwrap_or(DEFAULT_SHM_BYTES),
                ulimits: v["ulimits"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|u| Ulimit {
                        name: s(u, "name"),
                        soft: u["soft"].as_i64().unwrap_or(0),
                        hard: u["hard"].as_i64().unwrap_or(0),
                    })
                    .collect(),
                insecure: v["insecure"].as_bool().unwrap_or(false),
                mounts,
            })
        }
    }

    fn sandbox_binary() -> io::Result<PathBuf> {
        if let Some(p) = std::env::var_os("KIRI_FORGE_BIN") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Ok(pb);
            }
        }
        let exe = std::env::current_exe()?;
        if exe.file_name().and_then(|n| n.to_str()) == Some("kiri-forge") {
            return Ok(exe);
        }
        // When invoked inside `cargo test`, `current_exe()` is `target/.../deps/<test>`
        // while the `kiri-forge` binary sits one directory up at `target/.../kiri-forge`.
        if let Some(sibling) = exe
            .parent()
            .and_then(|d| d.parent())
            .map(|p| p.join("kiri-forge"))
            && sibling.is_file()
        {
            return Ok(sibling);
        }
        Ok(exe)
    }

    fn resolve_layers_in_store(
        store: &LocalStore,
        ids: &[LayerId],
    ) -> Result<Vec<LayerSpec>, Error> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some((unpacked_dir, has_wh)) = store.layer_unpacked_hint(id) {
                out.push(LayerSpec {
                    diff_id: id.0.clone(),
                    tar_path: PathBuf::new(),
                    unpacked_dir: Some(unpacked_dir),
                    has_wh,
                });
                continue;
            }
            let diff_id = store.diff_id(id)?;
            let tar_path = store
                .layer_file(id)
                .ok_or_else(|| Error::NotFound(format!("layer {}", id.0)))?;
            out.push(LayerSpec {
                diff_id: diff_id.to_string(),
                tar_path,
                unpacked_dir: None,
                has_wh: false,
            });
        }
        Ok(out)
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

    pub fn is_initial_userns_root() -> bool {
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return false;
        }
        let Ok(uid_map) = fs::read_to_string("/proc/self/uid_map") else {
            return false;
        };
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return false;
        };
        parse_initial_userns_root(0, &uid_map, &status)
    }

    fn collect_unique_missing_layers<'a>(
        unpacked_root: &Path,
        spec: &'a SandboxSpec,
    ) -> Vec<&'a LayerSpec> {
        let mut seen = BTreeSet::new();
        let mut missing = Vec::new();
        let mut push_if_missing = |layers: &'a [LayerSpec]| {
            for l in layers {
                if !seen.insert(l.diff_id.as_str()) {
                    continue;
                }
                if let Some(pre) = &l.unpacked_dir
                    && pre.is_dir()
                {
                    continue;
                }
                let hex = l.diff_id.strip_prefix("sha256:").unwrap_or(&l.diff_id);
                if unpacked_root.join(hex).is_dir()
                    && unpacked_root.join(format!("{hex}.done")).is_file()
                {
                    continue;
                }
                missing.push(l);
            }
        };
        push_if_missing(&spec.root_layers);
        for m in &spec.mounts {
            match m {
                SpecMount::LayerBind { layers, .. } => push_if_missing(layers),
                SpecMount::Cache {
                    seed: Some((layers, _)),
                    ..
                } => push_if_missing(layers),
                _ => {}
            }
        }
        missing
    }

    fn unpack_layers_parallel_threads(
        unpacked_root: &Path,
        spec: &SandboxSpec,
        effective_userns: bool,
    ) -> io::Result<()> {
        let missing = collect_unique_missing_layers(unpacked_root, spec);
        if missing.is_empty() {
            return Ok(());
        }
        if missing.len() == 1 {
            unpack_layer_cached(unpacked_root, missing[0], effective_userns)?;
            return Ok(());
        }
        let next = AtomicUsize::new(0);
        let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
        let workers = missing.len().min(4);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        if first_err.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                            return;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(layer) = missing.get(i) else {
                            return;
                        };
                        if let Err(e) = unpack_layer_cached(unpacked_root, layer, effective_userns)
                        {
                            first_err
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .get_or_insert(e);
                            return;
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(e);
        }
        Ok(())
    }

    fn unpack_layers_parallel_procs(
        unpacked_root: &Path,
        spec: &SandboxSpec,
        effective_userns: bool,
    ) -> io::Result<()> {
        let missing = collect_unique_missing_layers(unpacked_root, spec);
        if missing.is_empty() {
            return Ok(());
        }
        if missing.len() == 1 {
            unpack_layer_cached(unpacked_root, missing[0], effective_userns)?;
            return Ok(());
        }
        let n_workers = missing.len().min(4);
        let (err_r, err_w) = pipe_cloexec()?;
        let mut children = Vec::with_capacity(n_workers);
        for worker_idx in 0..n_workers {
            // SAFETY: single-threaded process before `pid1 = fork()`.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                let err = io::Error::last_os_error();
                for c in children {
                    // SAFETY: cleaning up already forked workers before returning error.
                    unsafe {
                        libc::kill(c, libc::SIGKILL);
                        let mut st = 0;
                        libc::waitpid(c, &mut st, 0);
                    }
                }
                return Err(err);
            }
            if pid == 0 {
                set_pdeathsig_kill();
                drop(err_r);
                for (i, layer) in missing.iter().enumerate() {
                    if i % n_workers != worker_idx {
                        continue;
                    }
                    if let Err(e) = unpack_layer_cached(unpacked_root, layer, effective_userns) {
                        let msg = format!("unpack layer {}: {e}\n", layer.diff_id);
                        let bytes = msg.as_bytes();
                        // SAFETY: writing error diagnostic to pipe before `_exit`.
                        unsafe {
                            libc::write(err_w.as_raw_fd(), bytes.as_ptr().cast(), bytes.len());
                            libc::_exit(1);
                        }
                    }
                }
                drop(err_w);
                // SAFETY: immediate worker exit after finishing assigned layers.
                unsafe { libc::_exit(0) };
            }
            children.push(pid);
        }
        drop(err_w);
        let mut err_buf = Vec::new();
        let _ = File::from(err_r).read_to_end(&mut err_buf);
        let mut failed_status = None;
        for c in children {
            let mut st = 0;
            loop {
                // SAFETY: waiting on worker child `c`.
                let r = unsafe { libc::waitpid(c, &mut st, 0) };
                if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (!libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0) && failed_status.is_none() {
                failed_status = Some(st);
            }
        }
        if !err_buf.is_empty() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&err_buf).trim().to_owned(),
            ));
        }
        if let Some(st) = failed_status {
            return Err(io::Error::other(format!(
                "parallel unpack worker failed (status {st})"
            )));
        }
        Ok(())
    }

    pub(super) struct SshProxyGuard {
        pub(super) wakeup_writes: Vec<OwnedFd>,
        pub(super) threads: Vec<std::thread::JoinHandle<()>>,
        pub(super) sockets: Vec<(PathBuf, PathBuf)>,
    }

    impl Drop for SshProxyGuard {
        fn drop(&mut self) {
            for w in self.wakeup_writes.drain(..) {
                // SAFETY: valid open pipe write end; writing/closing wakes `poll` cleanly.
                unsafe {
                    let b = [1u8];
                    let _ = libc::write(w.as_raw_fd(), b.as_ptr().cast(), 1);
                }
                drop(w);
            }
            for jh in self.threads.drain(..) {
                let _ = jh.join();
            }
            for (sock, dir) in self.sockets.drain(..) {
                let _ = fs::remove_file(&sock);
                let _ = fs::remove_dir(&dir);
            }
        }
    }

    fn create_private_ssh_dir(root: &Path, pid: u32, seq: u64, idx: usize) -> io::Result<PathBuf> {
        fs::create_dir_all(root)?;
        for _ in 0..8 {
            let dir = root.join(format!(
                "kf-ssh-{pid}-{seq}-{idx}-{}",
                crate::private::random_hex(4)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(dir),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique private ssh proxy directory",
        ))
    }

    /// Starts a local Unix domain socket listener that relays only safe
    /// read-only SSH agent operations (`REQUEST_IDENTITIES` = 11 and
    /// `SIGN_REQUEST` = 13) to `upstream_sock`, woken deterministically via a
    /// non-blocking self-pipe regardless of socket UID ownership.
    pub(super) fn spawn_filtered_ssh_listener(
        upstream_sock: PathBuf,
        listen_path: PathBuf,
    ) -> io::Result<(OwnedFd, std::thread::JoinHandle<()>)> {
        if let Some(parent) = listen_path.parent() {
            create_private_dir(parent)?;
        }
        let mut fds = [0 as RawFd; 2];
        // SAFETY: valid 2-element pipe buffer.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh owned descriptors returned by `pipe2`.
        let (shut_r, shut_w) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let _ = fs::remove_file(&listen_path);
        let listener = UnixListener::bind(&listen_path)?;
        fs::set_permissions(&listen_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let jh = std::thread::Builder::new()
            .name("kiri-forge-ssh-mnt".into())
            .spawn(move || {
                let listen_fd = listener.as_raw_fd();
                let shut_fd = shut_r.as_raw_fd();
                loop {
                    let mut pfds = [
                        libc::pollfd {
                            fd: listen_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: shut_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: valid 2-element `pollfd` slice; both descriptors remain valid.
                    let pr = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                    if pr < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if pfds[1].revents != 0 {
                        break;
                    }
                    if pfds[0].revents != 0 {
                        loop {
                            match listener.accept() {
                                Ok((mut client, _)) => {
                                    if client.set_nonblocking(false).is_ok() {
                                        let upstream = upstream_sock.clone();
                                        let _ = std::thread::spawn(move || {
                                            let Ok(mut agent) = UnixStream::connect(&upstream)
                                            else {
                                                return;
                                            };
                                            relay_ssh_agent(&mut client, &mut agent);
                                        });
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => return,
                            }
                        }
                    }
                }
            })?;
        Ok((shut_w, jh))
    }

    fn relay_ssh_agent(client: &mut UnixStream, agent: &mut UnixStream) {
        const FAILURE: u8 = 5;
        const REQUEST_IDENTITIES: u8 = 11;
        const SIGN_REQUEST: u8 = 13;
        const MAX_MSG: usize = 256 << 10;

        fn read_msg(s: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
            let mut len_b = [0u8; 4];
            let mut got = 0;
            while got < 4 {
                match s.read(&mut len_b[got..]) {
                    Ok(0) if got == 0 => return Ok(None),
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let len = u32::from_be_bytes(len_b) as usize;
            if len == 0 || len > MAX_MSG {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ssh msg"));
            }
            let mut body = vec![0u8; len];
            s.read_exact(&mut body)?;
            Ok(Some(body))
        }

        fn write_msg(s: &mut UnixStream, body: &[u8]) -> io::Result<()> {
            let mut frame = Vec::with_capacity(4 + body.len());
            frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
            frame.extend_from_slice(body);
            s.write_all(&frame)
        }

        while let Ok(Some(req)) = read_msg(client) {
            let reply = if matches!(req[0], REQUEST_IDENTITIES | SIGN_REQUEST) {
                if write_msg(agent, &req).is_err() {
                    break;
                }
                match read_msg(agent) {
                    Ok(Some(r)) => r,
                    _ => break,
                }
            } else {
                vec![FAILURE]
            };
            if write_msg(client, &reply).is_err() {
                break;
            }
        }
    }

    /// Execution context for running one step inside the Linux container sandbox.
    #[derive(Debug, Clone, Copy)]
    pub struct SandboxStepEnv<'a> {
        pub work: &'a Path,
        pub store: &'a LocalStore,
        pub seq: u64,
        pub shm_size: i64,
        pub ssh_sockets: &'a BTreeMap<String, PathBuf>,
        pub mounts_cache_dir: Option<&'a Path>,
    }

    /// Runs `step` inside a Linux namespace + `pivot_root` container sandbox.
    pub fn run_step(
        step_env: SandboxStepEnv<'_>,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        let SandboxStepEnv {
            work,
            store,
            seq: n,
            shm_size,
            ssh_sockets,
            mounts_cache_dir,
        } = step_env;
        if step.argv.is_empty() {
            return Err(Error::Refused("empty step argv".into()));
        }
        let root_layers = resolve_layers_in_store(store, &step.root_layers)?;

        let sandboxes_root = store.root_path().join("sandboxes");
        create_private_dir(&sandboxes_root)?;
        let pid = std::process::id();
        let lock_path = sandboxes_root.join(format!("step-{pid}-{n}.lock"));
        let step_lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?;
        flock_exclusive(&step_lock, true)?;
        let sandbox_dir = sandboxes_root.join(format!("step-{pid}-{n}"));
        force_remove_all(&sandbox_dir);
        create_private_dir(&sandbox_dir)?;

        struct SandboxDirGuard {
            dir: PathBuf,
            lock_file: Option<File>,
            lock_path: PathBuf,
        }
        impl Drop for SandboxDirGuard {
            fn drop(&mut self) {
                force_remove_all(&self.dir);
                drop(self.lock_file.take());
                let _ = fs::remove_file(&self.lock_path);
            }
        }
        let _sandbox_guard = SandboxDirGuard {
            dir: sandbox_dir.clone(),
            lock_file: Some(step_lock),
            lock_path,
        };

        create_private_dir(work)?;
        crate::standalone::sweep_stale_sandboxes(work, "sandbox-out-");
        let out_lock_path = work.join(format!("sandbox-out-{pid}-{n}.lock"));
        let out_lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&out_lock_path)?;
        flock_exclusive(&out_lock, true)?;
        let out_dir = work.join(format!("sandbox-out-{pid}-{n}"));
        force_remove_all(&out_dir);
        create_private_dir(&out_dir)?;

        struct SandboxOutGuard {
            dir: PathBuf,
            lock_file: Option<File>,
            lock_path: PathBuf,
            disarmed: bool,
        }
        impl SandboxOutGuard {
            fn disarm(&mut self) {
                self.disarmed = true;
                let _ = fs::remove_file(&self.lock_path);
                drop(self.lock_file.take());
            }
        }
        impl Drop for SandboxOutGuard {
            fn drop(&mut self) {
                if !self.disarmed {
                    cleanup_out_and_staged(&self.dir);
                    let _ = fs::remove_file(&self.lock_path);
                    drop(self.lock_file.take());
                }
            }
        }
        let mut out_guard = SandboxOutGuard {
            dir: out_dir.clone(),
            lock_file: Some(out_lock),
            lock_path: out_lock_path,
            disarmed: false,
        };

        let mut ssh_guard = SshProxyGuard {
            wakeup_writes: Vec::new(),
            threads: Vec::new(),
            sockets: Vec::new(),
        };
        // Short path under /tmp so sockaddr_un's 108-byte sun_path limit is never exceeded.
        let ssh_tmp_root = PathBuf::from("/tmp");

        let mut extra_fds: Vec<(RawFd, RawFd)> = Vec::new();
        let mut next_target_fd: RawFd = 4; // fd 3 is reserved for the result pipe.

        let mut spec_mounts = Vec::with_capacity(step.mounts.len());
        for (idx, m) in step.mounts.iter().enumerate() {
            match &m.kind {
                MountKind::Tmpfs => spec_mounts.push(SpecMount::Tmpfs {
                    target: m.target.clone(),
                    read_only: m.read_only,
                    size_bytes: None,
                }),
                MountKind::TmpfsSized { bytes } => spec_mounts.push(SpecMount::Tmpfs {
                    target: m.target.clone(),
                    read_only: m.read_only,
                    size_bytes: Some(*bytes),
                }),
                MountKind::Cache { id } => spec_mounts.push(SpecMount::Cache {
                    target: m.target.clone(),
                    read_only: m.read_only,
                    id: id.clone(),
                    sharing: Sharing::Shared,
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    seed: None,
                    prune_first: false,
                }),
                MountKind::CacheFolder { path, .. } if !path.is_empty() => {
                    return Err(Error::Unsupported("RUN --mount=type=cache,source= in this sandbox".into()));
                }
                MountKind::CacheFolder {
                    id,
                    sharing,
                    uid,
                    gid,
                    mode,
                    seed,
                    prune_first,
                    ..
                } => {
                    let resolved_seed = match seed {
                        Some((ls, sel)) => Some((resolve_layers_in_store(store, ls)?, sel.clone())),
                        None => None,
                    };
                    spec_mounts.push(SpecMount::Cache {
                        target: m.target.clone(),
                        read_only: m.read_only,
                        id: id.clone(),
                        sharing: *sharing,
                        uid: *uid,
                        gid: *gid,
                        mode: *mode,
                        seed: resolved_seed,
                        prune_first: *prune_first,
                    });
                }
                MountKind::Secret {
                    data,
                    uid,
                    gid,
                    mode,
                } => spec_mounts.push(SpecMount::Secret {
                    target: m.target.clone(),
                    read_only: m.read_only,
                    data: data.0.clone(),
                    uid: *uid,
                    gid: *gid,
                    mode: *mode,
                }),
                MountKind::SshAgent { id, uid, gid, mode } => {
                    let upstream = ssh_sockets.get(id).ok_or_else(|| {
                        Error::Refused(format!("SSH agent socket for id {id:?} not configured"))
                    })?;
                    let ssh_dir =
                        create_private_ssh_dir(&ssh_tmp_root, std::process::id(), n, idx)?;
                    let sock_path = ssh_dir.join("a.sock");
                    let (shut_w, jh) =
                        match spawn_filtered_ssh_listener(upstream.clone(), sock_path.clone()) {
                            Ok(pair) => pair,
                            Err(e) => {
                                let _ = fs::remove_dir(&ssh_dir);
                                return Err(e.into());
                            }
                        };
                    ssh_guard.wakeup_writes.push(shut_w);
                    ssh_guard.threads.push(jh);
                    ssh_guard.sockets.push((sock_path.clone(), ssh_dir));
                    spec_mounts.push(SpecMount::Ssh {
                        target: m.target.clone(),
                        sock_path,
                        uid: *uid,
                        gid: *gid,
                        mode: *mode,
                    });
                }
                MountKind::HostBind { path, handle } => {
                    let inherited_fd = if let Some(h) = handle {
                        let dst_fd = next_target_fd;
                        next_target_fd += 1;
                        extra_fds.push((h.0.as_raw_fd(), dst_fd));
                        Some(dst_fd)
                    } else {
                        None
                    };
                    spec_mounts.push(SpecMount::HostBind {
                        target: m.target.clone(),
                        read_only: m.read_only,
                        path: path.clone(),
                        inherited_fd,
                    });
                }
                MountKind::Bind { layers, path } => {
                    let resolved = resolve_layers_in_store(store, layers)?;
                    spec_mounts.push(SpecMount::LayerBind {
                        target: m.target.clone(),
                        read_only: m.read_only,
                        layers: resolved,
                        selector: path.clone(),
                    });
                }
            }
        }

        let resolved_mounts_cache = mounts_cache_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_mounts_cache_dir(store.root_path()));
        let spec = SandboxSpec {
            store_root: store.root_path().to_path_buf(),
            mounts_cache_dir: resolved_mounts_cache,
            sandbox_dir: sandbox_dir.clone(),
            out_dir: out_dir.clone(),
            parent_pid: std::process::id(),
            root_layers,
            argv: step.argv,
            env: step.env,
            user: step.user,
            workdir: step.workdir,
            network: step.network,
            hostname: if step.hostname.is_empty() {
                "buildkitsandbox".into()
            } else {
                step.hostname
            },
            shm_size: if shm_size > 0 {
                shm_size as u64
            } else {
                DEFAULT_SHM_BYTES
            },
            ulimits: step.ulimits,
            insecure: step.insecure,
            mounts: spec_mounts,
        };

        if is_initial_userns_root() {
            let unpacked_root = store.root_path().join("unpacked");
            create_private_dir(&unpacked_root)?;
            unpack_layers_parallel_threads(&unpacked_root, &spec, false)?;
        }

        let (res_r, res_w) = pipe_cloexec()?;
        let res_w_raw = res_w.as_raw_fd();
        let bin = sandbox_binary()?;
        let payload = spec.to_json().to_string();

        let mut cmd = Command::new(&bin);
        cmd.arg(super::SANDBOX_ARG)
            .env(RESULT_FD_ENV, "3")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: `pre_exec` runs in the forked child before `execve` using only
        // async-signal-safe descriptor duplication (`dup2` clears `FD_CLOEXEC`).
        unsafe {
            cmd.pre_exec(move || {
                let mut staged: Vec<(RawFd, RawFd)> = Vec::with_capacity(1 + extra_fds.len());
                // Duplicate sources above the target range first so no `dup2`
                // clobbers another source descriptor that happened to sit at 3..N.
                let min_safe = next_target_fd.max(32);
                let dup_safe = |src: RawFd, floor: RawFd| -> io::Result<RawFd> {
                    let d = libc::fcntl(src, libc::F_DUPFD_CLOEXEC, floor);
                    if d < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(d)
                    }
                };
                staged.push((dup_safe(res_w_raw, min_safe)?, 3));
                for &(src, dst) in &extra_fds {
                    staged.push((dup_safe(src, min_safe)?, dst));
                }
                for (tmp_src, dst) in staged {
                    if libc::dup2(tmp_src, dst) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    libc::close(tmp_src);
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        drop(res_w);

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }

        let pid = child.id();
        let cancel = step.cancel.clone();
        let done_pair: Arc<(Mutex<bool>, Condvar)> = Arc::new((Mutex::new(false), Condvar::new()));
        let done_k = Arc::clone(&done_pair);
        let killer = std::thread::Builder::new()
            .name("kiri-sandbox-cancel".into())
            .spawn(move || {
                let mut guard = done_k.0.lock().unwrap_or_else(|e| e.into_inner());
                while !*guard {
                    if cancel.is_cancelled() {
                        // SAFETY: `pid` is our unreaped child until `done_pair` is set before `wait()`.
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                        return;
                    }
                    guard = done_k
                        .1
                        .wait_timeout(guard, Duration::from_millis(20))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            })?;

        let (tx, rx) = mpsc::channel();
        if let Some(mut stdout) = child.stdout.take() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(k) = stdout.read(&mut buf) {
                    if k == 0 || tx.send((Stream::Stdout, buf[..k].to_vec())).is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(mut stderr) = child.stderr.take() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(k) = stderr.read(&mut buf) {
                    if k == 0 || tx.send((Stream::Stderr, buf[..k].to_vec())).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (stream, bytes) in rx {
            output(stream, &bytes);
        }

        let mut res_bytes = Vec::new();
        let _ = File::from(res_r).read_to_end(&mut res_bytes);

        {
            let mut finished = done_pair.0.lock().unwrap_or_else(|e| e.into_inner());
            *finished = true;
            done_pair.1.notify_all();
        }
        let _ = killer.join();

        let status = child.wait()?;
        drop(ssh_guard);

        if step.cancel.is_cancelled() {
            return Ok(StepOutcome {
                exit_code: 137,
                changes: None,
                failure: None,
            });
        }

        if res_bytes.is_empty() {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match status.signal() {
                Some(sig) => format!("sandbox supervisor terminated by signal {sig}"),
                None => format!("sandbox supervisor exited without status ({status})"),
            };
            return Err(Error::Refused(detail));
        }

        let reply: Value = serde_json::from_slice(&res_bytes)
            .map_err(|e| Error::Io(io::Error::other(format!("invalid sandbox result: {e}"))))?;

        if !reply["ok"].as_bool().unwrap_or(false) {
            let msg = reply["error"]
                .as_str()
                .unwrap_or("Linux sandbox failed")
                .to_owned();
            if reply["refused"].as_bool().unwrap_or(true) {
                return Err(Error::Refused(msg));
            }
            return Err(Error::Io(io::Error::other(msg)));
        }

        let exit_code = reply["exit_code"].as_i64().unwrap_or(1) as i32;
        let failure = reply["failure"].as_str().map(str::to_owned);
        if exit_code != 0 || failure.is_some() {
            return Ok(StepOutcome {
                exit_code: if exit_code == 0 { 1 } else { exit_code },
                changes: None,
                failure,
            });
        }

        out_guard.disarm();
        Ok(StepOutcome {
            exit_code: 0,
            changes: Some(WritableFolder {
                path: out_dir,
                removals: Removals::Overlay,
            }),
            failure: None,
        })
    }

    // ---- Child Entry Point (`kiri-forge __run-step`) ----

    pub fn serve() -> ! {
        set_pdeathsig_kill();
        let res_fd: RawFd = std::env::var(RESULT_FD_ENV)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3);
        let _ = set_cloexec(res_fd);

        let code = match serve_inner(res_fd) {
            Ok(()) => 0,
            Err((refused, msg)) => {
                send_result_json(
                    res_fd,
                    &json!({
                        "ok": false,
                        "refused": refused,
                        "error": msg,
                    }),
                );
                1
            }
        };
        // SAFETY: immediate process exit after flushing result pipe.
        unsafe { libc::_exit(code) }
    }

    fn send_result_json(fd: RawFd, val: &Value) {
        let bytes = val.to_string().into_bytes();
        let mut off = 0;
        while off < bytes.len() {
            // SAFETY: writing `bytes[off..]` to result pipe `fd`.
            let n = unsafe { libc::write(fd, bytes[off..].as_ptr().cast(), bytes.len() - off) };
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
    }

    pub(super) fn container_setup_unshare_flags(userns: bool, net_none: bool) -> libc::c_int {
        let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        if userns {
            flags |= libc::CLONE_NEWUSER;
        }
        if net_none {
            flags |= libc::CLONE_NEWNET;
        }
        flags
    }

    fn serve_inner(res_fd: RawFd) -> Result<(), (bool, String)> {
        let mut raw_spec = Vec::new();
        io::stdin()
            .read_to_end(&mut raw_spec)
            .map_err(|e| (false, format!("read sandbox spec: {e}")))?;
        let spec_val: Value = serde_json::from_slice(&raw_spec)
            .map_err(|e| (false, format!("parse sandbox spec: {e}")))?;
        let spec = SandboxSpec::from_json(&spec_val)
            .map_err(|e| (false, format!("invalid sandbox spec: {e}")))?;

        for m in &spec.mounts {
            if let SpecMount::HostBind {
                inherited_fd: Some(fd),
                ..
            } = m
            {
                let _ = set_cloexec(*fd);
            }
        }

        // Replace fd 0 (which held the spec pipe) with /dev/null immediately.
        if let Ok(null) = File::open("/dev/null") {
            // SAFETY: valid descriptors.
            unsafe { libc::dup2(null.as_raw_fd(), 0) };
        }

        // SAFETY: `geteuid` and `getegid` cannot fail.
        let (host_uid, host_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let net_flag = if spec.network == Network::None {
            libc::CLONE_NEWNET
        } else {
            0
        };

        if host_uid == 0 {
            let init_root = is_initial_userns_root();
            // Do NOT pass `CLONE_NEWPID` yet: `unpack_layers_parallel_procs` forks short-lived
            // workers before `pid1`, and exiting worker 0 would zap the new PID namespace (`ENOMEM`).
            // `CLONE_NEWPID` is unshared inside `run_in_unshared_namespace` right before `pid1`.
            let flags = container_setup_unshare_flags(false, spec.network == Network::None);
            // SAFETY: single-threaded process before any thread creation.
            if unsafe { libc::unshare(flags) } != 0 {
                let err = io::Error::last_os_error();
                return Err((
                    true,
                    format!(
                        "Linux namespace unshare failed (refusing unsandboxed execution): {err}"
                    ),
                ));
            }
            set_pdeathsig_kill();
            let reply = run_in_unshared_namespace(&spec, false, init_root, init_root)?;
            send_result_json(res_fd, &reply);
            Ok(())
        } else {
            run_rootless(&spec, host_uid, host_gid, net_flag, res_fd)
        }
    }

    fn run_rootless(
        spec: &SandboxSpec,
        host_uid: libc::uid_t,
        host_gid: libc::gid_t,
        net_flag: libc::c_int,
        res_fd: RawFd,
    ) -> Result<(), (bool, String)> {
        let (c2p_r, c2p_w) = pipe_cloexec().map_err(|e| (false, e.to_string()))?;
        let (p2c_r, p2c_w) = pipe_cloexec().map_err(|e| (false, e.to_string()))?;

        // SAFETY: single-threaded process fork.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err((
                false,
                format!("fork rootless helper: {}", io::Error::last_os_error()),
            ));
        }
        if pid == 0 {
            set_pdeathsig_kill();
            drop(c2p_r);
            drop(p2c_w);

            // Defer `CLONE_NEWPID` until immediately before `pid1 = fork()` in
            // `run_in_unshared_namespace` so parallel unpack workers cannot zap the PID namespace.
            let flags = container_setup_unshare_flags(true, net_flag != 0);
            // SAFETY: single-threaded child unsharing user + container namespaces.
            if unsafe { libc::unshare(flags) } != 0 {
                let err = io::Error::last_os_error();
                send_result_json(
                    res_fd,
                    &json!({
                        "ok": false,
                        "refused": true,
                        "error": format!(
                            "rootless Linux user namespace unshare failed (refusing unsandboxed execution): {err}"
                        ),
                    }),
                );
                // SAFETY: immediate child exit.
                unsafe { libc::_exit(1) };
            }
            // `CLONE_NEWUSER` calls `commit_creds` in the kernel, which clears `pdeath_signal`:
            // re-arm `PR_SET_PDEATHSIG(SIGKILL)` now that the user namespace is entered.
            set_pdeathsig_kill();

            let _ = write_byte(c2p_w.as_raw_fd(), b'u');
            drop(c2p_w);

            let mode_byte = read_byte(p2c_r.as_raw_fd()).unwrap_or(b'e');
            drop(p2c_r);
            if mode_byte == b'e' {
                // Fallback: try writing single-uid map from inside the child if parent failed.
                if write_self_single_id_map(host_uid, host_gid).is_err() {
                    send_result_json(
                        res_fd,
                        &json!({
                            "ok": false,
                            "refused": true,
                            "error": "rootless uid_map/gid_map setup failed (refusing unsandboxed execution)",
                        }),
                    );
                    // SAFETY: immediate child exit.
                    unsafe { libc::_exit(1) };
                }
            }
            let full_subuids = mode_byte == b'f';
            match run_in_unshared_namespace(spec, true, full_subuids, false) {
                Ok(reply) => {
                    send_result_json(res_fd, &reply);
                    // SAFETY: immediate child exit.
                    unsafe { libc::_exit(0) };
                }
                Err((refused, msg)) => {
                    send_result_json(
                        res_fd,
                        &json!({
                            "ok": false,
                            "refused": refused,
                            "error": msg,
                        }),
                    );
                    // SAFETY: immediate child exit.
                    unsafe { libc::_exit(1) };
                }
            }
        }

        drop(c2p_w);
        drop(p2c_r);

        if read_byte(c2p_r.as_raw_fd()) == Some(b'u') {
            match setup_parent_id_maps(pid, host_uid, host_gid) {
                Ok(true) => {
                    let _ = write_byte(p2c_w.as_raw_fd(), b'f');
                }
                Ok(false) => {
                    let _ = write_byte(p2c_w.as_raw_fd(), b's');
                }
                Err(_) => {
                    let _ = write_byte(p2c_w.as_raw_fd(), b'e');
                }
            }
        }
        drop(c2p_r);
        drop(p2c_w);

        let mut status = 0;
        loop {
            // SAFETY: waiting on child `pid`.
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        Ok(())
    }

    /// Configures `uid_map` and `gid_map` from the parent process:
    /// - Uses `newuidmap` / `newgidmap` with `0..65536` when `/etc/subuid` +
    ///   `/etc/subgid` have >= 65536 subordinate IDs for the current user,
    ///   returning `Ok(true)`.
    /// - Otherwise writes `setgroups = "deny"` and single-ID `0 <host_id> 1`
    ///   maps directly from the parent (which succeeds even under Ubuntu 24.04's
    ///   `unprivileged_userns` profile where child self-writes fail), returning `Ok(false)`.
    fn setup_parent_id_maps(
        child_pid: libc::pid_t,
        host_uid: libc::uid_t,
        host_gid: libc::gid_t,
    ) -> io::Result<bool> {
        if let (Some((sub_u, cnt_u)), Some((sub_g, cnt_g)), Some(uid_bin), Some(gid_bin)) = (
            find_subid_range("/etc/subuid", host_uid),
            find_subid_range("/etc/subgid", host_uid),
            find_helper_bin("newuidmap"),
            find_helper_bin("newgidmap"),
        ) && cnt_u >= 65536
            && cnt_g >= 65536
        {
            let map_u = Command::new(uid_bin)
                .args([
                    child_pid.to_string(),
                    "0".into(),
                    host_uid.to_string(),
                    "1".into(),
                    "1".into(),
                    sub_u.to_string(),
                    "65535".into(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if map_u.is_ok_and(|s| s.success()) {
                let map_g = Command::new(gid_bin)
                    .args([
                        child_pid.to_string(),
                        "0".into(),
                        host_gid.to_string(),
                        "1".into(),
                        "1".into(),
                        sub_g.to_string(),
                        "65535".into(),
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if map_g.is_ok_and(|s| s.success()) {
                    return Ok(true);
                }
            }
        }

        let _ = fs::write(format!("/proc/{child_pid}/setgroups"), b"deny");
        fs::write(
            format!("/proc/{child_pid}/uid_map"),
            format!("0 {host_uid} 1\n"),
        )?;
        fs::write(
            format!("/proc/{child_pid}/gid_map"),
            format!("0 {host_gid} 1\n"),
        )?;
        Ok(false)
    }

    fn write_self_single_id_map(host_uid: libc::uid_t, host_gid: libc::gid_t) -> io::Result<()> {
        let _ = fs::write("/proc/self/setgroups", b"deny");
        fs::write("/proc/self/uid_map", format!("0 {host_uid} 1\n"))?;
        fs::write("/proc/self/gid_map", format!("0 {host_gid} 1\n"))
    }

    fn find_helper_bin(name: &str) -> Option<PathBuf> {
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let p = Path::new(dir).join(name);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    fn find_subid_range(file: &str, uid: libc::uid_t) -> Option<(u64, u64)> {
        let uname = lookup_host_username(uid);
        let uid_str = uid.to_string();
        let content = fs::read_to_string(file).ok()?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(':');
            let (Some(who), Some(start_s), Some(count_s)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if who == uid_str || uname.as_deref() == Some(who) {
                let start = start_s.parse::<u64>().ok()?;
                let count = count_s.parse::<u64>().ok()?;
                if count >= 65536 {
                    return Some((start, count));
                }
            }
        }
        None
    }

    fn lookup_host_username(uid: libc::uid_t) -> Option<String> {
        let passwd = fs::read_to_string("/etc/passwd").ok()?;
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid) {
                return Some(f[0].to_owned());
            }
        }
        None
    }

    fn unpacked_cache_root(
        store_root: &Path,
        in_userns: bool,
        full_subuids: bool,
        init_root: bool,
    ) -> PathBuf {
        if !in_userns && init_root {
            store_root.join("unpacked")
        } else if !in_userns {
            store_root.join("unpacked-userns")
        } else {
            // Separate cache per rootless user & mapping mode so root and rootless
            // invocations sharing a state dir never conflict on permissions or subuids.
            let tag = if full_subuids { "subuid" } else { "single" };
            let uid_note = fs::read_to_string("/proc/self/uid_map")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1).map(str::to_owned))
                .unwrap_or_else(|| "user".into());
            store_root.join(format!("unpacked-u{uid_note}-{tag}"))
        }
    }

    /// Runs after `unshare` (and `uid_map`/`gid_map` setup when rootless):
    /// forks PID 1 into the new PID namespace, runs the isolated container,
    /// and materializes the resulting OCI layer tar while still inside the
    /// user namespace (so container UIDs/GIDs are unshifted `0:0`, `100:101`
    /// and subuid cleanup never hits `EACCES` on the host).
    fn run_in_unshared_namespace(
        spec: &SandboxSpec,
        in_userns: bool,
        full_subuids: bool,
        init_root: bool,
    ) -> Result<Value, (bool, String)> {
        let effective_userns = in_userns || !init_root;
        // Ensure private mount propagation BEFORE unpacking or mounting anything.
        if let Err(e) = remount_private_root() {
            return Err((true, format_mount_refusal(&e, in_userns)));
        }

        let unpacked_root =
            unpacked_cache_root(&spec.store_root, in_userns, full_subuids, init_root);
        create_private_dir(&unpacked_root).map_err(|e| {
            (
                false,
                format!("create unpacked cache {}: {e}", unpacked_root.display()),
            )
        })?;

        unpack_layers_parallel_procs(&unpacked_root, spec, effective_userns)
            .map_err(|e| (false, format!("unpack layers: {e}")))?;

        // Collect all unpacked base layers (now present in `<unpacked_root>/<hex>`).
        let mut root_unpacked = Vec::with_capacity(spec.root_layers.len());
        let mut any_wh_marker = false;
        for l in &spec.root_layers {
            let (dir, has_wh) = unpack_layer_cached(&unpacked_root, l, effective_userns)
                .map_err(|e| (false, format!("unpack layer {}: {e}", l.diff_id)))?;
            if has_wh {
                any_wh_marker = true;
            }
            root_unpacked.push((l.diff_id.clone(), dir));
        }

        let upper_dir = spec.sandbox_dir.join("upper");
        let work_dir = spec.sandbox_dir.join("work");
        let merged_dir = spec.sandbox_dir.join("merged");
        for d in [&upper_dir, &work_dir, &merged_dir] {
            fs::create_dir_all(d).map_err(|e| (false, format!("prepare sandbox dir: {e}")))?;
        }
        let _ = fs::set_permissions(&upper_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&merged_dir, fs::Permissions::from_mode(0o755));

        // Acquire any `Sharing::Locked` or `Sharing::Private` cache locks across the step run.
        let mut held_locks: Vec<File> = Vec::new();
        let prepared_mounts =
            prepare_step_mounts(spec, &unpacked_root, effective_userns, &mut held_locks)
                .map_err(|e| (false, format!("prepare step mounts: {e}")))?;

        let (pid1_r, pid1_w) = pipe_cloexec().map_err(|e| (false, e.to_string()))?;

        // Enter a fresh PID namespace AFTER parallel unpack workers have finished so
        // `pid1` below is guaranteed to become PID 1 of the new PID namespace.
        // SAFETY: single-threaded supervisor about to fork container PID 1.
        if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
            let err = io::Error::last_os_error();
            force_remove_all(&spec.sandbox_dir);
            return Err((
                true,
                format!("unshare CLONE_NEWPID failed (refusing unsandboxed execution): {err}"),
            ));
        }

        // Fork PID 1 into the new `CLONE_NEWPID` namespace!
        // SAFETY: single-threaded fork into new PID namespace.
        let pid1 = unsafe { libc::fork() };
        if pid1 < 0 {
            return Err((
                true,
                format!(
                    "fork container PID 1 failed: {}",
                    io::Error::last_os_error()
                ),
            ));
        }
        if pid1 == 0 {
            set_pdeathsig_kill();
            drop(pid1_r);
            let outcome = pid1_main(
                spec,
                &root_unpacked,
                any_wh_marker,
                &upper_dir,
                &work_dir,
                &merged_dir,
                &prepared_mounts,
                effective_userns,
            );
            let msg = match outcome {
                Ok(done) => json!({
                    "ok": true,
                    "exit_code": done.exit_code,
                    "used_overlay": done.used_overlay,
                    "used_userxattr": done.xattr_ns == OverlayXattrNs::User,
                    "stubs": done.stubs,
                    "before": done.before_snapshot,
                    "failure": done.failure,
                }),
                Err((refused, why)) => json!({
                    "ok": false,
                    "refused": refused,
                    "error": why,
                }),
            };
            send_result_json(pid1_w.as_raw_fd(), &msg);
            drop(pid1_w);
            // SAFETY: PID 1 exits, causing the kernel to tear down all mounts and
            // processes inside the container's PID and mount namespaces.
            unsafe { libc::_exit(0) };
        }

        drop(pid1_w);
        let mut pid1_bytes = Vec::new();
        let _ = File::from(pid1_r).read_to_end(&mut pid1_bytes);

        let mut status = 0;
        loop {
            // SAFETY: waiting on child `pid1`.
            let r = unsafe { libc::waitpid(pid1, &mut status, 0) };
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        drop(held_locks);

        if pid1_bytes.is_empty() {
            force_remove_all(&spec.sandbox_dir);
            return Err((false, "container PID 1 exited unexpectedly".into()));
        }
        let pid1_val: Value = serde_json::from_slice(&pid1_bytes)
            .map_err(|e| (false, format!("parse PID 1 outcome: {e}")))?;

        if !pid1_val["ok"].as_bool().unwrap_or(false) {
            let refused = pid1_val["refused"].as_bool().unwrap_or(true);
            let err = pid1_val["error"]
                .as_str()
                .unwrap_or("container start failed")
                .to_owned();
            force_remove_all(&spec.sandbox_dir);
            return Err((refused, err));
        }

        let exit_code = pid1_val["exit_code"].as_i64().unwrap_or(1) as i32;
        let failure = pid1_val["failure"].as_str().map(str::to_owned);
        if exit_code != 0 || failure.is_some() {
            // Clean up while still inside the userns (with CAP_DAC_OVERRIDE over subuids).
            force_remove_all(&spec.sandbox_dir);
            return Ok(json!({
                "ok": true,
                "exit_code": exit_code,
                "failure": failure,
            }));
        }

        let used_overlay = pid1_val["used_overlay"].as_bool().unwrap_or(true);
        let used_userxattr = pid1_val["used_userxattr"]
            .as_bool()
            .unwrap_or(effective_userns);
        let xattr_ns = if used_userxattr {
            OverlayXattrNs::User
        } else {
            OverlayXattrNs::Trusted
        };
        let stubs: Vec<(String, bool)> = pid1_val["stubs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| Some((x[0].as_str()?.to_owned(), x[1].as_bool().unwrap_or(false))))
            .collect();

        // Fast path strictly for initial-userns real root overlay runs: hand back
        // `upper_dir` via O(1) `rename` so `LocalStore` (which has host
        // `CAP_DAC_OVERRIDE`) can skip tar+hash on `Ephemeral` stages or run them
        // concurrently on `Pipelined` stages! Inside any userns (`in_userns` or outer
        // userns `!init_root`), `.prebuilt.tar` is built here while `CAP_DAC_OVERRIDE`
        // inside the userns is active so mode-0000 files never hit `EACCES`.
        if !used_userxattr && should_stage_upper_outside_userns(used_overlay, in_userns, init_root) {
            cleanup_mount_stubs(&upper_dir, &stubs);
            let _ = fs::set_permissions(&upper_dir, fs::Permissions::from_mode(0o755));
            strip_non_opaque_overlay_xattrs(&upper_dir, xattr_ns);
            let store_tmp = spec.store_root.join("tmp");
            if create_private_dir(&store_tmp).is_ok() {
                let staged_dir = store_tmp.join(format!(
                    "step-upper-{}-{}-{}",
                    spec.parent_pid,
                    std::process::id(),
                    crate::private::random_hex(4)
                ));
                force_remove_all(&staged_dir);
                if fs::rename(&upper_dir, &staged_dir).is_ok() {
                    let meta = json!({
                        "upper": staged_dir.to_string_lossy(),
                        "unpacked_root": unpacked_root.to_string_lossy(),
                    });
                    fs::write(
                        spec.out_dir.join(STAGED_UPPER_META),
                        meta.to_string().as_bytes(),
                    )
                    .map_err(|e| (false, format!("write staged upper meta: {e}")))?;
                    force_remove_all(&spec.sandbox_dir);
                    return Ok(json!({
                        "ok": true,
                        "exit_code": 0,
                        "failure": Value::Null,
                    }));
                }
            }
        }

        let tar_out_path = spec.out_dir.join(PREBUILT_TAR);
        let diff_out_path = spec.out_dir.join(PREBUILT_DIFF_ID);

        let diff_id = if used_overlay {
            cleanup_mount_stubs(&upper_dir, &stubs);
            let d = build_tar_from_overlay_upper(&upper_dir, &tar_out_path, xattr_ns)
                .map_err(|e| (false, format!("archive overlay upper: {e}")))?;
            // Adopt `<upper>` directly into `<unpacked_root>/<hex>` in O(1) rename so
            // subsequent `RUN` steps mount this layer without re-unpacking!
            let _ = adopt_upper_dir(&unpacked_root, &d, &upper_dir, xattr_ns);
            d
        } else {
            cleanup_mount_stubs(&merged_dir, &stubs);
            let before = deserialize_snapshot(&pid1_val["before"]);
            let d = build_tar_from_tree_diff(&merged_dir, &upper_dir, &before, &tar_out_path)
                .map_err(|e| (false, format!("archive diff upper: {e}")))?;
            let _ = adopt_upper_dir(&unpacked_root, &d, &upper_dir, xattr_ns);
            d
        };

        fs::write(&diff_out_path, diff_id.as_str())
            .map_err(|e| (false, format!("write prebuilt diff_id: {e}")))?;

        // Clean up sandbox work/merged dirs while still inside userns.
        force_remove_all(&spec.sandbox_dir);

        Ok(json!({
            "ok": true,
            "exit_code": 0,
            "failure": Value::Null,
        }))
    }

    fn format_mount_refusal(err: &io::Error, in_userns: bool) -> String {
        if in_userns
            && matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
            && fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                .is_ok_and(|v| v.trim() == "1")
        {
            return format!(
                "rootless Linux container sandbox blocked by Ubuntu AppArmor \
                 (kernel.apparmor_restrict_unprivileged_userns=1: {err}); \
                 install an AppArmor profile granting 'userns,' for kiri-forge, \
                 or run with root / a Kiri or Docker engine (refusing unsandboxed host execution)"
            );
        }
        format!("Linux mount namespace setup failed (refusing unsandboxed host execution): {err}")
    }

    // ---- Container PID 1 Setup, `pivot_root`, Hardening & Supervision ----

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum OverlayXattrNs {
        Trusted,
        User,
        Any,
    }

    impl OverlayXattrNs {
        pub(super) fn is_opaque(self, name: &str) -> bool {
            match self {
                OverlayXattrNs::Trusted => name == "trusted.overlay.opaque",
                OverlayXattrNs::User => name == "user.overlay.opaque",
                OverlayXattrNs::Any => {
                    name == "trusted.overlay.opaque" || name == "user.overlay.opaque"
                }
            }
        }

        fn is_redirect(self, name: &str) -> bool {
            match self {
                OverlayXattrNs::Trusted => name == "trusted.overlay.redirect",
                OverlayXattrNs::User => name == "user.overlay.redirect",
                OverlayXattrNs::Any => {
                    name == "trusted.overlay.redirect" || name == "user.overlay.redirect"
                }
            }
        }

        fn keep_on_adopt(self, name: &[u8]) -> bool {
            match self {
                OverlayXattrNs::Trusted => {
                    matches!(name, b"trusted.overlay.opaque" | b"trusted.overlay.whiteout")
                }
                OverlayXattrNs::User => {
                    matches!(name, b"user.overlay.opaque" | b"user.overlay.whiteout")
                }
                OverlayXattrNs::Any => matches!(
                    name,
                    b"trusted.overlay.opaque"
                        | b"user.overlay.opaque"
                        | b"trusted.overlay.whiteout"
                        | b"user.overlay.whiteout"
                ),
            }
        }
    }

    struct Pid1Outcome {
        exit_code: i32,
        used_overlay: bool,
        xattr_ns: OverlayXattrNs,
        stubs: Vec<(String, bool)>,
        before_snapshot: Value,
        failure: Option<String>,
    }

    #[derive(Debug)]
    enum PreparedMount {
        Tmpfs {
            target: String,
            read_only: bool,
            opts: CString,
        },
        Bind {
            target: String,
            src: PathBuf,
            is_dir: bool,
            read_only: bool,
            nosuid_noexec: bool,
        },
        Secret {
            target: String,
            read_only: bool,
            data: Vec<u8>,
            uid: u32,
            gid: u32,
            mode: u32,
        },
    }

    fn mount_depth(target: &str) -> usize {
        target
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .count()
    }

    fn prepare_step_mounts(
        spec: &SandboxSpec,
        unpacked_root: &Path,
        in_userns: bool,
        held_locks: &mut Vec<File>,
    ) -> io::Result<Vec<PreparedMount>> {
        let mut indexed: Vec<(usize, PreparedMount)> = Vec::with_capacity(spec.mounts.len());
        let cache_root = &spec.mounts_cache_dir;
        create_private_dir(cache_root)?;
        let cache_locks = cache_root.join(".locks");
        create_private_dir(&cache_locks)?;

        for (idx, m) in spec.mounts.iter().enumerate() {
            let pm = match m {
                SpecMount::Tmpfs {
                    target,
                    read_only,
                    size_bytes,
                } => {
                    let opts = match size_bytes {
                        Some(sz) => CString::new(format!("mode=1777,size={sz}"))?,
                        None => CString::new("mode=1777")?,
                    };
                    PreparedMount::Tmpfs {
                        target: target.clone(),
                        read_only: *read_only,
                        opts,
                    }
                }
                SpecMount::Cache {
                    target,
                    read_only,
                    id,
                    sharing,
                    uid,
                    gid,
                    mode,
                    seed,
                    prune_first,
                } => {
                    let id_hash = Digest::of(id.as_bytes());
                    let hex = id_hash.hex();
                    let lock_path = cache_locks.join(format!("{hex}.lock"));
                    let mut is_private_fallback = false;
                    let cache_dir = match sharing {
                        Sharing::Locked => {
                            let f = File::create(&lock_path)?;
                            flock_exclusive(&f, true)?;
                            held_locks.push(f);
                            cache_root.join(hex)
                        }
                        Sharing::Private => {
                            let f = File::create(&lock_path)?;
                            if flock_exclusive(&f, false).is_ok() {
                                held_locks.push(f);
                                cache_root.join(hex)
                            } else {
                                is_private_fallback = true;
                                spec.sandbox_dir.join(format!("private-cache-{idx}"))
                            }
                        }
                        Sharing::Shared => cache_root.join(hex),
                    };

                    let init_lock_file = File::create(cache_locks.join(format!("{hex}.init")))?;
                    flock_exclusive(&init_lock_file, true)?;
                    let seeded_mark = if is_private_fallback {
                        cache_dir.with_extension("seeded")
                    } else {
                        cache_locks.join(format!("{hex}.seeded"))
                    };
                    if *prune_first && cache_dir.exists() {
                        force_remove_all(&cache_dir);
                        let _ = fs::remove_file(&seeded_mark);
                    }
                    let is_new = !cache_dir.exists();
                    if is_new {
                        fs::create_dir_all(&cache_dir)?;
                        lchown_best_effort(&cache_dir, *uid, *gid);
                        let _ = fs::set_permissions(
                            &cache_dir,
                            fs::Permissions::from_mode(*mode & 0o7777),
                        );
                    }
                    if (is_new || !seeded_mark.exists())
                        && let Some((seed_layers, selector)) = seed
                    {
                        let stage_dir = spec.sandbox_dir.join(format!("cache-seed-{idx}"));
                        materialize_layers_tree(unpacked_root, seed_layers, &stage_dir, in_userns)?;
                        let sel_path = resolve_confined_existing(&stage_dir, selector)?;
                        if let Some(src_seed) = sel_path
                            && src_seed.is_dir()
                        {
                            copy_dir_contents(&src_seed, &cache_dir)?;
                        }
                        let _ = fs::write(&seeded_mark, b"1");
                    }
                    drop(init_lock_file);

                    PreparedMount::Bind {
                        target: target.clone(),
                        src: cache_dir,
                        is_dir: true,
                        read_only: *read_only,
                        nosuid_noexec: false,
                    }
                }
                SpecMount::Secret {
                    target,
                    read_only,
                    data,
                    uid,
                    gid,
                    mode,
                } => PreparedMount::Secret {
                    target: target.clone(),
                    read_only: *read_only,
                    data: data.clone(),
                    uid: *uid,
                    gid: *gid,
                    mode: *mode,
                },
                SpecMount::Ssh {
                    target,
                    sock_path,
                    uid,
                    gid,
                    mode,
                } => {
                    lchown_best_effort(sock_path, *uid, *gid);
                    let _ =
                        fs::set_permissions(sock_path, fs::Permissions::from_mode(*mode & 0o7777));
                    PreparedMount::Bind {
                        target: target.clone(),
                        src: sock_path.clone(),
                        is_dir: false,
                        read_only: false,
                        nosuid_noexec: true,
                    }
                }
                SpecMount::HostBind {
                    target,
                    read_only,
                    path,
                    inherited_fd,
                } => {
                    let raw_src = match inherited_fd {
                        Some(fd) => PathBuf::from(format!("/proc/self/fd/{fd}")),
                        None => path.clone(),
                    };
                    let meta = fs::metadata(&raw_src)?;
                    let is_dir = meta.is_dir();
                    let final_src = if *read_only {
                        raw_src
                    } else {
                        // Writable bind (`rw`): writes go to a throwaway copy/overlay and
                        // never mutate the build context on the host.
                        let rw_dir = spec.sandbox_dir.join(format!("hostbind-rw-{idx}"));
                        prepare_ephemeral_rw_source(&raw_src, is_dir, &rw_dir, in_userns)?
                    };
                    PreparedMount::Bind {
                        target: target.clone(),
                        src: final_src,
                        is_dir,
                        read_only: *read_only,
                        nosuid_noexec: false,
                    }
                }
                SpecMount::LayerBind {
                    target,
                    read_only,
                    layers,
                    selector,
                } => {
                    let stage_root = spec.sandbox_dir.join(format!("layerbind-{idx}"));
                    mount_or_materialize_layers(unpacked_root, layers, &stage_root, in_userns)?;
                    let resolved =
                        resolve_confined_existing(&stage_root, selector)?.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("bind mount source {selector:?} not found"),
                            )
                        })?;
                    let is_dir = fs::metadata(&resolved)?.is_dir();
                    let final_src = if *read_only {
                        resolved
                    } else {
                        let rw_dir = spec.sandbox_dir.join(format!("layerbind-rw-{idx}"));
                        prepare_ephemeral_rw_source(&resolved, is_dir, &rw_dir, in_userns)?
                    };
                    PreparedMount::Bind {
                        target: target.clone(),
                        src: final_src,
                        is_dir,
                        read_only: *read_only,
                        nosuid_noexec: false,
                    }
                }
            };
            let d = match &pm {
                PreparedMount::Tmpfs { target, .. }
                | PreparedMount::Bind { target, .. }
                | PreparedMount::Secret { target, .. } => mount_depth(target),
            };
            indexed.push((d, pm));
        }

        // Stable sort by target depth so `/a` mounts before `/a/b`.
        indexed.sort_by_key(|(d, _)| *d);
        Ok(indexed.into_iter().map(|(_, pm)| pm).collect())
    }

    fn prepare_ephemeral_rw_source(
        src: &Path,
        is_dir: bool,
        rw_base: &Path,
        in_userns: bool,
    ) -> io::Result<PathBuf> {
        fs::create_dir_all(rw_base)?;
        if is_dir {
            let (upper, work, merged) = (
                rw_base.join("upper"),
                rw_base.join("work"),
                rw_base.join("merged"),
            );
            for d in [&upper, &work, &merged] {
                fs::create_dir_all(d)?;
            }
            let src_s = src.to_string_lossy().into_owned();
            if mount_overlay_rw(&merged, &[src_s], &upper, &work, in_userns).is_ok() {
                return Ok(merged);
            }
            let copy_dst = rw_base.join("copy");
            fs::create_dir_all(&copy_dst)?;
            copy_dir_contents(src, &copy_dst)?;
            Ok(copy_dst)
        } else {
            let copy_file = rw_base.join("file");
            fs::copy(src, &copy_file)?;
            if let Ok(m) = fs::metadata(src) {
                let _ = fs::set_permissions(&copy_file, m.permissions());
            }
            Ok(copy_file)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pid1_main(
        spec: &SandboxSpec,
        root_unpacked: &[(String, PathBuf)],
        any_wh_marker: bool,
        upper_dir: &Path,
        work_dir: &Path,
        merged_dir: &Path,
        mounts: &[PreparedMount],
        in_userns: bool,
    ) -> Result<Pid1Outcome, (bool, String)> {
        // Give PID 1 its own child mount namespace so `pivot_root` + `umount2(MNT_DETACH)`
        // detaches the host root strictly for the container without detaching the outer
        // supervisor's view of `<upper_dir>` and `<out_dir>`.
        // SAFETY: single-threaded PID 1 unsharing its own mount namespace.
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            let e = io::Error::last_os_error();
            return Err((true, format_mount_refusal(&e, in_userns)));
        }
        set_pdeathsig_kill();
        remount_private_root().map_err(|e| (true, format_mount_refusal(&e, in_userns)))?;

        // 1. Mount container root (`overlayfs`, or hardlink-tree + bind mount fallback).
        let (used_overlay, xattr_ns, before_snapshot) = mount_container_rootfs(
            &spec.sandbox_dir,
            root_unpacked,
            any_wh_marker,
            upper_dir,
            work_dir,
            merged_dir,
            in_userns,
        )
        .map_err(|e| (false, format!("mount container rootfs: {e}")))?;

        let mut stubs: Vec<(String, bool)> = Vec::new();

        // 2. Ensure `/proc`, `/dev`, `/sys`, `/tmp`, `/etc` exist inside `<merged>`.
        for (dir, mode) in [
            ("proc", 0o755),
            ("dev", 0o755),
            ("sys", 0o755),
            ("tmp", 0o1777),
            ("etc", 0o755),
        ] {
            ensure_root_dir_nofollow(merged_dir, dir, mode, &mut stubs)
                .map_err(|e| (false, format!("prepare /{dir}: {e}")))?;
        }

        let nosuid_nodev_noexec = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

        // 3. Mount fresh `proc` at `<merged>/proc`.
        sys_mount(
            c"proc",
            &cstr_path(&merged_dir.join("proc")).map_err(|e| (false, e.to_string()))?,
            c"proc",
            nosuid_nodev_noexec,
            None,
        )
        .map_err(|e| (true, format_mount_refusal(&e, in_userns)))?;

        // 4. Mount minimal safe `<merged>/dev` BEFORE `pivot_root`.
        setup_container_dev(merged_dir, spec.shm_size, spec.insecure)
            .map_err(|e| (false, format!("setup /dev: {e}")))?;

        // 5. Mount `/sys` read-only (falling back to read-only host `/sys` bind or empty
        //    read-only `tmpfs` when unprivileged userns without `CLONE_NEWNET` blocks `sysfs`).
        setup_container_sys(merged_dir, spec.insecure)
            .map_err(|e| (false, format!("setup /sys: {e}")))?;

        // 6. Populate `/etc/{resolv.conf,hosts,hostname}` + `sethostname` + loopback.
        setup_etc_and_network(spec, merged_dir, &mut stubs)
            .map_err(|e| (false, format!("setup /etc and network: {e}")))?;

        // 7. Apply `StepRequest.mounts` (Tmpfs, Cache, Secret on tmpfs, Ssh, Bind).
        apply_prepared_mounts(&spec.sandbox_dir, merged_dir, mounts, &mut stubs)
            .map_err(|e| (false, format!("apply step mounts: {e}")))?;

        // Open container's `/dev/null` fd before `pivot_root` for `/proc` masking.
        let dev_null_fd = File::open(merged_dir.join("dev/null")).ok();

        // 8. Execute `pivot_root` + detach old root so 100% of host filesystem is unreachable!
        pivot_into_rootfs(merged_dir).map_err(|e| (true, format!("pivot_root failed: {e}")))?;

        // 9. Mask sensitive `/proc` and `/sys` paths after `pivot_root`.
        if !spec.insecure {
            mask_and_harden_proc(dev_null_fd.as_ref())
                .map_err(|e| (true, format!("mask /proc and /sys failed: {e}")))?;
        }
        drop(dev_null_fd);

        // 10. Supervise `step.argv` as PID 1 (reaping zombies & forwarding signals).
        let (exit_code, failure) = run_supervised_child(spec, in_userns)
            .map_err(|e| (false, format!("spawn step process: {e}")))?;

        Ok(Pid1Outcome {
            exit_code,
            used_overlay,
            xattr_ns,
            stubs,
            before_snapshot,
            failure,
        })
    }

    fn mount_container_rootfs(
        sandbox_dir: &Path,
        root_unpacked: &[(String, PathBuf)],
        any_wh_marker: bool,
        upper_dir: &Path,
        work_dir: &Path,
        merged_dir: &Path,
        in_userns: bool,
    ) -> io::Result<(bool, OverlayXattrNs, Value)> {
        // Deduplicate identical layers keeping the topmost occurrence (`root_unpacked`
        // is bottom-first, while `overlayfs` `lowerdir=` requires top-first).
        let mut lowers_top_first: Vec<String> = Vec::with_capacity(root_unpacked.len().max(1));
        let mut seen = BTreeSet::new();
        for (diff_id, dir) in root_unpacked.iter().rev() {
            if seen.insert(diff_id.as_str()) {
                lowers_top_first.push(dir.to_string_lossy().into_owned());
            }
        }

        if any_wh_marker && !root_unpacked.is_empty() {
            // A rootless lower layer contained `.wh.*` marker files (where `mknod(0,0)`
            // was refused during unpack): collapse lower layers via hardlinks first so
            // whiteouts across layers take effect before mounting overlayfs on top.
            let collapsed = sandbox_dir.join("collapsed-lower");
            fs::create_dir_all(&collapsed)?;
            for (_, dir) in root_unpacked {
                apply_unpacked_tree_hardlink(dir, &collapsed)?;
            }
            lowers_top_first = vec![collapsed.to_string_lossy().into_owned()];
        } else if lowers_top_first.is_empty() {
            let empty = sandbox_dir.join("empty-lower");
            fs::create_dir_all(&empty)?;
            lowers_top_first.push(empty.to_string_lossy().into_owned());
        }

        if let Ok(xattr_ns) = mount_overlay_rw(
            merged_dir,
            &lowers_top_first,
            upper_dir,
            work_dir,
            in_userns,
        ) {
            return Ok((true, xattr_ns, Value::Null));
        }

        // Clean fallback when the backing filesystem rejects `overlayfs` (e.g. nested
        // overlayfs/tmpfs in CI): hardlink lower layers into `<merged>`, bind-mount
        // `<merged>` onto itself (required by `pivot_root`), and snapshot `before`!
        let _ = umount_detach(merged_dir);
        force_remove_all(merged_dir);
        fs::create_dir_all(merged_dir)?;
        for (_, dir) in root_unpacked {
            apply_unpacked_tree_hardlink(dir, merged_dir)?;
        }
        let mut snap = BTreeMap::new();
        snapshot_dir(merged_dir, "", &mut snap)?;
        let merged_c = cstr_path(merged_dir)?;
        sys_mount(
            &merged_c,
            &merged_c,
            c"none",
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        let default_ns = if in_userns {
            OverlayXattrNs::User
        } else {
            OverlayXattrNs::Trusted
        };
        Ok((false, default_ns, serialize_snapshot(&snap)))
    }

    fn mount_overlay_rw(
        target: &Path,
        lowers_top_first: &[String],
        upper: &Path,
        work: &Path,
        in_userns: bool,
    ) -> io::Result<OverlayXattrNs> {
        const USERXATTR_SETS: &[&str] = &[
            ",userxattr,index=off,redirect_dir=nofollow,metacopy=off,volatile",
            ",userxattr,index=off,redirect_dir=nofollow,metacopy=off",
            ",userxattr,index=off,volatile",
            ",userxattr,index=off",
            ",userxattr",
            ",index=off,redirect_dir=nofollow,metacopy=off,volatile",
            ",index=off,redirect_dir=nofollow,metacopy=off",
            "",
        ];
        const ROOT_SETS: &[&str] = &[
            ",index=off,redirect_dir=nofollow,metacopy=off,volatile",
            ",index=off,redirect_dir=nofollow,metacopy=off",
            ",index=off,metacopy=off",
            ",index=off",
            "",
        ];
        const ROOT_USERXATTR_FALLBACK: &[&str] = &[
            ",userxattr,index=off,redirect_dir=nofollow,metacopy=off,volatile",
            ",userxattr,index=off,redirect_dir=nofollow,metacopy=off",
            ",userxattr,index=off",
            ",userxattr",
        ];

        let base_rest = format!(",upperdir={},workdir={}", upper.display(), work.display());
        let try_sets = |sets: &[&str]| -> Result<OverlayXattrNs, io::Error> {
            let mut last_err = None;
            for feat in sets {
                // `overlayfs` requires `workdir` to be empty on each mount attempt
                // (a failed `,volatile` attempt may have created `work/ovl_incompat`).
                clear_dir_contents(work);
                let rest = format!("{base_rest}{feat}");
                match mount_overlay_paged(target, lowers_top_first, &rest, 0) {
                    Ok(()) => {
                        if is_statvfs_ro(target) {
                            let _ = umount_detach(target);
                            last_err = Some(io::Error::from_raw_os_error(libc::EROFS));
                            continue;
                        }
                        return Ok(if feat.contains("userxattr") {
                            OverlayXattrNs::User
                        } else {
                            OverlayXattrNs::Trusted
                        });
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| io::Error::other("overlay mount failed")))
        };

        if in_userns {
            return try_sets(USERXATTR_SETS);
        }
        match try_sets(ROOT_SETS) {
            Ok(ns) => Ok(ns),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EINVAL)
                ) =>
            {
                try_sets(ROOT_USERXATTR_FALLBACK).or(Err(e))
            }
            Err(e) => Err(e),
        }
    }

    fn mount_overlay_ro_paged(
        target: &Path,
        lowers: &[String],
        prefer_userxattr: bool,
    ) -> io::Result<()> {
        let primary: &[&str] = if prefer_userxattr {
            &[",userxattr,index=off", ",userxattr", ",index=off", ""]
        } else {
            &[",index=off", ""]
        };
        let mut last_err = None;
        for opt in primary {
            match mount_overlay_paged(target, lowers, opt, libc::MS_RDONLY) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        if !prefer_userxattr
            && let Some(ref e) = last_err
            && matches!(e.raw_os_error(), Some(libc::EPERM | libc::EINVAL))
        {
            for opt in [",userxattr,index=off", ",userxattr"] {
                if mount_overlay_paged(target, lowers, opt, libc::MS_RDONLY).is_ok() {
                    return Ok(());
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("overlay ro mount failed")))
    }

    /// Mounts `overlay` handling Linux's 4096-byte mount data page limit by
    /// creating short numeric symlinks when `lowerdir=...` has many layers.
    fn mount_overlay_paged(
        target: &Path,
        lowers: &[String],
        rest: &str,
        flags: libc::c_ulong,
    ) -> io::Result<()> {
        const MAX_OPTS: usize = 3900;
        let target_c = cstr_path(target)?;
        let direct = format!("lowerdir={}{rest}", lowers.join(":"));
        if direct.len() <= MAX_OPTS {
            let data = CString::new(direct)?;
            return sys_mount(c"overlay", &target_c, c"overlay", flags, Some(&data));
        }

        let links_dir = target.with_extension("lowers");
        force_remove_all(&links_dir);
        fs::create_dir_all(&links_dir)?;
        for (i, l) in lowers.iter().enumerate() {
            std::os::unix::fs::symlink(l, links_dir.join(i.to_string()))?;
        }
        let short: Vec<String> = (0..lowers.len()).map(|i| i.to_string()).collect();
        let short_opts = format!("lowerdir={}{rest}", short.join(":"));
        if short_opts.len() > MAX_OPTS {
            force_remove_all(&links_dir);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many overlay layers ({})", lowers.len()),
            ));
        }
        let opts_c = CString::new(short_opts)?;
        let prev_cwd = std::env::current_dir().ok();
        let res = std::env::set_current_dir(&links_dir)
            .and_then(|()| sys_mount(c"overlay", &target_c, c"overlay", flags, Some(&opts_c)));
        if let Some(prev) = prev_cwd {
            let _ = std::env::set_current_dir(prev);
        }
        force_remove_all(&links_dir);
        res
    }

    fn setup_container_dev(merged: &Path, shm_size: u64, insecure: bool) -> io::Result<()> {
        let dev_dir = merged.join("dev");
        sys_mount(
            c"tmpfs",
            &cstr_path(&dev_dir)?,
            c"tmpfs",
            libc::MS_NOSUID,
            Some(c"mode=0755,size=65536k"),
        )?;

        for (host_dev, rel_name, major, minor) in [
            ("/dev/null", "null", 1u32, 3u32),
            ("/dev/zero", "zero", 1, 5),
            ("/dev/full", "full", 1, 7),
            ("/dev/random", "random", 1, 8),
            ("/dev/urandom", "urandom", 1, 9),
            ("/dev/tty", "tty", 5, 0),
        ] {
            let dst = dev_dir.join(rel_name);
            if Path::new(host_dev).exists() {
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o666)
                    .open(&dst)?;
                drop(f);
                let src_c = CString::new(host_dev)?;
                let dst_c = cstr_path(&dst)?;
                if sys_mount(&src_c, &dst_c, c"none", libc::MS_BIND, None).is_ok() {
                    continue;
                }
                let _ = fs::remove_file(&dst);
            }
            let dst_c = cstr_path(&dst)?;
            // SAFETY: valid CString path.
            if unsafe {
                libc::mknod(
                    dst_c.as_ptr(),
                    libc::S_IFCHR | 0o666,
                    libc::makedev(major, minor),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: valid CString path.
            unsafe { libc::chmod(dst_c.as_ptr(), 0o666) };
        }

        if insecure {
            // Copy additional host char/block device nodes if running with `security.insecure`.
            if let Ok(rd) = fs::read_dir("/dev") {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    if matches!(
                        name.as_bytes(),
                        b"null"
                            | b"zero"
                            | b"full"
                            | b"random"
                            | b"urandom"
                            | b"tty"
                            | b"pts"
                            | b"shm"
                            | b"mqueue"
                            | b"fd"
                            | b"stdin"
                            | b"stdout"
                            | b"stderr"
                            | b"ptmx"
                    ) {
                        continue;
                    }
                    let dst = dev_dir.join(&name);
                    if let Ok(m) = entry.path().symlink_metadata()
                        && (m.file_type().is_char_device() || m.file_type().is_block_device())
                        && let Ok(f) = OpenOptions::new().write(true).create_new(true).open(&dst)
                    {
                        drop(f);
                        if let (Ok(s), Ok(d)) = (cstr_path(&entry.path()), cstr_path(&dst)) {
                            let _ = sys_mount(&s, &d, c"none", libc::MS_BIND, None);
                        }
                    }
                }
            }
        }

        for (target, link_name) in [
            ("/proc/self/fd", "fd"),
            ("/proc/self/fd/0", "stdin"),
            ("/proc/self/fd/1", "stdout"),
            ("/proc/self/fd/2", "stderr"),
            ("pts/ptmx", "ptmx"),
        ] {
            let link_path = dev_dir.join(link_name);
            let _ = fs::remove_file(&link_path);
            std::os::unix::fs::symlink(target, &link_path)?;
        }

        let pts_dir = dev_dir.join("pts");
        fs::create_dir_all(&pts_dir)?;
        let pts_c = cstr_path(&pts_dir)?;
        // In single-uid rootless userns `gid=5` is unmapped and returns `EINVAL`:
        // retry automatically without `gid=5`!
        if sys_mount(
            c"devpts",
            &pts_c,
            c"devpts",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some(c"newinstance,ptmxmode=0666,mode=0620,gid=5"),
        )
        .is_err()
        {
            sys_mount(
                c"devpts",
                &pts_c,
                c"devpts",
                libc::MS_NOSUID | libc::MS_NOEXEC,
                Some(c"newinstance,ptmxmode=0666,mode=0620"),
            )?;
        }

        let shm_dir = dev_dir.join("shm");
        fs::create_dir_all(&shm_dir)?;
        let shm_opts = CString::new(format!("mode=1777,size={}k", shm_size.div_ceil(1024)))?;
        sys_mount(
            c"shm",
            &cstr_path(&shm_dir)?,
            c"tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&shm_opts),
        )?;

        Ok(())
    }

    fn setup_container_sys(merged: &Path, insecure: bool) -> io::Result<()> {
        let sys_dir = merged.join("sys");
        let sys_c = cstr_path(&sys_dir)?;
        let flags = libc::MS_NOSUID
            | libc::MS_NODEV
            | libc::MS_NOEXEC
            | if insecure { 0 } else { libc::MS_RDONLY };
        if sys_mount(c"sysfs", &sys_c, c"sysfs", flags, None).is_ok() {
            return Ok(());
        }
        // Unprivileged userns without `CLONE_NEWNET` cannot mount fresh `sysfs`:
        // only keep recursive bind of host `/sys` when recursive RO remount across
        // `/sys` and all child submounts succeeds; otherwise fall back to an empty
        // read-only `tmpfs`.
        if Path::new("/sys").is_dir()
            && sys_mount(c"/sys", &sys_c, c"none", libc::MS_BIND | libc::MS_REC, None).is_ok()
        {
            if insecure || remount_bind_recursive(&sys_dir, true, flags).is_ok() {
                return Ok(());
            }
            let _ = umount_detach(&sys_dir);
        }
        sys_mount(
            c"tmpfs",
            &sys_c,
            c"tmpfs",
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some(c"mode=0555,size=64k"),
        )
    }

    fn setup_etc_and_network(
        spec: &SandboxSpec,
        merged: &Path,
        stubs: &mut Vec<(String, bool)>,
    ) -> io::Result<()> {
        let hostname = &spec.hostname;
        // SAFETY: valid slice pointer and length inside isolated `CLONE_NEWUTS`.
        let _ = unsafe { libc::sethostname(hostname.as_ptr().cast(), hostname.len()) };

        if spec.network == Network::None {
            let _ = bring_loopback_up();
        }

        let etc_stage = spec.sandbox_dir.join("etc");
        fs::create_dir_all(&etc_stage)?;

        let hosts_text = format!(
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\t{hostname}\n"
        );
        let hostname_text = format!("{hostname}\n");
        let resolv_text = build_resolv_conf(spec.network);

        for (name, content) in [
            ("hosts", hosts_text),
            ("hostname", hostname_text),
            ("resolv.conf", resolv_text),
        ] {
            let src = etc_stage.join(name);
            fs::write(&src, content)?;
            let dst = ensure_confined_mountpoint(merged, &format!("etc/{name}"), false, stubs)?;
            sys_mount(
                &cstr_path(&src)?,
                &cstr_path(&dst)?,
                c"none",
                libc::MS_BIND,
                None,
            )?;
        }
        Ok(())
    }

    fn build_resolv_conf(net: Network) -> String {
        let host_resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let systemd_resolv = fs::read_to_string("/run/systemd/resolve/resolv.conf").ok();
        resolv_conf_for_network(&host_resolv, systemd_resolv.as_deref(), net)
    }

    fn apply_prepared_mounts(
        sandbox_dir: &Path,
        merged: &Path,
        mounts: &[PreparedMount],
        stubs: &mut Vec<(String, bool)>,
    ) -> io::Result<()> {
        let has_secrets = mounts
            .iter()
            .any(|m| matches!(m, PreparedMount::Secret { .. }));
        let secrets_tmpfs = sandbox_dir.join("secrets-ram");
        if has_secrets {
            fs::create_dir_all(&secrets_tmpfs)?;
            sys_mount(
                c"tmpfs",
                &cstr_path(&secrets_tmpfs)?,
                c"tmpfs",
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                Some(c"mode=0700,size=4m"),
            )?;
        }

        let res = (|| -> io::Result<()> {
            for (idx, m) in mounts.iter().enumerate() {
                match m {
                    PreparedMount::Tmpfs {
                        target,
                        read_only,
                        opts,
                    } => {
                        let dst = ensure_confined_mountpoint(merged, target, true, stubs)?;
                        let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
                        if *read_only {
                            flags |= libc::MS_RDONLY;
                        }
                        sys_mount(c"tmpfs", &cstr_path(&dst)?, c"tmpfs", flags, Some(opts))?;
                    }
                    PreparedMount::Bind {
                        target,
                        src,
                        is_dir,
                        read_only,
                        nosuid_noexec,
                    } => {
                        let dst = ensure_confined_mountpoint(merged, target, *is_dir, stubs)?;
                        let dst_c = cstr_path(&dst)?;
                        // An inherited `HostBind` descriptor (`/proc/self/fd/N`) was opened
                        // in the parent's mount namespace; Linux `do_loopback` rejects
                        // bind-mounting across mount namespaces with `EINVAL` unless
                        // reopened in the current mount namespace (`O_PATH | O_NOFOLLOW`
                        // component walk verified against `(st_dev, st_ino, S_IFMT)`).
                        let _reopened_fd = if let Some(fd) = parse_proc_fd_path(src) {
                            let reopened = reopen_fd_in_current_mntns(fd)?;
                            let reopened_p =
                                PathBuf::from(format!("/proc/self/fd/{}", reopened.as_raw_fd()));
                            sys_mount(
                                &cstr_path(&reopened_p)?,
                                &dst_c,
                                c"none",
                                libc::MS_BIND | libc::MS_REC,
                                None,
                            )?;
                            Some(reopened)
                        } else {
                            sys_mount(
                                &cstr_path(src)?,
                                &dst_c,
                                c"none",
                                libc::MS_BIND | libc::MS_REC,
                                None,
                            )?;
                            None
                        };
                        if *read_only || *nosuid_noexec {
                            let extra = if *nosuid_noexec {
                                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC
                            } else {
                                0
                            };
                            remount_bind_recursive(&dst, *read_only, extra)?;
                        }
                    }
                    PreparedMount::Secret {
                        target,
                        read_only,
                        data,
                        uid,
                        gid,
                        mode,
                    } => {
                        let sec_file = secrets_tmpfs.join(format!("sec-{idx}"));
                        let mut f = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&sec_file)?;
                        f.write_all(data)?;
                        drop(f);
                        lchown_best_effort(&sec_file, *uid, *gid);
                        fs::set_permissions(&sec_file, fs::Permissions::from_mode(*mode & 0o7777))?;
                        let dst = ensure_confined_mountpoint(merged, target, false, stubs)?;
                        let dst_c = cstr_path(&dst)?;
                        sys_mount(&cstr_path(&sec_file)?, &dst_c, c"none", libc::MS_BIND, None)?;
                        let extra = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
                        remount_bind_recursive(&dst, *read_only, extra)?;
                    }
                }
            }
            Ok(())
        })();

        if has_secrets {
            let _ = umount_detach(&secrets_tmpfs);
        }
        res
    }

    fn pivot_into_rootfs(merged: &Path) -> io::Result<()> {
        let merged_c = cstr_path(merged)?;
        // SAFETY: valid CString path.
        if unsafe { libc::chdir(merged_c.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` detaches 100% of the
        // old host root without mutating `<merged>` or leaving `/.oldroot` in `<upper>`.
        // SAFETY: valid NUL-terminated `"."` strings.
        if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) } == 0 {
            // SAFETY: valid NUL-terminated paths.
            unsafe {
                if libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::chdir(c"/".as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            return Ok(());
        }

        // Fallback via explicit `/.oldroot` directory if `pivot_root(".", ".")` is ever rejected.
        let _ = fs::create_dir(".oldroot");
        // SAFETY: valid NUL-terminated paths.
        if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".oldroot".as_ptr()) } != 0
        {
            let err = io::Error::last_os_error();
            let _ = fs::remove_dir(".oldroot");
            return Err(err);
        }
        // SAFETY: valid NUL-terminated paths.
        unsafe {
            if libc::chdir(c"/".as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let _ = fs::remove_dir("/.oldroot");
        Ok(())
    }

    fn mask_and_harden_proc(dev_null: Option<&File>) -> io::Result<()> {
        let is_enoent = |e: &io::Error| {
            e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOENT)
        };
        let null_c_owned = dev_null
            .and_then(|null| CString::new(format!("/proc/self/fd/{}", null.as_raw_fd())).ok())
            .or_else(|| {
                Path::new("/dev/null")
                    .exists()
                    .then(|| c"/dev/null".to_owned())
            });
        if let Some(null_src) = null_c_owned {
            for (p, required) in [
                (c"/proc/kcore", true),
                (c"/proc/keys", false),
                (c"/proc/latency_stats", false),
                (c"/proc/timer_list", false),
                (c"/proc/timer_stats", false),
                (c"/proc/sched_debug", false),
                (c"/proc/interrupts", false),
            ] {
                if let Err(e) = sys_mount(&null_src, p, c"none", libc::MS_BIND, None)
                    && required
                    && !is_enoent(&e)
                {
                    return Err(e);
                }
            }
        } else if Path::new("/proc/kcore").exists() {
            return Err(io::Error::other(
                "cannot mask /proc/kcore without /dev/null",
            ));
        }

        let ro_tmpfs = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        for dir in [
            c"/proc/acpi",
            c"/proc/scsi",
            c"/proc/asound",
            c"/sys/firmware/efi/efivars",
            c"/sys/firmware",
            c"/sys/devices/virtual/powercap",
            c"/sys/fs/bpf",
            c"/sys/kernel/security",
            c"/sys/fs/pstore",
        ] {
            let _ = sys_mount(c"tmpfs", dir, c"tmpfs", ro_tmpfs, Some(c"size=0k"));
        }

        let ro_flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        for (ro_path_c, ro_path, required) in [
            (c"/proc/bus", Path::new("/proc/bus"), false),
            (c"/proc/fs", Path::new("/proc/fs"), false),
            (c"/proc/irq", Path::new("/proc/irq"), false),
            (c"/proc/sys", Path::new("/proc/sys"), false),
            (c"/proc/sysrq-trigger", Path::new("/proc/sysrq-trigger"), true),
        ] {
            match sys_mount(
                ro_path_c,
                ro_path_c,
                c"none",
                libc::MS_BIND | libc::MS_REC,
                None,
            ) {
                Ok(()) => {
                    if let Err(e) = remount_bind_recursive(ro_path, true, ro_flags)
                        && required
                        && !is_enoent(&e)
                    {
                        return Err(e);
                    }
                }
                Err(e) if required && !is_enoent(&e) => return Err(e),
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn run_supervised_child(
        spec: &SandboxSpec,
        in_userns: bool,
    ) -> io::Result<(i32, Option<String>)> {
        let (err_r, err_w) = pipe_cloexec()?;
        let err_w_fd = err_w.as_raw_fd();

        // Block forwardable signals in PID 1 before forking so none are lost,
        // then unmask in the worker child right before `execve`.
        // SAFETY: valid local `sigset_t` operations in single-threaded PID 1.
        let forward_set = unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut set);
            for s in PID1_NOT_FORWARDED {
                libc::sigdelset(&mut set, s);
            }
            libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
            libc::signal(libc::SIGTTIN, libc::SIG_IGN);
            libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            set
        };

        // SAFETY: single-threaded fork inside container PID 1.
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(io::Error::last_os_error());
        }
        if child == 0 {
            drop(err_r);
            exec_worker_child(spec, in_userns, err_w_fd);
        }

        drop(err_w);
        // Close stdout/stderr in PID 1 so pipe EOF fires as soon as the worker
        // and its descendants close them.
        if let Ok(null) = File::open("/dev/null") {
            // SAFETY: valid descriptors.
            unsafe {
                libc::dup2(null.as_raw_fd(), 1);
                libc::dup2(null.as_raw_fd(), 2);
            }
        }

        let mut start_err = Vec::new();
        let _ = File::from(err_r).read_to_end(&mut start_err);
        let failure =
            (!start_err.is_empty()).then(|| String::from_utf8_lossy(&start_err).into_owned());

        let wake = libc::timespec {
            tv_sec: 0,
            tv_nsec: 200_000_000,
        };
        loop {
            if let Some(code) = reap_children(child) {
                return Ok((code, failure));
            }
            // SAFETY: valid `sigset_t`, `siginfo_t` and `timespec`.
            unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let sig = libc::sigtimedwait(&forward_set, &mut info, &wake);
                if sig > 0 && sig != libc::SIGCHLD {
                    libc::kill(-child, sig);
                    libc::kill(child, sig);
                }
            }
        }
    }

    fn reap_children(main_child: libc::pid_t) -> Option<i32> {
        let mut main_code = None;
        loop {
            let mut status = 0;
            // SAFETY: non-blocking waitpid on any child of PID 1.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                return main_code;
            }
            if pid == main_child {
                main_code = Some(if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else if libc::WIFSIGNALED(status) {
                    128 + libc::WTERMSIG(status)
                } else {
                    1
                });
            }
        }
    }

    fn exec_worker_child(spec: &SandboxSpec, in_userns: bool, err_w_fd: RawFd) -> ! {
        let fail = |msg: String| -> ! {
            let _ = unsafe { libc::write(err_w_fd, msg.as_ptr().cast(), msg.len()) };
            // SAFETY: immediate exit on pre-exec failure.
            unsafe { libc::_exit(127) }
        };

        // Own session / process group so signals can target `-child` cleanly.
        // SAFETY: async-signal-safe session creation.
        unsafe {
            libc::setsid();
        }

        // 1. Apply ulimits (defaulting `RLIMIT_NOFILE` to `soft=1024, hard=1048576`).
        if let Err(e) = apply_step_ulimits(&spec.ulimits) {
            fail(format!("ulimits: {e}"));
        }

        // 2. Resolve `step.user` inside the `pivot_root`ed container `/etc/passwd` & `/etc/group`.
        let (uid, gid, groups) = match resolve_container_user(&spec.user) {
            Ok(ids) => ids,
            Err(msg) => fail(msg),
        };

        // 3. Create `step.workdir` as container root (`0755`) before switching user, matching BuildKit/Docker.
        let cwd = if spec.workdir.is_empty() {
            "/".to_owned()
        } else {
            spec.workdir.clone()
        };
        if !Path::new(&cwd).exists()
            && let Err(e) = fs::create_dir_all(&cwd)
        {
            fail(format!("workdir {cwd}: {e}"));
        }

        // Allow non-root `uid` to reopen `/dev/stdout` and `/dev/stderr`.
        give_stdio_to_uid(uid);

        // 4. Clear ambient caps and drop dangerous bounding capabilities when not in `security.insecure` mode.
        if !spec.insecure {
            // SAFETY: `PR_CAP_AMBIENT` with `PR_CAP_AMBIENT_CLEAR_ALL` requires no pointers.
            unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                    0,
                    0,
                    0,
                );
            }
            let keep_mask = KEEP_CAPS.iter().fold(0u64, |m, &c| m | (1u64 << c));
            for cap in 0..=LAST_CAP {
                if keep_mask & (1u64 << cap) == 0 {
                    // SAFETY: `PR_CAPBSET_DROP` takes a capability index; unknown caps return EINVAL.
                    unsafe {
                        libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
                    }
                }
            }
        }

        // Prepare environment,executable lookup, and CStrings before closing fds / switching user.
        let mut env_list = spec.env.clone();
        if !env_list.iter().any(|e| e.starts_with("PATH=")) {
            env_list.push(format!("PATH={DEFAULT_PATH}"));
        }
        if !env_list.iter().any(|e| e.starts_with("HOME=")) {
            let home = lookup_home_for_uid(uid)
                .unwrap_or_else(|| if uid == 0 { "/root".into() } else { "/".into() });
            env_list.push(format!("HOME={home}"));
        }
        let path_val = env_list
            .iter()
            .find_map(|e| e.strip_prefix("PATH="))
            .unwrap_or(DEFAULT_PATH)
            .to_owned();

        // 5. Switch supplementary groups, gid, and uid.
        // SAFETY: `groups`, `gid`, and `uid` are valid values for `setgroups`/`setgid`/`setuid`.
        unsafe {
            if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
                let err = io::Error::last_os_error();
                // Single-uid rootless userns sets `/proc/self/setgroups = "deny"`, where
                // `setgroups` returns `EPERM` even for `uid 0`.
                if !(in_userns && err.raw_os_error() == Some(libc::EPERM)) {
                    fail(format!("setgroups: {err}"));
                }
            }
            if libc::setgid(gid) != 0 {
                let err = io::Error::last_os_error();
                if in_userns && err.raw_os_error() == Some(libc::EINVAL) {
                    fail(format!(
                        "cannot switch to gid {gid} in rootless single-uid namespace (install uidmap / /etc/subgid for multi-gid USER support)"
                    ));
                }
                fail(format!("setgid({gid}): {err}"));
            }
            if libc::setuid(uid) != 0 {
                let err = io::Error::last_os_error();
                if in_userns && err.raw_os_error() == Some(libc::EINVAL) {
                    fail(format!(
                        "cannot switch to uid {uid} in rootless single-uid namespace (install uidmap / /etc/subuid for multi-uid USER support)"
                    ));
                }
                fail(format!("setuid({uid}): {err}"));
            }
        }

        // 6. Enter `workdir`.
        let cwd_c = match CString::new(cwd.as_bytes()) {
            Ok(c) => c,
            Err(_) => fail("workdir contains NUL".into()),
        };
        // SAFETY: `cwd_c` is a valid CString.
        if unsafe { libc::chdir(cwd_c.as_ptr()) } != 0 {
            let _ = fs::create_dir_all(&cwd);
            // SAFETY: `cwd_c` is a valid CString.
            if unsafe { libc::chdir(cwd_c.as_ptr()) } != 0 {
                fail(format!("chdir {cwd}: {}", io::Error::last_os_error()));
            }
        }

        let prog = &spec.argv[0];
        let exe_c = match find_in_path(prog, &path_val) {
            Some(c) => c,
            None => fail(format!(
                "exec: {prog:?}: executable file not found in $PATH"
            )),
        };

        let argv_c: Vec<CString> = match spec
            .argv
            .iter()
            .map(|a| CString::new(a.as_bytes()))
            .collect()
        {
            Ok(v) => v,
            Err(_) => fail("argv contains NUL".into()),
        };
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let env_c: Vec<CString> = match env_list
            .iter()
            .map(|e| CString::new(e.as_bytes()))
            .collect()
        {
            Ok(v) => v,
            Err(_) => fail("env contains NUL".into()),
        };
        let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|c| c.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        // Close all extra descriptors except `0, 1, 2` and `err_w_fd` (`O_CLOEXEC`).
        close_fds_except_err(err_w_fd);

        // Restore default signals & empty mask for the child command.
        // SAFETY: valid local signal state before `execve`.
        unsafe {
            libc::signal(libc::SIGTTIN, libc::SIG_DFL);
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
        }
        let err = io::Error::last_os_error();
        fail(format!("exec {prog}: {err}"))
    }

    #[allow(clippy::unnecessary_cast)]
    fn apply_step_ulimits(ulimits: &[Ulimit]) -> io::Result<()> {
        let map_name = |name: &str| -> Option<libc::c_int> {
            Some(match name {
                "core" => libc::RLIMIT_CORE as libc::c_int,
                "cpu" => libc::RLIMIT_CPU as libc::c_int,
                "data" => libc::RLIMIT_DATA as libc::c_int,
                "fsize" => libc::RLIMIT_FSIZE as libc::c_int,
                "locks" => libc::RLIMIT_LOCKS as libc::c_int,
                "memlock" => libc::RLIMIT_MEMLOCK as libc::c_int,
                "msgqueue" => libc::RLIMIT_MSGQUEUE as libc::c_int,
                "nice" => libc::RLIMIT_NICE as libc::c_int,
                "nofile" => libc::RLIMIT_NOFILE as libc::c_int,
                "nproc" => libc::RLIMIT_NPROC as libc::c_int,
                "rss" => libc::RLIMIT_RSS as libc::c_int,
                "rtprio" => libc::RLIMIT_RTPRIO as libc::c_int,
                "rttime" => libc::RLIMIT_RTTIME as libc::c_int,
                "sigpending" => libc::RLIMIT_SIGPENDING as libc::c_int,
                "stack" => libc::RLIMIT_STACK as libc::c_int,
                _ => return None,
            })
        };

        if !ulimits.iter().any(|u| u.name == "nofile") {
            // Default `RLIMIT_NOFILE` to `soft=1024, hard=1048576` (BuildKit's default)
            // so legacy close-loop tools (`autoconf`, `dpkg`, Python 2) stay instant while
            // modern runtimes can still raise their soft limit.
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid writable `rlimit`.
            let have_cur = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE as _, &mut cur) } == 0;
            let want = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1_048_576,
            };
            // SAFETY: valid `rlimit`.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE as _, &want) } != 0 && have_cur {
                let hard = cur.rlim_max.min(1_048_576);
                let clamped = libc::rlimit {
                    rlim_cur: 1024.min(hard),
                    rlim_max: hard,
                };
                // SAFETY: valid `rlimit`.
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE as _, &clamped) };
            }
        }

        let to_rlim = |v: i64| -> libc::rlim_t {
            if v < 0 {
                libc::RLIM_INFINITY
            } else {
                v as libc::rlim_t
            }
        };

        for u in ulimits {
            let Some(res) = map_name(&u.name) else {
                continue;
            };
            let rl = libc::rlimit {
                rlim_cur: to_rlim(u.soft),
                rlim_max: to_rlim(u.hard),
            };
            // SAFETY: valid `rlimit`.
            if unsafe { libc::setrlimit(res as _, &rl) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn resolve_container_user(user: &str) -> Result<(u32, u32, Vec<libc::gid_t>), String> {
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let group_file = fs::read_to_string("/etc/group").unwrap_or_default();
        resolve_user_from_files(user, &passwd, &group_file)
    }

    fn lookup_home_for_uid(uid: u32) -> Option<String> {
        let text = fs::read_to_string("/etc/passwd").ok()?;
        text.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid))
                .then(|| f[5].to_owned())
                .filter(|h| !h.is_empty())
        })
    }

    fn find_in_path(prog: &str, path_env: &str) -> Option<CString> {
        if prog.is_empty() {
            return None;
        }
        if prog.contains('/') {
            let c = CString::new(prog.as_bytes()).ok()?;
            // SAFETY: valid CString path.
            return (unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0).then_some(c);
        }
        for dir in path_env.split(':').filter(|d| !d.is_empty()) {
            let cand = format!("{dir}/{prog}");
            let Ok(c) = CString::new(cand.into_bytes()) else {
                continue;
            };
            // SAFETY: valid CString path.
            if unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0 {
                return Some(c);
            }
        }
        None
    }

    fn give_stdio_to_uid(uid: u32) {
        if uid == 0 {
            return;
        }
        for fd in [1, 2] {
            // SAFETY: `fstat` and `fchown` on standard stream descriptors.
            unsafe {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO {
                    let _ = libc::fchown(fd, uid, libc::gid_t::MAX);
                }
            }
        }
    }

    fn close_fds_except_err(keep_fd: RawFd) {
        if keep_fd > 3 {
            // SAFETY: `close_range` closes `[3, keep_fd - 1]` and `[keep_fd + 1, MAX]`.
            let r1 =
                unsafe { libc::syscall(libc::SYS_close_range, 3u32, (keep_fd - 1) as u32, 0u32) };
            // SAFETY: `close_range` above `keep_fd`.
            let r2 = unsafe {
                libc::syscall(libc::SYS_close_range, (keep_fd + 1) as u32, u32::MAX, 0u32)
            };
            if r1 == 0 && r2 == 0 {
                return;
            }
        } else if keep_fd == 3 {
            // SAFETY: `close_range` `[4, MAX]`.
            if unsafe { libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) } == 0 {
                return;
            }
        }
        if let Ok(rd) = fs::read_dir("/proc/self/fd") {
            let fds: Vec<RawFd> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<RawFd>().ok())
                .filter(|&fd| fd >= 3 && fd != keep_fd)
                .collect();
            for fd in fds {
                // SAFETY: closing extra non-stdio fd before exec.
                unsafe { libc::close(fd) };
            }
        }
    }

    // ---- Unpacked Layer Cache (`<store>/unpacked/<hex>`) ----

    /// Unpacks `layer` once into `<unpacked_root>/<hex>` using `flock` + atomic
    /// `.tmp-<hex>-<pid>` -> `rename` + `<hex>.done` marker.
    /// Returns `(unpacked_dir, has_rootless_wh_markers)`.
    fn unpack_layer_cached(
        unpacked_root: &Path,
        layer: &LayerSpec,
        in_userns: bool,
    ) -> io::Result<(PathBuf, bool)> {
        if let Some(pre) = &layer.unpacked_dir
            && pre.is_dir()
        {
            return Ok((pre.clone(), layer.has_wh));
        }
        let hex = layer
            .diff_id
            .strip_prefix("sha256:")
            .unwrap_or(&layer.diff_id);
        let final_dir = unpacked_root.join(hex);
        let done_mark = unpacked_root.join(format!("{hex}.done"));
        let wh_mark = unpacked_root.join(format!("{hex}.wh"));
        if final_dir.is_dir() && done_mark.is_file() {
            return Ok((final_dir, wh_mark.is_file()));
        }

        let lock_file = File::create(unpacked_root.join(format!("{hex}.lock")))?;
        flock_exclusive(&lock_file, true)?;
        if final_dir.is_dir() && done_mark.is_file() {
            return Ok((final_dir, wh_mark.is_file()));
        }

        let tmp_dir = unpacked_root.join(format!(".tmp-{hex}-{}", std::process::id()));
        force_remove_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir)?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755))?;

        let has_wh = match unpack_tar_into_dir(&layer.tar_path, &tmp_dir, in_userns) {
            Ok(w) => w,
            Err(e) => {
                force_remove_all(&tmp_dir);
                return Err(e);
            }
        };

        if final_dir.exists() {
            force_remove_all(&final_dir);
        }
        fs::rename(&tmp_dir, &final_dir)?;
        if has_wh {
            fs::write(&wh_mark, b"1")?;
        } else {
            let _ = fs::remove_file(&wh_mark);
        }
        write_done_atomic(&done_mark, layer.diff_id.as_bytes())?;
        Ok((final_dir, has_wh))
    }

    fn write_done_atomic(mark: &Path, body: &[u8]) -> io::Result<()> {
        let tmp = mark.with_extension(format!("done.tmp.{}", std::process::id()));
        let mut f = File::create(&tmp)?;
        f.write_all(body)?;
        drop(f);
        fs::rename(&tmp, mark)
    }

    /// Unpacks an uncompressed OCI layer tar into `dest`, preserving files,
    /// directories, symlinks, hardlinks, fifos, devices, modes, owners, mtimes,
    /// xattrs, and OCI whiteouts. Returns `true` if rootless `.wh.*` marker
    /// files had to be written because `mknod(S_IFCHR, 0, 0)` was refused.
    struct DeferredDir {
        rel: PathBuf,
        uid: u32,
        gid: u32,
        mode: u32,
        mtime: i64,
        xattrs: Vec<(String, Vec<u8>)>,
    }

    pub(super) fn unpack_tar_into_dir(
        tar_path: &Path,
        dest: &Path,
        in_userns: bool,
    ) -> io::Result<bool> {
        let file = File::open(tar_path)?;
        let mut archive = tar::Archive::new(file);
        let mut deferred_dirs: Vec<DeferredDir> = Vec::new();
        let mut has_wh_markers = false;

        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let mut xattrs: Vec<(String, Vec<u8>)> = Vec::new();
            if let Ok(Some(pax)) = entry.pax_extensions() {
                for ext in pax.flatten() {
                    if let Ok(key) = ext.key()
                        && let Some(attr) = key.strip_prefix("SCHILY.xattr.")
                        && !is_internal_overlay_xattr(attr.as_bytes())
                    {
                        xattrs.push((attr.to_owned(), ext.value_bytes().to_vec()));
                    }
                }
            }

            let raw_bytes = entry.path_bytes().into_owned();
            let Some(clean_rel) = sanitize_tar_rel(&raw_bytes)? else {
                continue;
            };
            let name_bytes = clean_rel
                .file_name()
                .map(OsStr::as_bytes)
                .unwrap_or_default();

            if let Some(wh_rest) = name_bytes.strip_prefix(b".wh.") {
                if matches!(wh_rest, b"" | b"." | b"..") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid whiteout entry",
                    ));
                }
                let parent =
                    ensure_confined_dir(dest, clean_rel.parent().unwrap_or(Path::new("")))?;
                if wh_rest == b".wh..opq" {
                    let set_trusted = !in_userns
                        && set_xattr_nofollow(&parent, c"trusted.overlay.opaque", b"y").is_ok();
                    let set_user = !set_trusted
                        && set_xattr_nofollow(&parent, c"user.overlay.opaque", b"y").is_ok();
                    if !set_trusted && !set_user {
                        fs::write(parent.join(".wh..wh..opq"), b"")?;
                        has_wh_markers = true;
                    }
                } else {
                    let gone = OsStr::from_bytes(wh_rest);
                    let target = parent.join(gone);
                    force_remove_all(&target);
                    let target_c = cstr_path(&target)?;
                    // SAFETY: valid CString path.
                    if unsafe { libc::mknod(target_c.as_ptr(), libc::S_IFCHR, libc::makedev(0, 0)) }
                        != 0
                    {
                        fs::write(parent.join(OsStr::from_bytes(name_bytes)), b"")?;
                        has_wh_markers = true;
                    }
                }
                continue;
            }

            let et = entry.header().entry_type();
            let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let uid = entry.header().uid().unwrap_or(0) as u32;
            let gid = entry.header().gid().unwrap_or(0) as u32;
            let mtime = entry.header().mtime().unwrap_or(0) as i64;

            let parent_dir =
                ensure_confined_dir(dest, clean_rel.parent().unwrap_or(Path::new("")))?;
            let leaf_name = clean_rel.file_name().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing tar entry leaf")
            })?;
            let target = parent_dir.join(leaf_name);

            if et.is_dir() {
                if let Ok(m) = target.symlink_metadata()
                    && !m.is_dir()
                {
                    force_remove_all(&target);
                }
                fs::create_dir_all(&target)?;
                // Keep writable while unpacking children; final mode + mtime set at end.
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
                deferred_dirs.push(DeferredDir {
                    rel: clean_rel,
                    uid,
                    gid,
                    mode,
                    mtime,
                    xattrs,
                });
            } else if et.is_symlink() {
                let link_bytes = entry
                    .link_name_bytes()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "missing symlink target")
                    })?
                    .into_owned();
                force_remove_all(&target);
                std::os::unix::fs::symlink(OsStr::from_bytes(&link_bytes), &target)?;
                lchown_best_effort(&target, uid, gid);
                apply_xattrs_nofollow(&target, &xattrs);
                set_mtime_nofollow(&target, mtime);
            } else if et.is_hard_link() {
                let link_bytes = entry
                    .link_name_bytes()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "missing hardlink target")
                    })?
                    .into_owned();
                let Some(link_rel) = sanitize_tar_rel(&link_bytes)? else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "hardlink points at root",
                    ));
                };
                let src_parent =
                    ensure_confined_dir(dest, link_rel.parent().unwrap_or(Path::new("")))?;
                let src_path = src_parent.join(link_rel.file_name().unwrap_or_default());
                if !same_inode(&src_path, &target) {
                    force_remove_all(&target);
                    fs::hard_link(&src_path, &target)?;
                }
            } else if et.is_fifo() {
                force_remove_all(&target);
                let c = cstr_path(&target)?;
                // SAFETY: valid CString path.
                if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0 {
                    lchown_best_effort(&target, uid, gid);
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
                    apply_xattrs_nofollow(&target, &xattrs);
                    set_mtime_nofollow(&target, mtime);
                }
            } else if et.is_character_special() || et.is_block_special() {
                force_remove_all(&target);
                if !in_userns {
                    let kind = if et.is_block_special() {
                        libc::S_IFBLK
                    } else {
                        libc::S_IFCHR
                    };
                    let major = entry.header().device_major().ok().flatten().unwrap_or(0);
                    let minor = entry.header().device_minor().ok().flatten().unwrap_or(0);
                    let c = cstr_path(&target)?;
                    // SAFETY: valid CString path.
                    if unsafe {
                        libc::mknod(
                            c.as_ptr(),
                            kind | (mode as libc::mode_t),
                            libc::makedev(major, minor),
                        )
                    } == 0
                    {
                        lchown_best_effort(&target, uid, gid);
                        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
                        apply_xattrs_nofollow(&target, &xattrs);
                        set_mtime_nofollow(&target, mtime);
                    }
                }
            } else {
                force_remove_all(&target);
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o600)
                    .open(&target)?;
                io::copy(&mut entry, &mut out)?;
                out.flush()?;
                // Order: chown -> fchmod (via open FD) -> close -> xattrs -> utimensat.
                lchown_best_effort(&target, uid, gid);
                out.set_permissions(fs::Permissions::from_mode(mode))?;
                drop(out);
                apply_xattrs_nofollow(&target, &xattrs);
                set_mtime_nofollow(&target, mtime);
            }
        }

        // Apply directory owners, modes, xattrs, and mtimes deepest-first!
        deferred_dirs.sort_by(|a, b| a.rel.cmp(&b.rel));
        let mut last_rel: Option<PathBuf> = None;
        for d in deferred_dirs.into_iter().rev() {
            if last_rel.as_deref() == Some(d.rel.as_path()) {
                continue;
            }
            if let Ok(dir_path) = resolve_confined_dir_nofollow(dest, &d.rel) {
                lchown_best_effort(&dir_path, d.uid, d.gid);
                let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(d.mode));
                apply_xattrs_nofollow(&dir_path, &d.xattrs);
                set_mtime_nofollow(&dir_path, d.mtime);
            }
            last_rel = Some(d.rel);
        }

        Ok(has_wh_markers)
    }

    fn sanitize_tar_rel(raw: &[u8]) -> io::Result<Option<PathBuf>> {
        let p = Path::new(OsStr::from_bytes(raw));
        let mut out = PathBuf::new();
        for c in p.components() {
            match c {
                Component::Normal(n) => {
                    if n.as_bytes().contains(&0) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "NUL in tar path",
                        ));
                    }
                    out.push(n);
                }
                Component::CurDir | Component::RootDir => {}
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tar path escapes root",
                    ));
                }
            }
        }
        if out.as_os_str().is_empty() {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }

    /// Walks `rel` from `root` without following symlinks, creating missing
    /// directories and replacing any non-directory along the way.
    fn ensure_confined_dir(root: &Path, rel: &Path) -> io::Result<PathBuf> {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            let Component::Normal(name) = comp else {
                continue;
            };
            cur.push(name);
            match cur.symlink_metadata() {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    force_remove_all(&cur);
                    fs::create_dir(&cur)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(cur)
    }

    fn resolve_confined_dir_nofollow(root: &Path, rel: &Path) -> io::Result<PathBuf> {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            let Component::Normal(name) = comp else {
                continue;
            };
            cur.push(name);
            let m = cur.symlink_metadata()?;
            if !m.is_dir() {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
        }
        Ok(cur)
    }

    // ---- Confined Mountpoint Resolution Inside Container Root ----

    fn ensure_root_dir_nofollow(
        merged: &Path,
        name: &str,
        mode: u32,
        stubs: &mut Vec<(String, bool)>,
    ) -> io::Result<()> {
        let p = merged.join(name);
        match p.symlink_metadata() {
            Ok(m) if m.is_dir() => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("/{name} in container root must be a directory"),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&p)?;
                fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
                stubs.push((name.to_owned(), true));
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Resolves `target` (including any symlinks inside `merged` confined to
    /// `merged`, such as `/etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf`)
    /// and creates missing parent directories + leaf mountpoint, recording newly
    /// created stubs in `stubs` so empty stubs do not pollute `<upper>`.
    fn ensure_confined_mountpoint(
        merged: &Path,
        target: &str,
        want_dir: bool,
        stubs: &mut Vec<(String, bool)>,
    ) -> io::Result<PathBuf> {
        ensure_confined_mountpoint_inner(merged, target, want_dir, stubs)
    }

    fn resolve_confined_existing(root: &Path, selector: &str) -> io::Result<Option<PathBuf>> {
        let mut todo: VecDeque<OsString> = Path::new(selector)
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_owned()),
                Component::ParentDir => Some(OsString::from("..")),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            })
            .collect();
        let mut stack: Vec<OsString> = Vec::new();
        let mut hops = 0u32;
        while let Some(part) = todo.pop_front() {
            if part == ".." {
                stack.pop();
                continue;
            }
            let mut cur = root.to_path_buf();
            for s in &stack {
                cur.push(s);
            }
            cur.push(&part);
            match cur.symlink_metadata() {
                Ok(m) if m.file_type().is_symlink() => {
                    hops += 1;
                    if hops > 40 {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let link_target = fs::read_link(&cur)?;
                    if link_target.is_absolute() {
                        stack.clear();
                    }
                    let extra: Vec<OsString> = link_target
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(n) => Some(n.to_owned()),
                            Component::ParentDir => Some(OsString::from("..")),
                            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                        })
                        .collect();
                    for comp in extra.into_iter().rev() {
                        todo.push_front(comp);
                    }
                }
                Ok(_) => stack.push(part),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        let mut out = root.to_path_buf();
        for s in &stack {
            out.push(s);
        }
        Ok(Some(out))
    }

    fn cleanup_mount_stubs(root: &Path, stubs: &[(String, bool)]) {
        for (rel, is_dir) in stubs.iter().rev() {
            if rel.is_empty() {
                continue;
            }
            let p = root.join(rel);
            let Ok(m) = p.symlink_metadata() else {
                continue;
            };
            if *is_dir {
                if m.is_dir() {
                    // `remove_dir` succeeds ONLY if the directory is still completely empty
                    // (leaving it intact if the `RUN` step created real files inside it!).
                    let _ = fs::remove_dir(&p);
                }
            } else if m.file_type().is_file() && m.len() == 0 {
                let _ = fs::remove_file(&p);
            }
        }
    }

    // ---- Stage / Seed Read-Only Views & Hardlink-Tree Fallback ----

    fn mount_or_materialize_layers(
        unpacked_root: &Path,
        layers: &[LayerSpec],
        target: &Path,
        in_userns: bool,
    ) -> io::Result<()> {
        fs::create_dir_all(target)?;
        let mut unpacked = Vec::with_capacity(layers.len());
        let mut any_wh = false;
        for l in layers {
            let (dir, wh) = unpack_layer_cached(unpacked_root, l, in_userns)?;
            if wh {
                any_wh = true;
            }
            unpacked.push((l.diff_id.clone(), dir));
        }
        if !any_wh && !unpacked.is_empty() {
            let mut lowers: Vec<String> = Vec::new();
            let mut seen = BTreeSet::new();
            for (d, dir) in unpacked.iter().rev() {
                if seen.insert(d.as_str()) {
                    lowers.push(dir.to_string_lossy().into_owned());
                }
            }
            if lowers.len() == 1 {
                let empty = target.with_extension("empty-ro");
                fs::create_dir_all(&empty)?;
                lowers.push(empty.to_string_lossy().into_owned());
            }
            if mount_overlay_ro_paged(target, &lowers, in_userns).is_ok() {
                return Ok(());
            }
        }
        materialize_layers_tree(unpacked_root, layers, target, in_userns)
    }

    fn materialize_layers_tree(
        unpacked_root: &Path,
        layers: &[LayerSpec],
        target: &Path,
        in_userns: bool,
    ) -> io::Result<()> {
        fs::create_dir_all(target)?;
        for l in layers {
            let (dir, _) = unpack_layer_cached(unpacked_root, l, in_userns)?;
            apply_unpacked_tree_hardlink(&dir, target)?;
        }
        Ok(())
    }

    /// Applies one unpacked layer directory onto `dst` via hardlinks, honoring
    /// both native `(0,0)` char whiteouts + `*.overlay.opaque` xattrs AND
    /// rootless `.wh.*` marker files.
    fn apply_unpacked_tree_hardlink(src_dir: &Path, dst_dir: &Path) -> io::Result<()> {
        if has_opaque_xattr(src_dir) || src_dir.join(".wh..wh..opq").exists() {
            clear_dir_contents(dst_dir);
        }
        let mut entries: Vec<_> = fs::read_dir(src_dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());

        // First pass: apply whiteouts so deletions precede same-layer recreations.
        for e in &entries {
            let name = e.file_name();
            let nb = name.as_bytes();
            if nb == b".wh..wh..opq" {
                continue;
            }
            if let Some(gone) = nb.strip_prefix(b".wh.") {
                force_remove_all(&dst_dir.join(OsStr::from_bytes(gone)));
                continue;
            }
            let m = e.path().symlink_metadata()?;
            if (m.file_type().is_char_device() && m.rdev() == 0)
                || has_whiteout_xattr(&e.path(), OverlayXattrNs::Any)
            {
                force_remove_all(&dst_dir.join(&name));
            }
        }

        // Second pass: merge regular entries.
        for e in entries {
            let name = e.file_name();
            if name.as_bytes().starts_with(b".wh.") {
                continue;
            }
            let src = e.path();
            let m = src.symlink_metadata()?;
            if (m.file_type().is_char_device() && m.rdev() == 0)
                || has_whiteout_xattr(&src, OverlayXattrNs::Any)
            {
                continue;
            }
            let dst = dst_dir.join(&name);
            let ft = m.file_type();
            if ft.is_dir() {
                if let Ok(dm) = dst.symlink_metadata()
                    && !dm.is_dir()
                {
                    force_remove_all(&dst);
                }
                fs::create_dir_all(&dst)?;
                apply_unpacked_tree_hardlink(&src, &dst)?;
                lchown_best_effort(&dst, m.uid(), m.gid());
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777));
                copy_user_xattrs(&src, &dst);
                set_mtime_nofollow(&dst, m.mtime());
            } else {
                force_remove_all(&dst);
                if ft.is_symlink() {
                    std::os::unix::fs::symlink(fs::read_link(&src)?, &dst)?;
                    lchown_best_effort(&dst, m.uid(), m.gid());
                    copy_user_xattrs(&src, &dst);
                    set_mtime_nofollow(&dst, m.mtime());
                } else if ft.is_file() {
                    if fs::hard_link(&src, &dst).is_err() {
                        fs::copy(&src, &dst)?;
                        lchown_best_effort(&dst, m.uid(), m.gid());
                        let _ = fs::set_permissions(
                            &dst,
                            fs::Permissions::from_mode(m.mode() & 0o7777),
                        );
                        copy_user_xattrs(&src, &dst);
                        set_mtime_nofollow(&dst, m.mtime());
                    }
                } else if ft.is_fifo()
                    && let Ok(c) = cstr_path(&dst)
                    && unsafe { libc::mkfifo(c.as_ptr(), m.mode() as libc::mode_t & 0o7777) } == 0
                {
                    lchown_best_effort(&dst, m.uid(), m.gid());
                    set_mtime_nofollow(&dst, m.mtime());
                }
            }
        }
        Ok(())
    }

    // ---- Snapshot Diff for Non-Overlay Fallback ----

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SnapEntry {
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        mtime: i64,
        mtime_nsec: i64,
        ino: u64,
        link: String,
    }

    fn snapshot_dir(
        root: &Path,
        rel: &str,
        out: &mut BTreeMap<String, SnapEntry>,
    ) -> io::Result<()> {
        let cur = if rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        for e in fs::read_dir(cur)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let path = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let m = e.path().symlink_metadata()?;
            let link = if m.file_type().is_symlink() {
                fs::read_link(e.path())?.to_string_lossy().into_owned()
            } else {
                String::new()
            };
            out.insert(
                path.clone(),
                SnapEntry {
                    mode: m.mode(),
                    uid: m.uid(),
                    gid: m.gid(),
                    size: m.len(),
                    mtime: m.mtime(),
                    mtime_nsec: m.mtime_nsec(),
                    ino: m.ino(),
                    link,
                },
            );
            if m.is_dir() {
                snapshot_dir(root, &path, out)?;
            }
        }
        Ok(())
    }

    fn serialize_snapshot(snap: &BTreeMap<String, SnapEntry>) -> Value {
        let mut map = serde_json::Map::new();
        for (k, v) in snap {
            map.insert(
                k.clone(),
                json!([
                    v.mode,
                    v.uid,
                    v.gid,
                    v.size,
                    v.mtime,
                    v.mtime_nsec,
                    v.ino,
                    v.link
                ]),
            );
        }
        Value::Object(map)
    }

    fn deserialize_snapshot(v: &Value) -> BTreeMap<String, SnapEntry> {
        let mut out = BTreeMap::new();
        for (k, arr) in v.as_object().into_iter().flatten() {
            let Some(a) = arr.as_array() else { continue };
            if a.len() < 8 {
                continue;
            }
            out.insert(
                k.clone(),
                SnapEntry {
                    mode: a[0].as_u64().unwrap_or(0) as u32,
                    uid: a[1].as_u64().unwrap_or(0) as u32,
                    gid: a[2].as_u64().unwrap_or(0) as u32,
                    size: a[3].as_u64().unwrap_or(0),
                    mtime: a[4].as_i64().unwrap_or(0),
                    mtime_nsec: a[5].as_i64().unwrap_or(0),
                    ino: a[6].as_u64().unwrap_or(0),
                    link: a[7].as_str().unwrap_or_default().to_owned(),
                },
            );
        }
        out
    }

    fn build_tar_from_tree_diff(
        merged: &Path,
        upper: &Path,
        before: &BTreeMap<String, SnapEntry>,
        tar_out: &Path,
    ) -> Result<Digest, Error> {
        let mut after = BTreeMap::new();
        snapshot_dir(merged, "", &mut after)?;
        force_remove_all(upper);
        fs::create_dir_all(upper)?;

        let mut seen_hardlinks: HashMap<(u64, u64), PathBuf> = HashMap::new();
        for (path, st) in &after {
            let unchanged = before.get(path).is_some_and(|old| {
                if (st.mode & libc::S_IFMT) == libc::S_IFDIR {
                    old.mode == st.mode && old.uid == st.uid && old.gid == st.gid
                } else {
                    old == st
                }
            });
            if !unchanged {
                copy_entry_to_upper(merged, upper, path, &mut seen_hardlinks)?;
            }
        }

        let mut removed: Vec<String> = Vec::new();
        for path in before.keys().filter(|p| !after.contains_key(*p)) {
            if removed.iter().any(|r| path.starts_with(&format!("{r}/"))) {
                continue;
            }
            if let Some(parent) = Path::new(path)
                .parent()
                .and_then(Path::to_str)
                .filter(|p| !p.is_empty())
                && !upper.join(parent).exists()
            {
                copy_entry_to_upper(merged, upper, parent, &mut seen_hardlinks)?;
            }
            removed.push(path.clone());
        }

        let mut items: BTreeMap<Vec<Vec<u8>>, OverlayItem> = BTreeMap::new();
        let mut tar_inodes: HashMap<(u64, u64), String> = HashMap::new();
        walk_overlay_upper_inner(
            upper,
            "",
            false,
            OverlayXattrNs::Any,
            &mut tar_inodes,
            &mut items,
        )?;
        for r in &removed {
            check_layer_rel_path(r)?;
            items.insert(sort_key(r), OverlayItem::Whiteout(r.clone()));
            // Also mark in `upper` so `adopt_upper_dir` preserves the whiteout!
            let target = upper.join(r);
            if let Ok(c) = cstr_path(&target) {
                // SAFETY: valid CString path.
                if unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR, libc::makedev(0, 0)) } != 0 {
                    let (dir, leaf) = r.rsplit_once('/').unwrap_or(("", r.as_str()));
                    let wh_file = if dir.is_empty() {
                        upper.join(format!(".wh.{leaf}"))
                    } else {
                        upper.join(dir).join(format!(".wh.{leaf}"))
                    };
                    let _ = fs::write(wh_file, b"");
                }
            }
        }

        write_items_to_hashed_tar(&items, tar_out)
    }

    fn copy_entry_to_upper(
        merged: &Path,
        upper: &Path,
        rel: &str,
        seen_hardlinks: &mut HashMap<(u64, u64), PathBuf>,
    ) -> io::Result<()> {
        if let Some(parent) = Path::new(rel)
            .parent()
            .and_then(Path::to_str)
            .filter(|p| !p.is_empty())
            && !upper.join(parent).exists()
        {
            copy_entry_to_upper(merged, upper, parent, seen_hardlinks)?;
        }
        let (src, dst) = (merged.join(rel), upper.join(rel));
        let m = src.symlink_metadata()?;
        let ft = m.file_type();
        if ft.is_socket() {
            return Ok(());
        }
        if ft.is_dir() {
            fs::create_dir_all(&dst)?;
        } else if ft.is_symlink() {
            let _ = fs::remove_file(&dst);
            std::os::unix::fs::symlink(fs::read_link(&src)?, &dst)?;
            lchown_best_effort(&dst, m.uid(), m.gid());
            copy_user_xattrs(&src, &dst);
            set_mtime_nofollow(&dst, m.mtime());
            return Ok(());
        } else if ft.is_file() {
            if m.nlink() > 1 {
                if let Some(first) = seen_hardlinks.get(&(m.dev(), m.ino())) {
                    fs::hard_link(first, &dst)?;
                    return Ok(());
                }
                seen_hardlinks.insert((m.dev(), m.ino()), dst.clone());
            }
            fs::copy(&src, &dst)?;
        } else if ft.is_fifo() {
            let c = cstr_path(&dst)?;
            // SAFETY: valid CString path.
            unsafe { libc::mkfifo(c.as_ptr(), m.mode() as libc::mode_t & 0o7777) };
        } else {
            return Ok(());
        }
        lchown_best_effort(&dst, m.uid(), m.gid());
        fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777))?;
        copy_user_xattrs(&src, &dst);
        set_mtime_nofollow(&dst, m.mtime());
        Ok(())
    }

    // ---- Accurate Overlayfs Upperdir -> OCI Layer Tar Extraction ----

    enum OverlayItem {
        Dir {
            path: String,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            opaque: bool,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        File {
            path: String,
            host: PathBuf,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        Hardlink {
            path: String,
            target: String,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        Symlink {
            path: String,
            target: Vec<u8>,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        Fifo {
            path: String,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        Device {
            path: String,
            block: bool,
            major: u32,
            minor: u32,
            mode: u32,
            uid: u64,
            gid: u64,
            mtime: i64,
            xattrs: Vec<(String, Vec<u8>)>,
        },
        Whiteout(String),
    }

    impl OverlayItem {
        fn write_to(&self, out: &mut dyn Write, head: &mut Vec<u8>) -> Result<(), Error> {
            fn pax_xattrs(xs: &[(String, Vec<u8>)]) -> Vec<(String, &[u8])> {
                xs.iter()
                    .map(|(k, v)| (format!("SCHILY.xattr.{k}"), v.as_slice()))
                    .collect()
            }
            head.clear();
            match self {
                OverlayItem::Dir {
                    path,
                    mode,
                    uid,
                    gid,
                    mtime,
                    opaque,
                    xattrs,
                } => {
                    let name = format!("{path}/");
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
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
                            records: &recs,
                        },
                    );
                    out.write_all(head)?;
                    if *opaque {
                        head.clear();
                        let opq_name = format!("{path}/.wh..wh..opq");
                        layertar::header(head, &Entry::whiteout(opq_name.as_bytes()));
                        out.write_all(head)?;
                    }
                }
                OverlayItem::File {
                    path,
                    host,
                    mode,
                    uid,
                    gid,
                    mtime,
                    xattrs,
                } => {
                    let mut f = File::open(host)?;
                    let size = f.metadata()?.len();
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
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
                            records: &recs,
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
                OverlayItem::Hardlink {
                    path,
                    target,
                    mode,
                    uid,
                    gid,
                    mtime,
                    xattrs,
                } => {
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    layertar::header(
                        head,
                        &Entry {
                            name: path.as_bytes(),
                            kind: Kind::HardLink,
                            link: target.as_bytes(),
                            mode: *mode,
                            uid: *uid,
                            gid: *gid,
                            size: 0,
                            mtime: *mtime,
                            devmajor: 0,
                            devminor: 0,
                            records: &recs,
                        },
                    );
                    out.write_all(head)?;
                }
                OverlayItem::Symlink {
                    path,
                    target,
                    mode,
                    uid,
                    gid,
                    mtime,
                    xattrs,
                } => {
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    layertar::header(
                        head,
                        &Entry {
                            name: path.as_bytes(),
                            kind: Kind::Symlink,
                            link: target.as_slice(),
                            mode: *mode,
                            uid: *uid,
                            gid: *gid,
                            size: 0,
                            mtime: *mtime,
                            devmajor: 0,
                            devminor: 0,
                            records: &recs,
                        },
                    );
                    out.write_all(head)?;
                }
                OverlayItem::Fifo {
                    path,
                    mode,
                    uid,
                    gid,
                    mtime,
                    xattrs,
                } => {
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    layertar::header(
                        head,
                        &Entry {
                            name: path.as_bytes(),
                            kind: Kind::Fifo,
                            link: b"",
                            mode: *mode,
                            uid: *uid,
                            gid: *gid,
                            size: 0,
                            mtime: *mtime,
                            devmajor: 0,
                            devminor: 0,
                            records: &recs,
                        },
                    );
                    out.write_all(head)?;
                }
                OverlayItem::Device {
                    path,
                    block,
                    major,
                    minor,
                    mode,
                    uid,
                    gid,
                    mtime,
                    xattrs,
                } => {
                    let owned = pax_xattrs(xattrs);
                    let recs: Vec<(&str, &[u8])> =
                        owned.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    layertar::header(
                        head,
                        &Entry {
                            name: path.as_bytes(),
                            kind: if *block { Kind::Block } else { Kind::Char },
                            link: b"",
                            mode: *mode,
                            uid: *uid,
                            gid: *gid,
                            size: 0,
                            mtime: *mtime,
                            devmajor: *major,
                            devminor: *minor,
                            records: &recs,
                        },
                    );
                    out.write_all(head)?;
                }
                OverlayItem::Whiteout(p) => {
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

    fn check_layer_rel_path(p: &str) -> Result<(), Error> {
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

    fn sort_key(p: &str) -> Vec<Vec<u8>> {
        p.split('/').map(|s| s.as_bytes().to_vec()).collect()
    }

    /// Streams `upper_dir` (`Removals::Overlay`) directly as an uncompressed OCI
    /// layer tar into `out`.
    pub fn write_overlay_upper_tar(upper_dir: &Path, out: &mut dyn Write) -> Result<(), Error> {
        let mut items: BTreeMap<Vec<Vec<u8>>, OverlayItem> = BTreeMap::new();
        let mut inodes: HashMap<(u64, u64), String> = HashMap::new();
        walk_overlay_upper_inner(
            upper_dir,
            "",
            true,
            OverlayXattrNs::Any,
            &mut inodes,
            &mut items,
        )?;
        let mut head = Vec::with_capacity(3 * layertar::BLOCK);
        for item in items.values() {
            item.write_to(out, &mut head)?;
        }
        out.write_all(&layertar::END)?;
        Ok(())
    }

    pub(super) fn build_tar_from_overlay_upper(
        upper_dir: &Path,
        tar_out: &Path,
        xattr_ns: OverlayXattrNs,
    ) -> Result<Digest, Error> {
        let mut items: BTreeMap<Vec<Vec<u8>>, OverlayItem> = BTreeMap::new();
        let mut inodes: HashMap<(u64, u64), String> = HashMap::new();
        walk_overlay_upper_inner(upper_dir, "", true, xattr_ns, &mut inodes, &mut items)?;
        write_items_to_hashed_tar(&items, tar_out)
    }

    fn write_items_to_hashed_tar(
        items: &BTreeMap<Vec<Vec<u8>>, OverlayItem>,
        tar_out: &Path,
    ) -> Result<Digest, Error> {
        struct HashWrite<W> {
            w: W,
            h: Sha256,
        }
        impl<W: Write> Write for HashWrite<W> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = self.w.write(buf)?;
                self.h.update(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.w.flush()
            }
        }

        let file = File::create(tar_out)?;
        let mut hw = HashWrite {
            w: BufWriter::with_capacity(256 << 10, file),
            h: Sha256::new(),
        };
        let mut head = Vec::with_capacity(3 * layertar::BLOCK);
        for item in items.values() {
            item.write_to(&mut hw, &mut head)?;
        }
        hw.write_all(&layertar::END)?;
        hw.flush()?;
        drop(hw.w.into_inner().map_err(|e| e.into_error())?);
        Ok(Digest::from_hash(&hw.h.finalize()))
    }

    fn walk_overlay_upper_inner(
        root: &Path,
        rel: &str,
        overlay_whiteouts: bool,
        xattr_ns: OverlayXattrNs,
        seen_inodes: &mut HashMap<(u64, u64), String>,
        items: &mut BTreeMap<Vec<Vec<u8>>, OverlayItem>,
    ) -> Result<(), Error> {
        let cur = if rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());

        for e in entries {
            let name = e
                .file_name()
                .into_string()
                .map_err(|n| Error::Unsupported(format!("non-UTF-8 name {n:?}")))?;
            let path = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let full = e.path();
            let m = fs::symlink_metadata(&full)?;
            let ft = m.file_type();

            // Skip leftover runtime Unix domain sockets, matching containerd/BuildKit.
            if ft.is_socket() {
                continue;
            }

            if overlay_whiteouts
                && ((ft.is_char_device() && m.rdev() == 0)
                    || has_whiteout_xattr(&full, xattr_ns))
            {
                check_layer_rel_path(&path)?;
                items.insert(sort_key(&path), OverlayItem::Whiteout(path));
                continue;
            }

            check_layer_rel_path(&path)?;

            let (opaque, has_redirect, xattrs) = inspect_entry_xattrs(&full, xattr_ns)?;
            if has_redirect {
                return Err(Error::Refused(format!(
                    "/{path}: overlayfs redirect attribute in upperdir is not supported"
                )));
            }

            let mode = m.permissions().mode() & 0o7777;
            let (uid, gid, mtime) = (u64::from(m.uid()), u64::from(m.gid()), m.mtime());

            if ft.is_dir() {
                items.insert(
                    sort_key(&path),
                    OverlayItem::Dir {
                        path: path.clone(),
                        mode,
                        uid,
                        gid,
                        mtime,
                        opaque: overlay_whiteouts && opaque,
                        xattrs,
                    },
                );
                walk_overlay_upper_inner(
                    root,
                    &path,
                    overlay_whiteouts,
                    xattr_ns,
                    seen_inodes,
                    items,
                )?;
            } else if ft.is_symlink() {
                let target = fs::read_link(&full)?.into_os_string().into_vec();
                items.insert(
                    sort_key(&path),
                    OverlayItem::Symlink {
                        path,
                        target,
                        mode,
                        uid,
                        gid,
                        mtime,
                        xattrs,
                    },
                );
            } else if ft.is_file() {
                if m.nlink() > 1 {
                    let key = (m.dev(), m.ino());
                    if let Some(first_target) = seen_inodes.get(&key).cloned() {
                        items.insert(
                            sort_key(&path),
                            OverlayItem::Hardlink {
                                path,
                                target: first_target,
                                mode,
                                uid,
                                gid,
                                mtime,
                                xattrs,
                            },
                        );
                        continue;
                    }
                    seen_inodes.insert(key, path.clone());
                }
                items.insert(
                    sort_key(&path),
                    OverlayItem::File {
                        path,
                        host: full,
                        mode,
                        uid,
                        gid,
                        mtime,
                        xattrs,
                    },
                );
            } else if ft.is_fifo() {
                items.insert(
                    sort_key(&path),
                    OverlayItem::Fifo {
                        path,
                        mode,
                        uid,
                        gid,
                        mtime,
                        xattrs,
                    },
                );
            } else if ft.is_char_device() || ft.is_block_device() {
                items.insert(
                    sort_key(&path),
                    OverlayItem::Device {
                        path,
                        block: ft.is_block_device(),
                        major: libc::major(m.rdev()),
                        minor: libc::minor(m.rdev()),
                        mode,
                        uid,
                        gid,
                        mtime,
                        xattrs,
                    },
                );
            }
        }
        Ok(())
    }

    /// Checks if `out_dir` references a staged overlay upperdir handed back by
    /// `kiri-forge __run-step`.
    pub fn take_staged_upper(out_dir: &Path) -> Option<StagedUpper> {
        let meta_path = out_dir.join(STAGED_UPPER_META);
        let raw = fs::read(&meta_path).ok()?;
        let v: Value = serde_json::from_slice(&raw).ok()?;
        let upper_dir = PathBuf::from(v["upper"].as_str()?);
        let unpacked_root = PathBuf::from(v["unpacked_root"].as_str()?);
        upper_dir.is_dir().then_some(StagedUpper {
            upper_dir,
            unpacked_root,
        })
    }

    /// Removes `out_dir` and any unconsumed `.staged_upper` referenced by it.
    pub fn cleanup_out_and_staged(out_dir: &Path) {
        if let Some(staged) = take_staged_upper(out_dir) {
            force_remove_all(&staged.upper_dir);
        }
        force_remove_all(out_dir);
    }

    /// Adopts `upper_dir` into `unpacked_root/<entry_name>` in O(1) `rename`
    /// for `Ephemeral` or `Pipelined` execution without creating `.done` yet.
    pub fn adopt_staged_dir(
        unpacked_root: &Path,
        entry_name: &str,
        upper_dir: &Path,
    ) -> io::Result<(PathBuf, bool)> {
        create_private_dir(unpacked_root)?;
        let dst = unpacked_root.join(entry_name);
        if dst.exists() {
            force_remove_all(&dst);
        }
        let _ = fs::set_permissions(upper_dir, fs::Permissions::from_mode(0o755));
        strip_non_opaque_overlay_xattrs(upper_dir, OverlayXattrNs::Trusted);
        let has_wh = dir_contains_wh_marker(upper_dir);
        fs::rename(upper_dir, &dst)?;
        Ok((dst, has_wh))
    }

    /// Promotes a completed `Pipelined` unpacked directory into `<unpacked_root>/<hex>`
    /// atomically once its background tar worker has verified `diff_id`.
    pub fn finalize_pipelined_dir(unpacked_root: &Path, diff_id: &Digest, staged_dir: &Path) {
        if create_private_dir(unpacked_root).is_err() || !staged_dir.exists() {
            force_remove_all(staged_dir);
            return;
        }
        let _ = adopt_upper_dir(unpacked_root, diff_id, staged_dir, OverlayXattrNs::Trusted);
    }

    /// Adopts `upper_dir` into `unpacked_root/<hex>` for persistent reuse by
    /// subsequent `RUN` steps.
    pub fn adopt_upper_into_unpacked_root(
        unpacked_root: &Path,
        diff_id: &Digest,
        upper_dir: &Path,
    ) {
        if create_private_dir(unpacked_root).is_err() {
            force_remove_all(upper_dir);
            return;
        }
        if adopt_upper_dir(unpacked_root, diff_id, upper_dir, OverlayXattrNs::Trusted).is_err() {
            force_remove_all(upper_dir);
        }
    }

    /// Checks if `folder_path` holds a pre-built verified layer tar from `run_step`.
    pub fn take_prebuilt_step_tar(folder_path: &Path) -> Option<(PathBuf, Digest)> {
        let tar = folder_path.join(PREBUILT_TAR);
        let diff_file = folder_path.join(PREBUILT_DIFF_ID);
        if !tar.is_file() || !diff_file.is_file() {
            return None;
        }
        let text = fs::read_to_string(&diff_file).ok()?;
        let digest = Digest::parse(text.trim()).ok()?;
        Some((tar, digest))
    }

    /// Adopts `upper_dir` into `<store_root>/unpacked/<hex>` for direct reuse by
    /// subsequent `RUN` steps.
    pub fn adopt_upper_into_unpacked(store_root: &Path, diff_id: &Digest, upper_dir: &Path) {
        let root = if is_initial_userns_root() {
            store_root.join("unpacked")
        } else {
            force_remove_all(upper_dir);
            return;
        };
        let _ = create_private_dir(&root);
        let _ = adopt_upper_dir(&root, diff_id, upper_dir, OverlayXattrNs::Trusted);
    }

    fn adopt_upper_dir(
        unpacked_root: &Path,
        diff_id: &Digest,
        upper_dir: &Path,
        xattr_ns: OverlayXattrNs,
    ) -> io::Result<()> {
        let hex = diff_id.hex();
        let final_dir = unpacked_root.join(hex);
        let done_mark = unpacked_root.join(format!("{hex}.done"));
        let lock_file = File::create(unpacked_root.join(format!("{hex}.lock")))?;
        flock_exclusive(&lock_file, true)?;
        if final_dir.is_dir() && done_mark.is_file() {
            force_remove_all(upper_dir);
            return Ok(());
        }
        if final_dir.exists() {
            force_remove_all(&final_dir);
        }
        let _ = fs::set_permissions(upper_dir, fs::Permissions::from_mode(0o755));
        strip_non_opaque_overlay_xattrs(upper_dir, xattr_ns);
        let has_wh = dir_contains_wh_marker(upper_dir);
        fs::rename(upper_dir, &final_dir)?;
        let wh_mark = unpacked_root.join(format!("{hex}.wh"));
        if has_wh {
            let _ = fs::write(&wh_mark, b"1");
        } else {
            let _ = fs::remove_file(&wh_mark);
        }
        write_done_atomic(&done_mark, diff_id.as_str().as_bytes())
    }

    pub(super) fn dir_contains_wh_marker(dir: &Path) -> bool {
        let Ok(rd) = fs::read_dir(dir) else {
            return false;
        };
        for e in rd.flatten() {
            if e.file_name().as_bytes().starts_with(b".wh.") {
                return true;
            }
            if e.file_type().is_ok_and(|t| t.is_dir()) && dir_contains_wh_marker(&e.path()) {
                return true;
            }
        }
        false
    }

    pub(super) fn strip_non_opaque_overlay_xattrs(root: &Path, xattr_ns: OverlayXattrNs) {
        let Ok(c) = cstr_path(root) else { return };
        if let Ok(names) = list_xattr_names_nofollow(&c) {
            for name in names {
                let b = name.as_bytes();
                let keep = xattr_ns.keep_on_adopt(b);
                let strip = !keep
                    && (b.starts_with(b"trusted.overlay.") || b.starts_with(b"user.overlay."));
                if strip && let Ok(k) = CString::new(b) {
                    // SAFETY: valid CStrings.
                    unsafe { libc::lremovexattr(c.as_ptr(), k.as_ptr()) };
                }
            }
        }
        if let Ok(rd) = fs::read_dir(root) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    strip_non_opaque_overlay_xattrs(&e.path(), xattr_ns);
                }
            }
        }
    }

    /// Mounts a read-only `overlayfs` view of `layers` (using `<store>/unpacked/<hex>`)
    /// when running as root on Linux, unmounting automatically when `RootView` drops.
    pub fn mount_readonly_view(
        store: &LocalStore,
        layers: &[LayerId],
        work: &Path,
    ) -> Result<RootView, Error> {
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 || layers.is_empty() {
            return Err(Error::Unsupported(
                "direct overlay view requires root".into(),
            ));
        }
        let init_root = is_initial_userns_root();
        let unpacked_root = if init_root {
            store.root_path().join("unpacked")
        } else {
            store.root_path().join("unpacked-userns")
        };
        create_private_dir(&unpacked_root)?;

        let specs = resolve_layers_in_store(store, layers)?;
        let mut unpacked_dirs = Vec::with_capacity(specs.len());
        let mut any_wh = false;
        for s in &specs {
            let hex = s.diff_id.strip_prefix("sha256:").unwrap_or(&s.diff_id);
            let wh_marker_file = unpacked_root.join(format!("{hex}.wh")).is_file();
            if let Some(dir) = &s.unpacked_dir
                && dir.is_dir()
            {
                if s.has_wh || wh_marker_file || dir_contains_wh_marker(dir) {
                    any_wh = true;
                }
                unpacked_dirs.push((s.diff_id.clone(), dir.clone()));
            } else {
                let (dir, uwh) = unpack_layer_cached(&unpacked_root, s, !init_root)?;
                if s.has_wh || wh_marker_file || uwh {
                    any_wh = true;
                }
                unpacked_dirs.push((s.diff_id.clone(), dir));
            }
        }

        let holder = crate::private::dir(work, "kiri-forge-ovl-view")?;
        let merged = holder.join("merged");
        fs::create_dir_all(&merged)?;
        let empty = holder.join("empty");
        let mut ro_stage_holder: Option<PathBuf> = None;

        let mut lowers_top_first = Vec::with_capacity(unpacked_dirs.len() + 1);
        if any_wh {
            let store_tmp = store.root_path().join("tmp");
            create_private_dir(&store_tmp)?;
            let roview_dir = crate::private::dir(&store_tmp, "roview")?;
            let collapsed = roview_dir.join("root");
            fs::create_dir_all(&collapsed)?;
            let _ = fs::set_permissions(&collapsed, fs::Permissions::from_mode(0o755));
            for (_, dir) in &unpacked_dirs {
                if let Err(e) = apply_unpacked_tree_hardlink(dir, &collapsed) {
                    force_remove_all(&roview_dir);
                    force_remove_all(&holder);
                    return Err(Error::Io(e));
                }
            }
            fs::create_dir_all(&empty)?;
            lowers_top_first.push(collapsed.to_string_lossy().into_owned());
            lowers_top_first.push(empty.to_string_lossy().into_owned());
            ro_stage_holder = Some(roview_dir);
        } else {
            let mut seen = BTreeSet::new();
            for (d, dir) in unpacked_dirs.iter().rev() {
                if seen.insert(d.as_str()) {
                    lowers_top_first.push(dir.to_string_lossy().into_owned());
                }
            }
            if lowers_top_first.len() == 1 {
                fs::create_dir_all(&empty)?;
                lowers_top_first.push(empty.to_string_lossy().into_owned());
            }
        }

        if let Err(e) = mount_overlay_ro_paged(&merged, &lowers_top_first, !init_root) {
            force_remove_all(&holder);
            if let Some(st) = ro_stage_holder {
                force_remove_all(&st);
            }
            return Err(Error::Unsupported(format!(
                "direct overlay view unavailable: {e}"
            )));
        }
        let merged_cleanup = merged.clone();
        Ok(RootView::new(
            merged,
            Box::new(move || {
                let _ = umount_detach(&merged_cleanup);
                force_remove_all(&holder);
                if let Some(st) = ro_stage_holder {
                    force_remove_all(&st);
                }
            }),
        ))
    }

    // ---- Low-Level Linux Syscall & Xattr Helpers ----

    fn set_pdeathsig_kill() {
        // SAFETY: `PR_SET_PDEATHSIG` with `SIGKILL`.
        unsafe {
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
        }
    }

    fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` holds two `RawFd` slots.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` initialized two fresh owned descriptors.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn set_cloexec(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fcntl` on `fd`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fcntl` setting `FD_CLOEXEC`.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn write_byte(fd: RawFd, b: u8) -> io::Result<()> {
        let buf = [b];
        // SAFETY: writing 1 byte from stack buffer.
        if unsafe { libc::write(fd, buf.as_ptr().cast(), 1) } == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn read_byte(fd: RawFd) -> Option<u8> {
        let mut buf = [0u8; 1];
        // SAFETY: reading 1 byte into stack buffer.
        if unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) } == 1 {
            Some(buf[0])
        } else {
            None
        }
    }

    fn flock_exclusive(file: &File, block: bool) -> io::Result<()> {
        let op = if block {
            libc::LOCK_EX
        } else {
            libc::LOCK_EX | libc::LOCK_NB
        };
        loop {
            // SAFETY: valid file descriptor owned by `file`.
            if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    pub(super) fn parse_proc_fd_path(p: &Path) -> Option<RawFd> {
        let rest = p.to_str()?.strip_prefix("/proc/self/fd/")?;
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest.parse::<RawFd>().ok()
    }

    pub(super) fn reopen_fd_in_current_mntns(orig_fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: zeroed `stat` filled by `fstat` on a valid descriptor.
        let orig_st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(orig_fd, &mut st) != 0 {
                return Err(io::Error::last_os_error());
            }
            st
        };
        let host_path = fs::read_link(format!("/proc/self/fd/{orig_fd}"))?;
        if !host_path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inherited bind descriptor has non-absolute path",
            ));
        }

        // Open `/` first in the current mount namespace, then walk every normal
        // component with `O_PATH | O_NOFOLLOW` so no symlink swap can divert it.
        let root_fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `root_fd` is a newly created descriptor owned exclusively here.
        let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };

        let parts: Vec<&OsStr> = host_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        for (idx, part) in parts.iter().enumerate() {
            let comp_c = CString::new(part.as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
            let is_last = idx + 1 == parts.len();
            let flags = libc::O_PATH
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | if is_last { 0 } else { libc::O_DIRECTORY };
            // SAFETY: valid parent fd and NUL-terminated component name.
            let next = unsafe { libc::openat(cur.as_raw_fd(), comp_c.as_ptr(), flags) };
            if next < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `next` is a newly opened descriptor owned exclusively here.
            cur = unsafe { OwnedFd::from_raw_fd(next) };
        }

        // SAFETY: zeroed `stat` filled by `fstat` on `cur`.
        let new_st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(cur.as_raw_fd(), &mut st) != 0 {
                return Err(io::Error::last_os_error());
            }
            st
        };
        if new_st.st_dev != orig_st.st_dev
            || new_st.st_ino != orig_st.st_ino
            || (new_st.st_mode & libc::S_IFMT) != (orig_st.st_mode & libc::S_IFMT)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bind mount source changed concurrently",
            ));
        }
        Ok(cur)
    }

    fn cstr_path(p: &Path) -> io::Result<CString> {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn sys_mount(
        src: &CStr,
        target: &CStr,
        fstype: &CStr,
        flags: libc::c_ulong,
        data: Option<&CStr>,
    ) -> io::Result<()> {
        // SAFETY: all pointers are valid NUL-terminated strings or null.
        let r = unsafe {
            libc::mount(
                src.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                data.map_or(std::ptr::null(), |d| d.as_ptr().cast()),
            )
        };
        if r != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn remount_private_root() -> io::Result<()> {
        // SAFETY: valid NUL-terminated `"/"` and null pointers for propagation change.
        let r = unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if r != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn remount_bind_one(
        target: &CStr,
        read_only: bool,
        extra_flags: libc::c_ulong,
        mountinfo_cache: Option<&str>,
    ) -> io::Result<()> {
        const ST_SYNCHRONOUS_BIT: libc::c_ulong = 16;
        const ST_NOATIME_BIT: libc::c_ulong = 1024;
        const ST_NODIRATIME_BIT: libc::c_ulong = 2048;
        const ST_RELATIME_BIT: libc::c_ulong = 4096;
        const ST_NOSYMFOLLOW_BIT: libc::c_ulong = 8192;
        const MS_NOSYMFOLLOW_BIT: libc::c_ulong = 256;

        // Preserve locked per-mount flags (`nosuid`, `nodev`, `noexec`, `readonly`,
        // `noatime`, `nodiratime`, `relatime`, `strictatime`, `sync`, `nosymfollow`)
        // from both `statvfs` and `/proc/self/mountinfo` so unprivileged userns
        // `MS_REMOUNT` never fails with `EPERM` (`MNT_LOCK_ATIME`, etc.), while
        // keeping writable non-read-only binds (`ssh`) writable.
        let mut keep: libc::c_ulong = 0;
        let mut has_noatime = false;
        let mut has_relatime = false;
        let mut has_strictatime = false;
        // SAFETY: valid zeroed `statvfs` and CString path.
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(target.as_ptr(), &mut st) == 0 {
                if st.f_flag & libc::ST_NOSUID != 0 {
                    keep |= libc::MS_NOSUID;
                }
                if st.f_flag & libc::ST_NODEV != 0 {
                    keep |= libc::MS_NODEV;
                }
                if st.f_flag & libc::ST_NOEXEC != 0 {
                    keep |= libc::MS_NOEXEC;
                }
                if read_only || (st.f_flag & libc::ST_RDONLY != 0) {
                    keep |= libc::MS_RDONLY;
                }
                if st.f_flag & ST_SYNCHRONOUS_BIT != 0 {
                    keep |= libc::MS_SYNCHRONOUS;
                }
                if st.f_flag & ST_NOATIME_BIT != 0 {
                    keep |= libc::MS_NOATIME;
                    has_noatime = true;
                }
                if st.f_flag & ST_NODIRATIME_BIT != 0 {
                    keep |= libc::MS_NODIRATIME;
                }
                if st.f_flag & ST_RELATIME_BIT != 0 {
                    keep |= libc::MS_RELATIME;
                    has_relatime = true;
                }
                if st.f_flag & ST_NOSYMFOLLOW_BIT != 0 {
                    keep |= MS_NOSYMFOLLOW_BIT;
                }
            }
        }

        let owned_mi;
        let mi = match mountinfo_cache {
            Some(s) => s,
            None => {
                owned_mi = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                &owned_mi
            }
        };
        if let Ok(target_s) = target.to_str() {
            let p = Path::new(target_s);
            let p_canon = p.canonicalize().ok();
            if let Some(opts) = parse_mountinfo_options_for_target(mi, p, p_canon.as_deref()) {
                if read_only || opts.ro {
                    keep |= libc::MS_RDONLY;
                }
                if opts.nosuid {
                    keep |= libc::MS_NOSUID;
                }
                if opts.nodev {
                    keep |= libc::MS_NODEV;
                }
                if opts.noexec {
                    keep |= libc::MS_NOEXEC;
                }
                if opts.synchronous {
                    keep |= libc::MS_SYNCHRONOUS;
                }
                if opts.noatime {
                    keep |= libc::MS_NOATIME;
                    has_noatime = true;
                }
                if opts.nodiratime {
                    keep |= libc::MS_NODIRATIME;
                }
                if opts.relatime && !has_noatime {
                    keep |= libc::MS_RELATIME;
                    has_relatime = true;
                }
                if opts.strictatime {
                    has_strictatime = true;
                }
                if opts.nosymfollow {
                    keep |= MS_NOSYMFOLLOW_BIT;
                }
            }
        }
        if has_strictatime && !has_noatime && !has_relatime {
            keep |= libc::MS_STRICTATIME;
        }

        let ro_bit = if read_only { libc::MS_RDONLY } else { 0 };
        let flags = libc::MS_BIND | libc::MS_REMOUNT | ro_bit | keep | extra_flags;
        let try_mount = |fl: libc::c_ulong| -> io::Result<()> {
            // SAFETY: valid `target` CString.
            let r = unsafe {
                libc::mount(
                    std::ptr::null(),
                    target.as_ptr(),
                    std::ptr::null(),
                    fl,
                    std::ptr::null(),
                )
            };
            if r == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        match try_mount(flags) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                // Retry stripping optional flags not recognized by older kernels (`nosymfollow` < 5.10,
                // or `strictatime` if combined unexpectedly) while keeping `MS_RDONLY` and locked atime bits.
                let without_symfollow = flags & !MS_NOSYMFOLLOW_BIT;
                if without_symfollow != flags
                    && let Ok(()) = try_mount(without_symfollow)
                {
                    return Ok(());
                }
                let without_opt = without_symfollow & !libc::MS_STRICTATIME;
                if without_opt != without_symfollow {
                    try_mount(without_opt)
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }

    fn remount_bind_recursive(
        root_path: &Path,
        read_only: bool,
        extra_flags: libc::c_ulong,
    ) -> io::Result<()> {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let root_canon = root_path.canonicalize().ok();
        let targets = parse_mountinfo_targets(&mountinfo, root_path, root_canon.as_deref());
        for mp in targets {
            let c = cstr_path(&mp)?;
            remount_bind_one(&c, read_only, extra_flags, Some(&mountinfo))?;
        }
        Ok(())
    }

    fn umount_detach(target: &Path) -> io::Result<()> {
        let c = cstr_path(target)?;
        // SAFETY: valid CString path.
        if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn is_statvfs_ro(path: &Path) -> bool {
        let Ok(c) = cstr_path(path) else {
            return false;
        };
        // SAFETY: valid zeroed `statvfs`.
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            libc::statvfs(c.as_ptr(), &mut st) == 0 && (st.f_flag & libc::ST_RDONLY) != 0
        }
    }

    #[allow(clippy::unnecessary_cast)]
    fn bring_loopback_up() -> io::Result<()> {
        // SAFETY: creating DGRAM socket.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh owned fd.
        let sock = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: valid zeroed `ifreq`.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (d, &s) in req.ifr_name.iter_mut().zip(b"lo\0") {
            *d = s as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        // SAFETY: valid `SIOCSIFFLAGS` ioctl on `sock`.
        if unsafe {
            libc::ioctl(
                sock.as_fd().as_raw_fd(),
                libc::SIOCSIFFLAGS as libc::Ioctl,
                &req,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn lchown_best_effort(path: &Path, uid: u32, gid: u32) {
        if let Ok(c) = cstr_path(path) {
            // SAFETY: valid CString path.
            unsafe {
                libc::lchown(c.as_ptr(), uid, gid);
            }
        }
    }

    fn set_mtime_nofollow(path: &Path, secs: i64) {
        let Ok(c) = cstr_path(path) else { return };
        let times = [
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
        ];
        // SAFETY: valid CString path and 2-element `timespec` array.
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            );
        }
    }

    fn same_inode(a: &Path, b: &Path) -> bool {
        match (a.symlink_metadata(), b.symlink_metadata()) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }

    fn is_internal_overlay_xattr(name: &[u8]) -> bool {
        name.starts_with(b"trusted.overlay.")
            || name.starts_with(b"user.overlay.")
            || name == b"security.selinux"
            || name.starts_with(b"user.kiri.")
    }

    fn set_xattr_nofollow(path: &Path, key: &CStr, val: &[u8]) -> io::Result<()> {
        let c = cstr_path(path)?;
        // SAFETY: valid CStrings and byte buffer.
        if unsafe { libc::lsetxattr(c.as_ptr(), key.as_ptr(), val.as_ptr().cast(), val.len(), 0) }
            != 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn apply_xattrs_nofollow(path: &Path, xattrs: &[(String, Vec<u8>)]) {
        for (k, v) in xattrs {
            if let Ok(kc) = CString::new(k.as_bytes()) {
                let _ = set_xattr_nofollow(path, &kc, v);
            }
        }
    }

    fn has_opaque_xattr(path: &Path) -> bool {
        let Ok(c) = cstr_path(path) else {
            return false;
        };
        for key in [c"trusted.overlay.opaque", c"user.overlay.opaque"] {
            let mut buf = [0u8; 2];
            // SAFETY: valid CStrings and 2-byte buffer.
            let n = unsafe {
                libc::lgetxattr(c.as_ptr(), key.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
            };
            if n == 1 && buf[0] == b'y' {
                return true;
            }
        }
        false
    }

    fn has_whiteout_xattr(path: &Path, xattr_ns: OverlayXattrNs) -> bool {
        let Ok(c) = cstr_path(path) else {
            return false;
        };
        let keys: &[&CStr] = match xattr_ns {
            OverlayXattrNs::Trusted => &[c"trusted.overlay.whiteout"],
            OverlayXattrNs::User => &[c"user.overlay.whiteout"],
            OverlayXattrNs::Any => &[c"trusted.overlay.whiteout", c"user.overlay.whiteout"],
        };
        for key in keys {
            // SAFETY: null buffer queries presence/length of xattr.
            let n = unsafe { libc::lgetxattr(c.as_ptr(), key.as_ptr(), std::ptr::null_mut(), 0) };
            if n >= 0 {
                return true;
            }
        }
        false
    }

    fn list_xattr_names_nofollow(c_path: &CStr) -> io::Result<Vec<String>> {
        // SAFETY: null buffer queries list length.
        let len = unsafe { libc::llistxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOTSUP | libc::EPERM | libc::EACCES)
            ) {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: `buf` has `len` bytes.
        let got = unsafe { libc::llistxattr(c_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if got <= 0 {
            return Ok(Vec::new());
        }
        buf.truncate(got as usize);
        Ok(buf
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect())
    }

    /// Reads xattrs of `path` returning `(is_opaque, has_redirect, kept_sorted_xattrs)`.
    #[allow(clippy::type_complexity)]
    fn inspect_entry_xattrs(
        path: &Path,
        xattr_ns: OverlayXattrNs,
    ) -> Result<(bool, bool, Vec<(String, Vec<u8>)>), Error> {
        let c = cstr_path(path)?;
        let names = list_xattr_names_nofollow(&c)?;
        let mut opaque = false;
        let mut redirect = false;
        let mut kept = Vec::new();

        for name in names {
            let Ok(k) = CString::new(name.as_bytes()) else {
                continue;
            };
            // SAFETY: null buffer queries value length.
            let sz = unsafe { libc::lgetxattr(c.as_ptr(), k.as_ptr(), std::ptr::null_mut(), 0) };
            if sz < 0 {
                continue;
            }
            let mut val = vec![0u8; sz as usize];
            // SAFETY: `val` has `sz` bytes.
            let got = unsafe {
                libc::lgetxattr(c.as_ptr(), k.as_ptr(), val.as_mut_ptr().cast(), val.len())
            };
            if got < 0 {
                continue;
            }
            val.truncate(got as usize);

            if xattr_ns.is_opaque(&name) && val.as_slice() == b"y" {
                opaque = true;
                continue;
            }
            if xattr_ns.is_redirect(&name) && !val.is_empty() {
                redirect = true;
                continue;
            }
            if is_internal_overlay_xattr(name.as_bytes()) {
                continue;
            }
            kept.push((name, val));
        }
        kept.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((opaque, redirect, kept))
    }

    fn copy_user_xattrs(src: &Path, dst: &Path) {
        if let Ok((_, _, xattrs)) = inspect_entry_xattrs(src, OverlayXattrNs::Any) {
            apply_xattrs_nofollow(dst, &xattrs);
        }
    }

    fn copy_dir_contents(src: &Path, dst: &Path) -> io::Result<()> {
        for e in fs::read_dir(src)? {
            let e = e?;
            let sp = e.path();
            let dp = dst.join(e.file_name());
            let m = sp.symlink_metadata()?;
            let ft = m.file_type();
            if ft.is_dir() {
                fs::create_dir_all(&dp)?;
                copy_dir_contents(&sp, &dp)?;
                lchown_best_effort(&dp, m.uid(), m.gid());
                let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(m.mode() & 0o7777));
                copy_user_xattrs(&sp, &dp);
                set_mtime_nofollow(&dp, m.mtime());
            } else if ft.is_symlink() {
                let _ = fs::remove_file(&dp);
                std::os::unix::fs::symlink(fs::read_link(&sp)?, &dp)?;
                lchown_best_effort(&dp, m.uid(), m.gid());
                copy_user_xattrs(&sp, &dp);
                set_mtime_nofollow(&dp, m.mtime());
            } else if ft.is_file() {
                fs::copy(&sp, &dp)?;
                lchown_best_effort(&dp, m.uid(), m.gid());
                let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(m.mode() & 0o7777));
                copy_user_xattrs(&sp, &dp);
                set_mtime_nofollow(&dp, m.mtime());
            }
        }
        Ok(())
    }

    fn clear_dir_contents(dir: &Path) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            force_remove_all(&e.path());
        }
    }

    /// Removes `path` recursively, making `0o555`/`0o000` directories writable
    /// first if `remove_dir_all` hits `PermissionDenied` in rootless mode.
    pub fn force_remove_all(path: &Path) {
        let Ok(m) = path.symlink_metadata() else {
            return;
        };
        if !m.is_dir() {
            let _ = fs::remove_file(path);
            return;
        }
        if fs::remove_dir_all(path).is_ok() {
            return;
        }
        make_tree_writable(path);
        let _ = fs::remove_dir_all(path);
    }

    fn make_tree_writable(dir: &Path) {
        if let Ok(m) = dir.symlink_metadata()
            && m.is_dir()
        {
            let _ =
                fs::set_permissions(dir, fs::Permissions::from_mode((m.mode() & 0o7777) | 0o700));
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    make_tree_writable(&e.path());
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    SandboxStepEnv, StagedUpper, adopt_staged_dir, adopt_upper_into_unpacked,
    adopt_upper_into_unpacked_root, finalize_pipelined_dir, force_remove_all,
    is_initial_userns_root, mount_readonly_view, run_step, serve, take_prebuilt_step_tar,
    take_staged_upper, write_overlay_upper_tar,
};

#[cfg(test)]
mod tests {
    use super::portable::*;
    use std::fs::{self, File};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct ScratchDir(PathBuf);
    impl ScratchDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "kf-sb-test-{name}-{}-{}",
                std::process::id(),
                crate::private::random_hex(4)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn initial_userns_root_and_staged_upper_gating() {
        let full_caps = "Name:\tsh\nUid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n";
        let no_caps = "CapEff:\t0000000000000000\n";
        let full_uid_map = "         0          0 4294967295\n";
        let outer_userns_map = "         0       1000          1\n";

        // Initial userns real root -> true (C1+H9)
        assert!(parse_initial_userns_root(0, full_uid_map, full_caps));
        // UID 0 inside outer rootless Docker/Podman userns -> false (H9)
        assert!(!parse_initial_userns_root(0, outer_userns_map, full_caps));
        // UID 0 without CAP_SYS_ADMIN / CAP_MKNOD -> false (H9)
        assert!(!parse_initial_userns_root(0, full_uid_map, no_caps));
        // Unprivileged user -> false
        assert!(!parse_initial_userns_root(1000, full_uid_map, full_caps));

        // `.staged_upper.json` ONLY allowed when overlay + !in_userns + initial userns root (C1+H1)
        assert!(should_stage_upper_outside_userns(true, false, true));
        assert!(!should_stage_upper_outside_userns(true, false, false));
        assert!(!should_stage_upper_outside_userns(true, true, true));
        assert!(!should_stage_upper_outside_userns(true, true, false));
        assert!(!should_stage_upper_outside_userns(false, false, true));
    }

    #[test]
    fn parse_mountinfo_targets_finds_submounts_and_unescapes() {
        let mountinfo = "\
22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw
26 25 0:23 / /sys/kernel/security rw,nosuid,nodev,noexec - securityfs securityfs rw
27 25 0:24 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw
28 22 0:25 / /sysroot rw,relatime - ext4 /dev/sdb1 rw
29 22 0:26 / /tmp/my\\040bind rw,relatime - tmpfs tmpfs rw
30 29 0:27 / /tmp/my\\040bind/nested\\011sub rw,relatime - tmpfs tmpfs rw
";
        let sys_targets = parse_mountinfo_targets(mountinfo, std::path::Path::new("/sys"), None);
        assert_eq!(
            sys_targets,
            vec![
                PathBuf::from("/sys/kernel/security"),
                PathBuf::from("/sys/fs/cgroup"),
                PathBuf::from("/sys"),
            ]
        );
        let bind_targets =
            parse_mountinfo_targets(mountinfo, std::path::Path::new("/tmp/my bind"), None);
        assert_eq!(
            bind_targets,
            vec![
                PathBuf::from("/tmp/my bind/nested\tsub"),
                PathBuf::from("/tmp/my bind"),
            ]
        );
    }

    #[test]
    fn ensure_confined_mountpoint_rejects_root_symlink_and_type_mismatch() {
        let dir = ScratchDir::new("h8");
        let root = &dir.0;
        let mut stubs = Vec::new();

        // Container root itself (or traversal back to `/`) must be refused (H8).
        for p in ["/", "/.", "/../.."] {
            assert!(
                ensure_confined_mountpoint_inner(root, p, true, &mut stubs).is_err(),
                "expected {p:?} to be rejected"
            );
        }

        // Symlink resolving back to container root (`/escape -> /`) must be refused (H8).
        symlink("/", root.join("escape")).unwrap();
        let err = ensure_confined_mountpoint_inner(root, "/escape", true, &mut stubs).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // File target with want_dir=true -> ENOTDIR (H8).
        fs::create_dir_all(root.join("etc")).unwrap();
        File::create(root.join("etc/passwd")).unwrap();
        let err =
            ensure_confined_mountpoint_inner(root, "/etc/passwd", true, &mut stubs).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

        // Directory target (and symlink to directory) with want_dir=false -> EISDIR (H8).
        fs::create_dir_all(root.join("etc/dir")).unwrap();
        let err =
            ensure_confined_mountpoint_inner(root, "/etc/dir", false, &mut stubs).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR));
        symlink("/etc/dir", root.join("etc/linkdir")).unwrap();
        let err = ensure_confined_mountpoint_inner(root, "/etc/linkdir", false, &mut stubs)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR));

        // Valid missing nested file target succeeds and records stubs.
        let ok_file =
            ensure_confined_mountpoint_inner(root, "/run/secrets/api_key", false, &mut stubs)
                .unwrap();
        assert!(ok_file.is_file());
    }

    #[test]
    fn resolve_user_from_files_handles_trailing_colon() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1001:2002:Alice:/home/alice:/bin/sh\n";
        let group = "root:x:0:\nusers:x:2002:\nwheel:x:3003:alice\ndev:x:4004:bob,alice\n";

        assert_eq!(
            resolve_user_from_files("", passwd, group).unwrap(),
            (0, 0, vec![0])
        );
        assert_eq!(
            resolve_user_from_files("1001:", passwd, group).unwrap(),
            (1001, 2002, vec![2002, 3003, 4004])
        );
        assert_eq!(
            resolve_user_from_files("alice:", passwd, group).unwrap(),
            (1001, 2002, vec![2002, 3003, 4004])
        );
        assert_eq!(
            resolve_user_from_files("alice:wheel", passwd, group).unwrap(),
            (1001, 3003, vec![3003])
        );
        assert_eq!(
            resolve_user_from_files("5555:", passwd, group).unwrap(),
            (5555, 0, vec![0])
        );
    }

    #[test]
    fn resolv_conf_strips_comments_before_stub_detection() {
        let commented = "# nameserver 127.0.0.53\nnameserver 9.9.9.9\nsearch example.com\n";
        let real = "nameserver 8.8.8.8\nsearch corp.internal\n";
        assert_eq!(resolv_conf_nameservers(commented), vec!["9.9.9.9"]);
        let out_none_nonstub =
            resolv_conf_for_network(commented, Some(real), crate::ports::Network::None);
        assert!(out_none_nonstub.contains("nameserver 9.9.9.9"), "{out_none_nonstub}");
        assert!(!out_none_nonstub.contains("8.8.8.8"), "{out_none_nonstub}");

        let stub = "nameserver 127.0.0.53 # systemd-resolved stub\nsearch corp.internal\n";
        assert_eq!(resolv_conf_nameservers(stub), vec!["127.0.0.53"]);
        let out_stub = resolv_conf_for_network(stub, Some(real), crate::ports::Network::None);
        assert!(out_stub.contains("nameserver 8.8.8.8"), "{out_stub}");
        assert!(out_stub.contains("search corp.internal"), "{out_stub}");

        let out_default =
            resolv_conf_for_network(stub, Some(real), crate::ports::Network::Default);
        assert!(out_default.contains("127.0.0.53"), "{out_default}");

        let fallback = resolv_conf_for_network("", None, crate::ports::Network::Default);
        assert!(fallback.contains("1.1.1.1"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_write_overlay_upper_tar_preserves_0000_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = ScratchDir::new("upper0000");
        let upper = dir.0.join("upper");
        fs::create_dir_all(&upper).unwrap();
        let secret = upper.join("shadow-0000");
        fs::write(&secret, b"secret-data\n").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        let tar_out = dir.0.join("upper.tar");
        let mut f = File::create(&tar_out).unwrap();
        let res = super::linux::write_overlay_upper_tar(&upper, &mut f);
        let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o600));
        // If running as non-root outside userns, reading mode 0000 on host fails with PermissionDenied
        // (proving why C1+H1 archives inside userns!); as root it must succeed and preserve 0000.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            res.unwrap();
            let bytes = fs::read(&tar_out).unwrap();
            let mut ar = tar::Archive::new(bytes.as_slice());
            let mut entries = ar.entries().unwrap();
            let entry = entries.next().unwrap().unwrap();
            assert_eq!(entry.header().mode().unwrap() & 0o777, 0o000);
        } else {
            assert!(res.is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_roview_detects_wh_markers_and_applies_whiteout() {
        use crate::ports::{Digest, LayerStore as _};
        use crate::standalone::LocalStore;

        let dir = ScratchDir::new("roview-wh");
        let wh_tree = dir.0.join("wh-check");
        fs::create_dir_all(wh_tree.join("sub")).unwrap();
        assert!(!super::linux::dir_contains_wh_marker(&wh_tree));
        fs::write(wh_tree.join("sub/.wh.secret"), b"").unwrap();
        assert!(super::linux::dir_contains_wh_marker(&wh_tree));

        // Build two OCI layers: layer0 creates `keep.txt` and `removed.txt`,
        // layer1 whites out `removed.txt` via `.wh.removed.txt`.
        let make_tar = |files: &[(&str, &[u8])]| {
            let mut b = tar::Builder::new(Vec::new());
            for (name, body) in files {
                let mut h = tar::Header::new_ustar();
                h.set_mode(0o644);
                h.set_size(body.len() as u64);
                h.set_mtime(1_700_000_000);
                h.set_cksum();
                b.append_data(&mut h, name, *body).unwrap();
            }
            b.into_inner().unwrap()
        };

        let store = LocalStore::open(&dir.0.join("store")).unwrap();
        let t0 = make_tar(&[("keep.txt", b"stay"), ("removed.txt", b"gone")]);
        let d0 = Digest::of(&t0);
        let l0 = store
            .import_layer(&d0, &mut |out| {
                out.write_all(&t0)?;
                Ok(())
            })
            .unwrap();
        let t1 = make_tar(&[(".wh.removed.txt", b"")]);
        let d1 = Digest::of(&t1);
        let l1 = store
            .import_layer(&d1, &mut |out| {
                out.write_all(&t1)?;
                Ok(())
            })
            .unwrap();

        let view = store.root_view(&[l0, l1], &[], &dir.0).unwrap();
        if let Some(tree) = view.tree() {
            assert_eq!(tree.read_file("keep.txt").unwrap(), b"stay");
            assert!(
                tree.lookup("removed.txt").is_none(),
                "whiteout must hide removed.txt"
            );
            assert!(
                tree.lookup(".wh.removed.txt").is_none(),
                "whiteout marker .wh.removed.txt must NEVER be exposed in root_view"
            );
        } else {
            assert_eq!(fs::read(view.path().join("keep.txt")).unwrap(), b"stay");
            assert!(
                !view.path().join("removed.txt").exists(),
                "whiteout must hide removed.txt"
            );
            assert!(
                !view.path().join(".wh.removed.txt").exists(),
                "whiteout marker .wh.removed.txt must NEVER be exposed in root_view"
            );
        }
    }

    #[test]
    fn parse_mountinfo_options_preserves_atime_sync_and_nosymfollow() {
        let mountinfo = "\
22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
29 22 0:26 / /home rw,nosuid,nodev,noatime,nodiratime - ext4 /dev/sdb1 rw
30 29 0:27 / /home/alice/mnt\\040bind ro,nosuid,nodev,noexec,strictatime,sync,nosymfollow - ext4 /dev/sdc1 rw
";
        // Nested host subdir under `/home` inherits `/home`'s locked atime/nosuid/nodev flags (H-P2-1).
        let sub_opts = parse_mountinfo_options_for_target(
            mountinfo,
            std::path::Path::new("/home/alice/project"),
            None,
        )
        .unwrap();
        assert_eq!(
            sub_opts,
            MountOptFlags {
                nosuid: true,
                nodev: true,
                noatime: true,
                nodiratime: true,
                ..MountOptFlags::default()
            }
        );

        // Escaped exact bind target parses `ro`, `noexec`, `strictatime`, `sync`, `nosymfollow`.
        let bind_opts = parse_mountinfo_options_for_target(
            mountinfo,
            std::path::Path::new("/home/alice/mnt bind/sub"),
            None,
        )
        .unwrap();
        assert_eq!(
            bind_opts,
            MountOptFlags {
                ro: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                strictatime: true,
                synchronous: true,
                nosymfollow: true,
                ..MountOptFlags::default()
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unshare_flags_defer_newpid_and_ssh_proxy_wakes_with_0000_socket() {
        use std::os::unix::fs::PermissionsExt as _;

        // C-P2-1: initial namespace setup flags MUST omit CLONE_NEWPID so parallel unpack workers
        // cannot terminate PID 1 of the container PID namespace before `pid1 = fork()`.
        for (userns, net_none) in [(false, false), (false, true), (true, false), (true, true)] {
            let flags = super::linux::container_setup_unshare_flags(userns, net_none);
            assert_eq!(flags & libc::CLONE_NEWPID, 0);
            assert_ne!(flags & libc::CLONE_NEWNS, 0);
        }

        // M-P2-1: SshProxyGuard wakes & joins via self-pipe + poll even if socket becomes 0000 (chowned in subuid).
        let dir = ScratchDir::new("ssh-pipe-wake");
        let upstream = dir.0.join("upstream.sock");
        let _up_listener = std::os::unix::net::UnixListener::bind(&upstream).unwrap();
        let sock_dir = dir.0.join("priv");
        let listen_sock = sock_dir.join("a.sock");
        let (shut_w, jh) =
            super::linux::spawn_filtered_ssh_listener(upstream, listen_sock.clone()).unwrap();
        fs::set_permissions(&listen_sock, fs::Permissions::from_mode(0o000)).unwrap();

        let guard = super::linux::SshProxyGuard {
            wakeup_writes: vec![shut_w],
            threads: vec![jh],
            sockets: vec![(listen_sock.clone(), sock_dir.clone())],
        };
        // Explicit drop must return promptly without connecting to `0000` socket.
        drop(guard);
        assert!(!listen_sock.exists());
        assert!(!sock_dir.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_and_reopen_inherited_proc_fd_verifies_inode_and_rejects_swap() {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;

        assert_eq!(super::linux::parse_proc_fd_path(std::path::Path::new("/proc/self/fd/4")), Some(4));
        assert_eq!(super::linux::parse_proc_fd_path(std::path::Path::new("/proc/self/fd/42")), Some(42));
        assert_eq!(super::linux::parse_proc_fd_path(std::path::Path::new("/proc/self/fd/")), None);
        assert_eq!(super::linux::parse_proc_fd_path(std::path::Path::new("/proc/self/fd/4/sub")), None);
        assert_eq!(super::linux::parse_proc_fd_path(std::path::Path::new("/tmp/foo")), None);

        let dir = ScratchDir::new("reopen-fd");
        let file = dir.0.join("src.txt");
        fs::write(&file, b"hello").unwrap();
        let f_c = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid CString path.
        let raw = unsafe { libc::open(f_c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert!(raw >= 0);
        // SAFETY: newly opened fd.
        let orig = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };

        let reopened = super::linux::reopen_fd_in_current_mntns(orig.as_raw_fd()).unwrap();
        assert_ne!(reopened.as_raw_fd(), orig.as_raw_fd());

        // Replace `src.txt` with a different inode at a symlink or new file: reopen must fail.
        fs::remove_file(&file).unwrap();
        fs::write(&file, b"swapped").unwrap();
        let err = super::linux::reopen_fd_in_current_mntns(orig.as_raw_fd()).unwrap_err();
        assert!(
            matches!(err.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData),
            "unexpected error for swapped/unlinked inode: {err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn overlay_xattr_ns_ignores_foreign_opaque_and_unpack_avoids_dual_xattrs() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = ScratchDir::new("ovl-ns");
        let upper = dir.0.join("upper");
        let etc_nginx = upper.join("etc/nginx");
        fs::create_dir_all(&etc_nginx).unwrap();
        let dir_c = std::ffi::CString::new(etc_nginx.as_os_str().as_bytes()).unwrap();

        // Simulate `user.overlay.opaque=y` copied up from a lowerdir during a root (`Trusted`) overlayfs run.
        let rc = unsafe {
            libc::lsetxattr(
                dir_c.as_ptr(),
                c"user.overlay.opaque".as_ptr(),
                b"y".as_ptr().cast(),
                1,
                0,
            )
        };
        if rc == 0 {
            let tar_out = dir.0.join("trusted.tar");
            super::linux::build_tar_from_overlay_upper(
                &upper,
                &tar_out,
                super::linux::OverlayXattrNs::Trusted,
            )
            .unwrap();
            let bytes = fs::read(&tar_out).unwrap();
            let mut ar = tar::Archive::new(bytes.as_slice());
            let names: Vec<String> = ar
                .entries()
                .unwrap()
                .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
                .collect();
            assert!(
                !names.iter().any(|n| n.ends_with(".wh..wh..opq")),
                "Trusted mode must not emit .wh..wh..opq from foreign user.overlay.opaque: {names:?}"
            );

            // Stripping in Trusted mode drops foreign `user.overlay.opaque`.
            super::linux::strip_non_opaque_overlay_xattrs(
                &upper,
                super::linux::OverlayXattrNs::Trusted,
            );
            let sz = unsafe {
                libc::lgetxattr(
                    dir_c.as_ptr(),
                    c"user.overlay.opaque".as_ptr(),
                    std::ptr::null_mut(),
                    0,
                )
            };
            assert!(sz < 0, "expected user.overlay.opaque to be stripped in Trusted mode");
        }

        // Verify `unpack_tar_into_dir` never writes both `trusted.overlay.opaque` and `user.overlay.opaque`.
        let mut tar_b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(0);
        h.set_cksum();
        tar_b
            .append_data(&mut h, "etc/nginx/.wh..wh..opq", std::io::empty())
            .unwrap();
        let tar_bytes = tar_b.into_inner().unwrap();
        let opq_tar = dir.0.join("opq.tar");
        fs::write(&opq_tar, &tar_bytes).unwrap();
        let unpacked = dir.0.join("unpacked");
        fs::create_dir_all(&unpacked).unwrap();
        // SAFETY: `geteuid` has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        let _ = super::linux::unpack_tar_into_dir(&opq_tar, &unpacked, !is_root).unwrap();
        let unpacked_c = std::ffi::CString::new(
            unpacked.join("etc/nginx").as_os_str().as_bytes(),
        )
        .unwrap();
        // SAFETY: valid CString paths.
        let has_trusted = unsafe {
            libc::lgetxattr(
                unpacked_c.as_ptr(),
                c"trusted.overlay.opaque".as_ptr(),
                std::ptr::null_mut(),
                0,
            ) >= 0
        };
        // SAFETY: valid CString paths.
        let has_user = unsafe {
            libc::lgetxattr(
                unpacked_c.as_ptr(),
                c"user.overlay.opaque".as_ptr(),
                std::ptr::null_mut(),
                0,
            ) >= 0
        };
        assert!(!(has_trusted && has_user), "must never set both trusted and user opaque xattrs");

        assert!(super::linux::OverlayXattrNs::Trusted.is_opaque("trusted.overlay.opaque"));
        assert!(!super::linux::OverlayXattrNs::Trusted.is_opaque("user.overlay.opaque"));
        assert!(super::linux::OverlayXattrNs::User.is_opaque("user.overlay.opaque"));
        assert!(!super::linux::OverlayXattrNs::User.is_opaque("trusted.overlay.opaque"));
    }
}
