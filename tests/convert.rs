//! The converter against `golden/vectors/convert.json`: BuildKit
//! v0.33.1's own Dockerfile2LLB run on the same Dockerfiles and options.
//!
//! Five things are scored apart: the result image config (`image`), the
//! steps (`ops`, through the mapping below), the error text and locations
//! (`errors`), the lint warnings (`lint`) and the base images looked up
//! (`resolved`).
//!
//! The vectors hold LLB; the plan holds steps. Both sides are mapped to the
//! same chains: from the result back to its root, one entry per op, with
//! every source (a copied stage, a mounted stage) as a chain of its own.
//! What is compared per op:
//! - image sources: identifier and description; the local context: its
//!   attrs except the random `local.unique`; http and git sources: the
//!   identifier, description and the attrs listed in `source_attrs`;
//! - exec: meta args, env, cwd, user and proxy env, network, security,
//!   secret env, devices, every mount (dest, type, selector, readonly,
//!   output, cache/secret/ssh/tmpfs options, and what is mounted) and the
//!   description;
//! - file: every action with all its fields, the source of each copy, the
//!   description and progress group (ids masked);
//! - merge: both inputs, description and progress group.
//!
//! Not compared: op `platform` and `constraints` (the plan has one platform
//! per stage, checked through the image config), exec `removeMountStubsRecursive`
//! (always set by the frontend), op digests and op order in the list (the
//! chains compare the graph itself), git `knownsshhosts` (a network
//! keyscan result baked into the vectors) and `git.authheadersecret` /
//! `git.authtokensecret` (constant secret names the fetcher, not the plan,
//! decides).

#[path = "dockerfile_common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::io::Write;

use kiri_forge::convert::{self, image::json_string, plan, platform, reference};
use kiri_forge::ports::{self, Digest, ImageSource, LayerBlob, ResolvedImage};
use serde_json::{json, Map, Value};

const DEFAULT_CONFIG: &str = r#"{
  "architecture": "amd64",
  "os": "linux",
  "config": {
    "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
    "Cmd": ["/bin/sh"]
  },
  "rootfs": {"type": "layers", "diff_ids": ["sha256:1111111111111111111111111111111111111111111111111111111111111111"]},
  "history": [{"created_by": "/bin/sh -c #(nop) base layer"}]
}"#;

/// The generator's fake resolver: images named in the vector, else a
/// one-layer linux/amd64 image; the digest is the sha256 of the name.
struct Images {
    images: Vec<(String, Vec<u8>)>,
}

impl ImageSource for Images {
    fn resolve(&self, reference: &str, _platform: &ports::Platform) -> Result<ResolvedImage, ports::Error> {
        let d = Digest::of(reference.as_bytes());
        Ok(ResolvedImage { reference: reference.into(), root_digest: d.clone(), manifest_digest: d.clone(), config_digest: d, layers: Vec::<LayerBlob>::new() })
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, ports::Error> {
        let mut cfg = DEFAULT_CONFIG.as_bytes().to_vec();
        for (k, v) in &self.images {
            if reference::normalize(k).unwrap_or_else(|_| k.clone()) == image.reference {
                cfg = v.clone();
            }
        }
        Ok(cfg)
    }

    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn Write) -> Result<(), ports::Error> {
        Err(ports::Error::Unsupported("no layers here".into()))
    }
}

/// `sha256:<64 hex>` anywhere in a string becomes `sha256:<digest>`.
fn mask(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(mask_str(s)),
        Value::Array(a) => Value::Array(a.iter().map(mask).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), mask(v))).collect()),
        _ => v.clone(),
    }
}

fn mask_str(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("sha256:") {
        out.push_str(&rest[..i + 7]);
        rest = &rest[i + 7..];
        let n = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
        if n == 64 {
            out.push_str("<digest>");
            rest = &rest[64..];
        }
    }
    out.push_str(rest);
    out
}

// ---- the vector side ----

fn vec_chain(ops: &[Value], op: i64, output: i64) -> Vec<Value> {
    if op < 0 {
        return vec![json!("scratch")];
    }
    let o = &ops[op as usize];
    let inputs = o["inputs"].as_array().cloned().unwrap_or_default();
    let input = |i: i64| -> Vec<Value> {
        if i < 0 || i as usize >= inputs.len() {
            return vec![json!("scratch")];
        }
        let x = &inputs[i as usize];
        vec_chain(ops, x["op"].as_i64().unwrap(), x["output"].as_i64().unwrap_or(0))
    };
    let num = |v: &Value| -> i64 { v.as_str().and_then(|s| s.parse().ok()).or_else(|| v.as_i64()).unwrap_or(0) };
    let desc = o.get("description").cloned().unwrap_or(json!({}));
    let pg = o.get("progress_group").cloned();
    let body = &o["op"];
    let _ = output;
    match o["kind"].as_str().unwrap() {
        "source" => {
            let id = body["identifier"].as_str().unwrap_or("").to_string();
            let mut attrs = body.get("attrs").cloned().unwrap_or(json!({}));
            if let Some(m) = attrs.as_object_mut() {
                m.remove("local.unique");
                m.remove("git.knownsshhosts");
                m.remove("git.authheadersecret");
                m.remove("git.authtokensecret");
            }
            vec![json!({"source": id, "attrs": attrs, "desc": desc})]
        }
        "exec" => {
            let mounts = body["mounts"].as_array().cloned().unwrap_or_default();
            let mut chain = Vec::new();
            let mut others = Vec::new();
            for m in &mounts {
                let i = m.get("input").map_or(0, num);
                if m["dest"] == "/" && m.get("mountType").is_none() {
                    chain = input(i);
                    continue;
                }
                let mut mm = m.as_object().cloned().unwrap_or_default();
                mm.remove("input");
                mm.insert("from".into(), Value::Array(input(i)));
                others.push(Value::Object(mm));
            }
            let mut meta = body["meta"].as_object().cloned().unwrap_or_default();
            meta.remove("removeMountStubsRecursive");
            let mut run = Map::new();
            run.insert("meta".into(), Value::Object(meta));
            run.insert("mounts".into(), Value::Array(others));
            for k in ["network", "security", "secretenv", "cdiDevices"] {
                if let Some(v) = body.get(k) {
                    run.insert(k.into(), v.clone());
                }
            }
            if o.get("ignore_cache").is_some() {
                run.insert("ignore_cache".into(), json!(true));
            }
            chain.push(json!({"run": run, "desc": desc}));
            chain
        }
        "file" => {
            let actions = body["actions"].as_array().cloned().unwrap_or_default();
            let n_inputs = inputs.len() as i64;
            let mut chain = Vec::new();
            let mut acts = Vec::new();
            for (ai, a) in actions.iter().enumerate() {
                let i = a.get("input").map_or(0, num);
                if ai == 0 {
                    chain = input(i);
                }
                let mut aa = a.as_object().cloned().unwrap_or_default();
                let sec = aa.remove("secondaryInput").map_or(0, |v| num(&v));
                aa.remove("input");
                aa.remove("output");
                if aa.contains_key("copy") {
                    let from = if sec < n_inputs { input(sec) } else { vec![json!("action")] };
                    aa.insert("from".into(), Value::Array(from));
                }
                acts.push(Value::Object(aa));
            }
            let mut step = json!({"file": acts, "desc": desc});
            if let Some(pg) = pg {
                step["pg"] = pg;
            }
            chain.push(step);
            chain
        }
        "merge" => {
            let ins = body["inputs"].as_array().cloned().unwrap_or_default();
            let at = |k: usize| ins.get(k).and_then(|x| x.get("input")).map_or(0, num);
            let mut chain = input(at(0));
            let mut step = json!({"merge": input(at(1)), "desc": desc});
            if let Some(pg) = pg {
                step["pg"] = pg;
            }
            chain.push(step);
            chain
        }
        k => vec![json!({"unknown": k})],
    }
}

// ---- the plan side ----

fn owner(user: &str) -> Value {
    let one = |v: &str| -> Value {
        // llb: an unparsable part is a name, and an empty name is id 0
        let id = if v == "root" || v.is_empty() { Some(0) } else { v.parse::<i32>().ok() };
        match id {
            Some(i) => json!({"byID": i}),
            None => json!({"byName": {"name": v}}),
        }
    };
    let mut o = Map::new();
    let mut parts = user.splitn(2, ':');
    if let Some(u) = parts.next() {
        o.insert("user".into(), one(u));
    }
    if let Some(g) = parts.next() {
        o.insert("group".into(), one(g));
    }
    Value::Object(o)
}

fn epoch_nanos(rfc: &str) -> String {
    // the plan keeps RFC 3339 UTC; LLB keeps Unix nanoseconds
    let p = |a: usize, b: usize| rfc[a..b].parse::<i64>().unwrap();
    let (y, m, d) = (p(0, 4), p(5, 7), p(8, 10));
    let (hh, mm, ss) = (p(11, 13), p(14, 16), p(17, 19));
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    ((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1_000_000_000).to_string()
}

struct Mapper<'a> {
    plan: &'a plan::Plan,
}

impl Mapper<'_> {
    fn stage_chain(&self, s: usize) -> Vec<Value> {
        let st = &self.plan.stages[s];
        let mut chain = match &st.base {
            plan::Base::Scratch => vec![json!("scratch")],
            plan::Base::Image(i) => vec![json!({"source": format!("docker-image://{}", i.reference), "attrs": {}, "desc": {"com.docker.dockerfile.v1.command": i.command, "llb.customname": i.name}})],
            plan::Base::Stage(b) => self.stage_chain(*b),
            plan::Base::Local(n) => vec![json!({"source": format!("local://{n}")})],
        };
        for step in &st.steps {
            let Some(op) = &step.op else { continue };
            match op {
                plan::Op::Run(r) => chain.push(self.run(r, step)),
                plan::Op::Mkdir(m) => {
                    let mut mk = json!({"makeParents": true, "mode": m.mode, "path": m.path, "timestamp": m.created.as_deref().map_or("-1".to_string(), epoch_nanos)});
                    if !m.user.is_empty() {
                        mk["owner"] = owner(&m.user);
                    }
                    chain.push(json!({"file": [{"mkdir": mk}], "desc": {"llb.customname": step.name}}));
                }
                plan::Op::Copy(c) => {
                    let acts: Vec<Value> = c.actions.iter().map(|a| self.copy_action(a, c)).collect();
                    if c.link && chain == [json!("scratch")] {
                        // llb.Merge of scratch and one layer is that layer
                        chain = vec![json!("scratch"), json!({"file": acts, "desc": {"llb.customname": step.name}, "pg": {"id": "<id>", "name": step.name, "weak": true}})];
                    } else if c.link {
                        let file = json!({"file": acts, "desc": {"llb.customname": step.name}, "pg": {"id": "<id>", "name": step.name, "weak": true}});
                        chain.push(json!({"merge": [json!("scratch"), file], "desc": {"llb.customname": c.merge_name}, "pg": {"id": "<id>", "name": step.name, "weak": false}}));
                    } else {
                        chain.push(json!({"file": acts, "desc": {"llb.customname": step.name}}));
                    }
                }
            }
        }
        chain
    }

    fn source_chain(&self, s: &plan::Source, name: &str) -> Vec<Value> {
        match s {
            plan::Source::Scratch => vec![json!("scratch")],
            plan::Source::Stage(i) => self.stage_chain(*i),
            plan::Source::Local(n) => vec![json!({"source": format!("local://{n}")})],
            plan::Source::Context => {
                let mut attrs = json!({"local.sharedkeyhint": "context"});
                if !self.plan.context.follow_paths.is_empty() {
                    let items: Vec<String> = self.plan.context.follow_paths.iter().map(|p| json_string(p)).collect();
                    attrs["local.followpaths"] = json!(format!("[{}]", items.join(",")));
                }
                vec![json!({"source": "local://context", "attrs": attrs, "desc": {"llb.customname": "[internal] load build context"}})]
            }
            plan::Source::Prepared { base, actions, name } => {
                let mut chain = self.source_chain(base, "");
                let acts: Vec<Value> = actions
                    .iter()
                    .map(|a| match a {
                        plan::FileAction::Mkfile { path, mode, data } => json!({"mkfile": {"data": b64(data), "mode": mode, "path": path, "timestamp": "-1"}}),
                        plan::FileAction::Mkdir { path, mode, uid, gid } => {
                            json!({"mkdir": {"mode": mode, "owner": {"group": {"byID": gid}, "user": {"byID": uid}}, "path": path, "timestamp": "-1"}})
                        }
                    })
                    .collect();
                chain.push(json!({"file": acts, "desc": {"llb.customname": name}}));
                chain
            }
            plan::Source::Http { url, filename, checksum } => {
                let mut attrs = json!({"http.filename": filename});
                if !checksum.is_empty() {
                    attrs["http.checksum"] = json!(checksum);
                }
                vec![json!({"source": url, "attrs": attrs, "desc": {"com.docker.dockerfile.v1.command": "", "llb.customname": name}})]
            }
            plan::Source::Git(g) => {
                let gr = convert::git::parse_git_ref(&g.remote).ok().flatten().unwrap_or_default();
                let mut attrs = json!({"git.fullurl": g.remote});
                if g.keep_git_dir {
                    attrs["git.keepgitdir"] = json!("true");
                }
                if !g.checksum.is_empty() {
                    attrs["git.checksum"] = json!(g.checksum);
                }
                if gr.scheme == "ssh" {
                    attrs["git.mountsshsock"] = json!("default");
                }
                if g.skip_submodules {
                    attrs["git.skipsubmodules"] = json!("true");
                }
                if g.fetch_by_commit {
                    attrs["git.fetchbycommit"] = json!("true");
                }
                vec![json!({"source": gr.identifier(&g.reference, &g.subdir), "attrs": attrs, "desc": {"llb.customname": name}})]
            }
        }
    }

    fn copy_action(&self, a: &plan::CopyAction, _c: &plan::Copy) -> Value {
        let mut cp = Map::new();
        let t = |cp: &mut Map<String, Value>, k: &str, b: bool| {
            if b {
                cp.insert(k.into(), json!(true));
            }
        };
        t(&mut cp, "allowEmptyWildcard", a.allow_empty_wildcard);
        t(&mut cp, "allowWildcard", a.allow_wildcard);
        t(&mut cp, "attemptUnpackDockerCompatibility", a.attempt_unpack);
        t(&mut cp, "createDestPath", a.create_dest_path);
        cp.insert("dest".into(), json!(a.dest));
        t(&mut cp, "dirCopyContents", a.dir_copy_contents);
        if !a.exclude_patterns.is_empty() {
            cp.insert("exclude_patterns".into(), json!(a.exclude_patterns));
        }
        t(&mut cp, "followSymlink", a.follow_symlinks);
        if !a.include_patterns.is_empty() {
            cp.insert("include_patterns".into(), json!(a.include_patterns));
        }
        match &a.mode {
            None => {
                cp.insert("mode".into(), json!(-1));
            }
            // protojson leaves a zero out
            Some(plan::Mode::Octal(0)) => {}
            Some(plan::Mode::Octal(m)) => {
                cp.insert("mode".into(), json!(m));
            }
            Some(plan::Mode::Symbolic(s)) => {
                cp.insert("modeStr".into(), json!(s));
            }
        }
        if !a.chown.is_empty() {
            cp.insert("owner".into(), owner(&a.chown));
        }
        if !a.required_paths.is_empty() {
            cp.insert("required_paths".into(), json!(a.required_paths));
        }
        cp.insert("src".into(), json!(a.src));
        cp.insert("timestamp".into(), json!("-1"));
        let name = match &a.from {
            plan::Source::Http { .. } | plan::Source::Git(_) => self.step_name_of(a),
            _ => String::new(),
        };
        json!({"copy": cp, "from": self.source_chain(&a.from, &name)})
    }

    /// An http or git source carries the step's own progress name.
    fn step_name_of(&self, a: &plan::CopyAction) -> String {
        for st in &self.plan.stages {
            for s in &st.steps {
                if let Some(plan::Op::Copy(c)) = &s.op
                    && c.actions.iter().any(|x| std::ptr::eq(x, a)) {
                        return s.name.clone();
                    }
            }
        }
        String::new()
    }

    fn run(&self, r: &plan::Run, step: &plan::Step) -> Value {
        let mut meta = Map::new();
        meta.insert("args".into(), json!(r.args));
        meta.insert("cwd".into(), json!(r.cwd));
        meta.insert("env".into(), json!(r.env));
        if !r.user.is_empty() {
            meta.insert("user".into(), json!(r.user));
        }
        if !r.proxy_env.is_empty() {
            let pe: Map<String, Value> = r.proxy_env.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            meta.insert("proxy_env".into(), Value::Object(pe));
        }
        let mut mounts = Vec::new();
        for m in &r.mounts {
            let mut o = Map::new();
            o.insert("dest".into(), json!(m.target));
            if !m.selector.is_empty() {
                o.insert("selector".into(), json!(m.selector));
            }
            match &m.kind {
                plan::MountKind::Bind => {
                    o.insert("output".into(), json!("-1"));
                    if m.readonly {
                        o.insert("readonly".into(), json!(true));
                    }
                }
                plan::MountKind::Cache { id, sharing } => {
                    let mut c = json!({"ID": id});
                    match sharing {
                        plan::Sharing::Private => c["sharing"] = json!("PRIVATE"),
                        plan::Sharing::Locked => c["sharing"] = json!("LOCKED"),
                        plan::Sharing::Shared => {}
                    }
                    o.insert("cacheOpt".into(), c);
                    o.insert("mountType".into(), json!("CACHE"));
                    o.insert("output".into(), json!("-1"));
                    if m.readonly {
                        o.insert("readonly".into(), json!(true));
                    }
                }
                plan::MountKind::Tmpfs { size } => {
                    let mut t = json!({});
                    if *size != 0 {
                        t["size"] = json!(size.to_string());
                    }
                    o.insert("TmpfsOpt".into(), t);
                    o.insert("mountType".into(), json!("TMPFS"));
                    o.insert("output".into(), json!("-1"));
                }
                plan::MountKind::Secret { id, optional, uid, gid, mode } => {
                    o.insert("mountType".into(), json!("SECRET"));
                    o.insert("secretOpt".into(), opt_json(id, *optional, *uid, *gid, *mode));
                }
                plan::MountKind::Ssh { id, optional, uid, gid, mode } => {
                    o.insert("mountType".into(), json!("SSH"));
                    o.insert("SSHOpt".into(), opt_json(id, *optional, *uid, *gid, *mode));
                }
            }
            o.insert("from".into(), Value::Array(self.source_chain(&m.from, "")));
            mounts.push(Value::Object(o));
        }
        // llb puts plain mounts sorted by destination first, then secrets, then ssh
        let rank = |m: &Value| match m["mountType"].as_str() {
            Some("SECRET") => 1,
            Some("SSH") => 2,
            _ => 0,
        };
        mounts.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| if rank(a) == 0 { a["dest"].as_str().cmp(&b["dest"].as_str()) } else { std::cmp::Ordering::Equal }));
        let mut run = Map::new();
        run.insert("meta".into(), Value::Object(meta));
        run.insert("mounts".into(), Value::Array(mounts));
        match r.network {
            plan::Network::None => {
                run.insert("network".into(), json!("NONE"));
            }
            plan::Network::Host => {
                run.insert("network".into(), json!("HOST"));
            }
            plan::Network::Default => {}
        }
        if r.security == plan::Security::Insecure {
            run.insert("security".into(), json!("INSECURE"));
        }
        if !r.secret_env.is_empty() {
            let v: Vec<Value> = r
                .secret_env
                .iter()
                .map(|s| {
                    let mut o = json!({"ID": s.id, "name": s.name});
                    if s.optional {
                        o["optional"] = json!(true);
                    }
                    o
                })
                .collect();
            run.insert("secretenv".into(), json!(v));
        }
        if !r.devices.is_empty() {
            let v: Vec<Value> = r
                .devices
                .iter()
                .map(|d| {
                    let mut o = json!({"name": d.name});
                    if d.optional {
                        o["optional"] = json!(true);
                    }
                    o
                })
                .collect();
            run.insert("cdiDevices".into(), json!(v));
        }
        if r.ignore_cache {
            run.insert("ignore_cache".into(), json!(true));
        }
        json!({"run": run, "desc": {"com.docker.dockerfile.v1.command": step.command, "llb.customname": step.name}})
    }
}

fn opt_json(id: &str, optional: bool, uid: u32, gid: u32, mode: u32) -> Value {
    let mut o = Map::new();
    if !id.is_empty() {
        o.insert("ID".into(), json!(id));
    }
    if uid != 0 {
        o.insert("uid".into(), json!(uid));
    }
    if gid != 0 {
        o.insert("gid".into(), json!(gid));
    }
    if mode != 0 {
        o.insert("mode".into(), json!(mode));
    }
    if optional {
        o.insert("optional".into(), json!(true));
    }
    Value::Object(o)
}

fn b64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn lint_json(l: &[kiri_forge::dockerfile::linter::LintWarning]) -> Value {
    let mut v: Vec<Value> = l
        .iter()
        .map(|w| json!({"rule": w.rule, "description": w.description, "url": w.url, "message": w.message, "location": common::ranges(&w.location)}))
        .collect();
    let key = |x: &Value| x["location"][0]["start_line"].as_i64().unwrap_or(-1);
    v.sort_by(|a, b| key(a).cmp(&key(b)).then(a["rule"].as_str().cmp(&b["rule"].as_str())).then(a["message"].as_str().cmp(&b["message"].as_str())));
    Value::Array(v)
}

/// The first place two JSON values differ, for the failure report.
fn first_diff(path: &str, a: &Value, b: &Value) -> String {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys()) {
                let (va, vb) = (x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null));
                if va != vb {
                    return first_diff(&format!("{path}.{k}"), va, vb);
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (va, vb)) in x.iter().zip(y).enumerate() {
                if va != vb {
                    return first_diff(&format!("{path}[{i}]"), va, vb);
                }
            }
        }
        _ => {}
    }
    let s = |v: &Value| {
        let t = v.to_string();
        if t.len() > 400 { format!("{}...", &t[..400]) } else { t }
    };
    format!("{path}: want {} got {}", s(a), s(b))
}

/// Drops every `desc` and progress group: what is left is what LLB hashes.
fn strip_meta(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(o.iter().filter(|(k, _)| *k != "desc" && *k != "pg").map(|(k, v)| (k.clone(), strip_meta(v))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(strip_meta).collect()),
        _ => v.clone(),
    }
}

/// Calls `f` for every op of a chain and of the chains inside it, with
/// the op's identity (its chain without metadata).
fn walk_chain(chain: &mut [Value], f: &mut dyn FnMut(String, &mut Value)) {
    for i in 0..chain.len() {
        {
            let node = &mut chain[i];
            if let Some(ms) = node.pointer_mut("/run/mounts").and_then(Value::as_array_mut) {
                for m in ms {
                    if let Some(c) = m.get_mut("from").and_then(Value::as_array_mut) {
                        walk_chain(c, f);
                    }
                }
            }
            if let Some(acts) = node.get_mut("file").and_then(Value::as_array_mut) {
                for a in acts {
                    if let Some(c) = a.get_mut("from").and_then(Value::as_array_mut) {
                        walk_chain(c, f);
                    }
                }
            }
            if let Some(c) = node.get_mut("merge").and_then(Value::as_array_mut) {
                walk_chain(c, f);
            }
        }
        let key = strip_meta(&Value::Array(chain[..=i].to_vec())).to_string();
        f(key, &mut chain[i]);
    }
}

/// LLB keeps one op for identical ops, with the metadata of one of them,
/// so two stages `FROM alpine AS a` and `FROM alpine AS b` share a single
/// source whose description names either. Where the plan has such twins,
/// both sides get the set of the plan's descriptions instead, provided
/// the vector's is one of them.
fn merge_twins(want: &mut Value, got: &mut Value) {
    let mut seen: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    if let Some(c) = got.as_array_mut() {
        walk_chain(c, &mut |k, n| {
            let d = n.get("desc").cloned().unwrap_or(Value::Null);
            let e = seen.entry(k).or_default();
            if !e.contains(&d) {
                e.push(d);
            }
        });
    }
    let mut fix = |k: String, n: &mut Value| {
        if let Some(set) = seen.get(&k).filter(|s| s.len() > 1) {
            let d = n.get("desc").cloned().unwrap_or(Value::Null);
            if set.contains(&d) {
                let mut sorted: Vec<String> = set.iter().map(Value::to_string).collect();
                sorted.sort();
                n["desc"] = json!(sorted);
            }
        }
    };
    for v in [want, got] {
        if let Some(c) = v.as_array_mut() {
            walk_chain(c, &mut fix);
        }
    }
}

/// Vectors the plan cannot match by design, each with the reason.
const KNOWN: &[(&str, &str)] = &[(
    "corpus/own/non-utf8-run.dockerfile",
    // BuildKit fails when it encodes the RUN's argv, holding bytes that are
    // not UTF-8, into LLB protobuf; the plan has no protobuf step, and the
    // instruction types carry text, so the bad bytes are already U+FFFD here.
    "LLB protobuf rejects a RUN argv that is not UTF-8",
)];

#[derive(Default)]
struct Score {
    pass: usize,
    known: usize,
    fail: Vec<String>,
}

impl Score {
    fn check(&mut self, name: &str, want: &Value, got: &Value) {
        if want != got && KNOWN.iter().any(|(k, _)| *k == name) {
            self.known += 1;
        } else if want == got {
            self.pass += 1;
        } else {
            self.fail.push(format!("{name}: {}", first_diff("", want, got)));
        }
    }
}

#[test]
fn convert_vectors() {
    let Some(vectors) = common::vectors("convert.json") else { return };
    let mut scores: BTreeMap<&str, Score> = BTreeMap::new();
    for v in &vectors {
        let name = v["name"].as_str().unwrap();
        let dt = common_b64(v["dockerfile_base64"].as_str().unwrap());
        let mut opts = convert::Options { build_platform: platform::Platform::build_default(), ..convert::Options::default() };
        for (field, map) in [("build_args", &mut opts.build_args), ("labels", &mut opts.labels)] {
            if let Some(o) = v.get(field).and_then(Value::as_object) {
                for (k, x) in o {
                    map.insert(k.clone(), x.as_str().unwrap_or("").to_string());
                }
            }
        }
        opts.target = v["target"].as_str().unwrap_or("").to_string();
        // the platform option is parsed before conversion, as the generator does
        let p = match platform::parse(v["platform"].as_str().unwrap()) {
            Ok(p) => p,
            Err(e) => {
                scores.entry("errors").or_default().check(name, &v["error"], &json!({"message": e, "locations": []}));
                continue;
            }
        };
        opts.platform = Some(platform::normalize(&p));
        let images = Images {
            images: v.get("images").and_then(Value::as_object).map_or(Vec::new(), |o| o.iter().map(|(k, x)| (k.clone(), x.to_string().into_bytes())).collect()),
        };
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert::convert(&dt, &opts, &images)));
        let Ok(out) = out else {
            scores.entry("panics").or_default().fail.push(name.to_string());
            continue;
        };
        if std::env::var("CONVERT_ONE").is_ok_and(|n| n == name) {
            println!("{name}: {:#?}", out);
        }
        let want_err = v.get("error").cloned().unwrap_or(Value::Null);
        let got_err = match &out.result {
            Err(e) => common::error(e),
            Ok(_) => Value::Null,
        };
        scores.entry("errors").or_default().check(name, &want_err, &got_err);
        scores.entry("lint").or_default().check(name, &v["lint"], &lint_json(&out.lint));
        let mut resolved = out.resolved.clone();
        resolved.sort();
        scores.entry("resolved").or_default().check(name, &v["resolved"], &json!(resolved));
        let Ok(plan) = &out.result else { continue };
        if v.get("image").is_none() {
            continue;
        }
        let img: Value = serde_json::from_str(&plan.image.to_json()).unwrap();
        let mut img = mask(&img);
        if let Some(h) = img.get_mut("history").and_then(Value::as_array_mut) {
            for e in h {
                if e.get("created").is_some() {
                    e["created"] = json!("<time>");
                }
            }
        }
        scores.entry("image").or_default().check(name, &v["image"], &img);
        let ops = v["ops"].as_array().cloned().unwrap_or_default();
        let r = &v["result"];
        let mut want = Value::Array(vec_chain(&ops, r["op"].as_i64().unwrap(), r["output"].as_i64().unwrap_or(0)));
        let mapper = Mapper { plan };
        let mut got = mask(&Value::Array(mapper.stage_chain(plan.target)));
        merge_twins(&mut want, &mut got);
        scores.entry("ops").or_default().check(name, &want, &got);
    }
    let mut failed = false;
    for (k, s) in &scores {
        println!("convert.json {k}: {} pass, {} fail, {} known", s.pass, s.fail.len(), s.known);
        for f in s.fail.iter().take(12) {
            println!("  FAIL {f}");
        }
        failed |= !s.fail.is_empty();
    }
    assert!(!failed, "convert.json: some vectors fail (see above)");
}

fn common_b64(s: &str) -> Vec<u8> {
    common::input_bytes(&json!({ "input_base64": s }))
}

fn plan_of(dockerfile: &str, build_args: &[(&str, &str)]) -> plan::Plan {
    let mut opts = convert::Options { build_platform: platform::Platform::build_default(), platform: Some(platform::Platform::build_default()), ..convert::Options::default() };
    for (k, v) in build_args {
        opts.build_args.insert(k.to_string(), v.to_string());
    }
    convert::convert(dockerfile.as_bytes(), &opts, &Images { images: Vec::new() }).result.expect("converts")
}

/// The cache inputs and environment of the last RUN of the target stage.
fn last_run_key(p: &plan::Plan) -> (Vec<u8>, Vec<String>) {
    let st = &p.stages[p.target];
    let s = st.steps.iter().rev().find(|s| matches!(s.op, Some(plan::Op::Run(_)))).expect("a RUN");
    let Some(plan::Op::Run(r)) = &s.op else { unreachable!() };
    (s.cache.encode(), r.env.clone())
}

#[test]
fn run_cache_key_takes_the_resolved_state() {
    // The RUN text alone is not the key
    let base = last_run_key(&plan_of("FROM alpine\nENV X=1\nRUN echo\n", &[]));
    for other in [
        plan_of("FROM alpine\nENV X=2\nRUN echo\n", &[]),
        plan_of("FROM alpine\nENV X=1\nUSER app\nRUN echo\n", &[]),
        plan_of("FROM alpine\nENV X=1\nWORKDIR /w\nRUN echo\n", &[]),
        plan_of("FROM alpine\nENV X=1\nSHELL [\"/bin/bash\", \"-c\"]\nRUN echo\n", &[]),
        plan_of("FROM alpine\nENV X=1\nARG A\nRUN echo\n", &[("A", "1")]),
    ] {
        assert_ne!(last_run_key(&other), base);
    }
    let a1 = last_run_key(&plan_of("FROM alpine\nARG A\nRUN echo\n", &[("A", "1")]));
    let a2 = last_run_key(&plan_of("FROM alpine\nARG A\nRUN echo\n", &[("A", "2")]));
    assert_ne!(a1, a2);
    // an undeclared build arg changes nothing
    let u = last_run_key(&plan_of("FROM alpine\nENV X=1\nRUN echo\n", &[("NOPE", "1")]));
    assert_eq!(u, base);
}

/// A FROM pinned by digest is shown as written (BuildKit's resolver
/// answers a digest reference with that digest), even when the image found
/// for it has another root, as a single-platform copy loaded into the
/// engine's store has; a tag gets
/// the found digest added.
#[test]
fn a_pinned_from_is_shown_with_its_own_digest() {
    let given = format!("sha256:{}", "a".repeat(64));
    let p = plan_of(&format!("FROM alpine:3@{given}\nRUN echo\n"), &[]);
    let plan::Base::Image(b) = &p.stages[p.target].base else { panic!() };
    assert_eq!(b.name, format!("[1/2] FROM docker.io/library/alpine:3@{given}"));
    let p = plan_of("FROM alpine:3\nRUN echo\n", &[]);
    let plan::Base::Image(b) = &p.stages[p.target].base else { panic!() };
    let found = Digest::of(b"docker.io/library/alpine:3");
    assert_eq!(b.name, format!("[1/2] FROM docker.io/library/alpine:3@{found}"));
}

#[test]
fn config_only_steps_feed_the_chain() {
    let p = plan_of("FROM alpine\nENV X=1\nLABEL a=b\nRUN echo\n", &[]);
    let steps = &p.stages[p.target].steps;
    let kinds: Vec<&str> = steps.iter().map(|s| s.cache.kind.as_str()).collect();
    assert_eq!(kinds, ["env", "label", "run"]);
    assert!(steps[0].op.is_none() && steps[1].op.is_none());
    assert_eq!(steps[1].cache.args, vec!["a=b".to_string()]);
}

#[test]
fn arg_after_env_wins_in_run() {
    // as the reference does (not as its documentation says): a later
    // ARG of the same name replaces the ENV value in the RUN environment (llb's
    // env list), not in the image
    let p = plan_of("FROM alpine\nENV A=env\nARG A=arg\nRUN echo\n", &[]);
    let st = &p.stages[p.target];
    let Some(plan::Op::Run(r)) = &st.steps[2].op else { panic!("run") };
    assert!(r.env.contains(&"A=arg".to_string()), "{:?}", r.env);
    assert!(p.image.config.env.contains(&"A=env".to_string()));
}
