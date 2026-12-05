//! What the native builder covers: the feature check run before any work.
//!
//! Each reason names the unsupported thing the way the Dockerfile or the
//! command line writes it, since it is printed as
//! `falling back to BuildKit: <reason>` and the distinct reasons are the
//! fallback list that has to reach zero.

use super::Options;
use crate::convert::plan::{self, Op, Source};
use crate::dockerfile::directives;

/// Checks that need only the Dockerfile and the options.
pub(super) fn before_plan(dockerfile: &[u8], opts: &Options, runs: &[crate::ports::Platform]) -> Option<String> {
    // Another frontend image would parse the file by its own rules. The
    // BUILDKIT_SYNTAX build arg wins over the directive; only the first
    // word of either names the image (dockerui).
    let syntax = match opts.build_args.get("BUILDKIT_SYNTAX").filter(|v| !v.trim().is_empty()) {
        Some(v) => Some(("BUILDKIT_SYNTAX", v.clone())),
        None => directives::detect_syntax(dockerfile).map(|s| ("# syntax", s.value)),
    };
    if let Some((how, v)) = syntax {
        let image = v.split_whitespace().next().unwrap_or_default().to_owned();
        if !builtin_frontend(&image) {
            return Some(format!("{how}={image}"));
        }
    }
    if let Some(p) = opts.platform.as_deref().filter(|p| !p.is_empty())
        && target_platform(p, runs, opts.allow_foreign_no_run).is_none()
    {
        return Some(format!("--platform={p}"));
    }
    // A SOURCE_DATE_EPOCH naming a source stage is resolved by the
    // converter, which says when BuildKit has to (`Plan::epoch_from_stage`).
    None
}

/// `docker/dockerfile:1`, `:1.N` or `:1.N.M` (with an optional `@sha256:...`
/// digest pin) no newer than the frontend BuildKit v0.33.1 has built in
/// (1.27.1): the one this builder ports.
fn builtin_frontend(v: &str) -> bool {
    let v = v.trim();
    let Some(rest) = [
        "docker/dockerfile:",
        "docker.io/docker/dockerfile:",
        "index.docker.io/docker/dockerfile:",
        "registry-1.docker.io/docker/dockerfile:",
    ]
    .into_iter()
    .find_map(|p| v.strip_prefix(p)) else {
        return false;
    };
    let tag = match rest.split_once('@') {
        Some((tag, digest)) if crate::ports::Digest::parse(digest).is_ok() => tag,
        Some(_) => return false,
        None => rest,
    };
    let parts: Vec<&str> = tag.split('.').collect();
    let n: Vec<u32> = match parts.iter().map(|p| p.parse::<u32>()).collect::<Result<Vec<_>, _>>() {
        Ok(n) if !n.is_empty() && n.len() <= 3 => n,
        _ => return false,
    };
    match n.as_slice() {
        [1] => true,
        [1, minor] => *minor <= 27,
        [1, minor, patch] => *minor < 27 || (*minor == 27 && *patch <= 1),
        _ => false,
    }
}

/// `--platform` as the converter takes it, when the build is one the
/// runner can run: one platform (a list naming one platform only), parsed
/// as BuildKit parses it, that is the host's or one the runner runs as it
/// is (`runs`, the host's first). When `allow_foreign_no_run` is set, any
/// valid single platform is accepted so stages without `RUN` can cross-build.
pub(super) fn target_platform(
    p: &str,
    runs: &[crate::ports::Platform],
    allow_foreign_no_run: bool,
) -> Option<crate::convert::platform::Platform> {
    use crate::convert::platform;
    let mut one: Option<platform::Platform> = None;
    for part in p.split(',') {
        let parsed = platform::normalize(&platform::parse(part.trim()).ok()?);
        match &one {
            Some(o) if (&o.os, &o.architecture, &o.variant) != (&parsed.os, &parsed.architecture, &parsed.variant) => return None,
            _ => one = Some(parsed),
        }
    }
    let one = one?;
    if allow_foreign_no_run {
        return Some(one);
    }
    let runnable = runs.iter().any(|r| {
        let r = platform::normalize(&platform::Platform::new(&r.os, &r.architecture, &r.variant));
        r.os == one.os && r.architecture == one.architecture && (one.variant.is_empty() || one.variant == r.variant)
    });
    runnable.then_some(one)
}

/// The first thing in the plan the native builder does not do, if any.
/// The plan holds what base images bring too (ONBUILD triggers come in as
/// steps, read from the base config), so they are checked as well.
pub fn check(plan: &plan::Plan, opts: &Options, runs: &[crate::ports::Platform]) -> Option<String> {
    if plan.epoch_from_stage.is_some() {
        return Some("SOURCE_DATE_EPOCH".into());
    }
    for stage in &plan.stages {
        let p = &stage.platform;
        if !runs.iter().any(|r| p.os == r.os && p.architecture == r.architecture) {
            let has_run = stage.steps.iter().any(|s| matches!(s.op, Some(Op::Run(_))));
            if !opts.allow_foreign_no_run || has_run {
                return Some(format!("FROM --platform={}", crate::convert::platform::format(p)));
            }
        }
        for step in &stage.steps {
            if let Some(r) = step.op.as_ref().and_then(|op| op_reason(op, opts)) {
                return Some(r);
            }
        }
    }
    None
}

/// The kind of a RUN mount as `Options::mount_kinds` names it.
pub(super) fn mount_kind(m: &plan::Mount) -> &'static str {
    match (&m.kind, &m.from) {
        (plan::MountKind::Bind, Source::Context) => "bind-context",
        (plan::MountKind::Bind, _) => "bind",
        (plan::MountKind::Cache { .. }, _) => "cache",
        (plan::MountKind::Tmpfs { .. }, _) => "tmpfs",
        (plan::MountKind::Secret { .. }, _) => "secret",
        (plan::MountKind::Ssh { .. }, _) => "ssh",
    }
}

fn op_reason(op: &Op, opts: &Options) -> Option<String> {
    match op {
        Op::Run(r) => {
            for m in &r.mounts {
                let kind = mount_kind(m);
                // A cache's uid=, gid= and mode= come as a prepared folder on
                // its seed (or on nothing); the runner makes the folder so.
                let prepared_cache = matches!((&m.kind, &m.from), (plan::MountKind::Cache { .. }, Source::Prepared { base, .. }) if matches!(**base, Source::Scratch | Source::Stage(_)));
                // A RUN heredoc's script comes as a prepared file on scratch.
                let prepared_bind = matches!((&m.kind, &m.from), (plan::MountKind::Bind, Source::Prepared { base, .. }) if matches!(**base, Source::Scratch));
                let source_ok = prepared_cache || prepared_bind || matches!(m.from, Source::Context | Source::Stage(_) | Source::Scratch);
                if !opts.mount_kinds.contains(kind) || !source_ok {
                    let t = kind.strip_suffix("-context").unwrap_or(kind);
                    return Some(format!("RUN --mount=type={t}"));
                }
                // A cache mount with a non-root `source=` selector mounts a
                // subfolder of the cache (and with `from=` seeds the whole
                // stage before selecting that subfolder). Neither the sandbox
                // nor the worker protocol selects a cache subfolder yet, so
                // unless the runner lists `cache-source`, fall back before
                // any step runs rather than silently mounting the whole
                // cache (#38).
                if matches!(m.kind, plan::MountKind::Cache { .. }) && !prepared_cache && !m.selector.is_empty() && m.selector != "/" && !opts.mount_kinds.contains("cache-source") {
                    return Some("RUN --mount=type=cache,source=".into());
                }
            }
            if !r.secret_env.is_empty() && !opts.mount_kinds.contains("secret") {
                return Some("RUN --mount=type=secret".into());
            }
            if r.security == plan::Security::Insecure && !opts.entitlements.contains("security.insecure") {
                return Some("RUN --security=insecure".into());
            }
            if !r.devices.is_empty() {
                return Some("RUN --device".into());
            }
            None
        }
        Op::Mkdir(_) => None,
        Op::Copy(c) => {
            let word = if c.add { "ADD" } else { "COPY" };
            for a in &c.actions {
                match &a.from {
                    Source::Http { .. } if !opts.fetch_urls => return Some("ADD of a URL".into()),
                    Source::Http { .. } => {}
                    Source::Git(_) => return Some("ADD of a git repository".into()),
                    Source::Prepared { base, .. } if !matches!(**base, Source::Scratch) => return Some(format!("{word} from a prepared stage")),
                    Source::Prepared { .. } | Source::Context | Source::Stage(_) | Source::Scratch | Source::Local(_) => {}
                }
            }
            None
        }
    }
}

/// The entitlement a RUN of the plan needs and the build was not
/// granted, as BuildKit's solver words it. `--network host` grants
/// network.host itself (buildx adds it to the allowed list).
pub(super) fn entitlement_missing(plan: &plan::Plan, opts: &Options) -> Option<String> {
    let host = plan.stages.iter().flat_map(|s| &s.steps).any(|st| matches!(&st.op, Some(Op::Run(r)) if r.network == plan::Network::Host));
    let granted = opts.network == crate::ports::Network::Host || opts.entitlements.contains("network.host");
    (host && !granted).then(|| "network.host is not allowed".into())
}

/// The stages a stage reads files from, besides its base.
pub(super) fn dependencies(stage: &plan::Stage) -> Vec<usize> {
    let mut out = Vec::new();
    for step in &stage.steps {
        match &step.op {
            Some(Op::Copy(c)) => out.extend(c.actions.iter().filter_map(|a| source_stage(&a.from))),
            Some(Op::Run(r)) => out.extend(r.mounts.iter().filter_map(|m| source_stage(&m.from))),
            _ => {}
        }
    }
    out
}

fn source_stage(s: &Source) -> Option<usize> {
    match s {
        Source::Stage(i) => Some(*i),
        Source::Prepared { base, .. } => source_stage(base),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_frontend_by_syntax() {
        for v in [
            "docker/dockerfile:1",
            "docker/dockerfile:1.4",
            "docker/dockerfile:1.27",
            "docker/dockerfile:1.27.1",
            "docker.io/docker/dockerfile:1",
            "index.docker.io/docker/dockerfile:1",
            "registry-1.docker.io/docker/dockerfile:1.27.1",
            "docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "docker.io/docker/dockerfile:1.7.0@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "index.docker.io/docker/dockerfile:1.27.1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
        ] {
            assert!(builtin_frontend(v), "{v}");
        }
        for v in [
            "docker/dockerfile:1.28",
            "docker/dockerfile:1.28@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "docker/dockerfile:1.27.2",
            "docker/dockerfile:1-labs",
            "docker/dockerfile:1-labs@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "docker/dockerfile:latest",
            "docker/dockerfile@sha256:00",
            "docker/dockerfile@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "docker/dockerfile:1@sha256:00",
            "docker/dockerfile:1@md5:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e",
            "example/frontend:1",
        ] {
            assert!(!builtin_frontend(v), "{v}");
        }
    }

    #[test]
    fn host_platforms() {
        let amd64 = crate::ports::Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() };
        let arm64 = crate::ports::Platform { os: "linux".into(), architecture: "arm64".into(), variant: "v8".into() };
        let is = |p: &str, runs: &[crate::ports::Platform]| target_platform(p, runs, false).is_some();
        assert!(is("linux/amd64", std::slice::from_ref(&amd64)));
        assert!(is("amd64", std::slice::from_ref(&amd64)));
        assert!(is("linux/amd64,linux/amd64", std::slice::from_ref(&amd64)));
        assert!(!is("linux/arm64", std::slice::from_ref(&amd64)));
        assert!(!is("linux/amd64,linux/arm64", std::slice::from_ref(&amd64)));
        assert!(!is("linux/am d64", std::slice::from_ref(&amd64)));
        // An Apple silicon engine with Rosetta runs both; a list of two is
        // still a multi-platform build, BuildKit's.
        let both = [arm64.clone(), amd64.clone()];
        assert!(is("linux/amd64", &both));
        assert!(is("linux/arm64", &both));
        assert!(is("linux/arm64/v8", &both));
        assert!(is("arm64", &both));
        assert!(!is("linux/amd64,linux/arm64", &both));
        assert!(!is("linux/arm/v7", &both));
        assert!(!is("linux/riscv64", &both));
        assert!(!is("linux/amd64", std::slice::from_ref(&arm64)));
        let got = target_platform("linux/amd64", &both, false).unwrap();
        assert_eq!((got.os.as_str(), got.architecture.as_str(), got.variant.as_str()), ("linux", "amd64", ""));
        assert!(target_platform("linux/arm64", std::slice::from_ref(&amd64), true).is_some());
        assert!(target_platform("linux/amd64,linux/arm64", std::slice::from_ref(&amd64), true).is_none());
    }
}
