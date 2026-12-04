//! One instruction at a time: what each does to the stage's config, its
//! environment and its filesystem, and the step it adds to the plan.
//!
//! Ported from BuildKit v0.33.1 (Apache-2.0)
//! `frontend/dockerfile/dockerfile2llb/convert.go` (`dispatch`, the
//! `dispatch*` functions, `runCommandString`, `commitToHistory`,
//! `withShell`, `pathRelativeToWorkingDir`, `addEnv`), `convert_copy.go`,
//! `convert_expose.go` (`dispatchExpose`), `convert_runmount.go`,
//! `convert_secrets.go`, `convert_ssh.go`, `convert_runnetwork.go`,
//! `convert_runsecurity.go`, `convert_rundevice.go` and `validations.go`
//! (`validateNoSecretKey`, `validateUsedOnce`, `reportUnmatchedVariables`);
//! the symbolic chmod check follows github.com/tonistiigi/dchapes-mode
//! `mode.go` (`ParseWithUmask`, BSD 2-clause).
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; tonistiigi/dchapes-mode is Copyright 2016-2018 Dave
//! Chapeskie, licensed under a BSD 2-clause licence. Licence texts and
//! upstream notices are in NOTICE, section "Code ported into Kiri".

use std::collections::BTreeSet;

use crate::dockerfile::instructions::{self, Instruction, MountType, ShareMode};
use crate::dockerfile::linter::{self, LintConfig};
use crate::dockerfile::parser::{self, Error, Range};
use crate::dockerfile::shell::{EnvGetter, Lex};

use super::image::{Healthcheck, History};
use super::plan::{self, CacheInputs, Op, Source};
use super::{gofmt, prefix_command, util, Cmd, Converter, Tracker, EMPTY_IMAGE, NON_ENV_ARGS};

/// The rest of a step's definition once its op is known.
struct StepParts {
    op: Option<Op>,
    name: String,
    history: Option<History>,
    kind: &'static str,
    args: Vec<String>,
}

fn secret_like(key: &str) -> bool {
    let tokens = |key: &str, list: &[&str]| {
        let lower = key.to_lowercase();
        let words: Vec<&str> = lower.split('_').collect();
        // `(?:_|^)(?:tok)(?:_|$)`: a whole `_`-separated word, or the whole key
        list.iter().any(|t| words.contains(t) || lower == *t)
    };
    tokens(key, &["apikey", "auth", "credential", "credentials", "key", "password", "pword", "passwd", "secret", "token"]) && !tokens(key, &["public", "file", "version"])
}

fn with_shell(shell: &[String], os: &str, args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = if !shell.is_empty() {
        shell.to_vec()
    } else if os == "windows" {
        vec!["cmd".into(), "/S".into(), "/C".into()]
    } else {
        vec!["/bin/sh".into(), "-c".into()]
    };
    out.push(args.join(" "));
    out
}

fn uppercase_cmd(s: &str) -> String {
    match s.split_once(' ') {
        Some((a, b)) => format!("{} {b}", a.to_uppercase()),
        None => s.to_uppercase(),
    }
}

fn add_env(env: &mut Vec<String>, k: &str, v: &str) {
    for e in env.iter_mut() {
        let key = e.split_once('=').map_or(e.as_str(), |(k, _)| k);
        if key == k {
            *e = format!("{k}={v}");
            return;
        }
    }
    env.push(format!("{k}={v}"));
}

fn summarize_heredoc(doc: &str) -> String {
    let doc = doc.trim();
    let doc = doc.replace("\r\n", "\n");
    let mut lines = doc.split('\n');
    let first = lines.next().unwrap_or("").to_string();
    if lines.next().is_some() { format!("{first}...") } else { first }
}

/// How LLB writes a path it is given: cleaned, made absolute, and with
/// `keep_slash` a trailing `/` or `/.` kept.
fn llb_path(p: &str, keep_slash: bool) -> String {
    let mut c = util::clean(p);
    if !c.starts_with('/') {
        c = util::join(&["/", &c]);
    }
    if keep_slash {
        if p.ends_with('/') && !c.ends_with('/') {
            c.push('/');
        } else if p.ends_with("/.") {
            if c != "/" {
                c.push('/');
            }
            c.push('.');
        }
    }
    c
}

fn contains_wildcards(name: &str) -> bool {
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'*' | b'?' | b'[' => return true,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    false
}

/// dchapes-mode's grammar for symbolic modes; numbers are checked apart.
fn check_symbolic_mode(s: &str) -> Result<(), String> {
    let syntax = || Err("invalid syntax".to_string());
    let b = s.as_bytes();
    if b.is_empty() {
        return syntax();
    }
    if b[0].is_ascii_digit() {
        return Err("numeric".into());
    }
    let mut i = 0;
    loop {
        while i < b.len() && matches!(b[i], b'a' | b'u' | b'g' | b'o') {
            i += 1;
        }
        if i >= b.len() {
            return syntax();
        }
        loop {
            if !matches!(b[i], b'+' | b'-' | b'=') {
                return syntax();
            }
            i += 1;
            while i < b.len() && matches!(b[i], b'r' | b's' | b't' | b'w' | b'X' | b'x' | b'u' | b'g' | b'o') {
                i += 1;
            }
            if i >= b.len() {
                return Ok(());
            }
            if b[i] == b',' {
                i += 1;
                break;
            }
        }
    }
}

impl Converter<'_> {
    fn lex_env(&self, d: usize) -> super::envlist::EnvList {
        self.states[d].st.env.clone()
    }

    /// `reportUnmatchedVariables`.
    fn report_unmatched(&mut self, d: usize, cfg: &LintConfig, loc: &[Range], unmatched: &BTreeSet<String>, env: &dyn EnvGetter) {
        if unmatched.is_empty() {
            return;
        }
        let declared: BTreeSet<&str> = self.states[d].build_args.iter().map(|a| a.key.as_str()).collect();
        let keys: Vec<String> = env.keys().iter().map(|k| k.to_string()).collect();
        for v in unmatched {
            if declared.contains(v.as_str()) || NON_ENV_ARGS.contains(&v.as_str()) {
                continue;
            }
            let s = util::suggest(v, &keys, true).unwrap_or_default();
            self.lint.run_with(cfg, &linter::UNDEFINED_VAR, loc.to_vec(), Some(linter::msg::undefined_var(v, &s)));
        }
    }

    /// The expander every instruction argument goes through.
    fn expand(&mut self, d: usize, cfg: &LintConfig, loc: &[Range], word: &str) -> Result<String, Error> {
        let env = self.lex_env(d);
        let r = self.shlex.process_word(word, &env);
        match r {
            Ok((w, unmatched)) => {
                self.report_unmatched(d, cfg, loc, &unmatched, &env);
                Ok(w)
            }
            Err(e) => Err(Error::new(e)),
        }
    }

    /// `ExpandRaw` for COPY/ADD heredoc bodies: `\` escapes, quotes kept.
    fn expand_raw(&mut self, d: usize, cfg: &LintConfig, loc: &[Range], word: &str) -> Result<String, Error> {
        let env = self.lex_env(d);
        let mut lex = Lex::new('\\');
        lex.skip_process_quotes = true;
        match lex.process_word(word, &env) {
            Ok((w, unmatched)) => {
                self.report_unmatched(d, cfg, loc, &unmatched, &env);
                Ok(w)
            }
            Err(e) => Err(Error::new(e)),
        }
    }

    /// `processCmdEnv` + `uppercaseCmd`: the progress text of a step.
    fn display_name(&self, lex: &Lex, text: &str, env: &dyn EnvGetter) -> String {
        let w = lex.process_word(text, env).map(|(w, _)| w).unwrap_or_else(|_| text.to_string());
        uppercase_cmd(&w)
    }

    fn platform_of(&self, d: usize) -> super::Platform {
        self.states[d].platform.clone().unwrap_or_else(|| self.target_platform.clone())
    }

    fn push_step(&mut self, d: usize, cmd: &Cmd, parts: StepParts) -> Result<(), Error> {
        // The step and its history entry are kept to the end of the
        // conversion: charged before they are.
        let strs = |v: &[String]| v.iter().map(|s| s.len() + 24).sum::<usize>();
        let mut bytes = strs(&parts.args) + parts.name.len() + cmd.command.info.code.len() + 256;
        bytes += parts.history.as_ref().map_or(0, |h| 2 * (h.created_by.len() + h.comment.len() + 96));
        if let Some(Op::Run(r)) = &parts.op {
            bytes += strs(&r.args) + strs(&r.env) + r.mounts.len() * 256;
        }
        crate::dockerfile::limits::charge(bytes).map_err(Error::new)?;
        let ds = &mut self.states[d];
        let cache = CacheInputs {
            kind: parts.kind.to_string(),
            args: parts.args,
            user: ds.st.user.clone(),
            workdir: ds.st.dir.clone(),
        };
        if let Some(h) = &parts.history {
            ds.image.history.push(h.clone());
        }
        ds.steps.push(plan::Step { command: cmd.command.info.code.clone(), op: parts.op, name: parts.name, history: parts.history, cache, onbuild: cmd.is_onbuild, location: cmd.command.info.location.clone() });
        Ok(())
    }

    fn history(&self, d: usize, text: String, layer: bool) -> History {
        let _ = d;
        History::step(text, layer, self.epoch.clone())
    }

    pub(super) fn dispatch(&mut self, d: usize, mut cmd: Cmd) -> Result<(), Error> {
        let cfg = self.lint.config.for_comments(&cmd.command.info.comments);
        self.states[d].cmd_is_onbuild = cmd.is_onbuild;
        let loc = cmd.command.info.location.clone();
        self.expand_command(d, &cfg, &loc, &mut cmd.command.instruction)?;
        let ins = cmd.command.instruction.clone();
        match &ins {
            Instruction::Maintainer(c) => {
                self.states[d].image.author = c.maintainer.clone();
                let h = self.history(d, format!("MAINTAINER {}", c.maintainer), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "maintainer", args: vec![c.maintainer.clone()] })?;
            }
            Instruction::Env(c) => {
                let mut msg = String::from("ENV");
                let mut args = Vec::new();
                for e in &c.env {
                    if e.no_delim {
                        self.lint.run_with(&cfg, &linter::LEGACY_KEY_VALUE_FORMAT, loc.clone(), Some(linter::msg::legacy_key_value_format(&cmd.command.info.name)));
                    }
                    self.validate_no_secret_key(&cfg, "ENV", &e.key, &loc);
                    msg.push_str(&format!(" {}={}", e.key, e.value));
                    let ds = &mut self.states[d];
                    ds.st.env.add_or_replace(&e.key, &e.value);
                    add_env(&mut ds.image.config.env, &e.key, &e.value);
                    args.push(format!("{}={}", e.key, e.value));
                }
                let h = self.history(d, msg, false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "env", args })?;
            }
            Instruction::Run(c) => self.dispatch_run(d, &cmd, c, &cfg)?,
            Instruction::Workdir(c) => {
                let path = c.path.clone();
                self.dispatch_workdir(d, &path, true, Some((&cmd, &cfg)))?;
            }
            Instruction::Add(c) => {
                let cc = CopyConfig {
                    params: c.sources.clone(),
                    exclude: c.exclude_patterns.clone(),
                    source: Source::Context,
                    is_add: true,
                    chown: c.chown.clone(),
                    chmod: c.chmod.clone(),
                    link: c.link,
                    keep_git_dir: c.keep_git_dir,
                    checksum: c.checksum.clone(),
                    parents: false,
                    unpack: c.unpack,
                    lint: cfg.clone(),
                };
                self.dispatch_copy(d, &cmd, cc)?;
                for src in &c.sources.source_paths {
                    if !src.starts_with("http://") && !src.starts_with("https://") {
                        self.states[d].ctx_paths.insert(util::join(&["/", src]));
                    }
                }
            }
            Instruction::Label(c) => {
                let mut msg = String::from("LABEL");
                let mut args = Vec::new();
                for v in &c.labels {
                    if v.no_delim {
                        self.lint.run_with(&cfg, &linter::LEGACY_KEY_VALUE_FORMAT, loc.clone(), Some(linter::msg::legacy_key_value_format(&cmd.command.info.name)));
                    }
                    self.states[d].image.config.labels.insert(v.key.clone(), v.value.clone());
                    msg.push_str(&format!(" {}={}", v.key, v.value));
                    args.push(format!("{}={}", v.key, v.value));
                }
                let h = self.history(d, msg, false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "label", args })?;
            }
            Instruction::Onbuild(c) => {
                self.states[d].image.config.on_build.push(c.expression.clone());
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: None, kind: "onbuild", args: vec![c.expression.clone()] })?;
            }
            Instruction::Cmd(c) => {
                self.used_once(d, &cfg, &cmd, |ds| &mut ds.cmd);
                let mut args = c.cmd.cmd_line.clone();
                if c.cmd.prepend_shell {
                    if self.states[d].image.config.shell.is_empty() {
                        self.lint.run_with(&cfg, &linter::JSON_ARGS_RECOMMENDED, loc.clone(), Some(linter::msg::json_args_recommended(&cmd.command.info.name)));
                    }
                    args = with_shell(&self.states[d].image.config.shell, &self.states[d].image.platform.os, &args);
                }
                let ds = &mut self.states[d];
                ds.image.config.cmd = args.clone();
                ds.image.config.args_escaped = true;
                let h = self.history(d, format!("CMD {}", gofmt::quote_list(&args)), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "cmd", args })?;
            }
            Instruction::Entrypoint(c) => {
                self.used_once(d, &cfg, &cmd, |ds| &mut ds.entrypoint);
                let mut args = c.cmd.cmd_line.clone();
                if c.cmd.prepend_shell {
                    if self.states[d].image.config.shell.is_empty() {
                        self.lint.run_with(&cfg, &linter::JSON_ARGS_RECOMMENDED, loc.clone(), Some(linter::msg::json_args_recommended(&cmd.command.info.name)));
                    }
                    args = with_shell(&self.states[d].image.config.shell, &self.states[d].image.platform.os, &args);
                }
                let ds = &mut self.states[d];
                ds.image.config.entrypoint = args.clone();
                if ds.cmd.loc.is_none() {
                    ds.image.config.cmd.clear();
                }
                let h = self.history(d, format!("ENTRYPOINT {}", gofmt::quote_list(&args)), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "entrypoint", args })?;
            }
            Instruction::HealthCheck(c) => {
                self.used_once(d, &cfg, &cmd, |ds| &mut ds.healthcheck);
                let h = &c.health;
                let ns = |x: std::time::Duration| i64::try_from(x.as_nanos()).unwrap_or(i64::MAX);
                let hc = Healthcheck {
                    test: h.test.clone(),
                    interval: ns(h.interval),
                    timeout: ns(h.timeout),
                    start_period: ns(h.start_period),
                    start_interval: ns(h.start_interval),
                    retries: i64::from(h.retries),
                };
                let text = hc.history_text();
                self.states[d].image.config.healthcheck = Some(hc);
                let hist = self.history(d, text.clone(), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(hist), kind: "healthcheck", args: vec![text] })?;
            }
            Instruction::Expose(c) => {
                let env = self.lex_env(d);
                let mut ports = Vec::new();
                for p in &c.ports {
                    ports.extend(self.shlex.process_words(p, &env).map_err(Error::new)?);
                }
                let (psp, lints) = super::expose::parse_ports(&ports).map_err(Error::new)?;
                for l in lints {
                    match l {
                        super::expose::ExposeLint::ProtoCasing(p) => self.lint.run_with(&cfg, &linter::EXPOSE_PROTO_CASING, loc.clone(), Some(linter::msg::expose_proto_casing(&p))),
                        super::expose::ExposeLint::InvalidFormat(p) => self.lint.run_with(&cfg, &linter::EXPOSE_INVALID_FORMAT, loc.clone(), Some(linter::msg::expose_invalid_format(&p))),
                    }
                }
                for p in &psp {
                    self.states[d].image.config.exposed_ports.insert(p.clone(), ());
                }
                let h = self.history(d, super::expose::history_text(&psp), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "expose", args: psp })?;
            }
            Instruction::User(c) => {
                let ds = &mut self.states[d];
                ds.st.user = c.user.clone();
                ds.image.config.user = c.user.clone();
                let h = self.history(d, format!("USER {}", c.user), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "user", args: vec![c.user.clone()] })?;
            }
            Instruction::Volume(c) => {
                for v in &c.volumes {
                    if v.is_empty() {
                        return Err(Error::new("VOLUME specified can not be an empty string"));
                    }
                    self.states[d].image.config.volumes.insert(v.clone(), ());
                }
                let h = self.history(d, format!("VOLUME {}", gofmt::list(&c.volumes)), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "volume", args: c.volumes.clone() })?;
            }
            Instruction::StopSignal(c) => {
                util::check_signal(&c.signal).map_err(Error::new)?;
                self.states[d].image.config.stop_signal = c.signal.clone();
                let h = self.history(d, format!("STOPSIGNAL {}", c.signal), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "stopsignal", args: vec![c.signal.clone()] })?;
            }
            Instruction::Shell(c) => {
                self.states[d].image.config.shell = c.shell.clone();
                let h = self.history(d, format!("SHELL {}", gofmt::list(&c.shell)), false);
                self.push_step(d, &cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "shell", args: c.shell.clone() })?;
            }
            Instruction::Arg(c) => self.dispatch_arg(d, &cmd, c, &cfg)?,
            Instruction::Copy(c) => {
                let mut source = Source::Context;
                if let Some(Some(src)) = cmd.sources.first() {
                    if !self.states[*src].dispatched {
                        return Err(Error::new(format!(
                            "cannot copy from stage {}, it needs to be defined before current stage {}",
                            gofmt::quote(&c.from),
                            gofmt::quote(&self.states[d].stage_name)
                        )));
                    }
                    source = Source::Stage(*src);
                }
                let cc = CopyConfig {
                    params: c.sources.clone(),
                    exclude: c.exclude_patterns.clone(),
                    source: source.clone(),
                    is_add: false,
                    chown: c.chown.clone(),
                    chmod: c.chmod.clone(),
                    link: c.link,
                    keep_git_dir: None,
                    checksum: String::new(),
                    parents: c.parents,
                    unpack: None,
                    lint: cfg.clone(),
                };
                self.dispatch_copy(d, &cmd, cc)?;
                if source == Source::Context {
                    for src in &c.sources.source_paths {
                        self.states[d].ctx_paths.insert(util::join(&["/", src]));
                    }
                }
            }
        }
        Ok(())
    }

    /// `SupportsSingleWordExpansion` and `ExpandRaw`, in upstream's field order.
    fn expand_command(&mut self, d: usize, cfg: &LintConfig, loc: &[Range], ins: &mut Instruction) -> Result<(), Error> {
        macro_rules! ex {
            ($w:expr) => {
                $w = self.expand(d, cfg, loc, &$w)?
            };
        }
        match ins {
            Instruction::Env(c) => {
                for kv in &mut c.env {
                    ex!(kv.key);
                    ex!(kv.value);
                }
            }
            Instruction::Label(c) => {
                for kv in &mut c.labels {
                    ex!(kv.key);
                    ex!(kv.value);
                }
            }
            Instruction::Add(c) => {
                ex!(c.chown);
                ex!(c.chmod);
                ex!(c.checksum);
                for s in &mut c.sources.source_paths {
                    ex!(*s);
                }
                ex!(c.sources.dest_path);
                for sc in &mut c.sources.source_contents {
                    if sc.expand {
                        sc.data = self.expand_raw(d, cfg, loc, &sc.data)?;
                    }
                }
            }
            Instruction::Copy(c) => {
                ex!(c.chown);
                ex!(c.chmod);
                for s in &mut c.sources.source_paths {
                    ex!(*s);
                }
                ex!(c.sources.dest_path);
                for sc in &mut c.sources.source_contents {
                    if sc.expand {
                        sc.data = self.expand_raw(d, cfg, loc, &sc.data)?;
                    }
                }
            }
            Instruction::Workdir(c) => ex!(c.path),
            Instruction::User(c) => ex!(c.user),
            Instruction::Volume(c) => {
                for v in &mut c.volumes {
                    ex!(*v);
                }
            }
            Instruction::StopSignal(c) => ex!(c.signal),
            Instruction::Run(c) => {
                // setMountState: the mounts parsed again, options expanded
                let env = self.lex_env(d);
                let mut mounts = Vec::with_capacity(c.mount_specs.len());
                for spec in &c.mount_specs {
                    let mut unmatched_all = BTreeSet::new();
                    let lex = self.shlex.clone();
                    let mut expander = |w: &str| -> Result<String, String> {
                        let (r, u) = lex.process_word(w, &env)?;
                        unmatched_all.extend(u);
                        Ok(r)
                    };
                    let m = instructions::parse_mount(spec, Some(&mut expander));
                    self.report_unmatched(d, cfg, loc, &unmatched_all, &env);
                    mounts.push(m.map_err(Error::new)?);
                }
                c.mounts = mounts;
            }
            _ => {}
        }
        Ok(())
    }

    fn used_once(&mut self, d: usize, cfg: &LintConfig, cmd: &Cmd, pick: fn(&mut super::DState) -> &mut Tracker) {
        let t = pick(&mut self.states[d]);
        let prev = t.loc.replace(cmd.command.info.location.clone());
        if let Some(prev) = prev {
            self.lint.run_with(cfg, &linter::MULTIPLE_INSTRUCTIONS_DISALLOWED, prev, Some(linter::msg::multiple_instructions_disallowed(&cmd.command.info.name)));
        }
    }

    fn validate_no_secret_key(&mut self, cfg: &LintConfig, instruction: &str, key: &str, loc: &[Range]) {
        if secret_like(key) {
            self.lint.run_with(cfg, &linter::SECRETS_USED_IN_ARG_OR_ENV, loc.to_vec(), Some(linter::msg::secrets_used_in_arg_or_env(instruction, key)));
        }
    }

    fn dispatch_arg(&mut self, d: usize, cmd: &Cmd, c: &instructions::ArgCommand, cfg: &LintConfig) -> Result<(), Error> {
        let loc = cmd.command.info.location.clone();
        let mut commit = Vec::new();
        for arg in &c.args {
            let mut arg = arg.clone();
            self.validate_no_secret_key(cfg, "ARG", &arg.key, &loc);
            let has_value = self.build_args.contains_key(&arg.key);
            let has_default = arg.value.is_some();
            if !has_default && !has_value
                && let Some(v) = self.global_args.value(&arg.key) {
                    arg.value = Some(v.to_string());
                }
            if has_value {
                arg.value = self.build_args.get(&arg.key).cloned();
            } else if has_default {
                let env = self.lex_env(d);
                let raw = arg.value.clone().unwrap_or_default();
                let r = self.shlex.process_word(&raw, &env);
                if let Ok((_, u)) = &r {
                    self.report_unmatched(d, cfg, &loc, u, &env);
                }
                arg.value = Some(r.map_err(Error::new)?.0);
            }
            if let Some(v) = &arg.value
                && !NON_ENV_ARGS.contains(&arg.key.as_str()) {
                    self.states[d].st.env.add_or_replace(&arg.key, v);
                }
            let mut s = arg.key.clone();
            if let Some(v) = &arg.value {
                s = format!("{s}={v}");
            }
            commit.push(s);
            self.states[d].build_args.push(arg);
        }
        let h = self.history(d, format!("ARG {}", commit.join(" ")), false);
        self.push_step(d, cmd, StepParts { op: None, name: String::new(), history: Some(h), kind: "arg", args: commit })?;
        Ok(())
    }

    /// `dispatchWorkdir`. With `commit` false it only sets the starting
    /// directory from the base image's config.
    pub(super) fn dispatch_workdir(&mut self, d: usize, path: &str, commit: bool, cmd: Option<(&Cmd, &LintConfig)>) -> Result<(), Error> {
        let os = self.platform_of(d).os;
        if let (true, Some((cmd, cfg))) = (commit, cmd) {
            if !self.states[d].workdir_set && !util::is_abs(path, &os) {
                self.lint.run_with(cfg, &linter::WORKDIR_RELATIVE_PATH, cmd.command.info.location.clone(), Some(linter::msg::workdir_relative_path(path)));
            }
            self.states[d].workdir_set = true;
        }
        let wd = util::normalize_workdir(&self.states[d].image.config.working_dir, path, &os).map_err(|e| Error::new(format!("normalizing workdir: {e}")))?;
        self.states[d].image.config.working_dir = wd.clone();
        let wd = util::to_slash_os(&wd, &os);
        // llb.Dir: a relative dir joins the current one
        let ds = &mut self.states[d];
        ds.st.dir = if wd.starts_with('/') { wd.clone() } else { util::join(&[if ds.st.dir.is_empty() { "/" } else { &ds.st.dir }, &wd]) };
        let Some((cmd, _)) = cmd.filter(|_| commit) else { return Ok(()) };
        let mut op = None;
        let mut name = String::new();
        if wd != "/" {
            let env = self.lex_env(d);
            let text = self.display_name(&self.shlex, &cmd.command.info.code, &env);
            let platform = self.platform_of(d);
            name = prefix_command(&mut self.states[d], &text, self.opts.multi_platform, Some(&platform), Some(&env));
            op = Some(Op::Mkdir(plan::Mkdir { path: llb_path(&wd, false), mode: 0o755, user: self.states[d].image.config.user.clone(), created: self.epoch.clone() }));
        }
        let layer = op.is_some();
        let h = self.history(d, format!("WORKDIR {wd}"), layer);
        // Its mkdir takes SOURCE_DATE_EPOCH, the time it gives the folder.
        let args = std::iter::once(wd).chain(self.epoch.clone()).collect();
        self.push_step(d, cmd, StepParts { op, name, history: Some(h), kind: "workdir", args })?;
        Ok(())
    }

    fn dispatch_run(&mut self, d: usize, cmd: &Cmd, c: &instructions::RunCommand, _cfg: &LintConfig) -> Result<(), Error> {
        let mut custom = cmd.command.info.code.clone();
        let mut args = c.cmd.cmd_line.clone();
        let mut mounts = Vec::new();
        let os = self.states[d].image.platform.os.clone();
        if !c.cmd.files.is_empty() {
            if args.len() != 1 || !c.cmd.prepend_shell {
                return Err(Error::new(format!("parsing produced an invalid run command: {}", gofmt::list(&args))));
            }
            if let Ok(Some(_)) = parser::parse_heredoc(&args[0]) {
                let f0 = &c.cmd.files[0];
                let data = if f0.chomp { parser::chomp_heredoc_content(&f0.data) } else { f0.data.clone() };
                if os != "windows" && data.starts_with("#!") {
                    // a script with a shebang: written to a file and run
                    let file = plan::FileAction::Mkfile { path: util::join(&["/", &f0.name]), mode: 0o755, data: data.into_bytes() };
                    mounts.push(plan::Mount {
                        target: "/dev/pipes/".into(),
                        kind: plan::MountKind::Bind,
                        from: Source::Prepared { base: Box::new(Source::Scratch), actions: vec![file], name: "[internal] preparing inline document".into() },
                        selector: "/".into(),
                        readonly: true,
                    });
                    args = vec![util::join(&["/dev/pipes/", &f0.name])];
                } else {
                    args = vec![data];
                }
                custom = format!("{custom} ({})", summarize_heredoc(&f0.data));
            } else {
                let mut b = args[0].clone();
                for f in &c.cmd.files {
                    b.push('\n');
                    b.push_str(&f.data);
                    b.push_str(&f.name);
                }
                args = vec![b];
            }
        }
        if c.cmd.prepend_shell {
            args = with_shell(&self.states[d].image.config.shell, &os, &args);
        }
        let mut secret_env = Vec::new();
        mounts.extend(self.dispatch_run_mounts(d, cmd, c, &mut secret_env)?);
        // After the RUN's own mounts, as dockerfile2llb adds it.
        if self.opts.shm_size > 0 {
            mounts.push(plan::Mount { target: "/dev/shm".into(), kind: plan::MountKind::Tmpfs { size: self.opts.shm_size }, from: Source::Scratch, selector: String::new(), readonly: false });
        }
        let security = match c.security.as_str() {
            "insecure" => plan::Security::Insecure,
            "sandbox" | "" => plan::Security::Sandbox,
            s => return Err(Error::new(format!("unsupported security mode {}", gofmt::quote(s)))),
        };
        // `default` leaves the stage's network, the build's `--network`.
        let network = match c.network.as_str() {
            "" | "default" => self.opts.network,
            "none" => plan::Network::None,
            "host" => plan::Network::Host,
            n => return Err(Error::new(format!("unsupported network mode {}", gofmt::quote(n)))),
        };
        let devices = c.devices.iter().map(|x| plan::Device { name: x.name.clone(), optional: !x.required }).collect();

        let env = self.lex_env(d);
        // the progress name shows secret env values masked
        let mut masked = env.clone();
        let mut any_secret = false;
        for m in &c.mounts {
            if let (MountType::Secret, Some(e)) = (m.mount_type, &m.env) {
                masked.add_or_replace(e, "****");
                any_secret = true;
            }
        }
        let shown_env = if any_secret { secret_masked(&env, &masked) } else { env.clone() };
        let mut lex = self.shlex.clone();
        lex.raw_quotes = true;
        lex.skip_unset_env = true;
        let text = self.display_name(&lex, &custom, &shown_env);
        let platform = self.platform_of(d);
        let name = prefix_command(&mut self.states[d], &text, self.opts.multi_platform, Some(&platform), Some(&env));

        // llb names unnamed SSH sockets by position and points SSH_AUTH_SOCK
        // at the first one unless the stage set it
        let mut exec_env = env.clone();
        let mut first_ssh = None;
        let mut n_ssh = 0;
        for m in &mut mounts {
            if let plan::MountKind::Ssh { .. } = m.kind {
                if m.target.is_empty() {
                    m.target = format!("/run/buildkit/ssh_agent.{n_ssh}");
                }
                n_ssh += 1;
                first_ssh.get_or_insert(m.target.clone());
            }
        }
        if let (Some(t), None) = (&first_ssh, exec_env.value("SSH_AUTH_SOCK")) {
            exec_env.add_or_replace("SSH_AUTH_SOCK", t);
        }
        let ds = &self.states[d];
        let run = plan::Run {
            args: args.clone(),
            env: exec_env.to_array(),
            cwd: if ds.st.dir.is_empty() { "/".into() } else { ds.st.dir.clone() },
            user: ds.st.user.clone(),
            network,
            security,
            mounts,
            secret_env,
            proxy_env: self.proxy_env.clone(),
            ignore_cache: false,
            devices,
            ulimits: self.opts.ulimits.clone(),
        };
        let text = format!("RUN {}", run_command_string(&args, &ds.build_args, &env));
        let h = self.history(d, format!("{text} # buildkit"), true);
        let mut key_args = args;
        key_args.extend(run.mounts.iter().map(|m| format!("{m:?}")));
        key_args.push(format!("{:?} {:?} {:?}", run.network, run.security, run.devices));
        key_args.extend(run.ulimits.iter().map(|u| format!("ulimit {}={}:{}", u.name, u.soft, u.hard)));
        self.push_step(d, cmd, StepParts { op: Some(Op::Run(run)), name, history: Some(h), kind: "run", args: key_args })?;
        Ok(())
    }

    fn dispatch_run_mounts(&mut self, d: usize, cmd: &Cmd, c: &instructions::RunCommand, secret_env: &mut Vec<plan::SecretEnv>) -> Result<Vec<plan::Mount>, Error> {
        let mut out = Vec::new();
        for (i, m) in c.mounts.iter().enumerate() {
            let mut m = m.clone();
            if m.from.is_empty() && m.mount_type == MountType::Cache {
                m.from = EMPTY_IMAGE.into();
            }
            let mut src = Source::Context;
            let mut src_state = None;
            if !m.from.is_empty() {
                let s = cmd.sources.get(i).copied().flatten().ok_or_else(|| Error::new("mount source missing"))?;
                if !self.states[s].dispatched {
                    return Err(Error::new(format!("cannot mount from stage {} to {}, stage needs to be defined before current command", gofmt::quote(&m.from), gofmt::quote(&m.target))));
                }
                src = Source::Stage(s);
                src_state = Some(s);
            }
            let kind = match m.mount_type {
                MountType::Tmpfs => {
                    src = Source::Scratch;
                    plan::MountKind::Tmpfs { size: m.size_limit }
                }
                MountType::Secret => {
                    if let Some(mount) = self.dispatch_secret(d, &m, secret_env)? {
                        out.push(mount);
                    }
                    continue;
                }
                MountType::Ssh => {
                    out.push(dispatch_ssh(&m)?);
                    continue;
                }
                MountType::Cache => {
                    let sharing = match m.cache_sharing {
                        Some(ShareMode::Private) => plan::Sharing::Private,
                        Some(ShareMode::Locked) => plan::Sharing::Locked,
                        _ => plan::Sharing::Shared,
                    };
                    let id = if m.cache_id.is_empty() { util::clean(&m.target) } else { m.cache_id.clone() };
                    plan::MountKind::Cache { id: format!("/{id}"), sharing }
                }
                MountType::Bind => plan::MountKind::Bind,
            };
            let mut target = m.target.clone();
            if !util::clean(&m.target).starts_with('/') {
                let dir = self.states[d].st.dir.clone();
                target = util::join(&["/", &dir, &m.target]);
            }
            if target == "/" {
                return Err(Error::new(format!("invalid mount target {}", gofmt::quote(&target))));
            }
            let mut selector = String::new();
            let s = util::join(&["/", &m.source]);
            if s != "/" {
                selector = s;
            } else if m.uid.is_some() || m.gid.is_some() || m.mode.is_some() {
                let action = plan::FileAction::Mkdir {
                    path: "/cache".into(),
                    mode: m.mode.map_or(0o755, |x| x as u32),
                    uid: m.uid.unwrap_or(0) as u32,
                    gid: m.gid.unwrap_or(0) as u32,
                };
                src = Source::Prepared { base: Box::new(src), actions: vec![action], name: "[internal] setting cache mount permissions".into() };
                selector = "/cache".into();
            }
            out.push(plan::Mount { target, kind, from: src, selector, readonly: m.read_only });
            if m.from.is_empty() {
                self.states[d].ctx_paths.insert(util::join(&["/", &m.source]));
            } else if let Some(s) = src_state {
                // the source stage's used paths only matter for named contexts
                let _ = s;
            }
        }
        Ok(out)
    }

    fn dispatch_secret(&mut self, d: usize, m: &instructions::Mount, secret_env: &mut Vec<plan::SecretEnv>) -> Result<Option<plan::Mount>, Error> {
        let windows = self.platform_of(d).os == "windows";
        let target_path = if windows { m.target.replace('\\', "/") } else { m.target.clone() };
        let mut id = m.cache_id.clone();
        if !m.source.is_empty() {
            id = m.source.clone();
        }
        if id.is_empty() {
            if target_path.is_empty() {
                return Err(Error::new("one of source, target required"));
            }
            id = target_path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("/").to_string();
        }
        if windows && !target_path.is_empty() && !util::is_abs(&target_path, "windows") {
            return Err(Error::new(format!("secret target {} must be an absolute path with forward slashes on Windows, e.g. --mount=type=secret,id={id},target=C:/path/to/secret", gofmt::quote(&target_path))));
        }
        let mut target = (!target_path.is_empty()).then(|| target_path.clone());
        if m.env.is_none() {
            let mut dest = target_path.clone();
            if dest.is_empty() {
                if windows {
                    return Err(Error::new(format!("secret target is required on Windows, e.g. --mount=type=secret,id={id},target=C:/path/to/secret")));
                }
                let base = id.rsplit('/').find(|s| !s.is_empty()).unwrap_or("/");
                dest = format!("/run/secrets/{base}");
            }
            target = Some(dest);
        }
        let (uid, gid, mode) = if m.uid.is_some() || m.gid.is_some() || m.mode.is_some() {
            (m.uid.unwrap_or(0) as u32, m.gid.unwrap_or(0) as u32, m.mode.map_or(0o400, |x| x as u32))
        } else {
            (0, 0, 0o400)
        };
        if let Some(e) = &m.env {
            secret_env.push(plan::SecretEnv { id: id.clone(), name: e.clone(), optional: !m.required });
        }
        Ok(target.map(|t| plan::Mount {
            target: t,
            kind: plan::MountKind::Secret { id, optional: !m.required, uid, gid, mode },
            from: Source::Scratch,
            selector: String::new(),
            readonly: true,
        }))
    }

    /// `validateCopySourcePath`: a context path `.dockerignore` hides. Not
    /// checked when the file has exclusions (`!pattern`): a hidden folder
    /// may hold a file brought back.
    fn copy_ignored_file(&mut self, src: &str, cfg: &CopyConfig, cmd: &Cmd) {
        let Some(m) = self.ignore.as_ref().filter(|m| !m.exclusions()) else { return };
        let src = util::clean(&src.replace('\\', "/"));
        if (src == "." || src == "/") && !m.patterns().iter().any(|p| !p.exclusion() && matches!(p.text(), b"*" | b"**" | b"**/*")) {
            return;
        }
        if m.matches_or_parent_matches(src.as_bytes()).unwrap_or(false) {
            let word = if cfg.is_add { "Add" } else { "Copy" };
            self.lint.run_with(&cfg.lint, &linter::COPY_IGNORED_FILE, cmd.command.info.location.clone(), Some(linter::msg::copy_ignored_file(word, &src)));
        }
    }

    fn dispatch_copy(&mut self, d: usize, cmd: &Cmd, cfg: CopyConfig) -> Result<(), Error> {
        let platform = self.platform_of(d);
        let os = platform.os.clone();
        let dest = self.path_relative_to_workdir(d, &cfg.params.dest_path, &os)?;
        let mode = if cfg.chmod.is_empty() {
            None
        } else {
            let non_octal = || Error::new(format!("invalid chmod parameter: '{}'. it should be octal string and between 0 and 07777", cfg.chmod));
            match u32::from_str_radix(&cfg.chmod, 8) {
                Ok(p) if !cfg.chmod.starts_with(['+', '-']) => {
                    if p > 0o7777 {
                        return Err(non_octal());
                    }
                    Some(plan::Mode::Octal(p))
                }
                _ => match check_symbolic_mode(&cfg.chmod) {
                    Ok(()) => Some(plan::Mode::Symbolic(cfg.chmod.clone())),
                    Err(e) if e == "numeric" => return Err(non_octal()),
                    Err(e) => return Err(Error::new(e)),
                },
            }
        };
        if !cfg.checksum.is_empty() {
            if !cfg.is_add {
                return Err(Error::new("checksum can't be specified for COPY"));
            }
            if cfg.params.source_paths.len() != 1 {
                return Err(Error::new("checksum can't be specified for multiple sources"));
            }
            let s = &cfg.params.source_paths[0];
            if !super::git::is_http_source(s) && !super::git::is_git_source(s) {
                return Err(Error::new("checksum requires HTTP(S) or Git sources"));
            }
        }
        let mut msg = String::from(if cfg.is_add { "ADD" } else { "COPY" });
        if cfg.parents {
            msg.push_str(" --parents");
        }
        if !cfg.chown.is_empty() {
            msg.push_str(&format!(" --chown={}", cfg.chown));
        }
        if !cfg.chmod.is_empty() {
            msg.push_str(&format!(" --chmod={}", cfg.chmod));
        }
        let env = self.lex_env(d);
        let shown = self.display_name(&self.shlex, &cmd.command.info.code, &env);
        let pg_name = prefix_command(&mut self.states[d], &shown, self.opts.multi_platform, Some(&platform), Some(&env));

        let base_action = |from: Source, src: String| plan::CopyAction {
            from,
            src: util::clean(&src),
            dest: llb_path(&dest, true),
            chown: cfg.chown.clone(),
            mode: mode.clone(),
            follow_symlinks: false,
            dir_copy_contents: false,
            attempt_unpack: false,
            create_dest_path: true,
            allow_wildcard: false,
            allow_empty_wildcard: false,
            include_patterns: Vec::new(),
            exclude_patterns: cfg.exclude.clone(),
            required_paths: Vec::new(),
        };
        let mut actions = Vec::new();
        let mut keep_git_dir = cfg.keep_git_dir;
        let mut checksum = cfg.checksum.clone();
        for src in &cfg.params.source_paths {
            msg.push(' ');
            msg.push_str(src);
            let git = super::git::parse_git_ref(src).map_err(Error::new)?;
            if let Some(g) = git.filter(|g| !g.indistinguishable_from_local) {
                if !cfg.is_add {
                    return Err(Error::new("source can't be a git ref for COPY"));
                }
                if let (Some(a), Some(b)) = (keep_git_dir, g.keep_git_dir)
                    && a != b {
                        return Err(Error::new("inconsistent keep-git-dir configuration"));
                    }
                if g.keep_git_dir.is_some() {
                    keep_git_dir = g.keep_git_dir;
                }
                if !checksum.is_empty() && !g.checksum.is_empty() && checksum != g.checksum {
                    return Err(Error::new(format!("checksum mismatch {} != {}", gofmt::quote(&checksum), gofmt::quote(&g.checksum))));
                }
                if !g.checksum.is_empty() {
                    checksum = g.checksum.clone();
                }
                let source = Source::Git(plan::GitSource {
                    remote: g.full_url(),
                    reference: g.reference.clone(),
                    subdir: g.subdir.clone(),
                    keep_git_dir: keep_git_dir == Some(true),
                    checksum: checksum.clone(),
                    skip_submodules: g.submodules == Some(false),
                    fetch_by_commit: g.fetch_by_commit,
                });
                let mut a = base_action(source, "/".into());
                a.mode = mode.clone();
                actions.push(a);
            } else if super::git::is_http_source(src) {
                if !cfg.is_add {
                    return Err(Error::new("source can't be a URL for COPY"));
                }
                let f = url_file_name(src);
                if !checksum.is_empty() {
                    super::reference::validate_digest(&checksum).map_err(Error::new)?;
                }
                let source = Source::Http { url: src.clone(), filename: f.clone(), checksum: checksum.clone() };
                let mut a = base_action(source, util::join(&["/", &f]));
                a.attempt_unpack = cfg.unpack.unwrap_or(false);
                actions.push(a);
            } else {
                if cfg.source == Source::Context {
                    self.copy_ignored_file(src, &cfg, cmd);
                }
                let mut src_path = src.clone();
                let mut patterns = Vec::new();
                let mut required = Vec::new();
                if cfg.parents {
                    let (parent, pattern) = match src.split_once("/./") {
                        Some((p, pat)) => (p.to_string(), pat.to_string()),
                        None => ("/".to_string(), src.clone()),
                    };
                    src_path = parent;
                    let pattern = util::normalize_path("/", &pattern, &os, false).map_err(|e| Error::new(format!("removing drive letter: {e}")))?;
                    patterns.push(pattern.trim_start_matches('/').to_string());
                    if !contains_wildcards(&src_path) && !contains_wildcards(&pattern) {
                        required.push(util::join(&[&src_path, &pattern]));
                    }
                }
                src_path = util::normalize_path("/", &src_path, &os, false).map_err(|e| Error::new(format!("removing drive letter: {e}")))?;
                for r in &mut required {
                    *r = util::normalize_path("/", r, &os, false).map_err(|e| Error::new(format!("removing drive letter: {e}")))?;
                }
                let mut a = base_action(cfg.source.clone(), src_path);
                a.follow_symlinks = true;
                a.dir_copy_contents = true;
                a.include_patterns = patterns;
                a.required_paths = required;
                a.attempt_unpack = cfg.unpack.unwrap_or(cfg.is_add);
                a.allow_wildcard = true;
                a.allow_empty_wildcard = true;
                actions.push(a);
            }
        }
        for sc in &cfg.params.source_contents {
            msg.push_str(&format!(" <<{}", sc.path));
            let f = util::remove_drive_letter(&sc.path, &os, false).map_err(|e| Error::new(format!("removing drive letter: {e}")))?;
            let file = plan::FileAction::Mkfile { path: util::join(&["/", &f]), mode: 0o644, data: sc.data.clone().into_bytes() };
            let source = Source::Prepared { base: Box::new(Source::Scratch), actions: vec![file], name: "[internal] preparing inline document".into() };
            actions.push(base_action(source, util::join(&["/", &util::to_slash_os(&f, &os)])));
        }
        msg.push(' ');
        msg.push_str(&cfg.params.dest_path);

        let link = cfg.link && cfg.chmod.is_empty();
        let ds = &mut self.states[d];
        let mut merge_name = String::new();
        if link {
            // the same step number for the copy and the merge into the root
            ds.cmd_index -= 1;
            let again = prefix_command(ds, &shown, self.opts.multi_platform, Some(&platform), Some(&env));
            debug_assert_eq!(again, pg_name);
            ds.cmd_index -= 1;
            merge_name = prefix_command(ds, &format!("LINK {shown}"), self.opts.multi_platform, Some(&platform), Some(&env));
        }
        let h = self.history(d, format!("{msg} # buildkit"), true);
        let mut key_args: Vec<String> = actions.iter().map(|a| format!("{a:?}")).collect();
        // `--link` copies onto an empty root and stacks the result: another
        // layer from the same actions, and BuildKit's own vertex.
        key_args.push(format!("link={link}"));
        let op = Op::Copy(plan::Copy { add: cfg.is_add, link, actions, merge_name });
        self.push_step(d, cmd, StepParts { op: Some(op), name: pg_name, history: Some(h), kind: if cfg.is_add { "add" } else { "copy" }, args: key_args })?;
        Ok(())
    }

    fn path_relative_to_workdir(&self, d: usize, p: &str, os: &str) -> Result<String, Error> {
        let dir = &self.states[d].st.dir;
        let p = util::remove_drive_letter(p, os, true).map_err(|e| Error::new(format!("removing drive letter: {e}")))?;
        if util::is_abs(&p, os) {
            return util::normalize_path("/", &p, os, true).map_err(Error::new);
        }
        let p = if p == "." || p.is_empty() { "./".to_string() } else { p };
        util::normalize_path(dir, &p, os, true).map_err(Error::new)
    }
}

/// The env a RUN's progress name is expanded with when secrets are
/// exposed as variables: the masked ones replace their values.
fn secret_masked(base: &super::envlist::EnvList, masked: &super::envlist::EnvList) -> super::envlist::EnvList {
    let mut out = super::envlist::EnvList::default();
    for k in base.key_list() {
        if masked.value(&k) == Some("****") {
            continue;
        }
        out.add_or_replace(&k, base.value(&k).unwrap_or(""));
    }
    for k in masked.key_list() {
        if masked.value(&k) == Some("****") {
            out.add_or_replace(&k, "****");
        }
    }
    out
}

fn dispatch_ssh(m: &instructions::Mount) -> Result<plan::Mount, Error> {
    if !m.source.is_empty() {
        return Err(Error::new("ssh does not support source"));
    }
    let (uid, gid, mode) = (m.uid.unwrap_or(0) as u32, m.gid.unwrap_or(0) as u32, m.mode.map_or(0o600, |x| x as u32));
    Ok(plan::Mount {
        target: m.target.clone(),
        kind: plan::MountKind::Ssh { id: m.cache_id.clone(), optional: !m.required, uid, gid, mode },
        from: Source::Scratch,
        selector: String::new(),
        readonly: true,
    })
}

/// The path part of a URL, as Go's `url.Parse` gives it; None when it would fail.
/// dockerfile2llb's name for an ADD of a URL: `path.Base` of the URL's
/// decoded path (Go's `url.Path`, not cleaned), or `__unnamed__` when it
/// is `.` or `/` or the URL does not parse.
fn url_file_name(u: &str) -> String {
    let unnamed = || "__unnamed__".to_string();
    let Some(raw) = url_path(u) else { return unnamed() };
    let Some(path) = percent_decode(&raw) else { return unnamed() };
    let trimmed = path.trim_end_matches('/');
    let base = if path.is_empty() {
        "."
    } else if trimmed.is_empty() {
        "/"
    } else {
        trimmed.rsplit('/').next().unwrap_or("")
    };
    if base == "." || base == "/" { unnamed() } else { base.to_owned() }
}

/// Go's `url.PathUnescape` of a path: every `%XX` decoded, `None` for a
/// bad escape (url.Parse fails then).
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok().filter(|_| hex.bytes().all(|c| c.is_ascii_hexdigit()))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn url_path(u: &str) -> Option<String> {
    let rest = u.split_once("://")?.1;
    let rest = rest.split('#').next().unwrap_or("");
    let rest = rest.split('?').next().unwrap_or("");
    Some(rest.find('/').map_or(String::new(), |i| rest[i..].to_string()))
}

/// `runCommandString`: `|N k=v ... ` in front of the command for the
/// stage's build args, each with its current value.
fn run_command_string(args: &[String], build_args: &[instructions::KeyValuePairOptional], env: &dyn EnvGetter) -> String {
    let mut tmp: Vec<String> = Vec::new();
    let mut idx: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for a in build_args {
        let v = env.get(&a.key).map(str::to_string).unwrap_or_else(|| a.value.clone().unwrap_or_default());
        let entry = format!("{}={v}", a.key);
        match idx.get(a.key.as_str()).and_then(|&i| tmp.get_mut(i)) {
            Some(t) => *t = entry,
            None => {
                idx.insert(&a.key, tmp.len());
                tmp.push(entry);
            }
        }
    }
    let mut parts = Vec::new();
    if !tmp.is_empty() {
        parts.push(format!("|{}", tmp.len()));
        parts.extend(tmp);
    }
    parts.extend(args.iter().cloned());
    parts.join(" ")
}

struct CopyConfig {
    params: instructions::SourcesAndDest,
    exclude: Vec<String>,
    source: Source,
    is_add: bool,
    chown: String,
    chmod: String,
    link: bool,
    keep_git_dir: Option<bool>,
    checksum: String,
    parents: bool,
    unpack: Option<bool>,
    lint: LintConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name an ADD of a URL gives its download and copies from:
    /// `path.Base` of Go's decoded `url.Path` (dockerfile2llb), not cleaned,
    /// `__unnamed__` when there is none or the URL does not parse. The
    /// HTTP source stores the file under `SafeFileName` of it, so a name
    /// with spaces or a control character is not found and the ADD fails,
    /// and `..` copies the folder holding `download`.
    #[test]
    fn a_urls_download_name_is_its_decoded_last_segment() {
        assert_eq!(url_file_name("http://h/a/b.tgz"), "b.tgz");
        assert_eq!(url_file_name("http://h/a/b/"), "b");
        assert_eq!(url_file_name("http://h/p/%20sp%20"), " sp ");
        assert_eq!(url_file_name("http://h/p/a%0Ab"), "a\nb");
        assert_eq!(url_file_name("http://h/p/q/.."), "..");
        assert_eq!(url_file_name("http://h/p/a%2Fb"), "b");
        assert_eq!(url_file_name("http://h/x?y=1#z"), "x");
        assert_eq!(url_file_name("http://h"), "__unnamed__");
        assert_eq!(url_file_name("http://h/"), "__unnamed__");
        assert_eq!(url_file_name("http://h/bad%zz"), "__unnamed__");
    }

    #[test]
    fn secret_names() {
        for k in ["API_KEY", "password", "GITHUB_TOKEN", "secret_MESSAGE", "AUTH"] {
            assert!(secret_like(k), "{k}");
        }
        for k in ["PUBLIC_KEY", "KEYBOARD", "FILE_SECRET", "PATH", "version_token"] {
            assert!(!secret_like(k), "{k}");
        }
    }

    #[test]
    fn symbolic_modes() {
        assert!(check_symbolic_mode("u+x,g=rx").is_ok());
        assert!(check_symbolic_mode("a-w").is_ok());
        assert!(check_symbolic_mode("+x").is_ok());
        assert_eq!(check_symbolic_mode("u").unwrap_err(), "invalid syntax");
        assert_eq!(check_symbolic_mode("u+q").unwrap_err(), "invalid syntax");
        assert_eq!(check_symbolic_mode("64a").unwrap_err(), "numeric");
    }

    #[test]
    fn run_history_args() {
        let env = super::super::envlist::EnvList::default();
        let ba = vec![
            instructions::KeyValuePairOptional { key: "foo".into(), value: Some("bar".into()), doc_comment: String::new() },
            instructions::KeyValuePairOptional { key: "bar".into(), value: Some("123".into()), doc_comment: String::new() },
            instructions::KeyValuePairOptional { key: "foo".into(), value: Some("bar2".into()), doc_comment: String::new() },
            instructions::KeyValuePairOptional { key: "u".into(), value: None, doc_comment: String::new() },
        ];
        assert_eq!(run_command_string(&["/bin/sh".into(), "-c".into(), "ls".into()], &ba, &env), "|3 foo=bar2 bar=123 u= /bin/sh -c ls");
    }
}
