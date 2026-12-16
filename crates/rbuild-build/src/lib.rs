//! Build engine: executes the instructions of one Dockerfile stage on top of a
//! base image and writes the result as an OCI image layout.
//!
//! Supported: FROM (registry image or `scratch`), RUN (one layer each), ENV, ARG,
//! WORKDIR, USER, CMD, ENTRYPOINT, EXPOSE, VOLUME, LABEL, STOPSIGNAL, SHELL,
//! HEALTHCHECK, MAINTAINER, ONBUILD (triggers of the base image are executed).
//! Not yet: COPY/ADD, multi-stage dependencies, RUN --mount/--network, build cache.

mod state;
mod util;

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use rbuild_exec::step::{run_step, RunSpec};
use rbuild_image::{
    layout::{compress_layer, LayoutWriter, NewLayer, OCI_LAYER_GZIP},
    pull::{pull, Layer, PulledImage},
    unpack::unpack_layer,
};
use rbuild_parser::{
    expand::{expand_word, expand_words},
    parse, ArgDecl, Command, Dockerfile, Healthcheck, Instruction, InstructionKind, RunArgs,
};
use serde_json::{json, Map, Value};

use crate::{
    state::State,
    util::{is_lone_heredoc, join_posix, now_rfc3339, parse_duration_ns, resolve_user},
};

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub struct BuildOptions {
    /// Build context (used by COPY/ADD, not implemented yet).
    pub context_dir: PathBuf,
    /// `--build-arg` values.
    pub build_args: BTreeMap<String, String>,
    /// Stage to build; the last stage when `None`.
    pub target: Option<String>,
    /// Scratch directory, removed at the end of the build. Requires root for RUN.
    pub work_dir: PathBuf,
}

/// Build the target stage and write the image to `out` (OCI layout).
/// Returns the manifest digest.
pub async fn build(df: &Dockerfile, opts: &BuildOptions, out: &Path, tag: &str) -> Result<String> {
    let escape = df.directives.escape_char();
    let stages = df.stages()?;

    let stage = match &opts.target {
        Some(t) => stages
            .find(t)
            .with_context(|| format!("target stage {t:?} not found"))?,
        None => stages.stages.last().context("Dockerfile has no stage")?,
    };

    // ARG declared before the first FROM: visible to FROM lines only.
    let mut global: BTreeMap<String, String> = BTreeMap::new();
    for decl in &stages.global_args {
        let default = match &decl.default {
            Some(raw) => Some(expand_word(raw, escape, &|n: &str| global.get(n).cloned())?),
            None => None,
        };
        if let Some(v) = opts.build_args.get(&decl.name).cloned().or(default) {
            global.insert(decl.name.clone(), v);
        }
    }

    let image = expand_word(&stage.from.image, escape, &|n: &str| global.get(n).cloned())?;
    let lower = image.to_ascii_lowercase();
    if stages.stages[..stage.index]
        .iter()
        .any(|s| s.name.as_deref() == Some(lower.as_str()))
    {
        bail!("FROM {image}: building from an earlier stage is not supported yet");
    }

    let base = if image == "scratch" {
        scratch()
    } else {
        pull(&image).await?
    };

    let _ = fs::remove_dir_all(&opts.work_dir);
    fs::create_dir_all(&opts.work_dir)?;
    let work = opts.work_dir.canonicalize()?;
    let rootfs = work.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    for layer in &base.layers {
        unpack_layer(&layer.media_type, &layer.data, &rootfs)?;
    }

    let mut ctx = Ctx {
        escape,
        build_args: opts.build_args.clone(),
        global,
        state: State::from_config(base.config),
        layers: base.layers,
        rootfs,
        work: work.clone(),
        step: 0,
    };

    // Triggers inherited from the base image run before the stage's own instructions.
    let mut pending: VecDeque<Instruction> = VecDeque::new();
    for trigger in ctx.state.take_onbuild() {
        let parsed =
            parse(&trigger).with_context(|| format!("invalid ONBUILD trigger {trigger:?}"))?;
        pending.extend(parsed.instructions);
    }
    pending.extend(stage.instructions.iter().cloned());

    while let Some(inst) = pending.pop_front() {
        ctx.exec(&inst)
            .with_context(|| format!("line {}: {}", inst.line, inst.raw))?;
    }

    ctx.state.config["created"] = json!(now_rfc3339());
    let digest = LayoutWriter::create(out)?.write_image(&ctx.layers, &ctx.state.config, tag)?;

    let _ = fs::remove_dir_all(&work);
    Ok(digest)
}

/// Empty base image for `FROM scratch`.
fn scratch() -> PulledImage {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    PulledImage {
        layers: Vec::new(),
        config: json!({
            "architecture": arch,
            "os": "linux",
            "config": {},
            "rootfs": { "type": "layers", "diff_ids": [] },
            "history": [],
        }),
    }
}

struct Ctx {
    escape: char,
    build_args: BTreeMap<String, String>,
    /// Resolved ARG declared before the first FROM.
    global: BTreeMap<String, String>,
    state: State,
    layers: Vec<Layer>,
    rootfs: PathBuf,
    work: PathBuf,
    step: usize,
}

impl Ctx {
    fn expand(&self, raw: &str) -> Result<String> {
        Ok(expand_word(raw, self.escape, &|n: &str| {
            self.state.lookup(n)
        })?)
    }

    fn expand_split(&self, raw: &str) -> Result<Vec<String>> {
        Ok(expand_words(raw, self.escape, &|n: &str| {
            self.state.lookup(n)
        })?)
    }

    fn shell_args(&self, script: &str) -> Vec<String> {
        let mut args = self.state.shell.clone();
        args.push(script.to_owned());
        args
    }

    fn command_args(&self, command: &Command) -> Vec<String> {
        match command {
            Command::Exec(args) => args.clone(),
            Command::Shell(text) => self.shell_args(text),
        }
    }

    fn push_layer(&mut self, layer: NewLayer, created_by: &str) {
        self.state.add_layer(&layer.diff_id, created_by);
        self.layers.push(Layer {
            media_type: OCI_LAYER_GZIP.to_owned(),
            data: layer.tar_gz,
        });
    }

    fn exec(&mut self, inst: &Instruction) -> Result<()> {
        let raw = inst.raw.as_str();
        match &inst.kind {
            InstructionKind::From(_) => bail!("FROM is not allowed inside a stage"),

            InstructionKind::Run(run) => self.run(raw, run)?,

            InstructionKind::Copy(_) | InstructionKind::Add(_) => {
                bail!("COPY/ADD are not supported yet")
            }

            InstructionKind::Env(pairs) => {
                // Every value of one ENV is expanded with the state before the instruction.
                let mut resolved = Vec::new();
                for kv in pairs {
                    resolved.push((self.expand(&kv.key)?, self.expand(&kv.value)?));
                }
                for (k, v) in resolved {
                    self.state.set_env(&k, &v);
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::Arg(decls) => {
                for decl in decls {
                    self.declare_arg(decl)?;
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::Workdir(path) => {
                let abs = join_posix(&self.state.workdir, &self.expand(path)?);
                self.state.workdir = abs.clone();
                self.state.cfg_set("WorkingDir", json!(abs));
                match self.ensure_dir(&abs, raw)? {
                    Some(layer) => self.push_layer(layer, raw),
                    None => self.state.push_history(raw, true),
                }
            }

            InstructionKind::User(user) => {
                let user = self.expand(user)?;
                self.state.user = user.clone();
                self.state.cfg_set("User", json!(user));
                self.state.push_history(raw, true);
            }

            InstructionKind::Cmd(command) => {
                let args = self.command_args(command);
                self.state.cfg_set("Cmd", json!(args));
                self.state.cmd_set = true;
                self.state.push_history(raw, true);
            }

            InstructionKind::Entrypoint(command) => {
                let args = self.command_args(command);
                self.state.cfg_set("Entrypoint", json!(args));
                if !self.state.cmd_set {
                    self.state.cfg_remove("Cmd");
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::Expose(ports) => {
                for port in ports {
                    let port = self.expand(port)?;
                    let key = if port.contains('/') {
                        port
                    } else {
                        format!("{port}/tcp")
                    };
                    self.state.cfg_object("ExposedPorts").insert(key, json!({}));
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::Volume(paths) => {
                for path in paths {
                    for p in self.expand_split(path)? {
                        self.state.cfg_object("Volumes").insert(p, json!({}));
                    }
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::Label(pairs) => {
                for kv in pairs {
                    let (k, v) = (self.expand(&kv.key)?, self.expand(&kv.value)?);
                    self.state.cfg_object("Labels").insert(k, json!(v));
                }
                self.state.push_history(raw, true);
            }

            InstructionKind::StopSignal(signal) => {
                let signal = self.expand(signal)?;
                self.state.cfg_set("StopSignal", json!(signal));
                self.state.push_history(raw, true);
            }

            InstructionKind::Maintainer(name) => {
                let name = self.expand(name)?;
                self.state.config["author"] = json!(name);
                self.state.push_history(raw, true);
            }

            InstructionKind::Shell(shell) => {
                self.state.shell = shell.clone();
                self.state.cfg_set("Shell", json!(shell));
                self.state.push_history(raw, true);
            }

            InstructionKind::Healthcheck(check) => {
                let value = self.healthcheck(check)?;
                self.state.cfg_set("Healthcheck", value);
                self.state.push_history(raw, true);
            }

            InstructionKind::Onbuild(inner) => {
                self.state.push_onbuild(&inner.raw);
                self.state.push_history(raw, true);
            }
        }
        Ok(())
    }

    fn declare_arg(&mut self, decl: &ArgDecl) -> Result<()> {
        let default = match &decl.default {
            Some(raw) => Some(self.expand(raw)?),
            // `ARG NAME` without default inherits a global ARG of the same name.
            None => self.global.get(&decl.name).cloned(),
        };
        if let Some(value) = self.build_args.get(&decl.name).cloned().or(default) {
            self.state.args.insert(decl.name.clone(), value);
        }
        Ok(())
    }

    fn healthcheck(&self, check: &Healthcheck) -> Result<Value> {
        let (flags, command) = match check {
            Healthcheck::None => return Ok(json!({ "Test": ["NONE"] })),
            Healthcheck::Cmd { flags, command } => (flags, command),
        };

        let test: Vec<String> = match command {
            Command::Exec(args) => std::iter::once("CMD".to_owned())
                .chain(args.iter().cloned())
                .collect(),
            Command::Shell(text) => vec!["CMD-SHELL".to_owned(), text.clone()],
        };
        let mut obj = Map::new();
        obj.insert("Test".into(), json!(test));

        for flag in flags {
            let value = flag
                .value
                .as_deref()
                .with_context(|| format!("--{} requires a value", flag.name))?;
            let value = self.expand(value)?;
            let key = match flag.name.as_str() {
                "interval" => "Interval",
                "timeout" => "Timeout",
                "start-period" => "StartPeriod",
                "start-interval" => "StartInterval",
                "retries" => {
                    obj.insert("Retries".into(), json!(value.parse::<u32>()?));
                    continue;
                }
                other => bail!("unknown HEALTHCHECK flag --{other}"),
            };
            obj.insert(key.into(), json!(parse_duration_ns(&value)?));
        }
        Ok(Value::Object(obj))
    }

    /// Create `abs` in the rootfs; returns a layer holding the directories that
    /// did not exist, or `None` when everything was already there.
    fn ensure_dir(&mut self, abs: &str, created_by: &str) -> Result<Option<NewLayer>> {
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut rel = PathBuf::new();
        for segment in abs.split('/').filter(|s| !s.is_empty()) {
            rel.push(segment);
            if fs::symlink_metadata(self.rootfs.join(&rel)).is_err() {
                missing.push(rel.clone());
            }
        }
        if missing.is_empty() {
            return Ok(None);
        }

        let mut tar = tar::Builder::new(Vec::new());
        for dir in &missing {
            let path = self.rootfs.join(dir);
            fs::create_dir(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;

            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            tar.append_data(&mut header, dir, std::io::empty())?;
        }
        Ok(Some(compress_layer(tar.into_inner()?, created_by)?))
    }

    fn run_script(&self, run: &RunArgs) -> Result<Vec<String>> {
        let text = match &run.command {
            Command::Exec(args) => return Ok(args.clone()),
            Command::Shell(text) => text,
        };
        if run.heredocs.is_empty() {
            return Ok(self.shell_args(text));
        }

        // `RUN <<EOF ... EOF`: the body is the script.
        if run.heredocs.len() == 1 && is_lone_heredoc(text, &run.heredocs[0].delimiter) {
            let body = &run.heredocs[0].content;
            if body.starts_with("#!") {
                bail!("heredoc scripts with a shebang are not supported yet");
            }
            return Ok(self.shell_args(body));
        }

        // Otherwise let the shell read the bodies inline after the command line.
        let mut script = format!("{text}\n");
        for h in &run.heredocs {
            script.push_str(&h.content);
            script.push_str(&h.delimiter);
            script.push('\n');
        }
        Ok(self.shell_args(&script))
    }

    fn run_env(&self) -> Vec<String> {
        let mut env: Vec<String> = self
            .state
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        for (k, v) in &self.state.args {
            if self.state.env_get(k).is_none() {
                env.push(format!("{k}={v}"));
            }
        }
        if !env.iter().any(|e| e.starts_with("PATH=")) {
            env.push(DEFAULT_PATH.to_owned());
        }
        env
    }

    fn run(&mut self, raw: &str, run: &RunArgs) -> Result<()> {
        if let Some(flag) = run.flags.first() {
            bail!("RUN --{} is not supported yet", flag.name);
        }

        let spec = RunSpec {
            args: self.run_script(run)?,
            env: self.run_env(),
            cwd: self.state.workdir.clone(),
            user: match self.state.user.as_str() {
                "" => None,
                user => Some(resolve_user(&self.rootfs, user)?),
            },
        };

        self.step += 1;
        let step_dir = self.work.join(format!("step-{}", self.step));
        let layer = run_step(&self.rootfs, &step_dir, &spec, raw)?;
        // Make the rootfs reflect the new layer so the next step starts from it.
        unpack_layer(OCI_LAYER_GZIP, &layer.tar_gz, &self.rootfs)?;
        let _ = fs::remove_dir_all(&step_dir);

        self.push_layer(layer, raw);
        Ok(())
    }
}
