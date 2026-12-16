//! Execution of the instructions of one stage.

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use anyhow::{bail, Context, Result};
use rbuild_exec::step::{run_step, RunSpec};
use rbuild_image::{
    layout::{compress_layer, sha256_hex, NewLayer, OCI_LAYER_GZIP},
    pull::Layer,
    unpack::unpack_layer,
};
use rbuild_parser::{
    expand::{expand_word, expand_words},
    ArgDecl, Command, CopyArgs, Healthcheck, Instruction, InstructionKind, RunArgs,
};
use serde_json::{json, Map, Value};

use crate::{
    cache::Cache,
    copy::{build_copy_layer_keyed, CopyJob, Source},
    ignore::Ignore,
    state::State,
    util::{is_lone_heredoc, join_posix, parse_duration_ns, resolve_chown, resolve_user},
};

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// What `COPY --from=<x>` refers to.
pub enum FromRef {
    Stage(usize),
    External(String),
}

/// Resolve a `--from` value: a stage name or index (earlier stages only), else an image.
pub fn classify_from(reference: &str, names: &[Option<String>], current: usize) -> Result<FromRef> {
    let lower = reference.to_ascii_lowercase();
    let index = names
        .iter()
        .position(|n| n.as_deref() == Some(lower.as_str()))
        .or_else(|| reference.parse::<usize>().ok());
    match index {
        Some(i) if i < current => Ok(FromRef::Stage(i)),
        Some(i) if names.get(i).is_some() => {
            bail!("--from={reference} refers to the current or a later stage")
        }
        _ => Ok(FromRef::External(reference.to_owned())),
    }
}

/// The `--from` value of a COPY/ADD instruction, if any (raw, not expanded).
pub fn copy_from(inst: &Instruction) -> Option<&str> {
    match &inst.kind {
        InstructionKind::Copy(args) | InstructionKind::Add(args) => args
            .flags
            .iter()
            .find(|f| f.name == "from")
            .and_then(|f| f.value.as_deref()),
        _ => None,
    }
}

/// Mutable state while building one stage.
pub struct Ctx {
    pub escape: char,
    pub build_args: BTreeMap<String, String>,
    /// Resolved ARG declared before the first FROM.
    pub global: BTreeMap<String, String>,
    pub state: State,
    pub layers: Vec<Layer>,
    pub rootfs: PathBuf,
    /// Scratch directory of this stage (RUN steps live here).
    pub work: PathBuf,
    pub step: usize,
    pub context_dir: PathBuf,
    pub ignore: Ignore,
    pub stage_names: Vec<Option<String>>,
    /// Root filesystems of the stages already built.
    pub stage_roots: BTreeMap<usize, PathBuf>,
    /// Root filesystems of external images used by `COPY --from=<image>`.
    pub ext_roots: BTreeMap<String, PathBuf>,
    pub current: usize,
    /// Cache key of the filesystem built so far (changes with every layer).
    pub chain: String,
    pub cache: Option<Cache>,
    /// Print each instruction as it is executed.
    pub verbose: bool,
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

    /// Fold a filesystem change into the cache key.
    fn advance_chain(&mut self, kind: &str, input: &str) {
        self.chain = sha256_hex(format!("{}\0{kind}\0{input}", self.chain).as_bytes());
    }

    fn push_layer(&mut self, layer: NewLayer, created_by: &str) {
        self.state.add_layer(&layer.diff_id, created_by);
        self.layers.push(Layer {
            media_type: OCI_LAYER_GZIP.to_owned(),
            data: layer.tar_gz,
        });
    }

    pub fn exec(&mut self, inst: &Instruction) -> Result<()> {
        let raw = inst.raw.as_str();
        if self.verbose {
            eprintln!("[{}] {raw}", self.current);
        }
        match &inst.kind {
            InstructionKind::From(_) => bail!("FROM is not allowed inside a stage"),

            InstructionKind::Run(run) => self.run(raw, run)?,

            InstructionKind::Copy(args) => self.copy(raw, "COPY", args, false)?,
            InstructionKind::Add(args) => self.copy(raw, "ADD", args, true)?,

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
                    Some(layer) => {
                        self.advance_chain("WORKDIR", &layer.diff_id);
                        self.push_layer(layer, raw);
                    }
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

        // The key covers the filesystem so far and everything the command depends on.
        let key = sha256_hex(
            format!(
                "{}\0RUN\0{}\0{}\0{}\0{}",
                self.chain,
                spec.args.join("\x1f"),
                spec.env.join("\x1f"),
                spec.cwd,
                self.state.user
            )
            .as_bytes(),
        );

        let layer = match self.cache.as_ref().and_then(|cache| cache.get(&key)) {
            Some(layer) => {
                if self.verbose {
                    eprintln!("    cached");
                }
                layer
            }
            None => {
                self.step += 1;
                let step_dir = self.work.join(format!("step-{}", self.step));
                let layer = run_step(&self.rootfs, &step_dir, &spec, raw)?;
                let _ = fs::remove_dir_all(&step_dir);
                // The cache is best effort: a failed write is not a build failure.
                if let Some(cache) = &self.cache {
                    let _ = cache.put(&key, &layer);
                }
                layer
            }
        };

        // Make the rootfs reflect the layer so the next step starts from it.
        unpack_layer(OCI_LAYER_GZIP, &layer.tar_gz, &self.rootfs)?;
        self.chain = key;
        self.push_layer(layer, raw);
        Ok(())
    }

    fn resolve_from(&self, reference: &str) -> Result<PathBuf> {
        match classify_from(reference, &self.stage_names, self.current)? {
            FromRef::Stage(i) => self
                .stage_roots
                .get(&i)
                .cloned()
                .with_context(|| format!("stage {i} was not built")),
            FromRef::External(image) => self
                .ext_roots
                .get(&image)
                .cloned()
                .with_context(|| format!("image {image} was not pulled")),
        }
    }

    fn copy(&mut self, raw: &str, keyword: &str, args: &CopyArgs, is_add: bool) -> Result<()> {
        let mut from: Option<String> = None;
        let mut chown: Option<String> = None;
        let mut chmod: Option<String> = None;
        for flag in &args.flags {
            let value = flag
                .value
                .as_deref()
                .with_context(|| format!("{keyword} --{} requires a value", flag.name));
            match flag.name.as_str() {
                // --from takes a literal stage name, index or image (no variables).
                "from" if !is_add => from = Some(value?.to_owned()),
                "chown" => chown = Some(self.expand(value?)?),
                "chmod" => chmod = Some(self.expand(value?)?),
                "link" => {}
                other => bail!("{keyword} --{other} is not supported yet"),
            }
        }

        let owner = chown.map(|c| resolve_chown(&self.rootfs, &c)).transpose()?;
        let mode = chmod
            .map(|m| {
                u32::from_str_radix(&m, 8)
                    .with_context(|| format!("--chmod={m}: only octal modes are supported"))
            })
            .transpose()?;

        let mut bodies = args.heredocs.iter();
        let mut sources = Vec::new();
        for source in &args.sources {
            if source.starts_with("<<") {
                let h = bodies.next().context("heredoc source without a body")?;
                // Note: the body is not variable-expanded yet.
                sources.push(Source::Inline {
                    name: h.delimiter.clone(),
                    content: h.content.clone(),
                });
            } else {
                sources.push(Source::Path(self.expand(source)?));
            }
        }

        let (src_root, from_context) = match from.as_deref() {
            Some(reference) => (self.resolve_from(reference)?, false),
            None => (self.context_dir.clone(), true),
        };

        let dest_raw = self.expand(&args.dest)?;
        let dest = join_posix(&self.state.workdir, &dest_raw);
        let job = CopyJob {
            src_root: &src_root,
            ignore: from_context.then_some(&self.ignore),
            sources,
            dest: &dest,
            dest_slash: dest_raw.ends_with('/'),
            owner,
            mode,
            extract: is_add,
            rootfs: &self.rootfs,
            created_by: raw,
        };
        let (layer, content_key) = build_copy_layer_keyed(&job)?;

        unpack_layer(OCI_LAYER_GZIP, &layer.tar_gz, &self.rootfs)?;
        self.advance_chain("COPY", &content_key);
        self.push_layer(layer, raw);
        Ok(())
    }
}
