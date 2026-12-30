//! Execution of the instructions of one stage.

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use anyhow::{bail, Context, Result};
use rbuild_exec::{
    net::{self, BridgeNet},
    step::{run_step, MountSpec, NetworkMode, RunSpec},
};
use rbuild_image::{
    layout::{finish_layer, sha256_hex, NewLayer, OCI_LAYER_GZIP},
    pull::Layer,
    store::BlobStore,
    unpack::unpack_layer,
};
use rbuild_parser::{
    expand::{expand_text, expand_word, expand_words},
    ArgDecl, Command, CopyArgs, Healthcheck, Instruction, InstructionKind, RunArgs,
};
use serde_json::{json, Map, Value};

use crate::{
    cache::{Cache, Cached},
    copy::{build_copy_layer_keyed, parse_chmod, CopyJob, Source},
    git,
    ignore::Ignore,
    mounts::{self, parse_mount, secret_bytes, MountEnv, MountOpts, Resolved, SecretSource},
    state::State,
    util::{is_lone_heredoc, join_posix, parse_duration_ns, resolve_chown, resolve_user},
};

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Where a shebang heredoc script is mounted inside the RUN container.
const SCRIPT_TARGET: &str = "/dev/.rbuild-script";

/// Build args that reach every RUN without being declared.
const PROXY_ARGS: [&str; 10] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// What `COPY --from=<x>` / `RUN --mount=from=<x>` refers to.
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

/// Stages and images an instruction reads from: `COPY --from` and
/// `RUN --mount=from=` (raw values, not expanded).
pub fn source_refs(inst: &Instruction) -> Vec<String> {
    match &inst.kind {
        // ADD has no --from: its flags are rejected when the instruction runs.
        InstructionKind::Copy(args) => args
            .flags
            .iter()
            .filter(|f| f.name == "from")
            .filter_map(|f| f.value.clone())
            .collect(),
        InstructionKind::Run(run) => run
            .flags
            .iter()
            .filter(|f| f.name == "mount")
            .filter_map(|f| f.value.as_deref())
            .filter_map(|v| parse_mount(v, &|s: &str| -> Result<String> { Ok(s.to_owned()) }).ok())
            .filter_map(|m| m.from)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_flag_bool(value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => bail!("invalid boolean {other:?}"),
    }
}

/// Network of the RUN steps when they do not say otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultNetwork {
    /// A private bridge with NAT (Docker's default network).
    #[default]
    Bridge,
    /// The host's network.
    Host,
}

/// `RUN --network=...`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    Default,
    Host,
    None,
}

impl Network {
    fn name(self) -> &'static str {
        match self {
            Network::Default => "default",
            Network::Host => "host",
            Network::None => "none",
        }
    }
}

/// `RUN` flags once parsed.
struct RunOptions {
    mounts: Vec<MountOpts>,
    network: Network,
    insecure: bool,
}

/// Mutable state while building one stage.
pub struct Ctx {
    pub escape: char,
    pub build_args: BTreeMap<String, String>,
    /// Resolved ARG declared before the first FROM (and predefined platform args).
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
    /// Root filesystems of external images used by `--from=<image>`.
    pub ext_roots: BTreeMap<String, PathBuf>,
    pub current: usize,
    /// Cache key of the filesystem built so far (changes with every layer).
    pub chain: String,
    pub cache: Option<Cache>,
    /// Print each instruction as it is executed.
    pub verbose: bool,
    /// Number of `layers` already unpacked in `rootfs`: layers are only unpacked
    /// when something needs the filesystem (a cache miss, a COPY...).
    pub applied: usize,
    pub secrets: BTreeMap<String, SecretSource>,
    pub ssh_sock: Option<PathBuf>,
    pub allow_insecure: bool,
    /// Directory of the persistent `RUN --mount=type=cache` directories.
    pub mount_cache_dir: PathBuf,
    /// Where layers produced by this build are stored.
    pub store: BlobStore,
    /// Network of RUN steps without `--network`.
    pub default_network: DefaultNetwork,
    /// Whether the "no bridge networking" warning was already printed.
    pub network_warned: bool,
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
        self.layers.push(layer.to_layer());
    }

    /// Unpack the layers that are not in the rootfs yet.
    pub fn materialize(&mut self) -> Result<()> {
        for layer in &self.layers[self.applied..] {
            unpack_layer(&layer.media_type, &layer.path, &self.rootfs)?;
        }
        self.applied = self.layers.len();
        Ok(())
    }

    /// Called once the last instruction ran; `keep_rootfs` when another stage
    /// reads this stage's filesystem.
    pub fn finish(&mut self, keep_rootfs: bool) -> Result<()> {
        if keep_rootfs {
            self.materialize()?;
        }
        Ok(())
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
                self.workdir_step(raw, &abs)?;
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

    /// WORKDIR: creates the directory; the result (a layer, or "nothing to do") is cached.
    fn workdir_step(&mut self, raw: &str, abs: &str) -> Result<()> {
        let key = sha256_hex(format!("{}\0WORKDIR\0{abs}", self.chain).as_bytes());
        match self.cache.as_ref().and_then(|cache| cache.get(&key)) {
            Some(Cached::Layer(layer)) => {
                self.chain = key;
                self.push_layer(layer, raw);
            }
            Some(Cached::Empty) => self.state.push_history(raw, true),
            None => {
                self.materialize()?;
                match self.ensure_dir(abs, raw)? {
                    Some(layer) => {
                        if let Some(cache) = &self.cache {
                            let _ = cache.put(&key, &layer);
                        }
                        self.chain = key;
                        self.push_layer(layer, raw);
                        // ensure_dir already created the directories in the rootfs.
                        self.applied = self.layers.len();
                    }
                    None => {
                        if let Some(cache) = &self.cache {
                            let _ = cache.put_empty(&key);
                        }
                        self.state.push_history(raw, true);
                    }
                }
            }
        }
        Ok(())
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

        let raw = self.store.temp();
        let mut tar = tar::Builder::new(fs::File::create(raw.path())?);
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
        tar.into_inner()?;
        Ok(Some(finish_layer(&self.store, raw.path(), created_by)?))
    }

    /// The command line of a RUN, and the body of a shebang heredoc script when
    /// the command is to execute that script.
    fn run_script(&self, run: &RunArgs) -> Result<(Vec<String>, Option<String>)> {
        let text = match &run.command {
            Command::Exec(args) => return Ok((args.clone(), None)),
            Command::Shell(text) => text,
        };
        if run.heredocs.is_empty() {
            return Ok((self.shell_args(text), None));
        }

        // `RUN <<EOF ... EOF`: the body is the script.
        if run.heredocs.len() == 1 && is_lone_heredoc(text, &run.heredocs[0].delimiter) {
            let body = &run.heredocs[0].content;
            if body.starts_with("#!") {
                return Ok((vec![SCRIPT_TARGET.to_owned()], Some(body.clone())));
            }
            return Ok((self.shell_args(body), None));
        }

        // Otherwise let the shell read the bodies inline after the command line.
        let mut script = format!("{text}\n");
        for h in &run.heredocs {
            script.push_str(&h.content);
            script.push_str(&h.delimiter);
            script.push('\n');
        }
        Ok((self.shell_args(&script), None))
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
        // Proxy settings are available to RUN without being declared.
        for name in PROXY_ARGS {
            if let Some(value) = self.build_args.get(name) {
                if self.state.env_get(name).is_none() && !self.state.args.contains_key(name) {
                    env.push(format!("{name}={value}"));
                }
            }
        }
        if !env.iter().any(|e| e.starts_with("PATH=")) {
            env.push(DEFAULT_PATH.to_owned());
        }
        env
    }

    fn run_options(&self, run: &RunArgs) -> Result<RunOptions> {
        let mut opts = RunOptions {
            mounts: Vec::new(),
            network: Network::Default,
            insecure: false,
        };
        for flag in &run.flags {
            let value = flag
                .value
                .as_deref()
                .with_context(|| format!("RUN --{} requires a value", flag.name));
            match flag.name.as_str() {
                "mount" => {
                    let expand = |s: &str| self.expand(s);
                    opts.mounts.push(parse_mount(value?, &expand)?);
                }
                "network" => {
                    opts.network = match self.expand(value?)?.as_str() {
                        "default" => Network::Default,
                        "host" => Network::Host,
                        "none" => Network::None,
                        other => bail!("unknown --network value {other:?}"),
                    }
                }
                "security" => match self.expand(value?)?.as_str() {
                    "sandbox" => {}
                    "insecure" => {
                        if !self.allow_insecure {
                            bail!("RUN --security=insecure requires --allow security.insecure");
                        }
                        opts.insecure = true;
                    }
                    other => bail!("unknown --security value {other:?}"),
                },
                other => bail!("unknown RUN flag --{other}"),
            }
        }
        Ok(opts)
    }

    fn mount_from_root(&self, mount: &MountOpts) -> Result<Option<PathBuf>> {
        mount
            .from
            .as_deref()
            .map(|r| self.resolve_from(r))
            .transpose()
    }

    fn run(&mut self, raw: &str, run: &RunArgs) -> Result<()> {
        let opts = self.run_options(run)?;
        let (args, script) = self.run_script(run)?;
        let env = self.run_env();

        // The key covers the filesystem so far and everything the command depends on:
        // command, environment, working directory, user, the content of bind mounts.
        let mut material = String::new();
        for mount in &opts.mounts {
            let root = self.mount_from_root(mount)?;
            material.push_str(&mounts::key_material(
                mount,
                &self.context_dir,
                root.as_deref(),
            )?);
            material.push('\n');
        }
        material.push_str(&format!(
            "net={}\0insecure={}\0script={}",
            opts.network.name(),
            opts.insecure,
            script.as_deref().unwrap_or("")
        ));
        let key = sha256_hex(
            format!(
                "{}\0RUN\0{}\0{}\0{}\0{}\0{material}",
                self.chain,
                args.join("\x1f"),
                env.join("\x1f"),
                self.state.workdir,
                self.state.user
            )
            .as_bytes(),
        );

        let layer = match self.cache.as_ref().and_then(|cache| cache.get(&key)) {
            Some(Cached::Layer(layer)) => {
                if self.verbose {
                    eprintln!("    cached");
                }
                layer
            }
            _ => {
                self.materialize()?;
                let layer = self.run_uncached(raw, &opts, args, script.as_deref(), env)?;
                // The cache is best effort: a failed write is not a build failure.
                if let Some(cache) = &self.cache {
                    let _ = cache.put(&key, &layer);
                }
                layer
            }
        };

        // The layer is unpacked later, when the filesystem is needed again.
        self.chain = key;
        self.push_layer(layer, raw);
        Ok(())
    }

    /// Run the command in a container over the (fully unpacked) rootfs.
    fn run_uncached(
        &mut self,
        raw: &str,
        opts: &RunOptions,
        args: Vec<String>,
        script: Option<&str>,
        mut env: Vec<String>,
    ) -> Result<NewLayer> {
        self.step += 1;
        let step_dir = self.work.join(format!("step-{}", self.step));
        let tmp = step_dir.join("mnt");
        fs::create_dir_all(&tmp)?;

        let mut resolved = Resolved::default();
        {
            let mount_env = MountEnv {
                context_dir: &self.context_dir,
                cache_root: &self.mount_cache_dir,
                tmp: &tmp,
                secrets: &self.secrets,
                ssh_sock: self.ssh_sock.as_deref(),
            };
            for mount in &opts.mounts {
                let root = self.mount_from_root(mount)?;
                mounts::resolve(mount, &mount_env, root.as_deref(), &mut resolved)?;
            }
        }

        if let Some(body) = script {
            let file = tmp.join("script");
            fs::write(&file, body)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
            resolved.mounts.push(MountSpec {
                source: file.to_string_lossy().into_owned(),
                target: SCRIPT_TARGET.to_owned(),
                kind: "bind".to_owned(),
                options: vec!["rbind".to_owned(), "ro".to_owned()],
            });
        }
        env.extend(resolved.env);

        let user = match self.state.user.as_str() {
            "" => None,
            user => Some(resolve_user(&self.rootfs, user)?),
        };
        // The namespace lives as long as `bridge`, i.e. until the end of this function.
        let (network, bridge) = self.resolve_network(opts.network)?;
        let resolv_conf = match bridge {
            Some(_) => Some(net::container_resolv_conf(&tmp)?),
            None => None,
        };
        let spec = RunSpec {
            args,
            env,
            cwd: self.state.workdir.clone(),
            user,
            mounts: resolved.mounts,
            network,
            resolv_conf,
            insecure: opts.insecure,
        };

        let layer = run_step(&self.store, &self.rootfs, &step_dir, &spec, raw)?;
        let _ = fs::remove_dir_all(&step_dir);
        Ok(layer)
    }

    /// The network namespace of a RUN: the host's, an empty one, or a new one on the
    /// bridge (kept alive by the returned guard).
    fn resolve_network(&mut self, requested: Network) -> Result<(NetworkMode, Option<BridgeNet>)> {
        match (requested, self.default_network) {
            (Network::None, _) => Ok((NetworkMode::None, None)),
            (Network::Host, _) | (Network::Default, DefaultNetwork::Host) => {
                Ok((NetworkMode::Host, None))
            }
            (Network::Default, DefaultNetwork::Bridge) => {
                if !net::available() {
                    if !self.network_warned {
                        self.network_warned = true;
                        eprintln!(
                            "warning: bridge networking needs `ip` and iptables (or nft): \
                             RUN steps use the host network (see --network)"
                        );
                    }
                    return Ok((NetworkMode::Host, None));
                }
                let bridge = BridgeNet::setup()
                    .context("bridge networking setup failed (--network=host bypasses it)")?;
                Ok((NetworkMode::Netns(bridge.netns_path()), Some(bridge)))
            }
        }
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
        // COPY reads the rootfs (existing directories, --chown names).
        self.materialize()?;

        let mut from: Option<String> = None;
        let mut chown: Option<String> = None;
        let mut chmod: Option<String> = None;
        let mut checksum: Option<String> = None;
        let mut excludes: Vec<String> = Vec::new();
        let mut parents = false;
        let mut keep_git_dir = false;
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
                "exclude" => excludes.push(self.expand(value?)?),
                "parents" => parents = flag.value.as_deref().map_or(Ok(true), parse_flag_bool)?,
                "checksum" if is_add => checksum = Some(self.expand(value?)?),
                "keep-git-dir" if is_add => {
                    keep_git_dir = flag.value.as_deref().map_or(Ok(true), parse_flag_bool)?;
                }
                "link" => {}
                other => bail!("unknown {keyword} flag --{other}"),
            }
        }

        let owner = chown.map(|c| resolve_chown(&self.rootfs, &c)).transpose()?;
        let mode = chmod.map(|m| parse_chmod(&m)).transpose()?;
        let exclude = (!excludes.is_empty()).then(|| Ignore::parse(&excludes.join("\n")));

        let mut bodies = args.heredocs.iter();
        let mut sources = Vec::new();
        for source in &args.sources {
            if source.starts_with("<<") {
                let h = bodies.next().context("heredoc source without a body")?;
                let content = if h.expand {
                    expand_text(&h.content, self.escape, &|n: &str| self.state.lookup(n))?
                } else {
                    h.content.clone()
                };
                sources.push(Source::Inline {
                    name: h.delimiter.clone(),
                    content,
                });
                continue;
            }

            let source = self.expand(source)?;
            if is_add && git::is_git_source(&source) {
                let source = git::parse(&source)?;
                // As with Docker, the SSH agent is only used when asked for.
                if source.is_ssh() && self.ssh_sock.is_none() {
                    anyhow::bail!("git over SSH needs `--ssh default`");
                }
                sources.push(Source::Git {
                    source,
                    keep_git_dir,
                });
                continue;
            }
            if is_add && (source.starts_with("http://") || source.starts_with("https://")) {
                sources.push(Source::Url(source));
            } else {
                sources.push(Source::Path(source));
            }
        }

        let (src_root, from_context) = match from.as_deref() {
            Some(reference) => (self.resolve_from(reference)?, false),
            None => (self.context_dir.clone(), true),
        };

        let git_token = match self.secrets.get("GIT_AUTH_TOKEN") {
            Some(secret) => Some(
                String::from_utf8_lossy(&secret_bytes(secret)?)
                    .trim()
                    .to_owned(),
            ),
            None => None,
        };

        let dest_raw = self.expand(&args.dest)?;
        let dest = join_posix(&self.state.workdir, &dest_raw);
        let tmp_dir = self.work.join("copy");
        let job = CopyJob {
            src_root: &src_root,
            ignore: from_context.then_some(&self.ignore),
            exclude: exclude.as_ref(),
            sources,
            dest: &dest,
            dest_slash: dest_raw.ends_with('/'),
            owner,
            mode,
            extract: is_add,
            parents,
            checksum,
            git_token: git_token.as_deref(),
            tmp_dir: &tmp_dir,
            store: &self.store,
            rootfs: &self.rootfs,
            created_by: raw,
        };
        let (layer, content_key) = build_copy_layer_keyed(&job)?;

        unpack_layer(OCI_LAYER_GZIP, &layer.path, &self.rootfs)?;
        self.advance_chain("COPY", &content_key);
        self.push_layer(layer, raw);
        self.applied = self.layers.len();
        Ok(())
    }
}
