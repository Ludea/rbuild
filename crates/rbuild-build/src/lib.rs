//! Build engine: executes the stages of a Dockerfile and writes the target
//! stage as an OCI image layout.
//!
//! - FROM: local and registry images (for any `--platform`), `scratch` and earlier stages;
//!   predefined `BUILDPLATFORM`/`TARGETARCH`... args.
//! - RUN: one layer each, with `--mount` (bind, cache, tmpfs, secret, ssh),
//!   `--network` and `--security`, heredoc scripts (shebangs included).
//! - COPY/ADD: build context with .dockerignore, globs, `--from`, `--chown`,
//!   `--chmod` (octal or symbolic), `--exclude`, `--parents`, heredocs, local
//!   archive extraction, HTTP(S) sources with `--checksum`, git repositories
//!   (`ADD https://host/repo.git#ref:subdir`, `--keep-git-dir`).
//! - ENV, ARG, WORKDIR, USER, CMD, ENTRYPOINT, EXPOSE, VOLUME, LABEL, STOPSIGNAL,
//!   SHELL, HEALTHCHECK, MAINTAINER, ONBUILD (inherited triggers are executed).
//!
//! Only the stages the target depends on are built. RUN and WORKDIR results are
//! cached (see [`BuildOptions::cache_dir`]): the key chains the filesystem so far
//! with the command, its environment, working directory, user and mounted content;
//! COPY contributes a content key that ignores mtimes. Layers are unpacked only
//! when something needs the filesystem, so a fully cached build unpacks nothing.
//!
//! RUN steps run on a private bridge network with NAT by default (needs `ip` and
//! iptables or nft; IPv4 only), on the host's network with `--network=host`, or
//! without network with `--network=none`.

mod cache;
mod copy;
mod git;
mod glob;
mod ignore;
mod mounts;
mod stage;
mod state;
mod util;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rbuild_image::{
    layout::{normalize_name, read_image, LayoutWriter},
    pull::{pull, Layer, Platform, PulledImage},
    store::BlobStore,
    unpack::unpack_layer,
};
use rbuild_parser::{expand::expand_word, parse, Dockerfile, Instruction, Stage, Stages};
use serde_json::{json, Value};

pub use crate::{
    cache::{Cache, PruneReport},
    mounts::SecretSource,
    stage::DefaultNetwork,
    util::{parse_size, resolve_user},
};
use crate::{
    ignore::Ignore,
    stage::{classify_from, source_refs, Ctx, FromRef},
    state::State,
    util::now_rfc3339,
};

pub struct BuildOptions {
    /// Build context (source of COPY/ADD).
    pub context_dir: PathBuf,
    /// Content of the `.dockerignore` file, if any.
    pub dockerignore: Option<String>,
    /// `--build-arg` values.
    pub build_args: BTreeMap<String, String>,
    /// Stage to build; the last stage when `None`.
    pub target: Option<String>,
    /// Scratch directory, removed at the end of the build. Requires root for RUN.
    pub work_dir: PathBuf,
    /// Directory of the layer cache and of `RUN --mount=type=cache` directories;
    /// `None` disables caching (cache mounts then live in the scratch directory).
    pub cache_dir: Option<PathBuf>,
    /// Print each instruction (and cache hits) on stderr.
    pub verbose: bool,
    /// Target platform (`os/arch[/variant]`); the host's when `None`.
    pub platform: Option<String>,
    /// Secrets available to `RUN --mount=type=secret`.
    pub secrets: BTreeMap<String, SecretSource>,
    /// SSH agent socket forwarded to `RUN --mount=type=ssh`.
    pub ssh_sock: Option<PathBuf>,
    /// Allow `RUN --security=insecure`.
    pub allow_insecure: bool,
    /// Network of RUN steps without `--network`.
    pub network: DefaultNetwork,
    /// OCI layout of each local image, by normalized name: used instead of the
    /// registry by `FROM` and `--from`.
    pub local_images: BTreeMap<String, PathBuf>,
}

/// Whether a build context is a git repository rather than a directory.
pub fn is_git_context(context: &str) -> bool {
    context.starts_with("github.com/")
        || (git::is_git_source(context) && (context.contains("://") || context.starts_with("git@")))
}

/// Clone the context `URL[#REF[:SUBDIR]]` into `dir` and return the directory to
/// build. `token` is the `GIT_AUTH_TOKEN` secret; `ssh` whether `--ssh` was given.
pub fn clone_context(
    context: &str,
    dir: &Path,
    token: Option<&SecretSource>,
    ssh: bool,
) -> Result<PathBuf> {
    let url = if context.starts_with("github.com/") {
        format!("https://{context}")
    } else {
        context.to_owned()
    };
    let source = git::parse(&url)?;
    if source.is_ssh() && !ssh {
        anyhow::bail!("git over SSH needs `--ssh default`");
    }
    let token = match token {
        Some(secret) => Some(
            String::from_utf8_lossy(&mounts::secret_bytes(secret)?)
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    let root = git::fetch(&source, dir, false, token.as_deref(), None)?;
    // A subdirectory that is a symlink must not lead out of the clone.
    if !root.canonicalize()?.starts_with(dir.canonicalize()?) {
        anyhow::bail!("the context leads outside of the repository");
    }
    Ok(root)
}

/// Download a remote context to the file `dest`.
pub fn download_context(url: &str, dest: &Path) -> Result<()> {
    copy::download(url, dest)
}

/// A context given as a file: a tar archive, compressed or not, is unpacked into
/// `dir` (returns `true`); anything else is a Dockerfile without a context.
pub fn unpack_context(input: &Path, dir: &Path) -> Result<bool> {
    fs::create_dir_all(dir)?;
    if copy::is_tar(input)? {
        let mut archive = tar::Archive::new(copy::decompressed(input)?);
        archive.set_preserve_permissions(true);
        archive.unpack(dir).context("cannot unpack the context")?;
        return Ok(true);
    }
    fs::copy(input, dir.join("Dockerfile"))?;
    Ok(false)
}

/// Build the target stage and write the image to `out` (OCI layout).
/// Returns the manifest digest.
pub async fn build(df: &Dockerfile, opts: &BuildOptions, out: &Path, tag: &str) -> Result<String> {
    let escape = df.directives.escape_char();
    let stages = df.stages()?;
    let target = match &opts.target {
        Some(t) => {
            stages
                .find(t)
                .with_context(|| format!("target stage {t:?} not found"))?
                .index
        }
        None => stages.stages.len() - 1,
    };

    let build_platform = Platform::host();
    let target_platform = match &opts.platform {
        Some(p) => Platform::parse(p)?,
        None => build_platform.clone(),
    };

    // ARG visible to FROM lines: the predefined platform args, then the ARG
    // declared before the first FROM.
    let mut global = predefined_args(&build_platform, &target_platform);
    for (name, value) in &opts.build_args {
        if global.contains_key(name) {
            global.insert(name.clone(), value.clone());
        }
    }
    for decl in &stages.global_args {
        let default = match &decl.default {
            Some(raw) => Some(expand_word(raw, escape, &|n: &str| global.get(n).cloned())?),
            None => None,
        };
        if let Some(v) = opts.build_args.get(&decl.name).cloned().or(default) {
            global.insert(decl.name.clone(), v);
        }
    }

    let _ = fs::remove_dir_all(&opts.work_dir);
    fs::create_dir_all(&opts.work_dir)?;
    let work = opts.work_dir.canonicalize()?;

    // Layers live in the cache's blob store when there is one, else in the scratch directory.
    let cache = opts.cache_dir.as_deref().map(Cache::open).transpose()?;
    let store = match &cache {
        Some(cache) => cache.store().clone(),
        None => BlobStore::open(&work.join("blobs"))?,
    };

    let mut builder = Build {
        stages: &stages,
        opts,
        escape,
        global,
        target_platform,
        ignore: Ignore::parse(opts.dockerignore.as_deref().unwrap_or("")),
        cache,
        store,
        mount_cache_dir: match &opts.cache_dir {
            Some(dir) => dir.join("mounts"),
            None => work.join("cache-mounts"),
        },
        work: work.clone(),
        names: stages.stages.iter().map(|s| s.name.clone()).collect(),
        done: BTreeMap::new(),
        ext_roots: BTreeMap::new(),
        copy_sources: BTreeSet::new(),
    };
    let result = builder.run(target, out, tag).await;

    let _ = fs::remove_dir_all(&work);
    result
}

fn predefined_args(build: &Platform, target: &Platform) -> BTreeMap<String, String> {
    let mut args = BTreeMap::new();
    for (prefix, platform) in [("BUILD", build), ("TARGET", target)] {
        args.insert(format!("{prefix}PLATFORM"), platform.to_string());
        args.insert(format!("{prefix}OS"), platform.os.clone());
        args.insert(format!("{prefix}ARCH"), platform.arch.clone());
        args.insert(
            format!("{prefix}VARIANT"),
            platform.variant.clone().unwrap_or_default(),
        );
    }
    args
}

/// A finished stage: its layers, final config and root filesystem.
struct StageDone {
    layers: Vec<Layer>,
    config: Value,
    rootfs: PathBuf,
}

struct Build<'a> {
    stages: &'a Stages,
    opts: &'a BuildOptions,
    escape: char,
    global: BTreeMap<String, String>,
    target_platform: Platform,
    ignore: Ignore,
    cache: Option<Cache>,
    store: BlobStore,
    mount_cache_dir: PathBuf,
    work: PathBuf,
    names: Vec<Option<String>>,
    done: BTreeMap<usize, StageDone>,
    ext_roots: BTreeMap<String, PathBuf>,
    /// Stages whose filesystem another stage reads (COPY --from, --mount=from).
    copy_sources: BTreeSet<usize>,
}

impl Build<'_> {
    async fn run(&mut self, target: usize, out: &Path, tag: &str) -> Result<String> {
        let (needed, copy_sources) = self.needed_stages(target)?;
        self.copy_sources = copy_sources;
        for idx in 0..=target {
            if needed.contains(&idx) {
                self.build_stage(idx).await?;
            }
        }

        let done = self
            .done
            .get(&target)
            .context("target stage was not built")?;
        let mut config = done.config.clone();
        config["created"] = json!(now_rfc3339());
        LayoutWriter::create(out)?.write_image(&done.layers, &config, tag)
    }

    /// Expanded `FROM` reference of a stage (ARG declared before the first FROM apply).
    fn base_ref(&self, stage: &Stage) -> Result<String> {
        Ok(expand_word(&stage.from.image, self.escape, &|n: &str| {
            self.global.get(n).cloned()
        })?)
    }

    /// Platform the base image of a stage is pulled for.
    fn stage_platform(&self, stage: &Stage) -> Result<Platform> {
        match &stage.from.platform {
            Some(raw) => {
                let expanded =
                    expand_word(raw, self.escape, &|n: &str| self.global.get(n).cloned())?;
                Platform::parse(&expanded)
            }
            None => Ok(self.target_platform.clone()),
        }
    }

    /// Index of the earlier stage named `reference`, if any.
    fn find_stage(&self, reference: &str, current: usize) -> Option<usize> {
        let lower = reference.to_ascii_lowercase();
        self.names
            .iter()
            .position(|n| n.as_deref() == Some(lower.as_str()))
            .filter(|i| *i < current)
    }

    /// The target stage and, transitively, the stages it builds on or reads from;
    /// plus the stages whose filesystem is read by another stage.
    fn needed_stages(&self, target: usize) -> Result<(BTreeSet<usize>, BTreeSet<usize>)> {
        let mut needed = BTreeSet::new();
        let mut read_from = BTreeSet::new();
        let mut stack = vec![target];
        while let Some(idx) = stack.pop() {
            if !needed.insert(idx) {
                continue;
            }
            let stage = &self.stages.stages[idx];
            if let Some(dep) = self.find_stage(&self.base_ref(stage)?, idx) {
                stack.push(dep);
            }
            for inst in &stage.instructions {
                for reference in source_refs(inst) {
                    if let FromRef::Stage(dep) = classify_from(&reference, &self.names, idx)? {
                        stack.push(dep);
                        read_from.insert(dep);
                    }
                }
            }
        }
        Ok((needed, read_from))
    }

    /// Like Docker, a local image of the right platform wins over the registry.
    async fn base_image(&self, image: &str, platform: &Platform) -> Result<PulledImage> {
        if let Some(layout) = self.opts.local_images.get(&normalize_name(image)) {
            let local = read_image(layout)?;
            if local.config["os"].as_str() == Some(platform.os.as_str())
                && local.config["architecture"].as_str() == Some(platform.arch.as_str())
            {
                return Ok(local);
            }
        }
        pull(image, platform, &self.store).await
    }

    /// Pull an image used by `--from=<image>` and unpack it.
    async fn fetch_external(&mut self, image: &str) -> Result<()> {
        if self.ext_roots.contains_key(image) {
            return Ok(());
        }
        let pulled = self
            .base_image(image, &self.target_platform)
            .await
            .with_context(|| format!("cannot pull {image} for --from"))?;
        let rootfs = self
            .work
            .join(format!("ext-{}", self.ext_roots.len()))
            .join("rootfs");
        fs::create_dir_all(&rootfs)?;
        for layer in &pulled.layers {
            unpack_layer(&layer.media_type, &layer.path, &rootfs)?;
        }
        self.ext_roots.insert(image.to_owned(), rootfs);
        Ok(())
    }

    async fn build_stage(&mut self, idx: usize) -> Result<()> {
        let stage = self.stages.stages[idx].clone();
        let image = self.base_ref(&stage)?;

        let base = match self.find_stage(&image, idx) {
            Some(dep) => {
                let d = self.done.get(&dep).context("base stage was not built")?;
                PulledImage {
                    layers: d.layers.clone(),
                    config: d.config.clone(),
                }
            }
            None if image == "scratch" => scratch(&self.stage_platform(&stage)?),
            None => {
                let platform = self.stage_platform(&stage)?;
                self.base_image(&image, &platform)
                    .await
                    .with_context(|| format!("line {}: FROM {image}", stage.line))?
            }
        };

        for inst in &stage.instructions {
            for reference in source_refs(inst) {
                if let FromRef::External(img) = classify_from(&reference, &self.names, idx)? {
                    self.fetch_external(&img).await?;
                }
            }
        }

        let stage_work = self.work.join(format!("stage-{idx}"));
        let rootfs = stage_work.join("rootfs");
        fs::create_dir_all(&rootfs)?;

        let state = State::from_config(base.config);
        let chain = state.base_chain();
        let mut ctx = Ctx {
            escape: self.escape,
            build_args: self.opts.build_args.clone(),
            global: self.global.clone(),
            state,
            layers: base.layers,
            rootfs,
            work: stage_work,
            step: 0,
            context_dir: self.opts.context_dir.clone(),
            ignore: self.ignore.clone(),
            stage_names: self.names.clone(),
            stage_roots: self
                .done
                .iter()
                .map(|(i, d)| (*i, d.rootfs.clone()))
                .collect(),
            ext_roots: self.ext_roots.clone(),
            current: idx,
            chain,
            cache: self.cache.clone(),
            verbose: self.opts.verbose,
            applied: 0,
            secrets: self.opts.secrets.clone(),
            ssh_sock: self.opts.ssh_sock.clone(),
            allow_insecure: self.opts.allow_insecure,
            mount_cache_dir: self.mount_cache_dir.clone(),
            store: self.store.clone(),
            default_network: self.opts.network,
            network_warned: false,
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
        ctx.finish(self.copy_sources.contains(&idx))?;

        self.done.insert(
            idx,
            StageDone {
                layers: ctx.layers,
                config: ctx.state.config,
                rootfs: ctx.rootfs,
            },
        );
        Ok(())
    }
}

/// Empty base image for `FROM scratch`.
fn scratch(platform: &Platform) -> PulledImage {
    PulledImage {
        layers: Vec::new(),
        config: json!({
            "architecture": platform.arch,
            "os": platform.os,
            "config": {},
            "rootfs": { "type": "layers", "diff_ids": [] },
            "history": [],
        }),
    }
}
