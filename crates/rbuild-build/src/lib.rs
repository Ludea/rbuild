//! Build engine: executes the stages of a Dockerfile and writes the target
//! stage as an OCI image layout.
//!
//! Supported: FROM (registry image, `scratch` or an earlier stage), RUN (one
//! layer each), COPY/ADD (build context with .dockerignore, `--from`,
//! `--chown`, `--chmod`, heredocs, local archive extraction for ADD), ENV, ARG,
//! WORKDIR, USER, CMD, ENTRYPOINT, EXPOSE, VOLUME, LABEL, STOPSIGNAL, SHELL,
//! HEALTHCHECK, MAINTAINER, ONBUILD (triggers of the base image are executed).
//! Only the stages the target depends on are built.
//!
//! RUN layers are cached (see `BuildOptions::cache_dir`): the key chains the
//! filesystem so far with the command, its environment, working directory and user;
//! COPY contributes a content key that ignores mtimes.
//!
//! Not yet: remote ADD sources, RUN --mount/--network, cache pruning.

mod cache;
mod copy;
mod glob;
mod ignore;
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
    layout::LayoutWriter,
    pull::{pull, Layer, PulledImage},
    unpack::unpack_layer,
};
use rbuild_parser::{expand::expand_word, parse, Dockerfile, Instruction, Stage, Stages};
use serde_json::{json, Value};

use crate::{
    cache::Cache,
    ignore::Ignore,
    stage::{classify_from, copy_from, Ctx, FromRef},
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
    /// Directory of the RUN layer cache; `None` disables caching.
    pub cache_dir: Option<PathBuf>,
    /// Print each instruction (and cache hits) on stderr.
    pub verbose: bool,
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

    let _ = fs::remove_dir_all(&opts.work_dir);
    fs::create_dir_all(&opts.work_dir)?;
    let work = opts.work_dir.canonicalize()?;

    let mut builder = Build {
        stages: &stages,
        opts,
        escape,
        global,
        ignore: Ignore::parse(opts.dockerignore.as_deref().unwrap_or("")),
        cache: opts.cache_dir.as_deref().map(Cache::open).transpose()?,
        work: work.clone(),
        names: stages.stages.iter().map(|s| s.name.clone()).collect(),
        done: BTreeMap::new(),
        ext_roots: BTreeMap::new(),
    };
    let result = builder.run(target, out, tag).await;

    let _ = fs::remove_dir_all(&work);
    result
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
    ignore: Ignore,
    cache: Option<Cache>,
    work: PathBuf,
    names: Vec<Option<String>>,
    done: BTreeMap<usize, StageDone>,
    ext_roots: BTreeMap<String, PathBuf>,
}

impl Build<'_> {
    async fn run(&mut self, target: usize, out: &Path, tag: &str) -> Result<String> {
        let needed = self.needed_stages(target)?;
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

    /// Index of the earlier stage named `reference`, if any.
    fn find_stage(&self, reference: &str, current: usize) -> Option<usize> {
        let lower = reference.to_ascii_lowercase();
        self.names
            .iter()
            .position(|n| n.as_deref() == Some(lower.as_str()))
            .filter(|i| *i < current)
    }

    /// The target stage and, transitively, the stages it builds on or copies from.
    fn needed_stages(&self, target: usize) -> Result<BTreeSet<usize>> {
        let mut needed = BTreeSet::new();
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
                if let Some(from) = copy_from(inst) {
                    if let FromRef::Stage(dep) = classify_from(from, &self.names, idx)? {
                        stack.push(dep);
                    }
                }
            }
        }
        Ok(needed)
    }

    /// Pull an image used by `COPY --from=<image>` and unpack it.
    async fn fetch_external(&mut self, image: &str) -> Result<()> {
        if self.ext_roots.contains_key(image) {
            return Ok(());
        }
        let pulled = pull(image)
            .await
            .with_context(|| format!("cannot pull {image} for COPY --from"))?;
        let rootfs = self
            .work
            .join(format!("ext-{}", self.ext_roots.len()))
            .join("rootfs");
        fs::create_dir_all(&rootfs)?;
        for layer in &pulled.layers {
            unpack_layer(&layer.media_type, &layer.data, &rootfs)?;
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
            None if image == "scratch" => scratch(),
            None => pull(&image)
                .await
                .with_context(|| format!("line {}: FROM {image}", stage.line))?,
        };

        for inst in &stage.instructions {
            if let Some(from) = copy_from(inst) {
                if let FromRef::External(img) = classify_from(from, &self.names, idx)? {
                    self.fetch_external(&img).await?;
                }
            }
        }

        let stage_work = self.work.join(format!("stage-{idx}"));
        let rootfs = stage_work.join("rootfs");
        fs::create_dir_all(&rootfs)?;
        for layer in &base.layers {
            unpack_layer(&layer.media_type, &layer.data, &rootfs)?;
        }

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
