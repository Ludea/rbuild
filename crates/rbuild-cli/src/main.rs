use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use clap::Parser;
use rbuild_build::{build, BuildOptions};

/// Build an OCI image from a Dockerfile, without Docker.
/// Requires root (overlayfs + libcontainer).
#[derive(Parser)]
struct Cli {
    /// Build context directory
    #[arg(default_value = ".")]
    context: PathBuf,
    /// Dockerfile path
    #[arg(short, long, default_value = "Dockerfile")]
    file: PathBuf,
    /// Output OCI layout directory
    #[arg(short, long)]
    out: PathBuf,
    #[arg(short, long, default_value = "rbuild:latest")]
    tag: String,
    /// Build argument, KEY=VALUE (repeatable)
    #[arg(long = "build-arg", value_parser = parse_key_value)]
    build_args: Vec<(String, String)>,
    /// Stage to build (last stage by default)
    #[arg(long)]
    target: Option<String>,
    /// Scratch directory, removed after the build
    #[arg(long, default_value = "/var/lib/rbuild")]
    work: PathBuf,
    /// Directory of the RUN layer cache (default: ~/.cache/rbuild)
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Disable the build cache
    #[arg(long)]
    no_cache: bool,
    /// Do not print the executed instructions
    #[arg(short, long)]
    quiet: bool,
}

fn default_cache_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("/var/cache"))
        .join("rbuild")
}

fn parse_key_value(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .ok_or_else(|| format!("expected KEY=VALUE, got {s:?}"))
}

/// `<Dockerfile>.dockerignore` next to the Dockerfile wins over `<context>/.dockerignore`.
fn read_dockerignore(dockerfile: &Path, context: &Path) -> Option<String> {
    let mut specific = dockerfile.as_os_str().to_owned();
    specific.push(".dockerignore");
    fs::read_to_string(PathBuf::from(specific))
        .ok()
        .or_else(|| fs::read_to_string(context.join(".dockerignore")).ok())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let source = fs::read_to_string(&cli.file)
        .with_context(|| format!("cannot read {}", cli.file.display()))?;
    let dockerfile = rbuild_parser::parse(&source)
        .with_context(|| format!("cannot parse {}", cli.file.display()))?;

    let options = BuildOptions {
        dockerignore: read_dockerignore(&cli.file, &cli.context),
        context_dir: cli.context,
        build_args: cli.build_args.into_iter().collect::<BTreeMap<_, _>>(),
        target: cli.target,
        work_dir: cli.work,
        cache_dir: if cli.no_cache {
            None
        } else {
            Some(cli.cache_dir.unwrap_or_else(default_cache_dir))
        },
        verbose: !cli.quiet,
    };
    let digest = build(&dockerfile, &options, &cli.out, &cli.tag).await?;
    println!("wrote {} ({digest})", cli.out.display());
    Ok(())
}
