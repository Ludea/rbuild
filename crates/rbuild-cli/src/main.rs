use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::IsTerminal,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use rbuild_build::{
    build, clone_context, download_context, is_git_context, parse_size, unpack_context,
    BuildOptions, Cache, DefaultNetwork, SecretSource,
};
use rbuild_exec::tty::read_secret;
use rbuild_image::login::{login, logout};
use rbuild_image::push::{credentials_from_docker_config, push, registry_of, Credentials};
use rbuild_runtime::{
    self as runtime, Container, CreateOptions, ExecOptions, ImageInfo, LimitOptions, Network,
    Status, Store,
};

/// Build OCI images from Dockerfiles, without Docker.
/// Builds require root (overlayfs + libcontainer).
#[derive(Parser)]
#[command(name = "rbuild", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
// Parsed once per process: the size of the variants does not matter.
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Build an image from a Dockerfile (the default: `rbuild .` is `rbuild build .`)
    Build(BuildArgs),
    /// Create and start a container from an image
    #[command(disable_help_flag = true)]
    Run(RunArgs),
    /// List containers (running ones, or all with -a)
    Ps {
        #[arg(short, long)]
        all: bool,
        /// Print only the container ids
        #[arg(short, long)]
        quiet: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Stop running containers (SIGTERM, then SIGKILL)
    Stop {
        #[arg(required = true)]
        containers: Vec<String>,
        /// Seconds to wait before SIGKILL
        #[arg(short = 't', long, default_value_t = 10)]
        time: u64,
        #[command(flatten)]
        root: RootArg,
    },
    /// Stop containers, then start them again
    Restart {
        #[arg(required = true)]
        containers: Vec<String>,
        /// Seconds to wait before SIGKILL
        #[arg(short = 't', long, default_value_t = 10)]
        time: u64,
        #[command(flatten)]
        root: RootArg,
    },
    /// Wait for containers to stop, then print their exit codes
    Wait {
        #[arg(required = true)]
        containers: Vec<String>,
        #[command(flatten)]
        root: RootArg,
    },
    /// Rename a container
    Rename {
        container: String,
        name: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Send a signal to running containers
    Kill {
        #[arg(required = true)]
        containers: Vec<String>,
        #[arg(short, long, default_value = "KILL")]
        signal: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Start stopped containers, with the files they had
    Start {
        #[arg(required = true)]
        containers: Vec<String>,
        #[command(flatten)]
        root: RootArg,
    },
    /// Remove containers
    Rm {
        #[arg(required = true)]
        containers: Vec<String>,
        /// Kill running containers first
        #[arg(short, long)]
        force: bool,
        /// Also remove their anonymous volumes
        #[arg(short, long)]
        volumes: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Show containers or images as JSON
    Inspect {
        #[arg(required = true)]
        names: Vec<String>,
        /// Template: {{.Field}} and {{json .Field}}
        #[arg(short, long)]
        format: Option<String>,
        #[command(flatten)]
        root: RootArg,
    },
    /// Manage containers
    Container {
        #[command(subcommand)]
        action: ContainerCommand,
        #[command(flatten)]
        root: RootArg,
    },
    /// Manage images
    Image {
        #[command(subcommand)]
        action: ImageCommand,
        #[command(flatten)]
        root: RootArg,
    },
    /// Manage the whole store
    System {
        #[command(subcommand)]
        action: SystemCommand,
        #[command(flatten)]
        root: RootArg,
    },
    /// Manage networks
    Network {
        #[command(subcommand)]
        action: NetworkCommand,
        #[command(flatten)]
        root: RootArg,
    },
    /// List local images
    Images {
        /// Print only the image ids
        #[arg(short, long)]
        quiet: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Download an image from a registry
    Pull {
        reference: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Name a local image, a layout directory or a registry image
    Tag {
        source: String,
        target: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Remove images
    Rmi {
        #[arg(required = true)]
        images: Vec<String>,
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Run a command in a running container
    Exec(ExecArgs),
    /// List the published ports of a container
    Port {
        container: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Manage volumes
    Volume {
        #[command(subcommand)]
        action: VolumeCommand,
        #[command(flatten)]
        root: RootArg,
    },
    /// Print the output of a detached container
    Logs {
        container: String,
        /// Keep printing until the container stops
        #[arg(short, long)]
        follow: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Internal: the process waiting for a detached container
    #[command(name = "__supervise", hide = true)]
    Supervise {
        id: String,
        #[command(flatten)]
        root: RootArg,
    },
    /// Push an image built by rbuild to a registry
    Push {
        /// Local image name, or an OCI layout directory followed by REFERENCE
        source: String,
        /// Destination of a layout directory, e.g. ghcr.io/me/app:1.0
        reference: Option<String>,
        /// Image to push when the layout holds several (its `--tag` at build time)
        #[arg(long)]
        tag: Option<String>,
        /// Registry user (default: $RBUILD_REGISTRY_USERNAME, else `docker login` config)
        #[arg(long)]
        username: Option<String>,
        /// Read the registry password from stdin (default: $RBUILD_REGISTRY_PASSWORD)
        #[arg(long)]
        password_stdin: bool,
        #[command(flatten)]
        root: RootArg,
    },
    /// Log in to a registry
    Login {
        /// Registry host (default: Docker Hub)
        server: Option<String>,
        #[arg(short, long)]
        username: Option<String>,
        /// Visible to other users: prefer --password-stdin
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
    },
    /// Log out from a registry
    Logout {
        /// Registry host (default: Docker Hub)
        server: Option<String>,
    },
    /// Inspect or clean the build cache
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
}

#[derive(Subcommand)]
enum ContainerCommand {
    /// Remove stopped containers
    Prune {
        /// Do not ask for confirmation
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Remove images without a name
    Prune {
        /// Every image that no container uses
        #[arg(short, long)]
        all: bool,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SystemCommand {
    /// Remove stopped containers, unused networks and images without a name
    Prune {
        /// Every image that no container uses
        #[arg(short, long)]
        all: bool,
        /// Unused anonymous volumes too
        #[arg(long)]
        volumes: bool,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum NetworkCommand {
    /// Create a network, where containers find each other by name
    Create { name: String },
    /// List networks
    Ls,
    /// Remove unused networks
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Remove every network without containers
    Prune {
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum VolumeCommand {
    /// Create a volume
    Create { name: String },
    /// List volumes
    Ls,
    /// Remove unused volumes
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Remove unused anonymous volumes
    Prune {
        /// Named volumes too
        #[arg(short, long)]
        all: bool,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Remove old cache entries
    Prune {
        /// Cache directory (default: ~/.cache/rbuild)
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Remove entries unused for this long (e.g. 7d, 12h, 30m)
        #[arg(long)]
        older_than: Option<String>,
        /// Then remove least recently used entries until the cache fits (e.g. 10G)
        #[arg(long)]
        max_size: Option<String>,
        /// Remove everything, including the persistent cache mounts
        #[arg(long)]
        all: bool,
    },
    /// Show the number of entries and the size of the cache
    Size {
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

#[derive(Args)]
struct RootArg {
    /// Runtime directory (default: $RBUILD_ROOT, else /var/lib/rbuild-runtime)
    #[arg(long = "root")]
    root: Option<PathBuf>,
}

impl RootArg {
    fn open(&self) -> Result<Store> {
        let dir = self
            .root
            .clone()
            .or_else(|| std::env::var_os("RBUILD_ROOT").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/var/lib/rbuild-runtime"));
        Store::open(&dir)
    }
}

#[derive(Args)]
struct RunArgs {
    /// OCI layout directory (`rbuild build --out`) or registry reference
    image: String,
    /// Command and arguments, replacing the image's CMD
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
    /// Run in the background and print the container id
    #[arg(short, long)]
    detach: bool,
    /// Keep stdin open
    #[arg(short, long)]
    interactive: bool,
    /// Allocate a pseudoterminal
    #[arg(short, long)]
    tty: bool,
    #[arg(long)]
    name: Option<String>,
    /// Remove the container when it exits
    #[arg(long)]
    rm: bool,
    /// KEY=VALUE, or KEY to pass the host's value (repeatable)
    #[arg(short, long = "env")]
    env: Vec<String>,
    /// File of KEY=VALUE lines, overridden by -e (repeatable)
    #[arg(long)]
    env_file: Vec<PathBuf>,
    /// [HOST_PATH|NAME:]CONTAINER_PATH[:ro] (repeatable)
    #[arg(short, long = "volume")]
    volume: Vec<String>,
    #[arg(short, long)]
    workdir: Option<String>,
    #[arg(short, long)]
    user: Option<String>,
    #[arg(long)]
    entrypoint: Option<String>,
    /// bridge (private network with NAT), host, none or a network's name
    #[arg(long, default_value = "bridge")]
    network: String,
    /// Another name on a user-defined network (repeatable)
    #[arg(long)]
    network_alias: Vec<String>,
    /// [[IP:][HOST_PORT]:]CONTAINER_PORT[/tcp|udp] (repeatable)
    #[arg(short, long)]
    publish: Vec<String>,
    /// Publish every exposed port on a random host port
    #[arg(short = 'P', long)]
    publish_all: bool,
    /// All capabilities and devices, writable /sys
    #[arg(long)]
    privileged: bool,
    /// Container host name
    #[arg(short = 'h', long)]
    hostname: Option<String>,
    /// NAME:IP added to /etc/hosts; `host-gateway` is the host (repeatable)
    #[arg(long)]
    add_host: Vec<String>,
    /// Print help (`-h` is the host name, as with Docker)
    #[arg(long, action = clap::ArgAction::Help)]
    #[allow(dead_code)]
    help: Option<bool>,
    /// Only `seccomp=unconfined`
    #[arg(long, value_parser = ["seccomp=unconfined"])]
    security_opt: Vec<String>,
    /// Add a Linux capability, or ALL (repeatable)
    #[arg(long)]
    cap_add: Vec<String>,
    /// Drop a Linux capability, or ALL (repeatable)
    #[arg(long)]
    cap_drop: Vec<String>,
    /// Memory limit, e.g. 512m
    #[arg(short, long)]
    memory: Option<String>,
    /// Memory plus swap; -1 for unlimited swap
    #[arg(long, allow_hyphen_values = true)]
    memory_swap: Option<String>,
    /// Soft memory limit
    #[arg(long)]
    memory_reservation: Option<String>,
    /// Number of CPUs, e.g. 1.5
    #[arg(long)]
    cpus: Option<f64>,
    /// Relative CPU weight
    #[arg(short, long)]
    cpu_shares: Option<u64>,
    /// CPUs allowed, e.g. 0-2,4
    #[arg(long)]
    cpuset_cpus: Option<String>,
    /// Maximum number of processes; -1 for unlimited
    #[arg(long, allow_hyphen_values = true)]
    pids_limit: Option<i64>,
    /// Image to use when the layout holds several
    #[arg(long)]
    tag: Option<String>,
    #[command(flatten)]
    root: RootArg,
}

#[derive(clap::Args)]
struct ExecArgs {
    /// Keep stdin open
    #[arg(short, long)]
    interactive: bool,
    /// Allocate a pseudoterminal
    #[arg(short, long)]
    tty: bool,
    /// Run in the background
    #[arg(short, long)]
    detach: bool,
    /// KEY=VALUE, or KEY to pass the host's value (repeatable)
    #[arg(short, long = "env")]
    env: Vec<String>,
    /// File of KEY=VALUE lines, overridden by -e (repeatable)
    #[arg(long)]
    env_file: Vec<PathBuf>,
    #[arg(short, long)]
    workdir: Option<String>,
    #[arg(short, long)]
    user: Option<String>,
    #[command(flatten)]
    root: RootArg,
    container: String,
    /// Command and arguments
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

/// Docker's check for `-it` with a redirected stdin.
fn require_terminal(interactive: bool, tty: bool) -> Result<()> {
    if interactive && tty && !std::io::stdin().is_terminal() {
        anyhow::bail!("the input device is not a TTY");
    }
    Ok(())
}

/// The entries of the `--env-file`s followed by those of `-e`, which win.
fn with_env_files(files: &[PathBuf], env: Vec<String>) -> Result<Vec<String>> {
    let mut all = Vec::new();
    for file in files {
        let text =
            fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
        all.extend(
            text.lines()
                .map(str::trim_start)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(String::from),
        );
    }
    all.extend(env);
    Ok(all)
}

fn exec_command(args: ExecArgs) -> Result<()> {
    if !args.detach {
        require_terminal(args.interactive, args.tty)?;
    }
    let store = args.root.open()?;
    let id = store.find(&args.container)?.config.id;
    let options = ExecOptions {
        args: args.args,
        env: with_env_files(&args.env_file, args.env)?,
        workdir: args.workdir,
        user: args.user,
        tty: args.tty,
        interactive: args.interactive,
        detach: args.detach,
    };
    let code = runtime::exec(&store, &id, options)?;
    std::process::exit(code)
}

/// `--network`: a built-in mode, or the name of a user-defined network.
fn parse_run_network(network: &str) -> (Network, Option<String>) {
    match network {
        "bridge" | "default" => (Network::Bridge, None),
        "host" => (Network::Host, None),
        "none" => (Network::None, None),
        name => (Network::Bridge, Some(name.to_owned())),
    }
}

/// The command that supervises a detached container: this binary.
fn supervisor_command(store: &Store, id: &str) -> Result<std::process::Command> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command
        .arg("__supervise")
        .arg(id)
        .arg("--root")
        .arg(store.root());
    Ok(command)
}

async fn run_command(args: RunArgs) -> Result<()> {
    if !args.detach {
        require_terminal(args.interactive, args.tty)?;
    }
    let store = args.root.open()?;
    let (network, network_name) = parse_run_network(&args.network);
    let options = CreateOptions {
        image: args.image,
        tag: args.tag,
        name: args.name,
        args: args.args,
        entrypoint: args.entrypoint,
        env: with_env_files(&args.env_file, args.env)?,
        workdir: args.workdir,
        user: args.user,
        volumes: args.volume,
        network,
        publish: args.publish,
        publish_all: args.publish_all,
        tty: args.tty,
        interactive: args.interactive,
        limits: LimitOptions {
            memory: args.memory,
            memory_swap: args.memory_swap,
            memory_reservation: args.memory_reservation,
            cpus: args.cpus,
            cpu_shares: args.cpu_shares,
            cpuset_cpus: args.cpuset_cpus,
            pids_limit: args.pids_limit,
        },
        privileged: args.privileged,
        unconfined: !args.security_opt.is_empty(),
        hostname: args.hostname,
        extra_hosts: args.add_host,
        network_name,
        network_aliases: args.network_alias,
        cap_add: args.cap_add,
        cap_drop: args.cap_drop,
        auto_remove: args.rm,
    };
    let id = runtime::create(&store, options).await?;

    if args.detach {
        runtime::start_detached(&store, &id, supervisor_command(&store, &id)?)?;
        println!("{id}");
        return Ok(());
    }
    // In the foreground this process supervises the container and exits like it.
    let code = runtime::supervise(&store, &id)?;
    std::process::exit(code)
}

fn plural(n: u64, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

fn elapsed(since: u64, now: u64) -> String {
    match now.saturating_sub(since) {
        s if s < 60 => plural(s, "second"),
        s if s < 3600 => plural(s / 60, "minute"),
        s if s < 86_400 => plural(s / 3600, "hour"),
        s => plural(s / 86_400, "day"),
    }
}

fn status_text(container: &Container, now: u64) -> String {
    let state = &container.state;
    match state.status {
        Status::Created => "Created".to_owned(),
        Status::Running => format!("Up {}", elapsed(state.started.unwrap_or(now), now)),
        Status::Exited => format!(
            "Exited ({}) {} ago",
            state.exit_code.map_or("?".to_owned(), |c| c.to_string()),
            elapsed(state.finished.unwrap_or(now), now)
        ),
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Decimal units, like Docker.
fn size_text(bytes: u64) -> String {
    match bytes {
        b if b < 1_000 => format!("{b}B"),
        b if b < 1_000_000 => format!("{:.1}kB", b as f64 / 1e3),
        b if b < 1_000_000_000 => format!("{:.1}MB", b as f64 / 1e6),
        b => format!("{:.2}GB", b as f64 / 1e9),
    }
}

fn print_images(images: &[ImageInfo], quiet: bool) {
    if !quiet {
        println!(
            "{:<40}  {:<20}  {:<12}  {:<10}  SIZE",
            "REPOSITORY", "TAG", "IMAGE ID", "CREATED"
        );
    }
    for image in images {
        let id = image.id.get(..12).unwrap_or(&image.id);
        if quiet {
            println!("{id}");
            continue;
        }
        let created = image.created.as_deref().and_then(|c| c.get(..10));
        let mut names: Vec<(&str, &str)> = image
            .tags
            .iter()
            .map(|t| t.rsplit_once(':').unwrap_or((t, "<none>")))
            .collect();
        if names.is_empty() {
            names.push(("<none>", "<none>"));
        }
        for (repository, tag) in names {
            println!(
                "{repository:<40}  {tag:<20}  {id:<12}  {:<10}  {}",
                created.unwrap_or(""),
                size_text(image.size)
            );
        }
    }
}

/// Docker's confirmation before a prune: only `y` goes ahead.
fn confirm(force: bool, what: &str) -> Result<bool> {
    if force {
        return Ok(true);
    }
    eprint!("WARNING! This will remove {what}.\nAre you sure you want to continue? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

fn print_removed(removed: &[String]) {
    for item in removed {
        println!("{item}");
    }
}

fn ports_text(container: &Container) -> String {
    let ports = container.state.ports.iter().map(|p| {
        format!(
            "{}:{}->{}/{}",
            p.host_ip,
            p.host_port,
            p.container_port,
            p.protocol.name()
        )
    });
    ports.collect::<Vec<_>>().join(", ")
}

fn print_containers(containers: &[Container], quiet: bool) {
    if quiet {
        for c in containers {
            println!("{}", c.config.id);
        }
        return;
    }
    println!(
        "{:<12}  {:<28}  {:<22}  {:<15}  {:<28}  {:<15}  {:<28}  NAMES",
        "CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "IP", "PORTS"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for c in containers {
        let command = format!("\"{}\"", truncate(&c.config.args.join(" "), 20));
        println!(
            "{:<12}  {:<28}  {:<22}  {:<15}  {:<28}  {:<15}  {:<28}  {}",
            c.config.id,
            truncate(&c.config.image, 28),
            command,
            format!("{} ago", elapsed(c.config.created, now)),
            status_text(c, now),
            c.state.ip.as_deref().unwrap_or(""),
            ports_text(c),
            c.config.name
        );
    }
}

#[derive(Args)]
struct BuildArgs {
    /// Build context: a directory, a git URL, an archive URL, or `-` for stdin
    #[arg(default_value = ".")]
    context: PathBuf,
    /// Dockerfile path, or `-` for stdin (default: `Dockerfile` in the context)
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Write an OCI layout directory instead of storing a local image
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Always pull base images, even when a local one has the name
    #[arg(long)]
    pull: bool,
    /// Name of the image (repeatable)
    #[arg(short, long)]
    tag: Vec<String>,
    #[command(flatten)]
    root: RootArg,
    /// Build argument, KEY=VALUE (repeatable)
    #[arg(long = "build-arg", value_parser = parse_key_value)]
    build_args: Vec<(String, String)>,
    /// Stage to build (last stage by default)
    #[arg(long)]
    target: Option<String>,
    /// Target platform, os/arch[/variant] (default: the host's)
    #[arg(long)]
    platform: Option<String>,
    /// Secret for RUN --mount=type=secret: id=NAME,src=FILE or id=NAME,env=VAR (repeatable)
    #[arg(long, value_parser = parse_secret)]
    secret: Vec<(String, SecretSource)>,
    /// SSH agent for RUN --mount=type=ssh and ADD: `default` ($SSH_AUTH_SOCK) or a socket path
    #[arg(long)]
    ssh: Option<String>,
    /// Entitlement: security.insecure or network.host (repeatable)
    #[arg(long)]
    allow: Vec<String>,
    /// Scratch directory, removed after the build
    #[arg(long, default_value = "/var/lib/rbuild")]
    work: PathBuf,
    /// Network of RUN steps: `bridge` (private network with NAT) or `host`
    #[arg(long, default_value = "bridge", value_parser = parse_network)]
    network: DefaultNetwork,
    /// Directory of the layer cache (default: ~/.cache/rbuild)
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Disable the build cache
    #[arg(long)]
    no_cache: bool,
    /// Do not print the executed instructions
    #[arg(short, long)]
    quiet: bool,
}

fn parse_key_value(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .ok_or_else(|| format!("expected KEY=VALUE, got {s:?}"))
}

fn parse_network(s: &str) -> Result<DefaultNetwork, String> {
    match s {
        "bridge" => Ok(DefaultNetwork::Bridge),
        "host" => Ok(DefaultNetwork::Host),
        other => Err(format!("unknown network {other:?}: use bridge or host")),
    }
}

fn parse_secret(s: &str) -> Result<(String, SecretSource), String> {
    let (mut id, mut src, mut env) = (None, None, None);
    for field in s.split(',') {
        match field.split_once('=') {
            Some(("id", v)) => id = Some(v.to_owned()),
            Some(("src" | "source", v)) => src = Some(PathBuf::from(v)),
            Some(("env", v)) => env = Some(v.to_owned()),
            _ => return Err(format!("invalid --secret field {field:?}")),
        }
    }
    let id = id.ok_or_else(|| "--secret requires id=NAME".to_owned())?;
    let source = match (src, env) {
        (Some(path), None) => SecretSource::File(path),
        (None, Some(var)) => SecretSource::Env(var),
        // Like BuildKit: without src or env, the value comes from $ID.
        (None, None) => SecretSource::Env(id.clone()),
        (Some(_), Some(_)) => return Err("--secret takes either src= or env=, not both".to_owned()),
    };
    Ok((id, source))
}

fn default_cache_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("/var/cache"))
        .join("rbuild")
}

/// `30m`, `12h`, `7d`, `2w`, `45s`.
fn parse_age(s: &str) -> Result<Duration> {
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let n: u64 = number
        .parse()
        .with_context(|| format!("invalid duration {s:?}"))?;
    let seconds = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => bail!("invalid duration {s:?}: use s, m, h, d or w"),
    };
    Ok(Duration::from_secs(n * seconds))
}

/// `<Dockerfile>.dockerignore` next to the Dockerfile wins over `<context>/.dockerignore`.
fn read_dockerignore(dockerfile: &Path, context: &Path) -> Option<String> {
    let mut specific = dockerfile.as_os_str().to_owned();
    specific.push(".dockerignore");
    fs::read_to_string(PathBuf::from(specific))
        .ok()
        .or_else(|| fs::read_to_string(context.join(".dockerignore")).ok())
}

fn resolve_ssh(value: Option<&str>) -> Result<Option<PathBuf>> {
    match value {
        None => Ok(None),
        Some("default") => std::env::var_os("SSH_AUTH_SOCK")
            .map(PathBuf::from)
            .map(Some)
            .context("--ssh default: SSH_AUTH_SOCK is not set"),
        Some(other) => Ok(Some(PathBuf::from(
            other.strip_prefix("default=").unwrap_or(other),
        ))),
    }
}

/// Explicit credentials (flags, then environment), else the `docker login` config.
fn registry_credentials(
    reference: &str,
    username: Option<String>,
    password_stdin: bool,
) -> Result<Option<Credentials>> {
    let username = username.or_else(|| std::env::var("RBUILD_REGISTRY_USERNAME").ok());
    let Some(username) = username else {
        return Ok(credentials_from_docker_config(&registry_of(reference)?));
    };
    let password = if password_stdin {
        std::io::read_to_string(std::io::stdin())?
            .trim_end()
            .to_owned()
    } else {
        std::env::var("RBUILD_REGISTRY_PASSWORD")
            .context("a username needs a password: --password-stdin or $RBUILD_REGISTRY_PASSWORD")?
    };
    Ok(Some(Credentials { username, password }))
}

/// What `login` was not given on the command line is asked for.
fn ask_credentials(
    username: Option<String>,
    password: Option<String>,
    password_stdin: bool,
) -> Result<Credentials> {
    let interactive = std::io::stdin().is_terminal();
    let username = match username {
        Some(username) => username,
        None if interactive && !password_stdin => {
            eprint!("Username: ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim().to_owned()
        }
        None => bail!("--username is needed"),
    };
    let password = match password {
        Some(password) => password,
        None if password_stdin => std::io::read_to_string(std::io::stdin())?
            .trim_end()
            .to_owned(),
        None if interactive => read_secret("Password: ")?,
        None => bail!("--password-stdin is needed without a terminal"),
    };
    if username.is_empty() || password.is_empty() {
        bail!("the username and the password must not be empty");
    }
    Ok(Credentials { username, password })
}

fn cache_command(action: CacheCommand) -> Result<()> {
    match action {
        CacheCommand::Prune {
            cache_dir,
            older_than,
            max_size,
            all,
        } => {
            let cache = Cache::open(&cache_dir.unwrap_or_else(default_cache_dir))?;
            let report = cache.prune(
                older_than.as_deref().map(parse_age).transpose()?,
                max_size.as_deref().map(parse_size).transpose()?,
                all,
            )?;
            println!(
                "removed {} entries, freed {} bytes",
                report.removed_entries, report.freed_bytes
            );
        }
        CacheCommand::Size { cache_dir } => {
            let cache = Cache::open(&cache_dir.unwrap_or_else(default_cache_dir))?;
            let (entries, bytes) = cache.stats()?;
            println!("{entries} entries, {bytes} bytes");
        }
    }
    Ok(())
}

/// A fetched context, removed when dropped.
struct Checkout(PathBuf);

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `file` inside a fetched context, never outside of it.
fn dockerfile_in(context: &Path, file: Option<&Path>) -> Result<PathBuf> {
    let file = file.unwrap_or(Path::new("Dockerfile"));
    if file.as_os_str() == "-" {
        return Ok(file.to_owned());
    }
    let file = context.join(file);
    if !file
        .canonicalize()
        .with_context(|| format!("cannot read {}", file.display()))?
        .starts_with(context.canonicalize()?)
    {
        bail!("the Dockerfile is outside of the context");
    }
    Ok(file)
}

/// The context directory and the Dockerfile, fetching the context when it is
/// not a local directory.
fn prepare_context(args: &BuildArgs, ssh: bool) -> Result<(PathBuf, PathBuf, Option<Checkout>)> {
    let remote = args.context.to_str().filter(|_| !args.context.exists());
    let stdin = args.context.as_os_str() == "-";
    let git = remote.filter(|c| is_git_context(c));
    let archive = remote.filter(|c| c.starts_with("https://") || c.starts_with("http://"));
    if !stdin && git.is_none() && archive.is_none() {
        let file = match &args.file {
            Some(file) => file.clone(),
            None => args.context.join("Dockerfile"),
        };
        return Ok((args.context.clone(), file, None));
    }

    let name = format!("rbuild-context-{}", std::process::id());
    let checkout = Checkout(args.work.with_file_name(name));
    if let Some(url) = git {
        let token = args
            .secret
            .iter()
            .find(|(id, _)| id == "GIT_AUTH_TOKEN")
            .map(|(_, secret)| secret);
        let context = clone_context(url, &checkout.0, token, ssh)?;
        let file = dockerfile_in(&context, args.file.as_deref())?;
        return Ok((context, file, Some(checkout)));
    }

    fs::create_dir_all(&checkout.0)?;
    let input = checkout.0.join("input");
    match archive {
        Some(url) if !stdin => download_context(url, &input)?,
        _ => {
            if args.file.as_deref() == Some(Path::new("-")) {
                bail!("stdin cannot be both the context and the Dockerfile");
            }
            std::io::copy(&mut std::io::stdin().lock(), &mut fs::File::create(&input)?)?;
        }
    }
    let context = checkout.0.join("context");
    let file = if unpack_context(&input, &context)? {
        dockerfile_in(&context, args.file.as_deref())?
    } else {
        context.join("Dockerfile")
    };
    Ok((context, file, Some(checkout)))
}

async fn build_command(args: BuildArgs) -> Result<()> {
    let ssh_sock = resolve_ssh(args.ssh.as_deref())?;
    if let Some(sock) = &ssh_sock {
        // libssh2 (git over SSH) only reads the variable. No other thread runs yet.
        std::env::set_var("SSH_AUTH_SOCK", sock);
    }

    // `_checkout` keeps a downloaded context until the end of the build.
    let (context, file, _checkout) = prepare_context(&args, ssh_sock.is_some())?;
    let source = if file.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?
    };
    let dockerfile = rbuild_parser::parse(&source)
        .with_context(|| format!("cannot parse {}", file.display()))?;

    let mut allow_insecure = false;
    for entitlement in &args.allow {
        match entitlement.as_str() {
            "security.insecure" => allow_insecure = true,
            // The build already uses the host network.
            "network.host" => {}
            other => bail!("unknown entitlement {other:?}"),
        }
    }

    // Without access to the store (not root), base images come from registries.
    let local_images = match args.root.open() {
        Ok(store) if !args.pull => store.local_layouts()?,
        _ => BTreeMap::new(),
    };
    let options = BuildOptions {
        local_images,
        dockerignore: read_dockerignore(&file, &context),
        context_dir: context,
        build_args: args.build_args.into_iter().collect::<BTreeMap<_, _>>(),
        target: args.target,
        work_dir: args.work,
        cache_dir: if args.no_cache {
            None
        } else {
            Some(args.cache_dir.unwrap_or_else(default_cache_dir))
        },
        verbose: !args.quiet,
        platform: args.platform,
        secrets: args.secret.into_iter().collect(),
        ssh_sock,
        allow_insecure,
        network: args.network,
    };
    let layout_tag = args.tag.first().map_or("rbuild:latest", String::as_str);
    if let Some(out) = &args.out {
        let digest = build(&dockerfile, &options, out, layout_tag).await?;
        println!("wrote {} ({digest})", out.display());
        return Ok(());
    }

    // Like Docker: the image goes to the local images.
    let store = args.root.open()?;
    let layout = store.root().join(format!("build-{}", std::process::id()));
    let loaded = match build(&dockerfile, &options, &layout, layout_tag).await {
        Ok(_) => runtime::load_image(&store, &layout, &args.tag).await,
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir_all(&layout);
    println!("sha256:{}", loaded?);
    Ok(())
}

/// `rbuild . --out x` means `rbuild build . --out x`: when the first argument is
/// not a subcommand (or a help/version flag), `build` is inserted. Doing it here
/// keeps the parsing unambiguous (a positional context next to subcommands is not).
fn with_default_command(mut args: Vec<OsString>) -> Vec<OsString> {
    const KNOWN: &[&str] = &[
        "build",
        "push",
        "cache",
        "run",
        "ps",
        "stop",
        "restart",
        "kill",
        "wait",
        "rename",
        "start",
        "rm",
        "logs",
        "volume",
        "network",
        "container",
        "image",
        "system",
        "port",
        "exec",
        "images",
        "inspect",
        "login",
        "logout",
        "pull",
        "tag",
        "rmi",
        "__supervise",
        "help",
        "-h",
        "--help",
        "-V",
    ];
    let known = args
        .get(1)
        .and_then(|a| a.to_str())
        .is_some_and(|first| KNOWN.contains(&first) || first == "--version");
    if !known {
        args.insert(1.min(args.len()), OsString::from("build"));
    }
    args
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse_from(with_default_command(std::env::args_os().collect()));
    match cli.command {
        Command::Push {
            source,
            reference,
            tag,
            username,
            password_stdin,
            root,
        } => {
            let (layout, reference) = match reference {
                Some(reference) => (PathBuf::from(source), reference),
                None => (root.open()?.layout_of(&source)?, source),
            };
            let credentials = registry_credentials(&reference, username, password_stdin)?;
            let digest = push(&layout, &reference, tag.as_deref(), credentials.as_ref()).await?;
            println!("pushed {reference} ({digest})");
            Ok(())
        }
        Command::Cache { action } => cache_command(action),
        Command::Login {
            server,
            username,
            password,
            password_stdin,
        } => {
            let credentials = ask_credentials(username, password, password_stdin)?;
            login(server.as_deref(), &credentials).await?;
            println!("Login Succeeded");
            Ok(())
        }
        Command::Logout { server } => {
            let name = server.as_deref().unwrap_or("Docker Hub");
            if logout(server.as_deref())? {
                println!("Removing login credentials for {name}");
            } else {
                println!("Not logged in to {name}");
            }
            Ok(())
        }
        Command::Build(args) => build_command(args).await,
        Command::Run(args) => run_command(args).await,
        Command::Exec(args) => exec_command(args),
        Command::Inspect {
            names,
            format,
            root,
        } => {
            let store = root.open()?;
            let objects = names
                .iter()
                .map(|name| store.inspect(name))
                .collect::<Result<Vec<_>>>()?;
            let text = runtime::render_inspect(&objects, format.as_deref())?;
            println!("{text}");
            Ok(())
        }
        Command::Container { action, root } => {
            let ContainerCommand::Prune { force } = action;
            let store = root.open()?;
            if confirm(force, "all stopped containers")? {
                print_removed(&store.prune_containers()?);
            }
            Ok(())
        }
        Command::Image { action, root } => {
            let ImageCommand::Prune { all, force } = action;
            let store = root.open()?;
            if confirm(force, "unused images")? {
                print_removed(&store.prune_images(all)?);
            }
            Ok(())
        }
        Command::System { action, root } => {
            let SystemCommand::Prune {
                all,
                volumes,
                force,
            } = action;
            let store = root.open()?;
            if confirm(force, "stopped containers, unused networks and images")? {
                // Containers first: they are what keeps the rest in use.
                print_removed(&store.prune_containers()?);
                print_removed(&store.prune_networks()?);
                if volumes {
                    print_removed(&store.prune_volumes(false)?);
                }
                print_removed(&store.prune_images(all)?);
            }
            Ok(())
        }
        Command::Network { action, root } => {
            let store = root.open()?;
            match action {
                NetworkCommand::Create { name } => {
                    store.create_network(&name)?;
                    println!("{name}");
                }
                NetworkCommand::Ls => {
                    println!("{:<24}  SUBNET", "NAME");
                    for (name, subnet) in store.networks()? {
                        println!("{name:<24}  {}", subnet.cidr());
                    }
                }
                NetworkCommand::Prune { force } => {
                    if confirm(force, "all unused networks")? {
                        print_removed(&store.prune_networks()?);
                    }
                }
                NetworkCommand::Rm { names } => {
                    for name in names {
                        store.remove_network(&name)?;
                        println!("{name}");
                    }
                }
            }
            Ok(())
        }
        Command::Images { quiet, root } => {
            print_images(&root.open()?.images()?, quiet);
            Ok(())
        }
        Command::Pull { reference, root } => {
            let id = runtime::pull_image(&root.open()?, &reference).await?;
            println!("sha256:{id}");
            Ok(())
        }
        Command::Tag {
            source,
            target,
            root,
        } => runtime::tag_image(&root.open()?, &source, &target).await,
        Command::Rmi {
            images,
            force,
            root,
        } => {
            let store = root.open()?;
            for image in images {
                for line in store.remove_image(&image, force)? {
                    println!("{line}");
                }
            }
            Ok(())
        }
        Command::Ps { all, quiet, root } => {
            let containers: Vec<Container> = root
                .open()?
                .list()?
                .into_iter()
                .filter(|c| all || c.state.status == Status::Running)
                .collect();
            print_containers(&containers, quiet);
            Ok(())
        }
        Command::Stop {
            containers,
            time,
            root,
        } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                runtime::stop(&store, &id, Duration::from_secs(time))?;
                println!("{reference}");
            }
            Ok(())
        }
        Command::Restart {
            containers,
            time,
            root,
        } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                runtime::stop(&store, &id, Duration::from_secs(time))?;
                runtime::start_detached(&store, &id, supervisor_command(&store, &id)?)?;
                println!("{reference}");
            }
            Ok(())
        }
        Command::Wait { containers, root } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                println!("{}", runtime::wait(&store, &id)?);
            }
            Ok(())
        }
        Command::Rename {
            container,
            name,
            root,
        } => {
            let store = root.open()?;
            let id = store.find(&container)?.config.id;
            store.rename(&id, &name)
        }
        Command::Kill {
            containers,
            signal,
            root,
        } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                runtime::kill(&store, &id, &signal)?;
                println!("{reference}");
            }
            Ok(())
        }
        Command::Start { containers, root } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                runtime::start_detached(&store, &id, supervisor_command(&store, &id)?)?;
                println!("{reference}");
            }
            Ok(())
        }
        Command::Rm {
            containers,
            force,
            volumes,
            root,
        } => {
            let store = root.open()?;
            for reference in containers {
                let id = store.find(&reference)?.config.id;
                runtime::remove(&store, &id, force, volumes)?;
                println!("{reference}");
            }
            Ok(())
        }
        Command::Port { container, root } => {
            for p in root.open()?.find(&container)?.state.ports {
                println!(
                    "{}/{} -> {}:{}",
                    p.container_port,
                    p.protocol.name(),
                    p.host_ip,
                    p.host_port
                );
            }
            Ok(())
        }
        Command::Volume { action, root } => {
            let store = root.open()?;
            match action {
                VolumeCommand::Create { name } => {
                    store.create_volume(&name)?;
                    println!("{name}");
                }
                VolumeCommand::Ls => {
                    for name in store.volumes()? {
                        println!("{name}");
                    }
                }
                VolumeCommand::Prune { all, force } => {
                    if confirm(force, "unused volumes")? {
                        print_removed(&store.prune_volumes(all)?);
                    }
                }
                VolumeCommand::Rm { names } => {
                    for name in names {
                        store.remove_volume(&name)?;
                        println!("{name}");
                    }
                }
            }
            Ok(())
        }
        Command::Logs {
            container,
            follow,
            root,
        } => {
            let store = root.open()?;
            let id = store.find(&container)?.config.id;
            runtime::logs(&store, &id, follow, &mut std::io::stdout().lock())
        }
        Command::Supervise { id, root } => {
            let code = runtime::supervise(&root.open()?, &id)?;
            std::process::exit(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Vec<String> {
        with_default_command(args.iter().map(OsString::from).collect())
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn build_is_the_default_command() {
        assert_eq!(
            run(&["rbuild", ".", "--out", "x"]),
            ["rbuild", "build", ".", "--out", "x"]
        );
        assert_eq!(
            run(&["rbuild", "--out", "x"]),
            ["rbuild", "build", "--out", "x"]
        );
        assert_eq!(run(&["rbuild"]), ["rbuild", "build"]);
    }

    #[test]
    fn explicit_subcommands_and_flags_are_kept() {
        for first in [
            "build",
            "push",
            "cache",
            "run",
            "ps",
            "stop",
            "rm",
            "help",
            "-h",
            "--version",
        ] {
            assert_eq!(run(&["rbuild", first, "a"]), ["rbuild", first, "a"]);
        }
    }

    #[test]
    fn the_cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn run_keeps_the_flags_of_the_container_command() {
        let cli = Cli::try_parse_from([
            "rbuild", "run", "-d", "--name", "web", "./img", "sh", "-c", "ls -l",
        ])
        .unwrap();
        let Command::Run(args) = cli.command else {
            panic!("not a run");
        };
        assert!(args.detach);
        assert_eq!(
            (args.image.as_str(), args.name.as_deref()),
            ("./img", Some("web"))
        );
        assert_eq!(args.args, ["sh", "-c", "ls -l"]);
    }

    #[test]
    fn human_readable_status() {
        assert_eq!(elapsed(100, 101), "1 second");
        assert_eq!(elapsed(0, 120), "2 minutes");
        assert_eq!(elapsed(0, 7200), "2 hours");
        assert_eq!(truncate("abcdef", 4), "abc…");
        assert_eq!(truncate("ab", 4), "ab");
    }

    #[test]
    fn push_is_parsed_as_a_subcommand() {
        let cli = Cli::try_parse_from(with_default_command(
            ["rbuild", "push", "./out", "localhost:5000/app:1"]
                .map(OsString::from)
                .into(),
        ))
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Push { ref reference, .. } if reference.as_deref() == Some("localhost:5000/app:1")
        ));
    }
}
