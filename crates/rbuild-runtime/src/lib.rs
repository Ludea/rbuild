//! Daemonless container runtime on top of `libcontainer`: `run`, `ps`, `stop`,
//! `start`, `rm` and `logs`. Each running container has one rbuild process
//! waiting for it; its state is kept in files (see [`Store`]).

mod catalog;
mod hosts;
mod image;
mod inspect;
mod limits;
mod network;
mod ports;
mod prune;
mod state;
mod supervise;
mod volume;

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use rbuild_build::resolve_user;
use rbuild_exec::run::{self, send_signal, ExecSpec};
use serde_json::Value;

pub use catalog::{load_image, pull_image, tag_image, ImageInfo};
pub use inspect::render_inspect;
pub use limits::{LimitOptions, Limits};
pub use state::{
    Container, ContainerConfig, Network, PortBinding, Protocol, RunState, Status, Store, Volume,
};
pub use supervise::supervise;

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A container to create from an image.
pub struct CreateOptions {
    /// OCI layout directory or registry reference.
    pub image: String,
    /// Image to use when a layout holds several.
    pub tag: Option<String>,
    pub name: Option<String>,
    /// Replaces the image's CMD when not empty.
    pub args: Vec<String>,
    pub entrypoint: Option<String>,
    /// `KEY=VALUE`, or `KEY` to pass the host's value.
    pub env: Vec<String>,
    pub workdir: Option<String>,
    pub user: Option<String>,
    /// `TARGET` or `HOST_PATH|NAME:TARGET[:OPTIONS]`.
    pub volumes: Vec<String>,
    pub network: Network,
    /// `[[IP:][HOST_PORT]:]CONTAINER_PORT[/PROTOCOL]`.
    pub publish: Vec<String>,
    /// Publish every port the image exposes on a random host port.
    pub publish_all: bool,
    pub tty: bool,
    pub interactive: bool,
    pub limits: LimitOptions,
    pub privileged: bool,
    /// No seccomp filter.
    pub unconfined: bool,
    pub hostname: Option<String>,
    /// A user-defined network, with `network` set to `Bridge`.
    pub network_name: Option<String>,
    pub network_aliases: Vec<String>,
    /// `NAME:IP` entries of `/etc/hosts`.
    pub extra_hosts: Vec<String>,
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    pub auto_remove: bool,
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn env_key(entry: &str) -> &str {
    entry.split_once('=').map_or(entry, |(k, _)| k)
}

/// `KEY=VALUE` as is; `KEY` takes the host's value, if it has one.
fn expand_env(entry: &str) -> Option<String> {
    if entry.contains('=') {
        return Some(entry.to_owned());
    }
    let value = std::env::var(entry).ok()?;
    Some(format!("{entry}={value}"))
}

/// Like Docker, a terminal comes with `TERM` unless one is already set.
fn default_term(env: &mut Vec<String>, existing: &[String]) {
    if !env.iter().chain(existing).any(|e| env_key(e) == "TERM") {
        env.push("TERM=xterm".to_owned());
    }
}

/// The image's environment overridden by `extra`, with a PATH.
fn merge_env(mut env: Vec<String>, extra: &[String]) -> Vec<String> {
    for entry in extra {
        let Some(entry) = expand_env(entry) else {
            continue;
        };
        env.retain(|e| env_key(e) != env_key(&entry));
        env.push(entry);
    }
    if !env.iter().any(|e| env_key(e) == "PATH") {
        env.push(DEFAULT_PATH.to_owned());
    }
    env
}

fn valid_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Prepare the image and record a new container (not started). Returns its id.
pub async fn create(store: &Store, options: CreateOptions) -> Result<String> {
    if let Some(name) = &options.name {
        if !valid_name(name) {
            bail!("invalid container name {name:?}");
        }
        if store.list()?.iter().any(|c| &c.config.name == name) {
            bail!("the name {name:?} is already in use");
        }
    }
    let limits = options.limits.resolve()?;
    match &options.network_name {
        Some(name) => {
            store.network_subnet(name)?;
        }
        None if !options.network_aliases.is_empty() => {
            bail!("--network-alias needs a user-defined network")
        }
        None => {}
    }
    if let Some(hostname) = &options.hostname {
        hosts::check_hostname(hostname)?;
    }
    for entry in &options.extra_hosts {
        hosts::parse_extra_host(entry)?;
    }
    // Fail on a mistyped name before anything is created.
    run::capabilities(&options.cap_add, &options.cap_drop)?;
    let image = image::prepare(store, &options.image, options.tag.as_deref()).await?;
    let config = &image.config["config"];

    let entrypoint = match &options.entrypoint {
        Some(entrypoint) => vec![entrypoint.clone()],
        None => strings(&config["Entrypoint"]),
    };
    let command = if !options.args.is_empty() {
        options.args.clone()
    } else if options.entrypoint.is_some() {
        Vec::new()
    } else {
        strings(&config["Cmd"])
    };
    let args: Vec<String> = entrypoint.into_iter().chain(command).collect();
    if args.is_empty() {
        bail!("the image has no ENTRYPOINT or CMD: give a command to run");
    }

    let cwd = options
        .workdir
        .clone()
        .or_else(|| {
            config["WorkingDir"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| "/".to_owned());
    if !cwd.starts_with('/') || cwd.split('/').any(|s| s == "..") {
        bail!("invalid working directory {cwd:?}");
    }
    let mut publish = options.publish.clone();
    if options.publish_all {
        if let Some(exposed) = config["ExposedPorts"].as_object() {
            publish.extend(exposed.keys().cloned());
        }
    }
    let ports: Vec<PortBinding> = publish
        .iter()
        .map(|p| ports::parse(p))
        .collect::<Result<Vec<_>>>()?
        .concat();
    let specs = options
        .volumes
        .iter()
        .map(|v| volume::parse(v))
        .collect::<Result<Vec<_>>>()?;
    let image_volumes: Vec<String> = config["Volumes"]
        .as_object()
        .map(|v| v.keys().cloned().collect())
        .unwrap_or_default();
    let rootfs = store.image_dir(&image.id).join("rootfs");
    let volumes = volume::prepare(store, &rootfs, specs, &image_volumes)?;

    let mut env = merge_env(strings(&config["Env"]), &options.env);
    if options.tty {
        default_term(&mut env, &[]);
    }

    let id = state::new_id();
    let name = options
        .name
        .clone()
        .unwrap_or_else(|| format!("rbuild-{}", &id[..6]));
    store.create(&ContainerConfig {
        id: id.clone(),
        name,
        image: options.image.clone(),
        image_id: image.id,
        args,
        env,
        cwd,
        user: options
            .user
            .clone()
            .unwrap_or_else(|| config["User"].as_str().unwrap_or("").to_owned()),
        volumes,
        network: options.network,
        ports,
        tty: options.tty,
        interactive: options.interactive,
        limits,
        privileged: options.privileged,
        unconfined: options.unconfined,
        hostname: options.hostname.clone(),
        network_name: options.network_name.clone(),
        network_aliases: options.network_aliases.clone(),
        extra_hosts: options.extra_hosts.clone(),
        cap_add: options.cap_add.clone(),
        cap_drop: options.cap_drop.clone(),
        stop_signal: config["StopSignal"].as_str().map(String::from),
        auto_remove: options.auto_remove,
        created: state::now(),
    })?;
    Ok(id)
}

/// Start a container in the background. `supervisor` is the command that calls
/// [`supervise`] for it; its output becomes the container's log.
pub fn start_detached(store: &Store, id: &str, mut supervisor: Command) -> Result<()> {
    if store.load(id)?.state.status == Status::Running {
        bail!("container {id} is already running");
    }
    store.save_state(id, &RunState::default())?;
    let log_path = store.container_dir(id).join("log");
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let mut child = supervisor
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // Its own process group: Ctrl-C in the terminal does not reach it.
        .process_group(0)
        .spawn()
        .context("cannot start the container supervisor")?;

    // Wait until the container runs, or failed to.
    for _ in 0..600 {
        let supervisor_exited = child.try_wait()?.is_some();
        let Ok(container) = store.load(id) else {
            return Ok(()); // already finished and removed (--rm)
        };
        match container.state.status {
            Status::Running => return Ok(()),
            Status::Exited => match container.state.error {
                Some(error) => bail!("the container failed to start: {error}"),
                None => return Ok(()),
            },
            Status::Created if supervisor_exited => {
                bail!("the container failed to start, see {}", log_path.display())
            }
            Status::Created => thread::sleep(Duration::from_millis(100)),
        }
    }
    bail!("timed out waiting for the container to start")
}

/// Whether the container stopped running within `timeout`.
fn wait_stopped(store: &Store, id: &str, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    loop {
        match store.load(id) {
            Ok(c) if c.state.status == Status::Running => {}
            // Not running, or removed (--rm).
            _ => return true,
        }
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// SIGTERM, then SIGKILL after `timeout`. Stopping a stopped container does nothing.
pub fn stop(store: &Store, id: &str, timeout: Duration) -> Result<()> {
    let container = store.load(id)?;
    let Some(pid) = container
        .state
        .pid
        .filter(|_| container.state.status == Status::Running)
    else {
        return Ok(());
    };
    if !timeout.is_zero() {
        // SIGTERM unless the image declares another one.
        let stop_signal = container.config.stop_signal.as_deref();
        // Real-time signals are not handled: fall back to SIGTERM for them.
        let signal = run::parse_signal(stop_signal.unwrap_or("SIGTERM"))
            .or_else(|_| run::parse_signal("SIGTERM"))?;
        run::signal_process(pid, signal)?;
        if wait_stopped(store, id, timeout) {
            return Ok(());
        }
    }
    send_signal(pid, true)?;
    if !wait_stopped(store, id, Duration::from_secs(10)) {
        bail!("container {id} did not stop");
    }
    Ok(())
}

/// Delete a container and its writable layer; with `volumes`, its anonymous volumes.
pub fn remove(store: &Store, id: &str, force: bool, volumes: bool) -> Result<()> {
    let container = store.load(id)?;
    if container.state.status == Status::Running {
        if !force {
            bail!(
                "container {} is running: stop it first or use --force",
                container.config.name
            );
        }
        stop(store, id, Duration::ZERO)?;
    }
    if store.container_dir(id).exists() {
        store.delete(id)?;
        if volumes {
            remove_anonymous_volumes(store, &container.config);
        }
    }
    Ok(())
}

pub(crate) fn remove_anonymous_volumes(store: &Store, config: &ContainerConfig) {
    let names = config.volumes.iter().filter(|v| v.anonymous);
    for name in names.filter_map(|v| v.name.as_deref()) {
        // Like Docker, a volume another container still uses is kept.
        let _ = store.remove_volume(name);
    }
}

/// Send `signal` (`KILL`, `SIGHUP`, `1`...) to the process of a running container.
pub fn kill(store: &Store, id: &str, signal: &str) -> Result<()> {
    let container = store.load(id)?;
    let running = container.state.status == Status::Running;
    let Some(pid) = container.state.pid.filter(|_| running) else {
        bail!("container {} is not running", container.config.name);
    };
    let signal = run::parse_signal(signal)?;
    run::signal_process(pid, signal)?;
    if signal == run::parse_signal("KILL")? && !wait_stopped(store, id, Duration::from_secs(10)) {
        bail!("container {id} did not stop");
    }
    Ok(())
}

/// Wait until a container is no longer running. Returns its exit code, 0 when it
/// never ran.
pub fn wait(store: &Store, id: &str) -> Result<i32> {
    loop {
        let state = store.load(id)?.state;
        if state.status != Status::Running {
            return Ok(state.exit_code.unwrap_or(0));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// A command for [`exec`].
pub struct ExecOptions {
    pub args: Vec<String>,
    /// `KEY=VALUE`, or `KEY` to pass the host's value.
    pub env: Vec<String>,
    pub workdir: Option<String>,
    pub user: Option<String>,
    pub tty: bool,
    pub interactive: bool,
    pub detach: bool,
}

/// Run a command in a running container. Returns its exit code.
pub fn exec(store: &Store, id: &str, options: ExecOptions) -> Result<i32> {
    let container = store.load(id)?;
    if container.state.status != Status::Running {
        bail!("container {} is not running", container.config.name);
    }
    let rootfs = store.container_dir(id).join("bundle/rootfs");
    let user = options
        .user
        .as_deref()
        .map(|user| resolve_user(&rootfs, user))
        .transpose()?;
    let mut env: Vec<String> = options.env.iter().filter_map(|e| expand_env(e)).collect();
    if options.tty {
        default_term(&mut env, &container.config.env);
    }
    let spec = ExecSpec {
        bundle: store.container_dir(id).join("bundle"),
        args: options.args,
        env,
        cwd: options.workdir,
        user,
        tty: options.tty,
        interactive: options.interactive,
        detach: options.detach,
    };
    run::exec(&store.runtime_dir(), id, &spec)
}

/// Write the output of a detached container to `out`; with `follow`, until it stops.
pub fn logs(store: &Store, id: &str, follow: bool, out: &mut dyn Write) -> Result<()> {
    let mut file = match File::open(store.container_dir(id).join("log")) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    loop {
        // Checked before copying, so the last output is not missed.
        let running =
            follow && matches!(store.load(id), Ok(c) if c.state.status == Status::Running);
        io::copy(&mut file, out)?;
        out.flush()?;
        if !running {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_overrides() {
        let env = merge_env(
            vec!["A=1".into(), "B=2".into()],
            &["B=3".into(), "C=4".into(), "RBUILD_UNSET_VARIABLE".into()],
        );
        assert_eq!(env[..3], ["A=1", "B=3", "C=4"]);
        assert_eq!(env[3], DEFAULT_PATH);
        assert_eq!(merge_env(vec!["PATH=/x".into()], &[]), ["PATH=/x"]);
    }

    #[test]
    fn container_names() {
        assert!(valid_name("web-1.a_b"));
        assert!(!valid_name("-x") && !valid_name("a b") && !valid_name(""));
    }
}
