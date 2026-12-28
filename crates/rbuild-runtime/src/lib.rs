//! Daemonless container runtime on top of `libcontainer`: `run`, `ps`, `stop`,
//! `start`, `rm` and `logs`. Each running container has one rbuild process
//! waiting for it; its state is kept in files (see [`Store`]).

mod image;
mod state;
mod supervise;

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use rbuild_exec::run::send_signal;
use serde_json::Value;

pub use state::{Container, ContainerConfig, Network, RunState, Status, Store, Volume};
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
    /// `HOST_PATH:CONTAINER_PATH[:ro|rw]`.
    pub volumes: Vec<String>,
    pub network: Network,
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

/// The image's environment overridden by `extra`, with a PATH.
fn merge_env(mut env: Vec<String>, extra: &[String]) -> Vec<String> {
    for entry in extra {
        let entry = if entry.contains('=') {
            entry.clone()
        } else {
            match std::env::var(entry) {
                Ok(value) => format!("{entry}={value}"),
                Err(_) => continue,
            }
        };
        env.retain(|e| env_key(e) != env_key(&entry));
        env.push(entry);
    }
    if !env.iter().any(|e| env_key(e) == "PATH") {
        env.push(DEFAULT_PATH.to_owned());
    }
    env
}

fn parse_volume(spec: &str) -> Result<Volume> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (source, target, readonly) = match parts.as_slice() {
        [source, target] => (*source, *target, false),
        [source, target, "ro"] => (*source, *target, true),
        [source, target, "rw"] => (*source, *target, false),
        _ => bail!("invalid volume {spec:?}, expected HOST:CONTAINER[:ro|rw]"),
    };
    if !(source.starts_with('/') || source.starts_with('.')) {
        bail!("named volumes are not supported, use a path such as ./{source}");
    }
    if !target.starts_with('/') || target == "/" {
        bail!("invalid volume target {target:?}: it must be an absolute path below /");
    }
    let source = PathBuf::from(source);
    if !source.exists() {
        fs::create_dir_all(&source)?;
    }
    Ok(Volume {
        source: source.canonicalize()?,
        target: target.to_owned(),
        readonly,
    })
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
    let volumes = options
        .volumes
        .iter()
        .map(|v| parse_volume(v))
        .collect::<Result<Vec<_>>>()?;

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
        env: merge_env(strings(&config["Env"]), &options.env),
        cwd,
        user: options
            .user
            .clone()
            .unwrap_or_else(|| config["User"].as_str().unwrap_or("").to_owned()),
        volumes,
        network: options.network,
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
        send_signal(pid, false)?;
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

/// Delete a container and its writable layer.
pub fn remove(store: &Store, id: &str, force: bool) -> Result<()> {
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
    }
    Ok(())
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
    fn volumes_and_names() {
        let dir = std::env::temp_dir().join(format!("rbuild-vol-{}", std::process::id()));
        let spec = format!("{}:/data:ro", dir.display());
        let v = parse_volume(&spec).unwrap();
        assert!(v.readonly && v.target == "/data" && v.source.is_dir());
        assert!(parse_volume("name:/data").is_err());
        assert!(parse_volume("/a:relative").is_err());
        assert!(parse_volume("/a:/").is_err());
        assert!(parse_volume("/a").is_err());
        assert!(parse_volume("/a:/b:zz").is_err());
        let _ = fs::remove_dir_all(&dir);

        assert!(valid_name("web-1.a_b"));
        assert!(!valid_name("-x") && !valid_name("a b") && !valid_name(""));
    }
}
