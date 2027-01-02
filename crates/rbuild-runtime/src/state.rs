//! What is recorded about each container, under `<root>/containers/<id>/`.
//!
//! `config.json` is written once at creation; `state.json` is updated by the
//! rbuild process that supervises the container. There is no daemon.

use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use rbuild_exec::{net, overlay};
use rbuild_image::layout::sha256_hex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::limits::Limits;

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Bridge,
    Host,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub source: PathBuf,
    pub target: String,
    pub readonly: bool,
    /// Set for named and anonymous volumes, not for host binds.
    #[serde(default)]
    pub name: Option<String>,
    /// Removed with `run --rm` and `rm -v`.
    #[serde(default)]
    pub anonymous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortBinding {
    pub host_ip: Ipv4Addr,
    /// 0 in a configuration: chosen at each start.
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: Protocol,
}

/// Fixed when the container is created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerConfig {
    pub id: String,
    pub name: String,
    /// The image as the user named it.
    pub image: String,
    /// Directory of its unpacked root filesystem.
    pub image_id: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
    pub volumes: Vec<Volume>,
    pub network: Network,
    #[serde(default)]
    pub ports: Vec<PortBinding>,
    /// `-t`: the container has a pseudoterminal.
    #[serde(default)]
    pub tty: bool,
    /// `-i`: the container reads stdin.
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub unconfined: bool,
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// The user-defined network, when `network` is `Bridge`.
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default)]
    pub network_aliases: Vec<String>,
    /// `-h`; the container id when unset.
    #[serde(default)]
    pub hostname: Option<String>,
    /// `--add-host` entries.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// The image's `STOPSIGNAL`.
    #[serde(default)]
    pub stop_signal: Option<String>,
    pub auto_remove: bool,
    pub created: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Created,
    Running,
    Exited,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunState {
    pub status: Status,
    /// Host pid of the container's init process, while running.
    pub pid: Option<i32>,
    /// The rbuild process waiting for it: pid and start time (guards against pid reuse).
    pub supervisor: Option<(u32, u64)>,
    pub ip: Option<String>,
    /// The published ports, while running.
    #[serde(default)]
    pub ports: Vec<PortBinding>,
    pub exit_code: Option<i32>,
    pub started: Option<u64>,
    pub finished: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Container {
    pub config: ContainerConfig,
    pub state: RunState,
}

fn parse_start_time(stat: &str) -> Option<u64> {
    // The command name (2nd field) may contain spaces and parentheses.
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    // starttime is the 22nd field; the state consumed above was the 3rd.
    fields.nth(18)?.parse().ok()
}

/// Start time of a live (not zombie) process.
pub fn start_time(pid: u32) -> Option<u64> {
    parse_start_time(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// A new 12 hex digit container id.
pub(crate) fn new_id() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut id = sha256_hex(format!("{nanos}-{}-{n}", std::process::id()).as_bytes());
    id.truncate(12);
    id
}

/// The runtime's directory: containers, unpacked images and pulled layers.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        for dir in [
            "containers",
            "images",
            "blobs",
            "runtime",
            "volumes",
            "tags",
            "layouts",
            "networks",
        ] {
            fs::create_dir_all(root.join(dir)).with_context(|| {
                format!("cannot create {} (are you root?)", root.join(dir).display())
            })?;
        }
        Ok(Self {
            root: root.canonicalize()?,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn container_dir(&self, id: &str) -> PathBuf {
        self.root.join("containers").join(id)
    }

    pub(crate) fn image_dir(&self, id: &str) -> PathBuf {
        self.root.join("images").join(id)
    }

    pub(crate) fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    pub(crate) fn runtime_dir(&self) -> PathBuf {
        self.root.join("runtime")
    }

    pub(crate) fn create(&self, config: &ContainerConfig) -> Result<()> {
        let dir = self.container_dir(&config.id);
        fs::create_dir(&dir)?;
        write_json(&dir.join("config.json"), config)?;
        self.save_state(&config.id, &RunState::default())
    }

    pub(crate) fn save_state(&self, id: &str, state: &RunState) -> Result<()> {
        write_json(&self.container_dir(id).join("state.json"), state)
    }

    /// Load a container. A "running" one whose supervisor is gone is reported as exited.
    /// Give a container another name, which no other one may have.
    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        if !crate::valid_name(name) {
            bail!("invalid container name {name:?}");
        }
        let all = self.list()?;
        if all.iter().any(|c| c.config.name == name) {
            bail!("the name {name:?} is already in use");
        }
        let mut config = self.load(id)?.config;
        config.name = name.to_owned();
        write_json(&self.container_dir(id).join("config.json"), &config)
    }

    pub fn load(&self, id: &str) -> Result<Container> {
        let dir = self.container_dir(id);
        let config: ContainerConfig = read_json(&dir.join("config.json"))?;
        let mut state: RunState = read_json(&dir.join("state.json"))?;
        if state.status == Status::Running {
            let alive = state
                .supervisor
                .is_some_and(|(pid, start)| start_time(pid) == Some(start));
            if !alive {
                state.status = Status::Exited;
                state.pid = None;
                state.ip = None;
                state.ports = Vec::new();
                state.error = Some("the rbuild process supervising it was killed".to_owned());
            }
        }
        Ok(Container { config, state })
    }

    /// All containers, most recently created first.
    pub fn list(&self) -> Result<Vec<Container>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.root.join("containers"))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            // A container being created or removed concurrently is skipped.
            if let Ok(container) = self.load(&name) {
                out.push(container);
            }
        }
        out.sort_by_key(|c| std::cmp::Reverse(c.config.created));
        Ok(out)
    }

    /// Find a container by name, id or unambiguous id prefix.
    pub fn find(&self, reference: &str) -> Result<Container> {
        let all = self.list()?;
        if let Some(c) = all
            .iter()
            .find(|c| c.config.name == reference || c.config.id == reference)
        {
            return Ok(c.clone());
        }
        let matches: Vec<&Container> = all
            .iter()
            .filter(|c| !reference.is_empty() && c.config.id.starts_with(reference))
            .collect();
        match matches.as_slice() {
            [only] => Ok((*only).clone()),
            [] => bail!("no such container: {reference}"),
            _ => bail!("{reference:?} matches several containers"),
        }
    }

    pub(crate) fn delete(&self, id: &str) -> Result<()> {
        let dir = self.container_dir(id);
        // Rules are left behind if its supervisor was killed.
        if self.load(id).is_ok_and(|c| !c.config.ports.is_empty()) {
            net::unpublish(id);
        }
        // Still mounted if its supervisor was killed.
        overlay::detach(&dir.join("bundle/rootfs"));
        let _ = fs::remove_dir_all(self.runtime_dir().join(id));
        fs::remove_dir_all(&dir).with_context(|| format!("cannot remove container {id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("rbuild-rt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Store::open(&dir).unwrap()
    }

    fn config(id: &str, name: &str, created: u64) -> ContainerConfig {
        ContainerConfig {
            id: id.into(),
            name: name.into(),
            image: "img".into(),
            image_id: "abc".into(),
            args: vec!["true".into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            volumes: Vec::new(),
            network: Network::Host,
            ports: Vec::new(),
            tty: false,
            interactive: false,
            limits: Limits::default(),
            stop_signal: None,
            hostname: None,
            network_name: None,
            network_aliases: Vec::new(),
            extra_hosts: Vec::new(),
            privileged: false,
            unconfined: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            auto_remove: false,
            created,
        }
    }

    #[test]
    fn find_by_name_id_or_prefix() {
        let s = store("find");
        s.create(&config("abc111", "web", 1)).unwrap();
        s.create(&config("abd222", "db", 2)).unwrap();

        assert_eq!(s.find("web").unwrap().config.id, "abc111");
        assert_eq!(s.find("abd222").unwrap().config.name, "db");
        assert_eq!(s.find("abc").unwrap().config.name, "web");
        assert!(s.find("ab").is_err());
        assert!(s.find("zzz").is_err());
        assert!(s.find("").is_err());
        let order: Vec<String> = s
            .list()
            .unwrap()
            .into_iter()
            .map(|c| c.config.name)
            .collect();
        assert_eq!(order, ["db", "web"]);

        s.delete("abc111").unwrap();
        assert!(s.find("web").is_err());
        let _ = fs::remove_dir_all(s.root());
    }

    #[test]
    fn a_dead_supervisor_means_exited() {
        let s = store("dead");
        s.create(&config("abc", "x", 1)).unwrap();
        let me = std::process::id();
        let mut state = RunState {
            status: Status::Running,
            supervisor: Some((me, start_time(me).unwrap())),
            ..RunState::default()
        };
        s.save_state("abc", &state).unwrap();
        assert_eq!(s.load("abc").unwrap().state.status, Status::Running);

        state.supervisor = Some((me, 1));
        s.save_state("abc", &state).unwrap();
        assert_eq!(s.load("abc").unwrap().state.status, Status::Exited);
        let _ = fs::remove_dir_all(s.root());
    }

    #[test]
    fn start_time_is_the_22nd_field() {
        let stat = "42 (a (b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
        assert_eq!(parse_start_time(stat), Some(999));
        assert_eq!(parse_start_time("42 (z) Z 1 2"), None);
    }

    #[test]
    fn ids_are_unique() {
        let (a, b) = (new_id(), new_id());
        assert_eq!(a.len(), 12);
        assert_ne!(a, b);
    }
}
