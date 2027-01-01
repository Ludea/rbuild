use std::{
    fs::{self, File},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::atomic::{AtomicI32, Ordering},
};

use anyhow::{bail, Context, Result};
use libcontainer::{
    container::{builder::ContainerBuilder, Container},
    syscall::syscall::SyscallType,
};
use nix::{
    errno::Errno,
    sys::{
        prctl,
        signal::{kill, sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal},
        wait::{waitpid, WaitStatus},
    },
    unistd::Pid,
};
use serde_json::{json, Value};

use crate::{
    seccomp,
    step::{NetworkMode, RunSpec},
    tty,
};

/// Build config.json from oci-spec's default runtime spec, patched via JSON
/// so we only depend on the serialized field names.
fn spec_json(run: &RunSpec, terminal: bool, sandbox: Option<&Sandbox>) -> Result<Value> {
    let mut spec = serde_json::to_value(oci_spec::runtime::Spec::default())?;

    spec["root"] = json!({ "path": "rootfs", "readonly": false });
    spec["process"]["args"] = json!(run.args);
    spec["process"]["env"] = json!(run.env);
    spec["process"]["cwd"] = json!(run.cwd);
    spec["process"]["terminal"] = json!(terminal);
    if let Some((uid, gid)) = run.user {
        spec["process"]["user"] = json!({ "uid": uid, "gid": gid });
    }

    // Share the host network so RUN steps can reach the network.
    if let Some(ns) = spec["linux"]["namespaces"].as_array_mut() {
        ns.retain(|n| n["type"] != "network");
    }

    // sysfs cannot be mounted from a foreign netns: bind the host /sys instead.
    let mounts = spec["mounts"]
        .as_array_mut()
        .context("default spec has no mounts")?;
    mounts.retain(|m| {
        !m["destination"]
            .as_str()
            .is_some_and(|d| d == "/sys" || d.starts_with("/sys/"))
    });
    mounts.push(json!({
        "destination": "/sys",
        "type": "bind",
        "source": "/sys",
        "options": ["rbind", "nosuid", "noexec", "nodev", "ro"],
    }));
    mounts.push(json!({
        "destination": "/etc/resolv.conf",
        "type": "bind",
        "source": run.resolv_conf.as_deref().unwrap_or(Path::new("/etc/resolv.conf")),
        "options": ["rbind", "ro"],
    }));

    for m in &run.mounts {
        mounts.push(json!({
            "destination": m.target,
            "type": m.kind,
            "source": m.source,
            "options": m.options,
        }));
    }

    // The namespaces above have no network entry (host network): add one when asked.
    let network_namespace = match &run.network {
        NetworkMode::Host => None,
        NetworkMode::None => Some(json!({ "type": "network" })),
        NetworkMode::Netns(path) => Some(json!({ "type": "network", "path": path })),
    };
    if let Some(entry) = network_namespace {
        if let Some(ns) = spec["linux"]["namespaces"].as_array_mut() {
            ns.push(entry);
        }
    }

    // Docker's defaults, not those of the OCI template.
    let privileged = sandbox.is_some_and(|s| s.privileged);
    let caps: Vec<&str> = match sandbox {
        Some(s) if !privileged => s.capabilities.iter().map(String::as_str).collect(),
        None if !run.insecure => DEFAULT_CAPABILITIES.to_vec(),
        _ => ALL_CAPABILITIES.to_vec(),
    };
    // `RUN --security=insecure` keeps them whatever the user is.
    let uid = match run.user {
        Some((uid, _)) if !run.insecure => uid,
        _ => 0,
    };
    spec["process"]["capabilities"] = process_capabilities(&json!(caps), uid);
    spec["process"]["noNewPrivileges"] = json!(false);
    if let Some(process) = spec["process"].as_object_mut() {
        // Inherited from rbuild, as from the Docker daemon.
        process.remove("rlimits");
    }

    let unconfined = sandbox.is_some_and(|s| s.unconfined);
    if !(run.insecure || privileged || unconfined) {
        spec["linux"]["seccomp"] = seccomp::profile(&caps);
    }

    if let Some(sandbox) = sandbox {
        spec["hostname"] = json!(sandbox.hostname);
    }

    // Added next to the default device rules.
    if let Some(resources) = sandbox.and_then(|s| s.resources.as_object()) {
        for (name, limits) in resources {
            spec["linux"]["resources"][name] = limits.clone();
        }
        // Non-root users may listen on any port of the container's own network.
        if !matches!(run.network, NetworkMode::Host) {
            spec["linux"]["sysctl"] = json!({ "net.ipv4.ip_unprivileged_port_start": "0" });
        }
        // Containers (not RUN steps) see their own cgroup, not the host's tree.
        if let Some(ns) = spec["linux"]["namespaces"].as_array_mut() {
            if !ns.iter().any(|n| n["type"] == "cgroup") {
                ns.push(json!({ "type": "cgroup" }));
            }
        }
        if let Some(mounts) = spec["mounts"].as_array_mut() {
            mounts.retain(|m| m["destination"] != "/sys/fs/cgroup");
            mounts.push(json!({
                "destination": "/sys/fs/cgroup",
                "type": "cgroup",
                "source": "cgroup",
                "options": ["nosuid", "noexec", "nodev", "relatime", "ro"],
            }));
        }
    }

    if run.insecure || privileged {
        // `--privileged` also gets a writable /sys.
        if privileged {
            for mount in spec["mounts"].as_array_mut().into_iter().flatten() {
                let writable =
                    mount["destination"] == "/sys" || mount["destination"] == "/sys/fs/cgroup";
                if let Some(options) = mount["options"].as_array_mut() {
                    if writable {
                        options.retain(|o| o != "ro");
                    }
                }
            }
        }
        spec["linux"]["maskedPaths"] = json!([]);
        spec["linux"]["readonlyPaths"] = json!([]);
        spec["linux"]["resources"]["devices"] = json!([{ "allow": true, "access": "rwm" }]);
    }

    Ok(spec)
}

/// The capabilities Docker gives a container.
const DEFAULT_CAPABILITIES: &[&str] = &[
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

/// A non-root user only keeps them in its bounding set, as with Docker.
fn process_capabilities(caps: &Value, uid: u32) -> Value {
    let held = if uid == 0 { caps.clone() } else { json!([]) };
    json!({
        "bounding": caps,
        "effective": held,
        "permitted": held,
        "inheritable": [],
        "ambient": [],
    })
}

/// `--cap-add` and `--cap-drop`: names with or without `CAP_`, or `ALL`.
pub fn capabilities(add: &[String], drop: &[String]) -> Result<Vec<String>> {
    let names = |list: &[String]| -> Result<Vec<String>> {
        list.iter()
            .map(|name| {
                let upper = name.to_ascii_uppercase();
                if upper == "ALL" {
                    return Ok(upper);
                }
                let full = format!("CAP_{}", upper.trim_start_matches("CAP_"));
                if !ALL_CAPABILITIES.contains(&full.as_str()) {
                    bail!("unknown capability {name:?}");
                }
                Ok(full)
            })
            .collect()
    };
    let (add, drop) = (names(add)?, names(drop)?);
    let all = |list: &[String]| list.iter().any(|c| c == "ALL");
    let base = if all(&add) {
        ALL_CAPABILITIES
    } else if all(&drop) {
        &[]
    } else {
        DEFAULT_CAPABILITIES
    };
    let mut caps: Vec<String> = base
        .iter()
        .map(|c| (*c).to_owned())
        .filter(|c| !drop.contains(c))
        .collect();
    for cap in add {
        if cap != "ALL" && !caps.contains(&cap) {
            caps.push(cap);
        }
    }
    Ok(caps)
}

/// What `run` sets on a container and not on a RUN step.
pub struct Sandbox<'a> {
    /// `linux.resources` entries: the cgroup limits.
    pub resources: &'a Value,
    /// See [`capabilities`].
    pub capabilities: &'a [String],
    pub privileged: bool,
    /// `--security-opt seccomp=unconfined`.
    pub unconfined: bool,
    pub hostname: &'a str,
}

const ALL_CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Signal received while waiting for a container, to be forwarded to it.
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn remember_signal(signal: nix::libc::c_int) {
    PENDING_SIGNAL.store(signal, Ordering::SeqCst);
}

/// Forward SIGINT, SIGTERM and SIGHUP to the container being waited for. A second
/// signal kills it: a container's init ignores signals it does not handle.
pub fn forward_signals() -> Result<()> {
    // Without SA_RESTART, `waitpid` returns EINTR when a signal arrives.
    let action = SigAction::new(
        SigHandler::Handler(remember_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        // SAFETY: the handler only stores into an atomic.
        unsafe { sigaction(signal, &action) }?;
    }
    Ok(())
}

/// Send SIGTERM (or SIGKILL) to a process; a process that is gone is not an error.
pub fn send_signal(pid: i32, force: bool) -> Result<()> {
    let signal = if force {
        Signal::SIGKILL
    } else {
        Signal::SIGTERM
    };
    match kill(Pid::from_raw(pid), signal) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot signal process {pid}")),
    }
}

/// A started container.
pub struct Running {
    container: Container,
    pid: Pid,
    // The pty master, when the container has a terminal.
    terminal: Option<OwnedFd>,
}

impl Running {
    /// Host pid of the container's init process.
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// The pty master of a container started with a terminal.
    pub fn take_terminal(&mut self) -> Option<OwnedFd> {
        self.terminal.take()
    }

    /// Wait for the init process, then delete the container. Returns its exit code.
    pub fn wait(mut self) -> Result<i32> {
        let code = wait_pid(self.pid)?;
        self.container.delete(true)?;
        Ok(code)
    }
}

/// Wait for a child, forwarding the signals received meanwhile. Returns its exit code.
fn wait_pid(pid: Pid) -> Result<i32> {
    let mut signals = 0;
    let status = loop {
        match waitpid(pid, None) {
            Ok(status) => break status,
            Err(Errno::EINTR) => {
                let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
                if let Ok(signal) = Signal::try_from(pending) {
                    signals += 1;
                    let signal = if signals > 1 { Signal::SIGKILL } else { signal };
                    let _ = kill(pid, signal);
                }
            }
            Err(e) => return Err(e).context("waiting for the container failed"),
        }
    };

    Ok(match status {
        WaitStatus::Exited(_, code) => code,
        WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
        _ => 1,
    })
}

/// How the init process of a container is connected.
#[derive(Debug, Clone, Copy)]
pub struct Io {
    /// Give it a pseudoterminal: see [`Running::take_terminal`].
    pub terminal: bool,
    /// Let it read this process's stdin.
    pub stdin: bool,
}

/// Create and start the container described by `run` in `bundle` (rootfs must
/// already be mounted at `bundle/rootfs`). The calling process becomes the
/// subreaper that collects its exit status: see [`Running::wait`].
pub fn start_in_bundle(
    bundle: &Path,
    state_root: &Path,
    id: &str,
    run: &RunSpec,
    io: Io,
    sandbox: Option<&Sandbox>,
) -> Result<Running> {
    // Mount point for the resolv.conf bind mount.
    let resolv = bundle.join("rootfs/etc/resolv.conf");
    if fs::symlink_metadata(&resolv).is_err() {
        fs::create_dir_all(bundle.join("rootfs/etc"))?;
        fs::File::create(&resolv)?;
    }

    fs::write(
        bundle.join("config.json"),
        serde_json::to_vec_pretty(&spec_json(run, io.terminal, sandbox)?)?,
    )?;
    fs::create_dir_all(state_root)?;

    // The init process is not our direct child: become a subreaper so that
    // it is reparented to us and we can collect its exit status.
    prctl::set_child_subreaper(true).context("PR_SET_CHILD_SUBREAPER failed")?;

    let mut builder =
        ContainerBuilder::new(id.to_owned(), SyscallType::default()).with_root_path(state_root)?;
    if !io.stdin && !io.terminal {
        builder = builder.with_stdin(File::open("/dev/null")?);
    }
    // In the foreground, libcontainer hands back the pty master itself.
    let (mut container, terminal) = builder
        .as_init(bundle)
        .with_systemd(false)
        .with_detach(!io.terminal)
        .build()?;
    container.start()?;

    let Some(pid) = container.pid() else {
        bail!("container has no init pid after start");
    };
    Ok(Running {
        pid: Pid::from_raw(pid.as_raw()),
        container,
        terminal,
    })
}

/// Run a container to completion and return the exit code of its init process.
pub fn run_in_bundle(bundle: &Path, state_root: &Path, id: &str, run: &RunSpec) -> Result<i32> {
    let io = Io {
        terminal: false,
        stdin: true,
    };
    let running = start_in_bundle(bundle, state_root, id, run, io, None)?;
    running.wait()
}

/// The number of a signal given as `SIGHUP`, `HUP` or `1`.
pub fn parse_signal(name: &str) -> Result<i32> {
    let upper = name.to_ascii_uppercase();
    let signal = match upper.parse::<i32>() {
        Ok(number) => Signal::try_from(number).ok(),
        Err(_) => format!("SIG{}", upper.trim_start_matches("SIG"))
            .parse::<Signal>()
            .ok(),
    };
    signal
        .map(|s| s as i32)
        .with_context(|| format!("invalid signal {name:?}"))
}

/// Send the signal numbered `signal`. A process already gone is not an error.
pub fn signal_process(pid: i32, signal: i32) -> Result<()> {
    let signal = Signal::try_from(signal).context("invalid signal")?;
    match kill(Pid::from_raw(pid), signal) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot signal process {pid}")),
    }
}

/// A command to run in a running container.
pub struct ExecSpec {
    /// The bundle of the running container.
    pub bundle: PathBuf,
    pub args: Vec<String>,
    /// `KEY=VALUE`, overriding the container's environment.
    pub env: Vec<String>,
    pub cwd: Option<String>,
    /// uid and gid; the container's user when `None`.
    pub user: Option<(u32, u32)>,
    pub tty: bool,
    pub interactive: bool,
    pub detach: bool,
}

/// The container's process with what `exec` overrides.
fn exec_process(exec: &ExecSpec) -> Result<Value> {
    let config = fs::read(exec.bundle.join("config.json")).context("cannot read the bundle")?;
    let config: Value = serde_json::from_slice(&config)?;
    let mut process = config["process"].clone();

    let key = |entry: &str| entry.split('=').next().unwrap_or_default().to_owned();
    let mut env: Vec<String> = serde_json::from_value(process["env"].clone())?;
    for entry in &exec.env {
        env.retain(|e| key(e) != key(entry));
        env.push(entry.clone());
    }
    process["args"] = json!(exec.args);
    process["env"] = json!(env);
    process["terminal"] = json!(exec.tty && !exec.detach);
    if let Some(cwd) = &exec.cwd {
        process["cwd"] = json!(cwd);
    }
    if let Some((uid, gid)) = exec.user {
        process["user"] = json!({ "uid": uid, "gid": gid });
        let bounding = process["capabilities"]["bounding"].clone();
        process["capabilities"] = process_capabilities(&bounding, uid);
    }
    Ok(process)
}

/// Run a command in the namespaces and cgroup of the running container `id`.
/// Returns its exit code, or 0 at once when detached.
pub fn exec(state_root: &Path, id: &str, exec: &ExecSpec) -> Result<i32> {
    let mut builder =
        ContainerBuilder::new(id.to_owned(), SyscallType::default()).with_root_path(state_root)?;
    if exec.detach {
        let null = || File::options().read(true).write(true).open("/dev/null");
        builder = builder
            .with_stdin(null()?)
            .with_stdout(null()?)
            .with_stderr(null()?);
    } else {
        if !exec.interactive && !exec.tty {
            builder = builder.with_stdin(File::open("/dev/null")?);
        }
        prctl::set_child_subreaper(true).context("PR_SET_CHILD_SUBREAPER failed")?;
        forward_signals()?;
    }

    let process = exec
        .bundle
        .join(format!("exec-{}.json", std::process::id()));
    fs::write(&process, serde_json::to_vec(&exec_process(exec)?)?)?;
    let built = builder
        .as_tenant()
        .with_process(Some(&process))
        .with_tty(exec.tty && !exec.detach)
        .with_detach(exec.detach)
        .build();
    let _ = fs::remove_file(&process);
    let (pid, terminal) = built?;
    if exec.detach {
        return Ok(0);
    }

    let session = terminal
        .map(|master| tty::attach(master, exec.interactive))
        .transpose()?;
    let code = wait_pid(Pid::from_raw(pid.as_raw()))?;
    if let Some(session) = session {
        session.finish();
    }
    Ok(code)
}

#[cfg(test)]
mod capability_tests {
    use super::*;

    #[test]
    fn add_and_drop() {
        let list = |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).into()).collect() };
        assert_eq!(capabilities(&[], &[]).unwrap().len(), 14);
        let only = capabilities(&list(&["net_admin"]), &list(&["all"])).unwrap();
        assert_eq!(only, ["CAP_NET_ADMIN"]);
        let most = capabilities(&list(&["ALL"]), &list(&["CAP_CHOWN"])).unwrap();
        assert_eq!(most.len(), ALL_CAPABILITIES.len() - 1);
        assert!(capabilities(&list(&["NOPE"]), &[]).is_err());
    }
}
