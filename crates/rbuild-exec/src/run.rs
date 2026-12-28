use std::{
    fs,
    os::fd::OwnedFd,
    path::Path,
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

use crate::step::{NetworkMode, RunSpec};

/// Build config.json from oci-spec's default runtime spec, patched via JSON
/// so we only depend on the serialized field names.
fn spec_json(run: &RunSpec) -> Result<Value> {
    let mut spec = serde_json::to_value(oci_spec::runtime::Spec::default())?;

    spec["root"] = json!({ "path": "rootfs", "readonly": false });
    spec["process"]["args"] = json!(run.args);
    spec["process"]["env"] = json!(run.env);
    spec["process"]["cwd"] = json!(run.cwd);
    spec["process"]["terminal"] = json!(false);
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

    if run.insecure {
        let caps = json!(ALL_CAPABILITIES);
        spec["process"]["capabilities"] = json!({
            "bounding": caps,
            "effective": caps,
            "permitted": caps,
            "inheritable": caps,
            "ambient": [],
        });
        spec["linux"]["maskedPaths"] = json!([]);
        spec["linux"]["readonlyPaths"] = json!([]);
        spec["linux"]["resources"]["devices"] = json!([{ "allow": true, "access": "rwm" }]);
    }

    Ok(spec)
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
    // libcontainer may hand back a fd that must live as long as the container.
    _extra_fd: Option<OwnedFd>,
}

impl Running {
    /// Host pid of the container's init process.
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// Wait for the init process, then delete the container. Returns its exit code.
    pub fn wait(mut self) -> Result<i32> {
        let mut signals = 0;
        let status = loop {
            match waitpid(self.pid, None) {
                Ok(status) => break status,
                Err(Errno::EINTR) => {
                    let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
                    if let Ok(signal) = Signal::try_from(pending) {
                        signals += 1;
                        let signal = if signals > 1 { Signal::SIGKILL } else { signal };
                        let _ = kill(self.pid, signal);
                    }
                }
                Err(e) => return Err(e).context("waiting for the container failed"),
            }
        };
        self.container.delete(true)?;

        Ok(match status {
            WaitStatus::Exited(_, code) => code,
            WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
            _ => 1,
        })
    }
}

/// Create and start the container described by `run` in `bundle` (rootfs must
/// already be mounted at `bundle/rootfs`). The calling process becomes the
/// subreaper that collects its exit status: see [`Running::wait`].
pub fn start_in_bundle(
    bundle: &Path,
    state_root: &Path,
    id: &str,
    run: &RunSpec,
) -> Result<Running> {
    // Mount point for the resolv.conf bind mount.
    let resolv = bundle.join("rootfs/etc/resolv.conf");
    if fs::symlink_metadata(&resolv).is_err() {
        fs::create_dir_all(bundle.join("rootfs/etc"))?;
        fs::File::create(&resolv)?;
    }

    fs::write(
        bundle.join("config.json"),
        serde_json::to_vec_pretty(&spec_json(run)?)?,
    )?;
    fs::create_dir_all(state_root)?;

    // The init process is not our direct child: become a subreaper so that
    // it is reparented to us and we can collect its exit status.
    prctl::set_child_subreaper(true).context("PR_SET_CHILD_SUBREAPER failed")?;

    // libcontainer >= 0.6 returns the container plus an optional fd (unused with
    // terminal = false).
    let (mut container, extra_fd) = ContainerBuilder::new(id.to_owned(), SyscallType::default())
        .with_root_path(state_root)?
        .as_init(bundle)
        .with_systemd(false)
        .build()?;
    container.start()?;

    let Some(pid) = container.pid() else {
        bail!("container has no init pid after start");
    };
    Ok(Running {
        pid: Pid::from_raw(pid.as_raw()),
        container,
        _extra_fd: extra_fd,
    })
}

/// Run a container to completion and return the exit code of its init process.
pub fn run_in_bundle(bundle: &Path, state_root: &Path, id: &str, run: &RunSpec) -> Result<i32> {
    start_in_bundle(bundle, state_root, id, run)?.wait()
}
