use std::{fs, path::Path};

use anyhow::{bail, Context, Result};
use libcontainer::{container::builder::ContainerBuilder, syscall::syscall::SyscallType};
use nix::{
    sys::{
        prctl,
        wait::{waitpid, WaitStatus},
    },
    unistd::Pid,
};
use serde_json::{json, Value};

use crate::step::RunSpec;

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
        "source": "/etc/resolv.conf",
        "options": ["rbind", "ro"],
    }));

    Ok(spec)
}

/// Run a command in `bundle` (rootfs must already be mounted at `bundle/rootfs`).
/// Returns the exit code of the container's init process.
pub fn run_in_bundle(bundle: &Path, state_root: &Path, id: &str, run: &RunSpec) -> Result<i32> {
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

    // libcontainer >= 0.6 returns the container plus an optional fd; keep the fd
    // alive until the container is done (it is unused with terminal = false).
    let (mut container, _extra_fd) = ContainerBuilder::new(id.to_owned(), SyscallType::default())
        .with_root_path(state_root)?
        .as_init(bundle)
        .with_systemd(false)
        .build()?;
    container.start()?;

    let Some(pid) = container.pid() else {
        bail!("container has no init pid after start");
    };
    let status = waitpid(Pid::from_raw(pid.as_raw()), None)?;
    container.delete(true)?;

    Ok(match status {
        WaitStatus::Exited(_, code) => code,
        WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
        _ => 1,
    })
}
