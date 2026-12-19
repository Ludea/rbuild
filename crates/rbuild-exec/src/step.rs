use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Result};
use rbuild_image::{layout::NewLayer, store::BlobStore};

use crate::{diff::upper_to_layer, overlay::Overlay, run::run_in_bundle};

/// An extra mount of the RUN container (bind, tmpfs...).
pub struct MountSpec {
    pub source: String,
    pub target: String,
    /// `bind` or `tmpfs`.
    pub kind: String,
    pub options: Vec<String>,
}

/// Network of a RUN container.
pub enum NetworkMode {
    /// Share the host's network namespace.
    Host,
    /// A new, empty namespace (loopback only).
    None,
    /// Join an existing namespace (see [`crate::net::BridgeNet`]).
    Netns(PathBuf),
}

pub struct RunSpec {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    /// (uid, gid) to run as; `None` keeps root.
    pub user: Option<(u32, u32)>,
    pub mounts: Vec<MountSpec>,
    pub network: NetworkMode,
    /// resolv.conf to bind into the container; the host's `/etc/resolv.conf` when `None`.
    pub resolv_conf: Option<PathBuf>,
    /// All capabilities, no masked paths, all devices (`RUN --security=insecure`).
    pub insecure: bool,
}

/// Run one RUN step against `rootfs` (a fully extracted image) and return the
/// resulting layer. `rootfs` stays untouched (overlayfs lowerdir); `work` is a
/// scratch directory owned by this step. Requires root.
pub fn run_step(
    store: &BlobStore,
    rootfs: &Path,
    work: &Path,
    run: &RunSpec,
    created_by: &str,
) -> Result<NewLayer> {
    let (upper, owork, bundle) = (work.join("upper"), work.join("work"), work.join("bundle"));
    let merged = bundle.join("rootfs");
    for d in [&upper, &owork, &merged] {
        fs::create_dir_all(d)?;
    }

    let mut overlay = Overlay::mount(rootfs, &upper, &owork, &merged)?;
    let code = run_in_bundle(&bundle, &work.join("state"), "rbuild-run-0", run)?;
    overlay.unmount()?;
    if code != 0 {
        bail!("RUN exited with status {code}");
    }
    upper_to_layer(store, &upper, created_by)
}
