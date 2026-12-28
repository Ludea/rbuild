use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nix::mount::{mount, umount2, MntFlags, MsFlags};

/// An overlayfs mount. All paths must be absolute and free of commas.
/// Requires root for now (rootless via user namespaces comes later).
pub struct Overlay {
    merged: PathBuf,
    mounted: bool,
}

impl Overlay {
    pub fn mount(lower: &Path, upper: &Path, work: &Path, merged: &Path) -> Result<Self> {
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lower.display(),
            upper.display(),
            work.display()
        );
        mount(
            Some("overlay"),
            merged,
            Some("overlay"),
            MsFlags::empty(),
            Some(opts.as_str()),
        )
        .context("overlayfs mount failed (root required)")?;
        Ok(Self {
            merged: merged.to_owned(),
            mounted: true,
        })
    }

    pub fn unmount(&mut self) -> Result<()> {
        if self.mounted {
            umount2(&self.merged, MntFlags::MNT_DETACH).context("overlayfs unmount failed")?;
            self.mounted = false;
        }
        Ok(())
    }
}

/// Detach whatever is mounted at `path`, ignoring errors (leftover of a killed process).
pub fn detach(path: &Path) {
    let _ = umount2(path, MntFlags::MNT_DETACH);
}

impl Drop for Overlay {
    fn drop(&mut self) {
        let _ = self.unmount();
    }
}
