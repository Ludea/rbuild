//! `prune`: delete what no container uses, as Docker's prune commands do.

use anyhow::Result;

use crate::state::{Status, Store};

/// An anonymous volume is named by a SHA-256.
fn is_anonymous(name: &str) -> bool {
    name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit())
}

impl Store {
    /// Remove the containers that are not running. Returns their ids.
    pub fn prune_containers(&self) -> Result<Vec<String>> {
        let mut removed = Vec::new();
        for container in self.list()? {
            if container.state.status != Status::Running {
                let id = container.config.id;
                crate::remove(self, &id, false, false)?;
                removed.push(id);
            }
        }
        Ok(removed)
    }

    /// Remove the user-defined networks without containers.
    pub fn prune_networks(&self) -> Result<Vec<String>> {
        let containers = self.list()?;
        let mut removed = Vec::new();
        for (name, _) in self.networks()? {
            let used = containers
                .iter()
                .any(|c| c.config.network_name.as_deref() == Some(name.as_str()));
            if !used {
                self.remove_network(&name)?;
                removed.push(name);
            }
        }
        Ok(removed)
    }

    /// Remove the unused anonymous volumes; with `all`, the named ones too.
    pub fn prune_volumes(&self, all: bool) -> Result<Vec<String>> {
        let containers = self.list()?;
        let mut removed = Vec::new();
        for name in self.volumes()? {
            let used = containers
                .iter()
                .flat_map(|c| &c.config.volumes)
                .any(|v| v.name.as_deref() == Some(name.as_str()));
            if !used && (all || is_anonymous(&name)) {
                self.remove_volume(&name)?;
                removed.push(name);
            }
        }
        Ok(removed)
    }

    /// Remove the unused images without a name; with `all`, every unused image.
    pub fn prune_images(&self, all: bool) -> Result<Vec<String>> {
        let containers = self.list()?;
        let mut removed = Vec::new();
        for image in self.images()? {
            let used = containers.iter().any(|c| c.config.image_id == image.id);
            if !used && (all || image.tags.is_empty()) {
                removed.extend(self.remove_image(&image.id, true)?);
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_names() {
        assert!(is_anonymous(&"a1".repeat(32)));
        assert!(!is_anonymous("data") && !is_anonymous(&"g".repeat(64)));
    }
}
