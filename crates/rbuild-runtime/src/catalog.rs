//! The local images and their names: `images`, `pull`, `tag` and `rmi`.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use rbuild_image::layout::{normalize_name, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{image, state::Store};

/// One file per name, so that concurrent commands do not overwrite each other.
#[derive(Serialize, Deserialize)]
struct Tag {
    name: String,
    id: String,
}

pub struct ImageInfo {
    pub id: String,
    pub tags: Vec<String>,
    /// From the image configuration, when it says.
    pub created: Option<String>,
    /// Unpacked size in bytes.
    pub size: u64,
}

fn tree_size(path: &Path) -> u64 {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !metadata.is_dir() {
        return metadata.len();
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries.flatten().map(|e| tree_size(&e.path())).sum()
}

impl Store {
    fn tag_file(&self, name: &str) -> PathBuf {
        self.root().join("tags").join(sha256_hex(name.as_bytes()))
    }

    fn tags(&self) -> Result<Vec<Tag>> {
        let mut tags = Vec::new();
        for entry in fs::read_dir(self.root().join("tags"))? {
            // A file being written or removed concurrently is skipped.
            let Ok(bytes) = fs::read(entry?.path()) else {
                continue;
            };
            if let Ok(tag) = serde_json::from_slice::<Tag>(&bytes) {
                tags.push(tag);
            }
        }
        tags.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(tags)
    }

    pub(crate) fn set_tag(&self, reference: &str, id: &str) -> Result<()> {
        let tag = Tag {
            name: normalize_name(reference),
            id: id.to_owned(),
        };
        let file = self.tag_file(&tag.name);
        let tmp = file.with_extension(format!("tmp-{}", std::process::id()));
        fs::write(&tmp, serde_json::to_vec(&tag)?)?;
        fs::rename(&tmp, &file).with_context(|| format!("cannot tag {}", tag.name))
    }

    fn image_ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(self.root().join("images"))? {
            let id = entry?.file_name().to_string_lossy().into_owned();
            if !id.starts_with('.') && self.image_dir(&id).join("config.json").is_file() {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// The id of a local image, from its name or an unambiguous id prefix.
    pub(crate) fn resolve_image(&self, reference: &str) -> Result<Option<String>> {
        let name = normalize_name(reference);
        if let Some(tag) = self.tags()?.into_iter().find(|t| t.name == name) {
            return Ok(Some(tag.id));
        }
        let prefix = reference.strip_prefix("sha256:").unwrap_or(reference);
        if prefix.len() < 4 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let mut matches = self.image_ids()?;
        matches.retain(|id| id.starts_with(prefix));
        if matches.len() > 1 {
            bail!("{reference:?} matches several images");
        }
        Ok(matches.pop())
    }

    pub(crate) fn image_config(&self, id: &str) -> Result<Value> {
        let path = self.image_dir(id).join("config.json");
        let bytes = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
    }

    pub fn images(&self) -> Result<Vec<ImageInfo>> {
        let tags = self.tags()?;
        self.image_ids()?
            .into_iter()
            .map(|id| {
                let config = self.image_config(&id)?;
                Ok(ImageInfo {
                    tags: tags
                        .iter()
                        .filter(|t| t.id == id)
                        .map(|t| t.name.clone())
                        .collect(),
                    created: config["created"].as_str().map(String::from),
                    size: tree_size(&self.image_dir(&id).join("rootfs")),
                    id,
                })
            })
            .collect()
    }

    pub(crate) fn layout_dir(&self, id: &str) -> PathBuf {
        self.root().join("layouts").join(id)
    }

    /// The OCI layout of each named image, for `FROM`.
    pub fn local_layouts(&self) -> Result<BTreeMap<String, PathBuf>> {
        Ok(self
            .tags()?
            .into_iter()
            .map(|t| (t.name, self.layout_dir(&t.id)))
            .filter(|(_, layout)| layout.join("index.json").is_file())
            .collect())
    }

    /// The OCI layout of a local image, for `push`.
    pub fn layout_of(&self, reference: &str) -> Result<PathBuf> {
        let id = self
            .resolve_image(reference)?
            .with_context(|| format!("no such image: {reference}"))?;
        let layout = self.layout_dir(&id);
        if !layout.join("index.json").is_file() {
            bail!("{reference} was stored by an older rbuild: pull or build it again");
        }
        Ok(layout)
    }

    /// Remove a name, and the image once it has none left. Returns what was done.
    pub fn remove_image(&self, reference: &str, force: bool) -> Result<Vec<String>> {
        let id = self
            .resolve_image(reference)?
            .with_context(|| format!("no such image: {reference}"))?;
        let name = normalize_name(reference);
        let names: Vec<String> = self
            .tags()?
            .into_iter()
            .filter(|t| t.id == id)
            .map(|t| t.name)
            .collect();
        let by_name = names.contains(&name);
        if !by_name && names.len() > 1 && !force {
            bail!("image {reference} has several names: use --force");
        }
        let last = !by_name || names.len() == 1;
        let used = self.list()?.iter().any(|c| c.config.image_id == id);
        // Like Docker, --force does not delete the files under a container.
        if last && used && !force {
            bail!("image {reference} is used by a container");
        }

        let mut done = Vec::new();
        for tag in names.iter().filter(|n| !by_name || **n == name) {
            fs::remove_file(self.tag_file(tag))?;
            done.push(format!("Untagged: {tag}"));
        }
        if last && !used {
            fs::remove_dir_all(self.image_dir(&id))?;
            // Absent for images stored by an older rbuild.
            let _ = fs::remove_dir_all(self.layout_dir(&id));
            done.push(format!("Deleted: sha256:{id}"));
        }
        Ok(done)
    }
}

/// Download an image, even if the name already exists locally. Returns its id.
pub async fn pull_image(store: &Store, reference: &str) -> Result<String> {
    Ok(image::fetch(store, reference).await?.id)
}

/// Add the image of an OCI layout directory to the local images. Returns its id.
pub async fn load_image(store: &Store, layout: &Path, names: &[String]) -> Result<String> {
    let layout = layout.to_str().context("the layout path is not UTF-8")?;
    let image = image::prepare(store, layout, None).await?;
    for name in names {
        store.set_tag(name, &image.id)?;
    }
    Ok(image.id)
}

/// Give `source` (a local image, a layout directory or a registry reference)
/// the name `target`.
pub async fn tag_image(store: &Store, source: &str, target: &str) -> Result<()> {
    let image = image::prepare(store, source, None).await?;
    store.set_tag(target, &image.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_normalized() {
        for same in ["alpine", "alpine:latest", "docker.io/library/alpine"] {
            assert_eq!(normalize_name(same), "alpine:latest");
        }
        assert_eq!(
            normalize_name("localhost:5000/app"),
            "localhost:5000/app:latest"
        );
        assert_eq!(normalize_name("ghcr.io/me/app:1"), "ghcr.io/me/app:1");
    }
}
