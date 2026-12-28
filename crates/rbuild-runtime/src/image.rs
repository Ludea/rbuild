//! Turn an OCI layout directory or a registry reference into an unpacked root
//! filesystem, shared by the containers made from the same image.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rbuild_image::{
    layout::sha256_hex,
    pull::{pull, Platform},
    push::{blob_path, select_manifest},
    store::BlobStore,
    unpack::unpack_layer,
};
use serde_json::Value;

use crate::state::Store;

pub(crate) struct Image {
    /// Name of its unpacked directory.
    pub id: String,
    pub config: Value,
}

/// (media type, blob path) of each layer, base first.
type Layers = Vec<(String, PathBuf)>;

fn read_json(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
}

fn read_layout(layout: &Path, tag: Option<&str>) -> Result<(String, Value, Layers)> {
    let index = read_json(&layout.join("index.json"))?;
    let manifest = read_json(&blob_path(layout, &select_manifest(&index, tag)?)?)?;
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .context("manifest without config")?;
    let config = read_json(&blob_path(layout, config_digest)?)?;

    let mut layers = Vec::new();
    for layer in manifest["layers"]
        .as_array()
        .context("manifest without layers")?
    {
        let media_type = layer["mediaType"]
            .as_str()
            .context("layer without media type")?;
        let digest = layer["digest"].as_str().context("layer without digest")?;
        layers.push((media_type.to_owned(), blob_path(layout, digest)?));
    }
    let id = config_digest
        .strip_prefix("sha256:")
        .context("unsupported digest")?
        .to_owned();
    Ok((id, config, layers))
}

fn unpack(store: &Store, id: &str, layers: &Layers) -> Result<()> {
    let dir = store.image_dir(id);
    if dir.join("rootfs").is_dir() {
        return Ok(());
    }
    // Unpack aside, then rename: a half unpacked image is never used.
    let tmp = store.image_dir(&format!(".tmp-{id}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let rootfs = tmp.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    for (media_type, path) in layers {
        unpack_layer(media_type, path, &rootfs)?;
    }
    match fs::rename(&tmp, &dir) {
        Ok(()) => {}
        // Another process unpacked it first.
        Err(_) if dir.join("rootfs").is_dir() => {
            let _ = fs::remove_dir_all(&tmp);
        }
        Err(e) => return Err(e).context("cannot store the unpacked image"),
    }
    Ok(())
}

/// `reference` is an OCI layout directory (as written by `rbuild build`) or a
/// registry reference.
pub(crate) async fn prepare(store: &Store, reference: &str, tag: Option<&str>) -> Result<Image> {
    let path = Path::new(reference);
    let (id, config, layers) = if path.join("index.json").is_file() {
        read_layout(path, tag)?
    } else {
        let blobs = BlobStore::open(&store.blobs_dir())?;
        let pulled = pull(reference, &Platform::host(), &blobs).await?;
        let id = sha256_hex(&serde_json::to_vec(&pulled.config)?);
        let layers = pulled
            .layers
            .into_iter()
            .map(|l| (l.media_type, l.path))
            .collect();
        (id, pulled.config, layers)
    };
    unpack(store, &id, &layers)?;
    Ok(Image { id, config })
}
