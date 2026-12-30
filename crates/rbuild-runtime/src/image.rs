//! Turn an OCI layout directory or a registry reference into an unpacked root
//! filesystem, shared by the containers made from the same image.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rbuild_image::{
    layout::{sha256_hex, LayoutWriter},
    pull::{pull, Layer, Platform},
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

/// An OCI layout of the image, for `push` and `FROM`.
fn keep_layout(store: &Store, id: &str, config: &Value, layers: &Layers) -> Result<()> {
    let dir = store.layout_dir(id);
    if dir.join("index.json").is_file() {
        return Ok(());
    }
    let layers = layers
        .iter()
        .map(|(media_type, path)| {
            let digest = path.file_name().context("layer without a name")?;
            Ok(Layer {
                media_type: media_type.clone(),
                path: path.clone(),
                digest: digest.to_string_lossy().into_owned(),
                size: fs::metadata(path)?.len(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    LayoutWriter::create(&dir)?.write_image(&layers, config, "latest")?;
    Ok(())
}

/// Unpack and keep the configuration next to the files.
fn save(store: &Store, id: String, config: Value, layers: &Layers) -> Result<Image> {
    unpack(store, &id, layers)?;
    keep_layout(store, &id, &config, layers)?;
    let path = store.image_dir(&id).join("config.json");
    if !path.is_file() {
        fs::write(&path, serde_json::to_vec(&config)?)?;
    }
    Ok(Image { id, config })
}

/// Pull `reference` from its registry and record its name.
pub(crate) async fn fetch(store: &Store, reference: &str) -> Result<Image> {
    let blobs = BlobStore::open(&store.blobs_dir())?;
    let pulled = pull(reference, &Platform::host(), &blobs).await?;
    let id = sha256_hex(&serde_json::to_vec(&pulled.config)?);
    let layers = pulled
        .layers
        .into_iter()
        .map(|l| (l.media_type, l.path))
        .collect();
    let image = save(store, id, pulled.config, &layers)?;
    store.set_tag(reference, &image.id)?;
    Ok(image)
}

/// `reference` is an OCI layout directory (as written by `rbuild build`), a local
/// image or a registry reference. Like Docker, local images are not pulled again.
pub(crate) async fn prepare(store: &Store, reference: &str, tag: Option<&str>) -> Result<Image> {
    let path = Path::new(reference);
    if path.join("index.json").is_file() {
        let (id, config, layers) = read_layout(path, tag)?;
        return save(store, id, config, &layers);
    }
    if let Some(id) = store.resolve_image(reference)? {
        let config = store.image_config(&id)?;
        return Ok(Image { id, config });
    }
    fetch(store, reference).await
}
