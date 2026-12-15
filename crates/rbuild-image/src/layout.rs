use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::pull::PulledImage;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// A layer produced locally (e.g. by a RUN instruction).
pub struct NewLayer {
    pub tar_gz: Vec<u8>,
    /// sha256 of the uncompressed tar, with the `sha256:` prefix.
    pub diff_id: String,
    pub created_by: String,
}

fn normalize_media_type(mt: &str) -> &str {
    if mt.ends_with("gzip") {
        OCI_LAYER_GZIP
    } else {
        OCI_LAYER_TAR
    }
}

/// Writes an OCI image layout directory (oci-layout, index.json, blobs/).
pub struct LayoutWriter {
    root: PathBuf,
}

impl LayoutWriter {
    pub fn create(root: &Path) -> Result<Self> {
        fs::create_dir_all(root.join("blobs/sha256"))?;
        fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    fn put_blob(&self, data: &[u8]) -> Result<String> {
        let hex = sha256_hex(data);
        fs::write(self.root.join("blobs/sha256").join(&hex), data)?;
        Ok(hex)
    }

    /// Write base layers, an optional new layer, config, manifest and index.
    /// Returns the manifest digest.
    pub fn write_image(
        &self,
        base: &PulledImage,
        new_layer: Option<&NewLayer>,
        tag: &str,
    ) -> Result<String> {
        let mut layers: Vec<Value> = Vec::new();
        for l in &base.layers {
            let hex = self.put_blob(&l.data)?;
            layers.push(json!({
                "mediaType": normalize_media_type(&l.media_type),
                "digest": format!("sha256:{hex}"),
                "size": l.data.len(),
            }));
        }

        let mut config = base.config.clone();
        if let Some(nl) = new_layer {
            let hex = self.put_blob(&nl.tar_gz)?;
            layers.push(json!({
                "mediaType": OCI_LAYER_GZIP,
                "digest": format!("sha256:{hex}"),
                "size": nl.tar_gz.len(),
            }));

            config["rootfs"]["diff_ids"]
                .as_array_mut()
                .context("base config has no rootfs.diff_ids")?
                .push(json!(nl.diff_id));
            config
                .as_object_mut()
                .context("base config is not a JSON object")?
                .entry("history")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .context("config history is not an array")?
                .push(json!({ "created_by": nl.created_by }));
        }

        let config_bytes = serde_json::to_vec(&config)?;
        let config_hex = self.put_blob(&config_bytes)?;

        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": layers,
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_hex = self.put_blob(&manifest_bytes)?;
        let manifest_digest = format!("sha256:{manifest_hex}");

        let index = json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": OCI_MANIFEST,
                "digest": manifest_digest,
                "size": manifest_bytes.len(),
                "annotations": { "org.opencontainers.image.ref.name": tag },
            }],
        });
        fs::write(
            self.root.join("index.json"),
            serde_json::to_vec_pretty(&index)?,
        )?;

        Ok(manifest_digest)
    }
}
