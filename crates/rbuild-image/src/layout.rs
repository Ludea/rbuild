use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::Result;
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::pull::Layer;

pub const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    // Manual hex: the digest type of recent sha2 releases has no LowerHex impl.
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(Sha256::digest(data).as_slice())
}

fn hash_file<D: Digest>(path: &Path) -> Result<String> {
    use std::io::Read as _;

    let mut file = fs::File::open(path)?;
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(to_hex(hasher.finalize().as_slice()))
}

/// sha256 of a file, read in chunks.
pub fn sha256_file(path: &Path) -> Result<String> {
    hash_file::<Sha256>(path)
}

/// sha512 of a file, read in chunks.
pub fn sha512_file(path: &Path) -> Result<String> {
    hash_file::<Sha512>(path)
}

/// A layer produced locally (e.g. by a RUN instruction).
pub struct NewLayer {
    pub tar_gz: Vec<u8>,
    /// sha256 of the uncompressed tar, with the `sha256:` prefix.
    pub diff_id: String,
    pub created_by: String,
}

/// Compress a raw layer tar and compute its diff_id.
pub fn compress_layer(raw: Vec<u8>, created_by: &str) -> Result<NewLayer> {
    let diff_id = format!("sha256:{}", sha256_hex(&raw));
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw)?;
    Ok(NewLayer {
        tar_gz: enc.finish()?,
        diff_id,
        created_by: created_by.to_owned(),
    })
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

    /// Write the layers (base first), the image config, the manifest and the index.
    /// The caller keeps `config.rootfs.diff_ids` consistent with `layers`.
    /// Returns the manifest digest.
    pub fn write_image(&self, layers: &[Layer], config: &Value, tag: &str) -> Result<String> {
        let mut descriptors: Vec<Value> = Vec::new();
        for l in layers {
            let hex = self.put_blob(&l.data)?;
            descriptors.push(json!({
                "mediaType": normalize_media_type(&l.media_type),
                "digest": format!("sha256:{hex}"),
                "size": l.data.len(),
            }));
        }

        let config_bytes = serde_json::to_vec(config)?;
        let config_hex = self.put_blob(&config_bytes)?;

        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": descriptors,
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = format!("sha256:{}", self.put_blob(&manifest_bytes)?);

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
