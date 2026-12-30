use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    pull::{Layer, PulledImage},
    push::{blob_path, select_manifest},
    store::BlobStore,
};

pub const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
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

/// A layer produced locally (by a RUN, a COPY...), stored in a [`BlobStore`].
#[derive(Clone)]
pub struct NewLayer {
    /// The compressed layer in the blob store.
    pub path: PathBuf,
    /// sha256 (hex) of the compressed layer.
    pub digest: String,
    pub size: u64,
    /// sha256 of the uncompressed tar, with the `sha256:` prefix.
    pub diff_id: String,
    pub created_by: String,
}

impl NewLayer {
    pub fn to_layer(&self) -> Layer {
        Layer {
            media_type: OCI_LAYER_GZIP.to_owned(),
            path: self.path.clone(),
            digest: self.digest.clone(),
            size: self.size,
        }
    }
}

/// Counts and hashes what goes through it.
struct HashWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Compress a raw layer tar into the blob store, streaming: computes the diff_id
/// (hash of the tar) and the digest (hash of the gzip) on the way.
pub fn finish_layer(store: &BlobStore, raw_tar: &Path, created_by: &str) -> Result<NewLayer> {
    use std::io::Read as _;

    let tmp = store.temp();
    let sink = HashWriter {
        inner: io::BufWriter::new(fs::File::create(tmp.path())?),
        hasher: Sha256::new(),
        len: 0,
    };
    let mut encoder = GzEncoder::new(sink, Compression::default());

    let mut input = fs::File::open(raw_tar)?;
    let mut diff = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        diff.update(&buf[..n]);
        encoder.write_all(&buf[..n])?;
    }

    let mut sink = encoder.finish()?;
    sink.flush()?;
    let size = sink.len;
    let digest = to_hex(sink.hasher.finalize().as_slice());

    let path = store.commit(&tmp, &digest)?;
    Ok(NewLayer {
        path,
        digest,
        size,
        diff_id: format!("sha256:{}", to_hex(diff.finalize().as_slice())),
        created_by: created_by.to_owned(),
    })
}

fn normalize_media_type(mt: &str) -> &str {
    if mt.ends_with("gzip") {
        OCI_LAYER_GZIP
    } else if mt.ends_with("zstd") {
        OCI_LAYER_ZSTD
    } else {
        OCI_LAYER_TAR
    }
}

/// `alpine` and `docker.io/library/alpine:latest` are the same local name.
pub fn normalize_name(reference: &str) -> String {
    let name = reference.strip_prefix("docker.io/").unwrap_or(reference);
    let name = name.strip_prefix("library/").unwrap_or(name);
    let last = name.rsplit('/').next().unwrap_or(name);
    if name.contains('@') || last.contains(':') {
        name.to_owned()
    } else {
        format!("{name}:latest")
    }
}

/// The image of a layout that holds only one.
pub fn read_image(layout: &Path) -> Result<PulledImage> {
    let json_at = |path: PathBuf| -> Result<Value> {
        let bytes = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
    };
    let index = json_at(layout.join("index.json"))?;
    let manifest = json_at(blob_path(layout, &select_manifest(&index, None)?)?)?;
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .context("manifest without config")?;
    let config = json_at(blob_path(layout, config_digest)?)?;

    let mut layers = Vec::new();
    for layer in manifest["layers"]
        .as_array()
        .context("manifest without layers")?
    {
        let digest = layer["digest"].as_str().context("layer without digest")?;
        layers.push(Layer {
            media_type: layer["mediaType"]
                .as_str()
                .context("layer without media type")?
                .to_owned(),
            path: blob_path(layout, digest)?,
            digest: digest.trim_start_matches("sha256:").to_owned(),
            size: layer["size"].as_u64().context("layer without size")?,
        });
    }
    Ok(PulledImage { layers, config })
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

    /// Make a stored layer part of the layout: hard link when possible, else copy.
    fn import_blob(&self, src: &Path, hex: &str) -> Result<()> {
        let dst = self.root.join("blobs/sha256").join(hex);
        if dst.exists() {
            return Ok(());
        }
        fs::hard_link(src, &dst).or_else(|_| fs::copy(src, &dst).map(|_| ()))?;
        Ok(())
    }

    /// Write the layers (base first), the image config, the manifest and the index.
    /// The caller keeps `config.rootfs.diff_ids` consistent with `layers`.
    /// Returns the manifest digest.
    pub fn write_image(&self, layers: &[Layer], config: &Value, tag: &str) -> Result<String> {
        let mut descriptors: Vec<Value> = Vec::new();
        for l in layers {
            self.import_blob(&l.path, &l.digest)?;
            descriptors.push(json!({
                "mediaType": normalize_media_type(&l.media_type),
                "digest": format!("sha256:{}", l.digest),
                "size": l.size,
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

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;

    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rbuild-layout-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn finish_layer_streams_and_hashes() {
        let d = dir("finish");
        let store = BlobStore::open(&d.join("blobs")).unwrap();
        let raw = d.join("raw.tar");
        let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&raw, &content).unwrap();

        let layer = finish_layer(&store, &raw, "RUN x").unwrap();
        assert_eq!(layer.diff_id, format!("sha256:{}", sha256_hex(&content)));
        assert_eq!(layer.digest, sha256_file(&layer.path).unwrap());
        assert_eq!(layer.size, fs::metadata(&layer.path).unwrap().len());
        assert_eq!(layer.created_by, "RUN x");

        let mut back = Vec::new();
        GzDecoder::new(fs::File::open(&layer.path).unwrap())
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, content);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn layout_links_stored_layers() {
        let d = dir("write");
        let store = BlobStore::open(&d.join("blobs")).unwrap();
        let raw = d.join("raw.tar");
        fs::write(&raw, b"not really a tar").unwrap();
        let layer = finish_layer(&store, &raw, "RUN y").unwrap();

        let out = d.join("out");
        let config = json!({ "rootfs": { "diff_ids": [layer.diff_id] } });
        let digest = LayoutWriter::create(&out)
            .unwrap()
            .write_image(&[layer.to_layer()], &config, "t:1")
            .unwrap();
        assert!(digest.starts_with("sha256:"));
        assert!(out.join("blobs/sha256").join(&layer.digest).is_file());
        assert!(out.join("index.json").is_file());
        let _ = fs::remove_dir_all(&d);
    }
}
