use std::{fmt, fs, path::PathBuf};

use anyhow::{bail, Context, Result};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    manifest::{self, ImageIndexEntry},
    secrets::RegistryAuth,
    Client, Reference, RegistryOperation,
};
use tokio::io::AsyncWriteExt;

use crate::{layout::sha256_file, retry::retry, store::BlobStore};

/// A layer blob exactly as stored in the registry (compressed), kept in a
/// [`BlobStore`].
#[derive(Clone)]
pub struct Layer {
    pub media_type: String,
    pub path: PathBuf,
    /// sha256 (hex) of the blob.
    pub digest: String,
    pub size: u64,
}

/// A pulled image: ordered layers (base first) and the raw image config JSON.
pub struct PulledImage {
    pub layers: Vec<Layer>,
    pub config: serde_json::Value,
}

/// `os/arch[/variant]`, e.g. `linux/arm64/v8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub arch: String,
    pub variant: Option<String>,
}

impl Platform {
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('/').collect();
        match parts.as_slice() {
            [os, arch] if !os.is_empty() && !arch.is_empty() => Ok(Self {
                os: (*os).to_owned(),
                arch: normalize_arch(arch),
                variant: None,
            }),
            [os, arch, variant] if !os.is_empty() && !arch.is_empty() => Ok(Self {
                os: (*os).to_owned(),
                arch: normalize_arch(arch),
                variant: Some((*variant).to_owned()),
            }),
            _ => bail!("invalid platform {s:?}, expected os/arch[/variant]"),
        }
    }

    /// Linux on the architecture this program runs on.
    pub fn host() -> Self {
        Self {
            os: "linux".to_owned(),
            arch: normalize_arch(std::env::consts::ARCH),
            variant: None,
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.arch)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

fn normalize_arch(arch: &str) -> String {
    match arch {
        "x86_64" | "x86-64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
    .to_owned()
}

/// https everywhere, except for registries on this machine (like Docker does).
pub(crate) fn protocol_for(registry: &str) -> ClientProtocol {
    let host = registry.split(':').next().unwrap_or(registry);
    if host == "localhost" || host.starts_with("127.") {
        ClientProtocol::HttpsExcept(vec![registry.to_owned()])
    } else {
        ClientProtocol::Https
    }
}

const ACCEPTED_MEDIA_TYPES: [&str; 5] = [
    manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE,
    manifest::IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE,
    manifest::IMAGE_LAYER_MEDIA_TYPE,
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.zstd",
];

/// Pull an image anonymously for `platform`. Layers are streamed straight into
/// `store` (and skipped when the store already has them); only gzip, zstd
/// and uncompressed layers are accepted.
pub async fn pull(reference: &str, platform: &Platform, store: &BlobStore) -> Result<PulledImage> {
    let reference: Reference = reference.parse().context("invalid image reference")?;

    let wanted = platform.clone();
    let client = Client::new(ClientConfig {
        protocol: protocol_for(reference.registry()),
        platform_resolver: Some(Box::new(move |entries: &[ImageIndexEntry]| {
            entries
                .iter()
                .find(|e| {
                    e.platform.as_ref().is_some_and(|p| {
                        format!("{}", p.os) == wanted.os
                            && format!("{}", p.architecture) == wanted.arch
                            && wanted
                                .variant
                                .as_deref()
                                .is_none_or(|v| p.variant.as_deref() == Some(v))
                    })
                })
                .map(|e| e.digest.clone())
        })),
        ..Default::default()
    });

    // Private registries: the credentials of `docker login`, else anonymous.
    let auth = match crate::push::credentials_from_docker_config(reference.registry()) {
        Some(c) => RegistryAuth::Basic(c.username, c.password),
        None => RegistryAuth::Anonymous,
    };
    // Registries answer "rate exceeded" under load: every request is retried.
    retry(|| async {
        client
            .auth(&reference, &auth, RegistryOperation::Pull)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    })
    .await
    .with_context(|| format!("registry authentication failed for {reference}"))?;
    let (manifest, _digest, config_json) = retry(|| async {
        client
            .pull_manifest_and_config(&reference, &auth)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .with_context(|| format!("cannot pull the manifest of {reference} for {platform}"))?;

    let mut layers = Vec::new();
    for descriptor in &manifest.layers {
        if !ACCEPTED_MEDIA_TYPES.contains(&descriptor.media_type.as_str()) {
            bail!("unsupported layer media type {}", descriptor.media_type);
        }
        let hex = descriptor
            .digest
            .strip_prefix("sha256:")
            .with_context(|| format!("unsupported layer digest {}", descriptor.digest))?;

        if store.contains(hex) {
            store.touch(hex);
        } else {
            let tmp = store.temp();
            retry(|| async {
                // Each attempt starts from an empty file.
                let mut file = tokio::fs::File::create(tmp.path()).await?;
                client
                    .pull_blob(&reference, descriptor, &mut file)
                    .await
                    .map_err(anyhow::Error::from)?;
                file.flush().await?;
                Ok::<(), anyhow::Error>(())
            })
            .await
            .with_context(|| format!("cannot pull layer {hex}"))?;

            let actual = sha256_file(tmp.path())?;
            if actual != hex {
                bail!("layer {hex} is corrupted (downloaded content hashes to {actual})");
            }
            store.commit(&tmp, hex)?;
        }

        layers.push(Layer {
            media_type: descriptor.media_type.clone(),
            path: store.path(hex),
            digest: hex.to_owned(),
            size: fs::metadata(store.path(hex))?.len(),
        });
    }

    let config = serde_json::from_str(&config_json).context("image config is not valid JSON")?;
    Ok(PulledImage { layers, config })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_platforms() {
        assert_eq!(
            Platform::parse("linux/arm64/v8").unwrap(),
            Platform {
                os: "linux".into(),
                arch: "arm64".into(),
                variant: Some("v8".into())
            }
        );
        assert_eq!(Platform::parse("linux/x86_64").unwrap().arch, "amd64");
        assert_eq!(
            Platform::parse("linux/amd64").unwrap().to_string(),
            "linux/amd64"
        );
        assert!(Platform::parse("linux").is_err());
        assert!(Platform::parse("a/b/c/d").is_err());
        assert!(Platform::parse("/arm64").is_err());
    }
}
