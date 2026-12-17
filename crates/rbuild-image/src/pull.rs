use std::fmt;

use anyhow::{bail, Context, Result};
use oci_client::{
    client::ClientConfig,
    manifest::{self, ImageIndexEntry},
    secrets::RegistryAuth,
    Client, Reference,
};

/// A layer blob exactly as stored in the registry (compressed).
#[derive(Clone)]
pub struct Layer {
    pub media_type: String,
    pub data: Vec<u8>,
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

/// Pull an image anonymously for `platform`. Only gzip and uncompressed layers
/// are accepted.
pub async fn pull(reference: &str, platform: &Platform) -> Result<PulledImage> {
    let reference: Reference = reference.parse().context("invalid image reference")?;

    let wanted = platform.clone();
    let config = ClientConfig {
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
    };
    let client = Client::new(config);

    let accepted = vec![
        manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE,
        manifest::IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE,
        manifest::IMAGE_LAYER_MEDIA_TYPE,
    ];

    let image = client
        .pull(&reference, &RegistryAuth::Anonymous, accepted)
        .await
        .with_context(|| format!("registry pull failed for platform {platform}"))?;

    let layers = image
        .layers
        .iter()
        .map(|l| Layer {
            media_type: l.media_type.clone(),
            data: l.data.to_vec(),
        })
        .collect();

    let config = serde_json::from_slice(image.config.data.as_ref())
        .context("image config is not valid JSON")?;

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
