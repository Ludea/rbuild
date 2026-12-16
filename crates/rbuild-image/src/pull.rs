use anyhow::{Context, Result};
use oci_client::{client::ClientConfig, manifest, secrets::RegistryAuth, Client, Reference};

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

/// Pull an image anonymously. Only gzip and uncompressed layers are accepted for now.
pub async fn pull(reference: &str) -> Result<PulledImage> {
    let reference: Reference = reference.parse().context("invalid image reference")?;
    let client = Client::new(ClientConfig::default());

    let accepted = vec![
        manifest::IMAGE_LAYER_GZIP_MEDIA_TYPE,
        manifest::IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE,
        manifest::IMAGE_LAYER_MEDIA_TYPE,
    ];

    let image = client
        .pull(&reference, &RegistryAuth::Anonymous, accepted)
        .await
        .context("registry pull failed")?;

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
