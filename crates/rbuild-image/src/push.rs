//! Push an OCI image layout to a registry.
//!
//! Layers are streamed from disk. The manifest is sent byte for byte, so its
//! digest in the registry is the one in the layout.

use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use oci_client::{
    client::ClientConfig, errors::OciDistributionError, secrets::RegistryAuth, Client, Reference,
    RegistryOperation,
};
use serde_json::Value;
use tokio_util::io::ReaderStream;

use crate::{pull::protocol_for, retry::retry};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

/// Registry host (and port) of an image reference.
pub fn registry_of(reference: &str) -> Result<String> {
    let reference: Reference = reference.parse().context("invalid image reference")?;
    Ok(reference.registry().to_owned())
}

/// Path of a blob inside an OCI layout.
pub fn blob_path(layout: &Path, digest: &str) -> Result<PathBuf> {
    let hex = digest
        .strip_prefix("sha256:")
        .with_context(|| format!("unsupported digest {digest:?}"))?;
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid digest {digest:?}");
    }
    Ok(layout.join("blobs/sha256").join(hex))
}

/// Digest of the manifest to push: the one named `tag`, or the only one.
pub fn select_manifest(index: &Value, tag: Option<&str>) -> Result<String> {
    let manifests = index["manifests"]
        .as_array()
        .context("index.json has no manifests")?;
    let chosen = match tag {
        Some(tag) => manifests
            .iter()
            .find(|m| m["annotations"]["org.opencontainers.image.ref.name"].as_str() == Some(tag))
            .with_context(|| format!("the layout has no image tagged {tag:?}"))?,
        None => match manifests.as_slice() {
            [only] => only,
            [] => bail!("the layout is empty"),
            _ => bail!("the layout holds several images: choose one with --tag"),
        },
    };
    Ok(chosen["digest"]
        .as_str()
        .context("manifest entry without digest")?
        .to_owned())
}

/// Push the image of `layout` to `reference`. Returns the manifest digest.
pub async fn push(
    layout: &Path,
    reference: &str,
    tag: Option<&str>,
    credentials: Option<&Credentials>,
) -> Result<String> {
    let reference: Reference = reference.parse().context("invalid image reference")?;
    let auth = match credentials {
        Some(c) => RegistryAuth::Basic(c.username.clone(), c.password.clone()),
        None => RegistryAuth::Anonymous,
    };

    let index: Value = serde_json::from_slice(&fs::read(layout.join("index.json"))?)
        .context("index.json is not valid JSON")?;
    let manifest_digest = select_manifest(&index, tag)?;
    let manifest_bytes = fs::read(blob_path(layout, &manifest_digest)?)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes).context("invalid manifest")?;

    let client = Client::new(ClientConfig {
        protocol: protocol_for(reference.registry()),
        ..Default::default()
    });
    retry(|| async {
        client
            .auth(&reference, &auth, RegistryOperation::Push)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    })
    .await
    .with_context(|| format!("authentication to {} failed", reference.registry()))?;

    // Layers first, then the config, then the manifest that refers to them.
    let mut blobs: Vec<&str> = manifest["layers"]
        .as_array()
        .context("manifest without layers")?
        .iter()
        .filter_map(|l| l["digest"].as_str())
        .collect();
    blobs.push(
        manifest["config"]["digest"]
            .as_str()
            .context("manifest without config")?,
    );

    for digest in blobs {
        let path = blob_path(layout, digest)?;
        let size = fs::metadata(&path)
            .with_context(|| format!("layer {digest} is missing from the layout"))?
            .len();
        retry(|| async {
            // Each attempt streams the file again from the start.
            let file = tokio::fs::File::open(&path).await?;
            let stream = ReaderStream::new(file).map(|chunk| {
                chunk.map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))
            });
            client
                .push_blob_stream(&reference, stream, digest, Some(size))
                .await
                .map(|_| ())
                .map_err(anyhow::Error::from)
        })
        .await
        .with_context(|| format!("cannot push {digest}"))?;
    }

    let media_type = manifest["mediaType"].as_str().unwrap_or(OCI_MANIFEST);
    let content_type =
        http::HeaderValue::from_str(media_type).context("invalid manifest media type")?;
    retry(|| async {
        client
            .push_manifest_raw(&reference, manifest_bytes.clone(), content_type.clone())
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    })
    .await
    .context("cannot push the manifest")?;
    Ok(manifest_digest)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let value = u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        });
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Keys under which Docker may have stored the credentials of a registry.
fn config_keys(registry: &str) -> Vec<String> {
    let mut keys = vec![
        registry.to_owned(),
        format!("https://{registry}"),
        format!("https://{registry}/v1/"),
    ];
    if registry == "docker.io" || registry == "index.docker.io" {
        keys.extend(
            [
                "https://index.docker.io/v1/",
                "index.docker.io",
                "docker.io",
            ]
            .map(String::from),
        );
    }
    keys
}

/// The answer of `docker-credential-* get`.
fn parse_helper_output(output: &[u8]) -> Option<Credentials> {
    let json: Value = serde_json::from_slice(output).ok()?;
    let username = json["Username"].as_str()?;
    // Identity tokens need an OAuth exchange, which is not implemented.
    if username == "<token>" {
        return None;
    }
    Some(Credentials {
        username: username.to_owned(),
        password: json["Secret"].as_str()?.to_owned(),
    })
}

fn helper_credentials(helper: &str, registry: &str) -> Option<Credentials> {
    if helper.is_empty() || helper.contains('/') {
        return None;
    }
    let server = match registry {
        "docker.io" | "index.docker.io" => "https://index.docker.io/v1/",
        other => other,
    };
    let mut child = Command::new(format!("docker-credential-{helper}"))
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(server.as_bytes()).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_helper_output(&output.stdout)
}

fn credentials_in(config: &Path, registry: &str) -> Option<Credentials> {
    let json: Value = serde_json::from_slice(&fs::read(config).ok()?).ok()?;
    // As with Docker: the registry's helper, else the default store, else `auths`.
    let helper = json["credHelpers"][registry]
        .as_str()
        .or_else(|| json["credsStore"].as_str());
    if let Some(found) = helper.and_then(|h| helper_credentials(h, registry)) {
        return Some(found);
    }
    let auths = json["auths"].as_object()?;
    for key in config_keys(registry) {
        let Some(entry) = auths.get(&key) else {
            continue;
        };
        if let Some(encoded) = entry["auth"].as_str() {
            let decoded = String::from_utf8(base64_decode(encoded)?).ok()?;
            let (username, password) = decoded.split_once(':')?;
            return Some(Credentials {
                username: username.to_owned(),
                password: password.to_owned(),
            });
        }
        if let (Some(username), Some(password)) =
            (entry["username"].as_str(), entry["password"].as_str())
        {
            return Some(Credentials {
                username: username.to_owned(),
                password: password.to_owned(),
            });
        }
    }
    None
}

pub(crate) fn docker_config_dir() -> Option<PathBuf> {
    env::var_os("DOCKER_CONFIG")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".docker")))
}

/// Credentials stored by `docker login` (`$DOCKER_CONFIG` or `~/.docker`) for
/// `registry`, credential helpers (`credsStore`, `credHelpers`) included.
pub fn credentials_from_docker_config(registry: &str) -> Option<Credentials> {
    let dir = docker_config_dir()?;
    credentials_in(&dir.join("config.json"), registry)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn base64() {
        assert_eq!(base64_decode("dXNlcjpwYXNz").unwrap(), b"user:pass");
        assert_eq!(base64_decode("dXNlcjpwYXNzMQ==").unwrap(), b"user:pass1");
        assert_eq!(base64_decode("dXNlcjpwYXNzMTI=").unwrap(), b"user:pass12");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("a$b").is_none());
    }

    #[test]
    fn helper_output() {
        let found = parse_helper_output(br#"{"Username":"u","Secret":"p"}"#).unwrap();
        assert_eq!(
            (found.username.as_str(), found.password.as_str()),
            ("u", "p")
        );
        assert!(parse_helper_output(br#"{"Username":"<token>","Secret":"t"}"#).is_none());
    }

    #[test]
    fn picks_the_manifest() {
        let one = json!({ "manifests": [{ "digest": "sha256:aa" }] });
        assert_eq!(select_manifest(&one, None).unwrap(), "sha256:aa");

        let two = json!({ "manifests": [
            { "digest": "sha256:aa", "annotations": { "org.opencontainers.image.ref.name": "a:1" } },
            { "digest": "sha256:bb", "annotations": { "org.opencontainers.image.ref.name": "b:1" } },
        ]});
        assert!(select_manifest(&two, None).is_err());
        assert_eq!(select_manifest(&two, Some("b:1")).unwrap(), "sha256:bb");
        assert!(select_manifest(&two, Some("c:1")).is_err());
        assert!(select_manifest(&json!({ "manifests": [] }), None).is_err());
    }

    #[test]
    fn blob_paths_are_validated() {
        let layout = Path::new("/l");
        assert_eq!(
            blob_path(layout, "sha256:ab12").unwrap(),
            Path::new("/l/blobs/sha256/ab12")
        );
        assert!(blob_path(layout, "sha256:../x").is_err());
        assert!(blob_path(layout, "md5:ab").is_err());
        assert!(blob_path(layout, "sha256:").is_err());
    }

    #[test]
    fn docker_config_credentials() {
        let dir = std::env::temp_dir().join(format!("rbuild-dockercfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.json");
        fs::write(
            &config,
            json!({ "auths": {
                "ghcr.io": { "auth": "dXNlcjpwYXNz" },
                "https://index.docker.io/v1/": { "username": "hub", "password": "secret" },
            }})
            .to_string(),
        )
        .unwrap();

        let ghcr = credentials_in(&config, "ghcr.io").unwrap();
        assert_eq!(
            (ghcr.username.as_str(), ghcr.password.as_str()),
            ("user", "pass")
        );
        let hub = credentials_in(&config, "docker.io").unwrap();
        assert_eq!(
            (hub.username.as_str(), hub.password.as_str()),
            ("hub", "secret")
        );
        assert!(credentials_in(&config, "quay.io").is_none());
        assert!(credentials_in(&dir.join("missing.json"), "ghcr.io").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
