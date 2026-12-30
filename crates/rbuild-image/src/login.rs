//! `login` / `logout`: the credentials of `~/.docker/config.json`, shared with Docker.

use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{bail, Context, Result};
use oci_client::{
    client::ClientConfig, secrets::RegistryAuth, Client, Reference, RegistryOperation,
};
use serde_json::{json, Value};

use crate::{
    pull::protocol_for,
    push::{docker_config_dir, Credentials},
};

const HUB_KEY: &str = "https://index.docker.io/v1/";

/// The registry host of `server`, and the key Docker stores it under.
fn server_key(server: Option<&str>) -> (String, String) {
    let server = server.unwrap_or("docker.io");
    let host = server
        .strip_prefix("https://")
        .or_else(|| server.strip_prefix("http://"))
        .unwrap_or(server);
    let host = host.split('/').next().unwrap_or(host);
    match host {
        "docker.io" | "index.docker.io" => ("docker.io".to_owned(), HUB_KEY.to_owned()),
        other => (other.to_owned(), other.to_owned()),
    }
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bytes = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A missing file is an empty configuration; an invalid one is left untouched.
fn read_config(path: &Path) -> Result<Value> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Atomically, readable by its owner only.
fn write_config(path: &Path, config: &Value) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(config)?)?;
    fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
}

fn helper_of(config: &Value, registry: &str) -> Result<Option<String>> {
    let helper = config["credHelpers"][registry]
        .as_str()
        .or_else(|| config["credsStore"].as_str())
        .filter(|h| !h.is_empty());
    if helper.is_some_and(|h| h.contains('/')) {
        bail!("invalid credential helper name");
    }
    Ok(helper.map(String::from))
}

fn run_helper(helper: &str, action: &str, input: &str) -> Result<()> {
    let program = format!("docker-credential-{helper}");
    let mut child = Command::new(&program)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .with_context(|| format!("cannot run {program}"))?;
    child
        .stdin
        .take()
        .context("the helper has no stdin")?
        .write_all(input.as_bytes())?;
    if !child.wait()?.success() {
        bail!("{program} {action} failed");
    }
    Ok(())
}

/// Store `credentials` for `registry`, or forget them when `None`.
/// Returns whether something was stored before.
fn update(
    path: &Path,
    registry: &str,
    key: &str,
    credentials: Option<&Credentials>,
) -> Result<bool> {
    let mut config = read_config(path)?;
    let helper = helper_of(&config, registry)?;
    let root = config
        .as_object_mut()
        .context("the Docker configuration is not an object")?;
    let auths = root
        .entry("auths")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("`auths` is not an object")?;
    let known = auths.contains_key(key);
    match credentials {
        Some(c) => {
            let entry = match &helper {
                Some(helper) => {
                    let input = json!({
                        "ServerURL": key,
                        "Username": c.username,
                        "Secret": c.password,
                    });
                    run_helper(helper, "store", &input.to_string())?;
                    json!({})
                }
                None => {
                    let pair = format!("{}:{}", c.username, c.password);
                    json!({ "auth": base64_encode(pair.as_bytes()) })
                }
            };
            auths.insert(key.to_owned(), entry);
        }
        None => {
            if let Some(helper) = &helper {
                // Fails when the helper has nothing for this server.
                if known {
                    run_helper(helper, "erase", key)?;
                }
            }
            auths.remove(key);
        }
    }
    write_config(path, &config)?;
    Ok(known)
}

fn config_path() -> Result<std::path::PathBuf> {
    let dir = docker_config_dir().context("neither $DOCKER_CONFIG nor $HOME is set")?;
    Ok(dir.join("config.json"))
}

/// Check the credentials with the registry, then store them.
pub async fn login(server: Option<&str>, credentials: &Credentials) -> Result<()> {
    let (registry, key) = server_key(server);
    let reference: Reference = format!("{registry}/library/rbuild-login")
        .parse()
        .context("invalid registry name")?;
    let client = Client::new(ClientConfig {
        protocol: protocol_for(&registry),
        ..Default::default()
    });
    let auth = RegistryAuth::Basic(credentials.username.clone(), credentials.password.clone());
    client
        .auth(&reference, &auth, RegistryOperation::Pull)
        .await
        .with_context(|| format!("login to {registry} failed"))?;
    update(&config_path()?, &registry, &key, Some(credentials))?;
    Ok(())
}

/// Forget the credentials of `server`. Returns whether there were any.
pub fn logout(server: Option<&str>) -> Result<bool> {
    let (registry, key) = server_key(server);
    update(&config_path()?, &registry, &key, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_keys() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"user:pass1"), "dXNlcjpwYXNzMQ==");
        assert_eq!(base64_encode(b"user:pass12"), "dXNlcjpwYXNzMTI=");
        assert_eq!(server_key(None).1, HUB_KEY);
        assert_eq!(server_key(Some("https://ghcr.io/v2/")).1, "ghcr.io");
    }

    #[test]
    fn stores_and_forgets() {
        let dir = std::env::temp_dir().join(format!("rbuild-login-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let credentials = Credentials {
            username: "user".into(),
            password: "pass".into(),
        };
        assert!(!update(&path, "ghcr.io", "ghcr.io", Some(&credentials)).unwrap());
        assert_eq!(
            read_config(&path).unwrap()["auths"]["ghcr.io"]["auth"],
            "dXNlcjpwYXNz"
        );
        assert!(update(&path, "ghcr.io", "ghcr.io", None).unwrap());
        assert!(!update(&path, "ghcr.io", "ghcr.io", None).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
