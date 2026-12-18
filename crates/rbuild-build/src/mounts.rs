//! `RUN --mount=...`: bind, cache, tmpfs, secret and ssh mounts.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use rbuild_exec::step::MountSpec;
use rbuild_image::layout::sha256_hex;

use crate::{
    copy::clean_rel,
    util::{copy_tree, hash_tree, parse_size},
};

/// Where the content of a build secret comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    File(PathBuf),
    Env(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bind,
    Cache,
    Tmpfs,
    Secret,
    Ssh,
}

#[derive(Debug, Clone)]
pub struct MountOpts {
    pub kind: Kind,
    pub target: Option<String>,
    pub source: Option<String>,
    pub from: Option<String>,
    pub id: Option<String>,
    pub writable: Option<bool>,
    pub required: bool,
    pub size: Option<String>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub env: Option<String>,
    /// Expanded text of the option, part of the cache key.
    pub raw: String,
}

/// Everything needed to turn mount options into actual mounts.
pub struct MountEnv<'a> {
    pub context_dir: &'a Path,
    /// Directory holding the persistent `type=cache` directories.
    pub cache_root: &'a Path,
    /// Per-step scratch directory (secret files, writable bind copies).
    pub tmp: &'a Path,
    pub secrets: &'a BTreeMap<String, SecretSource>,
    pub ssh_sock: Option<&'a Path>,
}

#[derive(Default)]
pub struct Resolved {
    pub mounts: Vec<MountSpec>,
    /// Environment variables added by the mounts (secret `env=`, SSH_AUTH_SOCK).
    pub env: Vec<String>,
}

fn split_csv(value: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in value.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    if quoted {
        bail!("unterminated quote in mount options {value:?}");
    }
    out.push(cur);
    Ok(out.into_iter().filter(|s| !s.trim().is_empty()).collect())
}

fn parse_bool(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("invalid boolean {v:?}"),
    }
}

/// Parse the value of `--mount`. `expand` resolves variables in each value.
pub fn parse_mount(value: &str, expand: &dyn Fn(&str) -> Result<String>) -> Result<MountOpts> {
    let mut o = MountOpts {
        kind: Kind::Bind,
        target: None,
        source: None,
        from: None,
        id: None,
        writable: None,
        required: false,
        size: None,
        mode: None,
        uid: None,
        gid: None,
        env: None,
        raw: String::new(),
    };

    let mut raw = Vec::new();
    for field in split_csv(value)? {
        let (key, val) = match field.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(expand(v.trim())?)),
            None => (field.trim().to_ascii_lowercase(), None),
        };
        raw.push(format!("{key}={}", val.as_deref().unwrap_or("")));

        match (key.as_str(), val) {
            ("type", Some(v)) => {
                o.kind = match v.as_str() {
                    "bind" => Kind::Bind,
                    "cache" => Kind::Cache,
                    "tmpfs" => Kind::Tmpfs,
                    "secret" => Kind::Secret,
                    "ssh" => Kind::Ssh,
                    other => bail!("unknown mount type {other:?}"),
                }
            }
            ("target" | "dst" | "destination", Some(v)) => o.target = Some(v),
            ("source" | "src", Some(v)) => o.source = Some(v),
            ("from", Some(v)) => o.from = Some(v),
            ("id", Some(v)) => o.id = Some(v),
            ("ro" | "readonly", None) => o.writable = Some(false),
            ("ro" | "readonly", Some(v)) => o.writable = Some(!parse_bool(&v)?),
            ("rw" | "readwrite", None) => o.writable = Some(true),
            ("rw" | "readwrite", Some(v)) => o.writable = Some(parse_bool(&v)?),
            ("required", None) => o.required = true,
            ("required", Some(v)) => o.required = parse_bool(&v)?,
            ("size", Some(v)) => o.size = Some(v),
            ("mode", Some(v)) => {
                o.mode = Some(
                    u32::from_str_radix(&v, 8)
                        .with_context(|| format!("invalid mount mode {v:?}"))?,
                )
            }
            ("uid", Some(v)) => o.uid = Some(v.parse().context("invalid mount uid")?),
            ("gid", Some(v)) => o.gid = Some(v.parse().context("invalid mount gid")?),
            ("env", Some(v)) => o.env = Some(v),
            // Builds run one after the other: no locking needed.
            ("sharing", Some(_)) => {}
            (other, _) => bail!("unknown or incomplete mount option {other:?}"),
        }
    }
    o.raw = raw.join(",");
    Ok(o)
}

/// Host path a bind mount exposes.
fn bind_source(opts: &MountOpts, context_dir: &Path, from_root: Option<&Path>) -> Result<PathBuf> {
    let root = from_root.unwrap_or(context_dir);
    let wanted = opts.source.as_deref().unwrap_or("/");
    let path = root.join(clean_rel(wanted)?);
    fs::symlink_metadata(&path).with_context(|| format!("mount source not found: {wanted}"))?;
    Ok(path)
}

/// What a mount contributes to the RUN cache key: its options and, for bind
/// mounts, the content it exposes. Cache, secret, ssh and tmpfs content never counts.
pub fn key_material(
    opts: &MountOpts,
    context_dir: &Path,
    from_root: Option<&Path>,
) -> Result<String> {
    let mut material = opts.raw.clone();
    if opts.kind == Kind::Bind {
        material.push('\0');
        material.push_str(&hash_tree(&bind_source(opts, context_dir, from_root)?)?);
    }
    Ok(material)
}

fn host_dir_name(id: &str) -> String {
    let slug: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(40)
        .collect();
    format!("{slug}-{}", &sha256_hex(id.as_bytes())[..12])
}

fn bind(source: &Path, target: String, writable: bool) -> MountSpec {
    MountSpec {
        source: source.to_string_lossy().into_owned(),
        target,
        kind: "bind".to_owned(),
        options: vec![
            "rbind".to_owned(),
            if writable { "rw" } else { "ro" }.to_owned(),
        ],
    }
}

fn require_target(opts: &MountOpts) -> Result<String> {
    opts.target
        .clone()
        .context("this mount type requires a target")
}

fn apply_owner(path: &Path, opts: &MountOpts) -> Result<()> {
    if opts.uid.is_some() || opts.gid.is_some() {
        std::os::unix::fs::chown(path, opts.uid, opts.gid)?;
    }
    Ok(())
}

/// The content of a secret.
pub fn secret_bytes(source: &SecretSource) -> Result<Vec<u8>> {
    match source {
        SecretSource::File(path) => {
            fs::read(path).with_context(|| format!("cannot read secret file {}", path.display()))
        }
        SecretSource::Env(var) => Ok(std::env::var(var)
            .with_context(|| format!("environment variable {var} is not set"))?
            .into_bytes()),
    }
}

/// Create what the mount needs on the host and describe it for the runtime.
pub fn resolve(
    opts: &MountOpts,
    env: &MountEnv,
    from_root: Option<&Path>,
    out: &mut Resolved,
) -> Result<()> {
    match opts.kind {
        Kind::Bind => {
            let target = require_target(opts)?;
            let source = bind_source(opts, env.context_dir, from_root)?;
            let writable = opts.writable.unwrap_or(false);
            let host = if writable {
                // Writes to a bind mount are discarded: work on a copy.
                let copy = env.tmp.join(format!("bind-{}", out.mounts.len()));
                copy_tree(&source, &copy)?;
                copy
            } else {
                source
            };
            out.mounts.push(bind(&host, target, writable));
        }

        Kind::Cache => {
            let target = require_target(opts)?;
            let id = opts.id.clone().unwrap_or_else(|| target.clone());
            let dir = env.cache_root.join(host_dir_name(&id));
            fs::create_dir_all(&dir)?;
            apply_owner(&dir, opts)?;
            if let Some(mode) = opts.mode {
                fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
            }
            out.mounts
                .push(bind(&dir, target, opts.writable.unwrap_or(true)));
        }

        Kind::Tmpfs => {
            let target = require_target(opts)?;
            let mut options = vec![
                "nosuid".to_owned(),
                "nodev".to_owned(),
                format!("mode={:o}", opts.mode.unwrap_or(0o1777)),
            ];
            if let Some(size) = &opts.size {
                options.push(format!("size={}", parse_size(size)?));
            }
            out.mounts.push(MountSpec {
                source: "tmpfs".to_owned(),
                target,
                kind: "tmpfs".to_owned(),
                options,
            });
        }

        Kind::Secret => {
            let id = opts
                .id
                .clone()
                .or_else(|| {
                    opts.target
                        .as_deref()
                        .and_then(|t| t.rsplit('/').next())
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .context("a secret mount requires an id")?;
            let Some(source) = env.secrets.get(&id) else {
                if opts.required {
                    bail!("secret {id:?} was not provided (use --secret)");
                }
                return Ok(());
            };
            let content = secret_bytes(source)?;

            if let Some(var) = &opts.env {
                out.env
                    .push(format!("{var}={}", String::from_utf8_lossy(&content)));
                return Ok(());
            }
            let target = opts
                .target
                .clone()
                .unwrap_or_else(|| format!("/run/secrets/{id}"));
            let file = env.tmp.join(format!("secret-{}", out.mounts.len()));
            fs::write(&file, &content)?;
            fs::set_permissions(
                &file,
                fs::Permissions::from_mode(opts.mode.unwrap_or(0o400)),
            )?;
            apply_owner(&file, opts)?;
            out.mounts.push(bind(&file, target, false));
        }

        Kind::Ssh => {
            let Some(sock) = env.ssh_sock else {
                if opts.required {
                    bail!("no SSH agent was provided (use --ssh)");
                }
                return Ok(());
            };
            let target = opts
                .target
                .clone()
                .unwrap_or_else(|| "/run/buildkit/ssh_agent.0".to_owned());
            out.env.push(format!("SSH_AUTH_SOCK={target}"));
            out.mounts.push(bind(sock, target, true));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(s: &str) -> Result<String> {
        Ok(s.to_owned())
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rbuild-mounts-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("ctx/sub")).unwrap();
        fs::create_dir_all(d.join("tmp")).unwrap();
        fs::write(d.join("ctx/sub/f.txt"), "data").unwrap();
        d
    }

    fn env<'a>(
        dir: &'a Path,
        ctx: &'a Path,
        tmp: &'a Path,
        secrets: &'a BTreeMap<String, SecretSource>,
    ) -> MountEnv<'a> {
        MountEnv {
            context_dir: ctx,
            cache_root: dir,
            tmp,
            secrets,
            ssh_sock: None,
        }
    }

    #[test]
    fn parses_options() {
        let m = parse_mount(
            "type=cache,target=/root/.cache,id=\"a,b\",uid=1000,sharing=locked",
            &plain,
        )
        .unwrap();
        assert_eq!(m.kind, Kind::Cache);
        assert_eq!(m.target.as_deref(), Some("/root/.cache"));
        assert_eq!(m.id.as_deref(), Some("a,b"));
        assert_eq!(m.uid, Some(1000));

        let m = parse_mount("source=src,dst=/x,rw", &plain).unwrap();
        assert_eq!((m.kind, m.writable), (Kind::Bind, Some(true)));
        let m = parse_mount("type=secret,id=tok,required", &plain).unwrap();
        assert!(m.required);

        assert!(parse_mount("type=weird", &plain).is_err());
        assert!(parse_mount("type=bind,bogus=1", &plain).is_err());
        assert!(parse_mount("type=bind,target=\"/x", &plain).is_err());
    }

    #[test]
    fn expands_variables_in_values() {
        let expand = |s: &str| -> Result<String> { Ok(s.replace("$T", "/mnt")) };
        let m = parse_mount("type=tmpfs,target=$T/x", &expand).unwrap();
        assert_eq!(m.target.as_deref(), Some("/mnt/x"));
        assert!(m.raw.contains("/mnt/x"));
    }

    #[test]
    fn tmpfs_and_cache_mounts() {
        let d = scratch("kinds");
        let secrets = BTreeMap::new();
        let (ctx, tmp) = (d.join("ctx"), d.join("tmp"));
        let e = env(&d, &ctx, &tmp, &secrets);
        let mut out = Resolved::default();

        resolve(
            &parse_mount("type=tmpfs,target=/t,size=1m", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.mounts[0].kind, "tmpfs");
        assert!(out.mounts[0].options.contains(&"size=1048576".to_owned()));

        resolve(
            &parse_mount("type=cache,target=/c,id=pkg", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.mounts[1].options, vec!["rbind", "rw"]);
        assert!(Path::new(&out.mounts[1].source).is_dir());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn bind_mounts_read_only_or_copied() {
        let d = scratch("bind");
        let secrets = BTreeMap::new();
        let (ctx, tmp) = (d.join("ctx"), d.join("tmp"));
        let e = env(&d, &ctx, &tmp, &secrets);
        let mut out = Resolved::default();

        resolve(
            &parse_mount("target=/s,source=sub", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.mounts[0].options, vec!["rbind", "ro"]);
        assert_eq!(Path::new(&out.mounts[0].source), ctx.join("sub"));

        resolve(
            &parse_mount("target=/s,source=sub,rw", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_ne!(Path::new(&out.mounts[1].source), ctx.join("sub"));
        assert_eq!(
            fs::read_to_string(Path::new(&out.mounts[1].source).join("f.txt")).unwrap(),
            "data"
        );

        assert!(resolve(
            &parse_mount("target=/s,source=missing", &plain).unwrap(),
            &e,
            None,
            &mut out
        )
        .is_err());
        assert!(resolve(
            &parse_mount("target=/s,source=../etc", &plain).unwrap(),
            &e,
            None,
            &mut out
        )
        .is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn bind_key_follows_content() {
        let d = scratch("key");
        let ctx = d.join("ctx");
        let m = parse_mount("target=/s,source=sub", &plain).unwrap();
        let k1 = key_material(&m, &ctx, None).unwrap();
        fs::write(ctx.join("sub/f.txt"), "other").unwrap();
        assert_ne!(k1, key_material(&m, &ctx, None).unwrap());

        let cache = parse_mount("type=cache,target=/c", &plain).unwrap();
        assert_eq!(key_material(&cache, &ctx, None).unwrap(), cache.raw);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn secrets() {
        let d = scratch("secret");
        fs::write(d.join("tok.txt"), "s3cret").unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("tok".to_owned(), SecretSource::File(d.join("tok.txt")));
        let (ctx, tmp) = (d.join("ctx"), d.join("tmp"));
        let e = env(&d, &ctx, &tmp, &secrets);
        let mut out = Resolved::default();

        resolve(
            &parse_mount("type=secret,id=tok", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.mounts[0].target, "/run/secrets/tok");
        assert_eq!(fs::read_to_string(&out.mounts[0].source).unwrap(), "s3cret");

        resolve(
            &parse_mount("type=secret,id=tok,env=TOKEN", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.env, vec!["TOKEN=s3cret"]);
        assert_eq!(out.mounts.len(), 1);

        resolve(
            &parse_mount("type=secret,id=absent", &plain).unwrap(),
            &e,
            None,
            &mut out,
        )
        .unwrap();
        assert!(resolve(
            &parse_mount("type=secret,id=absent,required", &plain).unwrap(),
            &e,
            None,
            &mut out
        )
        .is_err());
        assert!(resolve(
            &parse_mount("type=ssh", &plain).unwrap(),
            &e,
            None,
            &mut out
        )
        .is_ok());
        assert!(resolve(
            &parse_mount("type=ssh,required", &plain).unwrap(),
            &e,
            None,
            &mut out
        )
        .is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
