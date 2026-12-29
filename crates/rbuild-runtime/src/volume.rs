//! `-v` and image `VOLUME`s, with Docker's semantics: host binds, named and
//! anonymous volumes under `<root>/volumes/<name>/_data`.

use std::{
    collections::VecDeque,
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};
use rbuild_image::layout::sha256_hex;

use crate::state::{new_id, Store, Volume};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Bind(PathBuf),
    Named(String),
    Anonymous,
}

#[derive(Debug)]
pub(crate) struct Spec {
    pub source: Source,
    pub target: String,
    pub readonly: bool,
    /// Do not fill an empty volume with the image's files.
    pub nocopy: bool,
}

fn valid_volume_name(name: &str) -> bool {
    name.len() >= 2 && crate::valid_name(name)
}

fn clean_target(target: &str) -> Result<String> {
    let parts: Vec<&str> = target
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if !target.starts_with('/') || parts.is_empty() || parts.contains(&"..") {
        bail!("invalid volume target {target:?}: it must be an absolute path below /");
    }
    Ok(format!("/{}", parts.join("/")))
}

/// `TARGET`, or `SOURCE:TARGET[:ro|rw|nocopy|z|Z,...]`.
pub(crate) fn parse(spec: &str) -> Result<Spec> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (source, target, options) = match parts.as_slice() {
        [target] => (None, *target, ""),
        [source, target] => (Some(*source), *target, ""),
        [source, target, options] => (Some(*source), *target, *options),
        _ => bail!("invalid volume {spec:?}"),
    };
    let (mut readonly, mut nocopy) = (false, false);
    for option in options.split(',').filter(|o| !o.is_empty()) {
        match option {
            "ro" => readonly = true,
            "rw" => readonly = false,
            "nocopy" => nocopy = true,
            // SELinux relabelling: nothing to do here.
            "z" | "Z" => {}
            _ => bail!("invalid volume option {option:?} in {spec:?}"),
        }
    }
    let source = match source {
        None => Source::Anonymous,
        Some(s) if s.starts_with('/') || s.starts_with('.') => Source::Bind(PathBuf::from(s)),
        Some(s) if valid_volume_name(s) => Source::Named(s.to_owned()),
        Some(s) => bail!("invalid volume name {s:?}"),
    };
    Ok(Spec {
        source,
        target: clean_target(target)?,
        readonly,
        nocopy,
    })
}

fn path_parts(path: &Path) -> Vec<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// Resolve `path` as the container would: symlinks never leave `root`.
pub(crate) fn resolve_in_root(root: &Path, path: &str) -> Result<PathBuf> {
    let mut resolved = PathBuf::new();
    let mut pending: VecDeque<OsString> = path_parts(Path::new(path)).into();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&part);
        match fs::read_link(root.join(&next)) {
            Ok(link) => {
                links += 1;
                if links > 40 {
                    bail!("too many symlinks in {path:?}");
                }
                if link.is_absolute() {
                    resolved.clear();
                }
                for part in path_parts(&link).into_iter().rev() {
                    pending.push_front(part);
                }
            }
            Err(_) => resolved = next,
        }
    }
    Ok(root.join(resolved))
}

/// Like Docker, an empty volume starts with the files (and ownership) the image
/// has at its mount point.
fn copy_up(rootfs: &Path, target: &str, data: &Path) -> Result<()> {
    let source = resolve_in_root(rootfs, target)?;
    if !source.is_dir() || fs::read_dir(data)?.next().is_some() {
        return Ok(());
    }
    let status = Command::new("cp")
        .arg("-a")
        .arg("--")
        .arg(source.join("."))
        .arg(data)
        .status()
        .context("cannot run cp")?;
    if !status.success() {
        bail!("cannot copy {target} from the image into the volume");
    }
    Ok(())
}

/// Create what `specs` and the image's `VOLUME`s need, parents first.
pub(crate) fn prepare(
    store: &Store,
    rootfs: &Path,
    mut specs: Vec<Spec>,
    image_volumes: &[String],
) -> Result<Vec<Volume>> {
    for (i, spec) in specs.iter().enumerate() {
        if specs[..i].iter().any(|s| s.target == spec.target) {
            bail!("duplicate mount point: {}", spec.target);
        }
    }
    for target in image_volumes {
        let target = clean_target(target)?;
        if !specs.iter().any(|s| s.target == target) {
            specs.push(Spec {
                source: Source::Anonymous,
                target,
                readonly: false,
                nocopy: false,
            });
        }
    }
    specs.sort_by(|a, b| a.target.cmp(&b.target));

    specs
        .into_iter()
        .map(|spec| {
            let (source, name, anonymous) = match spec.source {
                Source::Bind(path) => {
                    if !path.exists() {
                        fs::create_dir_all(&path)?;
                    }
                    (path.canonicalize()?, None, false)
                }
                Source::Named(name) => (store.create_volume(&name)?, Some(name), false),
                Source::Anonymous => {
                    let name = sha256_hex(new_id().as_bytes());
                    (store.create_volume(&name)?, Some(name), true)
                }
            };
            if name.is_some() && !spec.nocopy {
                copy_up(rootfs, &spec.target, &source)?;
            }
            Ok(Volume {
                source,
                target: spec.target,
                readonly: spec.readonly,
                name,
                anonymous,
            })
        })
        .collect()
}

impl Store {
    fn volume_dir(&self, name: &str) -> Result<PathBuf> {
        if !valid_volume_name(name) {
            bail!("invalid volume name {name:?}");
        }
        Ok(self.root().join("volumes").join(name))
    }

    /// Create a volume if it does not exist. Returns its data directory.
    pub fn create_volume(&self, name: &str) -> Result<PathBuf> {
        let data = self.volume_dir(name)?.join("_data");
        fs::create_dir_all(&data).with_context(|| format!("cannot create volume {name}"))?;
        Ok(data)
    }

    pub fn volumes(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.root().join("volumes"))? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Remove a volume that no container uses.
    pub fn remove_volume(&self, name: &str) -> Result<()> {
        let dir = self.volume_dir(name)?;
        if !dir.is_dir() {
            bail!("no such volume: {name}");
        }
        let mut used = self.list()?.into_iter().flat_map(|c| c.config.volumes);
        if used.any(|v| v.name.as_deref() == Some(name)) {
            bail!("volume {name} is in use");
        }
        fs::remove_dir_all(dir).with_context(|| format!("cannot remove volume {name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_form() {
        assert_eq!(parse("/data").unwrap().source, Source::Anonymous);
        assert_eq!(
            parse("db:/data").unwrap().source,
            Source::Named("db".into())
        );
        let spec = parse("./x:/data/:ro,nocopy").unwrap();
        assert_eq!(spec.source, Source::Bind("./x".into()));
        assert_eq!(spec.target, "/data");
        assert!(spec.readonly && spec.nocopy);
        for bad in ["relative", "/a:/", "/a:/b/..", "/a:/b:zz", "a:/b"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn symlinks_stay_in_the_root() {
        let root = std::env::temp_dir().join(format!("rbuild-res-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("abs")).unwrap();
        std::os::unix::fs::symlink("../../..", root.join("up")).unwrap();
        assert_eq!(
            resolve_in_root(&root, "/abs/x").unwrap(),
            root.join("etc/x")
        );
        assert_eq!(resolve_in_root(&root, "/up/x").unwrap(), root.join("x"));
        let _ = fs::remove_dir_all(&root);
    }
}
