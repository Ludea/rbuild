//! COPY / ADD: turn sources into a layer tar.
//!
//! Files get the owner given by `--chown` (root by default) and the mode given
//! by `--chmod` (the source mode by default). Symlinks are copied as symlinks.
//! ADD additionally extracts local tar / tar.gz archives into the destination.

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use rbuild_image::layout::{compress_layer, sha256_file, sha256_hex, NewLayer};
use walkdir::WalkDir;

use crate::{
    glob::{glob_match, has_meta},
    ignore::Ignore,
};

pub enum Source {
    /// A path (or glob) relative to `src_root`.
    Path(String),
    /// A heredoc body (`COPY <<EOF /dst`), named after its delimiter.
    Inline { name: String, content: String },
}

pub struct CopyJob<'a> {
    /// Build context, or the root filesystem of another stage / image.
    pub src_root: &'a Path,
    /// `.dockerignore` rules (build context only).
    pub ignore: Option<&'a Ignore>,
    pub sources: Vec<Source>,
    /// Absolute destination in the image, without trailing slash (`/` for the root).
    pub dest: &'a str,
    /// The destination was written with a trailing slash.
    pub dest_slash: bool,
    pub owner: Option<(u32, u32)>,
    pub mode: Option<u32>,
    /// ADD semantics: extract local archives.
    pub extract: bool,
    /// Current rootfs of the stage, to know which directories already exist.
    pub rootfs: &'a Path,
    pub created_by: &'a str,
}

enum Item {
    Path(PathBuf, fs::Metadata),
    Inline { name: String, content: String },
}

fn rel_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_owned()
    } else {
        format!("{base}/{name}")
    }
}

/// Normalize a source path: relative to the root, never escaping it.
fn clean_rel(path: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                if !out.pop() {
                    bail!("source {path:?} is outside of the build context");
                }
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(out)
}

fn is_excluded(job: &CopyJob, rel: &Path) -> bool {
    job.ignore.is_some_and(|ig| ig.is_ignored(&rel_str(rel)))
}

fn mode_of(meta: &fs::Metadata) -> u32 {
    meta.mode() & 0o7777
}

fn mtime_of(meta: &fs::Metadata) -> u64 {
    meta.mtime().max(0) as u64
}

/// Expand a pattern like `src/*/main.?s` into existing relative paths.
fn expand_glob(job: &CopyJob, pattern: &Path) -> Result<Vec<PathBuf>> {
    let mut current: Vec<PathBuf> = vec![PathBuf::new()];
    for component in pattern.components() {
        let segment = component.as_os_str().to_string_lossy().into_owned();
        let mut next = Vec::new();
        for base in &current {
            if has_meta(&segment) {
                let Ok(entries) = fs::read_dir(job.src_root.join(base)) else {
                    continue;
                };
                let mut names: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                for name in names {
                    let candidate = base.join(&name);
                    if glob_match(&segment, &name) && !is_excluded(job, &candidate) {
                        next.push(candidate);
                    }
                }
            } else {
                let candidate = base.join(&segment);
                if fs::symlink_metadata(job.src_root.join(&candidate)).is_ok() {
                    next.push(candidate);
                }
            }
        }
        current = next;
    }
    Ok(current)
}

/// Whether `path` is a tar archive, plain or gzip-compressed.
fn is_tar(path: &Path) -> Result<bool> {
    let mut head = [0u8; 2];
    let n = fs::File::open(path)?.read(&mut head)?;
    let gzip = n == 2 && head == [0x1f, 0x8b];

    let file = fs::File::open(path)?;
    let mut reader: Box<dyn Read> = if gzip {
        Box::new(GzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut block = [0u8; 512];
    Ok(reader.read_exact(&mut block).is_ok() && &block[257..262] == b"ustar")
}

/// Relative, normalized path of an archive entry; `None` when empty or escaping.
fn archive_path(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

struct Emitter<'a> {
    rootfs: &'a Path,
    owner: (u32, u32),
    mode: Option<u32>,
    tar: tar::Builder<Vec<u8>>,
    /// Directories already in the layer.
    dirs: BTreeSet<String>,
    /// Content key material: everything but mtimes.
    key: Vec<u8>,
}

impl Emitter<'_> {
    fn header(&self, kind: tar::EntryType, mode: u32, mtime: u64, size: u64) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(u64::from(self.owner.0));
        h.set_gid(u64::from(self.owner.1));
        h.set_mtime(mtime);
        h.set_size(size);
        h
    }

    /// Record an entry in the content key (mtimes are excluded on purpose).
    fn note(&mut self, kind: &str, rel: &str, mode: u32, extra: &str) {
        let line = format!(
            "{kind}\0{rel}\0{mode:o}\0{}:{}\0{extra}\n",
            self.owner.0, self.owner.1
        );
        self.key.extend_from_slice(line.as_bytes());
    }

    fn mode_for(&self, source_mode: u32) -> u32 {
        self.mode.unwrap_or(source_mode)
    }

    fn exists(&self, rel: &str) -> bool {
        fs::symlink_metadata(self.rootfs.join(rel)).is_ok()
    }

    /// Add a directory entry unless it is already there or already in the image.
    fn emit_dir(&mut self, rel: &str, mode: u32, mtime: u64) -> Result<()> {
        if rel.is_empty() || self.dirs.contains(rel) || self.exists(rel) {
            return Ok(());
        }
        let mut h = self.header(tar::EntryType::Directory, mode, mtime, 0);
        self.tar.append_data(&mut h, rel, io::empty())?;
        self.dirs.insert(rel.to_owned());
        self.note("dir", rel, mode, "");
        Ok(())
    }

    /// Create the missing ancestors of `rel` (not `rel` itself).
    fn ensure_parents(&mut self, rel: &str) -> Result<()> {
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        let mut current = String::new();
        for part in &parts[..parts.len().saturating_sub(1)] {
            current = join_rel(&current, part);
            self.emit_dir(&current, 0o755, 0)?;
        }
        Ok(())
    }

    fn emit_file(&mut self, rel: &str, src: &Path, meta: &fs::Metadata) -> Result<()> {
        let mode = self.mode_for(mode_of(meta));
        let digest = sha256_file(src)?;
        self.note("file", rel, mode, &digest);
        let mut h = self.header(tar::EntryType::Regular, mode, mtime_of(meta), meta.len());
        let file = fs::File::open(src).with_context(|| format!("cannot read {}", src.display()))?;
        self.tar.append_data(&mut h, rel, file)?;
        Ok(())
    }

    fn emit_symlink(&mut self, rel: &str, src: &Path, meta: &fs::Metadata) -> Result<()> {
        let target = fs::read_link(src)?;
        self.note("link", rel, 0o777, &target.to_string_lossy());
        let mut h = self.header(tar::EntryType::Symlink, 0o777, mtime_of(meta), 0);
        self.tar.append_link(&mut h, rel, target)?;
        Ok(())
    }

    fn emit_inline(&mut self, rel: &str, content: &str) -> Result<()> {
        let mode = self.mode_for(0o644);
        self.note("inline", rel, mode, &sha256_hex(content.as_bytes()));
        let mut h = self.header(tar::EntryType::Regular, mode, 0, content.len() as u64);
        self.tar.append_data(&mut h, rel, content.as_bytes())?;
        Ok(())
    }

    /// Re-emit the entries of a local archive under `dest`.
    fn emit_archive(&mut self, archive: &Path, dest: &str, owner_given: bool) -> Result<()> {
        let digest = sha256_file(archive)?;
        let mode = self.mode.unwrap_or(0);
        self.note("archive", dest, mode, &digest);
        let mut head = [0u8; 2];
        let n = fs::File::open(archive)?.read(&mut head)?;
        let file = fs::File::open(archive)?;
        let reader: Box<dyn Read> = if n == 2 && head == [0x1f, 0x8b] {
            Box::new(GzDecoder::new(file))
        } else {
            Box::new(file)
        };

        let mut tar = tar::Archive::new(reader);
        for entry in tar.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.into_owned();
            let Some(inner) = archive_path(&entry_path) else {
                continue;
            };
            let target = join_rel(dest, &inner);
            self.ensure_parents(&target)?;

            let mut h = entry.header().clone();
            if owner_given {
                h.set_uid(u64::from(self.owner.0));
                h.set_gid(u64::from(self.owner.1));
            }
            if let Some(mode) = self.mode {
                h.set_mode(mode);
            }

            match entry.header().entry_type() {
                tar::EntryType::Directory => {
                    if !self.dirs.contains(&target) {
                        self.tar.append_data(&mut h, &target, io::empty())?;
                        self.dirs.insert(target);
                    }
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    self.tar.append_data(&mut h, &target, &mut entry)?;
                }
                tar::EntryType::Symlink => {
                    let link = entry
                        .link_name()?
                        .map(|l| l.into_owned())
                        .context("archive symlink without a target")?;
                    self.tar.append_link(&mut h, &target, link)?;
                }
                tar::EntryType::Link => {
                    let link = entry
                        .link_name()?
                        .map(|l| l.into_owned())
                        .context("archive hard link without a target")?;
                    if let Some(link_inner) = archive_path(&link) {
                        self.tar
                            .append_link(&mut h, &target, join_rel(dest, &link_inner))?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Same as [`build_copy_layer_keyed`], without the content key.
#[cfg(test)]
pub fn build_copy_layer(job: &CopyJob) -> Result<NewLayer> {
    Ok(build_copy_layer_keyed(job)?.0)
}

/// Resolve the sources, apply Docker's destination rules and build the layer.
/// Also returns a content key (paths, modes, owners, file digests; no mtimes) used
/// by the build cache: it only changes when what ends up in the image changes.
pub fn build_copy_layer_keyed(job: &CopyJob) -> Result<(NewLayer, String)> {
    let mut items: Vec<Item> = Vec::new();
    let mut has_glob = false;

    for source in &job.sources {
        match source {
            Source::Inline { name, content } => {
                items.push(Item::Inline {
                    name: name.clone(),
                    content: content.clone(),
                });
            }
            Source::Path(path) => {
                if path.starts_with("http://") || path.starts_with("https://") {
                    bail!("remote sources ({path}) are not supported yet");
                }
                let pattern = clean_rel(path)?;
                let matches = if pattern
                    .components()
                    .any(|c| has_meta(&c.as_os_str().to_string_lossy()))
                {
                    has_glob = true;
                    expand_glob(job, &pattern)?
                } else {
                    vec![pattern]
                };
                for rel in matches {
                    let meta = fs::symlink_metadata(job.src_root.join(&rel))
                        .with_context(|| format!("source not found: {path}"))?;
                    if is_excluded(job, &rel) {
                        bail!("source not found: {path} (excluded by .dockerignore)");
                    }
                    items.push(Item::Path(rel, meta));
                }
            }
        }
    }

    if items.is_empty() {
        bail!("no source files were found");
    }
    if (items.len() > 1 || has_glob) && !job.dest_slash {
        bail!("with several sources or a wildcard, the destination must end with '/'");
    }

    let dest = job.dest.trim_matches('/');
    let dest_is_dir = job.dest_slash
        || items.len() > 1
        || has_glob
        || items
            .iter()
            .any(|i| matches!(i, Item::Path(_, m) if m.is_dir()))
        || fs::metadata(job.rootfs.join(dest)).is_ok_and(|m| m.is_dir());

    let mut em = Emitter {
        rootfs: job.rootfs,
        owner: job.owner.unwrap_or((0, 0)),
        mode: job.mode,
        tar: tar::Builder::new(Vec::new()),
        dirs: BTreeSet::new(),
        key: Vec::new(),
    };
    let has_negation = job.ignore.is_some_and(|ig| ig.has_negation());

    for item in &items {
        match item {
            Item::Inline { name, content } => {
                let target = if dest_is_dir {
                    join_rel(dest, name)
                } else {
                    dest.to_owned()
                };
                em.ensure_parents(&target)?;
                em.emit_inline(&target, content)?;
            }
            Item::Path(rel_src, meta) => {
                let full = job.src_root.join(rel_src);

                if meta.is_dir() {
                    em.ensure_parents(dest)?;
                    let mode = em.mode_for(mode_of(meta));
                    em.emit_dir(dest, mode, mtime_of(meta))?;

                    let mut walk = WalkDir::new(&full)
                        .min_depth(1)
                        .sort_by_file_name()
                        .into_iter();
                    while let Some(entry) = walk.next() {
                        let entry = entry?;
                        let inner = entry.path().strip_prefix(&full)?.to_owned();
                        if is_excluded(job, &rel_src.join(&inner)) {
                            if entry.file_type().is_dir() && !has_negation {
                                walk.skip_current_dir();
                            }
                            continue;
                        }

                        let target = join_rel(dest, &rel_str(&inner));
                        let entry_meta = entry.metadata()?;
                        em.ensure_parents(&target)?;
                        let file_type = entry.file_type();
                        if file_type.is_dir() {
                            let mode = em.mode_for(mode_of(&entry_meta));
                            em.emit_dir(&target, mode, mtime_of(&entry_meta))?;
                        } else if file_type.is_symlink() {
                            em.emit_symlink(&target, entry.path(), &entry_meta)?;
                        } else if file_type.is_file() {
                            em.emit_file(&target, entry.path(), &entry_meta)?;
                        }
                    }
                } else if job.extract && meta.is_file() && is_tar(&full)? {
                    em.ensure_parents(dest)?;
                    em.emit_dir(dest, 0o755, 0)?;
                    em.emit_archive(&full, dest, job.owner.is_some())?;
                } else {
                    let name = rel_src
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target = if dest_is_dir {
                        join_rel(dest, &name)
                    } else {
                        dest.to_owned()
                    };
                    em.ensure_parents(&target)?;
                    if meta.file_type().is_symlink() {
                        em.emit_symlink(&target, &full, meta)?;
                    } else if meta.is_file() {
                        em.emit_file(&target, &full, meta)?;
                    } else {
                        bail!("unsupported file type: {}", rel_src.display());
                    }
                }
            }
        }
    }

    let content_key = sha256_hex(&em.key);
    Ok((
        compress_layer(em.tar.into_inner()?, job.created_by)?,
        content_key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rbuild-copy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/sub")).unwrap();
        fs::create_dir_all(dir.join("root")).unwrap();
        fs::write(dir.join("src/a.txt"), "a").unwrap();
        fs::write(dir.join("src/sub/b.txt"), "b").unwrap();
        dir
    }

    fn job<'a>(dir: &'a Path, src_root: &'a Path, sources: &[&str], dest: &'a str) -> CopyJob<'a> {
        CopyJob {
            src_root,
            ignore: None,
            sources: sources
                .iter()
                .map(|s| Source::Path((*s).to_owned()))
                .collect(),
            dest,
            dest_slash: dest.ends_with('/'),
            owner: None,
            mode: None,
            extract: false,
            rootfs: Box::leak(dir.join("root").into_boxed_path()),
            created_by: "COPY test",
        }
    }

    fn entries(layer: &NewLayer) -> Vec<(String, u64, u64)> {
        let mut raw = Vec::new();
        GzDecoder::new(&layer.tar_gz[..])
            .read_to_end(&mut raw)
            .unwrap();
        tar::Archive::new(&raw[..])
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let path = e
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_owned();
                (path, e.header().uid().unwrap(), e.header().gid().unwrap())
            })
            .collect()
    }

    fn names(layer: &NewLayer) -> Vec<String> {
        entries(layer).into_iter().map(|e| e.0).collect()
    }

    #[test]
    fn copies_a_directory_tree() {
        let dir = scratch("tree");
        let src = dir.join("src");
        let mut j = job(&dir, &src, &["."], "/app");
        j.owner = Some((1000, 1001));
        let layer = build_copy_layer(&j).unwrap();
        assert_eq!(
            names(&layer),
            vec!["app", "app/a.txt", "app/sub", "app/sub/b.txt"]
        );
        assert!(entries(&layer).iter().all(|e| (e.1, e.2) == (1000, 1001)));
    }

    #[test]
    fn single_file_can_be_renamed() {
        let dir = scratch("rename");
        let src = dir.join("src");
        let layer = build_copy_layer(&job(&dir, &src, &["a.txt"], "/etc/conf")).unwrap();
        assert_eq!(names(&layer), vec!["etc", "etc/conf"]);
    }

    #[test]
    fn file_into_directory_and_globs() {
        let dir = scratch("glob");
        let src = dir.join("src");
        let layer = build_copy_layer(&job(&dir, &src, &["a.txt"], "/d/")).unwrap();
        assert_eq!(names(&layer), vec!["d", "d/a.txt"]);

        let layer = build_copy_layer(&job(&dir, &src, &["*.txt"], "/d/")).unwrap();
        assert_eq!(names(&layer), vec!["d", "d/a.txt"]);
        assert!(build_copy_layer(&job(&dir, &src, &["*.txt"], "/d")).is_err());
        assert!(build_copy_layer(&job(&dir, &src, &["*.zip"], "/d/")).is_err());
    }

    #[test]
    fn destination_rules_and_errors() {
        let dir = scratch("errors");
        let src = dir.join("src");
        assert!(build_copy_layer(&job(&dir, &src, &["a.txt", "sub"], "/d")).is_err());
        assert!(build_copy_layer(&job(&dir, &src, &["missing"], "/d/")).is_err());
        assert!(build_copy_layer(&job(&dir, &src, &["../outside"], "/d/")).is_err());
        assert!(build_copy_layer(&job(&dir, &src, &["http://x/y"], "/d/")).is_err());
    }

    #[test]
    fn dockerignore_is_honoured() {
        let dir = scratch("ignore");
        let src = dir.join("src");
        let ig = Ignore::parse("sub");
        let mut j = job(&dir, &src, &["."], "/app");
        j.ignore = Some(&ig);
        let layer = build_copy_layer(&j).unwrap();
        assert_eq!(names(&layer), vec!["app", "app/a.txt"]);

        let mut j = job(&dir, &src, &["sub"], "/app");
        j.ignore = Some(&ig);
        assert!(build_copy_layer(&j).is_err());
    }

    #[test]
    fn content_key_ignores_mtime_but_not_content() {
        let dir = scratch("key");
        let src = dir.join("src");
        let (_, k1) = build_copy_layer_keyed(&job(&dir, &src, &["."], "/app")).unwrap();

        let f = fs::File::options()
            .write(true)
            .open(src.join("a.txt"))
            .unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
            .unwrap();
        let (_, k2) = build_copy_layer_keyed(&job(&dir, &src, &["."], "/app")).unwrap();
        assert_eq!(k1, k2);

        fs::write(src.join("a.txt"), "changed").unwrap();
        let (_, k3) = build_copy_layer_keyed(&job(&dir, &src, &["."], "/app")).unwrap();
        assert_ne!(k1, k3);

        let mut owned = job(&dir, &src, &["."], "/app");
        owned.owner = Some((1, 1));
        let (_, k4) = build_copy_layer_keyed(&owned).unwrap();
        assert_ne!(k3, k4);
    }

    #[test]
    fn heredoc_sources() {
        let dir = scratch("inline");
        let src = dir.join("src");
        let mut j = job(&dir, &src, &[], "/etc/hello");
        j.sources = vec![Source::Inline {
            name: "EOF".into(),
            content: "hi\n".into(),
        }];
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["etc", "etc/hello"]
        );
    }

    #[test]
    fn add_extracts_tar_archives() {
        let dir = scratch("archive");
        let mut raw = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(2);
        h.set_mode(0o644);
        raw.append_data(&mut h, "x/inner.txt", &b"hi"[..]).unwrap();
        fs::write(dir.join("src/pkg.tar"), raw.into_inner().unwrap()).unwrap();

        let src = dir.join("src");
        let mut j = job(&dir, &src, &["pkg.tar"], "/opt/");
        j.extract = true;
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["opt", "opt/x", "opt/x/inner.txt"]
        );

        let mut j = job(&dir, &src, &["pkg.tar"], "/opt/");
        j.extract = false;
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["opt", "opt/pkg.tar"]
        );
    }
}
