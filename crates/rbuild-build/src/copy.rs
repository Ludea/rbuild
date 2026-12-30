//! COPY / ADD: turn sources into a layer tar.
//!
//! Sources can be files, directories, globs, heredocs and (for ADD) HTTP(S)
//! URLs. Files get the owner given by `--chown` (root by default) and the mode
//! given by `--chmod` (octal or symbolic; the source mode by default). Symlinks
//! are copied as symlinks. ADD extracts local tar archives, plain or compressed
//! with gzip, bzip2, xz or zstd.

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use rbuild_image::{
    layout::{finish_layer, sha256_file, sha256_hex, sha512_file, NewLayer},
    store::BlobStore,
};
use walkdir::{os::unix::MetadataExt as _, WalkDir};
use xz2::read::XzDecoder;

use crate::{
    git::{self, GitSource},
    glob::{glob_match, has_meta},
    ignore::Ignore,
};

/// `--chmod` value: octal (`755`) or symbolic (`u+x,go-w`, `a=r`, `g=u`, `+X`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeSpec {
    Octal(u32),
    Symbolic(Vec<Clause>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    user: bool,
    group: bool,
    other: bool,
    op: char,
    bits: u32,
    cond_x: bool,
    setid: bool,
    sticky: bool,
    copy: Option<char>,
}

pub fn parse_chmod(spec: &str) -> Result<ModeSpec> {
    if !spec.is_empty() && spec.chars().all(|c| ('0'..='7').contains(&c)) {
        return Ok(ModeSpec::Octal(u32::from_str_radix(spec, 8)?));
    }

    let invalid = || format!("invalid --chmod value {spec:?}");
    let mut clauses = Vec::new();
    for part in spec.split(',') {
        let split = part.find(['+', '-', '=']).with_context(invalid)?;
        let (who, ops) = part.split_at(split);
        let (mut user, mut group, mut other) = (false, false, false);
        for c in who.chars() {
            match c {
                'u' => user = true,
                'g' => group = true,
                'o' => other = true,
                'a' => (user, group, other) = (true, true, true),
                _ => bail!(invalid()),
            }
        }
        if who.is_empty() {
            (user, group, other) = (true, true, true);
        }

        let mut chars = ops.chars().peekable();
        while let Some(op) = chars.next() {
            let mut clause = Clause {
                user,
                group,
                other,
                op,
                bits: 0,
                cond_x: false,
                setid: false,
                sticky: false,
                copy: None,
            };
            while let Some(&c) = chars.peek() {
                match c {
                    '+' | '-' | '=' => break,
                    'r' => clause.bits |= 4,
                    'w' => clause.bits |= 2,
                    'x' => clause.bits |= 1,
                    'X' => clause.cond_x = true,
                    's' => clause.setid = true,
                    't' => clause.sticky = true,
                    'u' | 'g' | 'o' => clause.copy = Some(c),
                    _ => bail!(invalid()),
                }
                chars.next();
            }
            clauses.push(clause);
        }
    }
    Ok(ModeSpec::Symbolic(clauses))
}

impl ModeSpec {
    pub fn apply(&self, current: u32, is_dir: bool) -> u32 {
        match self {
            ModeSpec::Octal(mode) => *mode,
            ModeSpec::Symbolic(clauses) => clauses
                .iter()
                .fold(current & 0o7777, |mode, clause| clause.apply(mode, is_dir)),
        }
    }
}

impl Clause {
    fn apply(&self, mode: u32, is_dir: bool) -> u32 {
        let mut bits = self.bits;
        if let Some(from) = self.copy {
            let shift = match from {
                'u' => 6,
                'g' => 3,
                _ => 0,
            };
            bits |= (mode >> shift) & 7;
        }
        if self.cond_x && (is_dir || mode & 0o111 != 0) {
            bits |= 1;
        }

        let mut out = mode;
        for (on, shift) in [(self.user, 6u32), (self.group, 3), (self.other, 0)] {
            if !on {
                continue;
            }
            let mask = bits << shift;
            out = match self.op {
                '+' => out | mask,
                '-' => out & !mask,
                _ => (out & !(7 << shift)) | mask,
            };
        }

        let mut special = 0;
        if self.setid {
            if self.user {
                special |= 0o4000;
            }
            if self.group {
                special |= 0o2000;
            }
        }
        if self.sticky {
            special |= 0o1000;
        }
        match self.op {
            '-' => out &= !special,
            _ => out |= special,
        }
        out
    }
}

pub enum Source {
    /// A path (or glob) relative to `src_root`.
    Path(String),
    /// An HTTP(S) URL (ADD only).
    Url(String),
    /// A git repository (ADD only): its working tree is copied.
    Git {
        source: GitSource,
        keep_git_dir: bool,
    },
    /// A heredoc body (`COPY <<EOF /dst`), named after its delimiter.
    Inline { name: String, content: String },
}

pub struct CopyJob<'a> {
    /// Build context, or the root filesystem of another stage / image.
    pub src_root: &'a Path,
    /// `.dockerignore` rules (build context only).
    pub ignore: Option<&'a Ignore>,
    /// `--exclude` patterns, relative to each copied directory.
    pub exclude: Option<&'a Ignore>,
    pub sources: Vec<Source>,
    /// Absolute destination in the image, without trailing slash (`/` for the root).
    pub dest: &'a str,
    /// The destination was written with a trailing slash.
    pub dest_slash: bool,
    pub owner: Option<(u32, u32)>,
    pub mode: Option<ModeSpec>,
    /// ADD semantics: extract local archives.
    pub extract: bool,
    /// `--parents`: keep the directory structure of the sources.
    pub parents: bool,
    /// `--checksum=algo:hex` for URL sources (sha256, sha512), or a commit id for
    /// git sources.
    pub checksum: Option<String>,
    /// Password for private git repositories (the `GIT_AUTH_TOKEN` secret).
    pub git_token: Option<&'a str>,
    /// Scratch directory for downloads.
    pub tmp_dir: &'a Path,
    /// Where the resulting layer is stored.
    pub store: &'a BlobStore,
    /// Current rootfs of the stage, to know which directories already exist.
    pub rootfs: &'a Path,
    pub created_by: &'a str,
}

enum Item {
    Path(PathBuf, fs::Metadata),
    Remote {
        file: PathBuf,
        name: String,
    },
    /// A checked-out git repository (or a subdirectory of it).
    Git(PathBuf),
    Inline {
        name: String,
        content: String,
    },
}

fn rel_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn join_rel(base: &str, name: &str) -> String {
    match (base.is_empty(), name.is_empty()) {
        (true, _) => name.to_owned(),
        (_, true) => base.to_owned(),
        _ => format!("{base}/{name}"),
    }
}

/// Normalize a source path: relative to the root, never escaping it.
pub(crate) fn clean_rel(path: &str) -> Result<PathBuf> {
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

/// File name a URL points to (`https://h/a/b.tgz?x=1` gives `b.tgz`).
fn url_file_name(url: &str) -> Option<String> {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let after_scheme = without_query
        .split_once("://")
        .map_or(without_query, |(_, rest)| rest);
    let path = after_scheme.split_once('/').map_or("", |(_, path)| path);
    path.rsplit('/').find(|s| !s.is_empty()).map(String::from)
}

pub(crate) fn download(url: &str, dest: &Path) -> Result<()> {
    let mut response = ureq::get(url)
        .call()
        .with_context(|| format!("cannot download {url}"))?;
    let mut reader = response.body_mut().as_reader();
    let mut file = fs::File::create(dest)?;
    io::copy(&mut reader, &mut file)
        .with_context(|| format!("download of {url} was interrupted"))?;
    Ok(())
}

fn verify_checksum(file: &Path, spec: &str) -> Result<()> {
    let (algo, expected) = spec
        .split_once(':')
        .with_context(|| format!("invalid checksum {spec:?}, expected algo:hex"))?;
    let actual = match algo {
        "sha256" => sha256_file(file)?,
        "sha512" => sha512_file(file)?,
        other => bail!("unsupported checksum algorithm {other:?} (use sha256 or sha512)"),
    };
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("checksum mismatch: expected {spec}, got {algo}:{actual}");
    }
    Ok(())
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

/// The content of `path`, decompressed according to its first bytes.
pub(crate) fn decompressed(path: &Path) -> Result<Box<dyn Read>> {
    let mut head = Vec::new();
    fs::File::open(path)?.take(6).read_to_end(&mut head)?;
    let file = fs::File::open(path)?;
    Ok(if head.starts_with(&[0x1f, 0x8b]) {
        Box::new(MultiGzDecoder::new(file))
    } else if head.starts_with(b"BZh") {
        Box::new(MultiBzDecoder::new(file))
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Box::new(XzDecoder::new_multi_decoder(file))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(zstd::stream::read::Decoder::new(file)?)
    } else {
        Box::new(file)
    })
}

/// Whether `path` is a tar archive, plain or compressed.
pub(crate) fn is_tar(path: &Path) -> Result<bool> {
    let mut block = [0u8; 512];
    Ok(decompressed(path)?.read_exact(&mut block).is_ok() && &block[257..262] == b"ustar")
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
    mode: Option<ModeSpec>,
    tar: tar::Builder<io::BufWriter<fs::File>>,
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

    fn mode_for(&self, source_mode: u32, is_dir: bool) -> u32 {
        match &self.mode {
            Some(spec) => spec.apply(source_mode, is_dir),
            None => source_mode,
        }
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

    fn emit_file(
        &mut self,
        rel: &str,
        src: &Path,
        source_mode: u32,
        mtime: u64,
        size: u64,
    ) -> Result<()> {
        let mode = self.mode_for(source_mode, false);
        let digest = sha256_file(src)?;
        self.note("file", rel, mode, &digest);
        let mut h = self.header(tar::EntryType::Regular, mode, mtime, size);
        let file = fs::File::open(src).with_context(|| format!("cannot read {}", src.display()))?;
        self.tar.append_data(&mut h, rel, file)?;
        Ok(())
    }

    /// A downloaded file: mode 0600 unless `--chmod` says otherwise.
    fn emit_downloaded(&mut self, rel: &str, file: &Path) -> Result<()> {
        let size = fs::metadata(file)?.len();
        let mode = self.mode_for(0o600, false);
        let digest = sha256_file(file)?;
        self.note("file", rel, mode, &digest);
        let mut h = self.header(tar::EntryType::Regular, mode, 0, size);
        self.tar.append_data(&mut h, rel, fs::File::open(file)?)?;
        Ok(())
    }

    fn emit_symlink(&mut self, rel: &str, src: &Path, mtime: u64) -> Result<()> {
        let target = fs::read_link(src)?;
        self.note("link", rel, 0o777, &target.to_string_lossy());
        let mut h = self.header(tar::EntryType::Symlink, 0o777, mtime, 0);
        self.tar.append_link(&mut h, rel, target)?;
        Ok(())
    }

    fn emit_inline(&mut self, rel: &str, content: &str) -> Result<()> {
        let mode = self.mode_for(0o644, false);
        self.note("inline", rel, mode, &sha256_hex(content.as_bytes()));
        let mut h = self.header(tar::EntryType::Regular, mode, 0, content.len() as u64);
        self.tar.append_data(&mut h, rel, content.as_bytes())?;
        Ok(())
    }

    /// Re-emit the entries of a local archive under `dest`.
    fn emit_archive(&mut self, archive: &Path, dest: &str, owner_given: bool) -> Result<()> {
        let digest = sha256_file(archive)?;
        self.note("archive", dest, 0, &format!("{digest}{:?}", self.mode));

        let mut tar = tar::Archive::new(decompressed(archive)?);
        for entry in tar.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.into_owned();
            let Some(inner) = archive_path(&entry_path) else {
                continue;
            };
            let target = join_rel(dest, &inner);
            self.ensure_parents(&target)?;

            let kind = entry.header().entry_type();
            let mut h = entry.header().clone();
            if owner_given {
                h.set_uid(u64::from(self.owner.0));
                h.set_gid(u64::from(self.owner.1));
            }
            if let Some(spec) = &self.mode {
                let current = h.mode().unwrap_or(0o644);
                h.set_mode(spec.apply(current, kind == tar::EntryType::Directory));
            }

            match kind {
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

/// Copy the directory `full` into `base`. `.dockerignore` rules (relative to
/// `rel_src` in the build context) apply only to context directories.
fn emit_tree(
    em: &mut Emitter,
    job: &CopyJob,
    full: &Path,
    rel_src: &Path,
    base: &str,
    meta: &fs::Metadata,
    from_context: bool,
) -> Result<()> {
    em.ensure_parents(base)?;
    let mode = em.mode_for(mode_of(meta), true);
    em.emit_dir(base, mode, mtime_of(meta))?;

    let has_negation = from_context && job.ignore.is_some_and(|ig| ig.has_negation());
    let mut walk = WalkDir::new(full)
        .min_depth(1)
        .sort_by_file_name()
        .into_iter();
    while let Some(entry) = walk.next() {
        let entry = entry?;
        let inner = entry.path().strip_prefix(full)?.to_owned();
        let skipped = (from_context && is_excluded(job, &rel_src.join(&inner)))
            || job
                .exclude
                .is_some_and(|ig| ig.is_ignored(&rel_str(&inner)));
        if skipped {
            if entry.file_type().is_dir() && !has_negation && job.exclude.is_none() {
                walk.skip_current_dir();
            }
            continue;
        }

        let target = join_rel(base, &rel_str(&inner));
        // walkdir has its own `Metadata` type, so only plain values are passed on.
        let entry_meta = entry.metadata()?;
        let source_mode = entry_meta.mode() & 0o7777;
        let mtime = entry_meta.mtime().max(0) as u64;
        em.ensure_parents(&target)?;
        let file_type = entry.file_type();
        if file_type.is_dir() {
            let mode = em.mode_for(source_mode, true);
            em.emit_dir(&target, mode, mtime)?;
        } else if file_type.is_symlink() {
            em.emit_symlink(&target, entry.path(), mtime)?;
        } else if file_type.is_file() {
            em.emit_file(&target, entry.path(), source_mode, mtime, entry_meta.len())?;
        }
    }
    Ok(())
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
            Source::Url(url) => {
                let name = url_file_name(url)
                    .with_context(|| format!("cannot infer a file name from {url}"))?;
                fs::create_dir_all(job.tmp_dir)?;
                let file = job.tmp_dir.join(format!("remote-{}", items.len()));
                download(url, &file)?;
                if let Some(spec) = &job.checksum {
                    verify_checksum(&file, spec)
                        .with_context(|| format!("while fetching {url}"))?;
                }
                items.push(Item::Remote { file, name });
            }
            Source::Git {
                source,
                keep_git_dir,
            } => {
                fs::create_dir_all(job.tmp_dir)?;
                let dir = job.tmp_dir.join(format!("git-{}", items.len()));
                let root = git::fetch(
                    source,
                    &dir,
                    *keep_git_dir,
                    job.git_token,
                    job.checksum.as_deref(),
                )?;
                items.push(Item::Git(root));
            }
            Source::Path(path) => {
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
        || job.parents
        || items.len() > 1
        || has_glob
        || items
            .iter()
            .any(|i| matches!(i, Item::Path(_, m) if m.is_dir()) || matches!(i, Item::Git(_)))
        || fs::metadata(job.rootfs.join(dest)).is_ok_and(|m| m.is_dir());

    // The tar is written to disk, never held in memory.
    let raw = job.store.temp();
    let mut em = Emitter {
        rootfs: job.rootfs,
        owner: job.owner.unwrap_or((0, 0)),
        mode: job.mode.clone(),
        tar: tar::Builder::new(io::BufWriter::new(fs::File::create(raw.path())?)),
        dirs: BTreeSet::new(),
        key: Vec::new(),
    };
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
            Item::Git(dir) => {
                let meta = fs::symlink_metadata(dir)?;
                emit_tree(&mut em, job, dir, Path::new(""), dest, &meta, false)?;
            }
            Item::Remote { file, name } => {
                let target = if dest_is_dir {
                    join_rel(dest, name)
                } else {
                    dest.to_owned()
                };
                em.ensure_parents(&target)?;
                em.emit_downloaded(&target, file)?;
            }
            Item::Path(rel_src, meta) => {
                let full = job.src_root.join(rel_src);
                let base = if job.parents {
                    join_rel(dest, &rel_str(rel_src))
                } else {
                    dest.to_owned()
                };

                if meta.is_dir() {
                    emit_tree(&mut em, job, &full, rel_src, &base, meta, true)?;
                } else if job.extract && meta.is_file() && is_tar(&full)? {
                    em.ensure_parents(dest)?;
                    em.emit_dir(dest, 0o755, 0)?;
                    em.emit_archive(&full, dest, job.owner.is_some())?;
                } else {
                    let name = rel_src
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target = if job.parents {
                        base
                    } else if dest_is_dir {
                        join_rel(dest, &name)
                    } else {
                        dest.to_owned()
                    };
                    em.ensure_parents(&target)?;
                    if meta.file_type().is_symlink() {
                        em.emit_symlink(&target, &full, mtime_of(meta))?;
                    } else if meta.is_file() {
                        em.emit_file(&target, &full, mode_of(meta), mtime_of(meta), meta.len())?;
                    } else {
                        bail!("unsupported file type: {}", rel_src.display());
                    }
                }
            }
        }
    }

    let content_key = sha256_hex(&em.key);
    // Finishes the archive and flushes the file.
    io::Write::flush(&mut em.tar.into_inner()?)?;
    Ok((
        finish_layer(job.store, raw.path(), job.created_by)?,
        content_key,
    ))
}

#[cfg(test)]
mod tests {
    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn file_contexts_are_archives_or_dockerfiles() {
        let dir = scratch("context");
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_path_with_name(dir.join("src/a.txt"), "a.txt")
            .unwrap();
        fs::write(dir.join("ctx.tar"), builder.into_inner().unwrap()).unwrap();
        assert!(crate::unpack_context(&dir.join("ctx.tar"), &dir.join("one")).unwrap());
        assert!(dir.join("one/a.txt").is_file());

        fs::write(dir.join("plain"), "FROM scratch\n").unwrap();
        assert!(!crate::unpack_context(&dir.join("plain"), &dir.join("two")).unwrap());
        assert!(dir.join("two/Dockerfile").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_compression_is_recognized() {
        use std::io::Write;

        let dir = scratch("compression");
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_path_with_name(dir.join("src/a.txt"), "a.txt")
            .unwrap();
        let plain = builder.into_inner().unwrap();

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gz.write_all(&plain).unwrap();
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), Default::default());
        bz.write_all(&plain).unwrap();
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 6);
        xz.write_all(&plain).unwrap();
        let archives = [
            gz.finish().unwrap(),
            bz.finish().unwrap(),
            xz.finish().unwrap(),
            zstd::stream::encode_all(plain.as_slice(), 0).unwrap(),
            plain,
        ];
        for data in archives {
            let path = dir.join("archive");
            fs::write(&path, data).unwrap();
            assert!(is_tar(&path).unwrap());
        }
        assert!(!is_tar(&dir.join("src/a.txt")).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rbuild-copy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/sub")).unwrap();
        fs::create_dir_all(dir.join("root")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::write(dir.join("src/a.txt"), "a").unwrap();
        fs::write(dir.join("src/sub/b.txt"), "b").unwrap();
        dir
    }

    fn job<'a>(dir: &'a Path, src_root: &'a Path, sources: &[&str], dest: &'a str) -> CopyJob<'a> {
        CopyJob {
            src_root,
            ignore: None,
            exclude: None,
            sources: sources
                .iter()
                .map(|s| Source::Path((*s).to_owned()))
                .collect(),
            dest,
            dest_slash: dest.ends_with('/'),
            owner: None,
            mode: None,
            extract: false,
            parents: false,
            checksum: None,
            git_token: None,
            tmp_dir: Box::leak(dir.join("tmp").into_boxed_path()),
            store: Box::leak(Box::new(BlobStore::open(&dir.join("blobs")).unwrap())),
            rootfs: Box::leak(dir.join("root").into_boxed_path()),
            created_by: "COPY test",
        }
    }

    fn entries(layer: &NewLayer) -> Vec<(String, u64, u64, u32)> {
        let mut raw = Vec::new();
        GzDecoder::new(fs::File::open(&layer.path).unwrap())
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
                (
                    path,
                    e.header().uid().unwrap(),
                    e.header().gid().unwrap(),
                    e.header().mode().unwrap(),
                )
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
    }

    #[test]
    fn dockerignore_and_exclude() {
        let dir = scratch("ignore");
        let src = dir.join("src");
        let ig = Ignore::parse("sub");
        let mut j = job(&dir, &src, &["."], "/app");
        j.ignore = Some(&ig);
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["app", "app/a.txt"]
        );

        let mut j = job(&dir, &src, &["sub"], "/app");
        j.ignore = Some(&ig);
        assert!(build_copy_layer(&j).is_err());

        let ex = Ignore::parse("**/b.txt");
        let mut j = job(&dir, &src, &["."], "/app");
        j.exclude = Some(&ex);
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["app", "app/a.txt", "app/sub"]
        );
    }

    #[test]
    fn parents_keep_the_source_structure() {
        let dir = scratch("parents");
        let src = dir.join("src");
        let mut j = job(&dir, &src, &["sub/b.txt"], "/out");
        j.parents = true;
        assert_eq!(
            names(&build_copy_layer(&j).unwrap()),
            vec!["out", "out/sub", "out/sub/b.txt"]
        );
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
    fn chmod_octal_and_symbolic() {
        assert_eq!(parse_chmod("755").unwrap(), ModeSpec::Octal(0o755));
        let apply = |spec: &str, mode: u32, dir: bool| parse_chmod(spec).unwrap().apply(mode, dir);
        assert_eq!(apply("u+x", 0o644, false), 0o744);
        assert_eq!(apply("go-w", 0o666, false), 0o644);
        assert_eq!(apply("a=r", 0o755, false), 0o444);
        assert_eq!(apply("u=rwx,g=rx,o=", 0o644, false), 0o750);
        assert_eq!(apply("g=u", 0o700, false), 0o770);
        assert_eq!(apply("+X", 0o644, true), 0o755);
        assert_eq!(apply("+X", 0o644, false), 0o644);
        assert_eq!(apply("u+s", 0o755, false), 0o4755);
        assert_eq!(apply("+t", 0o777, true), 0o1777);
        assert!(parse_chmod("u+q").is_err());
        assert!(parse_chmod("rwx").is_err());
        assert!(parse_chmod("").is_err());
    }

    #[test]
    fn chmod_applies_to_copied_entries() {
        let dir = scratch("chmod");
        let src = dir.join("src");
        let mut j = job(&dir, &src, &["a.txt"], "/bin/tool");
        j.mode = Some(parse_chmod("0755").unwrap());
        assert_eq!(entries(&build_copy_layer(&j).unwrap())[1].3, 0o755);

        let mut j = job(&dir, &src, &["a.txt"], "/bin/tool");
        j.mode = Some(parse_chmod("a+x").unwrap());
        let mode = entries(&build_copy_layer(&j).unwrap())[1].3;
        assert_eq!(mode & 0o111, 0o111);
    }

    #[test]
    fn urls_and_checksums() {
        assert_eq!(
            url_file_name("https://h.io/a/b.tgz?x=1").as_deref(),
            Some("b.tgz")
        );
        assert_eq!(url_file_name("http://h.io/file").as_deref(), Some("file"));
        assert_eq!(url_file_name("http://h.io/dir/").as_deref(), Some("dir"));
        assert_eq!(url_file_name("https://h.io"), None);

        let dir = scratch("sum");
        let file = dir.join("src/a.txt");
        let good = format!("sha256:{}", sha256_file(&file).unwrap());
        assert!(verify_checksum(&file, &good).is_ok());
        assert!(verify_checksum(&file, &format!("sha512:{}", sha512_file(&file).unwrap())).is_ok());
        assert!(verify_checksum(&file, "sha256:00").is_err());
        assert!(verify_checksum(&file, "md5:00").is_err());
        assert!(verify_checksum(&file, "nocolon").is_err());
    }
}
