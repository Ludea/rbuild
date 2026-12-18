//! Content-addressed blob store: layers live on disk and never in memory.
//!
//! A blob is a file named after the sha256 (hex) of its content. Files are
//! written under a temporary name and renamed once complete, so a blob that
//! exists is always whole.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use anyhow::{bail, Result};

use crate::layout::sha256_hex;

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: PathBuf,
}

/// A temporary file inside the store (same filesystem as the blobs, so it can
/// be renamed into place). It is removed on drop unless it was committed.
pub struct TempFile {
    path: PathBuf,
}

impl TempFile {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_hexdigit())
}

impl BlobStore {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self, hex: &str) -> PathBuf {
        self.dir.join(hex)
    }

    pub fn contains(&self, hex: &str) -> bool {
        is_hex(hex) && self.path(hex).is_file()
    }

    /// Mark a blob as recently used (cache pruning is least-recently-used).
    pub fn touch(&self, hex: &str) {
        if !is_hex(hex) {
            return;
        }
        if let Ok(file) = fs::File::options().write(true).open(self.path(hex)) {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    pub fn temp(&self) -> TempFile {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        TempFile {
            path: self.dir.join(format!(".tmp-{}-{n}", std::process::id())),
        }
    }

    /// Move a finished temporary file into the store under its digest. An
    /// existing blob with the same digest is kept.
    pub fn commit(&self, tmp: &TempFile, hex: &str) -> Result<PathBuf> {
        if !is_hex(hex) {
            bail!("invalid blob digest {hex:?}");
        }
        let dest = self.path(hex);
        if dest.is_file() {
            self.touch(hex);
        } else {
            fs::rename(tmp.path(), &dest)?;
        }
        Ok(dest)
    }

    /// Store `data`; returns its digest.
    pub fn put_bytes(&self, data: &[u8]) -> Result<String> {
        let tmp = self.temp();
        fs::write(tmp.path(), data)?;
        let hex = sha256_hex(data);
        self.commit(&tmp, &hex)?;
        Ok(hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> BlobStore {
        let dir = std::env::temp_dir().join(format!("rbuild-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        BlobStore::open(&dir).unwrap()
    }

    #[test]
    fn put_and_dedupe() {
        let s = store("put");
        let hex = s.put_bytes(b"hello").unwrap();
        assert_eq!(hex, sha256_hex(b"hello"));
        assert!(s.contains(&hex));
        assert_eq!(fs::read(s.path(&hex)).unwrap(), b"hello");
        assert_eq!(s.put_bytes(b"hello").unwrap(), hex);
        assert!(!s.contains("deadbeef"));
        assert!(!s.contains("../etc/passwd"));
        let _ = fs::remove_dir_all(s.dir());
    }

    #[test]
    fn temp_files_clean_up_after_themselves() {
        let s = store("temp");
        let path = {
            let tmp = s.temp();
            fs::write(tmp.path(), b"partial").unwrap();
            tmp.path().to_owned()
        };
        assert!(!path.exists());

        let tmp = s.temp();
        fs::write(tmp.path(), b"x").unwrap();
        let hex = sha256_hex(b"x");
        let dest = s.commit(&tmp, &hex).unwrap();
        drop(tmp);
        assert!(dest.is_file());
        assert!(s.commit(&s.temp(), "../bad").is_err());
        let _ = fs::remove_dir_all(s.dir());
    }
}
