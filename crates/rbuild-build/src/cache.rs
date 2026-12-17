//! Content-addressed cache of build layers, shared between builds.
//!
//! `keys/<key>` holds the metadata of the result for a build key (a layer, or
//! "no filesystem change"), `blobs/<sha256>` the compressed layers. The cache is
//! best effort: unreadable or corrupted entries are treated as misses. Reading an
//! entry refreshes its mtime, which `prune` uses as "last used".

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result};
use rbuild_image::layout::{sha256_hex, NewLayer};
use serde_json::{json, Value};

/// What the cache knows about a build key.
pub enum Cached {
    Layer(NewLayer),
    /// The step is known to leave the filesystem unchanged.
    Empty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_entries: usize,
    pub freed_bytes: u64,
}

struct Entry {
    key: String,
    modified: SystemTime,
    blob: Option<String>,
}

#[derive(Clone)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir.join("blobs"))
            .with_context(|| format!("cannot create the cache directory {}", dir.display()))?;
        fs::create_dir_all(dir.join("keys"))?;
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    pub fn get(&self, key: &str) -> Option<Cached> {
        let text = fs::read_to_string(self.dir.join("keys").join(key)).ok()?;
        let meta: Value = serde_json::from_str(&text).ok()?;

        if meta["empty"].as_bool() == Some(true) {
            self.touch(key);
            return Some(Cached::Empty);
        }

        let hex = meta["digest"].as_str()?.strip_prefix("sha256:")?;
        let diff_id = meta["diff_id"].as_str()?;
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let data = fs::read(self.dir.join("blobs").join(hex)).ok()?;
        if sha256_hex(&data) != hex {
            return None;
        }

        self.touch(key);
        Some(Cached::Layer(NewLayer {
            tar_gz: data,
            diff_id: diff_id.to_owned(),
            created_by: meta["created_by"].as_str().unwrap_or_default().to_owned(),
        }))
    }

    pub fn put(&self, key: &str, layer: &NewLayer) -> Result<()> {
        let hex = sha256_hex(&layer.tar_gz);
        write_atomic(&self.dir.join("blobs").join(&hex), &layer.tar_gz)?;
        let meta = json!({
            "digest": format!("sha256:{hex}"),
            "diff_id": layer.diff_id,
            "created_by": layer.created_by,
        });
        write_atomic(
            &self.dir.join("keys").join(key),
            &serde_json::to_vec(&meta)?,
        )
    }

    pub fn put_empty(&self, key: &str) -> Result<()> {
        write_atomic(&self.dir.join("keys").join(key), br#"{"empty":true}"#)
    }

    /// (number of entries, bytes of the layers they reference)
    pub fn stats(&self) -> Result<(usize, u64)> {
        let entries = self.entries()?;
        Ok((entries.len(), self.referenced_bytes(&entries)))
    }

    /// Remove entries unused for `older_than`, then least recently used entries
    /// until the layers fit in `max_bytes`; `all` removes everything. Layers no
    /// entry refers to anymore are deleted.
    pub fn prune(
        &self,
        older_than: Option<Duration>,
        max_bytes: Option<u64>,
        all: bool,
    ) -> Result<PruneReport> {
        let mut entries = self.entries()?;
        let mut removed = 0;

        if all {
            for e in &entries {
                self.remove_key(&e.key);
            }
            removed = entries.len();
            entries.clear();
            // Also the persistent directories of `RUN --mount=type=cache`.
            let _ = fs::remove_dir_all(self.dir.join("mounts"));
        } else {
            if let Some(age) = older_than {
                let limit = SystemTime::now().checked_sub(age);
                entries.retain(|e| {
                    let stale = limit.is_some_and(|l| e.modified < l);
                    if stale {
                        self.remove_key(&e.key);
                        removed += 1;
                    }
                    !stale
                });
            }
            if let Some(max) = max_bytes {
                entries.sort_by_key(|e| e.modified);
                while !entries.is_empty() && self.referenced_bytes(&entries) > max {
                    let oldest = entries.remove(0);
                    self.remove_key(&oldest.key);
                    removed += 1;
                }
            }
        }

        let keep: BTreeSet<String> = entries.iter().filter_map(|e| e.blob.clone()).collect();
        let mut freed = 0;
        for item in fs::read_dir(self.dir.join("blobs"))? {
            let item = item?;
            if !keep.contains(item.file_name().to_string_lossy().as_ref()) {
                freed += item.metadata().map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(item.path());
            }
        }
        Ok(PruneReport {
            removed_entries: removed,
            freed_bytes: freed,
        })
    }

    fn touch(&self, key: &str) {
        if let Ok(file) = fs::File::options()
            .write(true)
            .open(self.dir.join("keys").join(key))
        {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    fn remove_key(&self, key: &str) {
        let _ = fs::remove_file(self.dir.join("keys").join(key));
    }

    fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        for item in fs::read_dir(self.dir.join("keys"))? {
            let item = item?;
            let path = item.path();
            let Some(key) = item.file_name().to_str().map(String::from) else {
                continue;
            };
            let meta = fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok());
            let Some(meta) = meta else {
                // Leftover temporary file or corrupted entry.
                let _ = fs::remove_file(&path);
                continue;
            };
            let blob = meta["digest"]
                .as_str()
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(String::from);
            out.push(Entry {
                key,
                modified: item.metadata()?.modified()?,
                blob,
            });
        }
        Ok(out)
    }

    fn referenced_bytes(&self, entries: &[Entry]) -> u64 {
        let blobs: BTreeSet<&str> = entries.iter().filter_map(|e| e.blob.as_deref()).collect();
        blobs
            .iter()
            .map(|b| {
                fs::metadata(self.dir.join("blobs").join(b))
                    .map(|m| m.len())
                    .unwrap_or(0)
            })
            .sum()
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rbuild-cache-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn layer(content: &[u8]) -> NewLayer {
        NewLayer {
            tar_gz: content.to_vec(),
            diff_id: "sha256:aa".into(),
            created_by: "RUN x".into(),
        }
    }

    fn age(cache_dir: &Path, key: &str, days: u64) {
        let file = fs::File::options()
            .write(true)
            .open(cache_dir.join("keys").join(key))
            .unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(days * 86_400))
            .unwrap();
    }

    #[test]
    fn round_trip_and_miss() {
        let d = dir("rt");
        let cache = Cache::open(&d).unwrap();
        assert!(cache.get("abc").is_none());

        cache.put("abc", &layer(b"fake layer")).unwrap();
        match cache.get("abc") {
            Some(Cached::Layer(hit)) => {
                assert_eq!(hit.tar_gz, b"fake layer");
                assert_eq!(hit.diff_id, "sha256:aa");
                assert_eq!(hit.created_by, "RUN x");
            }
            _ => panic!("expected a layer"),
        }
        assert!(cache.get("other").is_none());

        cache.put_empty("noop").unwrap();
        assert!(matches!(cache.get("noop"), Some(Cached::Empty)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupted_entries_are_misses() {
        let d = dir("bad");
        let cache = Cache::open(&d).unwrap();
        cache.put("k", &layer(b"fake layer")).unwrap();

        fs::write(d.join("blobs").join(sha256_hex(b"fake layer")), b"tampered").unwrap();
        assert!(cache.get("k").is_none());

        fs::write(d.join("keys/k2"), "not json").unwrap();
        assert!(cache.get("k2").is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_by_age() {
        let d = dir("age");
        let cache = Cache::open(&d).unwrap();
        cache.put("old", &layer(b"old layer")).unwrap();
        cache.put("new", &layer(b"new layer")).unwrap();
        age(&d, "old", 10);

        let report = cache
            .prune(Some(Duration::from_secs(86_400)), None, false)
            .unwrap();
        assert_eq!(report.removed_entries, 1);
        assert_eq!(report.freed_bytes, b"old layer".len() as u64);
        assert!(cache.get("old").is_none());
        assert!(cache.get("new").is_some());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_by_size_removes_least_recently_used() {
        let d = dir("size");
        let cache = Cache::open(&d).unwrap();
        cache.put("a", &layer(&[1u8; 100])).unwrap();
        cache.put("b", &layer(&[2u8; 100])).unwrap();
        cache.put("c", &layer(&[3u8; 100])).unwrap();
        age(&d, "a", 3);
        age(&d, "b", 2);
        age(&d, "c", 1);

        let report = cache.prune(None, Some(250), false).unwrap();
        assert_eq!(report.removed_entries, 1);
        assert!(cache.get("a").is_none());
        assert!(cache.get("b").is_some() && cache.get("c").is_some());
        assert_eq!(cache.stats().unwrap(), (2, 200));

        let report = cache.prune(None, None, true).unwrap();
        assert_eq!(report.removed_entries, 2);
        assert_eq!(cache.stats().unwrap(), (0, 0));
        let _ = fs::remove_dir_all(&d);
    }
}
