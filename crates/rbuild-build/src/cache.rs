//! Cache of build steps, shared between builds.
//!
//! `keys/<key>` holds the result recorded for a build key: a layer (a reference
//! to a blob of the shared blob store) or "no filesystem change". Layers live in
//! `blobs/`, the same store that holds pulled base layers, so a cache hit never
//! copies anything. Reading an entry refreshes its mtime (and its blob's), which
//! `prune` uses as "last used". The cache is best effort: unreadable entries are
//! treated as misses.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result};
use rbuild_image::{layout::NewLayer, store::BlobStore};
use serde_json::{json, Value};

/// Temporary files older than this are leftovers of a crashed build.
const STALE_TEMP: Duration = Duration::from_secs(24 * 3600);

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

struct KeyEntry {
    name: String,
    modified: SystemTime,
    blob: Option<String>,
}

struct BlobEntry {
    hex: String,
    modified: SystemTime,
    size: u64,
}

#[derive(Clone)]
pub struct Cache {
    dir: PathBuf,
    store: BlobStore,
}

impl Cache {
    pub fn open(dir: &Path) -> Result<Self> {
        let store = BlobStore::open(&dir.join("blobs"))
            .with_context(|| format!("cannot create the cache directory {}", dir.display()))?;
        fs::create_dir_all(dir.join("keys"))?;
        Ok(Self {
            dir: dir.to_owned(),
            store,
        })
    }

    /// The blob store shared by the cache and the builds that use it.
    pub fn store(&self) -> &BlobStore {
        &self.store
    }

    pub fn get(&self, key: &str) -> Option<Cached> {
        let text = fs::read_to_string(self.dir.join("keys").join(key)).ok()?;
        let meta: Value = serde_json::from_str(&text).ok()?;

        if meta["empty"].as_bool() == Some(true) {
            self.touch_key(key);
            return Some(Cached::Empty);
        }

        let digest = meta["digest"].as_str()?;
        let size = meta["size"].as_u64()?;
        if !self.store.contains(digest) || fs::metadata(self.store.path(digest)).ok()?.len() != size
        {
            return None;
        }

        self.touch_key(key);
        self.store.touch(digest);
        Some(Cached::Layer(NewLayer {
            path: self.store.path(digest),
            digest: digest.to_owned(),
            size,
            diff_id: meta["diff_id"].as_str()?.to_owned(),
            created_by: meta["created_by"].as_str().unwrap_or_default().to_owned(),
        }))
    }

    /// Record `layer` (which must be in this cache's blob store) for `key`.
    pub fn put(&self, key: &str, layer: &NewLayer) -> Result<()> {
        let meta = json!({
            "digest": layer.digest,
            "size": layer.size,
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

    /// (number of entries, bytes held by the blob store)
    pub fn stats(&self) -> Result<(usize, u64)> {
        let blobs: u64 = self.blobs()?.iter().map(|b| b.size).sum();
        Ok((self.keys()?.len(), blobs))
    }

    /// Remove entries and layers unused for `older_than`, then the least recently
    /// used ones until the blob store fits in `max_bytes`; `all` removes everything,
    /// including the persistent cache mounts. A layer is only removed once no entry
    /// refers to it.
    pub fn prune(
        &self,
        older_than: Option<Duration>,
        max_bytes: Option<u64>,
        all: bool,
    ) -> Result<PruneReport> {
        let mut keys = self.keys()?;
        let mut removed = 0;
        let mut freed = 0;

        if all {
            for key in &keys {
                self.remove_key(&key.name);
            }
            removed = keys.len();
            for blob in self.blobs()? {
                freed += self.remove_blob(&blob);
            }
            let _ = fs::remove_dir_all(self.dir.join("mounts"));
            return Ok(PruneReport {
                removed_entries: removed,
                freed_bytes: freed,
            });
        }

        if let Some(age) = older_than {
            let limit = SystemTime::now().checked_sub(age);
            keys.retain(|key| {
                let stale = limit.is_some_and(|l| key.modified < l);
                if stale {
                    self.remove_key(&key.name);
                    removed += 1;
                }
                !stale
            });
            let referenced = referenced(&keys);
            for blob in self.blobs()? {
                if limit.is_some_and(|l| blob.modified < l) && !referenced.contains(&blob.hex) {
                    freed += self.remove_blob(&blob);
                }
            }
        }

        if let Some(max) = max_bytes {
            loop {
                let blobs = self.blobs()?;
                if blobs.iter().map(|b| b.size).sum::<u64>() <= max {
                    break;
                }
                let referenced = referenced(&keys);

                // Unreferenced layers first (oldest first), then the oldest entry.
                let orphan = blobs
                    .iter()
                    .filter(|b| !referenced.contains(&b.hex))
                    .min_by_key(|b| b.modified);
                if let Some(blob) = orphan {
                    let n = self.remove_blob(blob);
                    if n == 0 {
                        // The file cannot be removed: stop instead of looping forever.
                        break;
                    }
                    freed += n;
                    continue;
                }
                let Some(oldest) = keys
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, k)| k.modified)
                    .map(|(i, _)| i)
                else {
                    break;
                };
                let key = keys.remove(oldest);
                self.remove_key(&key.name);
                removed += 1;
            }
        }

        Ok(PruneReport {
            removed_entries: removed,
            freed_bytes: freed,
        })
    }

    fn touch_key(&self, key: &str) {
        if let Ok(file) = fs::File::options()
            .write(true)
            .open(self.dir.join("keys").join(key))
        {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    fn remove_key(&self, name: &str) {
        let _ = fs::remove_file(self.dir.join("keys").join(name));
    }

    /// Returns the bytes freed.
    fn remove_blob(&self, blob: &BlobEntry) -> u64 {
        match fs::remove_file(self.store.path(&blob.hex)) {
            Ok(()) => blob.size,
            Err(_) => 0,
        }
    }

    fn keys(&self) -> Result<Vec<KeyEntry>> {
        let mut out = Vec::new();
        for item in fs::read_dir(self.dir.join("keys"))? {
            let item = item?;
            let path = item.path();
            let Some(name) = item.file_name().to_str().map(String::from) else {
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
            let blob = meta["digest"].as_str().map(String::from);
            out.push(KeyEntry {
                name,
                modified: item.metadata()?.modified()?,
                blob,
            });
        }
        Ok(out)
    }

    fn blobs(&self) -> Result<Vec<BlobEntry>> {
        let mut out = Vec::new();
        for item in fs::read_dir(self.store.dir())? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            let meta = item.metadata()?;
            if name.starts_with('.') {
                // Temporary file of a build in progress, or a stale one.
                let stale = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > STALE_TEMP);
                if stale {
                    let _ = fs::remove_file(item.path());
                }
                continue;
            }
            out.push(BlobEntry {
                hex: name,
                modified: meta.modified()?,
                size: meta.len(),
            });
        }
        Ok(out)
    }
}

fn referenced(keys: &[KeyEntry]) -> BTreeSet<String> {
    keys.iter().filter_map(|k| k.blob.clone()).collect()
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

    /// A layer whose "compressed" content is `content`, stored in the cache's store.
    fn layer(cache: &Cache, content: &[u8]) -> NewLayer {
        let hex = cache.store().put_bytes(content).unwrap();
        NewLayer {
            path: cache.store().path(&hex),
            digest: hex,
            size: content.len() as u64,
            diff_id: "sha256:aa".into(),
            created_by: "RUN x".into(),
        }
    }

    fn age(path: &Path, days: u64) {
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(days * 86_400))
            .unwrap();
    }

    #[test]
    fn round_trip_and_miss() {
        let d = dir("rt");
        let cache = Cache::open(&d).unwrap();
        assert!(cache.get("abc").is_none());

        cache.put("abc", &layer(&cache, b"fake layer")).unwrap();
        match cache.get("abc") {
            Some(Cached::Layer(hit)) => {
                assert_eq!(fs::read(&hit.path).unwrap(), b"fake layer");
                assert_eq!(hit.diff_id, "sha256:aa");
                assert_eq!(hit.created_by, "RUN x");
                assert_eq!(hit.size, 10);
            }
            _ => panic!("expected a layer"),
        }
        assert!(cache.get("other").is_none());

        cache.put_empty("noop").unwrap();
        assert!(matches!(cache.get("noop"), Some(Cached::Empty)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn damaged_entries_are_misses() {
        let d = dir("bad");
        let cache = Cache::open(&d).unwrap();
        let l = layer(&cache, b"fake layer");
        cache.put("k", &l).unwrap();

        // Blob truncated behind the cache's back.
        fs::write(&l.path, b"short").unwrap();
        assert!(cache.get("k").is_none());

        // Blob gone.
        fs::remove_file(&l.path).unwrap();
        assert!(cache.get("k").is_none());

        fs::write(d.join("keys/k2"), "not json").unwrap();
        assert!(cache.get("k2").is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_by_age() {
        let d = dir("age");
        let cache = Cache::open(&d).unwrap();
        let old = layer(&cache, b"old layer");
        let new = layer(&cache, b"new layer");
        cache.put("old", &old).unwrap();
        cache.put("new", &new).unwrap();
        age(&d.join("keys/old"), 10);
        age(&old.path, 10);

        let report = cache
            .prune(Some(Duration::from_secs(86_400)), None, false)
            .unwrap();
        assert_eq!(report.removed_entries, 1);
        assert_eq!(report.freed_bytes, 9);
        assert!(cache.get("old").is_none());
        assert!(cache.get("new").is_some());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_by_size_removes_least_recently_used() {
        let d = dir("size");
        let cache = Cache::open(&d).unwrap();
        for (key, byte, days) in [("a", 1u8, 3), ("b", 2, 2), ("c", 3, 1)] {
            let l = layer(&cache, &[byte; 100]);
            cache.put(key, &l).unwrap();
            age(&d.join("keys").join(key), days);
            age(&l.path, days);
        }

        let report = cache.prune(None, Some(250), false).unwrap();
        assert_eq!(report.removed_entries, 1);
        assert_eq!(report.freed_bytes, 100);
        assert!(cache.get("a").is_none());
        assert!(cache.get("b").is_some() && cache.get("c").is_some());
        assert_eq!(cache.stats().unwrap(), (2, 200));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_everything() {
        let d = dir("all");
        let cache = Cache::open(&d).unwrap();
        cache.put("a", &layer(&cache, b"one")).unwrap();
        cache.put("b", &layer(&cache, b"two")).unwrap();
        fs::create_dir_all(d.join("mounts/pkg")).unwrap();

        let report = cache.prune(None, None, true).unwrap();
        assert_eq!(report.removed_entries, 2);
        assert_eq!(report.freed_bytes, 6);
        assert_eq!(cache.stats().unwrap(), (0, 0));
        assert!(!d.join("mounts").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
