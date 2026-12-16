//! Content-addressed cache of RUN layers, shared between builds.
//!
//! `keys/<key>` holds the metadata of the layer produced for a build key,
//! `blobs/<sha256>` the compressed layer. The cache is best effort: unreadable
//! or corrupted entries are treated as misses.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rbuild_image::layout::{sha256_hex, NewLayer};
use serde_json::{json, Value};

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

    pub fn get(&self, key: &str) -> Option<NewLayer> {
        let text = fs::read_to_string(self.dir.join("keys").join(key)).ok()?;
        let meta: Value = serde_json::from_str(&text).ok()?;
        let hex = meta["digest"].as_str()?.strip_prefix("sha256:")?;
        let diff_id = meta["diff_id"].as_str()?;
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }

        let data = fs::read(self.dir.join("blobs").join(hex)).ok()?;
        if sha256_hex(&data) != hex {
            return None;
        }
        Some(NewLayer {
            tar_gz: data,
            diff_id: diff_id.to_owned(),
            created_by: meta["created_by"].as_str().unwrap_or_default().to_owned(),
        })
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

    fn layer() -> NewLayer {
        NewLayer {
            tar_gz: b"fake layer".to_vec(),
            diff_id: "sha256:aa".into(),
            created_by: "RUN x".into(),
        }
    }

    #[test]
    fn round_trip_and_miss() {
        let d = dir("rt");
        let cache = Cache::open(&d).unwrap();
        assert!(cache.get("abc").is_none());

        cache.put("abc", &layer()).unwrap();
        let hit = cache.get("abc").unwrap();
        assert_eq!(hit.tar_gz, b"fake layer");
        assert_eq!(hit.diff_id, "sha256:aa");
        assert_eq!(hit.created_by, "RUN x");
        assert!(cache.get("other").is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupted_entries_are_misses() {
        let d = dir("bad");
        let cache = Cache::open(&d).unwrap();
        cache.put("k", &layer()).unwrap();

        let blob = d.join("blobs").join(sha256_hex(b"fake layer"));
        fs::write(&blob, b"tampered").unwrap();
        assert!(cache.get("k").is_none());

        fs::write(d.join("keys/k2"), "not json").unwrap();
        assert!(cache.get("k2").is_none());
        let _ = fs::remove_dir_all(&d);
    }
}
