use std::{
    fs,
    io::{self, Read},
    path::{Component, Path},
};

use anyhow::{bail, Result};
use flate2::read::GzDecoder;
use tar::Archive;

const WH_PREFIX: &str = ".wh.";
const WH_OPAQUE: &str = ".wh..wh..opq";

fn open<'a>(media_type: &str, data: &'a [u8]) -> Archive<Box<dyn Read + 'a>> {
    let reader: Box<dyn Read + 'a> = if media_type.ends_with("gzip") {
        Box::new(GzDecoder::new(data))
    } else {
        Box::new(data)
    };
    Archive::new(reader)
}

fn remove_any(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Apply one layer on top of `dest`, honouring OCI whiteouts.
/// Whiteouts are applied in a first pass so that an opaque marker never
/// deletes files shipped by the same layer, whatever the tar ordering.
pub fn unpack_layer(media_type: &str, data: &[u8], dest: &Path) -> Result<()> {
    // Pass 1: whiteouts only.
    for entry in open(media_type, data).entries()? {
        let entry = entry?;
        let path = entry.path()?.into_owned();
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            bail!("layer entry escapes the rootfs: {}", path.display());
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let parent = dest.join(path.parent().unwrap_or(Path::new("")));

        if name == WH_OPAQUE {
            if parent.is_dir() {
                for child in fs::read_dir(&parent)? {
                    remove_any(&child?.path())?;
                }
            }
        } else if let Some(target) = name.strip_prefix(WH_PREFIX) {
            remove_any(&parent.join(target))?;
        }
    }

    // Pass 2: regular entries.
    let mut archive = open(media_type, data);
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(true);
    archive.set_overwrite(true);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let is_whiteout = entry
            .path()?
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(WH_PREFIX));
        if !is_whiteout {
            entry.unpack_in(dest)?;
        }
    }
    Ok(())
}
