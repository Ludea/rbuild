use std::{
    fs,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::Result;
use flate2::{write::GzEncoder, Compression};
use rbuild_image::layout::{sha256_hex, NewLayer};
use walkdir::WalkDir;

const OPAQUE_XATTR: &str = "trusted.overlay.opaque";

fn is_opaque(dir: &Path) -> bool {
    matches!(xattr::get(dir, OPAQUE_XATTR), Ok(Some(v)) if v == b"y")
}

fn whiteout_path(rel: &Path) -> PathBuf {
    let name = rel.file_name().unwrap_or_default().to_string_lossy();
    rel.with_file_name(format!(".wh.{name}"))
}

fn append_marker(tar: &mut tar::Builder<Vec<u8>>, path: &Path) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_size(0);
    h.set_mode(0o644);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut h, path, std::io::empty())?;
    Ok(())
}

/// Convert an overlayfs upperdir into an OCI layer:
/// char device 0:0 -> `.wh.<name>`, opaque dir -> `.wh..wh..opq`.
pub fn upper_to_layer(upper: &Path, created_by: &str) -> Result<NewLayer> {
    let mut tar = tar::Builder::new(Vec::new());
    tar.follow_symlinks(false);

    for entry in WalkDir::new(upper).min_depth(1).sort_by_file_name() {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(upper)?;
        let meta = fs::symlink_metadata(path)?;
        let ft = meta.file_type();

        // The empty mount point created for the resolv.conf bind mount.
        if rel == Path::new("etc/resolv.conf") && ft.is_file() && meta.len() == 0 {
            continue;
        }

        if ft.is_char_device() && meta.rdev() == 0 {
            append_marker(&mut tar, &whiteout_path(rel))?;
            continue;
        }

        tar.append_path_with_name(path, rel)?;
        if ft.is_dir() && is_opaque(path) {
            append_marker(&mut tar, &rel.join(".wh..wh..opq"))?;
        }
    }

    let raw = tar.into_inner()?;
    let diff_id = format!("sha256:{}", sha256_hex(&raw));

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw)?;
    let tar_gz = enc.finish()?;

    Ok(NewLayer {
        tar_gz,
        diff_id,
        created_by: created_by.to_owned(),
    })
}
