use std::{
    fs,
    io::{self, BufReader, Read},
    os::unix::fs::{lchown, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use tar::Archive;

const WH_PREFIX: &str = ".wh.";
const WH_OPAQUE: &str = ".wh..wh..opq";

fn open(media_type: &str, path: &Path) -> Result<Archive<Box<dyn Read>>> {
    let file = BufReader::new(
        fs::File::open(path).with_context(|| format!("cannot open layer {}", path.display()))?,
    );
    let reader: Box<dyn Read> = if media_type.ends_with("gzip") {
        Box::new(GzDecoder::new(file))
    } else if media_type.ends_with("zstd") {
        Box::new(zstd::stream::read::Decoder::new(file)?)
    } else {
        Box::new(file)
    };
    Ok(Archive::new(reader))
}

fn remove_any(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Give an unpacked entry the owner recorded in the layer (`tar` does not).
/// Only root can do it: without root the files stay owned by the current user.
fn restore_owner(path: &Path, header: &tar::Header) -> Result<()> {
    let uid = u32::try_from(header.uid()?).context("uid out of range")?;
    let gid = u32::try_from(header.gid()?).context("gid out of range")?;
    match lchown(path, Some(uid), Some(gid)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("cannot chown {}", path.display())),
    }
    // chown clears setuid/setgid: put the mode back.
    let mode = header.mode()?;
    if mode & 0o6000 != 0 && !header.entry_type().is_symlink() {
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777))?;
    }
    Ok(())
}

/// Apply one layer (a file in the blob store) on top of `dest`, honouring OCI
/// whiteouts. Whiteouts are applied in a first pass so that an opaque marker
/// never deletes files shipped by the same layer, whatever the tar ordering.
pub fn unpack_layer(media_type: &str, path: &Path, dest: &Path) -> Result<()> {
    // Pass 1: whiteouts only.
    for entry in open(media_type, path)?.entries()? {
        let entry = entry?;
        let entry_path = entry.path()?.into_owned();
        if entry_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            bail!("layer entry escapes the rootfs: {}", entry_path.display());
        }
        let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let parent = dest.join(entry_path.parent().unwrap_or(Path::new("")));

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
    let mut archive = open(media_type, path)?;
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(true);
    archive.set_overwrite(true);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_path = entry.path()?.into_owned();
        let is_whiteout = entry_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(WH_PREFIX));
        // `unpack_in` returns false for entries it refuses (escaping `dest`).
        if !is_whiteout && entry.unpack_in(dest)? {
            let relative: PathBuf = entry_path
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .collect();
            restore_owner(&dest.join(relative), entry.header())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn keeps_owners_and_setuid_bits_when_root() {
        let dir = std::env::temp_dir().join(format!("rbuild-unpack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("root")).unwrap();

        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_uid(1000);
        h.set_gid(1001);
        h.set_size(0);
        tar.append_data(&mut h, "home", io::empty()).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_mode(0o4755);
        h.set_uid(1000);
        h.set_gid(1001);
        h.set_size(1);
        tar.append_data(&mut h, "home/tool", &b"x"[..]).unwrap();
        let layer = dir.join("layer.tar");
        fs::write(&layer, tar.into_inner().unwrap()).unwrap();

        unpack_layer(
            "application/vnd.oci.image.layer.v1.tar",
            &layer,
            &dir.join("root"),
        )
        .unwrap();

        // Only root may change owners; the check is meaningless otherwise.
        if fs::metadata("/proc/self").unwrap().uid() == 0 {
            for path in ["root/home", "root/home/tool"] {
                let meta = fs::metadata(dir.join(path)).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (1000, 1001), "{path}");
            }
            assert_eq!(
                fs::metadata(dir.join("root/home/tool")).unwrap().mode() & 0o7777,
                0o4755
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
