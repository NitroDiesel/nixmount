//! Read-only image access and non-overwriting export shared with the desktop app.
#![forbid(unsafe_code)]
use fscore::part::{self, FsKind, Partition};
use fscore::{BlockDev, FileKind, Filesystem, FsError, Ino, Result, SliceDev};
use std::{io::Write, path::Path, sync::Arc};

/// The partition of an image to use, or None for the whole of it. With none given, the first one
/// holding a mountable filesystem is chosen.
fn pick(file: &Arc<dyn BlockDev>, partition: Option<u32>) -> Result<Option<Partition>> {
    let usable = |d: &dyn BlockDev| {
        let k = part::probe(d);
        k.mountable() || k == FsKind::Luks
    };
    if partition.is_none() && usable(file.as_ref()) {
        return Ok(None);
    }
    for p in part::partitions(file.as_ref(), 512)? {
        let wanted = partition.is_none_or(|n| n == p.index);
        if wanted && usable(&SliceDev::new(file.clone(), p.start, p.len)) {
            return Ok(Some(p));
        }
    }
    Err(FsError::Unsupported(
        "no ext or btrfs filesystem found".into(),
    ))
}

/// A whole image, or the slice of it holding one partition, chosen as by [`image_partition`].
pub fn image_slice(file: Arc<dyn BlockDev>, partition: Option<u32>) -> Result<Arc<dyn BlockDev>> {
    Ok(match pick(&file, partition)? {
        Some(p) => Arc::new(SliceDev::new(file, p.start, p.len)),
        None => file,
    })
}

/// The number of the partition that `partition` leads to, or None for the whole image. With none
/// given, that is the first one holding a mountable filesystem.
pub fn image_partition(file: &Arc<dyn BlockDev>, partition: Option<u32>) -> Result<Option<u32>> {
    Ok(pick(file, partition)?.map(|p| p.index))
}

const CHAR_BASE: u32 = 0xF000;
const BYTE_BASE: u32 = 0xF700;

/// `/` can't appear in a real Linux name, but a crafted disk can hold one, and Windows
/// reads it as a path separator.
fn unsafe_on_windows(c: char) -> bool {
    (c as u32) < 0x20 || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

/// Turns a name from a volume into one path component for a real Windows folder, or None
/// if it can only refer to somewhere else. This is the boundary that keeps a hostile
/// volume's names from escaping an export destination.
pub fn host_component(name: &[u8]) -> Option<String> {
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    let mut wide = wide_component(name);
    let text = String::from_utf16_lossy(&wide).to_uppercase();
    let stem = text.split('.').next().unwrap_or("").trim_end_matches(' ');
    let numbered = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            (suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_digit())
                || matches!(suffix, "\u{b9}" | "\u{b2}" | "\u{b3}")
        });
    // Windows reserves device names, even with an extension.
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered {
        wide[0] = (CHAR_BASE + wide[0] as u32) as u16;
    }
    Some(String::from_utf16_lossy(&wide))
}

/// Linux name to Windows name.
pub fn wide_component(name: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(name.len());
    let mut buf = [0u16; 2];
    for chunk in name.utf8_chunks() {
        let valid = chunk.valid();
        for (i, c) in valid.char_indices() {
            let last = i + c.len_utf8() == valid.len() && chunk.invalid().is_empty();
            let end_of_name =
                last && std::ptr::eq(valid.as_bytes().as_ptr_range().end, name.as_ptr_range().end);
            if unsafe_on_windows(c)
                || (end_of_name && matches!(c, '.' | ' ') && name != b"." && name != b"..")
            {
                out.push((CHAR_BASE + c as u32) as u16);
            } else {
                out.extend_from_slice(c.encode_utf16(&mut buf));
            }
        }
        out.extend(
            chunk
                .invalid()
                .iter()
                .map(|b| (BYTE_BASE + *b as u32) as u16),
        );
    }
    out
}

fn checked_parent(dest: &Path) -> std::io::Result<&Path> {
    let parent = dest
        .parent()
        .ok_or_else(|| std::io::Error::other("choose a destination name"))?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    for part in parent.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let meta = part.symlink_metadata()?;
        #[cfg(windows)]
        let link = std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0;
        #[cfg(not(windows))]
        let link = meta.is_symlink();
        if link || !meta.is_dir() {
            return Err(std::io::Error::other(
                "choose an existing folder without links or junctions",
            ));
        }
    }
    Ok(parent)
}

/// Only new paths are accepted. Never merge trees or follow links in the image.
/// Keep complete files on partial failure and identify the failing output.
pub fn export_inode(
    fs: &dyn Filesystem,
    ino: Ino,
    dest: &Path,
) -> std::result::Result<u64, String> {
    let mut pending = vec![(ino, dest.to_owned(), 0usize)];
    let mut buf = vec![0; 1 << 20];
    let (mut copied, mut skipped) = (0, 0);
    while let Some((ino, path, depth)) = pending.pop() {
        let result = (|| -> Result<()> {
            if depth > 512 {
                return Err(FsError::Invalid("folder nesting limit exceeded"));
            }
            let st = fs.stat(ino)?;
            let parent = checked_parent(&path)?;
            match st.kind {
                FileKind::Dir => {
                    std::fs::create_dir(&path)?;
                    fs.read_dir(ino, 0, &mut |_, e| {
                        if let Some(safe) = host_component(&e.name) {
                            pending.push((e.ino, path.join(safe), depth + 1));
                        }
                        pending.len() < 250_000
                    })?;
                    if pending.len() >= 250_000 {
                        return Err(FsError::Invalid("too many pending entries"));
                    }
                }
                FileKind::File => {
                    if path.try_exists()? {
                        return Err(FsError::Exists);
                    }
                    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
                    let mut off = 0;
                    while off < st.size {
                        let len = (st.size - off).min(buf.len() as u64) as usize;
                        let n = fs.read(ino, off, &mut buf[..len])?;
                        if n == 0 {
                            return Err(FsError::Corrupt("unexpected end of file".into()));
                        }
                        staged.write_all(&buf[..n])?;
                        off += n as u64;
                    }
                    staged.as_file().sync_all()?;
                    staged.persist_noclobber(&path).map_err(|e| e.error)?;
                    copied += 1;
                }
                _ => skipped += 1,
            }
            Ok(())
        })();
        if let Err(e) = result {
            return Err(format!(
                "Export stopped after {copied} files at {}: {e}",
                path.display()
            ));
        }
    }
    if skipped != 0 {
        return Err(format!(
            "Copied {copied} files. Skipped {skipped} links or special files."
        ));
    }
    Ok(copied)
}
