//! Create a new file on an offline filesystem. Publish its name only after the
//! entire input has been written and flushed. Never replace an existing entry.
use fscore::{FileKind, Filesystem, FsError, NewNode, Owner, Result};
use std::io::Read;

pub fn validate(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.contains(['\\', '\0'])
        || path[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.len() > 255)
    {
        return Err(FsError::Invalid(
            "expected an absolute Linux file path without . or ..",
        ));
    }
    Ok(())
}

pub fn copy_new(fs: &dyn Filesystem, input: &mut impl Read, size: u64, path: &str) -> Result<()> {
    // Keep very large imports from retaining a single transaction until EOF.
    copy_staged(fs, input, size, path, 256 << 20)
}

fn copy_staged(
    fs: &dyn Filesystem,
    input: &mut impl Read,
    size: u64,
    path: &str,
    checkpoint: u64,
) -> Result<()> {
    validate(path)?;
    if fs.info().read_only {
        return Err(FsError::ReadOnly);
    }
    let mut dir = fs.root();
    let mut parts = path[1..].split('/').peekable();
    let name = loop {
        let name = parts
            .next()
            .ok_or(FsError::Invalid("missing name"))?
            .as_bytes();
        if parts.peek().is_none() {
            break name;
        }
        dir = fs.lookup(dir, name)?;
        if fs.stat(dir)?.kind != FileKind::Dir {
            return Err(FsError::Invalid("parent is not a directory"));
        }
    };
    match fs.lookup(dir, name) {
        Ok(_) => return Err(FsError::Exists),
        Err(FsError::NotFound) => {}
        Err(e) => return Err(e),
    }
    let parent = fs.stat(dir)?;
    let owner = Owner {
        uid: parent.uid,
        gid: parent.gid,
        mode: 0o600,
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let stage = format!(".nixmount-{stamp:x}.part");
    if stage.as_bytes() == name {
        return Err(FsError::Exists);
    }
    let ino = fs.create(dir, stage.as_bytes(), NewNode::File, owner)?;
    let result = (|| {
        let mut buf = vec![0; 1 << 20];
        let mut at = 0;
        let mut committed = 0;
        while at < size {
            let n = (size - at).min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..n])?;
            let mut pos = 0;
            while pos < n {
                let written = fs.write(ino, at, &buf[pos..n])?;
                if written == 0 || written > n - pos {
                    return Err(FsError::Io(std::io::ErrorKind::WriteZero.into()));
                }
                at += written as u64;
                pos += written;
            }
            if at < size && at - committed >= checkpoint {
                fs.sync()?;
                committed = at;
            }
        }
        if input.read(&mut [0])? != 0 {
            return Err(FsError::Invalid("input grew during import"));
        }
        fs.sync()?;
        fs.rename(dir, stage.as_bytes(), dir, name, false)
    })();
    if let Err(e) = result {
        if let Err(cleanup) = fs.unlink(dir, stage.as_bytes()) {
            return Err(FsError::Corrupt(format!(
                "{e}. Could not remove {stage}: {cleanup}"
            )));
        }
        return Err(e);
    }
    fs.sync()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fscore::{MemDev, MountOpts};
    use std::sync::Arc;
    #[test]
    fn imported_files_survive_reopen_and_collisions_preserve_the_original() {
        for kind in ["ext4", "btrfs"] {
            let mut data = vec![];
            flate2::read::GzDecoder::new(
                std::fs::File::open(format!("../tests/fixtures/{kind}-default.img.gz")).unwrap(),
            )
            .read_to_end(&mut data)
            .unwrap();
            let dev = Arc::new(MemDev::new(data));
            let open = |write| -> Box<dyn Filesystem> {
                let opts = MountOpts {
                    write,
                    cache_bytes: 0,
                };
                if kind == "ext4" {
                    Box::new(ext4::Ext4::open(dev.clone(), opts).unwrap())
                } else {
                    Box::new(btrfs::Btrfs::open(vec![dev.clone()], opts).unwrap())
                }
            };
            let fs = open(true);
            for invalid in [
                "/../oops",
                "/./oops",
                "/",
                "/a//b",
                "relative",
                "/a\\b",
                "/link/oops",
            ] {
                assert!(copy_new(&*fs, &mut &b""[..], 0, invalid).is_err());
            }
            assert!(copy_new(&*fs, &mut &b"x"[..], 2, "/short").is_err());
            // Interrupt immediately after a durable checkpoint. The public
            // destination must not appear and the partial stage must be removed.
            let partial = vec![42; 1 << 20];
            let failed = copy_staged(
                &*fs,
                &mut partial.as_slice(),
                (1 << 20) + 1,
                "/short",
                1 << 20,
            );
            assert!(
                matches!(failed, Err(FsError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
            );
            copy_new(&*fs, &mut &b"contents"[..], 8, "/docs/new").unwrap();
            assert!(matches!(
                copy_new(&*fs, &mut &b"x"[..], 1, "/docs/new"),
                Err(FsError::Exists)
            ));
            fs.unmount().unwrap();
            drop(fs);
            let fs = open(false);
            let ino = fscore::resolve(&*fs, "/docs/new").unwrap();
            let mut b = [0; 8];
            assert_eq!(fs.read(ino, 0, &mut b).unwrap(), 8);
            assert_eq!(&b, b"contents");
            fs.read_dir(fs.root(), 0, &mut |_, e| {
                assert!(!e.name.starts_with(b".nixmount-") && e.name != b"short");
                true
            })
            .unwrap();
        }
    }
}
