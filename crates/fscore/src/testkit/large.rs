//! Opt-in real I/O to a newly created, exclusively held disposable file.
use super::Rng;
use crate::{BlockDev, FileDev, Filesystem, FsError, Ino, NewNode, Owner, Result};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1024 * MIB;
const NAME: &[u8] = b"large.bin";

pub fn scratch(size: u64) -> Result<Arc<FileDev>> {
    let dir =
        PathBuf::from(std::env::var_os("NIXMOUNT_SCRATCH_DIR").expect("set NIXMOUNT_SCRATCH_DIR"));
    assert!(dir.is_absolute() && dir.is_dir());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = dir.join(format!("nixmount-{stamp:x}.img"));
    eprintln!("Creating new delete-on-close image {path:?} size={size}");
    Ok(Arc::new(FileDev::scratch_image(&path, size)?))
}

fn verify(
    fs: &dyn Filesystem,
    dir: Ino,
    size: u64,
    expected: &Sha256,
    buf: &mut [u8],
) -> Result<()> {
    let start = Instant::now();
    let file = fs.lookup(dir, NAME)?;
    assert_eq!(fs.stat(file)?.size, size);
    let mut digest = Sha256::new();
    let mut at = 0;
    while at < size {
        let n = buf.len().min((size - at) as usize);
        let got = fs.read(file, at, &mut buf[..n])?;
        assert!(got != 0 && got <= n);
        digest.update(&buf[..got]);
        at += got as u64;
        if at.is_multiple_of(5 * GIB) {
            eprintln!("verified stream {} MiB", at / MIB);
        }
    }
    assert_eq!(fs.read(file, size, buf)?, 0);
    let hash = digest.finalize();
    assert_eq!(hash, expected.clone().finalize());
    eprintln!(
        "Read {} MiB in {:.2}s, SHA-256 {hash:x}",
        size / MIB,
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

/// All opens must refer to the same pinned, exclusively held scratch file.
pub fn exercise(
    dev: &FileDev,
    open: impl Fn(bool) -> Result<Box<dyn Filesystem>>,
    unit: u64,
    snapshots: bool,
) -> Result<()> {
    let mut rng = Rng(0x42d04a0079c7c2f3);
    let mut buf = vec![0u8; 8 << 20];
    let mut digest = Sha256::new();
    let mut frozen = None;
    let mut at = 0u64;
    let checkpoint = (256 * MIB).min(2 * unit);
    for end in [4 * unit, 10 * unit, 50 * unit] {
        let fs = open(true)?;
        assert!(!fs.info().read_only, "{:?}", fs.info().ro_reasons);
        let file = if at == 0 {
            fs.create(
                fs.root(),
                NAME,
                NewNode::File,
                Owner {
                    uid: 0,
                    gid: 0,
                    mode: 0o600,
                },
            )?
        } else {
            fs.lookup(fs.root(), NAME)?
        };
        assert_eq!(fs.stat(file)?.size, at);
        let start = Instant::now();
        let from = at;
        while at < end {
            let n = buf.len().min((end - at) as usize);
            for chunk in buf[..n].as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            let mut pos = 0;
            while pos < n {
                let written = fs
                    .write(file, at, &buf[pos..n])
                    .inspect_err(|e| eprintln!("write failed at {at}: {e}"))?;
                assert!(written > 0 && written <= n - pos);
                pos += written;
                at += written as u64;
            }
            digest.update(&buf[..n]);
            if at.is_multiple_of(checkpoint) {
                fs.sync()?;
            }
            if at.is_multiple_of(GIB) {
                eprintln!(
                    "Committed {} GiB, {:.1}s this stage",
                    at / GIB,
                    start.elapsed().as_secs_f64()
                );
            }
        }
        fs.sync()?;
        eprintln!(
            "Wrote {} MiB in {:.2}s",
            (end - from) / MIB,
            start.elapsed().as_secs_f64()
        );
        if snapshots && frozen.is_none() {
            fs.snapshot(fs.root(), fs.root(), b"frozen", true)?;
            frozen = Some(digest.clone());
        }
        fs.unmount()?;
        drop(fs);
        let fs = open(false)?;
        verify(&*fs, fs.root(), end, &digest, &mut buf)?;
        if end == 50 * unit {
            if let Some(ref old) = frozen {
                let snap = fs.lookup(fs.root(), b"frozen")?;
                verify(&*fs, snap, 4 * unit, old, &mut buf)?;
            }
            let report = fs.scrub(&mut |_, _| {})?;
            eprintln!(
                "Scrubbed {} bytes, {} errors",
                report.scanned_bytes, report.error_count
            );
            assert_eq!(report.error_count, 0, "{:?}", report.errors);
        }
        fs.unmount()?;
        drop(fs);
        if end == 50 * unit && dev.len() == GIB {
            // Optional small fixtures for read-only Linux checks before deletion.
            if let Some(dir) = std::env::var_os("NIXMOUNT_SAMPLE_DIR") {
                use std::io::Write;
                let name = if snapshots { "btrfs.img" } else { "ext4.img" };
                let path = PathBuf::from(dir).join(name);
                assert!(path.is_absolute());
                let mut out = std::fs::File::create_new(path)?;
                for off in (0..dev.len()).step_by(buf.len()) {
                    dev.read_at(off, &mut buf)?;
                    out.write_all(&buf)?;
                }
                out.sync_all()?;
            }
        }
        if end == 10 * unit {
            let fs = open(true)?;
            if snapshots {
                let snap = fs.lookup(fs.root(), b"frozen")?;
                let old = fs.lookup(snap, NAME)?;
                assert!(matches!(
                    fs.write(old, 0, b"blocked"),
                    Err(FsError::ReadOnly)
                ));
            }
            let file = fs.lookup(fs.root(), NAME)?;
            assert_eq!(fs.write(file, at, &buf[..4096])?, 4096);
            // Lose the uncommitted transaction, without interrupting the host or USB.
            drop(fs);
            let fs = open(false)?;
            assert_eq!(fs.stat(fs.lookup(fs.root(), NAME)?)?.size, at);
            fs.unmount()?;
            eprintln!("Unsynced tail discarded");
        }
    }
    overwrite_and_remove(open, 4 * unit, snapshots)
}

/// Change a shared extent and cross the original snapshot EOF, then force a
/// partial-block truncate and verify that regrowth cannot expose stale data.
fn overwrite_and_remove(
    open: impl Fn(bool) -> Result<Box<dyn Filesystem>>,
    boundary: u64,
    snapshots: bool,
) -> Result<()> {
    let fs = open(true)?;
    let file = fs.lookup(fs.root(), NAME)?;
    let at = boundary - 8192;
    let mut old = [0; 8192];
    assert_eq!(fs.read(file, at, &mut old)?, old.len());
    let patch = [0x6b; 8192];
    assert_eq!(fs.write(file, boundary - 4097, &patch)?, patch.len());
    fs.unmount()?;
    drop(fs);
    let fs = open(true)?;
    let file = fs.lookup(fs.root(), NAME)?;
    let mut actual = [0; 8192];
    assert_eq!(fs.read(file, boundary - 4097, &mut actual)?, patch.len());
    assert_eq!(actual, patch);
    let set_size = |size| {
        fs.set_attr(
            file,
            &crate::SetAttr {
                size: Some(size),
                ..Default::default()
            },
        )
    };
    set_size(boundary - 127)?;
    set_size(boundary + 4096)?;
    fs.sync()?;
    assert_eq!(fs.read(file, boundary - 4096, &mut actual)?, 8192);
    assert!(actual[..4096 - 127].iter().all(|&x| x == 0x6b));
    assert!(actual[4096 - 127..].iter().all(|&x| x == 0));
    fs.unlink(fs.root(), NAME)?;
    fs.unmount()?;
    drop(fs);
    let fs = open(false)?;
    assert!(matches!(fs.lookup(fs.root(), NAME), Err(FsError::NotFound)));
    if snapshots {
        let snap = fs.lookup(fs.root(), b"frozen")?;
        let prior = fs.lookup(snap, NAME)?;
        assert_eq!(fs.read(prior, at, &mut actual)?, 8192);
        assert_eq!(actual, old);
    }
    let report = fs.scrub(&mut |_, _| {})?;
    assert_eq!(report.error_count, 0, "{:?}", report.errors);
    fs.unmount()?;
    eprintln!("Cross-boundary overwrite, shrink, zero regrowth, removal and final scrub passed");
    Ok(())
}
