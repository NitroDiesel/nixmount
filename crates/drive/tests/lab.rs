//! Exercise the wired write path including replies and injected device faults.
mod common;
use common::*;
use fscore::{FsError, MemDev, Result};
use nixmount_drive::Session;
use nixmount_protocol::{
    reply::{Status, FRAME, MAX_WRITE},
    request::*,
};
use std::sync::{
    atomic::{AtomicBool, Ordering::SeqCst},
    Arc,
};

#[test]
fn writable_frames_are_opt_in_and_preserve_shared_identity_and_data() {
    for kind in KINDS {
        let dev = image(kind);
        // Either layer may independently deny writes.
        for write in [true, false] {
            let fs = mount(kind, dev.clone(), write);
            let read = Session::new(fs, 1.try_into().unwrap(), !write);
            assert!(!read.writable());
            let mut buf = [0; FRAME];
            let data = wide("lab");
            let req = Request {
                op: Op::Open,
                handle: ROOT,
                offset: OPEN_ALL.pack(),
                session: 1,
                sequence: 1,
                data: &data,
                length: data.len() as u32,
            };
            let n = req.encode(&mut buf).unwrap();
            assert!(read.serve(&buf[..n], &mut [0; FRAME]).is_err());
            read.detach().unwrap();
        }
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "lab");
        let again = OpenArgs {
            disposition: CREATE,
            ..OPEN_ALL
        };
        assert_eq!(
            w.try_open(ROOT, &wide("lab"), again).unwrap_err(),
            Status::Exists
        );
        let h2 = w.open(ROOT, "lab");
        assert_ne!(h, h2);
        let first = w.info(h);
        let bytes = vec![0x37; MAX_WRITE];
        assert_eq!(
            w.call(Op::Write, h, 0, &bytes, Status::Ok),
            MAX_WRITE as u64
        );
        w.close(h);
        w.call(Op::Write, h, 0, b"stale", Status::Invalid);
        assert_eq!(w.info(h2).object, first.object);
        assert_eq!(w.info(h2).size, MAX_WRITE as u64);
        w.close(h2);
        let h2 = w.open(ROOT, "lab");
        assert_eq!(w.info(h2).object, first.object);
        w.call(Op::Truncate, h2, 128, &[], Status::Ok);
        w.call(Op::Truncate, h2, 512, &[], Status::Ok);
        w.call(Op::Flush, h2, 0, &[], Status::Ok);
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        let mut data = [1; 512];
        assert_eq!(
            fs.read(fs.lookup(fs.root(), b"lab").unwrap(), 0, &mut data)
                .unwrap(),
            512
        );
        assert_eq!(&data[..128], &bytes[..128]);
        assert_eq!(data[128..], [0; 384]);
        fs.unmount().unwrap();
    }
}

#[test]
fn only_a_complete_contiguous_write_can_change_the_file() {
    use Op::*;
    let size = (MAX_WRITE as u32 + 1).to_le_bytes();
    let block = vec![0x42; MAX_WRITE];
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "draft");
        w.call(Write, h, 0, b"old", Status::Ok);
        let last = MAX_WRITE as u64;
        for (at, data) in [(1, block.as_slice()), (0, &block[..2]), (last, &block)] {
            let token = w.call(BeginWrite, h, 0, &size, Status::Ok);
            w.call(WritePart, token, at, data, Status::Invalid);
            w.call(WritePart, token, 0, &block, Status::Invalid);
        }
        w.call(WritePart, h, 0, &block, Status::Invalid);
        // Two writes in progress do not disturb each other, whichever ends first.
        let token = w.call(BeginWrite, h, 0, &size, Status::Ok);
        let other = w.call(BeginWrite, h, 0, &size, Status::Ok);
        assert_ne!(token, other);
        assert_eq!(w.call(WritePart, token, 0, &block, Status::Ok), 0);
        w.call(WritePart, other, 0, &vec![0x99; MAX_WRITE], Status::Ok);
        assert_eq!(w.info(h).size, 3);
        w.call(WritePart, other, last, b"?", Status::Ok);
        assert_eq!(w.call(WritePart, token, last, b"!", Status::Ok), last + 1);
        w.call(WritePart, token, last, b"?", Status::Invalid);
        w.call(Flush, h, 0, &[], Status::Ok);
        let token = w.call(BeginWrite, h, 0, &size, Status::Ok);
        w.call(WritePart, token, 0, &vec![0; MAX_WRITE], Status::Ok);
        assert!(w.session.detach().is_err());
        let fs = mount(kind, dev, false);
        let mut saved = vec![0; MAX_WRITE + 2];
        let ino = fs.lookup(fs.root(), b"draft").unwrap();
        assert_eq!(fs.read(ino, 0, &mut saved).unwrap(), MAX_WRITE + 1);
        assert_eq!(&saved[..MAX_WRITE], &block);
        assert_eq!(saved[MAX_WRITE], b'!');
        fs.unmount().unwrap();
    }
}

#[test]
fn disk_full_preserves_an_existing_prefix_and_releases_reservations() {
    use Op::*;
    let dev = image("ext4");
    let mut w = Worker::new(mount("ext4", dev.clone(), true));
    let h = w.create(ROOT, "original");
    w.call(Write, h, 0, b"original", Status::Ok);
    w.call(Flush, h, 0, &[], Status::Ok);
    let before = w.raw(Volume, ROOT, 0, 0, &[]);
    let size = nixmount_protocol::request::MAX_WRITE_REQUEST;
    let token = w.call(BeginWrite, h, 0, &(size as u32).to_le_bytes(), Status::Ok);
    let chunk = vec![0xcc; MAX_WRITE];
    for at in (0..size).step_by(MAX_WRITE) {
        let status = if at + MAX_WRITE == size {
            Status::NoSpace
        } else {
            Status::Ok
        };
        assert_eq!(w.call(WritePart, token, at as u64, &chunk, status), 0);
    }
    assert_eq!(w.raw(Volume, ROOT, 0, 0, &[]), before);
    assert_eq!(w.info(h).size, 8);
    assert_eq!(w.call(Write, h, APPEND, b"!", Status::Ok), 9);
    w.session.detach().unwrap();
    let fs = mount("ext4", dev, false);
    let mut saved = [0; 10];
    let ino = fs.lookup(fs.root(), b"original").unwrap();
    assert_eq!(fs.read(ino, 0, &mut saved).unwrap(), 9);
    assert_eq!(&saved[..9], b"original!");
    fs.unmount().unwrap();
}

#[test]
fn replacement_only_retires_the_displaced_link() {
    use Op::*;
    for kind in KINDS {
        let dev = image(kind);
        let fs = mount(kind, dev.clone(), true);
        let root = fs.root();
        let original = fs.lookup(root, b"hello.txt").unwrap();
        fs.link(original, root, b"alias").unwrap();
        let mut w = Worker::new(fs);
        let h = w.open(ROOT, "alias");
        let before = w.info(h);
        assert_eq!(before.links, 2);
        w.call(Replace, h, ROOT, &wide("hello.txt"), Status::Exists);
        w.close(h);
        let draft = w.create(ROOT, "draft");
        w.call(Write, draft, 0, b"revision", Status::Ok);
        w.call(Replace, draft, ROOT, &wide("alias"), Status::Ok);
        let survivor = w.open(ROOT, "hello.txt");
        let after = w.info(survivor);
        assert_eq!(after.object, before.object);
        assert_eq!(after.links, 1);
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        assert_eq!(fs.lookup(root, b"hello.txt").unwrap(), original);
        let alias = fs.lookup(root, b"alias").unwrap();
        assert_ne!(alias, original);
        let mut data = [0; 8];
        assert_eq!(fs.read(alias, 0, &mut data).unwrap(), 8);
        assert_eq!(&data, b"revision");
        fs.unmount().unwrap();
    }
}

#[test]
fn replacement_preserves_identity_and_refuses_unsafe_targets() {
    use Op::*;
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let draft = w.create(ROOT, "draft");
        let live = w.create(ROOT, "live");
        let new = w.info(draft).object;
        w.call(Write, draft, 0, b"complete", Status::Ok);
        let name = wide("live");
        w.call(Replace, draft, ROOT, &name, Status::Sharing);
        w.call(Disposition, live, 1, &[], Status::Ok);
        w.call(Replace, draft, ROOT, &name, Status::Pending);
        w.call(Disposition, live, 0, &[], Status::Ok);
        // A mapping may outlive the handle. It still protects the file.
        w.call(Cleanup, live, 0, &[], Status::Ok);
        w.call(Replace, draft, ROOT, &name, Status::Sharing);
        w.call(Close, live, 0, &[], Status::Ok);
        w.call(Move, draft, ROOT, &name, Status::Exists);
        w.call(Replace, draft, 0, &wide("link"), Status::Unsupported);
        w.call(Replace, draft, ROOT, &wide("docs"), Status::Unsupported);
        w.call(Replace, draft, 0, &name, Status::Ok);
        assert_eq!(w.path(draft), "\\live");
        let after = w.open(ROOT, "live");
        assert_eq!(w.info(after).object, new);
        w.close(after);
        let reused = w.create(ROOT, "draft");
        assert_ne!(w.info(reused).object, new);
        w.call(Disposition, draft, 1, &[], Status::Ok);
        w.close(draft);
        w.refused(ROOT, "live", Status::Missing);
        w.open(ROOT, "draft");
        w.session.detach().unwrap();
    }
}

/// Reopen media snapshots at every recorded I/O boundary of the save.
/// Only the last acknowledged version or the whole replacement is valid.
#[test]
fn interrupted_save_never_loses_both_names_or_returns_mixed_content() {
    use fscore::testkit::{CrashDev, Rng};
    use Op::*;
    for (kind, flushed) in [
        ("ext4", true),
        ("btrfs", true),
        ("ext4", false),
        ("btrfs", false),
    ] {
        let dev = Arc::new(CrashDev::new(image(kind).bytes.snapshot()));
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let old = vec![0x56; 3583];
        let new = vec![0xab; 4096];
        let dest = w.create(ROOT, "live");
        w.call(Write, dest, 0, &old, Status::Ok);
        w.close(dest);
        w.call(Flush, ROOT, 0, &[], Status::Ok);
        let unsaved = dev.events();
        let draft = w.create(ROOT, "draft");
        w.call(Write, draft, 0, &new, Status::Ok);
        // Many applications rename without flushing the draft first.
        let start = if flushed {
            w.call(Flush, draft, 0, &[], Status::Ok);
            dev.events()
        } else {
            unsaved
        };
        w.call(Replace, draft, ROOT, &wide("live"), Status::Ok);
        w.call(Flush, draft, 0, &[], Status::Ok);
        let end = dev.events();
        assert!(end > start);
        let mut rng = Rng(0x4d_6f_76_65);
        for cut in start..=end {
            let disk = Arc::new(MemDev::new(dev.image_at(cut, &mut rng)));
            let fs = mount(kind, disk, false);
            let content = |name: &[u8]| -> Result<Vec<u8>> {
                let ino = fs.lookup(fs.root(), name)?;
                let size = fs.stat(ino)?.size;
                assert!(size <= 4096);
                let mut bytes = vec![0; size as usize];
                assert_eq!(fs.read(ino, 0, &mut bytes)?, bytes.len());
                Ok(bytes)
            };
            let live = content(b"live").unwrap();
            if live == old {
                assert_ne!(cut, end);
                if flushed {
                    assert_eq!(content(b"draft").unwrap(), new);
                }
            } else {
                assert_ne!(cut, start);
                assert!(live == new, "{kind} partial replacement at {cut}");
                assert!(matches!(content(b"draft"), Err(FsError::NotFound)));
            }
            fs.unmount().unwrap();
        }
        println!(
            "{kind} flushed={flushed}: {} save boundaries checked",
            end - start + 1
        );
        w.session.detach().unwrap();
    }
}

#[test]
fn move_and_cancel_or_commit_delete_by_exact_link() {
    use Op::*;
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let dir = w.mkdir(ROOT, "dest");
        let f = w.create(ROOT, "old");
        w.call(Write, f, 0, b"payload", Status::Ok);
        // Every other handle permitted deletion, so a move takes them along.
        let second = w.open(ROOT, "old");
        w.call(Move, f, ROOT, &wide("hello.txt"), Status::Exists);
        w.call(Move, f, dir, &wide("new"), Status::Ok);
        assert_eq!(w.path(second), "\\dest\\new");
        w.call(Move, second, 0, &wide("same-dir"), Status::Ok);
        assert_eq!(w.path(f), "\\dest\\same-dir");
        w.call(Disposition, dir, 1, &[], Status::NotEmpty);
        // A directory with an open descendant keeps its name.
        w.call(Move, dir, 0, &wide("elsewhere"), Status::Sharing);
        let reused = w.create(ROOT, "old");
        w.call(Write, reused, 0, b"keep", Status::Ok);
        w.call(Disposition, f, 1, &[], Status::Ok);
        w.refused(dir, "same-dir", Status::Pending);
        w.call(Move, f, ROOT, &wide("must-fail"), Status::Pending);
        w.call(Disposition, f, 0, &[], Status::Ok);
        w.close(f);
        w.close(second);
        let fresh = w.open(dir, "same-dir");
        let other = w.open(dir, "same-dir");
        w.call(Disposition, fresh, 1, &[], Status::Ok);
        w.close(fresh);
        // The last handle completes the delete and can read until then.
        assert_eq!(w.read(other, 0, 16), b"payload");
        w.call(Cleanup, other, 0, &[], Status::Ok);
        w.refused(dir, "same-dir", Status::Missing);
        // A mapping that outlived the file cannot reach a reused inode.
        let next = w.create(dir, "next");
        w.call(Write, other, 0, b"stray", Status::Missing);
        assert_eq!(w.info(next).size, 0);
        w.call(Close, other, 0, &[], Status::Ok);
        w.call(Disposition, next, 1, &[], Status::Ok);
        w.close(next);
        w.call(Move, dir, 0, &wide("elsewhere"), Status::Ok);
        w.call(Disposition, dir, 1, &[], Status::Ok);
        w.refused(dir, "late", Status::Pending);
        w.close(dir);
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        for gone in [b"dest".as_slice(), b"elsewhere"] {
            assert!(matches!(fs.lookup(fs.root(), gone), Err(FsError::NotFound)));
        }
        let old = fs.lookup(fs.root(), b"old").unwrap();
        let mut data = [0; 4];
        assert_eq!(fs.read(old, 0, &mut data).unwrap(), 4);
        assert_eq!(&data, b"keep");
        fs.unmount().unwrap();
    }
}

#[test]
fn a_failed_background_commit_is_reported_by_the_next_flush_and_detach() {
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "temporary");
        w.call(Op::Flush, h, 0, &[], Status::Ok);
        w.call(Op::Disposition, h, 1, &[], Status::Ok);
        w.close(h);
        dev.fail_flush.store(true, SeqCst);
        // The first tick sees a recent change, the second an idle volume.
        w.session.tick();
        w.session.tick();
        dev.fail_flush.store(false, SeqCst);
        w.call(Op::Flush, ROOT, 0, &[], Status::Io);
        assert!(w.session.detach().is_err());
    }
}

#[test]
fn failed_barrier_blocks_further_writes_flushes_and_successful_detach() {
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "fault");
        w.call(Op::Write, h, 0, b"not committed", Status::Ok);
        dev.fail_flush.store(true, SeqCst);
        w.call(Op::Flush, h, 0, &[], Status::Io);
        dev.fail_flush.store(false, SeqCst);
        w.call(Op::Write, h, 0, b"no retry", Status::Io);
        w.call(Op::Flush, h, 0, &[], Status::Io);
        assert!(w.session.detach().is_err());
    }
}

#[test]
fn acknowledged_barrier_survives_a_lost_worker_without_a_clean_detach() {
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "last-commit");
        let content = vec![0x59; MAX_WRITE];
        w.call(Op::Write, h, 0, &content, Status::Ok);
        let mut times = [0; 28];
        let epoch = 1_740_000_000i64;
        times[16..24].copy_from_slice(&((epoch + 11_644_473_600) * 10_000_000).to_le_bytes());
        w.call(Op::SetInfo, h, 0, &times, Status::Ok);
        w.call(Op::Flush, h, 0, &[], Status::Ok);
        // Capture only the media state at the point Windows would have
        // received success, before any unmount or Drop code can run.
        let at_flush = Arc::new(Image {
            bytes: MemDev::new(dev.bytes.snapshot()),
            fail_flush: AtomicBool::new(false),
        });
        drop(w);
        let fs = mount(kind, at_flush, false);
        let saved = fs.lookup(fs.root(), b"last-commit").unwrap();
        let stat = fs.stat(saved).unwrap();
        assert_eq!(stat.size, content.len() as u64);
        assert_eq!(stat.mtime.sec, epoch);
        let mut check = vec![0; content.len()];
        assert_eq!(fs.read(saved, 0, &mut check).unwrap(), content.len());
        assert_eq!(check, content);
        fs.unmount().unwrap();
    }
}
