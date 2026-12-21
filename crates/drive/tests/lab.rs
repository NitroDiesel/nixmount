//! Exercise the wired write path including replies and injected device faults.
use fscore::{BlockDev, Filesystem, FsError, MemDev, MountOpts, Result};
use nixmount_drive::Session;
use nixmount_protocol::{
    broker::{Broker, ANSWER, CONNECT, FETCH},
    reply::{FileInfo, Status, FRAME, MAX_WRITE},
    request::{Op, Request, ROOT},
    VERSION,
};
use std::{
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
};

struct Image {
    bytes: MemDev,
    fail_flush: AtomicBool,
}

impl BlockDev for Image {
    fn len(&self) -> u64 {
        self.bytes.len()
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.bytes.read_at(off, buf)
    }
    fn write_at(&self, off: u64, buf: &[u8]) -> Result<()> {
        self.bytes.write_at(off, buf)
    }
    fn flush(&self) -> Result<()> {
        if self.fail_flush.load(SeqCst) {
            return Err(FsError::Io(std::io::Error::other("injected flush fault")));
        }
        Ok(())
    }
}

fn image(kind: &str) -> Arc<Image> {
    let mut data = vec![];
    let input = std::fs::File::open(format!("../../tests/fixtures/{kind}-default.img.gz")).unwrap();
    flate2::read::GzDecoder::new(input)
        .read_to_end(&mut data)
        .unwrap();
    Arc::new(Image {
        bytes: MemDev::new(data),
        fail_flush: AtomicBool::new(false),
    })
}

fn mount(kind: &str, dev: Arc<dyn BlockDev>, write: bool) -> Box<dyn Filesystem> {
    let opts = MountOpts {
        write,
        cache_bytes: 0,
    };
    match kind {
        "ext4" => Box::new(ext4::Ext4::open(dev, opts).unwrap()),
        "btrfs" => Box::new(btrfs::Btrfs::open(vec![dev], opts).unwrap()),
        _ => unreachable!(),
    }
}

struct Worker {
    q: Broker,
    session: Session,
    seq: u64,
}
impl Worker {
    fn new(fs: Box<dyn Filesystem>) -> Self {
        let mut q = Broker::new();
        let id = q.control(1, CONNECT, &VERSION.to_le_bytes(), 8).unwrap();
        assert_eq!(id, 1u64.to_le_bytes());
        Self {
            q,
            session: Session::new(fs, 1.try_into().unwrap(), true),
            seq: 0,
        }
    }
    fn call(
        &mut self,
        op: Op,
        handle: u64,
        offset: u64,
        data: &[u8],
        status: Status,
    ) -> (u64, Vec<u8>) {
        self.seq += 1;
        let r = Request {
            op,
            handle,
            offset,
            data,
            length: data.len() as u32,
            session: 1,
            sequence: self.seq,
        };
        let expected = self.q.post_view(&r, true).unwrap();
        let buf = self
            .q
            .control(1, FETCH, &1u64.to_le_bytes(), FRAME)
            .unwrap();
        assert_eq!(Request::decode(buf), Some(r));
        let mut out = [0xab; FRAME];
        assert!(self.session.serve_read_only(buf, &mut out).is_err());
        let reply = self.session.serve_lab_write(buf, &mut out).unwrap();
        self.q.control(1, ANSWER, reply, 0).unwrap();
        let got = expected
            .decode(self.q.take(1, self.seq, FRAME).unwrap())
            .unwrap();
        assert_eq!(got.status, status, "{op:?}");
        (got.value, got.payload.to_vec())
    }
}

#[test]
fn writable_frames_are_opt_in_and_preserve_shared_identity_and_data() {
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut read = Session::new(mount(kind, dev.clone(), false), 1.try_into().unwrap(), true);
        let mut buf = [0; FRAME];
        let req = Request {
            op: Op::Create,
            handle: ROOT,
            offset: 0,
            session: 1,
            sequence: 1,
            data: b"lab",
            length: 3,
        };
        let n = req.encode(&mut buf).unwrap();
        assert!(read.serve_lab_write(&buf[..n], &mut [0; FRAME]).is_err());
        assert!(read.serve_read_only(&buf[..n], &mut [0; FRAME]).is_err());
        read.detach().unwrap();
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.call(Op::Create, ROOT, 0, b"lab", Status::Ok).0;
        w.call(Op::Create, ROOT, 0, b"lab", Status::Exists);
        let h2 = w.call(Op::Open, ROOT, 0, b"lab", Status::Ok).0;
        assert_ne!(h, h2);
        let first = FileInfo::decode(&w.call(Op::Info, h, 0, &[], Status::Ok).1).unwrap();
        let bytes = vec![0x37; MAX_WRITE];
        assert_eq!(
            w.call(Op::Write, h, 0, &bytes, Status::Ok),
            (MAX_WRITE as u64, vec![])
        );
        w.call(Op::Close, h, 0, &[], Status::Ok);
        let (size, info) = w.call(Op::Info, h2, 0, &[], Status::Ok);
        assert_eq!(first.object, FileInfo::decode(&info).unwrap().object);
        assert_eq!(size, MAX_WRITE as u64);
        w.call(Op::Close, h2, 0, &[], Status::Ok);
        let h2 = w.call(Op::Open, ROOT, 0, b"lab", Status::Ok).0;
        let (_, info) = w.call(Op::Info, h2, 0, &[], Status::Ok);
        assert_eq!(first.object, FileInfo::decode(&info).unwrap().object);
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
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.call(Create, ROOT, 0, b"draft", Status::Ok).0;
        let other = w.call(Open, ROOT, 0, b"draft", Status::Ok).0;
        w.call(Write, h, 0, b"old", Status::Ok);
        for (handle, at, data) in [
            (other, 0, block.as_slice()),
            (h, 1, &block[..]),
            (h, 0, &block[..2]),
        ] {
            w.call(BeginWrite, h, 0, &size, Status::Ok);
            w.call(WritePart, handle, at, data, Status::Invalid);
            w.call(WritePart, h, 0, &block, Status::Invalid);
        }
        let last = MAX_WRITE as u64;
        w.call(BeginWrite, h, 0, &size, Status::Ok);
        assert_eq!(w.call(WritePart, h, 0, &block, Status::Ok).0, 0);
        assert_eq!(w.call(Info, other, 0, &[], Status::Ok).0, 3);
        w.call(WritePart, h, last, b"x", Status::Invalid);
        w.call(BeginWrite, h, 0, &size, Status::Ok);
        w.call(WritePart, h, 0, &block, Status::Ok);
        assert_eq!(w.call(WritePart, h, last, b"!", Status::Ok).0, last + 1);
        w.call(WritePart, h, last, b"?", Status::Invalid);
        w.call(Flush, h, 0, &[], Status::Ok);
        w.call(BeginWrite, h, 0, &size, Status::Ok);
        w.call(WritePart, h, 0, &vec![0; MAX_WRITE], Status::Ok);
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
    let h = w.call(Create, ROOT, 0, b"original", Status::Ok).0;
    w.call(Write, h, 0, b"original", Status::Ok);
    w.call(Flush, h, 0, &[], Status::Ok);
    let before = w.call(Volume, ROOT, 0, &[], Status::Ok);
    let size = nixmount_protocol::request::MAX_WRITE_REQUEST;
    w.call(BeginWrite, h, 0, &(size as u32).to_le_bytes(), Status::Ok);
    let chunk = vec![0xcc; MAX_WRITE];
    for at in (0..size).step_by(MAX_WRITE) {
        let status = if at + MAX_WRITE == size {
            Status::NoSpace
        } else {
            Status::Ok
        };
        assert_eq!(w.call(WritePart, h, at as u64, &chunk, status).0, 0);
    }
    assert_eq!(w.call(Volume, ROOT, 0, &[], Status::Ok), before);
    assert_eq!(w.call(Info, h, 0, &[], Status::Ok).0, 8);
    w.call(Write, h, 8, b"!", Status::Ok);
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
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let fs = mount(kind, dev.clone(), true);
        let root = fs.root();
        let original = fs.lookup(root, b"hello.txt").unwrap();
        fs.link(original, root, b"alias").unwrap();
        let mut w = Worker::new(fs);
        let h = w.call(Open, ROOT, 0, b"alias", Status::Ok).0;
        let info =
            |w: &mut Worker, h| FileInfo::decode(&w.call(Info, h, 0, &[], Status::Ok).1).unwrap();
        let before = info(&mut w, h);
        assert_eq!(before.links, 2);
        w.call(Replace, h, ROOT, b"hello.txt", Status::Exists);
        w.call(Close, h, 0, &[], Status::Ok);
        let draft = w.call(Create, ROOT, 0, b"draft", Status::Ok).0;
        w.call(Write, draft, 0, b"revision", Status::Ok);
        w.call(Replace, draft, ROOT, b"alias", Status::Ok);
        let survivor = w.call(Open, ROOT, 0, b"hello.txt", Status::Ok).0;
        let after = info(&mut w, survivor);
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
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let draft = w.call(Create, ROOT, 0, b"draft", Status::Ok).0;
        let live = w.call(Create, ROOT, 0, b"live", Status::Ok).0;
        let object = |w: &mut Worker, h| {
            FileInfo::decode(&w.call(Info, h, 0, &[], Status::Ok).1)
                .unwrap()
                .object
        };
        let old = object(&mut w, live);
        let new = object(&mut w, draft);
        w.call(Write, draft, 0, b"complete", Status::Ok);
        w.call(Replace, draft, ROOT, b"live", Status::Sharing);
        w.call(Disposition, live, 1, &[], Status::Ok);
        w.call(Replace, draft, ROOT, b"live", Status::Pending);
        w.call(Disposition, live, 0, &[], Status::Ok);
        w.call(Close, live, 0, &[], Status::Ok);
        w.call(Move, draft, ROOT, b"live", Status::Exists);
        w.call(Replace, draft, 0, b"link", Status::Unsupported);
        w.call(Replace, draft, ROOT, b"docs", Status::Unsupported);
        w.call(Replace, draft, 0, b"live", Status::Ok);
        let after = w.call(Open, ROOT, 0, b"live", Status::Ok).0;
        assert_eq!(object(&mut w, after), new);
        w.call(Close, after, 0, &[], Status::Ok);
        let reused = w.call(Create, ROOT, 0, b"draft", Status::Ok).0;
        assert_ne!(object(&mut w, reused), old);
        w.call(Disposition, draft, 1, &[], Status::Ok);
        w.call(Close, draft, 0, &[], Status::Ok);
        w.call(Open, ROOT, 0, b"live", Status::Missing);
        w.call(Open, ROOT, 0, b"draft", Status::Ok);
        w.session.detach().unwrap();
    }
}

/// Reopen media snapshots at every recorded I/O boundary of the save.
/// Only the last acknowledged version or the whole replacement is valid.
#[test]
fn interrupted_save_never_loses_both_names_or_returns_mixed_content() {
    use fscore::testkit::{CrashDev, Rng};
    use Op::*;
    for kind in ["ext4", "btrfs"] {
        let dev = Arc::new(CrashDev::new(image(kind).bytes.snapshot()));
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let old = vec![0x56; 3583];
        let new = vec![0xab; 4096];
        let dest = w.call(Create, ROOT, 0, b"live", Status::Ok).0;
        w.call(Write, dest, 0, &old, Status::Ok);
        w.call(Close, dest, 0, &[], Status::Ok);
        let draft = w.call(Create, ROOT, 0, b"draft", Status::Ok).0;
        w.call(Write, draft, 0, &new, Status::Ok);
        w.call(Flush, draft, 0, &[], Status::Ok);
        let start = dev.events();
        w.call(Replace, draft, ROOT, b"live", Status::Ok);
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
                assert_eq!(content(b"draft").unwrap(), new);
            } else {
                assert_ne!(cut, start);
                assert!(live == new, "{kind} partial replacement at {cut}");
                assert!(matches!(content(b"draft"), Err(FsError::NotFound)));
            }
            fs.unmount().unwrap();
        }
        println!("{kind}: {} save boundaries checked", end - start + 1);
        w.session.detach().unwrap();
    }
}

#[test]
fn move_and_cancel_or_commit_delete_by_exact_link() {
    use Op::*;
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let dir = w.call(Mkdir, ROOT, 0, b"dest", Status::Ok).0;
        let f = w.call(Create, ROOT, 0, b"old", Status::Ok).0;
        w.call(Write, f, 0, b"payload", Status::Ok);
        let second = w.call(Open, ROOT, 0, b"old", Status::Ok).0;
        w.call(Disposition, f, 1, &[], Status::Sharing);
        w.call(Move, f, dir, b"new", Status::Sharing);
        w.call(Close, second, 0, &[], Status::Ok);
        w.call(Move, f, ROOT, b"hello.txt", Status::Exists);
        w.call(Move, f, dir, b"new", Status::Ok);
        w.call(Move, f, 0, b"same-dir", Status::Ok);
        w.call(Disposition, dir, 1, &[], Status::NotEmpty);
        let reused = w.call(Create, ROOT, 0, b"old", Status::Ok).0;
        w.call(Write, reused, 0, b"keep", Status::Ok);
        w.call(Disposition, f, 1, &[], Status::Ok);
        w.call(Open, dir, 0, b"same-dir", Status::Pending);
        w.call(Move, f, ROOT, b"must-fail", Status::Pending);
        w.call(Disposition, f, 0, &[], Status::Ok);
        w.call(Close, f, 0, &[], Status::Ok);
        let fresh = w.call(Open, dir, 0, b"same-dir", Status::Ok).0;
        w.call(Disposition, fresh, 1, &[], Status::Ok);
        w.call(Close, fresh, 0, &[], Status::Ok);
        w.call(Open, dir, 0, b"same-dir", Status::Missing);
        w.call(Disposition, dir, 1, &[], Status::Ok);
        w.call(Create, dir, 0, b"late", Status::Pending);
        w.call(Close, dir, 0, &[], Status::Ok);
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        assert!(matches!(
            fs.lookup(fs.root(), b"dest"),
            Err(FsError::NotFound)
        ));
        let old = fs.lookup(fs.root(), b"old").unwrap();
        let mut data = [0; 4];
        assert_eq!(fs.read(old, 0, &mut data).unwrap(), 4);
        assert_eq!(&data, b"keep");
        fs.unmount().unwrap();
    }
}

#[test]
fn failed_delete_commit_poison_is_visible_at_detach() {
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.call(Op::Create, ROOT, 0, b"temporary", Status::Ok).0;
        w.call(Op::Flush, h, 0, &[], Status::Ok);
        w.call(Op::Disposition, h, 1, &[], Status::Ok);
        dev.fail_flush.store(true, SeqCst);
        w.call(Op::Close, h, 0, &[], Status::Io);
        dev.fail_flush.store(false, SeqCst);
        w.call(Op::Flush, ROOT, 0, &[], Status::Io);
        assert!(w.session.detach().is_err());
    }
}

#[test]
fn failed_barrier_blocks_further_writes_flushes_and_successful_detach() {
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.call(Op::Create, ROOT, 0, b"fault", Status::Ok).0;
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
    for kind in ["ext4", "btrfs"] {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.call(Op::Create, ROOT, 0, b"last-commit", Status::Ok).0;
        let content = vec![0x59; MAX_WRITE];
        w.call(Op::Write, h, 0, &content, Status::Ok);
        let mut times = [0; 24];
        let epoch = 1_740_000_000i64;
        times[16..].copy_from_slice(&((epoch + 11_644_473_600) * 10_000_000).to_le_bytes());
        w.call(Op::SetTimes, h, 0, &times, Status::Ok);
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
