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

fn mount(kind: &str, dev: Arc<Image>, write: bool) -> Box<dyn Filesystem> {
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
