//! One session driven through the broker, as the driver would.
use fscore::{BlockDev, Filesystem, FsError, MemDev, MountOpts, Result};
use nixmount_drive::Session;
use nixmount_protocol::{
    broker::{Broker, ANSWER, CONNECT, FETCH},
    reply::{FileInfo, Status, FRAME, NODE},
    request::*,
    VERSION,
};
use std::{
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
};

#[allow(dead_code)] // Shared by several test programs.
pub const KINDS: [&str; 2] = ["ext4", "btrfs"];
pub const ALL: u32 = READ_DATA | WRITE_DATA | DELETE;

pub struct Image {
    pub bytes: MemDev,
    pub fail_flush: AtomicBool,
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

pub fn image(kind: &str) -> Arc<Image> {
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

pub fn mount(kind: &str, dev: Arc<dyn BlockDev>, write: bool) -> Box<dyn Filesystem> {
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

pub fn utf16(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

pub fn wide(s: &str) -> Vec<u8> {
    utf16(&s.encode_utf16().collect::<Vec<_>>())
}

pub const OPEN_ALL: OpenArgs = OpenArgs {
    rights: ALL,
    attributes: 0,
    share: 7,
    disposition: OPEN,
    flags: 0,
};

pub struct Worker {
    q: Broker,
    pub session: Session,
}

#[allow(dead_code)] // Shared by several test programs.
impl Worker {
    pub fn new(fs: Box<dyn Filesystem>) -> Self {
        let mut q = Broker::new();
        let id = q.control(1, CONNECT, &VERSION.to_le_bytes(), 8).unwrap();
        assert_eq!(id, 1u64.to_le_bytes());
        Self {
            q,
            session: Session::new(fs, 1.try_into().unwrap(), true),
        }
    }

    pub fn raw(
        &mut self,
        op: Op,
        handle: u64,
        offset: u64,
        length: u32,
        data: &[u8],
    ) -> (Status, u64, Vec<u8>) {
        let sequence = self.q.next_sequence();
        let r = Request {
            op,
            handle,
            offset,
            data,
            length,
            session: 1,
            sequence,
        };
        let slot = sequence as usize % nixmount_protocol::broker::SLOTS;
        let expected = self.q.post_view(slot, &r, self.session.writable()).unwrap();
        let buf = self
            .q
            .control(1, FETCH, &1u64.to_le_bytes(), FRAME)
            .unwrap();
        assert_eq!(Request::decode(buf), Some(r));
        let mut out = [0xab; FRAME];
        let reply = self.session.serve(buf, &mut out).unwrap();
        self.q.control(1, ANSWER, reply, 0).unwrap();
        let got = expected
            .decode(self.q.take(1, sequence, FRAME).unwrap())
            .unwrap();
        (got.status, got.value, got.payload.to_vec())
    }

    pub fn call(&mut self, op: Op, handle: u64, offset: u64, data: &[u8], status: Status) -> u64 {
        let got = self.raw(op, handle, offset, data.len() as u32, data);
        assert_eq!(got.0, status, "{op:?}");
        got.1
    }

    /// Handle, outcome and metadata.
    pub fn try_open(
        &mut self,
        dir: u64,
        path: &[u8],
        args: OpenArgs,
    ) -> std::result::Result<(u64, u8, FileInfo), Status> {
        let (status, handle, payload) =
            self.raw(Op::Open, dir, args.pack(), path.len() as u32, path);
        match status {
            Status::Ok => Ok((
                handle,
                payload[0],
                FileInfo::decode(&payload[NODE + 8..]).unwrap(),
            )),
            status => Err(status),
        }
    }

    /// Handle and node of a second open.
    pub fn node(&mut self, dir: u64, path: &str) -> (u64, u64) {
        let data = wide(path);
        let (status, handle, payload) =
            self.raw(Op::Open, dir, OPEN_ALL.pack(), data.len() as u32, &data);
        assert_eq!(status, Status::Ok);
        let node = payload[NODE..NODE + 8].try_into().unwrap();
        (handle, u64::from_le_bytes(node))
    }

    pub fn open(&mut self, dir: u64, path: &str) -> u64 {
        self.try_open(dir, &wide(path), OPEN_ALL).unwrap().0
    }

    pub fn refused(&mut self, dir: u64, path: &str, status: Status) {
        let got = self.try_open(dir, &wide(path), OPEN_ALL);
        assert_eq!(got.unwrap_err(), status, "{path}");
    }

    pub fn create(&mut self, dir: u64, path: &str) -> u64 {
        let args = OpenArgs {
            disposition: CREATE,
            ..OPEN_ALL
        };
        self.try_open(dir, &wide(path), args).unwrap().0
    }

    pub fn mkdir(&mut self, dir: u64, path: &str) -> u64 {
        let args = OpenArgs {
            disposition: CREATE,
            flags: DIRECTORY_FILE,
            ..OPEN_ALL
        };
        self.try_open(dir, &wide(path), args).unwrap().0
    }

    pub fn close(&mut self, handle: u64) {
        self.call(Op::Cleanup, handle, 0, &[], Status::Ok);
        self.call(Op::Close, handle, 0, &[], Status::Ok);
    }

    pub fn info(&mut self, handle: u64) -> FileInfo {
        let (status, _, payload) = self.raw(Op::Info, handle, 0, 0, &[]);
        assert_eq!(status, Status::Ok);
        FileInfo::decode(&payload).unwrap()
    }

    pub fn read(&mut self, handle: u64, at: u64, len: u32) -> Vec<u8> {
        let (status, _, payload) = self.raw(Op::Read, handle, at, len, &[]);
        assert_eq!(status, Status::Ok);
        payload
    }

    /// Path of an open handle as Windows would show it.
    pub fn path(&mut self, handle: u64) -> String {
        let (status, _, payload) = self.raw(Op::Name, handle, 0, 0, &[]);
        assert_eq!(status, Status::Ok);
        units(&payload)
    }

    /// Every name one search returns, in buffers of `capacity` bytes.
    pub fn list(&mut self, dir: u64, pattern: &str, capacity: u32) -> (Vec<String>, Status) {
        let mut names = vec![];
        let mut restart = true;
        loop {
            let args = ListArgs {
                class: 37,
                restart,
                single: false,
                capacity,
            };
            let data = wide(pattern);
            let (status, _, page) = self.raw(Op::List, dir, args.pack(), data.len() as u32, &data);
            if status != Status::Ok {
                return (names, status);
            }
            restart = false;
            let mut at = 0;
            loop {
                let word = |i: usize| {
                    u32::from_le_bytes(page[at + i..at + i + 4].try_into().unwrap()) as usize
                };
                names.push(units(&page[at + 104..at + 104 + word(60)]));
                assert_eq!(at % 8, 0);
                match word(0) {
                    0 => break,
                    next => at += next,
                }
            }
        }
    }
}

fn units(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter();
    String::from_utf16(&units.map(|p| u16::from_le_bytes(*p)).collect::<Vec<_>>()).unwrap()
}
