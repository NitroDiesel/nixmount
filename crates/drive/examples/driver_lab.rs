//! No disk discovery or caller-supplied paths. Only compiled-in fixtures are served.
//!
//! No arguments: the owner, cleanup and race checks against an in-process
//! model of the driver, then the fixtures through the in-process broker.
//! `--device`: the fixtures through an already running lab driver.
//! `--device-checks`: kernel dispatch, independent owners, stale sessions,
//! cleanup with pending work and bounded connect/close races on the lab driver,
//! then the fixtures. Session numbers are counted, so no other client may use
//! the lab device meanwhile.
//! `--view-checks`: each fixture bound to the lab view with LAB_BIND and read
//! through a temporary drive letter, removed afterwards.
//! `--write-checks`, `--copy-checks`, `--semantics-checks`, `--pressure-checks`:
//! disposable in-memory fixtures bound with LAB_BIND_WRITE, written through
//! a temporary drive letter and verified after detach. `--disk-checks` uses
//! fresh delete-on-close fixture files on the guest's virtual disk instead.
//! `--namespace-checks` renames, moves and deletes inside a new uniquely named
//! tree on such a file. See driver_lab/namespace.rs.
//! `--shell-checks` copies in and out, renames, moves and deletes with the
//! Windows Shell's SHFileOperationW and no UI, between a new local temp
//! directory and a new uniquely named tree on such a file. See
//! driver_lab/shell.rs.
//! `--windows-checks` covers what applications rely on beyond plain files:
//! names, byte-range locks, mappings, running programs, atomic saves and
//! simultaneous transfers. See driver_lab/apps.rs.
//! `--loss-checks` kills the service, then detaches the disk below the image,
//! in the middle of saves and copies. See driver_lab/loss.rs.
//! All writable checks require the guest marker. See driver_lab/write.rs.
use fscore::{BlockDev, Filesystem, FsError, MountOpts};
use nixmount_drive::Session;
use nixmount_protocol::{
    broker::{self, Broker, ANSWER, CANCEL, CONNECT, FETCH, LAB_POST, LAB_TAKE},
    reply::{Expected, FileInfo, Status, FRAME, HEADER, OPEN_REPLY},
    request::{ListArgs, Op, OpenArgs, Request, OPEN, READ_DATA, ROOT},
    VERSION,
};
use std::{
    io::{self, Read},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier, Mutex,
    },
    thread,
};

struct Fixture(Vec<u8>);

impl BlockDev for Fixture {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> fscore::Result<()> {
        let start = usize::try_from(off).map_err(|_| FsError::Invalid("offset"))?;
        buf.copy_from_slice(
            self.0
                .get(start..start.saturating_add(buf.len()))
                .ok_or(FsError::Invalid("read past fixture"))?,
        );
        Ok(())
    }

    fn write_at(&self, _: u64, _: &[u8]) -> fscore::Result<()> {
        panic!("a read-only fixture received a block write")
    }

    fn flush(&self) -> fscore::Result<()> {
        Ok(())
    }
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn writable(&self) -> bool {
        false
    }
}

/// Broker refusals as both transports report them. The driver maps Stale and
/// Invalid to one status, so they are indistinguishable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Denied,
    Busy,
    Invalid,
    Short,
    Unsupported,
    #[cfg_attr(not(windows), allow(dead_code))]
    Os(i32),
}

impl From<broker::Error> for Refusal {
    fn from(e: broker::Error) -> Self {
        match e {
            broker::Error::Denied => Self::Denied,
            broker::Error::Busy => Self::Busy,
            broker::Error::Invalid | broker::Error::Stale => Self::Invalid,
            broker::Error::Short => Self::Short,
            broker::Error::Unsupported => Self::Unsupported,
        }
    }
}

impl From<Refusal> for io::Error {
    fn from(r: Refusal) -> Self {
        io::Error::other(format!("{r:?}"))
    }
}

/// One control file. Dropping it closes the file, which releases its session.
trait Link {
    fn call_with(&mut self, code: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, Refusal>;
    fn call(&mut self, code: u32, input: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.call_with(code, input, FRAME)
    }
}

impl Link for Broker {
    fn call_with(&mut self, code: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, Refusal> {
        self.control(1, code, input, capacity)
            .map(Vec::from)
            .map_err(Refusal::from)
    }
}

/// Opens independent control files, each its own owner.
trait Lab: Sync {
    fn open(&self) -> io::Result<Box<dyn Link + Send>>;
}

/// In-process model of the driver: one broker, a distinct owner per file and
/// cleanup when a file closes, as IRP_MJ_CLEANUP does.
struct Shared {
    broker: Arc<Mutex<Broker>>,
    next: AtomicUsize,
}

impl Shared {
    fn new() -> Self {
        Self {
            broker: Arc::new(Mutex::new(Broker::new())),
            next: AtomicUsize::new(1),
        }
    }
}

struct SharedFile {
    broker: Arc<Mutex<Broker>>,
    owner: usize,
}

impl Lab for Shared {
    fn open(&self) -> io::Result<Box<dyn Link + Send>> {
        Ok(Box::new(SharedFile {
            broker: self.broker.clone(),
            owner: self.next.fetch_add(1, Ordering::Relaxed),
        }))
    }
}

impl Link for SharedFile {
    fn call_with(&mut self, code: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, Refusal> {
        self.broker
            .lock()
            .unwrap()
            .control(self.owner, code, input, capacity)
            .map(Vec::from)
            .map_err(Refusal::from)
    }
}

impl Drop for SharedFile {
    fn drop(&mut self) {
        if let Ok(mut broker) = self.broker.lock() {
            broker.cleanup(self.owner);
        }
    }
}

#[cfg(windows)]
#[path = "driver_lab/view.rs"]
mod view;

#[cfg(windows)]
#[path = "driver_lab/semantics.rs"]
mod semantics;
// macro_use: namespace.rs, declared after it, shares its ensure! macro.
#[cfg(windows)]
#[macro_use]
#[path = "driver_lab/write.rs"]
mod write;
#[cfg(windows)]
#[path = "driver_lab/apps.rs"]
mod apps;
#[cfg(windows)]
#[path = "driver_lab/gate.rs"]
mod gate;
#[cfg(windows)]
#[path = "driver_lab/loss.rs"]
mod loss;
#[cfg(windows)]
#[path = "driver_lab/namespace.rs"]
mod namespace;
#[cfg(windows)]
#[path = "driver_lab/session.rs"]
mod session;
#[cfg(windows)]
#[path = "driver_lab/shell.rs"]
mod shell;

#[cfg(windows)]
struct LabDevice(std::fs::File);

#[cfg(windows)]
impl LabDevice {
    fn open() -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
        // Vendor functions require both read and write access on the handle.
        // Without the flag Windows would run its requests one at a time.
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(r"\\?\GLOBALROOT\Device\NixMountLab")
            .map(Self)
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => {
                    io::Error::new(e.kind(), "the NixMountLab driver is not running")
                }
                _ => e,
            })
    }
}

#[cfg(windows)]
impl Link for LabDevice {
    fn call_with(&mut self, code: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, Refusal> {
        let mut output = vec![0; capacity];
        let returned = self.exchange(code, input, &mut output)?.len();
        output.truncate(returned);
        Ok(output)
    }
}

#[cfg(windows)]
impl LabDevice {
    /// Several threads may wait for requests on one control file.
    fn exchange<'a>(
        &self,
        code: u32,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Refusal> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use std::{os::windows::io::AsRawHandle, ptr};
        use windows_sys::Win32::{
            Foundation::{
                ERROR_ACCESS_DENIED, ERROR_BUSY, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
                ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
            },
            System::{
                Threading::CreateEventW,
                IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED},
            },
        };
        thread_local! {
            // SAFETY: no arguments, the new handle is owned by this thread.
            static EVENT: OwnedHandle = unsafe {
                let event = CreateEventW(ptr::null(), 1, 0, ptr::null());
                assert!(!event.is_null(), "no event: {}", io::Error::last_os_error());
                OwnedHandle::from_raw_handle(event)
            };
        }
        let capacity = output.len();
        let mut returned = 0;
        // SAFETY: input, output and the OVERLAPPED remain live and distinct
        // until the wait below has seen the request complete. Empty buffers
        // are passed as null with a zero length.
        let ok = unsafe {
            let mut pending = OVERLAPPED {
                hEvent: EVENT.with(|e| e.as_raw_handle()),
                ..Default::default()
            };
            let started = DeviceIoControl(
                self.0.as_raw_handle(),
                code,
                if input.is_empty() {
                    ptr::null()
                } else {
                    input.as_ptr().cast()
                },
                u32::try_from(input.len()).expect("input length"),
                if capacity == 0 {
                    ptr::null_mut()
                } else {
                    output.as_mut_ptr().cast()
                },
                u32::try_from(capacity).expect("output capacity"),
                &mut returned,
                &mut pending,
            );
            if started != 0
                || io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING as i32)
            {
                GetOverlappedResult(self.0.as_raw_handle(), &pending, &mut returned, 1)
            } else {
                0
            }
        };
        if ok == 0 {
            let error = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            // The driver's NTSTATUS values as Win32 translates them.
            return Err(match u32::try_from(error) {
                Ok(ERROR_ACCESS_DENIED) => Refusal::Denied,
                Ok(ERROR_BUSY) => Refusal::Busy,
                Ok(ERROR_INVALID_PARAMETER) => Refusal::Invalid,
                Ok(ERROR_INSUFFICIENT_BUFFER) => Refusal::Short,
                Ok(ERROR_INVALID_FUNCTION) => Refusal::Unsupported,
                _ => Refusal::Os(error),
            });
        }
        output.get(..returned as usize).ok_or(Refusal::Os(-1))
    }
}

/// Every open is a new file object on the lab device.
#[cfg(windows)]
struct Device;

#[cfg(windows)]
impl Lab for Device {
    fn open(&self) -> io::Result<Box<dyn Link + Send>> {
        Ok(Box::new(LabDevice::open()?))
    }
}

fn check(link: &mut dyn Link, fs: Box<dyn Filesystem>) -> io::Result<()> {
    assert!(fs.info().read_only);
    let id = link.call(CONNECT, &VERSION.to_le_bytes())?;
    let session = u64::from_le_bytes(id.as_slice().try_into().expect("session ID"));
    let service = Session::new(fs, session.try_into().unwrap(), false);
    let mut request = Request {
        op: Op::Write,
        session,
        sequence: 1,
        handle: ROOT,
        offset: 0,
        length: 1,
        data: b"x",
    };
    let mut frame = [0; FRAME];
    let mut response = [0; FRAME];
    let len = request.encode(&mut frame).unwrap();
    // Neither side may accept this operation or advance its sequence number.
    assert_eq!(
        link.call(LAB_POST, &frame[..len]),
        Err(Refusal::Unsupported)
    );
    assert!(matches!(
        service.serve(&frame[..len], &mut response),
        Err(FsError::ReadOnly)
    ));

    let mut roundtrip = |op, handle, offset, length, data: &[u8]| -> io::Result<Vec<u8>> {
        let req = Request {
            op,
            handle,
            offset,
            length,
            data,
            session,
            sequence: request.sequence,
        };
        let len = req.encode(&mut frame).unwrap();
        link.call(LAB_POST, &frame[..len])?;
        let received = link.call(FETCH, &id)?;
        assert_eq!(received, frame[..len]);
        let bytes = service.serve(&received, &mut response).unwrap();
        link.call(ANSWER, bytes)?;
        let got = link.call(LAB_TAKE, &frame[8..24])?;
        assert_eq!(got, bytes);
        Expected::for_request(&req).unwrap().decode(&got).unwrap();
        request.sequence += 1;
        Ok(got)
    };

    let wide = |name: &str| -> Vec<u8> { name.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let list = ListArgs {
        class: 12, // FileNamesInformation
        restart: false,
        single: false,
        capacity: 1024,
    };
    let page = roundtrip(Op::List, ROOT, list.pack(), 0, &[])?;
    assert_eq!(status(&page), Status::Ok as u32);
    let hello = wide("hello.txt");
    assert!(page.windows(hello.len()).any(|w| w == hello));
    let end = roundtrip(Op::List, ROOT, list.pack(), 0, &[])?;
    assert_eq!(status(&end), Status::End as u32);
    let args = OpenArgs {
        rights: READ_DATA,
        attributes: 0,
        share: 7,
        disposition: OPEN,
        flags: 0,
    }
    .pack();
    assert_eq!(
        status(&roundtrip(Op::Open, ROOT, args, 14, &wide("missing"))?),
        Status::Missing as u32
    );
    let opened = roundtrip(Op::Open, ROOT, args, 18, &hello)?;
    assert_eq!(status(&opened), Status::Ok as u32);
    let h = value(&opened);
    let stat = roundtrip(Op::Info, h, 0, 0, &[])?;
    let info = FileInfo::decode(&stat[HEADER..]).unwrap();
    assert_eq!(info.size, 17);
    assert_eq!(
        opened[HEADER + OPEN_REPLY - FileInfo::SIZE..],
        stat[HEADER..]
    );
    assert_eq!(
        &roundtrip(Op::Read, h, 6, 256, &[])?[HEADER..],
        b"from linux\n"
    );
    let eof = roundtrip(Op::Read, h, 17, 1, &[])?;
    assert_eq!(status(&eof), Status::Ok as u32);
    assert_eq!(eof.len(), HEADER);
    assert_eq!(
        status(&roundtrip(Op::Close, h, 0, 0, &[])?),
        Status::Ok as u32
    );
    assert_eq!(
        status(&roundtrip(Op::Read, h, 0, 1, &[])?),
        Status::Invalid as u32
    );
    link.call(CANCEL, &id)?;
    service.detach().unwrap();
    Ok(())
}

fn value(reply: &[u8]) -> u64 {
    u64::from_le_bytes(reply[24..32].try_into().unwrap())
}
fn status(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[4..8].try_into().unwrap())
}

const FIXTURES: [(&str, &[u8]); 2] = [
    (
        "ext4",
        include_bytes!("../../../tests/fixtures/ext4-default.img.gz"),
    ),
    (
        "btrfs",
        include_bytes!("../../../tests/fixtures/btrfs-default.img.gz"),
    ),
];

fn decompress(compressed: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = vec![];
    flate2::read::GzDecoder::new(compressed).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Opens a fixture's engine on `dev`. `write` only asks: the engine decides.
fn mount(name: &str, dev: Arc<dyn BlockDev>, write: bool) -> io::Result<Box<dyn Filesystem>> {
    let opts = MountOpts {
        write,
        cache_bytes: 0,
    };
    let fs: fscore::Result<Box<dyn Filesystem>> = if name == "ext4" {
        ext4::Ext4::open(dev, opts).map(|fs| Box::new(fs) as _)
    } else {
        btrfs::Btrfs::open(vec![dev], opts).map(|fs| Box::new(fs) as _)
    };
    fs.map_err(|e| io::Error::other(format!("open {name} (write={write}): {e}")))
}

fn fixture(name: &str, compressed: &[u8]) -> io::Result<Box<dyn Filesystem>> {
    mount(name, Arc::new(Fixture(decompress(compressed)?)), false)
}

fn run(link: &mut dyn Link) -> io::Result<()> {
    for (name, compressed) in FIXTURES {
        check(link, fixture(name, compressed)?)?;
        println!("{name} fixture passed");
    }
    Ok(())
}

fn connect(link: &mut dyn Link) -> Result<u64, Refusal> {
    let id = link.call(CONNECT, &VERSION.to_le_bytes())?;
    Ok(u64::from_le_bytes(
        id.try_into().expect("8-byte session ID"),
    ))
}

/// A three-byte read of handle 2. Only the broker sees it, never a filesystem.
fn read_frame(session: u64, sequence: u64) -> Vec<u8> {
    let mut frame = [0; FRAME];
    let req = Request {
        op: Op::Read,
        session,
        sequence,
        handle: 2,
        offset: 0,
        length: 3,
        data: &[],
    };
    let len = req.encode(&mut frame).unwrap();
    frame[..len].to_vec()
}

fn read_reply(frame: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER];
    Expected::for_request(&Request::decode(frame).unwrap())
        .unwrap()
        .header(&mut bytes, Status::Ok, 0)
        .unwrap();
    bytes.extend_from_slice(data);
    bytes
}

/// LAB_TAKE input: session, then sequence.
fn ticket(session: u64, sequence: u64) -> Vec<u8> {
    [session.to_le_bytes(), sequence.to_le_bytes()].concat()
}

/// Leaves the session's first request in one phase: 0 idle, 1 queued,
/// 2 delivered, 3 answered, 4 collected and the session cancelled.
fn advance(link: &mut dyn Link, session: u64, phase: usize) -> Result<(), Refusal> {
    let id = session.to_le_bytes();
    let frame = read_frame(session, 1);
    let reply = read_reply(&frame, b"abc");
    if phase >= 1 {
        link.call(LAB_POST, &frame)?;
    }
    if phase >= 2 {
        assert_eq!(link.call(FETCH, &id)?, frame);
    }
    if phase >= 3 {
        link.call(ANSWER, &reply)?;
    }
    if phase >= 4 {
        assert_eq!(link.call(LAB_TAKE, &ticket(session, 1))?, reply);
        link.call(CANCEL, &id)?;
    }
    Ok(())
}

fn exchange(link: &mut dyn Link, session: u64, sequence: u64) -> Result<(), Refusal> {
    let frame = read_frame(session, sequence);
    let reply = read_reply(&frame, b"new");
    link.call(LAB_POST, &frame)?;
    assert_eq!(link.call(FETCH, &session.to_le_bytes())?, frame);
    link.call(ANSWER, &reply)?;
    assert_eq!(link.call(LAB_TAKE, &ticket(session, sequence))?, reply);
    Ok(())
}

/// Driver dispatch outside the broker: capabilities and buffer filters.
#[cfg(windows)]
fn kernel_checks(lab: &dyn Lab) -> io::Result<()> {
    use nixmount_protocol::{
        capabilities, CONTROL_ONLY, DEVICE_TYPE, GET_CAPABILITIES, HELLO_SIZE,
    };
    use Refusal::*;
    // The last vendor function, read and write access. Never assigned.
    let unknown = (DEVICE_TYPE << 16) | (3 << 14) | (0xfff << 2);
    let version = VERSION.to_le_bytes();
    let mut k = lab.open()?;
    let hello = k.call_with(GET_CAPABILITIES, &[], HELLO_SIZE)?;
    assert_eq!(hello, CONTROL_ONLY);
    let caps = capabilities(&hello).expect("compatible capabilities");
    assert!(!caps.mount && !caps.write && caps.max_transfer == 0);
    assert_eq!(k.call_with(GET_CAPABILITIES, &[], FRAME)?, CONTROL_ONLY);
    assert_eq!(
        k.call_with(GET_CAPABILITIES, &[], HELLO_SIZE - 1),
        Err(Short)
    );
    assert_eq!(
        k.call_with(GET_CAPABILITIES, &[0], HELLO_SIZE),
        Err(Invalid)
    );
    assert_eq!(k.call(unknown, &version), Err(Unsupported));
    // None of these may connect the file.
    assert_eq!(k.call(CONNECT, &[]), Err(Invalid));
    assert_eq!(k.call_with(CONNECT, &version, FRAME + 1), Err(Invalid));
    assert_eq!(k.call_with(CONNECT, &version, 7), Err(Short));
    assert_eq!(k.call(CONNECT, &[0, 0]), Err(Invalid));
    let mut owner = lab.open()?;
    let session = connect(&mut *owner)?;
    // Capabilities stay readable from a file that does not own the session.
    assert_eq!(
        k.call_with(GET_CAPABILITIES, &[], HELLO_SIZE)?,
        CONTROL_ONLY
    );
    assert_eq!(k.call(CANCEL, &session.to_le_bytes()), Err(Denied));
    owner.call(CANCEL, &session.to_le_bytes())?;
    Ok(())
}

/// Two independent files: only the owner may touch its session, and a
/// cancelled session stays dead after ownership moves.
fn owner_checks(lab: &dyn Lab) -> io::Result<()> {
    use Refusal::*;
    let (mut a, mut b) = (lab.open()?, lab.open()?);
    let s = connect(&mut *a)?;
    let id = s.to_le_bytes();
    assert_eq!(connect(&mut *b), Err(Busy));
    let frame = read_frame(s, 1);
    let reply = read_reply(&frame, b"abc");
    let take = ticket(s, 1);
    let denied = |other: &mut dyn Link| {
        for (code, input) in [
            (FETCH, &id[..]),
            (ANSWER, &reply),
            (CANCEL, &id),
            (LAB_POST, &frame),
            (LAB_TAKE, &take),
        ] {
            assert_eq!(other.call(code, input), Err(Denied), "{code:#x}");
        }
    };
    denied(&mut *b);
    a.call(LAB_POST, &frame)?;
    denied(&mut *b);
    assert_eq!(a.call(LAB_POST, &frame), Err(Busy));
    assert_eq!(a.call(LAB_TAKE, &take), Err(Busy));
    assert_eq!(a.call_with(FETCH, &id, frame.len() - 1), Err(Short));
    assert_eq!(a.call(FETCH, &id)?, frame);
    denied(&mut *b);
    assert_eq!(a.call(FETCH, &id), Err(Busy));
    // Malformed or mismatched replies leave the delivered request pending.
    assert_eq!(a.call(ANSWER, &reply[..HEADER - 1]), Err(Invalid));
    assert_eq!(a.call(ANSWER, &read_reply(&frame, b"abcd")), Err(Invalid));
    assert_eq!(
        a.call(ANSWER, &read_reply(&read_frame(s, 2), b"abc")),
        Err(Invalid)
    );
    a.call(ANSWER, &reply)?;
    denied(&mut *b);
    assert_eq!(a.call_with(LAB_TAKE, &take, reply.len() - 1), Err(Short));
    assert_eq!(a.call(LAB_TAKE, &ticket(s, 2)), Err(Invalid));
    assert_eq!(a.call(LAB_TAKE, &take)?, reply);
    assert_eq!(a.call(LAB_TAKE, &take), Err(Invalid));
    // Sequences neither replay nor skip.
    assert_eq!(a.call(LAB_POST, &frame), Err(Invalid));
    assert_eq!(a.call(LAB_POST, &read_frame(s, 3)), Err(Invalid));
    a.call(LAB_POST, &read_frame(s, 2))?;
    assert_eq!(a.call(CANCEL, &(s + 1).to_le_bytes()), Err(Invalid));
    a.call(CANCEL, &id)?;
    assert_eq!(a.call(FETCH, &id), Err(Denied));
    let s2 = connect(&mut *b)?;
    assert!(s2 > s);
    assert_eq!(connect(&mut *a), Err(Busy));
    stale(&mut *b, s);
    exchange(&mut *b, s2, 1)?;
    b.call(CANCEL, &s2.to_le_bytes())?;
    Ok(())
}

/// The current owner can reach nothing of an older session.
fn stale(link: &mut dyn Link, old: u64) {
    use Refusal::*;
    let id = old.to_le_bytes();
    assert_eq!(link.call(FETCH, &id), Err(Invalid));
    assert_eq!(link.call(CANCEL, &id), Err(Invalid));
    assert_eq!(link.call(LAB_POST, &read_frame(old, 1)), Err(Invalid));
    for sequence in 1..=2 {
        assert_eq!(link.call(LAB_TAKE, &ticket(old, sequence)), Err(Invalid));
    }
}

/// Closes the owning file with work in each phase, then reconnects on another.
fn cleanup_checks(lab: &dyn Lab) -> io::Result<()> {
    for phase in 0..=3 {
        let mut a = lab.open()?;
        let old = connect(&mut *a)?;
        advance(&mut *a, old, phase)?;
        drop(a);
        let mut b = lab.open()?;
        let new = connect(&mut *b)?;
        assert!(new > old, "phase {phase}");
        stale(&mut *b, old);
        // Nothing of the old request is still queued.
        assert_eq!(b.call(FETCH, &new.to_le_bytes()), Err(Refusal::Busy));
        exchange(&mut *b, new, 1)?;
        exchange(&mut *b, new, 2)?;
        // Closed without CANCEL. The next connect proves the release.
    }
    Ok(())
}

const RACE_THREADS: usize = 4;
const RACE_ROUNDS: usize = 32;

/// Bounded open/connect/close loops on independent files. The schedule varies,
/// the checked invariants do not: one owner at a time, its exchange never
/// disturbed, every session issued once and counted, no ownership leaked.
fn race_checks(lab: &dyn Lab) -> io::Result<usize> {
    let base = connect(&mut *lab.open()?)?;
    // Released before anything can fail, so no worker waits forever.
    let start = &Barrier::new(RACE_THREADS);
    let mut won = thread::scope(|scope| {
        let workers: Vec<_> = (0..RACE_THREADS)
            .map(|t| {
                scope.spawn(move || -> io::Result<Vec<u64>> {
                    start.wait();
                    let mut won = vec![];
                    for round in 0..RACE_ROUNDS {
                        let mut link = lab.open()?;
                        match connect(&mut *link) {
                            Ok(session) => {
                                assert_eq!(connect(&mut *lab.open()?), Err(Refusal::Busy));
                                advance(&mut *link, session, (t + round) % 5)?;
                                won.push(session);
                            }
                            Err(Refusal::Busy) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Ok(won)
                })
            })
            .collect();
        workers.into_iter().try_fold(vec![], |mut all, w| {
            all.extend(w.join().expect("race worker panicked")?);
            io::Result::Ok(all)
        })
    })?;
    won.sort_unstable();
    let count = won.len();
    won.dedup();
    assert_eq!(won.len(), count, "a session number was issued twice");
    // The first connect of all finds no owner.
    assert!(count >= 1 && won[0] > base);
    let mut last = lab.open()?;
    let session = connect(&mut *last)?;
    assert_eq!(
        session,
        base + count as u64 + 1,
        "connects went uncounted, or another client used the lab device"
    );
    exchange(&mut *last, session, 1)?;
    last.call(CANCEL, &session.to_le_bytes())?;
    Ok(count)
}

fn protocol_checks(lab: &dyn Lab) -> io::Result<()> {
    owner_checks(lab)?;
    println!("independent owners and stale sessions passed");
    cleanup_checks(lab)?;
    println!("cleanup with pending work passed");
    let won = race_checks(lab)?;
    println!(
        "connect/close races passed, {won} of {} attempts owned a session",
        RACE_THREADS * RACE_ROUNDS
    );
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() {
        println!("Testing the in-process broker with embedded images");
        protocol_checks(&Shared::new())?;
        return run(&mut Broker::new());
    }
    #[cfg(windows)]
    if args == ["--device"] {
        return run(&mut LabDevice::open()?);
    }
    #[cfg(windows)]
    if args == ["--device-checks"] {
        kernel_checks(&Device)?;
        println!("kernel dispatch passed");
        protocol_checks(&Device)?;
        return run(&mut LabDevice::open()?);
    }
    #[cfg(windows)]
    if args == ["--view-checks"] {
        return view::run();
    }
    #[cfg(windows)]
    if args == ["--write-checks"] {
        return write::run(write::Mode::Write);
    }
    #[cfg(windows)]
    if args == ["--semantics-checks"] {
        return write::run(write::Mode::Semantics);
    }
    #[cfg(windows)]
    if args == ["--pressure-checks"] {
        return write::run(write::Mode::Pressure);
    }
    #[cfg(windows)]
    if args == ["--disk-checks"] {
        return write::run(write::Mode::Disk);
    }
    #[cfg(windows)]
    if args == ["--copy-checks"] {
        return write::run(write::Mode::Copy);
    }
    #[cfg(windows)]
    if args == ["--namespace-checks"] {
        return write::run(write::Mode::Namespace);
    }
    #[cfg(windows)]
    if args == ["--windows-checks"] {
        return write::run(write::Mode::Windows);
    }
    #[cfg(windows)]
    if args == ["--loss-checks"] {
        return loss::run();
    }
    #[cfg(windows)]
    if args == ["--shell-checks"] {
        return write::run(write::Mode::Shell);
    }
    #[cfg(windows)]
    if args.first().is_some_and(|arg| arg == "--lab-session") {
        return session::run(&args[1..]);
    }
    Err(io::Error::other(
        "expected no arguments, --device, --device-checks, --view-checks, --write-checks, --pressure-checks, --semantics-checks, \
         --copy-checks, --disk-checks, --namespace-checks, --shell-checks, --windows-checks, --loss-checks or --lab-session on a Windows test VM",
    ))
}

#[test]
fn embedded_read_only_roundtrip() {
    run(&mut Broker::new()).unwrap();
}

#[test]
fn device_checks_hold_for_the_in_process_model() {
    protocol_checks(&Shared::new()).unwrap();
}
