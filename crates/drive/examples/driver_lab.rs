//! No disk discovery, paths or mounts. The only sources are compiled-in fixtures.
use fscore::{BlockDev, Filesystem, FsError, MountOpts};
use nixmount_drive::Session;
use nixmount_protocol::{
    broker::{Broker, ANSWER, CANCEL, CONNECT, FETCH, LAB_POST, LAB_TAKE},
    reply::{Expected, Status, FILE, FRAME, HEADER},
    request::{Op, Request, ROOT},
    VERSION,
};
use std::{
    io::{self, Read},
    sync::Arc,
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

trait Link {
    fn call(&mut self, code: u32, input: &[u8]) -> io::Result<Vec<u8>>;
}

impl Link for Broker {
    fn call(&mut self, code: u32, input: &[u8]) -> io::Result<Vec<u8>> {
        self.control(1, code, input, FRAME)
            .map(Vec::from)
            .map_err(|e| io::Error::other(format!("{e:?}")))
    }
}

#[cfg(windows)]
struct LabDevice(std::fs::File);

#[cfg(windows)]
impl Link for LabDevice {
    fn call(&mut self, code: u32, input: &[u8]) -> io::Result<Vec<u8>> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        assert!(input.len() <= FRAME);
        let mut output = [0; FRAME];
        let mut returned = 0;
        // SAFETY: synchronous handle, input and output remain live and distinct.
        let ok = unsafe {
            DeviceIoControl(
                self.0.as_raw_handle(),
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                FRAME as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        output
            .get(..returned as usize)
            .map(Vec::from)
            .ok_or_else(|| io::Error::other("invalid byte count"))
    }
}

fn check(link: &mut dyn Link, fs: Box<dyn Filesystem>) -> io::Result<()> {
    assert!(fs.info().read_only);
    let id = link.call(CONNECT, &VERSION.to_le_bytes())?;
    let session = u64::from_le_bytes(id.as_slice().try_into().expect("session ID"));
    let mut service = Session::new(fs, session.try_into().unwrap(), false);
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
    assert!(link.call(LAB_POST, &frame[..len]).is_err());
    assert!(matches!(
        service.serve_read_only(&frame[..len], &mut response),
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
        let bytes = service.serve_read_only(&received, &mut response).unwrap();
        link.call(ANSWER, bytes)?;
        let got = link.call(LAB_TAKE, &frame[8..24])?;
        assert_eq!(got, bytes);
        Expected::for_request(&req).unwrap().decode(&got).unwrap();
        request.sequence += 1;
        Ok(got)
    };

    let mut cookie = 0;
    let mut found = false;
    for _ in 0..64 {
        let page = roundtrip(Op::List, ROOT, cookie, 1, &[])?;
        assert_eq!(status(&page), Status::Ok as u32);
        if page[HEADER..] == *b"\x01\x09hello.txt" {
            found = true;
        }
        cookie = value(&page);
        if cookie == 0 {
            break;
        }
    }
    assert!(found && cookie == 0);
    assert_eq!(
        status(&roundtrip(Op::Open, ROOT, 0, 7, b"missing")?),
        Status::Missing as u32
    );
    let opened = roundtrip(Op::Open, ROOT, 0, 9, b"hello.txt")?;
    assert_eq!(status(&opened), Status::Ok as u32);
    let h = value(&opened);
    let stat = roundtrip(Op::Stat, h, 0, 0, &[])?;
    assert_eq!(stat[HEADER..], [FILE]);
    assert_eq!(value(&stat), 17);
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

fn run(link: &mut dyn Link) -> io::Result<()> {
    for (name, compressed) in [
        (
            "ext4",
            include_bytes!("../../../tests/fixtures/ext4-default.img.gz").as_slice(),
        ),
        (
            "btrfs",
            include_bytes!("../../../tests/fixtures/btrfs-default.img.gz").as_slice(),
        ),
    ] {
        let mut bytes = vec![];
        flate2::read::GzDecoder::new(compressed).read_to_end(&mut bytes)?;
        let dev = Arc::new(Fixture(bytes));
        let opts = MountOpts {
            write: false,
            cache_bytes: 0,
        };
        let fs: Box<dyn Filesystem> = if name == "ext4" {
            Box::new(ext4::Ext4::open(dev, opts).unwrap())
        } else {
            Box::new(btrfs::Btrfs::open(vec![dev], opts).unwrap())
        };
        check(link, fs)?;
        println!("{name} fixture passed");
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() {
        println!("Testing the in-process broker with embedded images");
        return run(&mut Broker::new());
    }
    #[cfg(windows)]
    if args == ["--device"] {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(r"\\?\GLOBALROOT\Device\NixMountLab")?;
        return run(&mut LabDevice(file));
    }
    Err(io::Error::other(
        "expected no arguments or --device on a Windows test VM",
    ))
}

#[test]
fn embedded_read_only_roundtrip() {
    run(&mut Broker::new()).unwrap();
}
