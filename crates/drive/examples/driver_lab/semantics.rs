//! Additional checks run only after the writable fixture guard has passed.
use super::view::Mapping;
use nixmount_protocol::request::{Op, Request};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::fs::OpenOptionsExt,
    sync::mpsc,
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION},
    Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ},
};

const CHUNK: usize = nixmount_protocol::reply::MAX_WRITE * 3 + 1;

pub(super) fn run(fs: Box<dyn fscore::Filesystem>) -> io::Result<usize> {
    // Hold the first write-through flush until another file has closed.
    // Its cleanup has a shorter deadline than the barrier itself.
    let (waiting, started) = mpsc::channel();
    let (resume, release) = mpsc::channel();
    let (closed, observed) = mpsc::channel();
    let mut first = true;
    let mut closing = None;
    super::view::managed(
        fs,
        true,
        None,
        None,
        move |frame| {
            let req = Request::decode(frame).unwrap();
            if first && req.op == Op::Flush {
                first = false;
                closing = Some(req.handle);
                waiting.send(()).unwrap();
                release
                    .recv_timeout(Duration::from_secs(6))
                    .expect("cleanup stalled");
            } else if req.op == Op::Close && closing.is_some_and(|writer| writer != req.handle) {
                closing = None;
                closed.send(()).unwrap();
            }
        },
        |drive, control, _| {
            check(drive, started, resume, || {
                assert!(!control.seal(drive)?, "writer is still open");
                observed
                    .try_recv()
                    .expect("deferred close was not drained by dismount");
                println!("dismount drained deferred cleanup and preserved the active writer");
                Ok(())
            })
        },
    )
}

fn check(
    drive: &Mapping,
    started: mpsc::Receiver<()>,
    resume: mpsc::Sender<()>,
    probe: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let path = drive.path("sharing.bin");
    drive.verify()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let closing = File::open(drive.path("hello.txt"))?;
    thread::scope(|scope| -> io::Result<()> {
        let write = scope.spawn(|| file.write_all(b"guarded"));
        started
            .recv_timeout(Duration::from_secs(4))
            .map_err(io::Error::other)?;
        drop(closing);
        resume.send(()).map_err(io::Error::other)?;
        write.join().unwrap()
    })?;
    probe()?;
    assert_eq!(fs::read(drive.path("hello.txt"))?, super::view::HELLO);
    println!("slow write-through flush survived concurrent close");
    let oversized = file.write(&vec![0x5d; 16 * 1024 * 1024 + 1]).unwrap_err();
    assert_eq!(
        oversized.raw_os_error(),
        Some(ERROR_INVALID_PARAMETER as i32)
    );
    assert_eq!(file.metadata()?.len(), 7);
    let hidden = drive.path("hidden.bin");
    drive.verify()?;
    let denied = OpenOptions::new()
        .write(true)
        .create_new(true)
        .attributes(FILE_ATTRIBUTE_HIDDEN)
        .open(&hidden)
        .unwrap_err();
    assert_eq!(denied.raw_os_error(), Some(ERROR_NOT_SUPPORTED as i32));
    assert!(!hidden.try_exists()?);
    let reader = File::open(&path)?;
    assert_eq!(reader.metadata()?.len(), 7);
    drive.verify()?;
    let blocked = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap_err();
    assert_eq!(
        blocked.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION as i32),
        "{blocked}"
    );
    assert_eq!(
        fs::read(&path)?,
        b"guarded",
        "denied overwrite changed data"
    );
    file.write_all(b"!")?;
    assert_eq!(reader.metadata()?.len(), 8, "stale size on second open");
    assert!(reader.set_len(0).is_err());
    drop(file);
    assert_eq!(fs::read(&path)?, b"guarded!");
    drop(reader);

    // Each append spans multiple RPC frames. A competing append may appear
    // before or after this write, but never between its frames.
    let mut files = Vec::new();
    for _ in 0..4 {
        drive.verify()?;
        files.push(OpenOptions::new().append(true).open(&path)?);
    }
    thread::scope(|scope| -> io::Result<()> {
        let mut writers = Vec::new();
        for (id, mut writer) in files.into_iter().enumerate() {
            writers.push(scope.spawn(move || -> io::Result<()> {
                writer.write_all(&[id as u8; CHUNK])?;
                writer.sync_all()
            }));
        }
        for writer in writers {
            writer.join().unwrap()?;
        }
        Ok(())
    })?;
    let data = fs::read(&path)?;
    assert_eq!(data.len(), 8 + 4 * CHUNK);
    assert_eq!(&data[..8], b"guarded!");
    let mut seen = [false; 4];
    for chunk in data[8..].chunks(CHUNK) {
        let id = chunk[0] as usize;
        assert!(
            id < 4 && !seen[id] && chunk.iter().all(|&byte| byte == id as u8),
            "append overlapped"
        );
        seen[id] = true;
    }
    println!("sharing before overwrite, write-through and four simultaneous appends passed");
    // Exercise the high DWORD of the Windows byte offset on a small
    // fixture. The gap stays sparse, so never read the whole file into RAM.
    let path = drive.path("sparse.bin");
    drive.verify()?;
    let mut sparse = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    const AT: u64 = (1u64 << 32) + 37;
    sparse.write_all(b"start")?;
    sparse.seek(SeekFrom::Start(AT))?;
    sparse.write_all(b"end")?;
    sparse.sync_all()?;
    drop(sparse);
    let mut f = File::open(&path)?;
    assert_eq!(f.metadata()?.len(), AT + 3);
    f.seek(SeekFrom::Start(AT - 64))?;
    let mut buf = [0xff; 67];
    f.read_exact(&mut buf)?;
    assert_eq!(&buf[..64], &[0; 64]);
    assert_eq!(&buf[64..], b"end");
    println!("sparse write and read across the 4 GiB boundary passed");
    Ok(())
}

pub(super) fn verify(fs: &dyn fscore::Filesystem) -> io::Result<()> {
    let check = || -> fscore::Result<()> {
        let ino = fs.lookup(fs.root(), b"sparse.bin")?;
        assert_eq!(fs.stat(ino)?.size, (1 << 32) + 40);
        let mut buf = [0x55; 64];
        assert_eq!(fs.read(ino, (1 << 32) - 24, &mut buf)?, 64);
        assert_eq!(&buf[..61], &[0; 61]);
        assert_eq!(&buf[61..], b"end");
        let shared = fs.lookup(fs.root(), b"sharing.bin")?;
        assert_eq!(fs.stat(shared)?.size, 8 + 4 * CHUNK as u64);
        fs.unmount()
    };
    check().map_err(io::Error::other)
}
