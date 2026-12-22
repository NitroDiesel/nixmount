//! A repeatable, disk-backed mount in the offline test VM only. The lab
//! controller supplies no paths. Each run creates an exclusive new generation
//! seeded from a fixture or a cleanly dismounted, hash-checked predecessor.
use super::{decompress, mount, view, write, FIXTURES};
use fscore::{BlockDev, FileDev};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

struct Profile<'a> {
    kind: &'a str,
    letter: char,
    id: &'a str,
    generation: u32,
}

impl<'a> Profile<'a> {
    fn parse(args: &'a [String]) -> io::Result<Self> {
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected ext4|btrfs M..Z 32-hex-id generation",
            )
        };
        let [kind, letter, id, number] = args else {
            return Err(bad());
        };
        if !matches!(kind.as_str(), "ext4" | "btrfs")
            || letter.len() != 1
            || !matches!(letter.as_bytes()[0], b'M'..=b'Z')
            || id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad());
        }
        let generation: u32 = number.parse().map_err(|_| bad())?;
        if number != &generation.to_string() {
            return Err(bad());
        }
        Ok(Self {
            kind,
            letter: char::from(letter.as_bytes()[0]),
            id,
            generation,
        })
    }

    fn path(&self, n: u32, ext: &str) -> PathBuf {
        Path::new(r"C:\NixMount-Lab").join(format!(
            "mount-{}-{}-{}-{n}.{ext}",
            self.id, self.kind, self.letter
        ))
    }

    fn publish(&self, ext: &str, payload: &[u8]) -> io::Result<()> {
        let mut file = File::create_new(self.path(self.generation, ext))?;
        file.write_all(payload)?;
        file.sync_all()
    }

    fn load_previous(&self, bytes: &mut [u8]) -> io::Result<()> {
        let Some(n) = self.generation.checked_sub(1) else {
            return Ok(());
        };
        let load = |ext: &str, dest: &mut [u8]| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path(n, ext))?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file()
                    && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                    && meta.len() == dest.len() as u64,
                "invalid prior {ext}"
            );
            file.read_exact(dest)
        };
        let mut expected = [0; 32];
        load("clean", &mut expected)?;
        load("img", bytes)?;
        ensure!(
            <[u8; 32]>::from(Sha256::digest(bytes)) == expected,
            "previous generation changed"
        );
        Ok(())
    }
}

/// Query the console as SYSTEM. Never accept a caller-supplied logon ID or
/// infer authority from a process name or a reusable desktop session number.
fn console_logon() -> io::Result<u64> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Security::{GetTokenInformation, TokenStatistics, TOKEN_STATISTICS},
        System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
    };
    // SAFETY: WTS returns an owned handle on success. The query uses the exact
    // output type for TokenStatistics and finishes before the handle is closed.
    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        ensure!(session != 0 && session != u32::MAX, "no console session");
        let mut raw = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut stats = TOKEN_STATISTICS::default();
        let size = std::mem::size_of_val(&stats) as u32;
        let mut returned = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            (&raw mut stats).cast(),
            size,
            &mut returned,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        ensure!(
            returned == size && WTSGetActiveConsoleSessionId() == session,
            "console changed"
        );
        let id = stats.AuthenticationId;
        Ok(((id.HighPart as u64) << 32) | u64::from(id.LowPart))
    }
}

pub(super) fn run(args: &[String]) -> io::Result<()> {
    let (args, grant) = match args {
        [profile @ .., flag] if flag == "--console-write" => (profile, true),
        _ => (args, false),
    };
    let p = Profile::parse(args)?;
    write::marker()?;
    let writer = grant.then(console_logon).transpose()?;
    let dir = fs::symlink_metadata(r"C:\NixMount-Lab")?;
    ensure!(
        dir.is_dir() && dir.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "redirected lab directory"
    );
    let n = p.generation;
    let eject = p.path(n, "eject");
    for suffix in ["ready", "eject", "busy", "clean"] {
        ensure!(!p.path(n, suffix).try_exists()?, "generation already used");
    }
    let (_, compressed) = FIXTURES
        .into_iter()
        .find(|(kind, _)| *kind == p.kind)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut bytes = decompress(compressed)?;
    p.load_previous(&mut bytes)?;
    let dev = Arc::new(
        FileDev::new_lab_image(&p.path(n, "img"), bytes.len() as u64).map_err(io::Error::other)?,
    );
    dev.write_at(0, &bytes).map_err(io::Error::other)?;
    dev.flush().map_err(io::Error::other)?;
    drop(bytes);
    let fs = mount(p.kind, dev.clone(), true)?;
    let count = view::managed(
        fs,
        true,
        Some(p.letter),
        writer,
        |_| {},
        |drive, control, stopped| {
            write::guard(drive, "session start")?;
            ensure!(
                fs::read(drive.path("hello.txt"))? == view::HELLO,
                "fixture identity mismatch"
            );
            p.publish("ready", b"ready")?;
            let mut busy = false;
            loop {
                thread::sleep(Duration::from_millis(250));
                ensure!(
                    !stopped.load(std::sync::atomic::Ordering::Acquire),
                    "worker disconnected"
                );
                drive.verify()?;
                if !eject.try_exists()? {
                    continue;
                }
                if control.seal(drive)? {
                    return Ok(());
                }
                if !busy {
                    p.publish("busy", b"close open handles")?;
                    busy = true;
                }
            }
        },
    )?;
    // Keep exclusive ownership through final flush and digest. An interrupted
    // generation without this record can never be automatically resumed.
    dev.flush().map_err(io::Error::other)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 1024 * 1024];
    let mut pos = 0;
    while pos < dev.len() {
        let size = (dev.len() - pos).min(buf.len() as u64) as usize;
        dev.read_at(pos, &mut buf[..size])
            .map_err(io::Error::other)?;
        hash.update(&buf[..size]);
        pos += size as u64;
    }
    p.publish("clean", &hash.finalize())?;
    println!("clean dismount after {count} requests");
    Ok(())
}

#[test]
fn session_paths_cannot_escape_or_select_an_arbitrary_drive() {
    let valid = ["btrfs", "Z", "0123456789abcdef0123456789abcdef", "1"].map(String::from);
    let p = Profile::parse(&valid).unwrap();
    assert_eq!(
        p.path(1, "img"),
        Path::new(r"C:\NixMount-Lab\mount-0123456789abcdef0123456789abcdef-btrfs-Z-1.img")
    );
    for (index, value) in [
        (0, ".."),
        (1, "C"),
        (1, "Z:"),
        (1, ""),
        (2, "../disk"),
        (3, "-1"),
        (3, "01"),
        (3, "1.img"),
    ] {
        let mut args = valid.clone();
        args[index] = value.to_owned();
        assert!(Profile::parse(&args).is_err());
    }
}
