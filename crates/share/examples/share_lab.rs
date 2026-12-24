//! For the lab VM only: serves an image without the rest of the program, and asks Windows the
//! questions that the design rests on.
use fscore::{Filesystem, MountOpts};
use nixmount_drive::Session;
use nixmount_share::{map, Peers, Port, Server, Volume};
use std::num::NonZeroU64;
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::RemoteDesktop::*;
use windows_sys::Win32::System::Threading::*;

static ON: i32 = 1;
/// How many ports the lab keeps.
const PORTS: u16 = 8;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn last() -> std::io::Error {
    std::io::Error::last_os_error()
}

unsafe fn info<T>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Res<T> {
    let mut v: T = std::mem::zeroed();
    let mut n = 0;
    if GetTokenInformation(token, class, (&raw mut v).cast(), size_of::<T>() as u32, &mut n) == 0 {
        return Err(last().into());
    }
    Ok(v)
}

unsafe fn who(token: HANDLE) -> Res<(Vec<u8>, u64)> {
    let (mut buf, mut n) = ([0u64; 16], 0);
    if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), 128, &mut n) == 0 {
        return Err(last().into());
    }
    let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
    let sid = std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec();
    let id = info::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    Ok((sid, (id.HighPart as u32 as u64) << 32 | u64::from(id.LowPart)))
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |n: &str| args.iter().any(|a| a == n);
    let value = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let port = || -> Res<u16> { Ok(value("--port").ok_or("--port")?.parse()?) };
    let letter = value("--letter").and_then(|l| l.chars().next()).unwrap_or('Z');
    match args.first().map(String::as_str) {
        Some("map") => Ok(map::add(letter, &value("--share").unwrap_or("linux".into()), port()?)?),
        Some("unmap") => Ok(map::remove(letter, has("--force"))?),
        Some("reserve") => {
            println!("reserve -> {:?}", nixmount_share::reserve(PORTS));
            Ok(())
        }
        Some("release") => {
            println!("release -> {:?}", nixmount_share::release(port()?, PORTS));
            Ok(())
        }
        // What another program would try, to stand in for the server.
        Some("steal") => {
            let (at, count) = (port()?, value("--count").map_or(Ok(PORTS), |n| n.parse())?);
            println!("kept for us -> {:?}", nixmount_share::reserved(at, count));
            let r = nixmount_share::listen(Port::Reserved { first: at, count, prefer: 0 });
            println!("listening with the reservation -> {:?}", r.map(drop));
            for port in at..at + count {
                for a in ["127.0.0.1", "0.0.0.0", "::", "::1"] {
                    println!("port {port}: listen on {a} -> {:?}", std::net::TcpListener::bind((a, port)).map(drop));
                }
                for (name, option) in [("SO_REUSEADDR", SO_REUSEADDR), ("SO_EXCLUSIVEADDRUSE", SO_EXCLUSIVEADDRUSE)] {
                    for a in [std::net::Ipv4Addr::LOCALHOST, std::net::Ipv4Addr::UNSPECIFIED] {
                        println!("port {port}: listen on {a} with {name} -> {:?}", listen_with(a, port, option));
                    }
                }
            }
            Ok(())
        }
        // What Windows says about a port that others hold in different ways.
        Some("doors") => {
            let port = port()?;
            let us = [127, 0, 0, 1].into();
            for (whose, address) in [("nobody", None), ("everything", Some([0, 0, 0, 0])), ("127.0.0.2", Some([127, 0, 0, 2]))] {
                let _held = address.map(|a| hold(a.into(), port, Some(SO_EXCLUSIVEADDRUSE)).map(Held));
                println!("{whose} held -> {:?}", _held.as_ref().map(|h| h.as_ref().map(drop)));
                for a in [[127, 0, 0, 1], [127, 0, 0, 2], [127, 9, 8, 7]] {
                    println!("  plain bind to {a:?} -> {:?}", hold(a.into(), port, None).map(Held).map(drop));
                }
                let ours = hold(us, port, Some(SO_EXCLUSIVEADDRUSE)).map(Held);
                println!("  127.0.0.1 for us alone -> {:?}", ours.as_ref().map(drop));
                for a in [[127, 0, 0, 2], [127, 9, 8, 7]] {
                    println!("  then a plain bind to {a:?} -> {:?}", hold(a.into(), port, None).map(Held).map(drop));
                }
                println!("  then everything, exclusively -> {:?}", hold([0, 0, 0, 0].into(), port, Some(SO_EXCLUSIVEADDRUSE)).map(Held).map(drop));
            }
            Ok(())
        }
        Some(image) => serve(image, &args, letter),
        None => Err("share_lab <image> [--write] [--console] [--anyone] --control PATH".into()),
    }
}

struct Held(SOCKET);

impl Drop for Held {
    fn drop(&mut self) {
        unsafe { closesocket(self.0) };
    }
}

/// Binds without listening.
fn hold(address: std::net::Ipv4Addr, port: u16, option: Option<i32>) -> std::io::Result<SOCKET> {
    drop(std::net::TcpListener::bind("127.0.0.1:0")?);
    let address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(address).to_be() } },
        sin_zero: [0; 8],
    };
    unsafe {
        let s = socket(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP);
        if option.is_none_or(|o| setsockopt(s, SOL_SOCKET, o, (&raw const ON).cast(), 4) == 0) && bind(s, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) == 0 {
            return Ok(s);
        }
        let e = std::io::Error::from_raw_os_error(WSAGetLastError());
        closesocket(s);
        Err(e)
    }
}

fn listen_with(address: std::net::Ipv4Addr, port: u16, option: i32) -> std::io::Result<()> {
    let address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(address).to_be() } },
        sin_zero: [0; 8],
    };
    unsafe {
        let s = socket(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP);
        let done = setsockopt(s, SOL_SOCKET, option, (&raw const ON).cast(), 4) == 0
            && bind(s, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) == 0
            && listen(s, 1) == 0;
        let r = if done { Ok(()) } else { Err(std::io::Error::from_raw_os_error(WSAGetLastError())) };
        closesocket(s);
        r
    }
}

fn serve(image: &str, args: &[String], letter: char) -> Res<()> {
    let has = |n: &str| args.iter().any(|a| a == n);
    let value = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let write = has("--write");
    let dev = nixmount_image::image_slice(Arc::new(fscore::FileDev::stable(image.as_ref(), write)?), None)?;
    let opts = MountOpts { write, cache_bytes: 0 };
    let fs: Arc<dyn Filesystem> = match fscore::part::probe(dev.as_ref()) {
        fscore::part::FsKind::Btrfs => Arc::new(btrfs::Btrfs::open(vec![dev], opts)?),
        _ => Arc::new(ext4::Ext4::open(dev, opts)?),
    };
    let about = fs.info();
    // Whom it is for: this program's own user, or whoever is signed in at the screen.
    let mut token = null_mut();
    let mut tokens = vec![];
    unsafe {
        if has("--console") {
            if WTSQueryUserToken(WTSGetActiveConsoleSessionId(), &mut token) == 0 {
                return Err(last().into());
            }
            if let Ok(l) = info::<TOKEN_LINKED_TOKEN>(token, TokenLinkedToken) {
                tokens.push(l.LinkedToken);
            }
        } else if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last().into());
        }
        tokens.insert(0, token);
    }
    let ids = tokens.iter().map(|t| unsafe { who(*t) }).collect::<Res<Vec<_>>>()?;
    let logons: Vec<u64> = ids.iter().map(|i| i.1).collect();
    println!("logons {logons:x?}");
    let at = value("--port").map_or(Port::Any, |p| Port::Reserved { first: p.parse().unwrap(), count: PORTS, prefer: 0 });
    let peers = if has("--anyone") { Peers::Anyone } else { Peers::Windows };
    let server = Server::start(ids[0].0.clone(), at, peers)?;
    let session = Session::new(fs, NonZeroU64::MIN, write);
    println!("volume {} '{}' writable={}", about.fs_type, about.label, session.writable());
    let volume = Volume { session, label: about.label, kind: about.fs_type.to_string(), serial: 0x4e49_584d };
    let share = server.add("linux", logons, volume).map_err(|_| "share")?;
    println!("listener {:?}, this is {}", nixmount_share::listener(server.port()), std::process::id());
    if has("--console") && has("--keep") {
        println!("map: left as it is -> Ok");
    } else if has("--console") {
        for (i, t) in tokens.iter().enumerate() {
            unsafe {
                let mut own = null_mut();
                let made = DuplicateTokenEx(*t, TOKEN_QUERY | TOKEN_IMPERSONATE, std::ptr::null(), SecurityImpersonation, TokenImpersonation, &mut own);
                let on = SetThreadToken(std::ptr::null(), own);
                // Left by a server that died.
                let old = map::remove(letter, true);
                let since = std::time::Instant::now();
                loop {
                    let r = map::add(letter, "linux", server.port());
                    println!("{:.1} s: as token {i} ({made} {on}) map {letter}: (old one: {old:?}) -> {r:?}", since.elapsed().as_secs_f32());
                    if r.is_ok() || since.elapsed().as_secs() > 60 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                RevertToSelf();
                CloseHandle(own);
            }
        }
    }
    println!("READY port={}", server.port());
    let control = value("--control").ok_or("--control")?;
    loop {
        std::thread::sleep(Duration::from_millis(200));
        share.tick();
        let c = &share.counts;
        if std::fs::remove_file(format!("{control}.stats")).is_ok() || !std::path::Path::new(&format!("{control}.run")).exists() {
            use std::sync::atomic::Ordering::SeqCst;
            println!("STATS reads {} bytes {} writes {} bytes {} open {}", c.reads.load(SeqCst), c.read_bytes.load(SeqCst), c.writes.load(SeqCst), c.written_bytes.load(SeqCst), share.handles());
        }
        if !std::path::Path::new(&format!("{control}.run")).exists() {
            break;
        }
    }
    let volume = server.remove(&share).ok_or("gone")?;
    volume.session.detach()?;
    println!("UNMOUNTED");
    Ok(())
}
