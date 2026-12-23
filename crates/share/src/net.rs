//! The listening socket and who may talk to it.
#![allow(unsafe_code)]
use crate::{conn::Conn, crypto, Door};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::windows::io::FromRawSocket;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::*;

/// Which programs may connect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Peers {
    /// Windows' own SMB client, which connects from the kernel. A connection of any other program
    /// ends before a byte of it is read.
    Windows,
    /// Everyone, for tests that play the client.
    Anyone,
}

/// The process number that the kernel's own connections carry.
const SYSTEM: u32 = 4;

/// Keeps `count` ports for this program and returns the first. Until [`release`], also after a
/// restart of the PC, only an administrator can listen on them. So nobody can stand in for a
/// server that isn't running. Needs administrator rights.
pub fn reserve(count: u16) -> io::Result<u16> {
    let mut last = io::Error::from(io::ErrorKind::AddrInUse);
    for _ in 0..64 {
        // Below the ports that Windows hands out itself, and above the well-known ones.
        let first = 20_000 + u16::from_le_bytes(crypto::random()) % 25_000;
        let mut token = 0;
        // SAFETY: passes the address of a local variable.
        match unsafe { CreatePersistentTcpPortReservation(first.to_be(), count, &mut token) } {
            NO_ERROR => return Ok(first),
            e => last = io::Error::from_raw_os_error(e as i32),
        }
        if last.kind() == io::ErrorKind::PermissionDenied {
            break;
        }
    }
    Err(last)
}

/// Whether exactly these ports are kept, by [`reserve`] or anyone else.
pub fn reserved(first: u16, count: u16) -> bool {
    token(first, count).is_ok()
}

fn token(first: u16, count: u16) -> io::Result<u64> {
    let mut token = 0;
    // SAFETY: passes the address of a local variable.
    match unsafe { LookupPersistentTcpPortReservation(first.to_be(), count, &mut token) } {
        NO_ERROR => Ok(token),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Gives back what [`reserve`] kept.
pub fn release(first: u16, count: u16) -> io::Result<()> {
    // SAFETY: takes plain numbers.
    match unsafe { DeletePersistentTcpPortReservation(first.to_be(), count) } {
        NO_ERROR => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Where a server listens.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Port {
    /// Wherever Windows likes. For tests: once the server is gone, anyone can take the port.
    Any,
    /// One of the `count` ports from `first` on that [`reserve`] kept. The one at `prefer` is
    /// tried first.
    Reserved { first: u16, count: u16, prefer: u16 },
}

/// Listens on 127.0.0.1. No other program can take the same address and port, whatever options
/// it uses.
pub fn listen(port: Port) -> io::Result<TcpListener> {
    match port {
        Port::Any => listen_on(0, None),
        Port::Reserved { first, count, prefer } => {
            let token = token(first, count)?;
            let mut none = Err(io::ErrorKind::InvalidInput.into());
            for port in (0..count).map(|n| first + (prefer % count + n) % count) {
                none = listen_on(port, Some(token));
                if none.is_ok() {
                    break;
                }
            }
            none
        }
    }
}

fn listen_on(port: u16, token: Option<u64>) -> io::Result<TcpListener> {
    // Makes the standard library start Windows sockets.
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?);
    let address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(Ipv4Addr::LOCALHOST).to_be() } },
        sin_zero: [0; 8],
    };
    let yes = 1i32;
    // SAFETY: the option and the address are passed with their sizes, and the socket is closed by
    // the listener that owns it from the start.
    unsafe {
        let s = WSASocketW(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP, null(), 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if s == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        let listener = TcpListener::from_raw_socket(s as u64);
        let mut got = 0;
        if let Some(t) = token {
            if WSAIoctl(s, SIO_ASSOCIATE_PORT_RESERVATION, (&raw const t).cast(), 8, null_mut(), 0, &mut got, null_mut(), None) != 0 {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
        if setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (&raw const yes).cast(), 4) != 0
            || bind(s, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) != 0
            || windows_sys::Win32::Networking::WinSock::listen(s, 64) != 0
        {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        Ok(listener)
    }
}

/// Local and remote port, and the owner, of every TCP connection of this PC.
fn table(class: TCP_TABLE_CLASS) -> Vec<MIB_TCPROW_OWNER_PID> {
    let mut size = 64 * 1024u32;
    for _ in 0..8 {
        let mut buf = vec![0u32; size as usize / 4 + 1];
        // SAFETY: the buffer is as large as the call is told, aligned for the table, and the table
        // says how many of its rows are filled.
        unsafe {
            match GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, AF_INET.into(), class, 0) {
                NO_ERROR => {
                    let t = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
                    let rows = (&raw const (*t).table).cast::<MIB_TCPROW_OWNER_PID>();
                    return std::slice::from_raw_parts(rows, (*t).dwNumEntries as usize).to_vec();
                }
                // It has grown. Leave room for more of that.
                ERROR_INSUFFICIENT_BUFFER => size += 16 * 1024,
                _ => return vec![],
            }
        }
    }
    vec![]
}

fn port(n: u32) -> u16 {
    u16::from_be(n as u16)
}

/// The process that listens on a port of 127.0.0.1, or of all addresses.
pub fn listener(on: u16) -> Option<u32> {
    let home = [u32::from(Ipv4Addr::LOCALHOST).to_be(), 0];
    let mut all = table(TCP_TABLE_OWNER_PID_LISTENER).into_iter().filter(|r| port(r.dwLocalPort) == on && home.contains(&r.dwLocalAddr));
    match (all.next(), all.next()) {
        (Some(r), None) => Some(r.dwOwningPid),
        _ => None,
    }
}

/// The process at the other end of a connection from this PC.
fn owner(peer: SocketAddr, ours: u16) -> Option<u32> {
    let row = |r: &MIB_TCPROW_OWNER_PID| port(r.dwLocalPort) == peer.port() && port(r.dwRemotePort) == ours && r.dwLocalAddr == u32::from(Ipv4Addr::LOCALHOST).to_be();
    table(TCP_TABLE_OWNER_PID_CONNECTIONS).into_iter().find(row).map(|r| r.dwOwningPid)
}

pub fn serve(listener: &TcpListener, port: u16, peers: Peers, door: &Arc<Door>) {
    loop {
        let conn = listener.accept();
        if door.closed.load(SeqCst) {
            return;
        }
        let Ok((stream, peer)) = conn else {
            // Out of memory or sockets. Give others a chance.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if peers == Peers::Windows && owner(peer, port) != Some(SYSTEM) {
            continue;
        }
        let _ = stream.set_nodelay(true);
        let conn = Conn::new(door.clone(), stream);
        if door.admit(&conn) {
            // Without a thread for it, the connection just ends.
            let _ = std::thread::Builder::new().name("share".into()).spawn(move || conn.run());
        }
    }
}

/// Wakes the thread that waits for connections. False if that didn't work.
pub fn knock(port: u16) -> bool {
    let at = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&at, Duration::from_secs(1)).is_ok()
}

/// Tries to take a port that is in use, as another program would. True if that works.
#[cfg(test)]
pub fn squat(address: &str, port: u16, reuse: bool) -> bool {
    let address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(address.parse::<Ipv4Addr>().unwrap()).to_be() } },
        sin_zero: [0; 8],
    };
    let on = i32::from(reuse);
    // SAFETY: the option and the address are passed with their sizes, and the socket is closed.
    unsafe {
        let s = WSASocketW(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP, null(), 0, WSA_FLAG_OVERLAPPED);
        assert_ne!(s, INVALID_SOCKET);
        assert_eq!(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (&raw const on).cast(), 4), 0);
        let taken = bind(s, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) == 0;
        closesocket(s);
        taken
    }
}
