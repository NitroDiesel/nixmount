//! The listening socket and who may talk to it.
#![allow(unsafe_code)]
use crate::{conn::Conn, crypto, Door};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, FromRawSocket, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, NO_ERROR, WAIT_FAILED};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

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
            // Nobody can have had these ports before, so each of them has to pass.
            NO_ERROR if (first..first + count).all(|port| listen_alone(port, token).is_ok()) => return Ok(first),
            NO_ERROR => {
                last = io::Error::other("other programs can still use ports that Windows has reserved");
                let _ = release(first, count);
            }
            e => last = io::Error::from_raw_os_error(e as i32),
        }
        if last.kind() == io::ErrorKind::PermissionDenied {
            break;
        }
    }
    Err(last)
}

/// Whether exactly these ports are kept, and Windows seems to refuse them to others. It also finds
/// ranges that it only leaves out when it picks a port itself. Anybody can listen in those. A
/// program can make such a range look like a kept one, so [`listen`] tests its port again.
pub fn reserved(first: u16, count: u16) -> bool {
    token(first, count).is_ok() && (first..first + count).all(|port| refused(Ipv4Addr::LOCALHOST, port))
}

/// Whether Windows refuses this port to a program that doesn't show a reservation for it. Even one
/// that runs as SYSTEM, so what this finds holds for everybody. A port that somebody has at this
/// address gets another error. But one that somebody has at all addresses, for themselves alone,
/// gets this one too.
fn refused(address: Ipv4Addr, port: u16) -> bool {
    TcpListener::bind((address, port)).is_err_and(|e| e.raw_os_error() == Some(WSAEACCES))
}

/// Listens on a port that Windows keeps, and makes sure that it does. Once this has the port at one
/// address, nobody can have it at all of them. So if Windows refuses it at another address of this
/// PC, that is because of the reservation.
fn listen_alone(port: u16, token: u64) -> io::Result<TcpListener> {
    let listener = match listen_on(port, Some(token)) {
        // Somebody has it at all addresses, which they couldn't if it was kept.
        Err(e) if e.raw_os_error() == Some(WSAEACCES) => None,
        r => Some(r?),
    };
    let kept = refused(Ipv4Addr::new(127, 0, 0, 2), port);
    listener.filter(|_| kept).ok_or_else(|| io::Error::new(NOT_KEPT, "other programs could take the server's port"))
}

/// What [`listen`] fails with if Windows doesn't keep the ports from others after all.
pub const NOT_KEPT: io::ErrorKind = io::ErrorKind::AddrNotAvailable;

fn token(first: u16, count: u16) -> io::Result<u64> {
    let mut token = 0;
    // SAFETY: passes the address of a local variable.
    match unsafe { LookupPersistentTcpPortReservation(first.to_be(), count, &mut token) } {
        NO_ERROR => Ok(token),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Gives back what [`reserve`] kept, if it is still kept.
pub fn release(first: u16, count: u16) -> io::Result<()> {
    // SAFETY: takes plain numbers.
    match unsafe { DeletePersistentTcpPortReservation(first.to_be(), count) } {
        NO_ERROR | ERROR_NOT_FOUND => Ok(()),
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
            let mut why = io::Error::from(io::ErrorKind::InvalidInput);
            for port in (0..count).map(|n| first + (prefer % count + n) % count) {
                match listen_alone(port, token) {
                    Ok(listener) => return Ok(listener),
                    Err(_) if why.kind() == NOT_KEPT => {}
                    Err(e) => why = e,
                }
            }
            Err(why)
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

/// The process at the other end of a connection from 127.0.0.1. None for one from anywhere else.
pub fn owner(peer: SocketAddr, ours: u16) -> Option<u32> {
    // All of 127.x.x.x is this PC. A program can have the same port as Windows' client, either at
    // another of these addresses or towards another one.
    if peer.ip() != Ipv4Addr::LOCALHOST {
        return None;
    }
    let home = u32::from(Ipv4Addr::LOCALHOST).to_be();
    let ends = |r: &MIB_TCPROW_OWNER_PID| (r.dwLocalAddr, port(r.dwLocalPort), r.dwRemoteAddr, port(r.dwRemotePort));
    table(TCP_TABLE_OWNER_PID_CONNECTIONS).into_iter().find(|r| ends(r) == (home, peer.port(), home, ours)).map(|r| r.dwOwningPid)
}

/// Lets the thread that waits for connections go.
pub struct Stop(OwnedHandle);

impl Stop {
    pub fn now(&self) {
        // SAFETY: the event is open for as long as this exists.
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

/// The door as its own thread sees it.
pub struct Entrance {
    listener: TcpListener,
    /// Set when somebody knocks.
    ready: OwnedHandle,
    stop: OwnedHandle,
}

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: the handle is new, and owned from here on.
    unsafe {
        let h = CreateEventW(null(), 0, 0, null());
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(h))
    }
}

/// Events for connections, or none.
fn notify_of(s: &impl AsRawSocket, event: Option<&OwnedHandle>) -> io::Result<()> {
    let (event, what) = event.map_or((0, 0), |e| (e.as_raw_handle() as isize, FD_ACCEPT as i32));
    // SAFETY: the socket and the event, if there is one, are open.
    if unsafe { WSAEventSelect(s.as_raw_socket() as SOCKET, event, what) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Entrance {
    pub fn new(listener: TcpListener) -> io::Result<(Entrance, Stop)> {
        let (ready, stop) = (event()?, event()?);
        let other = stop.try_clone()?;
        notify_of(&listener, Some(&ready))?;
        Ok((Entrance { listener, ready, stop }, Stop(other)))
    }

    /// Waits for connections until told to stop. The port is free once this is done and gone.
    pub fn serve(self, port: u16, peers: Peers, door: &Arc<Door>) {
        let events = [self.stop.as_raw_handle(), self.ready.as_raw_handle()];
        while !door.closed.load(SeqCst) {
            match self.listener.accept() {
                Ok((stream, peer)) => Entrance::welcome(stream, peer, port, peers, door),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // SAFETY: both events are open.
                    if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) } == WAIT_FAILED {
                        return;
                    }
                }
                // Out of memory or sockets. Give others a chance.
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    fn welcome(stream: TcpStream, peer: SocketAddr, port: u16, peers: Peers, door: &Arc<Door>) {
        if peers == Peers::Windows && owner(peer, port) != Some(SYSTEM) {
            return;
        }
        // It has taken over from the listener that nothing on it blocks.
        if notify_of(&stream, None).and_then(|()| stream.set_nonblocking(false)).is_err() {
            return;
        }
        let _ = stream.set_nodelay(true);
        let conn = Conn::new(door.clone(), stream);
        if door.admit(&conn) {
            // Without a thread for it, the connection just ends.
            let _ = std::thread::Builder::new().name("share".into()).spawn(move || conn.run());
        }
    }
}

/// Connects to a port of 127.0.0.1 from an address and port of choice.
#[cfg(test)]
pub fn connect_from(address: &str, from: u16, to: u16) -> io::Result<TcpStream> {
    let at = |a: Ipv4Addr, port: u16| SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from(a).to_be() } },
        sin_zero: [0; 8],
    };
    let (here, there) = (at(address.parse().unwrap(), from), at(Ipv4Addr::LOCALHOST, to));
    let size = size_of::<SOCKADDR_IN>() as i32;
    // SAFETY: the addresses are passed with their size, and the stream owns the socket.
    unsafe {
        let s = WSASocketW(AF_INET.into(), SOCK_STREAM, IPPROTO_TCP, null(), 0, WSA_FLAG_OVERLAPPED);
        assert_ne!(s, INVALID_SOCKET);
        let stream = TcpStream::from_raw_socket(s as u64);
        if bind(s, (&raw const here).cast(), size) != 0 || connect(s, (&raw const there).cast(), size) != 0 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        Ok(stream)
    }
}

/// Tries to take a port as another program would, without a reservation. True if that works.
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
