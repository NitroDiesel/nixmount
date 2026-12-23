//! Drive letters for shares of this PC, made by Windows' own SMB client.
//!
//! A letter belongs to the logon session of the thread that asks for it, so a service gives a
//! user a letter by impersonating them. The client reaches the server through a port that is
//! named with the request, which Windows can do since version 24H2 of Windows 11.
#![allow(unsafe_code)]
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::NetworkManagement::WNet::*;
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

/// The first build of Windows whose client takes a port.
pub const FIRST_BUILD: u32 = 26100;

/// The only name for this PC that is used. Windows keeps one port for each server name in a logon
/// session, and leaves `localhost` alone this way.
pub const HOST: &str = "127.0.0.1";

/// Whether this Windows can do it.
pub fn supported() -> bool {
    let mut v = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    // SAFETY: the structure says how large it is.
    unsafe { RtlGetVersion(&mut v) };
    v.dwBuildNumber >= FIRST_BUILD
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// USE_OPTION_TRANSPORT_PARAMETERS and TRANSPORT_INFO of lmuse.h, with only a TCP port in them.
fn transport(port: u16) -> [u8; 24] {
    let mut b = [0; 24];
    b[..4].copy_from_slice(&u32::from_be_bytes(*b"ParT").to_le_bytes());
    b[4..6].copy_from_slice(&24u16.to_le_bytes());
    // TCP, and that the port counts.
    b[8..12].copy_from_slice(&1u32.to_le_bytes());
    b[14..16].copy_from_slice(&port.to_le_bytes());
    b[20..].copy_from_slice(&1u32.to_le_bytes());
    b
}

fn result(r: u32) -> io::Result<()> {
    match r {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Gives a share the letter in the logon session of this thread, until that session ends. The
/// caller has made sure that the server on `port` is the right one: Windows logs in to whatever
/// it finds there.
pub fn add(letter: char, share: &str, port: u16) -> io::Result<()> {
    let (mut local, mut remote) = (wide(&format!("{letter}:")), wide(&format!(r"\\{HOST}\{share}")));
    // Names the client, so that nothing else is asked about this server.
    let mut provider = wide("Microsoft Windows Network");
    let to = NETRESOURCEW {
        dwType: RESOURCETYPE_DISK,
        lpLocalName: local.as_mut_ptr(),
        lpRemoteName: remote.as_mut_ptr(),
        lpProvider: provider.as_mut_ptr(),
        ..Default::default()
    };
    let options = transport(port);
    // Without signatures there is no connection. Most editions of Windows insist on them anyway,
    // but not Home, which also makes do with a login as a guest.
    let how = CONNECT_TEMPORARY | CONNECT_REQUIRE_INTEGRITY;
    // SAFETY: the strings end with a zero, the options come with their size, and all of them live
    // through the call.
    result(unsafe { WNetAddConnection4W(null_mut(), &to, null(), 0, how, options.as_ptr(), options.len() as u32) })
}

/// Takes the letter away again. Unless `force` is set, this fails while files are open there.
pub fn remove(letter: char, force: bool) -> io::Result<()> {
    let local = wide(&format!("{letter}:"));
    // SAFETY: the string ends with a zero.
    result(unsafe { WNetCancelConnection2W(local.as_ptr(), 0, force.into()) })
}
