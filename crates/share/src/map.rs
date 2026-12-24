//! Drive letters for shares of this PC, made by Windows' own SMB client.
//!
//! A letter belongs to the logon session of the thread that asks for it, so a service gives a
//! user a letter by impersonating them. The client reaches the server through a port that is
//! named with the request, which Windows can do since version 24H2 of Windows 11.
#![allow(unsafe_code)]
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::NetworkManagement::NetManagement::{NERR_UseNotFound, NetApiBufferFree, NetUseGetInfo, USE_INFO_5};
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

/// The TCP port among options like that. The client uses 445 unless told otherwise.
fn port_in(mut options: &[u8]) -> u16 {
    while let Some((head, _)) = options.split_first_chunk::<8>() {
        let size = usize::from(u16::from_le_bytes([head[4], head[5]]));
        let Some(option) = options.get(..size.max(8)) else { break };
        if head[..4] == transport(0)[..4] {
            return option.get(14..16).map_or(445, |b| u16::from_le_bytes([b[0], b[1]]));
        }
        options = &options[size.max(8)..];
    }
    445
}

/// The share that a letter leads to in the logon session of this thread, and the port of its
/// server. None if the letter is none of the client's.
pub fn target(letter: char) -> io::Result<Option<(String, u16)>> {
    const NOT_FOUND: u32 = NERR_UseNotFound;
    let local = wide(&format!("{letter}:"));
    let mut info = null_mut();
    // SAFETY: the string ends with a zero. On success there is a structure of the level asked for,
    // whose strings end with a zero and whose options have the length it says. It is given back.
    unsafe {
        match NetUseGetInfo(null(), local.as_ptr(), 5, &mut info) {
            0 => {}
            NOT_FOUND => return Ok(None),
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
        let i = &*info.cast::<USE_INFO_5>();
        let remote = i.ui4_ui3.ui3_ui2.ui2_remote;
        let length = (0..).take_while(|n| *remote.add(*n) != 0).count();
        let share = String::from_utf16_lossy(std::slice::from_raw_parts(remote, length));
        let port = match i.ui5_use_options.is_null() {
            true => port_in(&[]),
            false => port_in(std::slice::from_raw_parts(i.ui5_use_options, i.ui5_use_options_length as usize)),
        };
        NetApiBufferFree(info.cast());
        Ok(Some((share, port)))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_found_among_the_options() {
        let other = |size: u16| [&b"NolB"[..], &size.to_le_bytes(), &[0; 6]].concat();
        assert_eq!(port_in(&transport(20543)), 20543);
        assert_eq!(port_in(&[other(12), transport(20543).to_vec()].concat()), 20543);
        assert_eq!(port_in(&[]), 445);
        // Cut off, too long, and of no length at all.
        assert_eq!(port_in(&transport(20543)[..20]), 445);
        assert_eq!(port_in(&other(400)), 445);
        assert_eq!(port_in(&[other(0), other(0)].concat()), 445);
    }
}
