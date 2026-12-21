//! Shared byte protocol. No pointers, Windows types, heap allocation or disk formats.
#![no_std]
#![forbid(unsafe_code)]

pub mod broker;
pub mod reply;
pub mod request;

pub const DEVICE_TYPE: u32 = 0x8337;
/// Vendor function 0x800, METHOD_BUFFERED, FILE_READ_ACCESS.
pub const GET_CAPABILITIES: u32 = (DEVICE_TYPE << 16) | (1 << 14) | (0x800 << 2);
pub const VERSION: u16 = 3;
pub const HELLO_SIZE: usize = 16;
pub const MAX_TRANSFER: usize = 1024 * 1024;
pub const CAP_MOUNT: u32 = 1;
pub const CAP_WRITE: u32 = 2;

/// Flags are intentionally zero until the kernel can actually mount a volume.
pub const CONTROL_ONLY: [u8; HELLO_SIZE] = [
    b'N',
    b'M',
    b'F',
    b'S',
    VERSION as u8,
    (VERSION >> 8) as u8,
    HELLO_SIZE as u8,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

#[derive(Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub mount: bool,
    pub write: bool,
    pub max_transfer: u32,
}

pub fn capabilities(bytes: &[u8]) -> Option<Capabilities> {
    if bytes.len() != HELLO_SIZE || bytes[..8] != CONTROL_ONLY[..8] {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let max_transfer = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
    let mount = flags & CAP_MOUNT != 0;
    let write = flags & CAP_WRITE != 0;
    if flags & !(CAP_MOUNT | CAP_WRITE) != 0
        || (!mount && write)
        || mount != (max_transfer != 0)
        || max_transfer as usize > MAX_TRANSFER
    {
        return None;
    }
    Some(Capabilities {
        mount,
        write,
        max_transfer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_or_incompatible_drivers_never_enable_writes() {
        let caps = capabilities(&CONTROL_ONLY).unwrap();
        assert!(!caps.mount && !caps.write);
        for i in 0..HELLO_SIZE {
            assert!(capabilities(&CONTROL_ONLY[..i]).is_none());
        }
        let mut b = CONTROL_ONLY;
        b[8] = CAP_WRITE as u8;
        assert!(capabilities(&b).is_none());
        b[8] |= CAP_MOUNT as u8;
        assert!(capabilities(&b).is_none());
        b[12..].copy_from_slice(&4096u32.to_le_bytes());
        assert!(capabilities(&b).unwrap().write);
        b[4] += 1;
        assert!(capabilities(&b).is_none());
    }
}
