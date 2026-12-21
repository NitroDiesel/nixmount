//! One bounded, little-endian request. All fields are copied except the
//! borrowed payload. No kernel pointers, Windows handles or disk inode IDs.
use crate::{MAX_TRANSFER, VERSION};

pub const HEADER: usize = 40;
pub const ROOT: u64 = 1;
/// Maximum size of one Windows write, including all its transport frames.
pub const MAX_WRITE_REQUEST: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Op {
    Open = 1,
    Create = 2,
    Mkdir = 3,
    Read = 4,
    Write = 5,
    Truncate = 6,
    Flush = 7,
    Close = 8,
    Remove = 9,
    Rename = 10,
    Stat = 11,
    List = 12,
    /// Lab namespace only. Rich metadata, volume size, and three FILETIMEs.
    Info = 13,
    Volume = 14,
    SetTimes = 15,
    /// Rename an open object. Offset is a destination directory handle,
    /// or zero for a new name in the same directory.
    Move = 16,
    /// Mark or unmark an open object for removal when it closes.
    Disposition = 17,
    /// As Move, with explicit permission to replace an existing regular file.
    Replace = 18,
    /// Offset and little-endian u32 length of a multi-frame Windows write.
    BeginWrite = 19,
    /// Contiguous data. Only the final frame may publish the write.
    WritePart = 20,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    pub op: Op,
    pub session: u64,
    pub sequence: u64,
    pub handle: u64,
    /// File position, directory cookie, new size or destination directory handle.
    pub offset: u64,
    /// Byte count for Read, entry count for List. For every other operation, the payload length.
    pub length: u32,
    pub data: &'a [u8],
}

// Keep the byte scans here and in names() simple. Iterator closures can pull
// the user-mode C++ exception handler into MSVC kernel builds.
pub fn component(name: &[u8]) -> bool {
    if !(1..=255).contains(&name.len()) || matches!(name, b"." | b"..") {
        return false;
    }
    for &b in name {
        if matches!(b, 0 | b'/' | b'\\' | b':') {
            return false;
        }
    }
    true
}

/// Exact ASCII subset that round-trips through a normal Win32 drive path.
/// Device aliases remain reserved with extensions and before a space + dot.
pub fn view_component(name: &[u8]) -> bool {
    if !component(name) || matches!(name.last(), Some(b' ' | b'.')) {
        return false;
    }
    let mut stem = [0; 7];
    let mut used = 0;
    let mut significant = 0;
    let mut before_dot = true;
    for &b in name {
        if !(32..=126).contains(&b) || matches!(b, b'?' | b'*' | b'<' | b'>' | b'|' | b'"') {
            return false;
        }
        if b == b'.' {
            before_dot = false;
        } else if before_dot {
            if used < stem.len() {
                stem[used] = b.to_ascii_uppercase();
            }
            used += 1;
            if b != b' ' {
                significant = used;
            }
        }
    }
    !matches!(
        stem.get(..significant),
        Some(
            b"NUL"
                | b"AUX"
                | b"CON"
                | b"PRN"
                | b"CONIN$"
                | b"CONOUT$"
                | [b'C', b'O', b'M', b'0'..=b'9']
                | [b'L', b'P', b'T', b'0'..=b'9']
        )
    )
}

impl<'a> Request<'a> {
    fn valid(&self) -> bool {
        use Op::*;
        if self.session == 0
            || self.sequence == 0
            || self.handle == 0
            || self.length as usize > MAX_TRANSFER
            || (!matches!(self.op, Read | List) && self.data.len() != self.length as usize)
        {
            return false;
        }
        match self.op {
            Open | Create | Mkdir | Remove => self.offset == 0 && component(self.data),
            Rename => self.offset != 0 && self.names().is_some(),
            List => self.data.is_empty() && (1..=128).contains(&self.length),
            BeginWrite => self.write_size().is_some(),
            Read | Write | WritePart => {
                (self.op != Read || self.data.is_empty())
                    && self.length != 0
                    && self.offset <= i64::MAX as u64 - u64::from(self.length)
            }
            Truncate => self.data.is_empty() && self.offset <= i64::MAX as u64,
            Close | Flush | Stat | Info => self.offset == 0 && self.data.is_empty(),
            Volume => self.handle == ROOT && self.offset == 0 && self.data.is_empty(),
            SetTimes => self.offset == 0 && self.data.len() == 24,
            Move | Replace => self.handle != ROOT && view_component(self.data),
            Disposition => self.handle != ROOT && self.offset <= 1 && self.data.is_empty(),
        }
    }

    pub fn write_size(&self) -> Option<usize> {
        let size = u32::from_le_bytes(self.data.try_into().ok()?) as usize;
        (self.op == Op::BeginWrite
            && self.handle != ROOT
            && size > crate::reply::MAX_WRITE
            && size <= MAX_WRITE_REQUEST
            && self.offset <= i64::MAX as u64 - size as u64)
            .then_some(size)
    }

    /// Rename payload is old name, one zero byte, new name.
    pub fn names(&self) -> Option<(&'a [u8], &'a [u8])> {
        if self.op != Op::Rename || self.data.len() > 511 {
            return None;
        }
        let mut i = 0;
        while *self.data.get(i)? != 0 {
            i += 1;
        }
        let (a, b) = (&self.data[..i], &self.data[i + 1..]);
        (component(a) && component(b)).then_some((a, b))
    }

    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if !self.valid() {
            return None;
        }
        let size = HEADER + self.data.len();
        let buf = out.get_mut(..size)?;
        buf[..2].copy_from_slice(&VERSION.to_le_bytes());
        buf[2..4].copy_from_slice(&(self.op as u16).to_le_bytes());
        buf[4..8].copy_from_slice(&self.length.to_le_bytes());
        buf[8..16].copy_from_slice(&self.session.to_le_bytes());
        buf[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        buf[24..32].copy_from_slice(&self.handle.to_le_bytes());
        buf[32..40].copy_from_slice(&self.offset.to_le_bytes());
        buf[HEADER..].copy_from_slice(self.data);
        Some(size)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let h = bytes.get(..HEADER)?;
        if h[..2] != VERSION.to_le_bytes() {
            return None;
        }
        let op = match u16::from_le_bytes(h[2..4].try_into().ok()?) {
            1 => Op::Open,
            2 => Op::Create,
            3 => Op::Mkdir,
            4 => Op::Read,
            5 => Op::Write,
            6 => Op::Truncate,
            7 => Op::Flush,
            8 => Op::Close,
            9 => Op::Remove,
            10 => Op::Rename,
            11 => Op::Stat,
            12 => Op::List,
            13 => Op::Info,
            14 => Op::Volume,
            15 => Op::SetTimes,
            16 => Op::Move,
            17 => Op::Disposition,
            18 => Op::Replace,
            19 => Op::BeginWrite,
            20 => Op::WritePart,
            _ => return None,
        };
        let r = Self {
            op,
            length: u32::from_le_bytes(h[4..8].try_into().ok()?),
            session: u64::from_le_bytes(h[8..16].try_into().ok()?),
            sequence: u64::from_le_bytes(h[16..24].try_into().ok()?),
            handle: u64::from_le_bytes(h[24..32].try_into().ok()?),
            offset: u64::from_le_bytes(h[32..40].try_into().ok()?),
            data: &bytes[HEADER..],
        };
        r.valid().then_some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn view_excludes_device_aliases_and_lossy_windows_paths() {
        for name in [
            "AUX",
            "Prn.txt",
            "nul .log",
            "lpt1",
            "Com9.dat",
            "CONIN$",
            "ConOut$.log",
            "..",
            "a.",
            "a ",
            "c:d",
            "a*b",
            "å",
        ] {
            assert!(!view_component(name.as_bytes()), "{name}");
        }
        for name in [
            ".hidden",
            "a b.txt",
            "company",
            "COM10",
            "conifer",
            "normal-123456.txt",
        ] {
            assert!(view_component(name.as_bytes()), "{name}");
        }
    }
    #[test]
    fn framing_rejects_truncation_trailing_data_and_bad_names() {
        let mut buf = [0; HEADER + 32];
        let mut req = Request {
            op: Op::Create,
            session: 42,
            sequence: 1,
            handle: ROOT,
            offset: 0,
            length: 3,
            data: b"abc",
        };
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(Request::decode(&buf[..n]), Some(req));
        for i in 0..n {
            assert!(Request::decode(&buf[..i]).is_none());
        }
        assert!(Request::decode(&buf).is_none());
        for i in [0, 2, 4, 8, 16, 24, 32] {
            let mut bad = buf;
            bad[i] = if i == 32 { 1 } else { 0 };
            assert!(Request::decode(&bad[..n]).is_none());
        }
        for name in [
            b"".as_slice(),
            b".",
            b"..",
            b"a/b",
            b"x\\y",
            b"x:y",
            b"a\0b",
        ] {
            req.data = name;
            req.length = name.len() as u32;
            assert!(req.encode(&mut buf).is_none());
        }
        req.op = Op::Rename;
        req.offset = ROOT;
        req.data = b"a\0..";
        req.length = 4;
        assert!(req.encode(&mut buf).is_none());
        req.op = Op::Read;
        req.data = &[];
        req.offset = i64::MAX as u64;
        assert!(req.encode(&mut buf).is_none());
        req.offset = 0;
        req.length = MAX_TRANSFER as u32 + 1;
        assert!(req.encode(&mut buf).is_none());
    }
}
