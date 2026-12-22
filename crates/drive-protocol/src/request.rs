//! One bounded, little-endian request. All fields are copied except the
//! borrowed payload. No kernel pointers, Windows handles or disk inode IDs.
//! Names travel as UTF-16LE exactly as Windows supplied them. Only the service
//! interprets them.
use crate::{
    reply::{MAX_READ, MAX_WRITE},
    MAX_TRANSFER, VERSION,
};

pub const HEADER: usize = 40;
pub const ROOT: u64 = 1;
/// Largest write applied in one filesystem operation, over all its frames.
pub const MAX_WRITE_REQUEST: usize = 16 * 1024 * 1024;
/// Write offset meaning the end of the file when the service applies it.
pub const APPEND: u64 = u64::MAX;
/// One path component: 255 UTF-16 units.
pub const MAX_NAME: usize = 255 * 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Op {
    /// Resolve a path below a directory handle. Offset holds [`OpenArgs`].
    Open = 1,
    Read = 4,
    Write = 5,
    Truncate = 6,
    Flush = 7,
    Close = 8,
    /// Fill a native directory buffer. Offset holds [`ListArgs`], the data is
    /// the search pattern, which the service keeps from the first call.
    List = 12,
    Info = 13,
    Volume = 14,
    /// Creation, access and write FILETIMEs, then u32 Windows attributes.
    SetInfo = 15,
    /// Rename an open object. Offset is a destination directory handle,
    /// or zero for a new name in the same directory.
    Move = 16,
    /// Offset bit 0 marks an open object for removal once every handle has
    /// been cleaned up, bit 1 allows it on a read-only file. Zero unmarks.
    Disposition = 17,
    /// As Move, with explicit permission to replace an existing regular file.
    Replace = 18,
    /// Offset and little-endian u32 length of a multi-frame write. Returns a
    /// token for its parts.
    BeginWrite = 19,
    /// Contiguous data. Handle is the token, offset the position within the
    /// write. Only the final part publishes it.
    WritePart = 20,
    /// The application closed its handle but a file mapping may still use it.
    /// Ends sharing and completes a pending delete. Close follows later. Close
    /// alone abandons an open that failed in the driver, without deleting.
    Cleanup = 21,
    /// Path of an open object below the volume root, as Windows shows it.
    Name = 22,
    /// Changed pages of a mapped file. Bytes past the end are dropped, never
    /// written, so a late page cannot undo a truncation.
    WriteBack = 23,
}

pub const DIRECTORY_FILE: u8 = 1;
pub const NON_DIRECTORY_FILE: u8 = 2;
/// Open the parent of the last component and report whether that one exists.
pub const TARGET_PARENT: u8 = 4;
pub const DELETE_ON_CLOSE: u8 = 8;

pub const READ_DATA: u32 = 0x1;
pub const WRITE_DATA: u32 = 0x2;
pub const APPEND_DATA: u32 = 0x4;
pub const EXECUTE: u32 = 0x20;
pub const DELETE: u32 = 0x1_0000;
/// Write data, append, EA, attributes, delete child, DELETE, WRITE_DAC and
/// WRITE_OWNER.
const MUTATING: u32 = 0x000d_0156;

pub const OPEN: u8 = 1;
pub const CREATE: u8 = 2;
pub const OPEN_IF: u8 = 3;
pub const OVERWRITE: u8 = 4;
pub const OVERWRITE_IF: u8 = 5;

/// NtCreateFile parameters with their native values, packed into one offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenArgs {
    pub rights: u32,
    pub attributes: u16,
    /// FILE_SHARE_READ, WRITE and DELETE.
    pub share: u8,
    pub disposition: u8,
    pub flags: u8,
}

impl OpenArgs {
    pub const fn pack(self) -> u64 {
        self.rights as u64
            | (self.attributes as u64) << 32
            | (self.share as u64) << 48
            | (self.disposition as u64) << 52
            | (self.flags as u64) << 56
    }

    pub fn unpack(v: u64) -> Option<Self> {
        let a = Self {
            rights: v as u32,
            attributes: (v >> 32) as u16,
            share: (v >> 48) as u8 & 15,
            disposition: (v >> 52) as u8 & 15,
            flags: (v >> 56) as u8,
        };
        let both = DIRECTORY_FILE | NON_DIRECTORY_FILE;
        (a.share < 8
            && matches!(a.disposition, OPEN..=OVERWRITE_IF)
            && a.flags < 16
            && a.flags & both != both
            && (a.flags & TARGET_PARENT == 0 || a.disposition == OPEN))
            .then_some(a)
    }

    /// Whether the open itself or the resulting handle can change the volume.
    /// A create disposition can, even with read access alone.
    pub fn mutating(self) -> bool {
        self.disposition != OPEN || self.rights & MUTATING != 0 || self.flags & DELETE_ON_CLOSE != 0
    }

    pub fn overwrites(self) -> bool {
        matches!(self.disposition, OVERWRITE | OVERWRITE_IF)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListArgs {
    /// Native FILE_INFORMATION_CLASS.
    pub class: u8,
    pub restart: bool,
    pub single: bool,
    /// Bytes available in the caller's buffer.
    pub capacity: u32,
}

impl ListArgs {
    pub const fn pack(self) -> u64 {
        self.class as u64
            | (self.restart as u64) << 8
            | (self.single as u64) << 9
            | (self.capacity as u64) << 32
    }

    pub fn unpack(v: u64) -> Option<Self> {
        let a = Self {
            class: v as u8,
            restart: v & 0x100 != 0,
            single: v & 0x200 != 0,
            capacity: (v >> 32) as u32,
        };
        (a.pack() == v && (1..=MAX_READ as u32).contains(&a.capacity)).then_some(a)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    pub op: Op,
    pub session: u64,
    pub sequence: u64,
    pub handle: u64,
    /// File position, new size, destination directory or packed arguments.
    pub offset: u64,
    /// Byte count for Read. For every other operation, the payload length.
    pub length: u32,
    pub data: &'a [u8],
}

impl<'a> Request<'a> {
    fn valid(&self) -> bool {
        use Op::*;
        if self.session == 0
            || self.sequence == 0
            || self.handle == 0
            || self.length as usize > MAX_TRANSFER
            || (self.op != Read && self.data.len() != self.length as usize)
        {
            return false;
        }
        let len = u64::from(self.length);
        let utf16 = self.data.len().is_multiple_of(2);
        match self.op {
            Open => {
                utf16 && self.data.len() <= MAX_WRITE && OpenArgs::unpack(self.offset).is_some()
            }
            List => utf16 && self.data.len() <= MAX_NAME && ListArgs::unpack(self.offset).is_some(),
            BeginWrite => self.write_size().is_some(),
            Read => self.data.is_empty() && len != 0 && self.offset <= i64::MAX as u64 - len,
            Write => len != 0 && (self.offset == APPEND || self.offset <= i64::MAX as u64 - len),
            WriteBack => len != 0 && self.offset <= i64::MAX as u64 - len,
            WritePart => len != 0 && self.offset < MAX_WRITE_REQUEST as u64,
            Truncate => self.data.is_empty() && self.offset <= i64::MAX as u64,
            Close | Cleanup | Flush | Info | Name => self.offset == 0 && self.data.is_empty(),
            Volume => self.handle == ROOT && self.offset == 0 && self.data.is_empty(),
            SetInfo => self.offset == 0 && self.data.len() == 28,
            Move | Replace => utf16 && (2..=MAX_NAME).contains(&self.data.len()),
            Disposition => self.offset <= 3 && self.offset != 2 && self.data.is_empty(),
        }
    }

    pub fn write_size(&self) -> Option<usize> {
        let size = u32::from_le_bytes(self.data.try_into().ok()?) as usize;
        (self.op == Op::BeginWrite
            && size > MAX_WRITE
            && size <= MAX_WRITE_REQUEST
            && (self.offset == APPEND || self.offset <= i64::MAX as u64 - size as u64))
            .then_some(size)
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
            4 => Op::Read,
            5 => Op::Write,
            6 => Op::Truncate,
            7 => Op::Flush,
            8 => Op::Close,
            12 => Op::List,
            13 => Op::Info,
            14 => Op::Volume,
            15 => Op::SetInfo,
            16 => Op::Move,
            17 => Op::Disposition,
            18 => Op::Replace,
            19 => Op::BeginWrite,
            20 => Op::WritePart,
            21 => Op::Cleanup,
            22 => Op::Name,
            23 => Op::WriteBack,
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

    const READ_ONLY: OpenArgs = OpenArgs {
        rights: READ_DATA,
        attributes: 0,
        share: 7,
        disposition: OPEN,
        flags: 0,
    };

    #[test]
    fn packed_arguments_round_trip_and_reject_contradictions() {
        let args = OpenArgs {
            rights: 0x0013_01bf,
            attributes: 0x2020,
            share: 5,
            disposition: OVERWRITE_IF,
            flags: NON_DIRECTORY_FILE | DELETE_ON_CLOSE,
        };
        assert_eq!(OpenArgs::unpack(args.pack()), Some(args));
        for bad in [
            OpenArgs { share: 8, ..args },
            OpenArgs {
                disposition: 0,
                ..args
            },
            OpenArgs {
                disposition: 6,
                ..args
            },
            OpenArgs { flags: 16, ..args },
            OpenArgs {
                flags: DIRECTORY_FILE | NON_DIRECTORY_FILE,
                ..args
            },
            OpenArgs {
                flags: TARGET_PARENT,
                ..args
            },
        ] {
            assert_eq!(OpenArgs::unpack(bad.pack()), None, "{bad:?}");
        }
        let list = ListArgs {
            class: 37,
            restart: true,
            single: false,
            capacity: 4096,
        };
        assert_eq!(ListArgs::unpack(list.pack()), Some(list));
        assert_eq!(ListArgs::unpack(list.pack() | 0x400), None);
        for capacity in [0, MAX_READ as u32 + 1] {
            assert_eq!(ListArgs::unpack(ListArgs { capacity, ..list }.pack()), None);
        }
    }

    #[test]
    fn every_way_to_change_the_volume_counts_as_mutating() {
        assert!(!READ_ONLY.mutating());
        let read = OpenArgs {
            rights: READ_DATA | EXECUTE | 0x0012_0088,
            ..READ_ONLY
        };
        assert!(!read.mutating());
        for bit in [
            WRITE_DATA,
            APPEND_DATA,
            0x10,
            0x40,
            0x100,
            DELETE,
            0x4_0000,
            0x8_0000,
        ] {
            let args = OpenArgs {
                rights: READ_DATA | bit,
                ..READ_ONLY
            };
            assert!(args.mutating(), "{bit:x}");
        }
        for disposition in CREATE..=OVERWRITE_IF {
            assert!(OpenArgs {
                disposition,
                ..READ_ONLY
            }
            .mutating());
        }
        assert!(OpenArgs {
            flags: DELETE_ON_CLOSE,
            ..READ_ONLY
        }
        .mutating());
    }

    #[test]
    fn framing_rejects_truncation_trailing_data_and_bad_lengths() {
        let mut buf = [0; HEADER + 32];
        let mut req = Request {
            op: Op::Open,
            session: 42,
            sequence: 1,
            handle: ROOT,
            offset: READ_ONLY.pack(),
            length: 4,
            data: b"a\0b\0",
        };
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(Request::decode(&buf[..n]), Some(req));
        for i in 0..n {
            assert!(Request::decode(&buf[..i]).is_none());
        }
        assert!(Request::decode(&buf).is_none());
        for i in [0, 2, 4, 8, 16, 24] {
            let mut bad = buf;
            bad[i] = 0;
            assert!(Request::decode(&bad[..n]).is_none(), "{i}");
        }
        for op in [Op::Open, Op::Move, Op::Replace] {
            let odd = Request {
                op,
                data: b"abc",
                length: 3,
                ..req
            };
            assert!(odd.encode(&mut buf).is_none());
        }
        req.op = Op::Read;
        req.data = &[];
        req.offset = i64::MAX as u64;
        assert!(req.encode(&mut buf).is_none());
        req.offset = 0;
        req.length = MAX_TRANSFER as u32 + 1;
        assert!(req.encode(&mut buf).is_none());
    }
}
