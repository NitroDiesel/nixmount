//! Every response is bound to a particular decoded request.
//! Exact frame boundaries come from the buffered transfer, never a nested pointer.
use crate::{
    request::{ListArgs, Op, OpenArgs, Request, ROOT},
    VERSION,
};

// Four aligned blocks per round trip. The broker holds one frame in static
// storage. Keep the copy under the kernel queue lock bounded.
pub const MAX_WRITE: usize = 16 * 1024;
pub const FRAME: usize = crate::request::HEADER + MAX_WRITE;
pub const HEADER: usize = 32;
pub const MAX_READ: usize = MAX_WRITE;
const _: () = assert!(HEADER + MAX_READ <= FRAME);
pub const FILE: u8 = 1;
pub const DIRECTORY: u8 = 2;

/// What an Open did, with the native IoStatus.Information values. For an
/// overwriting disposition the caller truncates an OPENED file itself.
pub const OPENED: u8 = 1;
pub const CREATED: u8 = 2;
pub const EXISTS: u8 = 4;
pub const DOES_NOT_EXIST: u8 = 5;
/// Eight bytes, the first naming the outcome, then a u64 node, then a
/// [`FileInfo`]. All opens of one file share its node. Unlike the object
/// number, no other file ever gets the same node in this session, even when
/// it takes the place of a deleted one.
pub const OPEN_REPLY: usize = NODE + 8 + FileInfo::SIZE;
pub const NODE: usize = 8;

/// Fixed-layout metadata. The object number identifies one inode for as long as
/// that exists. It is shared by all of its opens and is never an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: u8,
    pub read_only: bool,
    /// The link this handle was opened by goes away with its last handle.
    pub deleting: bool,
    pub links: u32,
    pub object: u64,
    pub size: u64,
    pub allocated: u64,
    /// Creation, access, modification and change, in Windows 100 ns ticks.
    pub times: [u64; 4],
}

impl FileInfo {
    pub const SIZE: usize = 64;

    /// Windows attributes. Everything is read-only on a read-only volume.
    pub fn attributes(&self, writable: bool) -> u32 {
        const READONLY: u32 = 0x1;
        const NORMAL: u32 = 0x80;
        let read_only = self.read_only || !writable;
        match (self.kind, read_only) {
            (DIRECTORY, false) => 0x10,
            (DIRECTORY, true) => 0x10 | READONLY,
            (_, true) => READONLY,
            _ => NORMAL,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        b[0] = self.kind;
        b[1] = self.read_only as u8;
        b[2] = self.deleting as u8;
        b[4..8].copy_from_slice(&self.links.to_le_bytes());
        b[8..16].copy_from_slice(&self.object.to_le_bytes());
        b[16..24].copy_from_slice(&self.allocated.to_le_bytes());
        b[56..].copy_from_slice(&self.size.to_le_bytes());
        for (chunk, t) in b[24..56].as_chunks_mut::<8>().0.iter_mut().zip(self.times) {
            *chunk = t.to_le_bytes();
        }
        b
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; Self::SIZE] = bytes.try_into().ok()?;
        if !matches!(b[0], FILE | DIRECTORY) || b[1] > 1 || b[2] > 1 || b[3] != 0 {
            return None;
        }
        let object = u64::from_le_bytes(b[8..16].try_into().ok()?);
        let allocated = u64::from_le_bytes(b[16..24].try_into().ok()?);
        let size = u64::from_le_bytes(b[56..].try_into().ok()?);
        if object == 0 || allocated > i64::MAX as u64 || size > i64::MAX as u64 {
            return None;
        }
        let mut times = [0; 4];
        for i in 0..4 {
            let t = u64::from_le_bytes(b[24 + i * 8..32 + i * 8].try_into().ok()?);
            if t > i64::MAX as u64 {
                return None;
            }
            times[i] = t;
        }
        Some(Self {
            kind: b[0],
            read_only: b[1] != 0,
            deleting: b[2] != 0,
            size,
            links: u32::from_le_bytes(b[4..8].try_into().ok()?),
            object,
            allocated,
            times,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    Ok = 0,
    Missing = 1,
    Invalid = 2,
    Unsupported = 3,
    Io = 4,
    Exists = 5,
    NoSpace = 6,
    ReadOnly = 7,
    NotDir = 8,
    IsDir = 9,
    NotEmpty = 10,
    Pending = 11,
    Sharing = 12,
    CrossDevice = 13,
    /// A directory on the way to the last component is missing.
    NoPath = 14,
    /// Windows cannot use this name, or it would alias another one.
    BadName = 15,
    Denied = 16,
    /// No entry matched a search at all.
    NoMatch = 17,
    /// A search has returned its last entry.
    End = 18,
    /// The next directory entry does not fit the caller's buffer.
    TooSmall = 19,
}

/// A bounded request and the shape of its one permitted response.
#[derive(Debug, Clone, Copy)]
pub struct Expected {
    session: u64,
    sequence: u64,
    op: Op,
    limit: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reply<'a> {
    pub status: Status,
    /// New handle or token, end of an applied write, volume size, else zero.
    pub value: u64,
    pub payload: &'a [u8],
}

impl Expected {
    /// Requests that can never change a volume.
    pub fn for_request(r: &Request<'_>) -> Option<Self> {
        let allowed = match r.op {
            Op::Open => !OpenArgs::unpack(r.offset)?.mutating(),
            Op::Read => r.length as usize <= MAX_READ,
            Op::List | Op::Info | Op::Volume | Op::Name => true,
            Op::Close | Op::Cleanup => r.handle != ROOT,
            _ => false,
        };
        allowed.then(|| Self::new(r))
    }

    /// Only a kernel-originated request on an explicitly writable binding may
    /// extend the ordinary read-only protocol.
    pub fn for_view(r: &Request<'_>, writable: bool) -> Option<Self> {
        let allowed = writable
            && match r.op {
                Op::Open | Op::Flush => true,
                Op::Write | Op::WritePart | Op::WriteBack => {
                    r.handle != ROOT && r.length as usize <= MAX_WRITE
                }
                Op::BeginWrite => r.handle != ROOT && r.write_size().is_some(),
                Op::Truncate | Op::SetInfo | Op::Move | Op::Replace | Op::Disposition => {
                    r.handle != ROOT
                }
                _ => false,
            };
        if allowed {
            Some(Self::new(r))
        } else {
            Self::for_request(r)
        }
    }

    fn new(r: &Request<'_>) -> Self {
        Self {
            session: r.session,
            sequence: r.sequence,
            op: r.op,
            limit: match (r.op, ListArgs::unpack(r.offset)) {
                (Op::List, Some(args)) => args.capacity as usize,
                _ => r.length as usize,
            },
        }
    }

    pub fn header(&self, out: &mut [u8], status: Status, value: u64) -> Option<()> {
        let h = out.get_mut(..HEADER)?;
        h[..2].copy_from_slice(&VERSION.to_le_bytes());
        h[2..4].copy_from_slice(&(self.op as u16).to_le_bytes());
        h[4..8].copy_from_slice(&(status as u32).to_le_bytes());
        h[8..16].copy_from_slice(&self.session.to_le_bytes());
        h[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        h[24..32].copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    pub fn decode<'a>(&self, bytes: &'a [u8]) -> Option<Reply<'a>> {
        if bytes.len() > FRAME {
            return None;
        }
        let h = bytes.get(..HEADER)?;
        if h[..2] != VERSION.to_le_bytes()
            || h[2..4] != (self.op as u16).to_le_bytes()
            || h[8..16] != self.session.to_le_bytes()
            || h[16..24] != self.sequence.to_le_bytes()
        {
            return None;
        }
        let status = match u32::from_le_bytes(h[4..8].try_into().ok()?) {
            0 => Status::Ok,
            1 => Status::Missing,
            2 => Status::Invalid,
            3 => Status::Unsupported,
            4 => Status::Io,
            5 => Status::Exists,
            6 => Status::NoSpace,
            7 => Status::ReadOnly,
            8 => Status::NotDir,
            9 => Status::IsDir,
            10 => Status::NotEmpty,
            11 => Status::Pending,
            12 => Status::Sharing,
            13 => Status::CrossDevice,
            14 => Status::NoPath,
            15 => Status::BadName,
            16 => Status::Denied,
            17 => Status::NoMatch,
            18 => Status::End,
            19 => Status::TooSmall,
            _ => return None,
        };
        let value = u64::from_le_bytes(h[24..32].try_into().ok()?);
        let payload = &bytes[HEADER..];
        let valid = if status != Status::Ok {
            value == 0 && payload.is_empty()
        } else {
            match self.op {
                Op::Open => {
                    let (h, info) = payload.split_at_checked(NODE + 8)?;
                    value > ROOT
                        && matches!(h[0], OPENED | CREATED | EXISTS | DOES_NOT_EXIST)
                        && h[1..NODE] == [0; 7]
                        && h[NODE..] != [0; 8]
                        && FileInfo::decode(info).is_some()
                }
                Op::Close
                | Op::Cleanup
                | Op::Truncate
                | Op::WriteBack
                | Op::SetInfo
                | Op::Flush
                | Op::Move
                | Op::Replace
                | Op::Disposition => value == 0 && payload.is_empty(),
                Op::BeginWrite => value > ROOT && payload.is_empty(),
                Op::Write => {
                    value >= self.limit as u64 && value <= i64::MAX as u64 && payload.is_empty()
                }
                Op::WritePart => {
                    (value == 0 || value > MAX_WRITE as u64)
                        && value <= i64::MAX as u64
                        && payload.is_empty()
                }
                Op::Info => value == 0 && FileInfo::decode(payload).is_some(),
                Op::Name => value == 0 && payload.len().is_multiple_of(2),
                Op::Volume => {
                    let free = u64::from_le_bytes(payload.try_into().ok()?);
                    value > 0 && free <= value
                }
                Op::Read => value == 0 && payload.len() <= self.limit,
                Op::List => value == 0 && !payload.is_empty() && payload.len() <= self.limit,
            }
        };
        valid.then_some(Reply {
            status,
            value,
            payload,
        })
    }
}
