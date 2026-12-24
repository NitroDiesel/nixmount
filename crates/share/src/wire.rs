//! SMB 3.1.1 messages as Windows' client sends them ([MS-SMB2] section 2.2). Everything here is
//! pure and checks every offset, because the bytes come from any program on this PC. Lengths are
//! bounded by the frame, which the connection has already limited.

pub const HEADER: usize = 64;
/// The largest read, write or listing, and so also what one request can make the server hold.
pub const MAX_IO: usize = 1 << 20;
/// Before anyone has logged in, a message holds a negotiation or a login token.
pub const MAX_EARLY_FRAME: usize = 64 * 1024;
pub const MAX_FRAME: usize = MAX_IO + 64 * 1024;
/// Messages joined in one frame. Windows sends up to about five.
pub const MAX_CHAIN: usize = 16;
/// Ranges in one lock request. Windows sends one.
const MAX_LOCKS: usize = 64;

pub const NEGOTIATE: u16 = 0;
pub const SESSION_SETUP: u16 = 1;
pub const CANCEL: u16 = 12;
pub const READ: u16 = 8;
pub const LIST: u16 = 14;
pub const WATCH: u16 = 15;
pub const QUERY: u16 = 16;

pub const FROM_SERVER: u32 = 1;
pub const ASYNC: u32 = 2;
pub const RELATED: u32 = 4;
pub const SIGNED: u32 = 8;

/// The message breaks the rules of the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;
type Result<T> = std::result::Result<T, Malformed>;

fn bytes(m: &[u8], at: usize, n: usize) -> Result<&[u8]> {
    m.get(at..at.checked_add(n).ok_or(Malformed)?).ok_or(Malformed)
}

fn array<const N: usize>(m: &[u8], at: usize) -> Result<[u8; N]> {
    bytes(m, at, N)?.try_into().map_err(|_| Malformed)
}

pub fn u16_at(m: &[u8], at: usize) -> Result<u16> {
    array(m, at).map(u16::from_le_bytes)
}

pub fn u32_at(m: &[u8], at: usize) -> Result<u32> {
    array(m, at).map(u32::from_le_bytes)
}

pub fn u64_at(m: &[u8], at: usize) -> Result<u64> {
    array(m, at).map(u64::from_le_bytes)
}

fn units(b: &[u8]) -> Result<Vec<u16>> {
    match b.as_chunks::<2>() {
        (pairs, []) => Ok(pairs.iter().map(|p| u16::from_le_bytes(*p)).collect()),
        _ => Err(Malformed),
    }
}

/// A buffer the message points to. It must lie behind the fixed part.
fn tail(m: &[u8], fixed: usize, at: usize, n: usize) -> Result<&[u8]> {
    match n {
        0 => Ok(&[]),
        _ if at < HEADER + fixed => Err(Malformed),
        _ => bytes(m, at, n),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub charge: u16,
    pub command: u16,
    pub credits: u16,
    pub flags: u32,
    pub message: u64,
    /// The tree, or half of the async number of a cancel request.
    pub tree: u32,
    pub async_id: u64,
    pub session: u64,
    pub signature: [u8; 16],
}

/// Splits a frame into its joined messages, each with its header.
pub fn split(frame: &[u8]) -> Result<Vec<(Header, std::ops::Range<usize>)>> {
    let mut all = vec![];
    let mut at = 0;
    loop {
        let m = frame.get(at..).ok_or(Malformed)?;
        if m.len() < HEADER || m[..4] != *b"\xfeSMB" || u16_at(m, 4)? != 64 || all.len() == MAX_CHAIN {
            return Err(Malformed);
        }
        let next = u32_at(m, 20)? as usize;
        let len = if next == 0 { m.len() } else { next };
        if len > m.len() || (next != 0 && (next < HEADER || !next.is_multiple_of(8))) {
            return Err(Malformed);
        }
        let h = Header {
            charge: u16_at(m, 6)?,
            command: u16_at(m, 12)?,
            credits: u16_at(m, 14)?,
            flags: u32_at(m, 16)?,
            message: u64_at(m, 24)?,
            tree: u32_at(m, 36)?,
            async_id: u64_at(m, 32)?,
            session: u64_at(m, 40)?,
            signature: array(m, 48)?,
        };
        if h.flags & FROM_SERVER != 0 || (h.flags & RELATED != 0 && all.is_empty()) {
            return Err(Malformed);
        }
        all.push((h, at..at + len));
        if next == 0 {
            return Ok(all);
        }
        at += next;
    }
}

/// The SMB 1 message with which Windows looks for a newer version. Nothing else of SMB 1 is known.
pub fn is_old_hello(m: &[u8]) -> bool {
    let dialects = m.strip_prefix(b"\xffSMB\x72").and_then(|m| m.get(30..)).unwrap_or_default();
    m.get(32) == Some(&0) && dialects.split_inclusive(|b| *b == 0).any(|d| d == b"\x02SMB 2.???\0")
}

#[derive(Debug, PartialEq, Eq)]
pub struct Negotiate {
    /// SMB 3.1.1 with SHA-512, the only one this server speaks, was offered.
    pub usable: bool,
    /// AES-GMAC signatures were offered. AES-CMAC always works.
    pub gmac: bool,
    /// The client said which signatures it knows and expects an answer to that.
    pub signing: bool,
}

pub fn negotiate(m: &[u8]) -> Result<Negotiate> {
    let b = m.get(HEADER..).ok_or(Malformed)?;
    if u16_at(b, 0)? != 36 {
        return Err(Malformed);
    }
    let dialects = units(bytes(b, 36, u16_at(b, 2)? as usize * 2)?)?;
    let mut n = Negotiate { usable: false, gmac: false, signing: false };
    if !dialects.contains(&0x311) {
        return Ok(n);
    }
    let mut at = u32_at(b, 28)? as usize;
    let count = u16_at(b, 32)?;
    if at < HEADER + 36 || count > 32 {
        return Err(Malformed);
    }
    for i in 0..count {
        if i > 0 {
            at = at.checked_next_multiple_of(8).ok_or(Malformed)?;
        }
        let (kind, len) = (u16_at(m, at)?, u16_at(m, at + 2)? as usize);
        let data = bytes(m, at + 8, len)?;
        match kind {
            // Integrity of the login: the hash, always SHA-512.
            1 => n.usable |= units(bytes(data, 4, u16_at(data, 0)? as usize * 2)?)?.contains(&1),
            8 => {
                let known = units(bytes(data, 2, u16_at(data, 0)? as usize * 2)?)?;
                (n.signing, n.gmac) = (true, known.contains(&2));
                // One of the two that belong to this dialect has to be there.
                if !n.gmac && !known.contains(&1) {
                    return Err(Malformed);
                }
            }
            _ => {}
        }
        at += 8 + len;
    }
    Ok(n)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Setup<'a> {
    /// Wants to add this connection to a login made on another one.
    pub binding: bool,
    pub token: &'a [u8],
}

pub fn setup(m: &[u8]) -> Result<Setup<'_>> {
    let b = m.get(HEADER..).ok_or(Malformed)?;
    if u16_at(b, 0)? != 25 || b.len() < 24 {
        return Err(Malformed);
    }
    Ok(Setup { binding: b[2] & 1 != 0, token: tail(m, 24, u16_at(b, 12)?.into(), u16_at(b, 14)?.into())? })
}

pub type FileId = [u8; 16];

#[derive(Debug, PartialEq, Eq)]
pub struct Create<'a> {
    pub access: u32,
    pub attributes: u32,
    pub share: u32,
    pub disposition: u32,
    pub options: u32,
    pub name: Vec<u16>,
    pub contexts: Vec<(&'a [u8], &'a [u8])>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Range {
    pub offset: u64,
    pub length: u64,
    pub flags: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Logoff,
    TreeConnect { path: Vec<u16> },
    TreeDisconnect,
    Create(Create<'a>),
    Close { file: FileId, attributes: bool },
    Flush { file: FileId },
    Read { file: FileId, offset: u64, length: usize, minimum: usize },
    Write { file: FileId, offset: u64, data: &'a [u8], through: bool },
    Lock { file: FileId, ranges: Vec<Range> },
    Ioctl { code: u32 },
    Echo,
    List { file: FileId, class: u8, flags: u8, pattern: &'a [u8], length: usize },
    Watch { file: FileId, tree: bool, filter: u32, length: usize },
    Query { file: FileId, kind: u8, class: u8, length: usize },
    Set { file: FileId, kind: u8, class: u8, data: &'a [u8] },
}

impl Command<'_> {
    /// How much data the request or its answer may carry, which its credits have to cover.
    pub fn weight(&self) -> usize {
        match self {
            Command::Read { length, .. } | Command::List { length, .. } | Command::Watch { length, .. } | Command::Query { length, .. } => *length,
            Command::Write { data, .. } | Command::Set { data, .. } => data.len(),
            _ => 0,
        }
    }
}

/// None for a command that this server doesn't have. `m` is one message with its header.
pub fn command(command: u16, m: &[u8]) -> Result<Option<Command<'_>>> {
    let b = m.get(HEADER..).ok_or(Malformed)?;
    let size = |n: u16| if u16_at(b, 0)? == n && b.len() >= n as usize & !1 { Ok(()) } else { Err(Malformed) };
    Ok(Some(match command {
        2 => size(4).map(|()| Command::Logoff)?,
        3 => {
            size(9)?;
            Command::TreeConnect { path: units(tail(m, 8, u16_at(b, 4)?.into(), u16_at(b, 6)?.into())?)? }
        }
        4 => size(4).map(|()| Command::TreeDisconnect)?,
        5 => {
            size(57)?;
            Command::Create(Create {
                access: u32_at(b, 24)?,
                attributes: u32_at(b, 28)?,
                share: u32_at(b, 32)?,
                disposition: u32_at(b, 36)?,
                options: u32_at(b, 40)?,
                name: units(tail(m, 56, u16_at(b, 44)?.into(), u16_at(b, 46)?.into())?)?,
                contexts: contexts(tail(m, 56, u32_at(b, 48)? as usize, u32_at(b, 52)? as usize)?)?,
            })
        }
        6 => {
            size(24)?;
            Command::Close { file: array(b, 8)?, attributes: u16_at(b, 2)? & 1 != 0 }
        }
        7 => {
            size(24)?;
            Command::Flush { file: array(b, 8)? }
        }
        8 => {
            size(49)?;
            Command::Read { length: u32_at(b, 4)? as usize, offset: u64_at(b, 8)?, file: array(b, 16)?, minimum: u32_at(b, 32)? as usize }
        }
        9 => {
            size(49)?;
            let data = tail(m, 48, u16_at(b, 2)?.into(), u32_at(b, 4)? as usize)?;
            Command::Write { data, offset: u64_at(b, 8)?, file: array(b, 16)?, through: u32_at(b, 44)? & 1 != 0 }
        }
        10 => {
            size(48)?;
            let count = u16_at(b, 2)? as usize;
            if count == 0 || count > MAX_LOCKS {
                return Err(Malformed);
            }
            let range = |i: usize| {
                let at = 24 + i * 24;
                Ok(Range { offset: u64_at(b, at)?, length: u64_at(b, at + 8)?, flags: u32_at(b, at + 16)? })
            };
            Command::Lock { file: array(b, 8)?, ranges: (0..count).map(range).collect::<Result<_>>()? }
        }
        11 => {
            size(57)?;
            Command::Ioctl { code: u32_at(b, 4)? }
        }
        13 => size(4).map(|()| Command::Echo)?,
        14 => {
            size(33)?;
            let pattern = tail(m, 32, u16_at(b, 24)?.into(), u16_at(b, 26)?.into())?;
            if !pattern.len().is_multiple_of(2) {
                return Err(Malformed);
            }
            Command::List { class: b[2], flags: b[3], file: array(b, 8)?, pattern, length: u32_at(b, 28)? as usize }
        }
        15 => {
            size(32)?;
            Command::Watch { tree: u16_at(b, 2)? & 1 != 0, length: u32_at(b, 4)? as usize, file: array(b, 8)?, filter: u32_at(b, 24)? }
        }
        16 => {
            size(41)?;
            Command::Query { kind: b[2], class: b[3], length: u32_at(b, 4)? as usize, file: array(b, 24)? }
        }
        17 => {
            size(33)?;
            let data = tail(m, 32, u16_at(b, 8)?.into(), u32_at(b, 4)? as usize)?;
            Command::Set { kind: b[2], class: b[3], data, file: array(b, 16)? }
        }
        _ => return Ok(None),
    }))
}

/// Name and data of each create context.
fn contexts(mut b: &[u8]) -> Result<Vec<(&[u8], &[u8])>> {
    let mut all = vec![];
    while !b.is_empty() {
        if all.len() == 32 {
            return Err(Malformed);
        }
        let next = u32_at(b, 0)? as usize;
        let name = bytes(b, u16_at(b, 4)?.into(), u16_at(b, 6)?.into())?;
        let data = match u32_at(b, 12)? as usize {
            0 => &[][..],
            n => bytes(b, u16_at(b, 10)?.into(), n)?,
        };
        all.push((name, data));
        if next == 0 {
            break;
        }
        if next < 16 || !next.is_multiple_of(8) {
            return Err(Malformed);
        }
        b = b.get(next..).ok_or(Malformed)?;
    }
    Ok(all)
}

/// The new path and whether an existing file may be replaced, from FILE_RENAME_INFORMATION.
pub fn rename(b: &[u8]) -> Result<(Vec<u16>, u32)> {
    let name = units(bytes(b, 20, u32_at(b, 16)? as usize)?)?;
    // A directory handle cannot be named over the network.
    if u64_at(b, 8)? != 0 {
        return Err(Malformed);
    }
    Ok((name, u32_at(b, 0)?))
}
