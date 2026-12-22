//! Lab-only, bounded fixture namespace. The service owns the filesystem.
//! Never accept a disk path or a user pointer as a transport buffer.
#![allow(non_upper_case_globals)]
mod open;
mod write;

use crate::queue::{files, rpc, serialized, writable};
use core::{mem::offset_of, ptr, slice};
use nixmount_protocol::{
    reply::{FileInfo, DIRECTORY, FILE, MAX_READ},
    request::{view_component as safe_name, Op, ROOT},
};
use open::{open, Access, CreateArgs};
use windows_sys::{
    Wdk::{
        Foundation::{FILE_OBJECT, IO_STACK_LOCATION, IRP},
        Storage::FileSystem::*,
        System::SystemServices::*,
    },
    Win32::{
        Foundation::*,
        Storage::FileSystem::{
            DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_EXECUTE, FILE_READ_DATA,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
            FILE_WRITE_DATA, FILE_WRITE_EA,
        },
    },
};

// This object serves files, not raw disk sectors. Windows uses its type to
// classify file handles, including FileStream opens from managed applications.
pub const TYPE: u32 = 0x0000_0008; // FILE_DEVICE_DISK_FILE_SYSTEM
type Result<T> = core::result::Result<T, NTSTATUS>;

#[derive(Clone, Copy)]
pub struct File {
    key: usize,
    session: u64,
    handle: u64,
    size: u64,
    dir: bool,
    info: FileInfo,
    access: Access,
    editable: bool,
    dirty: bool,
    target_dir: bool,
    pending: bool,
    cookie: Option<u64>,
    // Captured once per directory handle. A zero length means list all.
    filter: Option<Search>,
}
#[derive(Clone, Copy)]
struct Search {
    len: u8,
    name: [u8; 255],
}
impl Search {
    fn new(pattern: &[u16]) -> Result<Self> {
        let mut search = Self {
            len: 0,
            name: [0; 255],
        };
        if pattern.is_empty() || pattern == [42] {
            return Ok(search);
        }
        for &unit in pattern {
            if unit > 127 || search.len == 255 {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            search.name[search.len as usize] = unit as u8;
            search.len += 1;
        }
        if !safe_name(&search.name[..search.len as usize]) {
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(search)
    }
}
// Avoid iterator adapters that emit C++ EH personality references under MSVC CFG.
fn slot(table: &mut [File], key: usize) -> Option<&mut File> {
    let mut rest = table;
    while let Some((entry, tail)) = rest.split_first_mut() {
        if entry.key == key {
            return Some(entry);
        }
        rest = tail;
    }
    None
}
fn smaller(x: usize, y: usize) -> usize {
    if x < y {
        x
    } else {
        y
    }
}
impl File {
    pub(crate) fn occupied(&self) -> bool {
        self.key != 0
    }

    // Windows can reuse a FILE_OBJECT address immediately after close. Keep
    // only the remote handle in its slot until a passive dispatch can reap it.
    // An aligned non-null FILE_OBJECT can never have this key.
    const CLOSING: usize = usize::MAX;

    fn defer_close(key: usize) -> Option<u64> {
        files(|_, table| {
            let f = slot(table, key)?;
            f.key = Self::CLOSING;
            Some(f.session)
        })
    }

    fn drain(session: u64) -> Result<()> {
        loop {
            let pending = files(|id, table| {
                if id != session {
                    return None;
                }
                slot(table, Self::CLOSING).map(|f| core::mem::replace(f, Self::EMPTY))
            });
            let Some(f) = pending else { return Ok(()) };
            let result = if f.dirty { f.flush() } else { Ok(0) };
            let closed = f.close_checked();
            result?;
            closed?;
        }
    }
    pub const EMPTY: Self = Self {
        key: 0,
        session: 0,
        handle: 0,
        size: 0,
        dir: false,
        info: FileInfo {
            kind: DIRECTORY,
            object: ROOT,
            allocated: 0,
            links: 1,
            times: [0; 4],
        },
        access: Access::EMPTY,
        editable: false,
        dirty: false,
        target_dir: false,
        pending: false,
        cookie: None,
        filter: None,
    };
    fn close(self) {
        let _ = self.close_checked();
    }
    fn close_checked(self) -> Result<()> {
        if self.handle > ROOT {
            rpc(self.session, Op::Close, self.handle, 0, &[], &mut [])?;
        }
        Ok(())
    }
    fn find(key: usize) -> Result<Self> {
        files(|_, table| slot(table, key).copied().ok_or(STATUS_FILE_CLOSED))
    }
    fn attrs(self) -> u32 {
        let attr = if self.dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else if self.editable {
            FILE_ATTRIBUTE_NORMAL
        } else {
            0
        };
        if self.editable {
            attr
        } else {
            attr | FILE_ATTRIBUTE_READONLY
        }
    }
    fn refresh(&mut self) -> Result<()> {
        if self.handle == ROOT {
            return Ok(());
        }
        let mut buf = [0; FileInfo::SIZE];
        let (len, _) = rpc(self.session, Op::Info, self.handle, 0, &[], &mut buf)?;
        let info = FileInfo::decode(&buf).ok_or(STATUS_DATA_ERROR)?;
        if info.object == ROOT || (self.info.object != ROOT && self.info.object != info.object) {
            return Err(STATUS_DATA_ERROR);
        }
        self.info = info;
        self.dir = info.kind == DIRECTORY;
        self.size = if self.dir { 0 } else { len };
        Ok(())
    }
    fn child(self, name: &[u8], op: Op) -> Result<Self> {
        if !self.dir {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        if !safe_name(name) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let (handle, _) = rpc(self.session, op, self.handle, 0, name, &mut [])?;
        let mut child = Self {
            handle,
            info: Self::EMPTY.info,
            ..self
        };
        if let Err(e) = child.refresh() {
            child.close();
            return Err(e);
        }
        Ok(child)
    }
}

fn read(f: File, offset: i64, dst: &mut [u8]) -> Result<usize> {
    if f.access.rights & FILE_READ_DATA == 0 {
        return Err(STATUS_ACCESS_DENIED);
    }
    if f.dir {
        return Err(STATUS_FILE_IS_A_DIRECTORY);
    }
    if offset < 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let offset = offset as u64;
    if dst.is_empty() {
        return Ok(0);
    }
    if offset >= f.size {
        return Err(STATUS_END_OF_FILE);
    }
    let count = smaller(dst.len(), (f.size - offset) as usize);
    let mut done = 0;
    while done < count {
        let end = smaller(done + MAX_READ, count);
        let (_, n) = rpc(
            f.session,
            Op::Read,
            f.handle,
            offset + done as u64,
            &[],
            dst.get_mut(done..end).ok_or(STATUS_DATA_ERROR)?,
        )?;
        if n == 0 {
            return Err(STATUS_DATA_ERROR);
        }
        done = done.checked_add(n).ok_or(STATUS_DATA_ERROR)?;
        if done < end {
            break;
        }
    }
    Ok(done)
}

fn fit(dst: &mut [u8], size: usize) -> Result<&mut [u8]> {
    dst.get_mut(..size).ok_or(STATUS_BUFFER_TOO_SMALL)
}
fn utf16(dst: &mut [u8], name: &[u8]) {
    let mut chars = dst.as_chunks_mut::<2>().0.iter_mut();
    for &b in name {
        if let Some(c) = chars.next() {
            c[0] = b;
        }
    }
}
fn times(dst: &mut [u8], f: &File) {
    let mut chunks = dst.as_chunks_mut::<8>().0.iter_mut();
    for &time in &f.info.times {
        if let Some(chunk) = chunks.next() {
            *chunk = time.to_le_bytes();
        }
    }
}
fn query(mut f: File, class: i32, dst: &mut [u8], pos: i64) -> Result<usize> {
    if f.editable {
        f.refresh()?;
    }
    let len = f.size.to_le_bytes();
    let alloc = f.info.allocated.to_le_bytes();
    let attr = f.attrs().to_le_bytes();
    let standard = |b: &mut [u8]| -> Result<()> {
        let b = fit(b, 24)?;
        b[..8].copy_from_slice(&alloc);
        b[8..16].copy_from_slice(&len);
        b[16..20].copy_from_slice(&f.info.links.to_le_bytes());
        b[20] = f.pending as u8;
        b[21] = f.dir as u8;
        Ok(())
    };
    match class {
        FileBasicInformation => {
            let b = fit(dst, 40)?;
            times(b, &f);
            b[32..36].copy_from_slice(&attr);
            Ok(40)
        }
        FileStandardInformation => {
            standard(dst)?;
            Ok(24)
        }
        FileAttributeTagInformation => {
            fit(dst, 8)?[..4].copy_from_slice(&attr);
            Ok(8)
        }
        FileInternalInformation => {
            fit(dst, 8)?.copy_from_slice(&f.info.object.to_le_bytes());
            Ok(8)
        }
        FileEaInformation => {
            fit(dst, 4)?;
            Ok(4)
        }
        FilePositionInformation => {
            fit(dst, 8)?.copy_from_slice(&pos.to_le_bytes());
            Ok(8)
        }
        FileNetworkOpenInformation => {
            let b = fit(dst, 56)?;
            times(b, &f);
            b[32..40].copy_from_slice(&alloc);
            b[40..48].copy_from_slice(&len);
            b[48..52].copy_from_slice(&attr);
            Ok(56)
        }
        FileAllInformation => {
            let b = fit(dst, 100)?;
            times(b, &f);
            b[64..72].copy_from_slice(&f.info.object.to_le_bytes());
            b[76..80].copy_from_slice(&f.access.rights.to_le_bytes());
            b[32..36].copy_from_slice(&attr);
            b[80..88].copy_from_slice(&pos.to_le_bytes());
            standard(&mut b[40..64])?;
            Ok(100)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}
fn volume(f: File, class: i32, dst: &mut [u8]) -> Result<usize> {
    let label = b"NixMount";
    match class {
        FileFsDeviceInformation => {
            let b = fit(dst, 8)?;
            b[0] = 7; // FILE_DEVICE_DISK
            if !f.editable {
                b[4] = 2;
            } // FILE_READ_ONLY_DEVICE
            Ok(8)
        }
        FileFsAttributeInformation => {
            let b = fit(dst, 12 + label.len() * 2)?;
            let flags = if f.editable { 3u32 } else { 0x0008_0003u32 };
            b[..4].copy_from_slice(&flags.to_le_bytes());
            b[4] = 255;
            b[8] = (2 * label.len()) as u8;
            utf16(&mut b[12..], label);
            Ok(b.len())
        }
        FileFsSizeInformation | FileFsFullSizeInformation => {
            let mut bytes = [0; 8];
            let (total, _) = rpc(f.session, Op::Volume, ROOT, 0, &[], &mut bytes)?;
            let available = (u64::from_le_bytes(bytes) / 4096).to_le_bytes();
            let b = fit(dst, 24)?;
            b[..8].copy_from_slice(&(total / 4096).to_le_bytes());
            b[8..16].copy_from_slice(&available);
            let units = if class == FileFsFullSizeInformation {
                b[16..24].copy_from_slice(&available);
                &mut fit(dst, 32)?[24..32]
            } else {
                &mut b[16..24]
            };
            units[..4].copy_from_slice(&8u32.to_le_bytes());
            units[4..].copy_from_slice(&512u32.to_le_bytes());
            Ok(if class == FileFsFullSizeInformation {
                32
            } else {
                24
            })
        }
        FileFsVolumeInformation => {
            // The service exports no volume label. The fixed header includes
            // zero VolumeLabelLength and SupportsObjects fields.
            fit(dst, 18)?;
            Ok(18)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

// One entry per call is valid even without SL_RETURN_SINGLE_ENTRY. Never
// advance past an entry when the caller supplied too small an output buffer.
fn list(f: File, class: i32, restart: bool, pattern: &[u16], dst: &mut [u8]) -> Result<usize> {
    if !f.dir {
        return Err(STATUS_NOT_A_DIRECTORY);
    }
    let base = match class {
        FileDirectoryInformation => 64,
        FileFullDirectoryInformation => 68,
        FileBothDirectoryInformation => 94,
        FileIdBothDirectoryInformation => 104,
        FileIdFullDirectoryInformation => 80,
        FileNamesInformation => 12,
        _ => return Err(STATUS_INVALID_INFO_CLASS),
    };
    // Windows captures the first pattern, including across restarts. Do
    // not turn a repeated exact lookup into a wildcard enumeration.
    let search = match f.filter {
        Some(s) => s,
        None => {
            let s = Search::new(pattern)?;
            files(|id, t| {
                if id == f.session {
                    if let Some(e) = slot(t, f.key) {
                        e.filter = Some(s);
                    }
                }
            });
            s
        }
    };
    let mut cursor = if restart { Some(0) } else { f.cookie };
    // FindFirstFile expects FILE_NOT_FOUND for an empty initial search.
    // NO_MORE_FILES is reserved for a subsequent FindNextFile.
    let exhausted = if cursor == Some(0) {
        STATUS_NO_SUCH_FILE
    } else {
        STATUS_NO_MORE_FILES
    };
    for _ in 0..32 {
        let offset = cursor.ok_or(exhausted)?;
        let mut entry = [0; 257];
        let exact = search.len != 0;
        let name = if exact {
            cursor = None;
            &search.name[..search.len as usize]
        } else {
            let (next, n) = rpc(f.session, Op::List, f.handle, offset, &[], &mut entry)?;
            cursor = (next != 0).then_some(next);
            if n == 0 {
                return Err(exhausted);
            }
            let name = entry.get(2..n).ok_or(STATUS_DATA_ERROR)?;
            if !matches!(entry[0], FILE | DIRECTORY) || !safe_name(name) {
                continue;
            }
            name
        };
        if name.len() > 255 {
            return Err(STATUS_DATA_ERROR);
        }
        let size = base + name.len() * 2;
        let b = fit(dst, size)?;
        let len = (name.len() * 2) as u32;
        if exact || class != FileNamesInformation {
            let child = match f.child(name, Op::Open) {
                Err(STATUS_OBJECT_NAME_NOT_FOUND) if exact => return Err(exhausted),
                Err(STATUS_DELETE_PENDING) => continue,
                result => result?,
            };
            child.close();
            if class != FileNamesInformation {
                if class == FileIdBothDirectoryInformation {
                    fit(b, 104)?[96..104].copy_from_slice(&child.info.object.to_le_bytes());
                } else if class == FileIdFullDirectoryInformation {
                    fit(b, 80)?[72..80].copy_from_slice(&child.info.object.to_le_bytes());
                }
                let b = fit(b, 64)?;
                times(&mut b[8..40], &child);
                b[40..48].copy_from_slice(&child.size.to_le_bytes());
                b[48..56].copy_from_slice(&child.info.allocated.to_le_bytes());
                b[56..60].copy_from_slice(&child.attrs().to_le_bytes());
                b[60..64].copy_from_slice(&len.to_le_bytes());
            }
        }
        if class == FileNamesInformation {
            b[8..12].copy_from_slice(&len.to_le_bytes());
        }
        utf16(&mut b[base..], name);
        files(|id, t| {
            if id == f.session {
                if let Some(e) = slot(t, f.key) {
                    e.cookie = cursor
                }
            }
        });
        return Ok(size);
    }
    Err(STATUS_NOT_SUPPORTED)
}

// WDK POINTER_ALIGNMENT is omitted by windows-sys on x64. Use the checked
// offsets for the fields that follow the first ULONG.
#[repr(C)]
struct ReadArgs {
    len: u32,
    pad: u32,
    key: u32,
    flags: u32,
    offset: i64,
}
#[repr(C)]
struct SetArgs {
    len: u32,
    pad: u32,
    class: i32,
    pad2: u32,
    object: usize,
    replace: u8,
    advance_only: u8,
}
#[repr(C)]
struct QueryArgs {
    len: u32,
    pad: u32,
    class: i32,
}
const _: () = {
    assert!(offset_of!(ReadArgs, offset) == 16);
    assert!(offset_of!(QueryArgs, class) == 8);
    assert!(offset_of!(SetArgs, advance_only) == 25);
    assert!(offset_of!(SetArgs, object) == 16);
    assert!(offset_of!(FILE_OBJECT, FileName) == 0x58);
    assert!(offset_of!(FILE_OBJECT, CurrentByteOffset) == 0x68);
};

pub unsafe fn request(irp: *mut IRP, sp: *mut IO_STACK_LOCATION) -> Result<usize> {
    // SAFETY: Current stack location and file object live through completion.
    unsafe {
        let major = (*sp).MajorFunction as u32;
        let cleanup = matches!(major, IRP_MJ_CLEANUP | IRP_MJ_CLOSE);
        let key = (*sp).FileObject as usize;
        if key == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // Capture identity before queuing. A reconnect during the wait must
        // never redirect an old open to the replacement filesystem.
        let session = if cleanup {
            match File::defer_close(key) {
                Some(id) => id,
                None => return Ok(0),
            }
        } else {
            files(|id, _| id)
        };
        if KeGetCurrentIrql() != 0 || (*irp).Flags & IRP_PAGING_IO != 0 {
            return if cleanup {
                Ok(0)
            } else {
                Err(STATUS_INVALID_DEVICE_REQUEST)
            };
        }
        let result = serialized(|| {
            File::drain(session)?;
            if cleanup {
                Ok(0)
            } else {
                process(session, irp, sp)
            }
        });
        // A busy gate leaves the slot for the next passive request. Never
        // disconnect unrelated files just because one close couldn't wait.
        if cleanup && result == Err(STATUS_DEVICE_BUSY) {
            Ok(0)
        } else {
            result
        }
    }
}

unsafe fn process(session: u64, irp: *mut IRP, sp: *mut IO_STACK_LOCATION) -> Result<usize> {
    // SAFETY: the caller owns this IRP until completion. Only read parameters
    // corresponding to its major function. No METHOD_NEITHER user buffers.
    unsafe {
        let major = (*sp).MajorFunction as u32;
        let fo = (*sp).FileObject;
        if fo.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let key = fo as usize;
        if major == IRP_MJ_CREATE {
            let args = (&raw const (*sp).Parameters).cast::<CreateArgs>();
            let opts = (*args).options;
            if (*args).ea_len != 0 {
                return Err(STATUS_EAS_NOT_SUPPORTED);
            }
            if opts >> 24 != FILE_OPEN
                && (*args).attributes as u32
                    & !(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_DIRECTORY)
                    != 0
            {
                return Err(STATUS_NOT_SUPPORTED);
            }
            let sc = (*sp).Parameters.Create.SecurityContext;
            if sc.is_null() || !(*fo).RelatedFileObject.is_null() {
                return Err(STATUS_NOT_SUPPORTED);
            }
            let s = &(*fo).FileName;
            if !s.Length.is_multiple_of(2) || s.Length > s.MaximumLength || s.Length > 8192 {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            let path = if s.Length == 0 {
                &[][..]
            } else {
                if s.Buffer.is_null() {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                slice::from_raw_parts(s.Buffer, s.Length as usize / 2)
            };
            let access = Access {
                rights: (*sc).DesiredAccess,
                share: (*args).share as u32,
            };
            // An empty name opens the device itself. The I/O manager applies
            // a security change on that handle directly to the device object
            // and never sends IRP_MJ_SET_SECURITY. Only administrators may
            // hold such a handle, whatever the desktop grant allows.
            let device_security = path.is_empty() && access.rights & open::SECURITY_RIGHTS != 0;
            // A create disposition can change the namespace even when the
            // resulting handle requests only read access (CreateDirectory).
            // Check the effective subject captured for this specific open.
            if access.mutating(opts) || device_security {
                let state = (*sc).AccessState;
                if state.is_null() {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let subject = &(*state).SubjectSecurityContext;
                let token = if subject.ClientToken.is_null() {
                    subject.PrimaryToken
                } else {
                    if subject.ImpersonationLevel
                        < windows_sys::Win32::Security::SecurityImpersonation
                    {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    subject.ClientToken
                };
                if token.is_null() || SeTokenIsRestricted(token) {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if !SeTokenIsAdmin(token) {
                    if device_security {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    let mut id = LUID::default();
                    if SeQueryAuthenticationIdToken(token, &mut id) != STATUS_SUCCESS
                        || !crate::queue::console_writer(
                            session,
                            ((id.HighPart as u64) << 32) | u64::from(id.LowPart),
                        )
                    {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                }
            }
            let target_dir = (*sp).Flags as u32 & SL_OPEN_TARGET_DIRECTORY != 0;
            let n = open(session, key, path, opts, access, target_dir)?;
            let used = access.uses();
            (*fo).ReadAccess = used & FILE_SHARE_READ != 0;
            (*fo).WriteAccess = used & FILE_SHARE_WRITE != 0;
            (*fo).DeleteAccess = used & FILE_SHARE_DELETE != 0;
            (*fo).SharedRead = access.share & FILE_SHARE_READ != 0;
            (*fo).SharedWrite = access.share & FILE_SHARE_WRITE != 0;
            (*fo).SharedDelete = access.share & FILE_SHARE_DELETE != 0;
            return Ok(n);
        }
        let f = File::find(key)?;
        if f.session != session {
            return Err(STATUS_FILE_CLOSED);
        }
        let params = &raw const (*sp).Parameters;
        let len = match major {
            IRP_MJ_DIRECTORY_CONTROL if (*sp).MinorFunction as u32 == IRP_MN_QUERY_DIRECTORY => {
                (*sp).Parameters.QueryDirectory.Length
            }
            IRP_MJ_SET_SECURITY => return Err(STATUS_ACCESS_DENIED),
            IRP_MJ_FLUSH_BUFFERS => return f.flush(),
            IRP_MJ_WRITE | IRP_MJ_READ => (*params.cast::<ReadArgs>()).len,
            IRP_MJ_QUERY_INFORMATION | IRP_MJ_QUERY_VOLUME_INFORMATION | IRP_MJ_SET_INFORMATION => {
                (*params.cast::<QueryArgs>()).len
            }

            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        } as usize;
        if len == 0 {
            return if matches!(major, IRP_MJ_READ | IRP_MJ_WRITE) {
                Ok(0)
            } else {
                Err(STATUS_BUFFER_TOO_SMALL)
            };
        }
        let buf = (*irp).AssociatedIrp.SystemBuffer.cast::<u8>();
        if buf.is_null() || (*irp).Flags & IRP_BUFFERED_IO == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // These buffers are inputs. Never clear them or read beyond the
        // initialized prefix supplied by the I/O manager.
        if major == IRP_MJ_WRITE {
            let offset = (*params.cast::<ReadArgs>()).offset;
            let through =
                (*fo).Flags & FO_WRITE_THROUGH != 0 || (*sp).Flags as u32 & SL_WRITE_THROUGH != 0;
            // Bound work per dispatch before making any change. A successful
            // disk WriteFile must cover the entire buffer, even across frames.
            if len > nixmount_protocol::request::MAX_WRITE_REQUEST {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let (n, pos) = f.write(offset, slice::from_raw_parts(buf, len), through)?;
            if (*fo).Flags & FO_SYNCHRONOUS_IO != 0 {
                (*fo).CurrentByteOffset = pos;
            }
            return Ok(n);
        }
        if major == IRP_MJ_SET_INFORMATION {
            let args = params.cast::<SetArgs>();
            let class = (*args).class;
            if matches!(
                class,
                FileDispositionInformation | FileDispositionInformationEx
            ) {
                let pending = f.disposition(class, slice::from_raw_parts(buf, smaller(len, 4)))?;
                (*fo).DeletePending = pending;
                return Ok(0);
            }
            if matches!(class, FileRenameInformation | FileRenameInformationEx) {
                if len > 8192 + 24 {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                return f.rename(class, (*args).object, slice::from_raw_parts(buf, len));
            }
            let advance_only = class == FileEndOfFileInformation && (*args).advance_only != 0;
            return f.set(
                class,
                slice::from_raw_parts(buf, smaller(len, 40)),
                advance_only,
            );
        }
        // Kernel-owned buffered output. Initialize before borrowing, including
        // all padding; report only the bytes actually filled.
        let cap = if major == IRP_MJ_READ {
            smaller(len, nixmount_protocol::MAX_TRANSFER)
        } else {
            smaller(len, 1024)
        };
        ptr::write_bytes(buf, 0, cap);
        let dst = slice::from_raw_parts_mut(buf, cap);
        match major {
            IRP_MJ_READ => {
                let offset = (*params.cast::<ReadArgs>()).offset;
                let n = read(f, offset, dst)?;
                if (*fo).Flags & FO_SYNCHRONOUS_IO != 0 {
                    (*fo).CurrentByteOffset =
                        offset.checked_add(n as i64).ok_or(STATUS_DATA_ERROR)?
                }
                Ok(n)
            }
            IRP_MJ_QUERY_INFORMATION => query(
                f,
                (*params.cast::<QueryArgs>()).class,
                dst,
                (*fo).CurrentByteOffset,
            ),
            IRP_MJ_QUERY_VOLUME_INFORMATION => volume(f, (*params.cast::<QueryArgs>()).class, dst),
            _ => {
                let q = &(*sp).Parameters.QueryDirectory;
                let mut filter = &[][..];
                if f.filter.is_none() && !q.FileName.is_null() {
                    let pattern = &*q.FileName;
                    if pattern.Length != 0 {
                        if pattern.Length > pattern.MaximumLength
                            || !pattern.Length.is_multiple_of(2)
                            || pattern.Length > 510
                            || pattern.Buffer.is_null()
                        {
                            return Err(STATUS_OBJECT_NAME_INVALID);
                        }
                        filter = slice::from_raw_parts(pattern.Buffer, pattern.Length as usize / 2);
                    }
                }
                list(
                    f,
                    q.FileInformationClass,
                    (*sp).Flags as u32 & SL_RESTART_SCAN != 0,
                    filter,
                    dst,
                )
            }
        }
    }
}
