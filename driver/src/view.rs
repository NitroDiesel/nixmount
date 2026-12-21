//! Lab-only, bounded read-only namespace. The service owns the filesystem.
//! Never accept a disk path or a user pointer as a transport buffer.
#![allow(non_upper_case_globals)]
use crate::queue::{files, rpc, serialized};
use core::{mem::offset_of, ptr, slice};
use nixmount_protocol::{
    reply::{DIRECTORY, FILE, MAX_READ},
    request::{component, Op, ROOT},
};
use windows_sys::{
    Wdk::{
        Foundation::{FILE_OBJECT, IO_STACK_LOCATION, IRP},
        Storage::FileSystem::*,
        System::SystemServices::*,
    },
    Win32::Foundation::*,
};

pub const TYPE: u32 = 0x8338;
type Result<T> = core::result::Result<T, NTSTATUS>;

#[derive(Clone, Copy)]
pub struct File {
    key: usize,
    session: u64,
    handle: u64,
    size: u64,
    dir: bool,
    cookie: Option<u64>,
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
    pub const EMPTY: Self = Self {
        key: 0,
        session: 0,
        handle: 0,
        size: 0,
        dir: false,
        cookie: None,
    };
    fn close(self) {
        if self.handle > ROOT {
            let _ = rpc(self.session, Op::Close, self.handle, 0, &[], &mut []);
        }
    }
    fn find(key: usize) -> Result<Self> {
        files(|_, table| slot(table, key).copied().ok_or(STATUS_FILE_CLOSED))
    }
    fn attrs(self) -> u32 {
        if self.dir {
            0x11
        } else {
            1
        }
    }
    fn child(self, name: &[u8]) -> Result<Self> {
        if !self.dir {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        if !safe_name(name) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let (handle, _) = rpc(self.session, Op::Open, self.handle, 0, name, &mut [])?;
        let mut child = Self { handle, ..self };
        let mut kind = [0];
        match rpc(self.session, Op::Stat, handle, 0, &[], &mut kind) {
            Ok((len, _)) => {
                child.dir = kind[0] == DIRECTORY;
                child.size = if child.dir { 0 } else { len };
                Ok(child)
            }
            Err(e) => {
                child.close();
                Err(e)
            }
        }
    }
}

// Start with exact, representable single-byte names. No aliases, alternate
// streams, lossy conversion or traversal through symlinks.
fn safe_name(name: &[u8]) -> bool {
    for &b in name {
        if !(32..=126).contains(&b) || matches!(b, b'?' | b'*' | b'<' | b'>' | b'|' | b'"') {
            return false;
        }
    }
    component(name) && !matches!(name.last(), Some(b' ' | b'.'))
}
fn open(session: u64, key: usize, path: &[u16], options: u32, access: u32) -> Result<usize> {
    // Reject write, append, delete, owner/ACL changes and non-open dispositions.
    if options >> 24 != FILE_OPEN
        || options & (FILE_DELETE_ON_CLOSE | FILE_OPEN_BY_FILE_ID) != 0
        || access & (0x0000_0156 | 0x000d_0000 | 0x5000_0000) != 0
    {
        return Err(STATUS_MEDIA_WRITE_PROTECTED);
    }
    if session == 0 {
        return Err(STATUS_DEVICE_NOT_CONNECTED);
    }
    let mut file = File {
        key,
        session,
        handle: ROOT,
        dir: true,
        cookie: Some(0),
        size: 0,
    };
    let path = path.strip_prefix(&[92]).unwrap_or(path);
    let path = path.strip_suffix(&[92]).unwrap_or(path);
    if !path.is_empty() {
        let mut remaining = path;
        for _ in 0..16 {
            let mut name = [0; 255];
            let mut n = 0;
            while let Some((&unit, tail)) = remaining.split_first() {
                if unit == 92 {
                    break;
                }
                if unit > 127 || n >= name.len() {
                    file.close();
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                name[n] = unit as u8;
                n += 1;
                remaining = tail;
            }
            let child = file.child(&name[..n]);
            file.close();
            file = child?;
            if remaining.is_empty() {
                break;
            }
            remaining = &remaining[1..];
            if remaining.is_empty() {
                file.close();
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
        }
        if !remaining.is_empty() {
            file.close();
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
    }
    if file.dir && options & FILE_NON_DIRECTORY_FILE != 0 {
        file.close();
        return Err(STATUS_FILE_IS_A_DIRECTORY);
    }
    if !file.dir && options & FILE_DIRECTORY_FILE != 0 {
        file.close();
        return Err(STATUS_NOT_A_DIRECTORY);
    }
    let result = files(|active, table| {
        if active != session {
            return Err(STATUS_DEVICE_NOT_CONNECTED);
        }
        let entry = slot(table, 0).ok_or(STATUS_TOO_MANY_OPENED_FILES)?;
        *entry = file;
        Ok(1) // FILE_OPENED
    });
    if result.is_err() {
        file.close()
    }
    result
}

fn read(f: File, offset: i64, dst: &mut [u8]) -> Result<usize> {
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
fn query(f: File, class: i32, dst: &mut [u8], pos: i64) -> Result<usize> {
    let len = f.size.to_le_bytes();
    let attr = f.attrs().to_le_bytes();
    let standard = |b: &mut [u8]| -> Result<()> {
        let b = fit(b, 24)?;
        b[..8].copy_from_slice(&len);
        b[8..16].copy_from_slice(&len);
        b[16] = 1;
        b[21] = f.dir as u8;
        Ok(())
    };
    match class {
        FileBasicInformation => {
            fit(dst, 40)?[32..36].copy_from_slice(&attr);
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
        FilePositionInformation => {
            fit(dst, 8)?.copy_from_slice(&pos.to_le_bytes());
            Ok(8)
        }
        FileNetworkOpenInformation => {
            let b = fit(dst, 56)?;
            b[32..40].copy_from_slice(&len);
            b[40..48].copy_from_slice(&len);
            b[48..52].copy_from_slice(&attr);
            Ok(56)
        }
        FileAllInformation => {
            let b = fit(dst, 100)?;
            b[32..36].copy_from_slice(&attr);
            b[80..88].copy_from_slice(&pos.to_le_bytes());
            standard(&mut b[40..64])?;
            Ok(100)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}
fn volume(class: i32, dst: &mut [u8]) -> Result<usize> {
    let label = b"NixMount";
    match class {
        FileFsDeviceInformation => {
            let b = fit(dst, 8)?;
            b[0] = 7; // FILE_DEVICE_DISK
            b[4] = 2; // FILE_READ_ONLY_DEVICE
            Ok(8)
        }
        FileFsAttributeInformation => {
            let b = fit(dst, 12 + label.len() * 2)?;
            b[..4].copy_from_slice(&0x0008_0003u32.to_le_bytes());
            b[4] = 255;
            b[8] = (2 * label.len()) as u8;
            utf16(&mut b[12..], label);
            Ok(b.len())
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
fn list(f: File, class: i32, restart: bool, dst: &mut [u8]) -> Result<usize> {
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
    let mut cursor = if restart { Some(0) } else { f.cookie };
    for _ in 0..32 {
        let offset = cursor.ok_or(STATUS_NO_MORE_FILES)?;
        let mut entry = [0; 257];
        let (next, n) = rpc(f.session, Op::List, f.handle, offset, &[], &mut entry)?;
        cursor = (next != 0).then_some(next);
        if n == 0 {
            return Err(STATUS_NO_MORE_FILES);
        }
        let name = entry.get(2..n).ok_or(STATUS_DATA_ERROR)?;
        if !matches!(entry[0], FILE | DIRECTORY) || !safe_name(name) {
            continue;
        }
        if name.len() > 255 {
            return Err(STATUS_DATA_ERROR);
        }
        let size = base + name.len() * 2;
        let b = fit(dst, size)?;
        let len = (name.len() * 2) as u32;
        if class == FileNamesInformation {
            b[8..12].copy_from_slice(&len.to_le_bytes());
        } else {
            let b = fit(b, 64)?;
            let child = f.child(name)?;
            b[40..48].copy_from_slice(&child.size.to_le_bytes());
            b[48..56].copy_from_slice(&child.size.to_le_bytes());
            b[56..60].copy_from_slice(&child.attrs().to_le_bytes());
            b[60..64].copy_from_slice(&len.to_le_bytes());
            child.close();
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
struct QueryArgs {
    len: u32,
    pad: u32,
    class: i32,
}
const _: () = {
    assert!(offset_of!(ReadArgs, offset) == 16);
    assert!(offset_of!(QueryArgs, class) == 8);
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
            match File::find(key) {
                Ok(f) => f.session,
                Err(_) => return Ok(0),
            }
        } else {
            files(|id, _| id)
        };
        if KeGetCurrentIrql() != 0 || (*irp).Flags & IRP_PAGING_IO != 0 {
            return if cleanup {
                process(session, irp, sp)
            } else {
                Err(STATUS_INVALID_DEVICE_REQUEST)
            };
        }
        serialized(session, cleanup, || process(session, irp, sp))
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
        if major == IRP_MJ_CLOSE || major == IRP_MJ_CLEANUP {
            let old = files(|_, t| slot(t, key).map(|e| core::mem::replace(e, File::EMPTY)));
            if let Some(f) = old {
                if KeGetCurrentIrql() == 0 {
                    f.close()
                }
            }
            return Ok(0);
        }
        if major == IRP_MJ_CREATE {
            let opts = (*sp).Parameters.Create.Options;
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
            return open(session, key, path, opts, (*sc).DesiredAccess);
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
            IRP_MJ_READ => (*sp).Parameters.Read.Length,
            IRP_MJ_QUERY_INFORMATION | IRP_MJ_QUERY_VOLUME_INFORMATION => {
                (*params.cast::<QueryArgs>()).len
            }
            IRP_MJ_WRITE | IRP_MJ_SET_INFORMATION => return Err(STATUS_MEDIA_WRITE_PROTECTED),
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        } as usize;
        if len == 0 {
            return if major == IRP_MJ_READ {
                Ok(0)
            } else {
                Err(STATUS_BUFFER_TOO_SMALL)
            };
        }
        let buf = (*irp).AssociatedIrp.SystemBuffer.cast::<u8>();
        if buf.is_null() || (*irp).Flags & IRP_BUFFERED_IO == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // Kernel-owned buffered output. Initialize before borrowing, including
        // all padding; report only the bytes actually filled.
        let cap = if major == IRP_MJ_READ {
            smaller(len, 65536)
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
            IRP_MJ_QUERY_VOLUME_INFORMATION => volume((*params.cast::<QueryArgs>()).class, dst),
            _ => {
                let q = &(*sp).Parameters.QueryDirectory;
                if !q.FileName.is_null() {
                    let pattern = &*q.FileName;
                    if pattern.Length != 0
                        && (pattern.Length != 2
                            || pattern.Buffer.is_null()
                            || *pattern.Buffer != 42)
                    {
                        return Err(STATUS_NOT_SUPPORTED);
                    }
                }
                list(
                    f,
                    q.FileInformationClass,
                    (*sp).Flags as u32 & SL_RESTART_SCAN != 0,
                    dst,
                )
            }
        }
    }
}
