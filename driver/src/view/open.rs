//! Resolve one absolute Windows path. Check sharing before truncating an
//! existing file and check table capacity before creating a new one.
use super::*;
use windows_sys::Win32::Storage::FileSystem::{FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER};

// x64 WDK Create uses POINTER_ALIGNMENT for FileAttributes and EaLength.
#[repr(C)]
pub(super) struct CreateArgs {
    context: usize,
    pub options: u32,
    pad: u32,
    pub attributes: u16,
    pub share: u16,
    pad2: u32,
    pub ea_len: u32,
}
const _: () = {
    assert!(offset_of!(CreateArgs, options) == 8);
    assert!(offset_of!(CreateArgs, attributes) == 16);
    assert!(offset_of!(CreateArgs, share) == 18);
    assert!(offset_of!(CreateArgs, ea_len) == 24);
};

/// Includes ACCESS_SYSTEM_SECURITY, which guards the audit list.
pub(super) const SECURITY_RIGHTS: u32 = WRITE_DAC | WRITE_OWNER | 0x0100_0000;

#[derive(Clone, Copy)]
pub(super) struct Access {
    pub rights: u32,
    pub share: u32,
}

impl Access {
    pub(super) fn mutating(self, options: u32) -> bool {
        let writes = FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | DELETE
            | FILE_DELETE_CHILD
            | WRITE_DAC
            | WRITE_OWNER;
        options >> 24 != FILE_OPEN
            || self.rights & writes != 0
            || options & FILE_DELETE_ON_CLOSE != 0
    }
    pub const EMPTY: Self = Self {
        rights: 0,
        share: 0,
    };
    pub fn uses(self) -> u32 {
        let mut bits = 0;
        if self.rights & (FILE_READ_DATA | FILE_EXECUTE) != 0 {
            bits |= FILE_SHARE_READ;
        }
        if self.rights & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0 {
            bits |= FILE_SHARE_WRITE;
        }
        if self.rights & DELETE != 0 {
            bits |= FILE_SHARE_DELETE;
        }
        bits
    }
    fn conflicts(self, other: Self) -> bool {
        let a = self.uses();
        let b = other.uses();
        a != 0 && b != 0 && (a & !other.share != 0 || b & !self.share != 0)
    }
}

const OPENED: usize = 1;
const CREATED: usize = 2;
const OVERWRITTEN: usize = 3;
const FILE_EXISTS: usize = 4;
const FILE_DOES_NOT_EXIST: usize = 5;

fn lookup(
    mut parent: File,
    mut remaining: &[u16],
    disposition: u32,
    dir: bool,
) -> Result<(File, usize)> {
    if remaining.is_empty() {
        return if disposition == FILE_OPEN || disposition == FILE_OPEN_IF {
            Ok((parent, OPENED))
        } else {
            Err(STATUS_ACCESS_DENIED)
        };
    }
    for _ in 0..16 {
        let mut name = [0u8; 255];
        let mut n = 0;
        while let Some((&unit, tail)) = remaining.split_first() {
            if unit == 92 {
                break;
            }
            if unit > 127 || n >= name.len() {
                parent.close();
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            name[n] = unit as u8;
            n += 1;
            remaining = tail;
        }
        let part = &name[..n];
        if remaining.is_empty() {
            // SL_OPEN_TARGET_DIRECTORY requests the destination's parent.
            // Never create or truncate the leaf during this extra open.
            if parent.target_dir {
                let result = match parent.child(part, Op::Open) {
                    Ok(leaf) => {
                        leaf.close();
                        Ok((parent, FILE_EXISTS))
                    }
                    Err(STATUS_OBJECT_NAME_NOT_FOUND) => Ok((parent, FILE_DOES_NOT_EXIST)),
                    Err(e) => Err(e),
                };
                if result.is_err() {
                    parent.close();
                }
                return result;
            }
            let result = match parent.child(part, Op::Open) {
                Ok(file) if disposition == FILE_CREATE => {
                    file.close();
                    Err(STATUS_OBJECT_NAME_COLLISION)
                }
                Ok(file) => Ok((file, OPENED)),
                Err(STATUS_OBJECT_NAME_NOT_FOUND)
                    if matches!(disposition, FILE_CREATE | FILE_OPEN_IF | FILE_OVERWRITE_IF) =>
                {
                    parent
                        .child(part, if dir { Op::Mkdir } else { Op::Create })
                        .map(|f| (f, CREATED))
                }
                Err(e) => Err(e),
            };
            parent.close();
            return result;
        }
        let next = parent.child(part, Op::Open);
        parent.close();
        parent = match next {
            Ok(f) if f.dir => f,
            Ok(f) => {
                f.close();
                return Err(STATUS_OBJECT_PATH_NOT_FOUND);
            }
            Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_NOT_A_DIRECTORY) => {
                return Err(STATUS_OBJECT_PATH_NOT_FOUND);
            }
            Err(e) => return Err(e),
        };
        remaining = &remaining[1..];
    }
    parent.close();
    Err(STATUS_OBJECT_NAME_INVALID)
}

pub(super) fn open(
    session: u64,
    key: usize,
    path: &[u16],
    options: u32,
    access: Access,
    target_dir: bool,
) -> Result<usize> {
    if session == 0 {
        return Err(STATUS_DEVICE_NOT_CONNECTED);
    }
    let editable = writable(session);
    let disposition = options >> 24;
    let dir = options & FILE_DIRECTORY_FILE != 0;
    let regular = options & FILE_NON_DIRECTORY_FILE != 0;
    let overwrite = matches!(disposition, FILE_OVERWRITE | FILE_OVERWRITE_IF);
    if !editable && access.mutating(options) {
        return Err(STATUS_MEDIA_WRITE_PROTECTED);
    }
    // CopyFile and the Shell request WRITE_DAC on writable destinations,
    // including an existing directory just created during a recursive copy.
    // The device ACL controls the open. Setting security remains unsupported.
    // Reject supersede, delete-on-close, WRITE_OWNER and generic access.
    if !matches!(
        disposition,
        FILE_OPEN | FILE_OPEN_IF | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    ) || options & (FILE_OPEN_BY_FILE_ID | FILE_DELETE_ON_CLOSE) != 0
        || access.rights & (0xf200_0000 | WRITE_OWNER) != 0
        || (access.rights & WRITE_DAC != 0 && access.rights & FILE_WRITE_DATA == 0)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if dir && (regular || overwrite) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if overwrite && access.rights & FILE_WRITE_DATA == 0 {
        return Err(STATUS_ACCESS_DENIED);
    }
    let path = path.strip_prefix(&[92]).unwrap_or(path);
    let trailing = path.ends_with(&[92]);
    if trailing && (regular || (!dir && disposition != FILE_OPEN)) {
        return Err(STATUS_NOT_A_DIRECTORY);
    }
    let path = path.strip_suffix(&[92]).unwrap_or(path);
    if target_dir && (!editable || disposition != FILE_OPEN || trailing || path.is_empty()) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    // Dispatch is serialized across this preflight, lookup and publication.
    files(|id, t| {
        if id != session {
            return Err(STATUS_DEVICE_NOT_CONNECTED);
        }
        if slot(t, 0).is_none() {
            return Err(STATUS_TOO_MANY_OPENED_FILES);
        }
        Ok(())
    })?;
    let root = File {
        key,
        session,
        handle: ROOT,
        dir: true,
        cookie: Some(0),
        editable,
        access,
        target_dir,
        ..File::EMPTY
    };
    let (mut file, mut result) = lookup(root, path, disposition, dir)?;
    let mut publish = || {
        if disposition == FILE_OPEN && access.rights & WRITE_DAC != 0 && !file.dir {
            return Err(STATUS_NOT_SUPPORTED);
        }
        if file.dir && !target_dir && (regular || overwrite) {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if !file.dir && (dir || trailing) {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        files(|id, t| {
            if id != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            for existing in t {
                if existing.key != 0
                    && existing.info.object == file.info.object
                    && access.conflicts(existing.access)
                {
                    return Err(STATUS_SHARING_VIOLATION);
                }
            }
            Ok(())
        })?;
        if result == CREATED {
            file.dirty = true;
        } else if overwrite {
            file.resize(0)?;
            file.dirty = true;
            result = OVERWRITTEN;
        }
        files(|id, t| {
            if id != session {
                return Err(STATUS_DEVICE_NOT_CONNECTED);
            }
            *slot(t, 0).ok_or(STATUS_TOO_MANY_OPENED_FILES)? = file;
            Ok(result)
        })
    };
    let result = publish();
    if result.is_err() {
        file.close();
    }
    result
}
