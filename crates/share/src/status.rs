//! The NTSTATUS values this server answers with.
use nixmount_protocol::reply::Status;

pub const SUCCESS: u32 = 0;
pub const PENDING: u32 = 0x103;
pub const NOTIFY_CLEANUP: u32 = 0x10b;
pub const NOTIFY_ENUM_DIR: u32 = 0x10c;
pub const BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const NO_MORE_FILES: u32 = 0x8000_0006;
pub const INVALID_INFO_CLASS: u32 = 0xc000_0003;
pub const INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
pub const INVALID_PARAMETER: u32 = 0xc000_000d;
pub const NO_SUCH_FILE: u32 = 0xc000_000f;
pub const INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
pub const END_OF_FILE: u32 = 0xc000_0011;
pub const MORE_PROCESSING_REQUIRED: u32 = 0xc000_0016;
pub const ACCESS_DENIED: u32 = 0xc000_0022;
pub const BUFFER_TOO_SMALL: u32 = 0xc000_0023;
pub const OBJECT_NAME_INVALID: u32 = 0xc000_0033;
pub const OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
pub const OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
pub const OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
pub const SHARING_VIOLATION: u32 = 0xc000_0043;
pub const EAS_NOT_SUPPORTED: u32 = 0xc000_004f;
pub const FILE_LOCK_CONFLICT: u32 = 0xc000_0054;
pub const LOCK_NOT_GRANTED: u32 = 0xc000_0055;
pub const DELETE_PENDING: u32 = 0xc000_0056;
pub const PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;
pub const LOGON_FAILURE: u32 = 0xc000_006d;
pub const INTERNAL_ERROR: u32 = 0xc000_00e5;
pub const RANGE_NOT_LOCKED: u32 = 0xc000_007e;
pub const DISK_FULL: u32 = 0xc000_007f;
pub const INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
pub const MEDIA_WRITE_PROTECTED: u32 = 0xc000_00a2;
pub const FILE_IS_A_DIRECTORY: u32 = 0xc000_00ba;
pub const NOT_SUPPORTED: u32 = 0xc000_00bb;
pub const NETWORK_NAME_DELETED: u32 = 0xc000_00c9;
pub const BAD_NETWORK_NAME: u32 = 0xc000_00cc;
pub const NOT_SAME_DEVICE: u32 = 0xc000_00d4;
pub const DIRECTORY_NOT_EMPTY: u32 = 0xc000_0101;
pub const NOT_A_DIRECTORY: u32 = 0xc000_0103;
pub const CANNOT_DELETE: u32 = 0xc000_0121;
pub const CANCELLED: u32 = 0xc000_0120;
pub const FILE_CLOSED: u32 = 0xc000_0128;
pub const IO_DEVICE_ERROR: u32 = 0xc000_0185;
pub const FS_DRIVER_REQUIRED: u32 = 0xc000_019c;
pub const USER_SESSION_DELETED: u32 = 0xc000_0203;

/// What Windows makes of a refusal by the volume. The driver answers the same.
pub fn of(s: Status) -> u32 {
    match s {
        Status::Ok => SUCCESS,
        Status::Missing => OBJECT_NAME_NOT_FOUND,
        Status::Invalid => INVALID_PARAMETER,
        Status::Unsupported => NOT_SUPPORTED,
        Status::Io => IO_DEVICE_ERROR,
        Status::Exists => OBJECT_NAME_COLLISION,
        Status::NoSpace => DISK_FULL,
        Status::ReadOnly => MEDIA_WRITE_PROTECTED,
        Status::NotDir => NOT_A_DIRECTORY,
        Status::IsDir => FILE_IS_A_DIRECTORY,
        Status::NotEmpty => DIRECTORY_NOT_EMPTY,
        Status::Pending => DELETE_PENDING,
        Status::Sharing => SHARING_VIOLATION,
        Status::CrossDevice => NOT_SAME_DEVICE,
        Status::NoPath => OBJECT_PATH_NOT_FOUND,
        Status::BadName => OBJECT_NAME_INVALID,
        Status::Denied => ACCESS_DENIED,
        Status::NoMatch => NO_SUCH_FILE,
        Status::End => NO_MORE_FILES,
        Status::TooSmall => BUFFER_TOO_SMALL,
    }
}
