//! The lab volume that the drive letter names. Windows opens a file on it by
//! handing the rest of the path to the file system device mounted there, which
//! is view.rs. The mount manager asks this device for its name, so Windows can
//! translate between device paths and drive letters. Running a program and
//! resolving a final path both depend on that.
use core::{mem::size_of, ptr};
use windows_sys::{
    core::w,
    Wdk::{
        Foundation::{DEVICE_OBJECT, IO_STACK_LOCATION, IRP},
        Storage::FileSystem::{IoAcquireVpbSpinLock, IoReleaseVpbSpinLock},
        System::SystemServices::{
            IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL, VPB_MOUNTED,
        },
    },
    Win32::Foundation::*,
};

/// FILE_DEVICE_DISK. The I/O manager gives such a device a volume parameter
/// block, which records the mounted file system.
pub const TYPE: u32 = 7;
pub const NAME: windows_sys::core::PCWSTR = w!("\\Device\\NixMountLabView");
const NAME_UNITS: usize = 23;
/// Windows identifies a file by volume serial number and file ID.
pub const SERIAL: u32 = u32::from_le_bytes(*b"NixM");

const QUERY_UNIQUE_ID: u32 = 0x4d_0000;
const QUERY_DEVICE_NAME: u32 = 0x4d_0008;

/// Mounts the file system for as long as the driver is loaded. Without this
/// Windows would offer the volume to every registered file system.
pub unsafe fn mount(volume: *mut DEVICE_OBJECT, files: *mut DEVICE_OBJECT) {
    // SAFETY: called before either device accepts requests.
    unsafe {
        let mut irql = 0;
        IoAcquireVpbSpinLock(&mut irql);
        let vpb = (*volume).Vpb;
        (*vpb).DeviceObject = files;
        (*vpb).SerialNumber = SERIAL;
        (*vpb).Flags |= VPB_MOUNTED as u16;
        (*vpb).ReferenceCount += 1;
        // The way back. Filter Manager follows it to name a file, and Windows
        // refuses to run a program that it cannot name.
        (*(*files).DeviceObjectExtension).Vpb = vpb;
        IoReleaseVpbSpinLock(irql);
    }
}

pub unsafe fn unmount(volume: *mut DEVICE_OBJECT) {
    // SAFETY: called at unload, when no file of the driver is open any more.
    unsafe {
        let mut irql = 0;
        IoAcquireVpbSpinLock(&mut irql);
        let vpb = (*volume).Vpb;
        (*vpb).Flags &= !(VPB_MOUNTED as u16);
        (*(*(*vpb).DeviceObject).DeviceObjectExtension).Vpb = ptr::null_mut();
        (*vpb).DeviceObject = ptr::null_mut();
        (*vpb).ReferenceCount -= 1;
        IoReleaseVpbSpinLock(irql);
    }
}

/// Only opens of the bare device that ask for no data access arrive here.
pub unsafe fn request(irp: *mut IRP, sp: *mut IO_STACK_LOCATION) -> NTSTATUS {
    // SAFETY: a live IRP and its current stack location, completed once.
    unsafe {
        match (*sp).MajorFunction as u32 {
            IRP_MJ_CREATE => crate::complete(irp, crate::view::open_device(sp), 0),
            IRP_MJ_CLEANUP | IRP_MJ_CLOSE => crate::complete(irp, STATUS_SUCCESS, 0),
            IRP_MJ_DEVICE_CONTROL => {
                let args = (&raw const (*sp).Parameters).cast::<crate::Control>();
                let (status, bytes) = match (*args).code {
                    // The identifier only has to be unique on this machine,
                    // and there is one lab volume.
                    QUERY_UNIQUE_ID | QUERY_DEVICE_NAME => name(irp, (*args).output as usize),
                    _ => (STATUS_INVALID_DEVICE_REQUEST, 0),
                };
                crate::complete(irp, status, bytes)
            }
            _ => crate::complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
        }
    }
}

/// MOUNTDEV_NAME and MOUNTDEV_UNIQUE_ID: a byte count, then the bytes.
unsafe fn name(irp: *mut IRP, room: usize) -> (NTSTATUS, usize) {
    const HEADER: usize = size_of::<u16>();
    // SAFETY: buffered I/O with `room` bytes of output, checked before use.
    unsafe {
        let out = (*irp).AssociatedIrp.SystemBuffer.cast::<u8>();
        if out.is_null() || room < HEADER {
            return (STATUS_BUFFER_TOO_SMALL, 0);
        }
        out.cast::<u16>().write(NAME_UNITS as u16 * 2);
        if room < HEADER + NAME_UNITS * 2 {
            // The caller reads the length and asks again.
            return (STATUS_BUFFER_OVERFLOW, HEADER);
        }
        ptr::copy_nonoverlapping(NAME.cast::<u8>(), out.add(HEADER), NAME_UNITS * 2);
        (STATUS_SUCCESS, HEADER + NAME_UNITS * 2)
    }
}
