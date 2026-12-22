//! NixMount's x64 WDM control device and lab-only file view.
//! Build separately from the userspace workspace with driver/build.ps1.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(not(all(target_arch = "x86_64", target_os = "windows", target_env = "msvc")))]
compile_error!("Only the x64 Windows MSVC driver layout has been checked.");

mod queue;
#[cfg(feature = "lab")]
mod view;
#[cfg(feature = "lab")]
mod volume;

use core::{mem::offset_of, ptr};
use nixmount_protocol::{CONTROL_ONLY, DEVICE_TYPE, GET_CAPABILITIES, HELLO_SIZE};
use windows_sys::{
    core::{w, GUID},
    Wdk::{
        Foundation::{DEVICE_OBJECT, DRIVER_OBJECT, IO_STACK_LOCATION, IRP},
        Storage::FileSystem::DO_DEVICE_INITIALIZING,
        System::SystemServices::{
            IoDeleteDevice, IofCompleteRequest, FILE_DEVICE_SECURE_OPEN, IRP_MJ_CLEANUP,
            IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL,
        },
    },
    Win32::Foundation::{
        NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER,
        STATUS_SUCCESS, UNICODE_STRING,
    },
};

unsafe extern "system" {
    fn WdmlibIoCreateDeviceSecure(
        driver: *mut DRIVER_OBJECT,
        extension: u32,
        name: *const UNICODE_STRING,
        kind: u32,
        flags: u32,
        exclusive: u8,
        sddl: *const UNICODE_STRING,
        class: *const GUID,
        out: *mut *mut DEVICE_OBJECT,
    ) -> NTSTATUS;
    fn RtlInitUnicodeString(string: *mut UNICODE_STRING, source: *const u16);
}

// POINTER_ALIGNMENT on x64 aligns both InputBufferLength and IoControlCode
// to 8 bytes. The Win32 metadata projection loses these field annotations.
// Read only the three scalars, never the padding or a user-supplied pointer.
#[repr(C)]
struct Control {
    output: u32,
    _pad0: u32,
    input: u32,
    _pad1: u32,
    code: u32,
}

const _: () = {
    assert!(offset_of!(DRIVER_OBJECT, MajorFunction) == 0x70);
    assert!(offset_of!(DEVICE_OBJECT, Flags) == 0x30);
    assert!(offset_of!(IRP, AssociatedIrp.SystemBuffer) == 0x18);
    assert!(offset_of!(IRP, IoStatus) == 0x30);
    assert!(offset_of!(IRP, Tail.Overlay.Anonymous2.Anonymous.CurrentStackLocation) == 0xb8);
    assert!(offset_of!(IO_STACK_LOCATION, Parameters) == 8);
    assert!(offset_of!(IO_STACK_LOCATION, FileObject) == 0x30);
    assert!(offset_of!(Control, input) == 8);
    assert!(offset_of!(Control, code) == 16);
};

unsafe fn complete(irp: *mut IRP, status: NTSTATUS, bytes: usize) -> NTSTATUS {
    // SAFETY: the I/O manager owns the IRP. We handle it synchronously once
    // and never access it after completion.
    unsafe {
        (*irp).IoStatus.Anonymous.Status = status;
        (*irp).IoStatus.Information = bytes;
        IofCompleteRequest(irp, 0);
    }
    status
}
unsafe extern "system" fn accept(_: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: the current stack location is valid until completion. Use the
    // file object only as an opaque owner ID. Close repeats cleanup in case
    // a concurrent control request raced the last user handle's cleanup.
    unsafe {
        let sp = (*irp)
            .Tail
            .Overlay
            .Anonymous2
            .Anonymous
            .CurrentStackLocation;
        if (*sp).MajorFunction != IRP_MJ_CREATE as u8 {
            queue::cleanup((*sp).FileObject as usize);
        }
        complete(irp, STATUS_SUCCESS, 0)
    }
}
unsafe extern "system" fn control(_: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: this is the current IRP stack location for IRP_MJ_DEVICE_CONTROL.
    // Never access SystemBuffer until the exact buffered IOCTL has matched.
    unsafe {
        let sp = (*irp)
            .Tail
            .Overlay
            .Anonymous2
            .Anonymous
            .CurrentStackLocation;
        let args = (&raw const (*sp).Parameters).cast::<Control>();
        if (*args).code != GET_CAPABILITIES {
            if !queue::supported((*args).code) {
                return complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
            }
            let (status, bytes) = queue::control(
                (*sp).FileObject as usize,
                (*args).code,
                (*irp).AssociatedIrp.SystemBuffer.cast(),
                (*args).input as usize,
                (*args).output as usize,
            );
            return complete(irp, status, bytes);
        }
        if (*args).input != 0 {
            return complete(irp, STATUS_INVALID_PARAMETER, 0);
        }
        if (*args).output < HELLO_SIZE as u32 {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        let out = (*irp).AssociatedIrp.SystemBuffer.cast::<u8>();
        if out.is_null() {
            return complete(irp, STATUS_INVALID_PARAMETER, 0);
        }
        ptr::copy_nonoverlapping(CONTROL_ONLY.as_ptr(), out, HELLO_SIZE);
        complete(irp, STATUS_SUCCESS, HELLO_SIZE)
    }
}

unsafe extern "system" fn unload(driver: *const DRIVER_OBJECT) {
    // SAFETY: unload runs after the last file and dispatch reference is gone.
    unsafe {
        let mut device = (*driver).DeviceObject;
        #[cfg(feature = "lab")]
        {
            let mut volume = device;
            while !volume.is_null() {
                if (*volume).DeviceType == volume::TYPE {
                    volume::unmount(volume);
                }
                volume = (*volume).NextDevice;
            }
        }
        while !device.is_null() {
            let next = (*device).NextDevice;
            IoDeleteDevice(device);
            device = next;
        }
    }
}

#[cfg(feature = "lab")]
unsafe extern "system" fn dispatch(device: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: Windows supplies a live device and current stack location. Control and file requests use separate devices.
    unsafe {
        let sp = (*irp)
            .Tail
            .Overlay
            .Anonymous2
            .Anonymous
            .CurrentStackLocation;
        if (*device).DeviceType == view::TYPE {
            return view::request(irp, sp);
        }
        if (*device).DeviceType == volume::TYPE {
            return volume::request(irp, sp);
        }
        match (*sp).MajorFunction as u32 {
            IRP_MJ_CREATE | IRP_MJ_CLOSE | IRP_MJ_CLEANUP => accept(device, irp),
            IRP_MJ_DEVICE_CONTROL => control(device, irp),
            _ => complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
        }
    }
}

/// # Safety
/// Called once by the Windows I/O manager with its initialized driver object.
#[no_mangle]
pub unsafe extern "system" fn DriverEntry(
    driver: *mut DRIVER_OBJECT,
    _registry: *const UNICODE_STRING,
) -> NTSTATUS {
    // Keep device-class security overrides isolated between test and normal builds.
    #[cfg(feature = "lab")]
    let class = GUID::from_u128(0x03fcd8af_4d1b_4471_ad24_2224c93c60e9);
    #[cfg(not(feature = "lab"))]
    let class = GUID::from_u128(0xe9152b41_75e5_4c7a_9c7d_8d62c361d1dd);
    let mut name = UNICODE_STRING::default();
    let mut acl = UNICODE_STRING::default();
    let mut device = ptr::null_mut();
    // SAFETY: constant strings live for the lifetime of the driver. Set dispatch
    // before publishing the device. All other IRPs keep the OS rejection handler.
    unsafe {
        queue::init();
        #[cfg(feature = "lab")]
        RtlInitUnicodeString(&mut name, w!("\\Device\\NixMountLab"));
        #[cfg(not(feature = "lab"))]
        RtlInitUnicodeString(&mut name, w!("\\Device\\NixMountControl"));
        RtlInitUnicodeString(&mut acl, w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
        (*driver).MajorFunction[IRP_MJ_CREATE as usize] = Some(accept);
        (*driver).MajorFunction[IRP_MJ_CLOSE as usize] = Some(accept);
        (*driver).MajorFunction[IRP_MJ_CLEANUP as usize] = Some(accept);
        (*driver).MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(control);
        let status = WdmlibIoCreateDeviceSecure(
            driver,
            0,
            &name,
            DEVICE_TYPE,
            FILE_DEVICE_SECURE_OPEN,
            0,
            &acl,
            &class,
            &mut device,
        );
        if status < 0 {
            return status;
        }
        #[cfg(feature = "lab")]
        {
            use windows_sys::Wdk::{Storage::FileSystem::DO_DIRECT_IO, System::SystemServices::*};
            for major in [
                IRP_MJ_CREATE,
                IRP_MJ_CLEANUP,
                IRP_MJ_CLOSE,
                IRP_MJ_READ,
                IRP_MJ_WRITE,
                IRP_MJ_FLUSH_BUFFERS,
                IRP_MJ_DIRECTORY_CONTROL,
                IRP_MJ_DEVICE_CONTROL,
                IRP_MJ_QUERY_INFORMATION,
                IRP_MJ_QUERY_VOLUME_INFORMATION,
                IRP_MJ_SET_INFORMATION,
                IRP_MJ_LOCK_CONTROL,
            ] {
                (*driver).MajorFunction[major as usize] = Some(dispatch);
            }
            let mut volume = ptr::null_mut();
            RtlInitUnicodeString(&mut name, volume::NAME);
            // Only the fixture view accepts desktop requests, including DELETE
            // and CopyFile's WRITE_DAC, but not WRITE_OWNER. This list also
            // covers every file on the volume. The create path enforces the
            // binding's logon policy and never grants security rights on the
            // device itself. Control stays SY/BA only.
            RtlInitUnicodeString(
                &mut acl,
                w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x1701ff;;;IU)"),
            );
            let view_class = GUID::from_u128(0x6746e660_a17f_4cdc_a053_71f54c529a81);
            let status = WdmlibIoCreateDeviceSecure(
                driver,
                0,
                &name,
                volume::TYPE,
                FILE_DEVICE_SECURE_OPEN,
                0,
                &acl,
                &view_class,
                &mut volume,
            );
            if status < 0 {
                IoDeleteDevice(device);
                return status;
            }
            // Reached only through the volume, which has the access rules.
            // Without the flag here, Windows skips them for a file opened
            // relative to a directory handle.
            let mut files = ptr::null_mut();
            let status = IoCreateDevice(
                driver,
                0,
                ptr::null(),
                view::TYPE,
                FILE_DEVICE_SECURE_OPEN,
                false,
                &mut files,
            );
            if status < 0 {
                IoDeleteDevice(volume);
                IoDeleteDevice(device);
                return status;
            }
            volume::mount(volume, files);
            (*files).Flags = ((*files).Flags | DO_DIRECT_IO) & !DO_DEVICE_INITIALIZING;
            (*volume).Flags = ((*volume).Flags | DO_DIRECT_IO) & !DO_DEVICE_INITIALIZING;
        }
        (*driver).DriverUnload = Some(unload);
        (*device).Flags &= !DO_DEVICE_INITIALIZING;
    }
    STATUS_SUCCESS
}

// No unwinding or allocations in kernel code. No reachable panic paths are
// expected in this build. Stop immediately if a compiler assertion fires.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: kernel fast fail, never returns.
    unsafe {
        core::arch::asm!("int 0x29",in("ecx") 7u32,options(noreturn,nostack));
    }
}
