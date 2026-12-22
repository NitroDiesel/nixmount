//! Query the control devices without starting a service or opening any volume.
use nixmount_drive::host::Device;
use nixmount_protocol::{capabilities, Capabilities, GET_CAPABILITIES, HELLO_SIZE, VERSION};
use std::{fs::OpenOptions, io, os::windows::io::AsRawHandle, ptr};
use windows_sys::Win32::System::IO::DeviceIoControl;

fn probe() -> io::Result<Option<Capabilities>> {
    let device = match OpenOptions::new()
        .read(true)
        .open(r"\\?\GLOBALROOT\Device\NixMountControl")
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut output = [0; HELLO_SIZE];
    let mut returned = 0;
    // SAFETY: synchronous, live file handle, no input, exact output capacity.
    let ok = unsafe {
        DeviceIoControl(
            device.as_raw_handle(),
            GET_CAPABILITIES,
            ptr::null(),
            0,
            output.as_mut_ptr().cast(),
            HELLO_SIZE as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    output
        .get(..returned as usize)
        .and_then(capabilities)
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "incompatible driver response"))
}

pub fn status() -> Result<(), String> {
    match Device::open() {
        Ok(_) => {
            println!(
                "The NixMount lab driver is running. It serves one image file or partition at a time as a drive, which can be writable."
            );
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            println!("The NixMount lab driver is running. Only its service and administrators can use it directly.");
            return Ok(());
        }
        Err(_) => {}
    }
    match probe() {
        Ok(None) => {
            println!("NixMount driver is not loaded. Writable drive letters are unavailable.")
        }
        Ok(Some(c)) => println!(
            "NixMount driver protocol {VERSION}, mount={}, write={}, max transfer={} bytes",
            c.mount, c.write, c.max_transfer
        ),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(
                "Run driver status as an administrator to query the control device.".into(),
            );
        }
        Err(e) => return Err(format!("Cannot query the NixMount driver: {e}")),
    }
    Ok(())
}
