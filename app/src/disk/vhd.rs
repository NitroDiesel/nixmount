//! Opt-in partition I/O test. No caller-supplied disk number or existing VHD.
use super::*;
use fscore::{FileDev, Filesystem, MountOpts, NewNode, Owner, SliceDev};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows_sys::Win32::Storage::{FileSystem::BusTypeFileBackedVirtual, Vhd::*};

const MIB: u64 = 1 << 20;
const SIZE: u64 = 660 * 16 * 31 * 512;
const PARTS: [(u64, u64, &[u8]); 2] = [
    (
        MIB,
        16 * MIB,
        include_bytes!("../../../tests/fixtures/ext4-default.img.gz"),
    ),
    (
        17 * MIB,
        128 * MIB,
        include_bytes!("../../../tests/fixtures/btrfs-default.img.gz"),
    ),
];

// Fixed VHD with Linux MBR partitions. The marker sits in the reserved boot
// area of each image and must match on the actual locked handle before writing.
fn populate(file: &mut std::fs::File, id: &[u8; 16]) -> Result<()> {
    let mut mbr = [0u8; 512];
    mbr[440..444].copy_from_slice(&id[..4]);
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    for (i, (start, len, gz)) in PARTS.into_iter().enumerate() {
        let o = 446 + 16 * i;
        mbr[o + 4] = 0x83;
        mbr[o + 8..o + 12].copy_from_slice(&((start / 512) as u32).to_le_bytes());
        mbr[o + 12..o + 16].copy_from_slice(&((len / 512) as u32).to_le_bytes());
        file.seek(SeekFrom::Start(start))?;
        let mut stream = flate2::read::GzDecoder::new(gz);
        assert_eq!(std::io::copy(&mut stream, file)?, len);
        file.seek(SeekFrom::Start(start))?;
        file.write_all(id)?;
    }
    file.rewind()?;
    file.write_all(&mbr)?;
    let mut footer = [0u8; 512];
    footer[..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&2u32.to_be_bytes());
    footer[12..16].copy_from_slice(&0x10000u32.to_be_bytes());
    footer[16..24].fill(0xff);
    footer[28..32].copy_from_slice(b"NixM");
    footer[36..40].copy_from_slice(b"Wi2k");
    footer[40..48].copy_from_slice(&SIZE.to_be_bytes());
    footer[48..56].copy_from_slice(&SIZE.to_be_bytes());
    footer[56..58].copy_from_slice(&660u16.to_be_bytes());
    footer[58..60].copy_from_slice(&[16, 31]);
    footer[60..64].copy_from_slice(&2u32.to_be_bytes());
    footer[68..84].copy_from_slice(id);
    let sum = !footer.iter().map(|&b| u32::from(b)).sum::<u32>();
    footer[64..68].copy_from_slice(&sum.to_be_bytes());
    file.seek(SeekFrom::Start(SIZE))?;
    file.write_all(&footer)?;
    file.sync_all()?;
    Ok(())
}

fn win(code: u32) -> Result<()> {
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32).into());
    }
    Ok(())
}

fn attach(path: &Path) -> Result<(Raw, u32)> {
    let ty = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHD,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let wide = crate::wide(path.to_str().unwrap());
    let mut h = null_mut();
    let params = OPEN_VIRTUAL_DISK_PARAMETERS {
        Version: OPEN_VIRTUAL_DISK_VERSION_1,
        Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 { RWDepth: 1 },
        },
    };
    let access =
        VIRTUAL_DISK_ACCESS_ATTACH_RW | VIRTUAL_DISK_ACCESS_DETACH | VIRTUAL_DISK_ACCESS_GET_INFO;
    // SAFETY: synchronous calls, terminated path, initialized inputs and valid outputs.
    win(unsafe { OpenVirtualDisk(&ty, wide.as_ptr(), access, 0, &params, &mut h) })?;
    let h = Raw(h);
    // SAFETY: h is owned, optional pointers are null. No permanent attachment.
    win(unsafe {
        AttachVirtualDisk(
            h.0,
            null_mut(),
            ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
            0,
            null(),
            null(),
        )
    })?;
    let mut name = [0u16; 256];
    let mut bytes = size_of_val(&name) as u32;
    // SAFETY: the output buffer has exactly bytes bytes.
    win(unsafe { GetVirtualDiskPhysicalPath(h.0, &mut bytes, name.as_mut_ptr()) })?;
    let name = String::from_utf16_lossy(&name);
    let disk = name.trim_end_matches('\0').to_ascii_lowercase();
    let number = disk
        .strip_prefix(r"\\.\physicaldrive")
        .and_then(|n| n.parse().ok())
        .ok_or(FsError::Invalid("unexpected virtual disk path"))?;
    Ok((h, number))
}

fn checked(disk: u32, i: usize, id: &[u8; 16], write: bool) -> Result<Arc<RawDev>> {
    let p = RawDev::open(disk, i as u32 + 1, write)?;
    assert_eq!(p.len(), PARTS[i].1);
    // StorageDeviceProperty, PropertyStandardQuery
    let desc: STORAGE_DEVICE_DESCRIPTOR = ioctl(&p.h, IOCTL_STORAGE_QUERY_PROPERTY, &[0; 12])
        .ok_or(FsError::Invalid("unknown device type"))?;
    assert_eq!(desc.BusType, BusTypeFileBackedVirtual);
    let mut marker = [0; 16];
    p.read_at(0, &mut marker)?;
    assert_eq!(&marker, id);
    Ok(Arc::new(p))
}

fn mount(dev: Arc<dyn BlockDev>, i: usize, write: bool) -> Result<Box<dyn Filesystem>> {
    let opts = MountOpts {
        write,
        cache_bytes: 0,
    };
    if i == 0 {
        Ok(Box::new(ext4::Ext4::open(dev, opts)?))
    } else {
        Ok(Box::new(btrfs::Btrfs::open(vec![dev], opts)?))
    }
}

fn verify(fs: Box<dyn Filesystem>, data: &[u8]) -> Result<()> {
    let ino = fs.lookup(fs.root(), b"partition.bin")?;
    let mut buf = vec![0; data.len()];
    assert_eq!(fs.stat(ino)?.size, data.len() as u64);
    assert_eq!(fs.read(ino, 0, &mut buf)?, buf.len());
    assert!(buf == data);
    assert_eq!(fs.scrub(&mut |_, _| {})?.error_count, 0);
    fs.unmount()
}

fn exercise(path: &Path, id: &[u8; 16]) -> Result<()> {
    let (h, disk) = attach(path)?;
    eprintln!("Attached temporary VHD as disk {disk}");
    for i in 0..2 {
        drop(checked(disk, i, id, false)?);
    }
    let mut data: Vec<u8> = (0..(3 * 1024 * 1024 + 73))
        .map(|n| (n % 251) as u8)
        .collect();
    for i in 0..2 {
        let fs = mount(checked(disk, i, id, true)?, i, true)?;
        assert!(!fs.info().read_only);
        let ino = fs.create(
            fs.root(),
            b"partition.bin",
            NewNode::File,
            Owner {
                mode: 0o600,
                uid: 0,
                gid: 0,
            },
        )?;
        assert_eq!(fs.write(ino, 0, &data)?, data.len());
        fs.sync()?;
        data[4095..8193].fill(0x80 + i as u8);
        assert_eq!(fs.write(ino, 4095, &data[4095..8193])?, 4098);
        fs.unmount()?;
        drop(fs);
        verify(mount(checked(disk, i, id, false)?, i, false)?, &data)?;
        eprintln!(
            "Partition {} passed write, flush, reopen, comparison and scrub",
            i + 1
        );
    }
    // SAFETY: only detach the virtual disk opened by this test.
    win(unsafe { DetachVirtualDisk(h.0, 0, 0) })?;
    drop(h);
    let file = Arc::new(FileDev::stable(path, false)?);
    for (i, (start, len, _)) in PARTS.into_iter().enumerate() {
        data[4095..8193].fill(0x80 + i as u8);
        let slice = Arc::new(SliceDev::new(file.clone(), start, len));
        verify(mount(slice, i, false)?, &data)?;
    }
    eprintln!("Both partitions verified after detachment");
    Ok(())
}

#[test]
#[ignore = "requires administrator and explicit scratch directory for a disposable VHD"]
fn partitions() -> Result<()> {
    let dir = PathBuf::from(std::env::var_os("NIXMOUNT_SCRATCH_DIR").unwrap());
    assert!(dir.is_absolute() && dir.is_dir());
    let mut guid = windows_sys::core::GUID::default();
    // SAFETY: initialized writable GUID output.
    assert_eq!(
        unsafe { windows_sys::Win32::System::Com::CoCreateGuid(&mut guid) },
        0
    );
    let mut id = [0; 16];
    id[..4].copy_from_slice(&guid.data1.to_be_bytes());
    id[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    id[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    id[8..].copy_from_slice(&guid.data4);
    let path = dir.join(format!("nixmount-{:032x}.vhd", u128::from_be_bytes(id)));
    eprintln!("Creating {path:?}");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&path)?;
    populate(&mut file, &id)?;
    drop(file);
    let result = exercise(&path, &id);
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let mut file = OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(0)
        .open(&path)?;
    let mut marker = [0; 16];
    file.seek(SeekFrom::Start(MIB))?;
    file.read_exact(&mut marker)?;
    assert_eq!(marker, id);
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: delete only through the handle whose marker was just checked.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    result
}
