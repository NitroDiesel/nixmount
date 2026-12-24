//! Grow only the embedded single-device fixture, never an existing volume.
use crate::*;
use fscore::{testkit::large, Filesystem, LeMut, MountOpts};
use std::io::Read;

#[test]
#[ignore = "explicit SSD test, up to 58 GiB scratch space"]
fn large_file() -> Result<()> {
    let unit = match std::env::var("NIXMOUNT_SCALE").as_deref() {
        Ok("full") => large::GIB,
        Ok("smoke") => 4 << 20,
        _ => panic!("choose NIXMOUNT_SCALE=smoke or full"),
    };
    let size = if unit == large::GIB {
        58 * unit
    } else {
        large::GIB
    };
    let dev = large::scratch(size)?;
    let mut stream = flate2::read::GzDecoder::new(
        include_bytes!("../../../tests/fixtures/btrfs-default.img.gz").as_slice(),
    );
    let mut buf = vec![0; 1 << 20];
    for i in 0..128 {
        stream.read_exact(&mut buf)?;
        dev.write_at(i << 20, &buf)?;
    }
    assert_eq!(stream.read(&mut buf)?, 0);
    dev.flush()?;
    let open = |write| {
        Btrfs::open(
            vec![dev.clone()],
            MountOpts {
                write,
                cache_bytes: 64 << 20,
            },
        )
    };
    {
        let fs = open(true)?;
        assert_eq!(fs.info().total_bytes, 128 << 20);
        {
            let mut f = fs.fs.write().unwrap();
            assert!(!f.read_only && f.devs.len() == 1);
            f.update_item(CHUNK_TREE, Key::new(1, K_DEV_ITEM, 1), |item| {
                item.put_u64(8, size)
            })?;
            f.sb.put_u64(0x70, size);
        }
        fs.unmount()?;
    }
    large::exercise(&dev, |w| Ok(Box::new(open(w)?)), unit, true)
}
