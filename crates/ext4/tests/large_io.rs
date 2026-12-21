//! Use mke2fs's compact Android sparse output as the template for a private file.
#![cfg(windows)]
use ext4::Ext4;
use fscore::{testkit::large, BlockDev, Le, MountOpts, Result};
use std::io::Read;

fn populate(dev: &dyn BlockDev, mut src: impl Read) -> Result<()> {
    let mut h = [0; 28];
    src.read_exact(&mut h)?;
    assert_eq!(h.u32_at(0), 0xed26ff3a);
    assert_eq!(h.u32_at(4), 1);
    assert_eq!((h.u16_at(8), h.u16_at(10)), (28, 12));
    assert_eq!(h.u32_at(12), 4096);
    assert_eq!(u64::from(h.u32_at(16)) * 4096, dev.len());
    let mut pos = 0;
    let mut buf = vec![0; 1 << 20];
    for _ in 0..h.u32_at(20) {
        let mut chunk = [0; 12];
        src.read_exact(&mut chunk)?;
        let len = u64::from(chunk.u32_at(4)) * 4096;
        assert!(len > 0 && len <= dev.len() - pos);
        let stored = u64::from(chunk.u32_at(8));
        match chunk.u16_at(0) {
            kind @ (0xcac1 | 0xcac2) => {
                if kind == 0xcac1 {
                    assert_eq!(stored, 12 + len);
                } else {
                    assert_eq!(stored, 16);
                    let mut word = [0; 4];
                    src.read_exact(&mut word)?;
                    for b in buf.as_chunks_mut::<4>().0 {
                        b.copy_from_slice(&word);
                    }
                }
                let mut at = pos;
                while at < pos + len {
                    let n = buf.len().min((pos + len - at) as usize);
                    if kind == 0xcac1 {
                        src.read_exact(&mut buf[..n])?;
                    }
                    dev.write_at(at, &buf[..n])?;
                    at += n as u64;
                }
            }
            0xcac3 => assert_eq!(stored, 12), // skipped bytes in a new zero-filled file
            _ => panic!("unexpected Android sparse chunk"),
        }
        pos += len;
    }
    assert_eq!(pos, dev.len());
    assert_eq!(src.read(&mut buf)?, 0);
    dev.flush()
}

#[test]
#[ignore = "explicit SSD test, up to 58 GiB scratch space"]
fn large_file() -> Result<()> {
    let (size, unit) = match std::env::var("NIXMOUNT_SCALE").as_deref() {
        Ok("full") => (58 * large::GIB, large::GIB),
        Ok("smoke") => (large::GIB, 4 << 20),
        _ => panic!("choose NIXMOUNT_SCALE=smoke or full"),
    };
    let template = std::fs::File::open(
        std::env::var_os("NIXMOUNT_EXT4_TEMPLATE").expect("mke2fs sparse image"),
    )?;
    assert!(template.metadata()?.is_file());
    let dev = large::scratch(size)?;
    populate(&*dev, template)?;
    large::exercise(
        &dev,
        |write| {
            Ok(Box::new(Ext4::open(
                dev.clone(),
                MountOpts {
                    write,
                    cache_bytes: 64 << 20,
                },
            )?))
        },
        unit,
        false,
    )
}
