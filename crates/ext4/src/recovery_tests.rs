use crate::{inode::set_size, Ext4, Result};
use fscore::{BlockDev, Filesystem, FsError, Le, LeMut, MemDev, MountOpts, NewNode, Owner, SetAttr};
use std::{io::Read, sync::Arc};

pub fn fixture() -> Result<Arc<MemDev>> {
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(
        include_bytes!("../../../tests/fixtures/ext4-default.img.gz").as_slice(),
    )
    .read_to_end(&mut data)?;
    Ok(Arc::new(MemDev::new(data)))
}

pub fn mount(dev: &Arc<MemDev>) -> Result<Ext4> {
    Ext4::open(
        dev.clone(),
        MountOpts {
            write: true,
            cache_bytes: 0,
        },
    )
}

fn create(fs: &Ext4) -> Result<fscore::Ino> {
    fs.create(
        fs.root(),
        b"recover",
        NewNode::File,
        Owner {
            mode: 0o600,
            uid: 0,
            gid: 0,
        },
    )
}

fn resize(size: u64) -> SetAttr {
    SetAttr {
        size: Some(size),
        ..Default::default()
    }
}

#[test]
fn indirect_allocation_failure_preserves_existing_prefix() -> Result<()> {
    let mut image = Vec::new();
    flate2::read::GzDecoder::new(
        include_bytes!("../../../tests/fixtures/ext2-2k.img.gz").as_slice(),
    )
    .read_to_end(&mut image)?;
    let dev = Arc::new(MemDev::new(image));
    let fs = mount(&dev)?;
    let ino = create(&fs)?;
    let bs = fs.fs.read().unwrap().g.bs;
    let offset = (11 * bs) as u64;
    let old = vec![0x55; bs];
    assert_eq!(fs.write(ino, offset, &old)?, bs);
    fs.sync()?;
    // Leave room for one data block, but not the first indirect block.
    {
        let mut f = fs.fs.write().unwrap();
        let free = f.sb.u32_at(0xc);
        f.sb.put_u32(8, free - 1);
    }
    let before = dev.snapshot();
    assert!(matches!(fs.write(ino, offset, &vec![0xaa; 2 * bs]), Err(FsError::NoSpace)));
    let mut got = vec![0; bs];
    assert_eq!(fs.read(ino, offset, &mut got)?, bs);
    assert_eq!(got, old);
    assert!(before == dev.snapshot());
    Ok(())
}

#[test]
fn recovery_finishes_linked_truncate_before_regrowth() -> Result<()> {
    let dev = fixture()?;
    let fs = mount(&dev)?;
    let ino = create(&fs)?;
    let id = ino.id as u32;
    let len = 32768;
    assert_eq!(fs.write(ino, 0, &vec![0xab; len])?, len);
    fs.sync()?;
    let bs = {
        let mut f = fs.fs.write().unwrap();
        // Model a crash after publishing the shorter size and orphan list head,
        // while the old blocks are still mapped.
        let mut raw = f.inode(id)?;
        set_size(&mut raw, 1234);
        raw.put_u32(0x14, 0);
        f.put_inode(id, &mut raw)?;
        f.sb.put_u32(0xe8, id);
        f.commit()?;
        f.g.bs as u64
    };
    drop(fs);
    let fs = mount(&dev)?;
    assert_eq!(fs.stat(ino)?.alloc, 1234u64.div_ceil(bs) * bs);
    assert_eq!(fs.fs.read().unwrap().sb.u32_at(0xe8), 0);
    fs.set_attr(ino, &resize(len as u64))?;
    fs.unmount()?;
    drop(fs);
    let fs = mount(&dev)?;
    let mut bytes = vec![0xff; len];
    assert_eq!(fs.read(ino, 0, &mut bytes)?, len);
    assert!(bytes[..1234].iter().all(|&b| b == 0xab));
    assert!(bytes[1234..].iter().all(|&b| b == 0));
    fs.unmount()
}

#[test]
fn unlink_releases_preallocation_even_with_zero_size() -> Result<()> {
    let fs = mount(&fixture()?)?;
    let ino = create(&fs)?;
    fs.sync()?;
    let before = fs.info().free_bytes;
    fs.write(ino, 0, &[1; 8192])?;
    {
        let mut f = fs.fs.write().unwrap();
        let mut raw = f.inode(ino.id as u32)?;
        set_size(&mut raw, 0);
        f.put_inode(ino.id as u32, &mut raw)?;
        f.commit()?;
    }
    assert!(fs.info().free_bytes < before);
    fs.unlink(fs.root(), b"recover")?;
    fs.sync()?;
    assert_eq!(fs.info().free_bytes, before);
    fs.unmount()
}

#[test]
fn sparse_growth_obeys_mapping_limit_and_marks_large_files() -> Result<()> {
    let fs = mount(&fixture()?)?;
    let ino = create(&fs)?;
    let bs = {
        let mut f = fs.fs.write().unwrap();
        let flags = f.sb.u32_at(0x64);
        f.sb.put_u32(0x64, flags & !2);
        f.g.bs as u64
    };
    let limit = bs << 32;
    fs.set_attr(ino, &resize(limit))?;
    assert_ne!(fs.fs.read().unwrap().sb.u32_at(0x64) & 2, 0);
    assert!(matches!(
        fs.set_attr(ino, &resize(limit + 1)),
        Err(FsError::Invalid(_))
    ));
    assert_eq!(fs.stat(ino)?.size, limit);
    fs.unmount()
}

#[test]
fn release_undo_is_bounded_by_dirty_blocks() -> Result<()> {
    let fs = mount(&fixture()?)?;
    let mut f = fs.fs.write().unwrap();
    f.fresh(120)?[0] = 3;
    f.begin_op();
    f.free_blocks(100, 1000)?;
    assert_eq!(f.undo.as_ref().unwrap().blocks.len(), 1);
    assert!(!f.dirty.contains_key(&120));
    // Even one group needs a bitmap, a descriptor table and the superblock.
    assert!(!f.frees_fit(2));
    assert!(f.frees_fit(f.dirty.len() + f.touched.len() + 3));
    f.rollback_op();
    assert_eq!(f.dirty[&120][0], 3);
    assert!(f.pending_free.is_empty());
    Ok(())
}

#[test]
fn extent_growth_failure_rolls_back_metadata_after_partial_progress() -> Result<()> {
    let fs = mount(&fixture()?)?;
    let ino = create(&fs)?;
    let bs = fs.fs.read().unwrap().g.bs;
    let data = vec![0x4a; bs];
    for pos in [0, 2, 4, 6] {
        fs.write(ino, (pos * bs) as u64, &data)?;
    }
    fs.sync()?;
    // The four inline extents fill the root. Reserve all but one free block
    // so that data allocation succeeds but growing the root cannot.
    {
        let mut f = fs.fs.write().unwrap();
        let free = f.sb.u32_at(0xc);
        f.sb.put_u32(8, free - 1);
    }
    let free = fs.info().free_bytes;
    let result = fs.write(ino, 0, &vec![0x4a; bs * 2]);
    assert!(matches!(result, Err(FsError::NoSpace)));
    assert_eq!(fs.info().free_bytes, free);
    assert_eq!(fs.stat(ino)?.alloc, 4 * bs as u64);
    let mut gap = vec![0xff; bs];
    assert_eq!(fs.read(ino, bs as u64, &mut gap)?, bs);
    assert!(gap.iter().all(|&b| b == 0));
    Ok(())
}

/// Leaves `edit`'s superblock committed in the log but not at its home location, which is
/// how Linux leaves a volume when the power goes out.
fn crash_with_logged_superblock(dev: &Arc<MemDev>, edit: impl Fn(&mut [u8])) -> Result<()> {
    let fs = mount(dev)?;
    create(&fs)?;
    fs.sync()?;
    let mut f = fs.fs.write().unwrap();
    let home = dev.snapshot();
    edit(&mut f.sb);
    f.touched.insert(0);
    f.commit()?;
    f.reopen_log()?;
    dev.write_at(1024, &home[1024..2048])
}

#[test]
fn stale_totals_are_recounted_after_a_crash() -> Result<()> {
    let dev = fixture()?;
    let fs = mount(&dev)?;
    let want = fs.info().free_bytes;
    {
        let mut f = fs.fs.write().unwrap();
        let (blocks, inodes) = (f.sb.u32_at(0xC), f.sb.u32_at(0x10));
        f.sb.put_u32(0xC, blocks + 309);
        f.sb.put_u32(0x10, inodes + 303);
        f.write_sb_direct()?;
    }
    drop(fs);
    let fs = mount(&dev)?;
    assert_eq!(fs.info().free_bytes, want);
    let ino = create(&fs)?;
    fs.write(ino, 0, &[7; 5000])?;
    fs.unmount()?;
    drop(fs);
    let fs = mount(&dev)?;
    let f = fs.fs.read().unwrap();
    let blocks: u32 = (0..f.g.groups).map(|g| f.free_blocks_in(g)).sum();
    let inodes: u32 = (0..f.g.groups).map(|g| f.free_inodes_in(g)).sum();
    let home = dev.snapshot();
    assert_eq!((home.u32_at(1024 + 0xC), home.u32_at(1024 + 0x10)), (blocks, inodes));
    Ok(())
}

#[test]
fn replayed_superblock_can_still_veto_writing() -> Result<()> {
    for edit in [
        (|sb: &mut [u8]| sb.put_u16(0x3A, 2)) as fn(&mut [u8]),
        |sb| {
            let ro = sb.u32_at(0x64);
            sb.put_u32(0x64, ro | 0x1_0000);
        },
    ] {
        let dev = fixture()?;
        crash_with_logged_superblock(&dev, edit)?;
        let before = dev.snapshot();
        let fs = mount(&dev)?;
        let info = fs.info();
        assert!(info.read_only && info.ro_reasons.len() == 1, "{:?}", info.ro_reasons);
        fs.unmount()?;
        assert!(dev.snapshot() == before, "refused mount wrote journal entries");
        assert!(info.notes.iter().any(|n| n.contains("in memory")), "{:?}", info.notes);
    }
    Ok(())
}

#[test]
fn replay_cannot_change_the_layout_or_journal_identity() -> Result<()> {
    for edit in [
        (|sb: &mut [u8]| sb.put_u32(0xE0, 0)) as fn(&mut [u8]),
        |sb| sb[0x68] ^= 1,
        |sb| sb[0x60] ^= 1,
        |sb| sb.put_u32(0x18, 4),
    ] {
        let dev = fixture()?;
        crash_with_logged_superblock(&dev, edit)?;
        let before = dev.snapshot();
        assert!(mount(&dev).is_err(), "inconsistent replay accepted");
        assert!(dev.snapshot() == before, "invalid recovery modified the volume");
    }
    Ok(())
}

/// Linux recovers the journal and then puts the state back as it found it. Without the valid state
/// it would ask for a check at every mount, and nothing here would write to the volume again.
#[test]
fn a_cut_off_volume_keeps_the_state_that_linux_leaves_alone() -> Result<()> {
    let flags = |dev: &MemDev| {
        let sb = &dev.snapshot()[1024..2048];
        (sb.u16_at(0x3A) & 1, sb.u32_at(0x60) & 4)
    };
    let dev = fixture()?;
    let fs = mount(&dev)?;
    create(&fs)?;
    fs.sync()?;
    assert_eq!(flags(&dev), (1, 4));
    // Cut off here, and picked up again.
    let cut = Arc::new(MemDev::new(dev.snapshot()));
    let again = mount(&cut)?;
    assert!(!again.info().read_only && again.lookup(again.root(), b"recover").is_ok());
    again.unmount()?;
    assert_eq!(flags(&cut), (1, 0));
    // Without a journal the state is all there is.
    let mut image = Vec::new();
    flate2::read::GzDecoder::new(include_bytes!("../../../tests/fixtures/ext2-2k.img.gz").as_slice()).read_to_end(&mut image)?;
    let dev = Arc::new(MemDev::new(image));
    let fs = mount(&dev)?;
    assert_eq!(flags(&dev), (0, 0));
    fs.unmount()?;
    assert_eq!(flags(&dev), (1, 0));
    Ok(())
}

#[test]
fn damaged_bitmaps_are_never_allocated_from() -> Result<()> {
    for inode_map in [false, true] {
        let dev = fixture()?;
        let fs = mount(&dev)?;
        let (loc, bs) = {
            let f = fs.fs.read().unwrap();
            (if inode_map { f.inode_bitmap_loc(0) } else { f.block_bitmap_loc(0) }, f.g.bs as u64)
        };
        fs.unmount()?;
        drop(fs);
        // Every live block or inode in the group now looks free.
        dev.write_at(loc * bs, &[0; 64])?;
        let fs = mount(&dev)?;
        let err = match create(&fs) {
            Ok(ino) => {
                // An inode-only commit must not bless a damaged block bitmap.
                fs.sync()?;
                fs.write(ino, 0, &vec![1; 8192]).err()
            }
            Err(e) => Some(e),
        };
        assert!(matches!(err, Some(FsError::Corrupt(_))), "{err:?}");
    }
    Ok(())
}
