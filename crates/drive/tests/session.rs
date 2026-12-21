use fscore::{Filesystem, FsError, MemDev, MountOpts, Result};
use nixmount_drive::{Reply, Session};
use nixmount_protocol::request::{Op, Op::*, Request, HEADER, ROOT};
use std::{io::Read as _, sync::Arc};

fn frame(seq: u64, op: Op, handle: u64, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; HEADER + data.len()];
    let req = Request {
        op,
        handle,
        offset,
        session: 11,
        sequence: seq,
        data,
        length: match op {
            Read => 16,
            List => 1,
            _ => data.len() as u32,
        },
    };
    assert_eq!(req.encode(&mut buf), Some(HEADER + data.len()));
    buf
}

fn handle(r: Result<Reply>) -> u64 {
    let Reply::Handle(h) = r.unwrap() else {
        panic!("expected handle")
    };
    h
}

#[test]
fn requests_survive_remount_and_reject_stale_handles() {
    for kind in ["ext4", "btrfs"] {
        let mut data = vec![];
        let path = format!("../../tests/fixtures/{kind}-default.img.gz");
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut data)
            .unwrap();
        let dev = Arc::new(MemDev::new(data));
        let open = |write| -> Box<dyn Filesystem> {
            let opts = MountOpts {
                write,
                cache_bytes: 0,
            };
            if kind == "ext4" {
                Box::new(ext4::Ext4::open(dev.clone(), opts).unwrap())
            } else {
                Box::new(btrfs::Btrfs::open(vec![dev.clone()], opts).unwrap())
            }
        };
        let id = 11.try_into().unwrap();
        let mut s = Session::new(open(true), id, true);
        let dir = handle(s.dispatch(&frame(1, Mkdir, ROOT, 0, b"newdir"), &mut []));
        let file = handle(s.dispatch(&frame(2, Create, dir, 0, b"draft"), &mut []));
        let write = frame(3, Write, file, 0, b"abcdef");
        let mut stale = write.clone();
        stale[8] = 12;
        assert!(s.dispatch(&stale, &mut []).is_err());
        assert!(s.dispatch(&write[..HEADER], &mut []).is_err());
        assert!(matches!(s.dispatch(&write, &mut []), Ok(Reply::Count(6))));
        assert!(s.dispatch(&write, &mut []).is_err());
        s.dispatch(&frame(4, Truncate, file, 4, &[]), &mut [])
            .unwrap();
        assert!(matches!(
            s.dispatch(&frame(5, Rename, dir, ROOT, b"draft\0hello.txt"), &mut []),
            Err(FsError::Exists)
        ));
        s.dispatch(&frame(6, Rename, dir, ROOT, b"draft\0saved"), &mut [])
            .unwrap();
        assert!(s
            .dispatch(&frame(7, Remove, ROOT, 0, b"saved"), &mut [])
            .is_err());
        s.dispatch(&frame(8, Flush, file, 0, &[]), &mut []).unwrap();
        s.dispatch(&frame(9, Close, file, 0, &[]), &mut []).unwrap();
        let next = handle(s.dispatch(&frame(10, Open, ROOT, 0, b"saved"), &mut []));
        assert_ne!(file, next);
        assert!(s
            .dispatch(&frame(11, Write, file, 0, b"bad"), &mut [])
            .is_err());
        s.dispatch(&frame(12, Close, dir, 0, &[]), &mut []).unwrap();
        s.dispatch(&frame(13, Remove, ROOT, 0, b"newdir"), &mut [])
            .unwrap();
        s.detach().unwrap();

        // Either layer may independently deny writes.
        for write in [true, false] {
            let mut s = Session::new(open(write), id, !write);
            let file = handle(s.dispatch(&frame(1, Open, ROOT, 0, b"saved"), &mut []));
            assert!(matches!(
                s.dispatch(&frame(2, Write, file, 0, b"bad"), &mut []),
                Err(FsError::ReadOnly)
            ));
            assert!(s
                .dispatch(&frame(3, Read, file, 0, &[]), &mut [0; 8])
                .is_err());
            let mut out = [0; 16];
            assert!(matches!(
                s.dispatch(&frame(4, Read, file, 0, &[]), &mut out),
                Ok(Reply::Count(4))
            ));
            assert_eq!(&out[..4], b"abcd");
            assert!(
                matches!(s.dispatch(&frame(5, Stat, file, 0, &[]), &mut []), Ok(Reply::Metadata(st)) if st.size == 4)
            );
            assert!(matches!(
                s.dispatch(&frame(6, Open, ROOT, 0, b"newdir"), &mut []),
                Err(FsError::NotFound)
            ));
            let mut names = std::collections::HashSet::new();
            let mut cookie = 0;
            for seq in 7.. {
                let Reply::Directory { entries, next } = s
                    .dispatch(&frame(seq, List, ROOT, cookie, &[]), &mut [])
                    .unwrap()
                else {
                    panic!("expected directory")
                };
                assert_eq!(entries.len(), 1);
                assert!(names.insert(entries[0].0.clone()));
                let Some(next) = next else { break };
                assert!(next > cookie);
                cookie = next;
            }
            assert!(names.contains(b"saved".as_slice()));
            assert!(names.contains(b"hello.txt".as_slice()));
            s.detach().unwrap();
        }
    }
}
