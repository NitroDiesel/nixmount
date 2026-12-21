use nixmount_protocol::{
    broker::{Broker, Error::*, ANSWER, CANCEL, CONNECT, FETCH, LAB_POST, LAB_TAKE},
    reply::{Expected, Status, FRAME, HEADER, MAX_ENTRIES, MAX_READ},
    request::{Op, Request, ROOT},
    VERSION,
};

fn connect(q: &mut Broker, owner: usize) -> u64 {
    u64::from_le_bytes(
        q.control(owner, CONNECT, &VERSION.to_le_bytes(), 8)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn request(op: Op, session: u64, length: u32) -> Vec<u8> {
    let mut buf = [0; FRAME];
    let req = Request {
        op,
        session,
        sequence: 1,
        handle: 2,
        offset: 0,
        length,
        data: &[],
    };
    let n = req.encode(&mut buf).unwrap();
    buf[..n].to_vec()
}

fn response(req: &[u8], status: Status, value: u64, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER];
    Expected::for_request(&Request::decode(req).unwrap())
        .unwrap()
        .header(&mut bytes, status, value)
        .unwrap();
    bytes.extend_from_slice(data);
    bytes
}

#[test]
fn only_the_control_file_can_exchange_and_only_once() {
    let mut q = Broker::new();
    assert_eq!(
        q.control(0, CONNECT, &VERSION.to_le_bytes(), 8),
        Err(Denied)
    );
    assert_eq!(q.control(1, CONNECT, &[0, 0], 8), Err(Invalid));
    assert_eq!(q.control(1, CONNECT, &VERSION.to_le_bytes(), 7), Err(Short));
    let session = connect(&mut q, 1);
    let id = session.to_le_bytes();
    assert_eq!(q.control(2, CONNECT, &VERSION.to_le_bytes(), 8), Err(Busy));
    let r = request(Op::Read, session, 3);
    let reply = response(&r, Status::Ok, 0, b"abc");
    assert_eq!(q.control(2, LAB_POST, &r, 0), Err(Denied));
    q.post(&r).unwrap();
    q.cleanup(2);
    assert_eq!(q.post(&r), Err(Busy));
    assert_eq!(q.control(1, ANSWER, &reply, 0), Err(Busy));
    assert_eq!(q.control(2, FETCH, &id, FRAME), Err(Denied));
    assert_eq!(q.control(1, FETCH, &id, r.len() - 1), Err(Short));
    assert_eq!(q.control(1, FETCH, &id, FRAME).unwrap(), r);
    assert_eq!(q.control(1, FETCH, &id, FRAME), Err(Busy));
    assert_eq!(q.control(2, ANSWER, &reply, 0), Err(Denied));
    assert_eq!(q.control(2, CANCEL, &id, 0), Err(Denied));
    q.control(1, ANSWER, &reply, 0).unwrap();
    assert_eq!(q.control(1, ANSWER, &reply, 0), Err(Busy));
    assert_eq!(q.control(2, LAB_TAKE, &r[8..24], FRAME), Err(Denied));
    assert_eq!(q.take(session, 2, FRAME), Err(Stale));
    assert_eq!(q.take(session, 1, reply.len() - 1), Err(Short));
    assert_eq!(q.take(session, 1, FRAME).unwrap(), reply);
    assert_eq!(q.take(session, 1, FRAME), Err(Busy));
    assert_eq!(q.post(&r), Err(Stale));
}

#[test]
fn cancel_or_disconnect_discards_every_phase_even_with_file_reuse() {
    for phase in 0..=3 {
        for disconnect in [false, true] {
            let mut q = Broker::new();
            let old = connect(&mut q, 1);
            let id = old.to_le_bytes();
            let r = request(Op::Read, old, 3);
            let reply = response(&r, Status::Ok, 0, b"old");
            if phase >= 1 {
                q.post(&r).unwrap();
            }
            if phase >= 2 {
                q.control(1, FETCH, &id, FRAME).unwrap();
            }
            if phase >= 3 {
                q.control(1, ANSWER, &reply, 0).unwrap();
            }
            if disconnect {
                q.cleanup(1);
            } else {
                q.control(1, CANCEL, &id, 0).unwrap();
            }
            q.cleanup(1);
            assert_eq!(q.take(old, 1, FRAME), Err(Stale));
            let new = connect(&mut q, 1);
            assert_ne!(old, new);
            assert_eq!(q.post(&r), Err(Stale));
            let next = request(Op::Read, new, 3);
            q.post(&next).unwrap();
            assert_eq!(q.control(1, FETCH, &id, FRAME), Err(Stale));
            assert_eq!(q.control(1, CANCEL, &id, 0), Err(Stale));
            q.control(1, FETCH, &new.to_le_bytes(), FRAME).unwrap();
            assert_eq!(q.control(1, ANSWER, &reply, 0), Err(Invalid));
            q.control(1, ANSWER, &response(&next, Status::Ok, 0, b"new"), 0)
                .unwrap();
            assert_eq!(&q.take(new, 1, FRAME).unwrap()[HEADER..], b"new");
        }
    }
}

#[test]
fn malformed_replies_cannot_complete_or_replace_pending_work() {
    let mut q = Broker::new();
    let session = connect(&mut q, 1);
    let r = request(Op::Read, session, 3);
    let reply = response(&r, Status::Ok, 0, b"abc");
    q.post(&r).unwrap();
    q.control(1, FETCH, &session.to_le_bytes(), FRAME).unwrap();
    for n in 0..HEADER {
        assert_eq!(q.control(1, ANSWER, &reply[..n], 0), Err(Invalid));
    }
    for index in 0..HEADER {
        let mut bad = reply.clone();
        bad[index] ^= 0x80;
        assert_eq!(q.control(1, ANSWER, &bad, 0), Err(Invalid));
    }
    for bad in [
        response(&r, Status::Ok, 0, b"abcd"),
        response(&r, Status::Missing, 0, b"x"),
        response(&r, Status::Io, 1, b""),
        vec![0; FRAME + 1],
    ] {
        assert_eq!(q.control(1, ANSWER, &bad, 0), Err(Invalid));
    }
    q.control(1, ANSWER, &reply, 0).unwrap();
    assert_eq!(q.take(session, 1, FRAME).unwrap(), reply);
}

#[test]
fn reject_every_mutator_before_consuming_a_sequence_number() {
    let mut q = Broker::new();
    let session = connect(&mut q, 1);
    for op in [
        Op::Create,
        Op::Mkdir,
        Op::Remove,
        Op::Rename,
        Op::Write,
        Op::Truncate,
        Op::Flush,
    ] {
        let (data, offset): (&[u8], u64) = match op {
            Op::Truncate | Op::Flush => (&[], 0),
            Op::Rename => (b"a\0b", ROOT),
            _ => (b"a", 0),
        };
        let r = Request {
            op,
            session,
            sequence: 1,
            handle: ROOT,
            offset,
            length: data.len() as u32,
            data,
        };
        let mut buf = [0; FRAME];
        let len = r.encode(&mut buf).unwrap();
        assert_eq!(q.post(&buf[..len]), Err(Unsupported));
    }
    assert_eq!(
        q.post(&request(Op::Read, session, MAX_READ as u32 + 1)),
        Err(Unsupported)
    );
    assert_eq!(
        q.post(&request(Op::List, session, MAX_ENTRIES as u32 + 1)),
        Err(Unsupported)
    );
    let r = request(Op::Read, session, MAX_READ as u32);
    q.post(&r).unwrap();
    q.control(1, FETCH, &session.to_le_bytes(), FRAME).unwrap();
    let full = response(&r, Status::Ok, 0, &[1; MAX_READ]);
    q.control(1, ANSWER, &full, 0).unwrap();
    assert_eq!(q.take(session, 1, FRAME).unwrap(), full);
}

#[test]
fn reject_bad_names_kinds_truncated_pages_and_unusable_handles() {
    let r = request(Op::List, 2, 1);
    let page = Expected::for_request(&Request::decode(&r).unwrap()).unwrap();
    for data in [
        b"\x01\x02..".as_slice(),
        b"\x02\x01/",
        b"\x01\x00",
        b"\x01\x02x",
        b"\x05\x01x",
        b"\x01\x01x\x01\x01y",
        b"",
    ] {
        assert!(page.decode(&response(&r, Status::Ok, 2, data)).is_none());
    }
    assert!(page
        .decode(&response(&r, Status::Ok, 2, b"\x01\x01a"))
        .is_some());
    let mut buf = [0; FRAME];
    let req = Request {
        op: Op::Open,
        session: 1,
        sequence: 1,
        handle: ROOT,
        offset: 0,
        length: 1,
        data: b"a",
    };
    let size = req.encode(&mut buf).unwrap();
    for value in [0, ROOT] {
        let bad = response(&buf[..size], Status::Ok, value, b"");
        assert!(Expected::for_request(&req).unwrap().decode(&bad).is_none());
    }
}

#[test]
fn multi_frame_write_bounds_and_permissions() {
    use nixmount_protocol::{reply::MAX_WRITE, request::MAX_WRITE_REQUEST};
    let mut frame = [0; FRAME];
    for size in [
        0,
        MAX_WRITE,
        MAX_WRITE + 1,
        MAX_WRITE_REQUEST,
        MAX_WRITE_REQUEST + 1,
    ] {
        let data = (size as u32).to_le_bytes();
        let start = Request {
            op: Op::BeginWrite,
            session: 1,
            sequence: 1,
            handle: 2,
            offset: i64::MAX as u64 - size as u64,
            length: 4,
            data: &data,
        };
        let valid = size > MAX_WRITE && size <= MAX_WRITE_REQUEST;
        assert_eq!(start.encode(&mut frame).is_some(), valid);
        assert_eq!(Expected::for_view(&start, true).is_some(), valid);
        assert!(Request {
            offset: start.offset + 1,
            ..start
        }
        .encode(&mut frame)
        .is_none());
        for r in [
            start,
            Request {
                op: Op::WritePart,
                ..start
            },
        ] {
            assert!(Expected::for_request(&r).is_none());
            assert!(Expected::for_view(&r, false).is_none());
            assert!(Expected::for_view(&Request { handle: ROOT, ..r }, true).is_none());
        }
    }
}

#[test]
fn only_view_producer_can_post_writes_and_only_for_the_bound_session() {
    use nixmount_protocol::reply::MAX_WRITE;
    let mut q = Broker::new();
    let session = connect(&mut q, 7);
    let data = vec![0x55; MAX_WRITE + 1];
    let write = Request {
        session,
        sequence: 1,
        handle: 2,
        op: Op::Write,
        offset: 8192,
        length: MAX_WRITE as u32,
        data: &data[..MAX_WRITE],
    };
    let mut frame = [0; FRAME];
    assert_eq!(write.encode(&mut frame), Some(FRAME));
    assert_eq!(q.control(7, LAB_POST, &frame, 0), Err(Unsupported));
    assert_eq!(q.post_view(&write, false).unwrap_err(), Unsupported);
    for bad in [
        Request {
            handle: ROOT,
            ..write
        },
        Request {
            data: &data,
            length: data.len() as u32,
            ..write
        },
        Request {
            offset: i64::MAX as u64,
            ..write
        },
        Request {
            session: session + 1,
            ..write
        },
        Request {
            sequence: 2,
            ..write
        },
    ] {
        assert!(q.post_view(&bad, true).is_err());
    }
    let expected = q.post_view(&write, true).unwrap();
    assert_eq!(
        q.control(7, FETCH, &session.to_le_bytes(), FRAME).unwrap(),
        frame
    );
    let mut answer = [0; HEADER + 1];
    for (status, value, len) in [
        (Status::Ok, 0, HEADER),
        (Status::Ok, 1, HEADER),
        (Status::Ok, MAX_WRITE as u64 + 1, HEADER),
        (Status::Ok, 1, HEADER + 1),
        (Status::Io, 1, HEADER),
    ] {
        expected.header(&mut answer, status, value).unwrap();
        assert_eq!(q.control(7, ANSWER, &answer[..len], 0), Err(Invalid));
    }
    expected
        .header(&mut answer, Status::Ok, MAX_WRITE as u64)
        .unwrap();
    q.control(7, ANSWER, &answer[..HEADER], 0).unwrap();
    assert_eq!(
        expected
            .decode(q.take(session, 1, FRAME).unwrap())
            .unwrap()
            .value,
        MAX_WRITE as u64
    );
    assert_eq!(q.post_view(&write, true).unwrap_err(), Stale);
    q.cleanup(7);
    assert_eq!(q.post_view(&write, true).unwrap_err(), Denied);
}

#[test]
fn namespace_changes_require_writable_view_and_open_nonroot_handle() {
    let mut q = Broker::new();
    let session = connect(&mut q, 1);
    let mut frame = [0; FRAME];
    let rename = Request {
        session,
        sequence: 1,
        op: Op::Move,
        handle: 2,
        offset: ROOT,
        length: 3,
        data: b"new",
    };
    let delete = Request {
        op: Op::Disposition,
        offset: 1,
        length: 0,
        data: &[],
        ..rename
    };
    for r in [
        rename,
        Request {
            op: Op::Replace,
            ..rename
        },
        delete,
    ] {
        let len = r.encode(&mut frame).unwrap();
        assert_eq!(q.control(1, LAB_POST, &frame[..len], 0), Err(Unsupported));
        assert_eq!(q.post_view(&r, false).unwrap_err(), Unsupported);
        assert!(q.post_view(&Request { handle: ROOT, ..r }, true).is_err());
    }
    for name in [b"CON", b"x:y", b"x/y", b"x. "] {
        assert!(q
            .post_view(
                &Request {
                    data: name,
                    ..rename
                },
                true
            )
            .is_err());
    }
    assert!(q
        .post_view(
            &Request {
                offset: 2,
                ..delete
            },
            true
        )
        .is_err());
    assert!(q.post_view(&delete, true).is_ok());
}

#[test]
fn view_metadata_is_exact_and_rejects_unusable_identity() {
    use nixmount_protocol::reply::{FileInfo, FILE};
    let info = FileInfo {
        kind: FILE,
        links: 2,
        object: 3,
        allocated: 4096,
        times: [4, 5, 6, 7],
    };
    let good = info.encode();
    assert_eq!(FileInfo::decode(&good), Some(info));
    for i in 0..good.len() {
        assert!(FileInfo::decode(&good[..i]).is_none());
    }
    for i in [0, 1, 8, 23, 31, 39, 47, 55] {
        let mut bad = good;
        bad[i] = if i == 8 { 0 } else { 0xff };
        assert!(FileInfo::decode(&bad).is_none());
    }
}
