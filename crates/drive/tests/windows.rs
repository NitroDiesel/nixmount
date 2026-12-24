//! What Wi        assert!(disk.contains(&"Work".into()) && !disk.iter().any(|n| n.contains("nixmount")));dows applications rely on: names, searches, sharing and
//! simultaneous requests, on both filesystems.
mod common;
#[path = "../../ext4/tests/common/mod.rs"]
mod crafted;
use common::*;
use fscore::{Filesystem, NewNode, Owner};
use nixmount_drive::budget::{Budget, Room};
use nixmount_drive::{names, Session};
use nixmount_protocol::{
    reply::{Expected, Status, CREATED, DOES_NOT_EXIST, EXISTS, FRAME, MAX_WRITE, OPENED},
    request::*,
};
use std::num::NonZeroU64;
use std::sync::{
    atomic::{AtomicU64, Ordering::SeqCst},
    Arc, Barrier,
};

const OWNER: Owner = Owner {
    mode: 0o644,
    uid: 0,
    gid: 0,
};

fn seed(fs: &dyn Filesystem, dir: &str, names: &[&[u8]]) {
    let owner = Owner {
        mode: 0o755,
        ..OWNER
    };
    let dir = fs
        .create(fs.root(), dir.as_bytes(), NewNode::Dir, owner)
        .unwrap();
    for name in names {
        let ino = fs.create(dir, name, NewNode::File, OWNER).unwrap();
        fs.write_full(ino, 0, name).unwrap();
    }
}

#[test]
fn every_linux_name_is_listed_once_and_opens_exactly_that_file() {
    let odd: &[&[u8]] = &[
        b"a:b",
        b"a\\b",
        b"a*",
        b"a?",
        b"\"q\"",
        b"<x>",
        b"p|q",
        b"dot.",
        b"dot",
        b"space ",
        b"space",
        b"CON",
        b"con.txt",
        b"NUL",
        b"tab\there",
        b"\xff\xfe",
        "naïve 日本語".as_bytes(),
        b"Case",
        b"case",
        b"CASE",
        "\u{f03a}".as_bytes(),
        b":",
    ];
    for kind in KINDS {
        let fs = mount(kind, image(kind), true);
        seed(&*fs, "odd", odd);
        let mut w = Worker::new(fs);
        let dir = w.open(ROOT, "odd");
        let (listed, end) = w.list(dir, "*", 4096);
        assert_eq!(end, Status::End);
        let mut unique = listed.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), odd.len() + 2, "{listed:?}");
        for name in odd {
            let shown = String::from_utf16(&names::to_windows(name)).unwrap();
            assert!(listed.contains(&shown), "{shown:?}");
            let h = w.open(dir, &shown);
            assert_eq!(w.read(h, 0, 64), *name);
            assert_eq!(w.path(h), format!("\\odd\\{shown}"));
            w.close(h);
        }
        // Raw forms Windows would never hand back are refused, not guessed.
        for bad in ["a:b", "a*", "dot.", "CON", "x\u{f061}"] {
            w.refused(dir, bad, Status::BadName);
        }
        w.refused(dir, "cASE", Status::Exists);
        // Creating a name that differs only in case from two others too.
        let any = OpenArgs {
            disposition: OPEN_IF,
            ..OPEN_ALL
        };
        assert_eq!(
            w.try_open(dir, &wide("cASE"), any).unwrap_err(),
            Status::Exists
        );
        w.close(dir);
        w.session.detach().unwrap();
    }
}

/// Exactly, and all of it comes back.
#[test]
fn paths_count_against_a_limit_that_is_shared() {
    for kind in KINDS {
        let fs = mount(kind, image(kind), true);
        seed(&*fs, "Work", &[b"a", b"b"]);
        let mut w = Worker::new(fs);
        let room = Room {
            names: Budget::new(0),
            paths: Budget::new(400),
        };
        w.session.draw_from(&room);
        let open: Vec<_> = (0..10).map(|_| w.open(ROOT, "Work\\a")).collect();
        assert_eq!(room.paths.left(), 400 - 10 * 4 * 7);
        // One path after it has been renamed, for each time that it is open.
        w.call(Op::Move, open[0], 0, &wide("abcde"), Status::NoSpace);
        assert_eq!(room.paths.left(), 400 - 10 * 4 * 7);
        w.call(Op::Move, open[0], 0, &wide("abc"), Status::Ok);
        assert_eq!(room.paths.left(), 400 - 10 * 4 * 9);
        assert_eq!(w.path(open[9]), "\\Work\\abc");
        assert_eq!(
            w.try_open(ROOT, &wide("Work\\b too long"), OPEN_ALL).unwrap_err(),
            Status::NoSpace
        );
        open.into_iter().for_each(|h| w.close(h));
        assert_eq!(room.paths.left(), 400);
        w.session.detach().unwrap();
    }
}

#[test]
fn a_name_matches_in_any_case_until_that_would_be_ambiguous() {
    // Whether there is memory to remember names or not.
    for (kind, bytes) in KINDS.iter().flat_map(|k| [(*k, 0), (*k, 700), (*k, 1 << 20)]) {
        let dev = image(kind);
        let fs = mount(kind, dev.clone(), true);
        seed(&*fs, "Work", &[b"Readme.TXT", "Éa".as_bytes()]);
        let mut w = Worker::new(fs);
        w.session.draw_from(&Room {
            names: Budget::new(bytes),
            paths: Budget::new(1 << 20),
        });
        let h = w.open(ROOT, "\\wORK\\README.txt");
        assert_eq!(w.path(h), "\\Work\\Readme.TXT");
        let create = OpenArgs {
            disposition: CREATE,
            ..OPEN_ALL
        };
        let again = w.try_open(ROOT, &wide("work\\readme.txt"), create);
        assert_eq!(again.unwrap_err(), Status::Exists);
        let e = w.open(ROOT, "work\\éA");
        w.close(e);
        w.call(Op::Move, h, 0, &wide("README.txt"), Status::Ok);
        assert_eq!(w.path(h), "\\Work\\README.txt");
        w.close(h);
        let dir = w.open(ROOT, "work");
        let (listed, _) = w.list(dir, "*", 16384);
        assert!(listed.contains(&"README.txt".into()) && !listed.contains(&"Readme.TXT".into()));
        // The remembered directory follows every change made here.
        let other = w.create(dir, "other");
        w.call(Op::Move, other, 0, &wide("Renamed"), Status::Ok);
        w.refused(dir, "OTHER", Status::Missing);
        let same = w.open(dir, "RENAMED");
        w.call(Op::Disposition, same, 1, &[], Status::Ok);
        w.close(same);
        w.close(other);
        w.refused(dir, "renamed", Status::Missing);
        w.close(dir);
        for (pattern, want) in [
            ("readme.TXT", (vec!["README.txt".to_string()], Status::End)),
            ("missing", (vec![], Status::NoMatch)),
        ] {
            let dir = w.open(ROOT, "work");
            assert_eq!(w.list(dir, pattern, 4096), want);
            w.close(dir);
        }
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        let dir = fs.lookup(fs.root(), b"Work").unwrap();
        fs.lookup(dir, b"README.txt").unwrap();
        fs.unmount().unwrap();
    }
}

/// More names than are remembered are gone through each time, with the same answers.
#[test]
fn a_huge_folder_is_searched_without_remembering_it() {
    let d = crafted::volume(1000);
    crafted::repeating_directory(&d, 100);
    let mut w = Worker::new(mount("ext4", Arc::new(d), true));
    let h = w.open(ROOT, "LAST");
    assert_eq!(w.path(h), "\\last");
    w.close(h);
    w.refused(ROOT, "N042", Status::Exists);
    w.refused(ROOT, "N999X", Status::Missing);
}

#[test]
fn searches_page_filter_and_restart() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let dir = w.open(ROOT, "wide");
        for capacity in [150, 1000, 16384] {
            let (mut listed, end) = w.list(dir, "*", capacity);
            assert_eq!((listed.len(), end), (302, Status::End));
            assert_eq!(listed[..2], [".", ".."]);
            listed.sort();
            listed.dedup();
            assert_eq!(listed.len(), 302);
        }
        w.close(dir);
        for (pattern, count) in [("FILE-1?", 10), ("*-3", 1), ("<", 302), ("file-300", 1)] {
            let dir = w.open(ROOT, "wide");
            let (listed, end) = w.list(dir, pattern, 700);
            assert_eq!((listed.len(), end), (count, Status::End), "{pattern}");
            // The first pattern stays, even across a restart.
            assert_eq!(w.list(dir, "*", 700).0, listed);
            w.close(dir);
        }
        let root = w.open(ROOT, "");
        assert!(!w.list(root, "*", 16384).0.contains(&"..".into()));
        assert_eq!(w.list(root, "*", 104), (vec![], Status::TooSmall));
        w.close(root);
        w.session.detach().unwrap();
    }
}

#[test]
fn open_dispositions_report_what_happened() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let with = |disposition, flags| OpenArgs {
            disposition,
            flags,
            ..OPEN_ALL
        };
        let mut check = |path: &str, args, want: Result<u8, Status>| {
            let got = w.try_open(ROOT, &wide(path), args);
            assert_eq!(got.map(|g| g.1), want, "{path} {args:?}");
            if let Ok((h, ..)) = got {
                w.close(h);
            }
        };
        use Status::{BadName, Denied, Exists, IsDir, Missing, NoPath, NotDir, Unsupported};
        check("new", with(OPEN, 0), Err(Missing));
        check("new", with(OVERWRITE, 0), Err(Missing));
        check("no\\new", with(OPEN_IF, 0), Err(NoPath));
        check("hello.txt\\new", with(OPEN_IF, 0), Err(NoPath));
        check("new", with(OPEN_IF, 0), Ok(CREATED));
        check("new", with(OPEN_IF, 0), Ok(OPENED));
        check("new", with(OVERWRITE_IF, 0), Ok(OPENED));
        check("new", with(CREATE, 0), Err(Exists));
        check("new", with(OPEN, DIRECTORY_FILE), Err(NotDir));
        for disposition in [OPEN, CREATE, OPEN_IF] {
            check("new\\", with(disposition, 0), Err(NotDir));
            check("docs\\", with(disposition, NON_DIRECTORY_FILE), Err(IsDir));
        }
        check("none\\", with(OPEN, 0), Err(Missing));
        check("none\\", with(CREATE, NON_DIRECTORY_FILE), Err(NotDir));
        check("docs", with(OPEN, NON_DIRECTORY_FILE), Err(IsDir));
        check("docs", with(OVERWRITE_IF, 0), Err(IsDir));
        check("docs\\", with(OPEN, 0), Ok(OPENED));
        check("made\\", with(OPEN_IF, DIRECTORY_FILE), Ok(CREATED));
        check("made\\", with(CREATE, DIRECTORY_FILE), Err(Exists));
        check("docs\\\\x", with(OPEN, 0), Err(BadName));
        check("new", with(OPEN, TARGET_PARENT), Ok(EXISTS));
        check("fresh", with(OPEN, TARGET_PARENT), Ok(DOES_NOT_EXIST));
        check("a:b", with(OPEN, TARGET_PARENT), Err(BadName));
        check("", with(OPEN, 0), Ok(OPENED));
        check("", with(CREATE, 0), Err(Denied));
        check("link", with(OPEN, 0), Err(Unsupported));
        check("new", with(OPEN, DELETE_ON_CLOSE), Ok(OPENED));
        check("new", with(OPEN, 0), Err(Missing));
        w.session.detach().unwrap();
    }
}

#[test]
fn share_modes_are_checked_both_ways_and_end_with_the_handle() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let with = |rights, share| OpenArgs {
            rights,
            share,
            ..OPEN_ALL
        };
        let path = wide("hello.txt");
        for (first, second, allowed) in [
            ((READ_DATA, 1), (READ_DATA, 1), true),
            ((READ_DATA, 1), (WRITE_DATA, 7), false),
            ((WRITE_DATA, 7), (READ_DATA, 1), false),
            ((WRITE_DATA, 7), (READ_DATA, 3), true),
            ((READ_DATA, 3), (DELETE, 7), false),
            ((DELETE, 7), (READ_DATA, 3), false),
            ((DELETE, 7), (READ_DATA, 4), true),
            ((READ_DATA, 0), (READ_DATA, 7), false),
            // Metadata access never conflicts.
            ((READ_DATA, 0), (0x80, 0), true),
            ((0x80, 0), (WRITE_DATA, 0), true),
            ((EXECUTE, 0), (READ_DATA, 7), false),
        ] {
            let held = w.try_open(ROOT, &path, with(first.0, first.1)).unwrap().0;
            let got = w.try_open(ROOT, &path, with(second.0, second.1));
            assert_eq!(
                got.map(|_| ()),
                if allowed {
                    Ok(())
                } else {
                    Err(Status::Sharing)
                }
            );
            if let Ok((h, ..)) = got {
                w.close(h);
            }
            // Only the handle counts, not a mapping that outlives it.
            w.call(Op::Cleanup, held, 0, &[], Status::Ok);
            let free = w.try_open(ROOT, &path, with(ALL, 0)).unwrap().0;
            w.close(free);
            w.call(Op::Close, held, 0, &[], Status::Ok);
        }
        w.session.detach().unwrap();
    }
}

#[test]
fn read_only_files_refuse_changes_until_the_attribute_is_cleared() {
    let attributes = |bits: u32| {
        let mut data = vec![0; 24];
        data.extend(bits.to_le_bytes());
        data
    };
    for kind in KINDS {
        let dev = image(kind);
        let mut w = Worker::new(mount(kind, dev.clone(), true));
        let h = w.create(ROOT, "guarded");
        w.call(Op::SetInfo, h, 0, &attributes(0x21), Status::Ok);
        assert!(w.info(h).read_only);
        w.call(Op::Disposition, h, 1, &[], Status::Denied);
        // The handle that was already open keeps its access.
        w.call(Op::Write, h, 0, b"x", Status::Ok);
        let source = w.create(ROOT, "source");
        w.close(h);
        w.refused(ROOT, "guarded", Status::Denied);
        w.call(Op::Replace, source, 0, &wide("guarded"), Status::Denied);
        let read = OpenArgs {
            rights: READ_DATA | DELETE,
            ..OPEN_ALL
        };
        let h = w.try_open(ROOT, &wide("guarded"), read).unwrap().0;
        // Zero leaves attributes alone, hidden and system are accepted.
        w.call(Op::SetInfo, h, 0, &attributes(0), Status::Ok);
        assert!(w.info(h).read_only);
        w.call(Op::SetInfo, h, 0, &attributes(0x6), Status::Ok);
        assert!(!w.info(h).read_only);
        w.call(Op::SetInfo, h, 0, &attributes(1), Status::Ok);
        w.call(Op::Disposition, h, 3, &[], Status::Ok);
        w.close(h);
        w.refused(ROOT, "guarded", Status::Missing);
        let born = OpenArgs {
            attributes: 1,
            disposition: CREATE,
            ..OPEN_ALL
        };
        let (h, _, info) = w.try_open(ROOT, &wide("born"), born).unwrap();
        assert!(info.read_only);
        w.close(h);
        w.session.detach().unwrap();
        let fs = mount(kind, dev, false);
        let ino = fs.lookup(fs.root(), b"born").unwrap();
        assert_eq!(fs.stat(ino).unwrap().mode, 0o400);
        fs.unmount().unwrap();
    }
}

/// Requests of many clients on one session, without a broker in between.
struct Client<'a> {
    session: &'a Session,
    sequence: &'a AtomicU64,
}

impl Client<'_> {
    fn call(&self, op: Op, handle: u64, offset: u64, length: u32, data: &[u8]) -> (u64, Vec<u8>) {
        let r = Request {
            op,
            handle,
            offset,
            length,
            data,
            session: 1,
            sequence: self.sequence.fetch_add(1, SeqCst),
        };
        let mut frame = [0; FRAME];
        let n = r.encode(&mut frame).unwrap();
        let mut out = [0; FRAME];
        let reply = self.session.serve(&frame[..n], &mut out).unwrap();
        let reply = Expected::for_view(&r, true).unwrap().decode(reply).unwrap();
        assert_eq!(reply.status, Status::Ok, "{op:?}");
        (reply.value, reply.payload.to_vec())
    }
}

#[test]
fn simultaneous_requests_keep_every_file_and_append_intact() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 12;
    for kind in KINDS {
        let dev = image(kind);
        let session = Session::new(mount(kind, dev.clone(), true), 1.try_into().unwrap(), true);
        let sequence = AtomicU64::new(1);
        let start = Barrier::new(THREADS);
        let block = |thread: usize| vec![thread as u8 + 1; MAX_WRITE + 777];
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (session, sequence, start) = (&session, &sequence, &start);
                scope.spawn(move || {
                    let c = Client { session, sequence };
                    let open = |name: &str| {
                        let args = OpenArgs {
                            disposition: OPEN_IF,
                            ..OPEN_ALL
                        };
                        let name = wide(name);
                        c.call(Op::Open, ROOT, args.pack(), name.len() as u32, &name)
                            .0
                    };
                    let data = block(thread);
                    let write = |handle, offset| {
                        let size = (data.len() as u32).to_le_bytes();
                        let token = c.call(Op::BeginWrite, handle, offset, 4, &size).0;
                        let (a, b) = data.split_at(MAX_WRITE);
                        c.call(Op::WritePart, token, 0, a.len() as u32, a);
                        let at = a.len() as u64;
                        c.call(Op::WritePart, token, at, b.len() as u32, b);
                    };
                    start.wait();
                    let shared = open("shared");
                    for round in 0..ROUNDS {
                        write(shared, APPEND);
                        let own = open(&format!("own-{thread}"));
                        write(own, (round * data.len()) as u64);
                        let got = c.call(Op::Read, own, 0, 4096, &[]).1;
                        assert!(got.iter().all(|&b| b == thread as u8 + 1));
                        let temp = open(&format!("temp-{thread}-{round}"));
                        c.call(Op::Disposition, temp, 1, 0, &[]);
                        c.call(Op::Close, temp, 0, 0, &[]);
                        c.call(Op::Close, own, 0, 0, &[]);
                        if round == thread {
                            c.call(Op::Flush, shared, 0, 0, &[]);
                        }
                        session.tick();
                    }
                    c.call(Op::Close, shared, 0, 0, &[]);
                });
            }
        });
        session.detach().unwrap();
        let fs = mount(kind, dev, false);
        let load = |name: &str| {
            let ino = fs.lookup(fs.root(), name.as_bytes()).unwrap();
            let mut data = vec![0; fs.stat(ino).unwrap().size as usize];
            let mut at = 0;
            while at < data.len() {
                at += fs.read(ino, at as u64, &mut data[at..]).unwrap();
            }
            data
        };
        let mut appends = [0; THREADS];
        let shared = load("shared");
        for chunk in shared.chunks(block(0).len()) {
            let thread = chunk[0] as usize - 1;
            assert!(chunk == block(thread), "an append was split or overwritten");
            appends[thread] += 1;
        }
        assert_eq!(appends, [ROUNDS; THREADS]);
        for thread in 0..THREADS {
            assert!(load(&format!("own-{thread}")) == block(thread).repeat(ROUNDS));
        }
        fs.unmount().unwrap();
    }
}

#[test]
fn late_pages_never_extend_a_file_or_reach_a_deleted_one() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let h = w.create(ROOT, "mapped");
        w.call(Op::Write, h, 0, &[1; 100], Status::Ok);
        w.call(Op::WriteBack, h, 90, &[2; 4096], Status::Ok);
        w.call(Op::WriteBack, h, 4096, &[3; 4096], Status::Ok);
        assert_eq!(w.info(h).size, 100);
        assert_eq!(w.read(h, 88, 64), [vec![1; 2], vec![2; 10]].concat());
        w.call(Op::Disposition, h, 1, &[], Status::Ok);
        w.call(Op::Cleanup, h, 0, &[], Status::Ok);
        w.call(Op::WriteBack, h, 0, &[4; 10], Status::Missing);
        w.call(Op::Close, h, 0, &[], Status::Ok);
        w.session.detach().unwrap();
    }
}

#[test]
fn an_abandoned_open_never_deletes_its_file() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let args = OpenArgs {
            flags: DELETE_ON_CLOSE,
            ..OPEN_ALL
        };
        let h = w.try_open(ROOT, &wide("hello.txt"), args).unwrap().0;
        w.call(Op::Close, h, 0, &[], Status::Ok);
        let h = w.open(ROOT, "hello.txt");
        // Overwriting needs permission to write even through a read handle.
        let held = OpenArgs {
            rights: READ_DATA,
            share: 1,
            ..OPEN_ALL
        };
        w.close(h);
        let h = w.try_open(ROOT, &wide("hello.txt"), held).unwrap().0;
        let args = OpenArgs {
            disposition: OVERWRITE_IF,
            ..held
        };
        let got = w.try_open(ROOT, &wide("hello.txt"), args);
        assert_eq!(got.unwrap_err(), Status::Sharing);
        w.close(h);
        w.session.detach().unwrap();
    }
}

#[test]
fn a_new_file_never_passes_for_the_deleted_one_whose_inode_it_reuses() {
    for kind in KINDS {
        let mut w = Worker::new(mount(kind, image(kind), true));
        let old = w.create(ROOT, "temporary");
        let (second, node) = w.node(ROOT, "temporary");
        w.close(second);
        let object = w.info(old).object;
        w.call(Op::Disposition, old, 1, &[], Status::Ok);
        assert!(w.info(old).deleting);
        // Deleted, but a mapping still holds the old file.
        w.call(Op::Cleanup, old, 0, &[], Status::Ok);
        let new = w.create(ROOT, "document");
        let info = w.info(new);
        assert_eq!(info.object, object, "{kind}: the number is not reused");
        assert!(!info.deleting);
        let (again, fresh) = w.node(ROOT, "document");
        let (third, same) = w.node(ROOT, "document");
        assert_ne!(fresh, node);
        assert_eq!(fresh, same);
        w.call(Op::WriteBack, old, 0, &[1; 8], Status::Missing);
        w.call(Op::Close, old, 0, &[], Status::Ok);
        let (fourth, same) = w.node(ROOT, "document");
        assert_eq!(fresh, same);
        for h in [new, again, third, fourth] {
            w.close(h);
        }
        w.session.detach().unwrap();
    }
}

#[test]
fn space_of_deleted_files_is_free_at_once() {
    for kind in KINDS {
        let fs = mount(kind, image(kind), true);
        let free = fs.info().free_bytes;
        let mut w = Worker::new(fs);
        let part = vec![7; MAX_WRITE];
        let parts = 16;
        // Without a flush, more than fits in total but never at once.
        for _ in 0..2 * free / (parts * MAX_WRITE as u64) {
            let file = w.create(ROOT, "temporary");
            for i in 0..parts {
                w.call(Op::Write, file, i * MAX_WRITE as u64, &part, Status::Ok);
            }
            w.call(Op::Disposition, file, 1, &[], Status::Ok);
            w.close(file);
        }
        w.session.detach().unwrap();
    }
}

#[test]
fn each_hard_link_is_deleted_by_its_own_handles() {
    for kind in KINDS {
        let dev = image(kind);
        let fs = mount(kind, dev.clone(), true);
        let ino = fs.lookup(fs.root(), b"hello.txt").unwrap();
        for name in [b"second".as_slice(), b"third"] {
            fs.link(ino, fs.root(), name).unwrap();
        }
        let mut w = Worker::new(fs);
        let [first, second] = ["hello.txt", "second"].map(|name| w.open(ROOT, name));
        w.call(Op::Disposition, first, 1, &[], Status::Ok);
        assert!(w.info(first).deleting && !w.info(second).deleting);
        w.refused(ROOT, "hello.txt", Status::Pending);
        let third = w.open(ROOT, "third");
        w.call(Op::Disposition, second, 1, &[], Status::Ok);
        w.close(first);
        w.refused(ROOT, "hello.txt", Status::Missing);
        w.refused(ROOT, "second", Status::Pending);
        w.close(second);
        w.refused(ROOT, "second", Status::Missing);
        assert_eq!(w.read(third, 0, 5), b"hello");
        assert_eq!(w.info(third).links, 1);
        w.close(third);
        w.session.detach().unwrap();
    }
}

/// Every open file remembers its path. Programs can open one with a long path again and again, or
/// give a longer path to one that is already open many times.
#[test]
fn the_paths_of_open_files_have_a_limit() {
    let mut w = Worker::new(mount(KINDS[0], image(KINDS[0]), true));
    let folder = OpenArgs { disposition: CREATE, flags: DIRECTORY_FILE, ..OPEN_ALL };
    let mut deep = String::new();
    for _ in 0..10 {
        deep = format!("{deep}\\{}", "d".repeat(250));
        let h = w.try_open(ROOT, &wide(&deep), folder).unwrap().0;
        w.close(h);
    }
    let first = w.create(ROOT, "short");
    let mut short = vec![first];
    short.extend((0..7000).map(|_| w.open(ROOT, "short")));
    let dir = w.open(ROOT, &deep);
    w.call(Op::Move, first, dir, &wide("short"), Status::NoSpace);
    assert_eq!(w.path(first), "\\short", "nothing has moved");
    let mut long = vec![];
    let full = loop {
        match w.try_open(ROOT, &wide(&deep), OPEN_ALL) {
            Ok((h, ..)) => long.push(h),
            Err(e) => break e,
        }
    };
    assert_eq!(full, Status::NoSpace);
    assert!((6000..7000).contains(&long.len()), "{}", long.len());
    long.drain(..).for_each(|h| w.close(h));
    short.drain(1..).for_each(|h| w.close(h));
    w.call(Op::Move, first, dir, &wide("short"), Status::Ok);
    w.close(first);
    w.close(dir);
    w.session.detach().unwrap();
}

fn direct_open(s: &Session, path: &str, rights: u32, disposition: u8) -> Result<u64, Status> {
    let args = OpenArgs {
        rights,
        disposition,
        ..OPEN_ALL
    };
    let path: Vec<_> = path.encode_utf16().collect();
    s.direct().open(&path, args).map(|o| o.handle)
}

fn names_in(s: &Session, path: &str) -> Vec<String> {
    let h = direct_open(s, path, READ_DATA, OPEN).unwrap();
    let mut out = vec![0; 65536];
    let args = ListArgs {
        class: 12,
        restart: true,
        single: false,
        capacity: 65536,
    };
    let n = s.direct().list(h, args, true, &[], &mut out);
    s.direct().close(h).unwrap();
    let (mut names, mut b) = (vec![], &out[..n.unwrap_or(0)]);
    while let Some((head, _)) = b.split_first_chunk::<12>() {
        let number = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap()) as usize;
        let name: Vec<_> = b[12..12 + number(8)]
            .as_chunks()
            .0
            .iter()
            .map(|u| u16::from_le_bytes(*u))
            .collect();
        names.push(String::from_utf16(&name).unwrap());
        b = if number(0) == 0 { &[] } else { &b[number(0)..] };
    }
    names.retain(|n| n != "." && n != "..");
    names.sort();
    names
}

/// Deletes as `DeleteFile` does, with a handle of its own.
fn delete(s: &Session, path: &str, early: bool) -> Option<Vec<u16>> {
    let h = direct_open(s, path, DELETE, OPEN).unwrap();
    s.direct().delete(h, true, true, early).unwrap();
    s.direct().close(h).unwrap()
}

/// Another program still has it open. Its name is free at once, and that program goes on.
#[test]
fn a_file_deleted_early_is_gone_for_everybody_else() {
    // Whether the names of the folder are remembered or not.
    for (kind, bytes) in KINDS.iter().flat_map(|k| [(*k, 0), (*k, 1 << 20)]) {
        let dev = image(kind);
        let fs = mount(kind, dev.clone(), true);
        seed(&*fs, "Work", &[b"a", b"b", b"c"]);
        let mut s = Session::new(fs, NonZeroU64::MIN, true);
        s.draw_from(&Room {
            names: Budget::new(bytes),
            paths: Budget::new(1 << 20),
        });
        let d = s.direct();
        let all = READ_DATA | WRITE_DATA | DELETE;
        let (a, c) = (
            direct_open(&s, "Work\\a", all, OPEN).unwrap(),
            direct_open(&s, "Work\\c", READ_DATA, OPEN).unwrap(),
        );
        d.write(a, 0, b"old").unwrap();
        // Without that wish the name stays until the last handle is closed, as on Windows.
        assert_eq!(delete(&s, "Work\\c", false), None);
        assert_eq!(names_in(&s, "Work"), ["a", "b", "c"]);
        let refused = direct_open(&s, "Work\\c", READ_DATA, OPEN).unwrap_err();
        assert_eq!(refused, Status::Pending);
        assert_eq!(d.close(c).unwrap(), Some(wide_units("\\Work\\c")));

        assert_eq!(delete(&s, "work\\A", true), Some(wide_units("\\Work\\a")));
        assert_eq!(names_in(&s, "Work"), ["b"]);
        for name in ["Work\\a", "Work\\A"] {
            let e = direct_open(&s, name, READ_DATA, OPEN).unwrap_err();
            assert_eq!(e, Status::Missing);
        }
        assert!(d.info(a).unwrap().deleting);
        assert_eq!(d.delete(a, false, false, false), Err(Status::Missing));
        assert_eq!(d.rename(a, &wide_units("back"), false), Err(Status::Pending));
        d.delete(a, true, false, true).unwrap();
        // Something new can have the name, twice.
        let new = direct_open(&s, "Work\\a", all, CREATE).unwrap();
        d.write(new, 0, b"new one").unwrap();
        assert!(delete(&s, "Work\\a", true).is_some());
        let b = direct_open(&s, "Work\\b", DELETE, OPEN).unwrap();
        d.rename(b, &wide_units("Work\\A"), false).unwrap();
        d.rename(b, &wide_units("Work\\a"), false).unwrap();
        d.close(b).unwrap();
        assert_eq!(names_in(&s, "Work"), ["a"]);
        d.write(a, 3, b"er").unwrap();
        let mut data = [0; 16];
        assert_eq!(d.read(a, 0, &mut data), Ok(5));
        assert_eq!(&data[..5], b"older");
        assert_eq!(d.read(new, 0, &mut data), Ok(7));

        // Not even their folder has to stay.
        let e = direct_open(&s, "Work\\a", DELETE, OPEN).unwrap();
        d.delete(e, true, false, true).unwrap();
        d.close(e).unwrap();
        let watcher = direct_open(&s, "Work", READ_DATA, OPEN).unwrap();
        assert!(delete(&s, "Work", true).is_some());
        assert!(!names_in(&s, "").contains(&"Work".into()));
        let again = direct_open(&s, "Work", READ_DATA, CREATE).unwrap();
        d.close(again).unwrap();
        d.close(watcher).unwrap();
        assert_eq!(d.read(a, 0, &mut data), Ok(5));
        let left = names_in(&s, "");
        assert!(left.iter().all(|n| !n.contains("nixmount")), "{left:?}");
        // The news about it was told long ago.
        assert_eq!(d.close(a).unwrap(), None);
        d.close_all();
        s.detach().unwrap();
        let fs = mount(kind, dev, false);
        let mut disk = vec![];
        fs.read_dir(fs.root(), 0, &mut |_, e| {
            disk.push(String::from_utf8(e.name).unwrap());
            true
        })
        .unwrap();
        assert!(disk.contains(&"Work".into()));
        assert!(!disk.iter().any(|n| n.contains("nixmount")), "{disk:?}");
        fs.unmount().unwrap();
    }
}

fn wide_units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}
