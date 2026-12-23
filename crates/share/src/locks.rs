//! Byte-range locks. They bind every program on the drive, as on any Windows volume, and live in
//! the server only: Linux filesystems don't store them.
use crate::{budget::{Budget, Part}, conn::Waiter, lock, status::*, wire::Range};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;

const EXCLUSIVE: u32 = 2;
const UNLOCK: u32 = 4;
const AT_ONCE: u32 = 0x10;
/// For one file. Databases hold a handful.
const MAX_HELD: usize = 4096;

struct Held {
    handle: u64,
    start: u64,
    end: u64,
    exclusive: bool,
}

struct Waiting {
    who: Waiter,
    handle: u64,
    range: Range,
}

struct File {
    held: Vec<Held>,
    waiting: VecDeque<Waiting>,
    room: Part,
}

impl File {
    fn len(&self) -> usize {
        self.held.len() + self.waiting.len()
    }

    /// After locks have gone. Lists keep their memory otherwise.
    fn tidy(&mut self) {
        self.room.hold(self.len());
        if self.held.capacity() > 4 * self.held.len() + 16 {
            self.held.shrink_to_fit();
        }
        if self.waiting.capacity() > 4 * self.waiting.len() + 16 {
            self.waiting.shrink_to_fit();
        }
    }

    fn free(&self, handle: u64, r: Range) -> bool {
        let exclusive = r.flags & EXCLUSIVE != 0;
        // A shared lock may lie on an exclusive one of the same handle, but not the other way round.
        !self.held.iter().any(|h| overlap(h, r.offset, r.offset + r.length) && (exclusive || (h.exclusive && h.handle != handle)))
    }

    /// Gives waiting requests what has become free, in the order they came.
    fn wake(&mut self) -> Vec<Waiter> {
        let mut done = vec![];
        let mut i = 0;
        while let Some(w) = self.waiting.get(i) {
            if self.free(w.handle, w.range) {
                if let Some(w) = self.waiting.remove(i) {
                    self.held.push(held(w.handle, w.range));
                    done.push(w.who);
                }
            } else {
                i += 1;
            }
        }
        done
    }
}

fn overlap(h: &Held, start: u64, end: u64) -> bool {
    h.start < end && start < h.end
}

fn held(handle: u64, r: Range) -> Held {
    Held { handle, start: r.offset, end: r.offset + r.length, exclusive: r.flags & EXCLUSIVE != 0 }
}

/// The locks of all files of a volume, by the number that all opens of a file share.
pub struct Locks {
    room: Budget,
    files: Mutex<HashMap<u64, File>>,
    count: AtomicUsize,
}

pub enum Outcome {
    Now(u32),
    /// The answer follows once the range is free.
    Later,
}

impl Locks {
    pub fn new(room: Budget) -> Locks {
        Locks { room, files: Mutex::default(), count: AtomicUsize::new(0) }
    }

    /// Changes the locks of one file.
    fn update<T>(&self, node: u64, change: impl FnOnce(&mut File) -> T) -> T {
        let mut files = lock(&self.files);
        let f = files.entry(node).or_insert_with(|| File { held: vec![], waiting: VecDeque::new(), room: self.room.part() });
        let r = change(f);
        f.tidy();
        if f.len() == 0 {
            files.remove(&node);
        }
        self.count.store(files.len(), SeqCst);
        r
    }

    /// All ranges or none. `later` makes the way to answer a request that has to wait.
    pub fn request(&self, node: u64, handle: u64, ranges: &[Range], later: impl FnOnce() -> Result<Waiter, u32>) -> Outcome {
        if ranges.iter().any(|r| r.offset.checked_add(r.length).is_none()) {
            return Outcome::Now(INVALID_PARAMETER);
        }
        if ranges.iter().all(|r| r.flags == UNLOCK) {
            return Outcome::Now(self.unlock(node, handle, ranges));
        }
        if ranges.iter().any(|r| !matches!(r.flags & !AT_ONCE, 1 | EXCLUSIVE)) || (ranges.len() > 1 && ranges.iter().any(|r| r.flags & AT_ONCE == 0)) {
            return Outcome::Now(INVALID_PARAMETER);
        }
        self.update(node, |f| {
            let all = f.len() + ranges.len();
            if all > MAX_HELD || !f.room.hold(all) {
                return Outcome::Now(INSUFFICIENT_RESOURCES);
            }
            let before = f.held.len();
            for r in ranges {
                if f.free(handle, *r) {
                    f.held.push(held(handle, *r));
                } else if r.flags & AT_ONCE != 0 {
                    f.held.truncate(before);
                    return Outcome::Now(LOCK_NOT_GRANTED);
                } else {
                    return match later() {
                        Ok(who) => {
                            f.waiting.push_back(Waiting { who, handle, range: *r });
                            Outcome::Later
                        }
                        Err(status) => Outcome::Now(status),
                    };
                }
            }
            Outcome::Now(SUCCESS)
        })
    }

    fn unlock(&self, node: u64, handle: u64, ranges: &[Range]) -> u32 {
        let (status, done) = self.update(node, |f| {
            for r in ranges {
                let same = |h: &Held| h.handle == handle && h.start == r.offset && h.end == r.offset + r.length;
                match f.held.iter().position(same) {
                    Some(i) => drop(f.held.remove(i)),
                    None => return (RANGE_NOT_LOCKED, f.wake()),
                }
            }
            (SUCCESS, f.wake())
        });
        done.into_iter().for_each(granted);
        status
    }

    /// Whether another handle's lock stands in the way of reading or writing this range. A shared
    /// lock lets nobody write, not even its owner.
    pub fn blocks(&self, node: u64, handle: u64, offset: u64, length: usize, write: bool) -> bool {
        if length == 0 || self.count.load(SeqCst) == 0 {
            return false;
        }
        let end = offset.saturating_add(length as u64);
        lock(&self.files).get(&node).is_some_and(|f| {
            f.held.iter().any(|h| overlap(h, offset, end) && if h.exclusive { h.handle != handle } else { write })
        })
    }

    /// The handle was closed.
    pub fn release(&self, node: u64, handle: u64) {
        if self.count.load(SeqCst) == 0 {
            return;
        }
        let (gone, done) = self.update(node, |f| {
            f.held.retain(|h| h.handle != handle);
            let (gone, rest) = std::mem::take(&mut f.waiting).into_iter().partition::<Vec<_>, _>(|w| w.handle == handle);
            f.waiting = rest.into();
            (gone, f.wake())
        });
        for w in gone {
            w.who.done(RANGE_NOT_LOCKED, vec![]);
        }
        done.into_iter().for_each(granted);
    }

    /// Takes back a request that was cancelled.
    pub fn forget(&self, node: u64, id: u64) {
        let done = self.update(node, |f| {
            f.waiting.retain(|w| w.who.id != id);
            f.wake()
        });
        done.into_iter().for_each(granted);
    }

    /// The volume goes away.
    pub fn end(&self) {
        for f in std::mem::take(&mut *lock(&self.files)).into_values() {
            for w in f.waiting {
                w.who.done(NETWORK_NAME_DELETED, vec![]);
            }
        }
    }
}

fn granted(w: Waiter) {
    w.done(SUCCESS, vec![4, 0, 0, 0]);
}
