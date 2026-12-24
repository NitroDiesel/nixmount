//! Tells programs such as Explorer what changed in the folders they watch.
use crate::{budget::{Budget, Part}, conn::Waiter, lock, status::*};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

pub const FILE_NAME: u32 = 1;
pub const DIR_NAME: u32 = 2;
pub const ATTRIBUTES: u32 = 4;
pub const SIZE: u32 = 8;
pub const LAST_WRITE: u32 = 0x10;
pub const CREATION: u32 = 0x40;

pub const ADDED: u32 = 1;
pub const REMOVED: u32 = 2;
pub const MODIFIED: u32 = 3;
pub const RENAMED_FROM: u32 = 4;
pub const RENAMED_TO: u32 = 5;

/// Kept per folder for a program that is slow to ask. Beyond it, or when all folders together have
/// used up what there is for the person, that program is told to look at the whole folder again.
const MAX_KEPT: usize = 32 * 1024;
/// What one change takes in memory, beside its name.
const EACH: usize = 64;
const SEPARATOR: u16 = b'\\' as u16;

/// One folder handle that is being watched. What to report is settled by its first request.
pub struct Watch {
    tree: bool,
    filter: u32,
    state: Mutex<State>,
}

struct State {
    folder: Vec<u16>,
    events: VecDeque<(u32, Vec<u16>)>,
    /// Of the answer that they make.
    size: usize,
    room: Part,
    /// Too much happened to keep it all.
    lost: bool,
    waiting: VecDeque<(Waiter, usize)>,
}

fn encoded(name: &[u16]) -> usize {
    (12 + name.len() * 2).next_multiple_of(4)
}

impl State {
    fn keep(&mut self, action: u32, name: &[u16]) {
        let size = self.size + encoded(name);
        let memory = size + (self.events.len() + 1) * EACH;
        if self.lost || size > MAX_KEPT || !self.room.hold(memory) {
            self.clear();
            self.lost = true;
            return;
        }
        self.size = size;
        self.events.push_back((action, name.to_vec()));
    }

    /// Gives the memory back too, which the list would otherwise keep.
    fn clear(&mut self) -> VecDeque<(u32, Vec<u16>)> {
        (self.size, self.lost) = (0, false);
        self.room.hold(0);
        std::mem::take(&mut self.events)
    }

    fn take(&mut self, max: usize) -> Option<(u32, Vec<u8>)> {
        if self.lost || self.size > max {
            self.clear();
            return Some((NOTIFY_ENUM_DIR, vec![]));
        }
        if self.events.is_empty() {
            return None;
        }
        let mut out = vec![0; 8];
        let mut last = 0;
        for (i, (action, name)) in self.clear().into_iter().enumerate() {
            let at = out.len();
            if i > 0 {
                out[last..last + 4].copy_from_slice(&((at - last) as u32).to_le_bytes());
            }
            last = at;
            out.extend([0; 4]);
            out.extend(action.to_le_bytes());
            out.extend((name.len() as u32 * 2).to_le_bytes());
            out.extend(name.iter().flat_map(|u| u.to_le_bytes()));
            out.resize(out.len().next_multiple_of(4), 0);
        }
        let len = out.len() as u32 - 8;
        out[..2].copy_from_slice(&9u16.to_le_bytes());
        out[2..4].copy_from_slice(&72u16.to_le_bytes());
        out[4..8].copy_from_slice(&len.to_le_bytes());
        Some((SUCCESS, out))
    }
}

impl Watch {
    /// Answers at once if something has already happened, otherwise once it does.
    pub fn wait(&self, who: Waiter, max: usize) -> Option<(u32, Vec<u8>)> {
        let mut s = lock(&self.state);
        let ready = if s.waiting.is_empty() { s.take(max) } else { None };
        if ready.is_none() {
            s.waiting.push_back((who, max));
        }
        ready
    }

    pub fn forget(&self, id: u64) {
        lock(&self.state).waiting.retain(|(w, _)| w.id != id);
    }

    fn end(&self, status: u32) {
        let waiting = std::mem::take(&mut lock(&self.state).waiting);
        for (w, _) in waiting {
            w.done(status, vec![]);
        }
    }
}

/// All watched folders of a volume.
pub struct Watches {
    room: Budget,
    all: Mutex<Vec<Arc<Watch>>>,
    /// Spares everyone the lock while nobody watches.
    count: AtomicUsize,
}

impl Watches {
    pub fn new(room: Budget) -> Watches {
        Watches { room, all: Mutex::default(), count: AtomicUsize::new(0) }
    }

    pub fn add(&self, folder: Vec<u16>, tree: bool, filter: u32) -> Arc<Watch> {
        let w = Arc::new(Watch { tree, filter, state: Mutex::new(State {
            folder,
            events: VecDeque::new(),
            size: 0,
            room: self.room.part(),
            lost: false,
            waiting: VecDeque::new(),
        }) });
        let mut all = lock(&self.all);
        all.push(w.clone());
        self.count.store(all.len(), SeqCst);
        w
    }

    /// Its folder handle was closed.
    pub fn remove(&self, w: &Arc<Watch>) {
        let mut all = lock(&self.all);
        all.retain(|o| !Arc::ptr_eq(o, w));
        self.count.store(all.len(), SeqCst);
        drop(all);
        w.end(NOTIFY_CLEANUP);
    }

    pub fn any(&self) -> bool {
        self.count.load(SeqCst) != 0
    }

    /// `path` is below the volume root, `what` the kind of change.
    pub fn report(&self, action: u32, path: &[u16], what: u32) {
        if !self.any() {
            return;
        }
        let mut done = vec![];
        for w in lock(&self.all).iter().filter(|w| w.filter & what != 0) {
            let mut s = lock(&w.state);
            let Some(name) = path.strip_prefix(&s.folder[..]).and_then(|p| p.strip_prefix(&[SEPARATOR])) else { continue };
            if name.is_empty() || (!w.tree && name.contains(&SEPARATOR)) {
                continue;
            }
            // Many small writes to one file are one piece of news.
            if s.events.back().is_some_and(|(a, n)| *a == action && action == MODIFIED && n == name) {
                continue;
            }
            s.keep(action, name);
            // A renamed file is told in one piece: its new name follows at once.
            if action != RENAMED_FROM {
                if let Some((who, max)) = s.waiting.pop_front() {
                    if let Some((status, data)) = s.take(max) {
                        done.push((who, status, data));
                    }
                }
            }
        }
        for (who, status, data) in done {
            who.done(status, data);
        }
    }

    /// Follows watched folders when they or one above them get another name.
    pub fn moved(&self, from: &[u16], to: &[u16]) {
        if !self.any() {
            return;
        }
        for w in lock(&self.all).iter() {
            let mut s = lock(&w.state);
            let rest = s.folder.strip_prefix(from).filter(|r| r.is_empty() || r[0] == SEPARATOR);
            if let Some(new) = rest.map(|r| [to, r].concat()) {
                s.folder = new;
            }
        }
    }

    /// Answers everybody who waits for news of this folder, which is about to go.
    pub fn deleting(&self, folder: &[u16]) {
        let these: Vec<_> = lock(&self.all).iter().filter(|w| lock(&w.state).folder == folder).cloned().collect();
        for w in these {
            w.end(DELETE_PENDING);
        }
    }

    /// The volume goes away.
    pub fn end(&self) {
        for w in lock(&self.all).iter() {
            w.end(NOTIFY_CLEANUP);
        }
    }
}
