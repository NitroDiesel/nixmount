//! Which names a folder has, whatever their case. Kept for the folders used last, as far as there
//! is room for that. Without it each search goes through the folder.
use super::*;
use std::collections::BTreeSet;
use std::hash::{BuildHasher, RandomState};

/// Bytes for one volume, so that a drive with enormous folders leaves some to the others.
const MAX_NAMES: usize = 32 << 20;
/// What a name takes beside its bytes.
const EACH: usize = 96;
/// What a folder takes beside its names.
const FOLDER: usize = 256;

/// The names of one folder. Filled from one scan, then kept current by the session, the only
/// writer.
#[derive(Default)]
struct Folder {
    /// Each with a hash of its folded form.
    names: BTreeSet<(u64, Box<[u8]>)>,
    size: usize,
}

pub(super) struct Folded {
    folders: HashMap<Ino, Folder>,
    /// Of all of them, and of the one that is being read.
    size: usize,
    room: Part,
    hasher: RandomState,
}

fn folded(name: &[u8]) -> Vec<u16> {
    names::fold(&names::to_windows(name))
}

impl Folded {
    pub fn new(room: Part) -> Folded {
        Folded { folders: HashMap::new(), size: 0, room, hasher: RandomState::new() }
    }

    fn grow(&mut self, by: usize) -> bool {
        let size = self.size + by;
        if size > MAX_NAMES || !self.room.hold(size) {
            return false;
        }
        self.size = size;
        true
    }

    /// Like `grow`, at the cost of the other folders if need be.
    fn make_room(&mut self, by: usize) -> bool {
        if self.grow(by) {
            return true;
        }
        let others = std::mem::take(&mut self.folders);
        self.shrink(others.values().map(|f| f.size).sum());
        !others.is_empty() && self.grow(by)
    }

    fn shrink(&mut self, by: usize) {
        self.size -= by;
        self.room.hold(self.size);
    }

    /// The names in `dir` that Windows takes for this one, but no more than two.
    pub fn find(&mut self, fs: &dyn Filesystem, dir: Ino, name: &[u16]) -> fscore::Result<Vec<Vec<u8>>> {
        let wanted = names::fold(name);
        if let Some(f) = self.folders.get(&dir) {
            let hash = self.hasher.hash_one(&wanted);
            let near = f.names.range((hash, Box::default())..).take_while(|(h, _)| *h == hash);
            return Ok(near.filter(|(_, n)| folded(n) == wanted).take(2).map(|(_, n)| n.to_vec()).collect());
        }
        let mut same = vec![];
        let mut all = self.make_room(FOLDER).then(|| Folder { size: FOLDER, ..Folder::default() });
        let read = fs.read_dir(dir, 0, &mut |_, e| {
            let key = folded(&e.name);
            if key == wanted && same.len() < 2 {
                same.push(e.name.clone());
            }
            if let Some(f) = &mut all {
                let size = EACH + e.name.len();
                if self.make_room(size) {
                    f.size += size;
                    f.names.insert((self.hasher.hash_one(&key), e.name.into()));
                } else {
                    self.shrink(f.size);
                    all = None;
                }
            }
            true
        });
        match (all, &read) {
            (Some(f), Ok(())) => drop(self.folders.insert(dir, f)),
            (Some(f), Err(_)) => self.shrink(f.size),
            _ => {}
        }
        read.map(|()| same)
    }

    pub fn added(&mut self, dir: Ino, name: &[u8]) {
        if !self.folders.contains_key(&dir) {
            return;
        }
        let size = EACH + name.len();
        if !self.grow(size) {
            return self.forget(dir);
        }
        let hash = self.hasher.hash_one(folded(name));
        if let Some(f) = self.folders.get_mut(&dir) {
            if f.names.insert((hash, name.into())) {
                f.size += size;
            } else {
                self.shrink(size);
            }
        }
    }

    pub fn removed(&mut self, dir: Ino, name: &[u8]) {
        let hash = self.hasher.hash_one(folded(name));
        if let Some(f) = self.folders.get_mut(&dir) {
            if f.names.remove(&(hash, name.into())) {
                let size = EACH + name.len();
                f.size -= size;
                self.shrink(size);
            }
        }
    }

    pub fn forget(&mut self, dir: Ino) {
        if let Some(f) = self.folders.remove(&dir) {
            self.shrink(f.size);
        }
    }
}
