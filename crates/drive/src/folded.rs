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
/// Of so many folders it is known at most that they are too large.
const MAX_LARGE: usize = 4096;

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
    /// Folders that there was no room for, and how much they need. Gone through each time, until
    /// they fit.
    large: HashMap<Ino, usize>,
    /// Of all of them, and of the one that is being read.
    size: usize,
    room: Part,
    hasher: RandomState,
}

fn folded(name: &[u8]) -> Vec<u16> {
    names::fold(&names::to_windows(name))
}

/// Whether a name certainly isn't `wanted`, which is folded. Most names tell without being folded
/// themselves: each ASCII character is one unit for Windows. Only the first letter of one can change,
/// in the name of a device.
fn differs(name: &[u8], wanted: &[u16]) -> bool {
    let other = |(b, w): (&u8, &u16)| b.is_ascii_alphanumeric() && u16::from(b.to_ascii_uppercase()) != *w;
    name.is_ascii() && (name.len() != wanted.len() || name.iter().zip(wanted).skip(1).any(other))
}

impl Folded {
    pub fn new(room: Part) -> Folded {
        Folded { folders: HashMap::new(), large: HashMap::new(), size: 0, room, hasher: RandomState::new() }
    }

    fn grow(&mut self, by: usize) -> bool {
        let size = self.size + by;
        if size > MAX_NAMES || !self.room.hold(size) {
            return false;
        }
        self.size = size;
        true
    }

    /// Whether `dir` may fit, as far as that is known. Other folders only go if it then does.
    fn make_room(&mut self, dir: Ino) -> bool {
        let Some(&size) = self.large.get(&dir) else { return true };
        let all = MAX_NAMES.min(self.room.most());
        if size > all {
            return false;
        }
        if self.size + size > all {
            let others = std::mem::take(&mut self.folders);
            self.shrink(others.values().map(|f| f.size).sum());
        }
        true
    }

    fn too_large(&mut self, dir: Ino, size: usize) {
        if self.large.len() >= MAX_LARGE {
            self.large.clear();
        }
        self.large.insert(dir, size);
    }

    fn shrink(&mut self, by: usize) {
        self.size -= by;
        self.room.hold(self.size);
    }

    /// The names in `dir` that Windows takes for this one, but no more than two. None of them is
    /// one that `hidden` says nobody may find.
    pub fn find(&mut self, fs: &dyn Filesystem, dir: Ino, name: &[u16], hidden: &dyn Fn(&[u8]) -> bool) -> fscore::Result<Vec<Vec<u8>>> {
        let wanted = names::fold(name);
        if let Some(f) = self.folders.get(&dir) {
            let hash = self.hasher.hash_one(&wanted);
            let near = f.names.range((hash, Box::default())..).take_while(|(h, _)| *h == hash);
            return Ok(near.filter(|(_, n)| folded(n) == wanted && !hidden(n)).take(2).map(|(_, n)| n.to_vec()).collect());
        }
        let mut same = vec![];
        // How much it needs is only worth finding out once.
        let count = self.make_room(dir);
        let mut needs = FOLDER;
        let mut all = (count && self.grow(FOLDER)).then(|| Folder { size: FOLDER, ..Folder::default() });
        let read = fs.read_dir(dir, 0, &mut |_, e| {
            let size = EACH + e.name.len();
            needs += size;
            if all.is_none() && differs(&e.name, &wanted) {
                return true;
            }
            let key = folded(&e.name);
            if key == wanted && same.len() < 2 && !hidden(&e.name) {
                same.push(e.name.clone());
            }
            if let Some(f) = &mut all {
                if self.grow(size) {
                    f.size += size;
                    f.names.insert((self.hasher.hash_one(&key), e.name.into()));
                } else {
                    self.shrink(f.size);
                    all = None;
                }
            }
            count || same.len() < 2
        });
        match (all, &read) {
            (Some(f), Ok(())) => {
                self.large.remove(&dir);
                self.folders.insert(dir, f);
            }
            (Some(f), Err(_)) => self.shrink(f.size),
            (None, Ok(())) if count => self.too_large(dir, needs),
            _ => {}
        }
        read.map(|()| same)
    }

    pub fn added(&mut self, dir: Ino, name: &[u8]) {
        let size = EACH + name.len();
        if let Some(needs) = self.large.get_mut(&dir) {
            *needs += size;
        }
        let Some(f) = self.folders.get(&dir) else { return };
        let needs = f.size + size;
        if !self.grow(size) {
            self.forget(dir);
            return self.too_large(dir, needs);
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
        if let Some(needs) = self.large.get_mut(&dir) {
            *needs = needs.saturating_sub(EACH + name.len());
        }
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
        self.large.remove(&dir);
        if let Some(f) = self.folders.remove(&dir) {
            self.shrink(f.size);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_is_told_apart_early_is_another_one() {
        let names: Vec<&[u8]> = vec![b"a", b"A", b"con", b"CON", b"cOn.txt", b"com1", b"b:c", b"B:C", b"ab.", b"ab ", b"AB.", b"ab", b"\xff", "é".as_bytes(), "É".as_bytes(), b"a_b", b"a-b"];
        for a in &names {
            for b in &names {
                let wanted = folded(b);
                assert!(!differs(a, &wanted) || folded(a) != wanted, "{a:?} {b:?}");
            }
        }
        assert!(differs(b"file1", &folded(b"file2")) && differs(b"file", &folded(b"files")));
    }
}
