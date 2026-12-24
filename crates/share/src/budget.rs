//! What the programs of one person can make the service remember, over all their drives and
//! connections.
pub use nixmount_drive::budget::{Budget, Part, Room};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub struct Budgets {
    /// Bytes of changes in watched folders that nobody has asked for yet.
    pub news: Budget,
    /// Bytes for names, and for open files and folders with their paths.
    pub room: Room,
    /// Locked ranges, and those that wait for one.
    pub locks: Budget,
    /// Bytes of requests, from before they are read until they are answered.
    pub requests: Budget,
    /// Bytes of answers, from before they are made until Windows has taken them.
    pub answers: Budget,
    /// Threads beyond the ones that each connection always has.
    pub helpers: Budget,
}

impl Default for Budgets {
    fn default() -> Budgets {
        Budgets {
            news: Budget::new(8 << 20),
            room: Room { names: Budget::new(64 << 20), paths: Budget::new(64 << 20) },
            locks: Budget::new(65536),
            requests: Budget::new(32 << 20),
            answers: Budget::new(32 << 20),
            helpers: Budget::new(64),
        }
    }
}

/// How long to wait for others to give something back, who don't tell.
const LOOK: Duration = Duration::from_millis(50);

/// Limits the bytes that one connection has under way. One item always gets in, so that no
/// connection has to wait until another one is done.
pub struct Gate {
    inside: Mutex<(usize, Part)>,
    left: Condvar,
}

/// What has got in. It leaves when this goes.
pub struct Pass {
    gate: Arc<Gate>,
    size: usize,
}

impl Gate {
    pub fn new(of: &Budget) -> Arc<Gate> {
        Arc::new(Gate { inside: Mutex::new((0, of.part())), left: Condvar::new() })
    }

    pub fn try_enter(self: &Arc<Self>, size: usize) -> Option<Pass> {
        let (inside, room) = &mut *crate::lock(&self.inside);
        if !room.hold(*inside + size) && *inside > 0 {
            return None;
        }
        *inside += size;
        Some(Pass { gate: self.clone(), size })
    }

    pub fn enter(self: &Arc<Self>, size: usize) -> Pass {
        loop {
            if let Some(pass) = self.try_enter(size) {
                return pass;
            }
            let inside = crate::lock(&self.inside);
            if inside.0 > 0 {
                drop(self.left.wait_timeout(inside, LOOK));
            }
        }
    }

    #[cfg(test)]
    pub fn inside(&self) -> usize {
        crate::lock(&self.inside).0
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let (inside, room) = &mut *crate::lock(&self.gate.inside);
        *inside -= self.size;
        room.hold(*inside);
        self.gate.left.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_always_gets_one_thing_through() {
        let all = Budget::new(10);
        let (a, b) = (Gate::new(&all), Gate::new(&all));
        let first = a.try_enter(8).unwrap();
        assert!(a.try_enter(3).is_none());
        // The other one has nothing yet, and nothing after that.
        let one = b.try_enter(5).unwrap();
        assert!(b.try_enter(1).is_none());
        assert_eq!((a.inside(), b.inside(), all.left()), (8, 5, 2));
        let waiting = std::thread::scope(|s| {
            let t = s.spawn(|| b.enter(4));
            drop(first);
            t.join().unwrap()
        });
        assert_eq!((b.inside(), all.left()), (9, 1));
        drop((one, waiting));
        assert_eq!((a.inside(), b.inside(), all.left()), (0, 0, 10));
    }
}
