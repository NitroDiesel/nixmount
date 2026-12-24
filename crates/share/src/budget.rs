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
    /// Requests and answers that were let in without room for them, see [`Gate`].
    pub extra: Budget,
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
            extra: Budget::new(48),
            helpers: Budget::new(64),
        }
    }
}

/// Bytes of answers for one drive, so that one whose disk hangs leaves some to the others.
pub const MAX_ANSWERS: usize = 10 << 20;

/// How long to wait for others to give something back, who don't tell.
const LOOK: Duration = Duration::from_millis(50);

/// Limits the bytes that one connection has under way. A connection with nothing under way gets one
/// item in even if there is no room, so that it needn't wait until another one is done. There
/// can only be so many of those, because they may stay for as long as a disk hangs, also after their
/// connection has ended.
pub struct Gate {
    budget: Budget,
    extra: Budget,
    /// Items that are under way.
    inside: Mutex<usize>,
    left: Condvar,
}

/// What has got in. It leaves when this goes.
pub struct Pass {
    gate: Arc<Gate>,
    _room: [Part; 2],
}

impl Gate {
    pub fn new(budget: &Budget, extra: &Budget) -> Arc<Gate> {
        Arc::new(Gate { budget: budget.clone(), extra: extra.clone(), inside: Mutex::default(), left: Condvar::new() })
    }

    /// `drive` is what one drive has of the same.
    pub fn try_enter(self: &Arc<Self>, size: usize, drive: Option<&Budget>) -> Option<Pass> {
        let mut inside = crate::lock(&self.inside);
        let mut room = [self.budget.part(), drive.unwrap_or(&self.budget).part()];
        if !room[0].hold(size) || drive.is_some() && !room[1].hold(size) {
            room = [self.budget.part(), self.extra.part()];
            if *inside > 0 || !room[1].hold(1) {
                return None;
            }
        }
        *inside += 1;
        Some(Pass { gate: self.clone(), _room: room })
    }

    /// Waits for room, but not for a connection that is `over`.
    pub fn enter(self: &Arc<Self>, size: usize, drive: Option<&Budget>, over: impl Fn() -> bool) -> Option<Pass> {
        while !over() {
            let pass = self.try_enter(size, drive);
            if pass.is_some() {
                return pass;
            }
            drop(self.left.wait_timeout(crate::lock(&self.inside), LOOK));
        }
        None
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        *crate::lock(&self.gate.inside) -= 1;
        self.gate.left.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_always_gets_one_thing_through() {
        let (all, extra) = (Budget::new(10), Budget::new(1));
        let [a, b, c] = [(); 3].map(|()| Gate::new(&all, &extra));
        let first = a.try_enter(8, None).unwrap();
        assert!(a.try_enter(3, None).is_none());
        // Another one has nothing yet, so it needn't wait. After that it has to.
        let one = b.try_enter(5, None).unwrap();
        assert_eq!((all.left(), extra.left()), (2, 0));
        assert!(b.try_enter(3, None).is_none());
        // That doesn't work for everybody at the same time.
        assert!(c.try_enter(3, None).is_none());
        assert!(c.enter(3, None, || true).is_none(), "nobody waits for a connection that is gone");
        let waiting = std::thread::scope(|s| {
            let t = s.spawn(|| b.enter(4, None, || false).unwrap());
            drop(first);
            t.join().unwrap()
        });
        assert_eq!((all.left(), extra.left()), (6, 0));
        drop((one, waiting));
        assert_eq!((all.left(), extra.left()), (10, 1));
    }

    #[test]
    fn one_drive_leaves_room_to_the_others() {
        let (all, extra) = (Budget::new(10), Budget::new(0));
        let (one, other) = (Budget::new(6), Budget::new(6));
        let gate = Gate::new(&all, &extra);
        let first = gate.try_enter(5, Some(&one)).unwrap();
        assert!(gate.try_enter(2, Some(&one)).is_none());
        let second = gate.try_enter(5, Some(&other)).unwrap();
        assert!(gate.try_enter(1, Some(&one)).is_none() && gate.try_enter(1, None).is_none());
        drop((first, second));
        assert_eq!((all.left(), one.left(), other.left()), (10, 6, 6));
    }
}
