//! What the programs of one person can make the service remember, over all their drives and
//! connections. The service has everybody's drives, so nobody may use up its memory.
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

/// An amount that many draw from.
#[derive(Clone)]
pub struct Budget(Arc<AtomicUsize>);

impl Budget {
    pub fn new(all: usize) -> Budget {
        Budget(Arc::new(AtomicUsize::new(all)))
    }

    /// Nothing yet, for [`Part::hold`] to change.
    pub fn part(&self) -> Part {
        Part { of: self.clone(), held: 0 }
    }

    pub fn left(&self) -> usize {
        self.0.load(SeqCst)
    }
}

/// What one of them has. It goes back when this does.
pub struct Part {
    of: Budget,
    held: usize,
}

impl Part {
    /// The most that it could hold now.
    pub fn most(&self) -> usize {
        self.held + self.of.left()
    }

    /// Has `n` from now on, instead of what it had. False if there isn't that much, and then it
    /// keeps what it had. Having less always works.
    pub fn hold(&mut self, n: usize) -> bool {
        if n <= self.held {
            self.of.0.fetch_add(self.held - n, SeqCst);
        } else if self.of.0.try_update(SeqCst, SeqCst, |left| left.checked_sub(n - self.held)).is_err() {
            return false;
        }
        self.held = n;
        true
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        self.hold(0);
    }
}

/// Bytes that a session may take from, alone or together with others.
#[derive(Clone)]
pub struct Room {
    /// For names of folders that are kept to find them in any case.
    pub names: Budget,
    /// For the paths of open files and folders.
    pub paths: Budget,
}

impl Default for Room {
    fn default() -> Room {
        Room { names: Budget::new(64 << 20), paths: Budget::new(64 << 20) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_is_shared_and_comes_back() {
        let all = Budget::new(10);
        let (mut a, mut b) = (all.part(), all.part());
        assert!(a.hold(6) && !b.hold(5) && b.hold(4) && !a.hold(7));
        assert_eq!(all.left(), 0);
        assert!(a.hold(1) && b.hold(9));
        assert!(!a.hold(usize::MAX));
        drop(b);
        assert_eq!(all.left(), 9);
        drop(a);
        assert_eq!(all.left(), 10);
    }
}
