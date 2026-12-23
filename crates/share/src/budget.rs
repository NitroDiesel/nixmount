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

    #[cfg(test)]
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

pub struct Budgets {
    /// Bytes of changes in watched folders that nobody has asked for yet.
    pub news: Budget,
    /// Bytes for open files and folders, which come with their paths.
    pub files: Budget,
    /// Locked ranges, and those that wait for one.
    pub locks: Budget,
    /// Bytes of requests that have arrived and wait for a thread.
    pub queued: Budget,
    /// Threads beyond the ones that each connection always has.
    pub helpers: Budget,
}

impl Default for Budgets {
    fn default() -> Budgets {
        Budgets {
            news: Budget::new(8 << 20),
            files: Budget::new(64 << 20),
            locks: Budget::new(65536),
            queued: Budget::new(32 << 20),
            helpers: Budget::new(64),
        }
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
