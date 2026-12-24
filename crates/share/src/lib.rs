//! Gives a volume a drive letter without a driver of our own: a server for Windows' built-in SMB
//! client, on this PC only. It speaks just what that client needs. That is SMB 3.1.1, with every
//! message signed and the login left to Windows. Anything optional is refused.
//!
//! The port is open to every program on the PC, so nothing before the login is trusted, see
//! [`wire`] and the limits in [`conn`]. After it, a share serves only the user and the logon
//! sessions it was made for.
#![cfg(windows)]
#![deny(unsafe_code)]
mod budget;
mod conn;
mod crypto;
mod files;
mod locks;
mod login;
pub mod map;
mod net;
mod notify;
mod status;
mod wire;

use budget::Budgets;
use conn::Conn;
use nixmount_drive::Session;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub use login::Who;
pub use net::{listen, listener, release, reserve, reserved, Peers, Port, NOT_KEPT};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a share shows.
pub struct Volume {
    pub session: Session,
    pub label: String,
    /// The name of the filesystem.
    pub kind: String,
    pub serial: u32,
}

/// What went through a share.
#[derive(Default)]
pub struct Counts {
    pub reads: AtomicU64,
    pub read_bytes: AtomicU64,
    pub writes: AtomicU64,
    pub written_bytes: AtomicU64,
}

impl Counts {
    fn read(&self, n: usize) {
        self.reads.fetch_add(1, SeqCst);
        self.read_bytes.fetch_add(n as u64, SeqCst);
    }

    fn wrote(&self, n: usize) {
        self.writes.fetch_add(1, SeqCst);
        self.written_bytes.fetch_add(n as u64, SeqCst);
    }
}

/// One volume as a network folder.
pub struct Share {
    name: String,
    /// The logon sessions that may use it. Their user is the server's.
    logons: Vec<u64>,
    /// Gone once the share has ended. Every request holds this while it works on the volume.
    volume: RwLock<Option<Volume>>,
    ended: AtomicBool,
    /// A request crashed the engine, so nothing that it remembers can be relied on.
    crashed: AtomicBool,
    busy: AtomicUsize,
    budgets: Arc<Budgets>,
    /// Frames queued or being served across all connections to this drive.
    requests: budget::Budget,
    /// Bytes of answers that are about this drive.
    answers: budget::Budget,
    locks: locks::Locks,
    watches: notify::Watches,
    pub counts: Arc<Counts>,
}

impl Share {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Runs a request on the volume. Never call this from within itself: a share that is ending
    /// lets no new request in, and that would wait for the outer one.
    fn with<T>(&self, f: impl FnOnce(&Volume) -> Result<T, u32>) -> Result<T, u32> {
        if self.ended.load(SeqCst) || self.crashed.load(SeqCst) {
            return Err(status::NETWORK_NAME_DELETED);
        }
        match &*self.volume.read().unwrap_or_else(|e| e.into_inner()) {
            Some(v) => catch_unwind(AssertUnwindSafe(|| f(v))).unwrap_or_else(|_| {
                self.crashed.store(true, SeqCst);
                Err(status::INTERNAL_ERROR)
            }),
            None => Err(status::NETWORK_NAME_DELETED),
        }
    }

    /// From now on every request for this share fails, also while others hang because its disk
    /// does. [`Server::remove`] does the rest.
    pub fn end(&self) {
        self.ended.store(true, SeqCst);
        self.locks.end();
        self.watches.end();
    }

    /// Open files and folders. Zero once the share has ended.
    pub fn handles(&self) -> usize {
        self.with(|v| Ok(v.session.direct().handles())).unwrap_or(0)
    }

    /// Open files that somebody could still read or write. Folders don't count: Explorer keeps
    /// some of every drive open, to hear of changes.
    pub fn in_use(&self) -> usize {
        self.busy.load(SeqCst)
    }

    /// Commits changes that nobody has flushed. Call once a second. False once the volume can't
    /// be written any more, and the share should end.
    pub fn tick(&self) -> bool {
        self.with(|v| {
            v.session.tick();
            Ok(!v.session.failed())
        })
        .unwrap_or(!self.crashed.load(SeqCst))
    }
}

/// A server for one user.
pub struct Server {
    door: Arc<Door>,
    port: u16,
    stop: net::Stop,
    accepting: Option<JoinHandle<()>>,
}

/// What all connections share.
struct Door {
    user: Vec<u8>,
    doorman: login::Doorman,
    guid: [u8; 16],
    shares: Mutex<Vec<Arc<Share>>>,
    closed: AtomicBool,
    budgets: Arc<Budgets>,
    /// Connections and when they were made.
    conns: Mutex<Vec<(Weak<Conn>, Instant)>>,
}

/// Connections that have logged in. Windows' client needs one, and for a moment a second one.
const MAX_CONNECTIONS: usize = 32;
/// And those that haven't yet. The oldest makes room for a new one.
const MAX_STRANGERS: usize = 16;
/// Together with those that have been ended, each of which has a thread for a moment longer.
const MAX_THREADS: usize = 256;
/// How long a login may take. Windows asks a domain controller in some networks.
const LOGIN_TIME: Duration = Duration::from_secs(30);

impl Door {
    /// Makes room for a new connection. Those that had to go are not in its way any more, however
    /// long their threads take to notice.
    fn admit(&self, conn: &Arc<Conn>) -> bool {
        let patience = Instant::now() + Duration::from_secs(2);
        loop {
            let mut all = lock(&self.conns);
            all.retain(|(c, _)| c.strong_count() > 0);
            if self.closed.load(SeqCst) {
                return false;
            }
            if all.len() < MAX_THREADS {
                let there: Vec<_> = all.iter().filter_map(|(c, _)| c.upgrade()).filter(|c| !c.gone()).collect();
                let strangers: Vec<_> = there.iter().filter(|c| !c.known()).collect();
                if there.len() - strangers.len() >= MAX_CONNECTIONS {
                    return false;
                }
                if strangers.len() >= MAX_STRANGERS {
                    strangers[0].hang_up();
                }
                all.push((Arc::downgrade(conn), Instant::now()));
                return true;
            }
            drop(all);
            if Instant::now() > patience {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Ends logins that take too long.
    fn sweep(&self) {
        let late = |(c, at): &(Weak<Conn>, Instant)| c.upgrade().filter(|c| at.elapsed() > LOGIN_TIME && !c.known());
        let late: Vec<_> = lock(&self.conns).iter().filter_map(late).collect();
        late.iter().for_each(|c| c.hang_up());
    }

    /// Whether any share is for this caller.
    fn knows(&self, who: &Who) -> bool {
        who.user == self.user && lock(&self.shares).iter().any(|s| s.logons.contains(&who.logon))
    }

    fn share(&self, name: &str, who: &Who) -> Option<Arc<Share>> {
        let wanted = |s: &&Arc<Share>| s.name.to_lowercase() == name.to_lowercase();
        let found = lock(&self.shares).iter().find(wanted).cloned();
        found.filter(|s| who.user == self.user && s.logons.contains(&who.logon))
    }
}

impl Server {
    /// Serves `user`, given as a binary SID, on a port of 127.0.0.1.
    pub fn start(user: Vec<u8>, at: Port, peers: Peers) -> io::Result<Server> {
        let listener = net::listen(at)?;
        let port = listener.local_addr()?.port();
        let (entrance, stop) = net::Entrance::new(listener)?;
        let door = Arc::new(Door {
            user,
            doorman: login::Doorman::new()?,
            guid: crypto::random(),
            shares: Mutex::default(),
            closed: AtomicBool::new(false),
            budgets: Arc::default(),
            conns: Mutex::default(),
        });
        let inner = door.clone();
        let accepting = std::thread::Builder::new().name("share-door".into()).spawn(move || entrance.serve(port, peers, &inner))?;
        let server = Server { door: door.clone(), port, stop, accepting: Some(accepting) };
        let weak = Arc::downgrade(&door);
        std::thread::Builder::new().name("share-sweep".into()).spawn(move || {
            while let Some(door) = weak.upgrade().filter(|d| !d.closed.load(SeqCst)) {
                door.sweep();
                drop(door);
                std::thread::sleep(Duration::from_secs(5));
            }
        })?;
        Ok(server)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Serves a volume as `\\127.0.0.1\name` to these logon sessions. The volume comes back if
    /// there is already a share with this name.
    pub fn add(&self, name: &str, logons: Vec<u64>, mut volume: Volume) -> Result<Arc<Share>, Box<Volume>> {
        let mut shares = lock(&self.door.shares);
        if shares.iter().any(|s| s.name.to_lowercase() == name.to_lowercase()) {
            return Err(Box::new(volume));
        }
        volume.session.draw_from(&self.door.budgets.room);
        let share = Arc::new(Share {
            name: name.into(),
            logons,
            volume: RwLock::new(Some(volume)),
            ended: AtomicBool::new(false),
            crashed: AtomicBool::new(false),
            busy: AtomicUsize::new(0),
            budgets: self.door.budgets.clone(),
            requests: budget::Budget::new(budget::MAX_PER_DRIVE),
            answers: budget::Budget::new(budget::MAX_PER_DRIVE),
            locks: locks::Locks::new(self.door.budgets.locks.clone()),
            watches: notify::Watches::new(self.door.budgets.news.clone()),
            counts: Arc::default(),
        });
        shares.push(share.clone());
        Ok(share)
    }

    /// Ends a share and gives its volume back, once the requests that are working on it are done.
    /// Files that are still open there are closed. What programs do with them fails from now on.
    pub fn remove(&self, share: &Arc<Share>) -> Option<Volume> {
        lock(&self.door.shares).retain(|s| !Arc::ptr_eq(s, share));
        share.end();
        let volume = share.volume.write().unwrap_or_else(|e| e.into_inner()).take()?;
        volume.session.direct().close_all();
        Some(volume)
    }

    /// How many shares there are.
    pub fn shares(&self) -> usize {
        lock(&self.door.shares).len()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.door.closed.store(true, SeqCst);
        // Once this thread is gone the port is free again.
        self.stop.now();
        if let Some(t) = self.accepting.take() {
            let _ = t.join();
        }
        for (c, _) in lock(&self.door.conns).iter() {
            if let Some(c) = c.upgrade() {
                c.hang_up();
            }
        }
    }
}

#[cfg(test)]
mod tests;
