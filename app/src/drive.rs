//! A drive letter that every program of a person can use, and write to. Windows' own client for
//! network drives reaches the volume through a server in this process, see [`nixmount_share`].
//!
//! Such a letter belongs to a sign-in, and not to the PC. So the service gives it to whoever
//! asked while acting as them. Somebody who agreed to use administrator rights has two sign-ins,
//! one for the programs with those rights and one for the desktop, and gets it in both.
use crate::caller::{Caller, Seat};
use crate::config::{Config, Left};
use fscore::{Filesystem, VolumeInfo};
use nixmount_drive::host::targets;
use nixmount_drive::Session;
use nixmount_share::{map, Counts, Peers, Port, Server, Share, Volume};
use std::io;
use std::num::NonZeroU64;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;

pub const TOO_OLD: &str = "Drive letters that can be written to need Windows 11 version 24H2 or later. On this PC, use NixMount 0.2.4";
/// Why a drive ended by itself, for whoever had it.
pub type Why = Arc<dyn Fn() -> String + Send + Sync>;
pub const FAILED: &str = "Its image can't be reached any more. The disk it is on may have been unplugged";
pub const DISK_FAILED: &str = "Its disk can't be reached any more. It may have been unplugged";
const STILL_WRITING: &str = "the disk is taking too long to finish writing";

/// How many people can have drives at a time. Each has a server of their own, and so a port. One
/// server for all couldn't do: Windows' client would let two people share a connection to it.
const PORTS: u16 = 8;
/// How long Windows gets to connect. It can need a moment after a server went away.
const MAP_LIMIT: Duration = Duration::from_secs(15);
/// Windows also counts folders as open, and Explorer keeps some for as long as it shows a drive.
/// If no file was open and nothing was read or written for this long, they needn't stop anybody.
const QUIET: Duration = Duration::from_secs(1);
/// How often a drive looks whether its letter is still there.
const LOOK: Duration = Duration::from_secs(2);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What all drives have in common.
pub struct Drives {
    /// Whether this Windows can do it.
    pub supported: bool,
    /// By the user's SID. They stay when a drive goes, so that the next one has the same port.
    servers: Mutex<Vec<(String, Arc<Server>)>>,
    cleared: Once,
    /// Each drive has one of these until its volume is closed.
    open: Arc<()>,
}

impl Default for Drives {
    fn default() -> Self {
        Drives { supported: map::supported(), servers: Mutex::default(), cleared: Once::new(), open: Arc::default() }
    }
}

impl Drives {
    /// Whether any drive's volume is still open.
    pub fn busy(&self) -> bool {
        Arc::strong_count(&self.open) > 1
    }

    /// Takes away the letters that a service which was killed left behind. Runs once.
    pub fn clear(&self) {
        self.cleared.call_once(|| {
            let left = Config::load().map(|c| c.letters).unwrap_or_default();
            if left.is_empty() {
                return;
            }
            for (user, seats) in Seat::signed_in() {
                for l in left.iter().filter(|l| l.user == user) {
                    for seat in seats.iter().filter(|s| leads_to(s, l.letter, &l.share)) {
                        let _ = seat.act(|| map::remove(l.letter, true));
                    }
                }
            }
            let _ = Config::update(|c| c.letters.clear());
        });
    }

    fn server(&self, who: &Caller) -> Result<Arc<Server>, String> {
        let mut all = lock(&self.servers);
        if let Some((_, s)) = all.iter().find(|(user, _)| *user == who.user) {
            return Ok(s.clone());
        }
        if all.len() >= PORTS.into() {
            let idle = all.iter().position(|(_, s)| s.shares() == 0 && Arc::strong_count(s) == 1);
            all.remove(idle.ok_or("too many people have drives open on this PC")?);
        }
        let first = ports()?;
        // The same person gets the same port again, unless somebody else has it.
        let prefer = who.user.bytes().fold(0u16, |h, b| h.wrapping_mul(31).wrapping_add(b.into()));
        let failed = |e: io::Error| format!("the drive can't be served: {e}");
        let sid = who.binary_sid().map_err(failed)?;
        let server = Server::start(sid, Port::Reserved { first, count: PORTS, prefer }, Peers::Windows).map_err(failed)?;
        let server = Arc::new(server);
        all.push((who.user.clone(), server.clone()));
        Ok(server)
    }
}

/// The first of the ports that this PC keeps for NixMount. Nobody but an administrator can
/// listen there, also while the service doesn't run. Letters that it left behind lead there, and
/// Windows would sign in to whatever answers.
fn ports() -> Result<u16, String> {
    if let Some(first) = Config::load()?.ports.filter(|p| nixmount_share::reserved(*p, PORTS)) {
        return Ok(first);
    }
    let first = nixmount_share::reserve(PORTS).map_err(|e| format!("Windows couldn't keep network ports for NixMount: {e}"))?;
    Config::update(|c| c.ports = Some(first)).inspect_err(|_| {
        let _ = nixmount_share::release(first, PORTS);
    })?;
    Ok(first)
}

/// Gives the ports back, when NixMount is removed.
pub fn release_ports() {
    if let Some(first) = Config::load().ok().and_then(|c| c.ports) {
        let _ = nixmount_share::release(first, PORTS);
    }
}

/// The volume's name as that of a share, which Explorer shows. Windows rules out some.
fn share_name(label: &str) -> String {
    let fine = |c: &char| !c.is_control() && !r#""/\[]:|<>+=;,*?%"#.contains(*c);
    let name: String = label.chars().filter(fine).take(60).collect();
    let name = name.trim_matches([' ', '.', '$']);
    match name.to_lowercase().as_str() {
        "" | "pipe" | "mailslot" | "ipc" | "admin" => "Linux".into(),
        _ => name.into(),
    }
}

/// Whether `letter` is that share for somebody.
fn leads_to(seat: &Seat, letter: char, share: &str) -> bool {
    let end = format!(r"\{}\{share}", map::HOST).to_lowercase();
    let now = seat.act(|| targets(&format!("{letter}:"))).and_then(|t| t);
    // When in doubt it does.
    now.map_or(true, |t| t.first().is_some_and(|t| t.to_lowercase().ends_with(&end)))
}

/// What a failure to connect means for people.
fn unreachable(e: &io::Error) -> String {
    match e.raw_os_error().unwrap_or_default() as u32 {
        ERROR_NETWORK_UNREACHABLE => "Windows can't connect drives while this PC has no network adapter that is turned on. \
            It needn't be connected to anything. Turn one on, then try again".into(),
        ERROR_NO_NET_OR_BAD_PATH | ERROR_NO_NETWORK | ERROR_BAD_PROVIDER | ERROR_BAD_NET_NAME => {
            format!("Windows' own support for network drives doesn't answer. Its Workstation service may be turned off: {e}")
        }
        _ => format!("Windows couldn't connect the drive letter: {e}"),
    }
}

/// Gives a letter to a sign-in.
fn connect(seat: &Seat, letter: char, share: &str, port: u16) -> io::Result<()> {
    let end = Instant::now() + MAP_LIMIT;
    loop {
        // Windows signs in to whatever listens there, so that has to be this process.
        if nixmount_share::listener(port) != Some(std::process::id()) {
            return Err(io::Error::other("another program answers in place of NixMount"));
        }
        let Err(e) = seat.act(|| map::add(letter, share, port)).and_then(|r| r) else { return Ok(()) };
        let again = matches!(e.raw_os_error().unwrap_or_default() as u32, ERROR_BAD_NETPATH | ERROR_NETNAME_DELETED | ERROR_UNEXP_NET_ERR | ERROR_SEM_TIMEOUT);
        if !again || Instant::now() > end {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// How a drive's life ends.
enum End {
    Asked,
    /// Its volume can't be reached any more.
    Lost,
    /// Its owner disconnected the letter in Windows.
    LetGo,
}

/// A drive for whoever wants to end it.
pub struct Control {
    server: Arc<Server>,
    share: Arc<Share>,
    letter: char,
    /// The sign-ins that have the letter. The first is that of the desktop.
    seats: Vec<Seat>,
    /// Held while the letter goes or comes back.
    moving: Mutex<()>,
    /// It has gone because somebody is unmounting this.
    released: AtomicBool,
    ended: AtomicBool,
    /// Why the drive ended without being asked to.
    lost: Mutex<Option<String>>,
    tell: mpsc::Sender<End>,
}

impl Control {
    /// Waits until no file on the drive is in use and then takes the letter away. False if
    /// something still is after `patience`, and then the letter stays.
    pub fn release(&self, patience: Duration) -> Result<bool, String> {
        let end = Instant::now() + patience;
        let _moving = lock(&self.moving);
        let traffic = || (self.share.counts.reads.load(Ordering::Relaxed), self.share.counts.writes.load(Ordering::Relaxed));
        let (mut quiet, mut before) = (Instant::now(), traffic());
        // The desktop's last: there people would see it go and come back.
        for (i, seat) in self.seats.iter().enumerate().rev() {
            loop {
                let now = traffic();
                if self.share.in_use() > 0 || now != before {
                    (quiet, before) = (Instant::now(), now);
                }
                let e = match seat.act(|| map::remove(self.letter, quiet.elapsed() >= QUIET)).and_then(|r| r) {
                    Ok(()) => break,
                    Err(e) => e,
                };
                let busy = match e.raw_os_error().unwrap_or_default() as u32 {
                    ERROR_NOT_CONNECTED | ERROR_BAD_DEVICE => break,
                    ERROR_OPEN_FILES | ERROR_DEVICE_IN_USE | ERROR_ACTIVE_CONNECTIONS | ERROR_BUSY => true,
                    _ => false,
                };
                if !busy || Instant::now() > end {
                    self.restore(i + 1);
                    return if busy { Ok(false) } else { Err(format!("the drive letter could not be removed: {e}")) };
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        // Programs can also have come by the share's own name.
        while self.share.in_use() > 0 {
            if Instant::now() > end {
                self.restore(0);
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.released.store(true, Ordering::Release);
        Ok(true)
    }

    /// Gives the letter back to the sign-ins from this one on.
    fn restore(&self, from: usize) {
        for seat in &self.seats[from..] {
            let _ = connect(seat, self.letter, self.share.name(), self.server.port());
        }
    }

    /// Whether its owner has disconnected the letter, which Explorer offers for it.
    fn let_go(&self) -> bool {
        let _moving = lock(&self.moving);
        let going = self.ended.load(Ordering::Acquire) || self.released.load(Ordering::Acquire);
        !going && !leads_to(&self.seats[0], self.letter, self.share.name())
    }

    /// Commits now and then, and notices when that doesn't work any more.
    fn tend(&self) {
        while !self.ended.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_secs(1));
            if !catch_unwind(AssertUnwindSafe(|| self.share.tick())).unwrap_or(false) {
                let _ = self.tell.send(End::Lost);
                return;
            }
        }
    }
}

pub struct Drive {
    control: Arc<Control>,
    /// The Windows session it was made in.
    pub session: u32,
    done: mpsc::Receiver<Result<(), String>>,
}

impl Drive {
    /// Gives `fs` the letter for `who`. On an error it is unmounted again. If the drive ends by
    /// itself, `on_end` runs once its letter is gone. If it was lost, [`Drive::lost`] says why,
    /// which `why` knows.
    pub fn start(
        drives: &Drives,
        who: &Caller,
        fs: Arc<dyn Filesystem>,
        info: &VolumeInfo,
        letter: char,
        why: Why,
        on_end: impl FnOnce() + Send + 'static,
    ) -> Result<Drive, String> {
        let begin = || Ok((drives.server(who)?, who.seats().map_err(|e| format!("Windows didn't say who you are: {e}"))?));
        let (server, seats) = begin().map_err(|e: String| undo(&*fs, e))?;
        let mut volume = Box::new(Volume {
            session: Session::new(fs, NonZeroU64::MIN, !info.read_only),
            label: info.label.clone(),
            kind: info.fs_type.to_string(),
            serial: info.uuid.bytes().fold(0x811c_9dc5, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193)),
        });
        let logons: Vec<u64> = seats.iter().map(|s| s.logon).collect();
        let (base, mut n) = (share_name(&info.label), 1);
        let share = loop {
            let name = if n == 1 { base.clone() } else { format!("{base} {n}") };
            match server.add(&name, logons.clone(), *volume) {
                Ok(share) => break share,
                Err(back) => (volume, n) = (back, n + 1),
            }
        };
        let (tell, told) = mpsc::channel();
        let mut control = Control {
            server,
            share,
            letter,
            seats: vec![],
            moving: Mutex::default(),
            released: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            lost: Mutex::default(),
            tell,
        };
        let left = Left { user: who.user.clone(), letter, share: control.share.name().into() };
        // Noted first: a letter that nobody knows about would stay after a crash.
        let noted = Config::update(|c| c.letters.push(left));
        for (i, seat) in seats.into_iter().enumerate() {
            let there = noted.clone().and_then(|()| connect(&seat, letter, control.share.name(), control.server.port()).map_err(|e| unreachable(&e)));
            match there {
                Ok(()) => control.seats.push(seat),
                // Programs with administrator rights can do without.
                Err(_) if i > 0 => {}
                Err(e) => return Err(match control.close(None) { Ok(()) => e, Err(c) => format!("{e}. {c}") }),
            }
        }
        let control = Arc::new(control);
        let (send, done) = mpsc::channel();
        let drive = Drive { control: control.clone(), session: who.session, done };
        let short = |e| format!("Windows is short of something: {e}");
        let (worker, open) = (control.clone(), drives.open.clone());
        let tender = control.clone();
        let work = move || {
            let _open = open;
            let end = loop {
                match told.recv_timeout(LOOK) {
                    Ok(end) => break end,
                    Err(_) if worker.let_go() => break End::LetGo,
                    Err(_) => {}
                }
            };
            let _ = send.send(worker.finish(&end, &why, on_end));
        };
        std::thread::Builder::new().name("drive".into()).spawn(work).map_err(|e| control.close(None).err().unwrap_or_else(|| short(e)))?;
        if let Err(e) = std::thread::Builder::new().name("drive-commit".into()).spawn(move || tender.tend()) {
            return Err(drive.finish(Duration::from_secs(30)).err().unwrap_or_else(|| short(e)));
        }
        Ok(drive)
    }

    /// Why the drive ended by itself, if its volume was lost.
    pub fn lost(&self) -> Option<String> {
        lock(&self.control.lost).clone()
    }

    /// Whether it has ended, for any reason.
    pub fn ended(&self) -> bool {
        self.control.ended.load(Ordering::Acquire)
    }

    /// Gives the drive up because its image or disk is gone.
    pub fn fail(&self) {
        let _ = self.control.tell.send(End::Lost);
    }

    pub fn control(&self) -> Arc<Control> {
        self.control.clone()
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.control.share.counts.clone()
    }

    /// The sign-ins that have the letter.
    pub fn logons(&self) -> Vec<u64> {
        self.control.seats.iter().map(|s| s.logon).collect()
    }

    /// Removes the letter, commits and closes the volume. Whatever is still open there fails from
    /// now on, so [`Control::release`] comes first. After `limit` the rest happens in the background.
    pub fn finish(self, limit: Duration) -> Result<(), String> {
        let _ = self.control.tell.send(End::Asked);
        self.done.recv_timeout(limit).unwrap_or_else(|_| Err(STILL_WRITING.into()))
    }
}

/// Closes a volume that never became a drive.
fn undo(fs: &dyn Filesystem, e: String) -> String {
    fs.unmount().map_or_else(|c| format!("{e}. Closing the volume also failed: {c}"), |()| e.clone())
}

impl Control {
    fn finish(&self, end: &End, why: &Why, on_end: impl FnOnce()) -> Result<(), String> {
        let lost = matches!(end, End::Lost).then(|| why());
        *lock(&self.lost) = lost.clone();
        if lost.is_some() {
            // Programs must not wait until a broken volume has been closed, which can take long.
            self.share.end();
        }
        let asked = matches!(end, End::Asked);
        let closed = self.close(if asked { None } else { Some(Box::new(on_end)) });
        lost.map_or(closed, Err)
    }

    /// Takes the letter away, and then closes the volume. `then` runs in between.
    fn close(&self, then: Option<Box<dyn FnOnce() + '_>>) -> Result<(), String> {
        {
            let _moving = lock(&self.moving);
            self.ended.store(true, Ordering::Release);
            for seat in self.seats.iter().rev().filter(|s| leads_to(s, self.letter, self.share.name())) {
                let _ = seat.act(|| map::remove(self.letter, true));
            }
        }
        let _ = Config::update(|c| c.letters.retain(|l| l.letter != self.letter));
        if let Some(f) = then {
            f();
        }
        let Some(volume) = self.server.remove(&self.share) else { return Ok(()) };
        let closed = catch_unwind(AssertUnwindSafe(|| volume.session.detach()));
        closed.unwrap_or_else(|_| Err(fscore::FsError::Io(io::Error::other("internal error")))).map_err(|e| format!("the last changes could not be saved: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_becomes_a_name_that_windows_takes() {
        for (label, name) in [
            ("Backup 2026", "Backup 2026"),
            ("", "Linux"),
            (r"a\b/c:d*e?f", "abcdef"),
            ("IPC$", "Linux"),
            ("Pipe", "Linux"),
            (" secret$ ", "secret"),
            ("日本 é😀", "日本 é😀"),
            ("a\0\n%1", "a1"),
            ("...", "Linux"),
        ] {
            assert_eq!(share_name(label), name, "{label:?}");
        }
        assert!(share_name(&"x".repeat(300)).len() <= 60);
    }

    #[test]
    fn a_failure_to_connect_says_what_to_do() {
        let say = |code| unreachable(&io::Error::from_raw_os_error(code as i32));
        assert!(say(ERROR_NETWORK_UNREACHABLE).contains("network adapter"));
        assert!(say(ERROR_NO_NET_OR_BAD_PATH).contains("Workstation"));
        assert!(say(ERROR_ACCESS_DENIED).contains("couldn't connect"));
    }
}
