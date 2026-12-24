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
/// Windows is connected to the same address at another port.
const ERROR_OTHER_PORT: u32 = 0xc05d_000b;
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

    /// Takes away the letters that a service which was killed left behind, and then gives back
    /// ports that only they needed. Runs once. What can't be removed stays on the list, for the
    /// next time.
    pub fn clear(&self) {
        self.cleared.call_once(|| {
            let left = Config::load().map(|c| c.letters).unwrap_or_default();
            if !left.is_empty() {
                let users: Vec<String> = left.iter().map(|l| l.user.clone()).collect();
                let Ok(seats) = Seat::of(&users) else { return };
                // Those of somebody who has signed out went with the sign-in.
                let gone = |l: &Left| seats.iter().filter(|(user, s)| *user == l.user && !s.as_ref().is_some_and(|s| take_back(s, l, None))).count() == 0;
                let gone: Vec<Left> = left.into_iter().filter(gone).collect();
                let _ = Config::update(|c| c.letters.retain(|l| !gone.contains(l)));
            }
            give_back(&lock(&self.servers));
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
        // The same person gets the same port again, unless somebody else has it.
        let prefer = who.user.bytes().fold(0u16, |h, b| h.wrapping_mul(31).wrapping_add(b.into()));
        let failed = |e: io::Error| format!("the drive can't be served: {e}");
        let sid = who.binary_sid().map_err(failed)?;
        let start = |first| Server::start(sid.clone(), Port::Reserved { first, count: PORTS, prefer }, Peers::Windows);
        let server = match start(ports()?) {
            // Somebody made them look like kept ones.
            Err(e) if e.kind() == nixmount_share::NOT_KEPT => start(new_ports()?),
            r => r,
        };
        let server = server.map(Arc::new).map_err(failed);
        all.extend(server.iter().map(|s| (who.user.clone(), s.clone())));
        give_back(&all);
        server
    }
}

/// The first of the ports that this PC keeps for NixMount. Nobody but an administrator can
/// listen there, also while the service doesn't run. Letters that it left behind lead there, and
/// Windows would sign in to whatever answers.
fn ports() -> Result<u16, String> {
    if let Some(first) = Config::load()?.ports.filter(|p| nixmount_share::reserved(*p, PORTS)) {
        return Ok(first);
    }
    new_ports()
}

/// Has Windows keep other ports than before. Those of before stay on a list, see [`give_back`].
fn new_ports() -> Result<u16, String> {
    let first = nixmount_share::reserve(PORTS).map_err(|e| format!("Windows couldn't keep network ports for NixMount: {e}"))?;
    Config::update(|c| c.old_ports.extend(c.ports.replace(first))).inspect_err(|_| {
        let _ = nixmount_share::release(first, PORTS);
    })?;
    Ok(first)
}

/// Gives back ports of before that nothing needs any more. A letter that still leads to one does:
/// then anybody could answer in place of the service. So does a server, which may get letters.
fn give_back(servers: &[(String, Arc<Server>)]) {
    let Ok(config) = Config::load() else { return };
    let served: Vec<u16> = servers.iter().map(|(_, s)| s.port()).collect();
    let free = |first: &u16| !needed(*first, &config.letters, &served) && nixmount_share::release(*first, PORTS).is_ok();
    let free: Vec<u16> = config.old_ports.iter().copied().filter(free).collect();
    if !free.is_empty() {
        let _ = Config::update(|c| c.old_ports.retain(|p| !free.contains(p)));
    }
}

/// Whether a letter or a server uses one of the ports from `first` on. A letter whose port nobody
/// knows may.
fn needed(first: u16, letters: &[Left], served: &[u16]) -> bool {
    letters.iter().map(|l| l.port).chain(served.iter().copied()).any(|p| p == 0 || (first..first + PORTS).contains(&p))
}

fn letters_left() -> bool {
    Config::load().is_ok_and(|c| !c.letters.is_empty())
}

/// Has the service take back every letter, before NixMount is removed. It closes its own drives
/// when it stops. If it was killed and some are left, it removes them once it starts again, which
/// only it can do for everybody.
pub fn clear_for_removal() {
    if !letters_left() || crate::service::stop().is_err() || !letters_left() || crate::service::start_installed().is_err() {
        return;
    }
    let end = Instant::now() + Duration::from_secs(10);
    while letters_left() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Gives all ports back, when NixMount is removed. But not those that a letter still leads to.
pub fn release_ports() {
    let _ = Config::update(|c| c.old_ports.extend(c.ports.take()));
    give_back(&[]);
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

/// Whether a letter still leads to the service in a sign-in, and to this share if one is given. Its
/// owner can have disconnected it, and may use it for something else by now, even for a share with
/// the same name. So the port decides, which nobody else can have. None if Windows doesn't say, or if
/// the port isn't known.
fn leads_to(seat: &Seat, l: &Left, share: Option<&str>) -> Option<bool> {
    let look = || {
        let what = targets(&format!("{}:", l.letter))?;
        if !what.first().is_some_and(|t| t.to_lowercase().starts_with(r"\device\lanmanredirector\")) {
            return Ok(None);
        }
        map::target(l.letter)
    };
    let now = seat.act(look).and_then(|t| t).ok()?;
    now.map_or(Some(false), |(path, port)| is_ours(&path, port, l, share))
}

/// Whether this share, as Windows names it, and its port are ours. Without knowing which port that
/// was, only the one that Windows uses for its own shares is certainly another.
fn is_ours(path: &str, port: u16, l: &Left, share: Option<&str>) -> Option<bool> {
    let name = path.strip_prefix(&format!(r"\\{}\", map::HOST));
    if !name.is_some_and(|n| share.is_none_or(|s| s.to_lowercase() == n.to_lowercase())) {
        return Some(false);
    }
    (l.port != 0 || port == 445).then_some(port == l.port)
}

/// Removes a letter whatever is open there, if it is still ours. True once it isn't.
fn take_back(seat: &Seat, l: &Left, share: Option<&str>) -> bool {
    if leads_to(seat, l, share) == Some(true) {
        let _ = seat.act(|| map::remove(l.letter, true));
    }
    leads_to(seat, l, share) == Some(false)
}

/// What a failure to connect means for people.
fn unreachable(e: &io::Error) -> String {
    match e.raw_os_error().unwrap_or_default() as u32 {
        ERROR_NETWORK_UNREACHABLE => "Windows can't connect drives while this PC has no network adapter that is turned on. \
            It needn't be connected to anything. Turn one on, then try again".into(),
        ERROR_NO_NET_OR_BAD_PATH | ERROR_NO_NETWORK | ERROR_BAD_PROVIDER | ERROR_BAD_NET_NAME => {
            format!("Windows' own support for network drives doesn't answer. Its Workstation service may be turned off: {e}")
        }
        ERROR_SERVER_TRANSPORT_CONFLICT | ERROR_OTHER_PORT => format!(
            "Windows is connected to a shared folder at \\\\{0} already, and can't reach NixMount there meanwhile. \
            Disconnect it, or connect it as \\\\localhost instead",
            map::HOST
        ),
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
        // The client holds on to a server's port for some seconds after the last letter there went.
        let again = matches!(
            e.raw_os_error().unwrap_or_default() as u32,
            ERROR_BAD_NETPATH
                | ERROR_NETNAME_DELETED
                | ERROR_UNEXP_NET_ERR
                | ERROR_SEM_TIMEOUT
                | ERROR_SERVER_TRANSPORT_CONFLICT
                | ERROR_OTHER_PORT
        );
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
    /// Its letter, and whose it is.
    left: Left,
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
        let mut taken = vec![];
        // The desktop's last: there people would see it go and come back.
        for seat in self.seats.iter().rev() {
            loop {
                match self.leads_here(seat) {
                    Some(true) => {}
                    // Disconnected already. Whatever has this letter now is none of our business.
                    Some(false) => break,
                    None => {
                        self.restore(&taken);
                        return Err("Windows didn't say where the drive letter leads".into());
                    }
                }
                let now = traffic();
                if self.share.in_use() > 0 || now != before {
                    (quiet, before) = (Instant::now(), now);
                }
                let e = match seat.act(|| map::remove(self.left.letter, quiet.elapsed() >= QUIET)).and_then(|r| r) {
                    Ok(()) => {
                        taken.push(seat);
                        break;
                    }
                    Err(e) => e,
                };
                let busy = match e.raw_os_error().unwrap_or_default() as u32 {
                    ERROR_NOT_CONNECTED | ERROR_BAD_DEVICE => break,
                    ERROR_OPEN_FILES | ERROR_DEVICE_IN_USE | ERROR_ACTIVE_CONNECTIONS | ERROR_BUSY => true,
                    _ => false,
                };
                if !busy || Instant::now() > end {
                    self.restore(&taken);
                    return if busy { Ok(false) } else { Err(format!("the drive letter could not be removed: {e}")) };
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        // Programs can also have come by the share's own name.
        while self.share.in_use() > 0 {
            if Instant::now() > end {
                self.restore(&taken);
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.released.store(true, Ordering::Release);
        Ok(true)
    }

    fn leads_here(&self, seat: &Seat) -> Option<bool> {
        leads_to(seat, &self.left, Some(self.share.name()))
    }

    /// Gives the letter back to these sign-ins.
    fn restore(&self, seats: &[&Seat]) {
        for seat in seats {
            let _ = connect(seat, self.left.letter, self.share.name(), self.server.port());
        }
    }

    /// Whether its owner has disconnected the letter, which Explorer offers for it.
    fn let_go(&self) -> bool {
        let _moving = lock(&self.moving);
        let going = self.ended.load(Ordering::Acquire) || self.released.load(Ordering::Acquire);
        !going && self.leads_here(&self.seats[0]) == Some(false)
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
        let left = Left { user: who.user.clone(), letter, port: server.port() };
        let mut control = Control {
            server,
            share,
            left: left.clone(),
            seats: vec![],
            moving: Mutex::default(),
            released: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            lost: Mutex::default(),
            tell,
        };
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
        let gone = {
            let _moving = lock(&self.moving);
            self.ended.store(true, Ordering::Release);
            // All of them, also after one that can't be removed.
            self.seats.iter().rev().filter(|s| !take_back(s, &self.left, Some(self.share.name()))).count() == 0
        };
        if gone {
            let _ = Config::update(|c| c.letters.retain(|l| *l != self.left));
        }
        if let Some(f) = then {
            f();
        }
        self.close_volume()
    }

    /// Closes the files that are still open, and then the volume. Both run the engine, which must
    /// not take the service with it should it crash.
    fn close_volume(&self) -> Result<(), String> {
        let closed = catch_unwind(AssertUnwindSafe(|| self.server.remove(&self.share).map_or(Ok(()), |volume| volume.session.detach())));
        closed.unwrap_or_else(|_| Err(fscore::FsError::Io(io::Error::other("internal error")))).map_err(|e| format!("the last changes could not be saved: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caller::tests::{free, me, Letter};
    use nixmount_protocol::request::{OpenArgs, DELETE, DELETE_ON_CLOSE, OPEN};
    use std::io::Read;

    /// A disk that crashes the engine when told to.
    struct Trap(fscore::MemDev, Arc<AtomicBool>);

    impl fscore::BlockDev for Trap {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> fscore::Result<()> {
            assert!(!self.1.load(Ordering::SeqCst), "on purpose");
            self.0.read_at(off, buf)
        }
        fn write_at(&self, off: u64, data: &[u8]) -> fscore::Result<()> {
            assert!(!self.1.load(Ordering::SeqCst), "on purpose");
            self.0.write_at(off, data)
        }
        fn flush(&self) -> fscore::Result<()> {
            Ok(())
        }
    }

    /// A drive with this letter that Windows knows nothing about, for the account running the
    /// tests, and what makes its disk crash the engine. It has a file open that goes when closed.
    fn drive(letter: char) -> (Control, Arc<AtomicBool>) {
        let who = me();
        let mut image = vec![];
        flate2::read::GzDecoder::new(&include_bytes!("../../tests/fixtures/ext4-default.img.gz")[..]).read_to_end(&mut image).unwrap();
        let trap = Arc::new(AtomicBool::new(false));
        let dev = Arc::new(Trap(fscore::MemDev::new(image), trap.clone()));
        let fs = ext4::Ext4::open(dev, fscore::MountOpts { write: true, cache_bytes: 0 }).unwrap();
        let session = Session::new(Arc::new(fs) as Arc<dyn Filesystem>, NonZeroU64::MIN, true);
        let args = OpenArgs { rights: DELETE, attributes: 0, share: 7, disposition: OPEN, flags: DELETE_ON_CLOSE };
        session.direct().open(&"hello.txt".encode_utf16().collect::<Vec<_>>(), args).unwrap();
        let server = Arc::new(Server::start(who.binary_sid().unwrap(), Port::Any, Peers::Windows).unwrap());
        let volume = Volume { session, label: String::new(), kind: "ext4".into(), serial: 1 };
        let share = server.add("NixMount test", vec![], volume).map_err(|_| ()).unwrap();
        let control = Control {
            left: Left { user: who.user.clone(), letter, port: server.port() },
            server,
            share,
            seats: who.seats().unwrap(),
            moving: Mutex::default(),
            released: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            lost: Mutex::default(),
            tell: mpsc::channel().0,
        };
        (control, trap)
    }

    #[test]
    fn a_letter_that_leads_elsewhere_by_now_is_left_alone() {
        let l = Letter::new(free);
        let (control, _) = drive(l.letter);
        assert_eq!(control.leads_here(&control.seats[0]), Some(false));
        assert!(control.let_go(), "its owner has disconnected it");
        assert_eq!(control.release(Duration::ZERO), Ok(true));
        assert!(take_back(&control.seats[0], &control.left, None));
        assert!(me().has_letter(l.letter));
        control.close_volume().unwrap();
    }

    #[test]
    fn the_port_tells_our_share_from_one_with_the_same_name() {
        let l = Left { user: String::new(), letter: 'Z', port: 20543 };
        for (path, port, share, ours) in [
            (r"\\127.0.0.1\Linux", 20543, Some("linux"), true),
            (r"\\127.0.0.1\Linux", 20543, None, true),
            // One that Windows itself shares, another drive, and other servers.
            (r"\\127.0.0.1\Linux", 445, Some("Linux"), false),
            (r"\\127.0.0.1\Linux", 445, None, false),
            (r"\\127.0.0.1\Linux 2", 20543, Some("Linux"), false),
            (r"\\127.0.0.12\Linux", 20543, None, false),
            (r"\\server\Linux", 20543, None, false),
        ] {
            assert_eq!(is_ours(path, port, &l, share), Some(ours), "{path} {port}");
        }
        // An earlier build didn't write down the port.
        let old = Left { port: 0, ..l };
        assert_eq!(is_ours(r"\\127.0.0.1\Linux", 20543, &old, None), None);
        assert_eq!(is_ours(r"\\127.0.0.1\Linux", 445, &old, None), Some(false));
        assert_eq!(is_ours(r"\\server\Linux", 20543, &old, None), Some(false));
    }

    #[test]
    fn ports_are_kept_while_a_letter_or_a_server_needs_them() {
        let l = |port| Left { user: String::new(), letter: 'Z', port };
        assert!(needed(20000, &[l(20007)], &[]) && needed(20000, &[], &[20000]));
        assert!(!needed(20000, &[l(20008), l(19999)], &[30000]));
        assert!(needed(20000, &[l(30000), l(0)], &[]), "nobody knows where that one leads");
    }

    /// Files that are still open are closed first, and that already changes the volume.
    #[test]
    fn a_crash_while_closing_files_is_only_an_error() {
        let (control, trap) = drive('Z');
        trap.store(true, Ordering::SeqCst);
        assert!(control.close_volume().unwrap_err().contains("internal error"));
        assert_eq!(control.close_volume(), Ok(()), "there is nothing left to close");
    }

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
        for conflict in [ERROR_SERVER_TRANSPORT_CONFLICT, ERROR_OTHER_PORT] {
            assert!(say(conflict).contains(r"at \\127.0.0.1 already, and can't reach NixMount there meanwhile. Disconnect"));
        }
        assert!(say(ERROR_ACCESS_DENIED).contains("couldn't connect"));
    }
}
