//! One connection of the SMB client: logins, signatures, credits and the order of things.
//!
//! What a stranger can cost is bounded: one thread, one small message at a time and a time limit
//! until it has logged in ([`Door`]). After the login, credits bound how many requests may be
//! under way, and [`Budgets`] how much memory they and their answers take.
//!
//! [`Budgets`]: crate::budget::Budgets
use crate::crypto::{derive, random, sha512, Signer};
use crate::files::{Handle, FULL, READ_ONLY};
use crate::login::{Exchange, Step, Who};
use crate::wire::{self, Command, FileId, Header, Malformed, HEADER, MAX_IO};
use crate::budget::{Gate, Part, Pass};
use crate::{lock, status::*, Door, Share, LOGIN_TIME};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

/// Requests are served by this many threads. When all of them wait for a disk, more join in, so
/// that one that hangs doesn't hold up the user's other drives.
const WORKERS: usize = 4;
const MAX_WORKERS: usize = 32;
/// Of those, so many work on requests for one drive.
const MAX_FOR_DRIVE: usize = 8;
/// Each covers 64 KiB of a request or its answer.
const CREDITS: u64 = 512;
/// What an answer has beside the data that its request's credits cover.
const EXTRA: usize = 1024;
/// The answers to a chain go out as soon as another one could take them beyond this.
const MAX_ANSWER: usize = MAX_IO + 64 * 1024;
/// A thread with nothing to do keeps no more than this for its next answer.
const MAX_SPARE: usize = 72 * 1024;
/// Requests that wait for something to happen, such as a change in a folder.
const MAX_PENDING: usize = 1024;
const MAX_LOGINS: usize = 32;
/// Logins that are under way. The oldest makes room for a new one.
const MAX_ATTEMPTS: usize = 8;
const MAX_TREES: usize = 64;
/// Open files of one drive in one login.
const MAX_FILES: usize = 16384;
/// A client that takes no more answers is gone.
const SEND_TIME: Duration = Duration::from_secs(60);
const NOBODY: FileId = [0xff; 16];

/// The message numbers the client may use, each once.
struct Window {
    low: u64,
    high: u64,
    used: BTreeSet<u64>,
}

impl Window {
    fn take(&mut self, message: u64, charge: u16) -> bool {
        let all = message..message.saturating_add(charge.max(1).into());
        if message < self.low || all.end > self.high || self.used.range(all.clone()).next().is_some() {
            return false;
        }
        self.used.extend(all);
        while self.used.remove(&self.low) {
            self.low += 1;
        }
        true
    }

    /// How many more the client gets with an answer. It must always keep at least one.
    fn grant(&mut self, asked: u16, charge: u16) -> u16 {
        let free = self.high - self.low - self.used.len() as u64;
        let room = CREDITS.saturating_sub(free).min((2 * CREDITS).saturating_sub(self.high - self.low));
        let n = u64::from(asked.max(charge)).min(room).max(u64::from(free == 0));
        self.high += n;
        n as u16
    }
}

struct Login {
    id: u64,
    who: Who,
    signer: Signer,
    trees: Mutex<HashMap<u32, Arc<Tree>>>,
}

/// A share as one login has it open.
struct Tree {
    id: u32,
    /// None for the share that every server has for its services. This one has no services.
    share: Option<Arc<Share>>,
    files: Mutex<HashMap<u64, Arc<Handle>>>,
}

impl Tree {
    fn close(&self) {
        let files = std::mem::take(&mut *lock(&self.files));
        for f in files.into_values() {
            let _ = f.close();
        }
    }
}

impl Login {
    fn close(&self) {
        let trees = std::mem::take(&mut *lock(&self.trees));
        trees.into_values().for_each(|t| t.close());
    }
}

/// A login that is under way, and the hash of all its messages so far.
struct Attempt {
    id: u64,
    since: Instant,
    exchange: Exchange,
    hash: [u8; 64],
}

struct Job {
    frame: Vec<u8>,
    parts: Vec<(Header, Range<usize>)>,
    /// The drive that the first of them is for. Windows doesn't mix them.
    share: Option<Arc<Share>>,
    /// For the frame.
    _pass: Pass,
    _drive_room: Option<Part>,
}

/// How much data the answer to a request can carry beside [`EXTRA`].
fn carries(h: &Header) -> usize {
    match h.command {
        wire::READ | wire::LIST | wire::WATCH | wire::QUERY => (usize::from(h.charge.max(1)) * 65536).min(MAX_IO),
        _ => 0,
    }
}

/// The memory that answering a frame takes at most.
fn cost(parts: &[(Header, Range<usize>)]) -> usize {
    parts.iter().map(|(h, _)| carries(h) + EXTRA).sum::<usize>().min(MAX_ANSWER)
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Threads that wait for a job.
    idle: usize,
    /// Drives with jobs that are being worked on, and how many.
    busy: Vec<(Arc<Share>, usize)>,
}

impl Queue {
    /// Whether a job can begin. One whose drive has enough threads already has to wait, so that a
    /// disk that hangs doesn't take all of them.
    fn ready(&self, job: &Job) -> bool {
        let full = |(s, n): &(Arc<Share>, usize)| *n >= MAX_FOR_DRIVE && job.share.as_ref().is_some_and(|j| Arc::ptr_eq(s, j));
        !self.busy.iter().any(full)
    }

    fn begin(&mut self) -> Option<Job> {
        let next = self.jobs.iter().position(|j| self.ready(j))?;
        let job = self.jobs.remove(next)?;
        if let Some(share) = &job.share {
            match self.busy.iter_mut().find(|(s, _)| Arc::ptr_eq(s, share)) {
                Some((_, n)) => *n += 1,
                None => self.busy.push((share.clone(), 1)),
            }
        }
        Some(job)
    }

    fn end(&mut self, share: &Arc<Share>) {
        self.busy.iter_mut().filter(|(s, _)| Arc::ptr_eq(s, share)).for_each(|(_, n)| *n -= 1);
        self.busy.retain(|(_, n)| *n > 0);
    }
}

#[derive(Default)]
struct Flight {
    /// Messages being worked on, and whether they were cancelled meanwhile.
    active: HashMap<u64, bool>,
    pending: HashMap<u64, Pending>,
}

/// A request that is answered later.
struct Pending {
    message: u64,
    command: u16,
    login: Arc<Login>,
    file: Arc<Handle>,
    /// The client has been told that it has to wait. The answer must not overtake that.
    announced: bool,
    done: Option<(u32, Vec<u8>)>,
}

/// The way back to a request that has to wait.
pub struct Waiter {
    pub id: u64,
    conn: Weak<Conn>,
}

impl Waiter {
    pub fn done(self, status: u32, body: Vec<u8>) {
        if let Some(c) = self.conn.upgrade() {
            c.complete(self.id, status, body);
        }
    }
}

pub struct Conn {
    door: Arc<Door>,
    stream: TcpStream,
    sending: Mutex<()>,
    window: Mutex<Window>,
    logins: Mutex<HashMap<u64, Arc<Login>>>,
    /// Somebody has logged in.
    known: AtomicBool,
    gmac: AtomicBool,
    queue: Mutex<Queue>,
    more: Condvar,
    requests: Arc<Gate>,
    answers: Arc<Gate>,
    flight: Mutex<Flight>,
    over: AtomicBool,
    /// The server has ended it, whether its threads know that yet or not.
    gone: AtomicBool,
    next: AtomicU64,
    workers: Mutex<(Vec<JoinHandle<()>>, Part)>,
}

/// What a message in a chain takes over from the one before it.
#[derive(Default)]
struct Chain {
    login: Option<Arc<Login>>,
    tree: Option<Arc<Tree>>,
    file: Option<Result<u64, u32>>,
}

struct Head {
    command: u16,
    status: u32,
    credits: u16,
    flags: u32,
    message: u64,
    /// The tree, or the async number.
    place: u64,
    session: u64,
}

fn put_head(out: &mut Vec<u8>, h: &Head) {
    out.extend(*b"\xfeSMB\x40\0\0\0");
    out.extend(h.status.to_le_bytes());
    out.extend(h.command.to_le_bytes());
    out.extend(h.credits.to_le_bytes());
    out.extend((h.flags | wire::FROM_SERVER).to_le_bytes());
    out.extend([0; 4]);
    out.extend(h.message.to_le_bytes());
    if h.flags & wire::ASYNC != 0 {
        out.extend(h.place.to_le_bytes());
    } else {
        out.extend([0; 4]);
        out.extend((h.place as u32).to_le_bytes());
    }
    out.extend(h.session.to_le_bytes());
    out.extend([0; 16]);
}

/// Where the ways to log in begin in the answer to a negotiation.
const GREETING_AT: usize = HEADER + 64;

/// The body of an answer that says nothing but its status.
const PLAIN: [u8; 9] = [9, 0, 0, 0, 0, 0, 0, 0, 0];

impl Conn {
    pub fn new(door: Arc<Door>, stream: TcpStream) -> Arc<Conn> {
        let b = door.budgets.clone();
        Arc::new(Conn {
            door,
            stream,
            sending: Mutex::default(),
            window: Mutex::new(Window { low: 0, high: 1, used: BTreeSet::new() }),
            logins: Mutex::default(),
            known: AtomicBool::new(false),
            gmac: AtomicBool::new(false),
            queue: Mutex::default(),
            more: Condvar::new(),
            requests: Gate::new(&b.requests, &b.extra),
            answers: Gate::new(&b.answers, &b.extra),
            flight: Mutex::default(),
            over: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            next: AtomicU64::new(1),
            workers: Mutex::new((vec![], b.helpers.part())),
        })
    }

    pub fn known(&self) -> bool {
        self.known.load(SeqCst)
    }

    pub fn gone(&self) -> bool {
        self.gone.load(SeqCst)
    }

    pub fn hang_up(&self) {
        self.gone.store(true, SeqCst);
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// The whole life of the connection.
    pub fn run(self: Arc<Self>) {
        let _ = self.stream.set_write_timeout(Some(SEND_TIME));
        let _ = catch_unwind(AssertUnwindSafe(|| self.talk()));
        self.hang_up();
        {
            let mut queue = lock(&self.queue);
            queue.jobs.clear();
            self.over.store(true, SeqCst);
            self.more.notify_all();
        }
        for w in std::mem::take(&mut lock(&self.workers).0) {
            let _ = w.join();
        }
        let logins = std::mem::take(&mut *lock(&self.logins));
        logins.into_values().for_each(|l| l.close());
        // Taken out first: letting go of a file may want this lock again.
        let pending = std::mem::take(&mut lock(&self.flight).pending);
        drop(pending);
    }

    /// None when the client is gone or sends something that is no message.
    fn receive(&self) -> Option<(Vec<u8>, Pass)> {
        let mut length = [0; 4];
        (&self.stream).read_exact(&mut length).ok()?;
        let n = u32::from_be_bytes(length) as usize;
        let max = if self.known() { wire::MAX_FRAME } else { wire::MAX_EARLY_FRAME };
        if !(HEADER..=max).contains(&n) {
            return None;
        }
        let pass = self.requests.enter(n, None, || self.gone())?;
        let mut frame = vec![0; n];
        (&self.stream).read_exact(&mut frame).ok()?;
        Some((frame, pass))
    }

    /// `frame` begins with four bytes for its length.
    fn send(&self, frame: &mut [u8]) {
        let n = frame.len() as u32 - 4;
        frame[..4].copy_from_slice(&n.to_be_bytes());
        let _one = lock(&self.sending);
        if (&self.stream).write_all(frame).is_err() {
            self.hang_up();
        }
    }

    /// Reads and orders the client's messages until one of them breaks the rules.
    fn talk(self: &Arc<Self>) -> Option<()> {
        let mut attempts: Vec<Attempt> = vec![];
        let mut greeted = None;
        loop {
            let (mut frame, pass) = self.receive()?;
            if greeted.is_none() && wire::is_old_hello(&frame) {
                self.point_on()?;
                continue;
            }
            let parts = wire::split(&frame).ok()?;
            let first = parts.first()?.0;
            let special = |c| matches!(c, wire::NEGOTIATE | wire::SESSION_SETUP | wire::CANCEL);
            if special(first.command) {
                if parts.len() > 1 {
                    return None;
                }
            } else if parts.iter().any(|(h, _)| special(h.command)) || !self.known() {
                return None;
            }
            if first.command == wire::CANCEL {
                let login = lock(&self.logins).get(&first.session).cloned()?;
                if first.flags & wire::SIGNED == 0 || !login.signer.check(&mut frame) {
                    return None;
                }
                self.cancel(&first);
                continue;
            }
            {
                let mut window = lock(&self.window);
                if !parts.iter().all(|(h, _)| window.take(h.message, h.charge)) {
                    return None;
                }
            }
            match (first.command, greeted) {
                (wire::NEGOTIATE, None) => greeted = Some(self.negotiate(&first, &frame)?),
                (wire::SESSION_SETUP, Some(hash)) => self.setup(&first, &frame, &mut attempts, hash)?,
                (wire::NEGOTIATE | wire::SESSION_SETUP, _) => return None,
                _ => {
                    let mut flight = lock(&self.flight);
                    flight.active.extend(parts.iter().map(|(h, _)| (h.message, false)));
                    drop(flight);
                    let login = lock(&self.logins).get(&first.session).cloned();
                    let share = login.and_then(|l| lock(&l.trees).get(&first.tree)?.share.clone());
                    let mut room = share.as_ref().map(|s| s.requests.part());
                    let full = room.as_mut().is_some_and(|r| !r.hold(frame.len()));
                    let job = Job { frame, parts, share, _pass: pass, _drive_room: room };
                    if full {
                        // Waiting here would block every other drive on this connection.
                        // Return signed errors for the whole frame without touching the disk.
                        self.serve(job, &mut vec![], true).ok()?;
                        continue;
                    }
                    let mut queue = lock(&self.queue);
                    queue.jobs.push_back(job);
                    let short = queue.jobs.iter().filter(|j| queue.ready(j)).count() > queue.idle;
                    drop(queue);
                    self.more.notify_one();
                    if short {
                        // Without another thread the job waits its turn.
                        let _ = self.hire();
                    }
                }
            }
        }
    }

    fn grant(&self, h: &Header) -> u16 {
        lock(&self.window).grant(h.credits, h.charge)
    }

    /// Windows first asks in the words of SMB 1 whether there is anything newer. The answer is
    /// yes, and to ask again properly.
    fn point_on(&self) -> Option<()> {
        let mut window = lock(&self.window);
        // Once per connection: it takes the only number that the client has.
        if !window.take(0, 0) {
            return None;
        }
        let credits = window.grant(1, 0);
        drop(window);
        let greeting = self.door.doorman.greeting();
        let mut out = vec![0; 4];
        put_head(&mut out, &Head { command: wire::NEGOTIATE, status: SUCCESS, credits, flags: 0, message: 0, place: 0, session: 0 });
        self.put_terms(&mut out, 0x2ff, 0, greeting.len(), 0);
        out.extend(greeting);
        self.send(&mut out);
        Some(())
    }

    /// The fixed part of the answer to a negotiation.
    fn put_terms(&self, out: &mut Vec<u8>, dialect: u16, contexts: u16, greeting: usize, contexts_at: usize) {
        let since_1601 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos() / 100 + 116_444_736_000_000_000;
        // Signatures are not only possible but required.
        out.extend([65, 0, 3, 0]);
        out.extend(dialect.to_le_bytes());
        out.extend(contexts.to_le_bytes());
        out.extend(self.door.guid);
        // Requests of more than 64 KiB. No DFS, leases, encryption, or anything else.
        out.extend(4u32.to_le_bytes());
        for _ in 0..3 {
            out.extend((MAX_IO as u32).to_le_bytes());
        }
        out.extend((since_1601 as u64).to_le_bytes());
        out.extend([0; 8]);
        out.extend((GREETING_AT as u16).to_le_bytes());
        out.extend((greeting as u16).to_le_bytes());
        out.extend((contexts_at as u32).to_le_bytes());
    }

    /// Settles the dialect. Returns the hash that the login goes on with.
    fn negotiate(&self, h: &Header, m: &[u8]) -> Option<[u8; 64]> {
        let n = wire::negotiate(m).ok()?;
        let status = if n.usable { SUCCESS } else { NOT_SUPPORTED };
        let mut out = vec![0; 4];
        put_head(&mut out, &Head { command: h.command, status, credits: self.grant(h), flags: 0, message: h.message, place: 0, session: 0 });
        if !n.usable {
            out.extend(PLAIN);
            self.send(&mut out);
            return None;
        }
        self.gmac.store(n.gmac, SeqCst);
        let greeting = self.door.doorman.greeting();
        let contexts = (GREETING_AT + greeting.len()).next_multiple_of(8);
        self.put_terms(&mut out, 0x311, 1 + u16::from(n.signing), greeting.len(), contexts);
        out.extend(greeting);
        out.resize(4 + contexts, 0);
        // The login is hashed with SHA-512.
        out.extend([1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]);
        out.extend(random::<32>());
        if n.signing {
            out.resize((out.len() - 4).next_multiple_of(8) + 4, 0);
            out.extend([8, 0, 4, 0, 0, 0, 0, 0, 1, 0, 1 + n.gmac as u8, 0]);
        }
        let hash = sha512(&[&sha512(&[&[0; 64], m]), &out[4..]]);
        self.send(&mut out);
        Some(hash)
    }

    /// One step of a login.
    fn setup(self: &Arc<Self>, h: &Header, m: &[u8], attempts: &mut Vec<Attempt>, hash: [u8; 64]) -> Option<()> {
        let s = wire::setup(m).ok()?;
        let refuse = |status| {
            let mut out = vec![0; 4];
            put_head(&mut out, &Head { command: h.command, status, credits: self.grant(h), flags: 0, message: h.message, place: 0, session: h.session });
            out.extend(PLAIN);
            self.send(&mut out);
            Some(())
        };
        // Joining a login of another connection, or renewing one, which NTLM never needs.
        if s.binding || lock(&self.logins).contains_key(&h.session) {
            return refuse(NOT_SUPPORTED);
        }
        let i = match attempts.iter().position(|a| a.id == h.session) {
            Some(i) => i,
            None if h.session != 0 => return refuse(USER_SESSION_DELETED),
            None => {
                if lock(&self.logins).len() >= MAX_LOGINS {
                    return refuse(INSUFFICIENT_RESOURCES);
                }
                // Many programs share this connection. Logins that nobody finishes, whether that
                // is on purpose or not, must not keep the others from theirs.
                attempts.retain(|a| a.since.elapsed() < LOGIN_TIME);
                if attempts.len() >= MAX_ATTEMPTS {
                    attempts.remove(0);
                }
                let id = u64::from_le_bytes(random()) >> 1 | 1;
                attempts.push(Attempt { id, since: Instant::now(), exchange: Exchange::default(), hash });
                attempts.len() - 1
            }
        };
        let a = &mut attempts[i];
        a.hash = sha512(&[&a.hash, m]);
        let (status, token, login) = match a.exchange.step(&self.door.doorman, s.token) {
            Ok(Step::More(token)) => (MORE_PROCESSING_REQUIRED, token, None),
            Ok(Step::Done(token, who, key)) if self.door.knows(&who) => {
                let signer = Signer::new(derive(&key, b"SMBSigningKey\0", &a.hash), self.gmac.load(SeqCst));
                (SUCCESS, token, Some(Arc::new(Login { id: a.id, who, signer, trees: Mutex::default() })))
            }
            Ok(Step::Done(..)) => {
                attempts.remove(i);
                return refuse(ACCESS_DENIED);
            }
            Err(_) => {
                attempts.remove(i);
                return refuse(LOGON_FAILURE);
            }
        };
        let mut out = vec![0; 4];
        let flags = if login.is_some() { wire::SIGNED } else { 0 };
        put_head(&mut out, &Head { command: h.command, status, credits: self.grant(h), flags, message: h.message, place: 0, session: a.id });
        out.extend([9, 0, 0, 0, (HEADER + 8) as u8, 0]);
        out.extend((token.len() as u16).to_le_bytes());
        out.extend(token);
        match login {
            None => a.hash = sha512(&[&a.hash, &out[4..]]),
            Some(l) => {
                attempts.remove(i);
                l.signer.sign(&mut out[4..]);
                lock(&self.logins).insert(l.id, l);
                if !self.known.swap(true, SeqCst) {
                    (0..WORKERS).try_for_each(|_| self.hire())?;
                }
            }
        }
        self.send(&mut out);
        Some(())
    }

    /// Adds a thread, if the connection may have another one.
    fn hire(self: &Arc<Self>) -> Option<()> {
        let mut workers = lock(&self.workers);
        let n = workers.0.len() + 1;
        if n > MAX_WORKERS || !workers.1.hold(n.saturating_sub(WORKERS)) {
            return None;
        }
        let conn = self.clone();
        let t = std::thread::Builder::new().name("share-work".into()).spawn(move || conn.work()).ok()?;
        workers.0.push(t);
        Some(())
    }

    fn work(self: &Arc<Self>) {
        let mut out = vec![];
        loop {
            let mut queue = lock(&self.queue);
            let job = loop {
                if self.over.load(SeqCst) {
                    return;
                }
                if let Some(job) = queue.begin() {
                    break job;
                }
                if out.capacity() > MAX_SPARE {
                    out = vec![];
                }
                queue.idle += 1;
                queue = self.more.wait(queue).unwrap_or_else(|e| e.into_inner());
                queue.idle -= 1;
            };
            drop(queue);
            let share = job.share.clone();
            // A bug in here must not take the service with it, and may not leave the client
            // waiting either.
            let served = catch_unwind(AssertUnwindSafe(|| self.serve(job, &mut out, false)));
            if !matches!(served, Ok(Ok(()))) {
                self.hang_up();
            }
            // This thread goes on with one that had to wait for it.
            if let Some(share) = share {
                lock(&self.queue).end(&share);
            }
        }
    }

    /// Answers a frame. An error ends the connection.
    fn serve(self: &Arc<Self>, job: Job, out: &mut Vec<u8>, refuse: bool) -> Result<(), Malformed> {
        let Job { mut frame, parts, share, _pass, _drive_room } = job;
        // The reader can have only one refusal in flight, at most MAX_CHAIN
        // fixed-size errors. Waiting for the answer gate here would block CANCEL.
        let _answer = if refuse {
            None
        } else {
            let drive = share.as_ref().map(|s| &s.answers);
            let cost = cost(&parts);
            if out.capacity() > cost.max(MAX_SPARE) {
                *out = vec![];
            }
            let pass = self.answers.try_enter(cost, drive).or_else(|| {
                *out = vec![];
                self.answers.enter(cost, drive, || self.gone())
            });
            let Some(pass) = pass else { return Ok(()) };
            Some(pass)
        };
        let mut chain = Chain::default();
        let mut waiting = vec![];
        let mut answers: Vec<(usize, Option<Arc<Login>>)> = vec![];
        out.clear();
        out.resize(4, 0);
        for (h, at) in &parts {
            let related = h.flags & wire::RELATED != 0;
            if !related {
                chain = Chain { login: lock(&self.logins).get(&h.session).cloned(), ..Chain::default() };
                if let Some(l) = &chain.login {
                    chain.tree = lock(&l.trees).get(&h.tree).cloned();
                }
            }
            let message = &mut frame[at.clone()];
            // Whoever can't sign for the login doesn't belong to it.
            if chain.login.as_ref().is_some_and(|l| h.flags & wire::SIGNED == 0 || !l.signer.check(message)) {
                return Err(Malformed);
            }
            let space = if refuse { EXTRA } else { carries(h) + EXTRA };
            if !answers.is_empty() && out.len() + space > MAX_ANSWER {
                self.seal(out, &answers);
                answers.clear();
                out.truncate(4);
            }
            out.reserve_exact(space);
            out.resize((out.len() - 4).next_multiple_of(8) + 4, 0);
            let start = out.len();
            let pended = Cell::new(None);
            let head = Head {
                command: h.command,
                status: 0,
                credits: self.grant(h),
                // To the answer before it, which may be on its way already.
                flags: if related && !answers.is_empty() { wire::RELATED } else { 0 },
                message: h.message,
                place: 0,
                session: chain.login.as_ref().map_or(h.session, |l| l.id),
            };
            put_head(out, &head);
            let status = match wire::command(h.command, message) {
                _ if refuse => Err(INSUFFICIENT_RESOURCES),
                Err(_) => Err(INVALID_PARAMETER),
                Ok(None) => Err(NOT_SUPPORTED),
                Ok(Some(c)) if c.weight() > usize::from(h.charge.max(1)) * 65536 => Err(INVALID_PARAMETER),
                Ok(Some(c)) => self.answer(h, c, &mut chain, &pended, out),
            };
            let status = status.unwrap_or_else(|e| {
                out.truncate(start + HEADER);
                out.extend(PLAIN);
                e
            });
            let b = &mut out[start..];
            b[8..12].copy_from_slice(&status.to_le_bytes());
            b[36..40].copy_from_slice(&chain.tree.as_ref().map_or(h.tree, |t| t.id).to_le_bytes());
            let mut signer = chain.login.clone();
            if let Some(id) = pended.get() {
                b[16] |= wire::ASYNC as u8;
                b[32..40].copy_from_slice(&u64::to_le_bytes(id));
                out.extend(PLAIN);
                waiting.push(id);
                // The number of the message is used again for the final answer. The protocol
                // leaves this one unsigned, so that no signature covers two messages.
                signer = None;
            }
            answers.push((start, signer));
        }
        self.seal(out, &answers);
        let mut flight = lock(&self.flight);
        for (h, _) in &parts {
            flight.active.remove(&h.message);
        }
        drop(flight);
        for id in waiting {
            self.announced(id);
        }
        Ok(())
    }

    /// Joins and signs answers, which begin at these places, and sends them.
    fn seal(&self, out: &mut [u8], answers: &[(usize, Option<Arc<Login>>)]) {
        for (i, (start, login)) in answers.iter().enumerate() {
            let end = answers.get(i + 1).map_or(out.len(), |a| a.0);
            let b = &mut out[*start..end];
            if i + 1 < answers.len() {
                let next = b.len() as u32;
                b[20..24].copy_from_slice(&next.to_le_bytes());
            }
            if let Some(l) = login {
                b[16] |= wire::SIGNED as u8;
                l.signer.sign(b);
            }
        }
        self.send(out);
    }

    fn answer(self: &Arc<Self>, h: &Header, c: Command<'_>, chain: &mut Chain, pended: &Cell<Option<u64>>, out: &mut Vec<u8>) -> Result<u32, u32> {
        if matches!(c, Command::Echo) {
            out.extend([4, 0, 0, 0]);
            return Ok(SUCCESS);
        }
        let login = chain.login.clone().ok_or(USER_SESSION_DELETED)?;
        match &c {
            Command::Logoff => {
                lock(&self.logins).remove(&login.id);
                login.close();
                out.extend([4, 0, 0, 0]);
                return Ok(SUCCESS);
            }
            Command::TreeConnect { path } => {
                chain.tree = Some(self.connect(&login, path, out)?);
                return Ok(SUCCESS);
            }
            _ => {}
        }
        let tree = chain.tree.clone().ok_or(NETWORK_NAME_DELETED)?;
        let mut file = |id: FileId| {
            let (a, b) = id.split_at(8);
            let id = match chain.file {
                Some(earlier) if id == NOBODY => earlier?,
                _ if a == b => a.try_into().map(u64::from_le_bytes).unwrap_or_default(),
                _ => return Err(FILE_CLOSED),
            };
            chain.file = Some(Ok(id));
            lock(&tree.files).get(&id).cloned().ok_or(FILE_CLOSED)
        };
        let later = |file: &Arc<Handle>| {
            let w = self.pend(h, &login, file)?;
            pended.set(Some(w.id));
            Ok(w)
        };
        match c {
            Command::TreeDisconnect => {
                lock(&login.trees).remove(&tree.id);
                tree.close();
                out.extend([4, 0, 0, 0]);
                Ok(SUCCESS)
            }
            Command::Create(c) => {
                let share = tree.share.as_ref().ok_or(OBJECT_NAME_NOT_FOUND);
                let full = || lock(&tree.files).len() >= MAX_FILES;
                let opened = share.and_then(|s| if full() { Err(INSUFFICIENT_RESOURCES) } else { Handle::open(s, &c, out) });
                chain.file = Some(opened.as_ref().map(|f| f.id()).map_err(|e| *e));
                let f = opened?;
                lock(&tree.files).insert(f.id(), f);
                Ok(SUCCESS)
            }
            Command::Close { file: id, attributes } => {
                let f = file(id)?;
                lock(&tree.files).remove(&f.id());
                f.finish(attributes, out)
            }
            Command::Flush { file: id } => file(id)?.flush(out),
            Command::Read { file: id, offset, length, minimum } => file(id)?.read(offset, length, minimum, out),
            Command::Write { file: id, offset, data, through } => file(id)?.write(offset, data, through, out),
            Command::Lock { file: id, ranges } => {
                let f = file(id)?;
                f.lock(&ranges, out, || later(&f))
            }
            Command::List { file: id, class, flags, pattern, length } => file(id)?.list(class, flags, pattern, length, out),
            Command::Watch { file: id, tree, filter, length } => {
                let f = file(id)?;
                f.watch(
                    (tree, filter, length),
                    out,
                    || later(&f),
                    |id| {
                        lock(&self.flight).pending.remove(&id);
                        pended.set(None);
                    },
                )
            }
            Command::Query { file: id, kind, class, length } => file(id)?.query(kind, class, length, out),
            Command::Set { file: id, kind, class, data } => file(id)?.set(kind, class, data, out),
            // Referrals to other servers, of which there are none.
            Command::Ioctl { code: 0x0006_0194 | 0x0006_01b0 } => Err(FS_DRIVER_REQUIRED),
            // The addresses of this server, and other questions about the connection.
            Command::Ioctl { code } if code >> 16 == 0x14 => Err(NOT_SUPPORTED),
            Command::Ioctl { .. } => Err(INVALID_DEVICE_REQUEST),
            Command::Echo | Command::Logoff | Command::TreeConnect { .. } => Err(INVALID_PARAMETER),
        }
    }

    fn connect(&self, login: &Login, path: &[u16], out: &mut Vec<u8>) -> Result<Arc<Tree>, u32> {
        let path = String::from_utf16(path).map_err(|_| BAD_NETWORK_NAME)?;
        let name = path.rsplit('\\').next().unwrap_or_default();
        // The same answer whether it doesn't exist or belongs to someone else.
        let share = match name.eq_ignore_ascii_case("IPC$") {
            true => None,
            false => Some(self.door.share(name, &login.who).ok_or(BAD_NETWORK_NAME)?),
        };
        let access = match &share {
            Some(s) if s.with(|v| Ok(v.session.writable()))? => FULL,
            _ => READ_ONLY,
        };
        // A disk or the services. Offline Files must never copy anything from here.
        let kind = if share.is_some() { 1 } else { 2 };
        let mut trees = lock(&login.trees);
        if trees.len() >= MAX_TREES {
            return Err(INSUFFICIENT_RESOURCES);
        }
        let tree = Arc::new(Tree { id: self.next.fetch_add(1, SeqCst) as u32, share, files: Mutex::default() });
        trees.insert(tree.id, tree.clone());
        out.extend([16, 0, kind, 0]);
        out.extend(0x30u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend(access.to_le_bytes());
        Ok(tree)
    }

    /// Sets a request aside until something happens.
    fn pend(self: &Arc<Self>, h: &Header, login: &Arc<Login>, file: &Arc<Handle>) -> Result<Waiter, u32> {
        let mut flight = lock(&self.flight);
        if flight.active.get(&h.message) == Some(&true) {
            return Err(CANCELLED);
        }
        if flight.pending.len() >= MAX_PENDING {
            return Err(INSUFFICIENT_RESOURCES);
        }
        let id = self.next.fetch_add(1, SeqCst);
        let p = Pending { message: h.message, command: h.command, login: login.clone(), file: file.clone(), announced: false, done: None };
        flight.pending.insert(id, p);
        Ok(Waiter { id, conn: Arc::downgrade(self) })
    }

    fn announced(&self, id: u64) {
        let mut flight = lock(&self.flight);
        let Some(p) = flight.pending.get_mut(&id) else { return };
        p.announced = true;
        if p.done.is_none() {
            return;
        }
        if let Some(mut p) = flight.pending.remove(&id) {
            drop(flight);
            let (status, body) = p.done.take().unwrap_or_default();
            self.finish(id, &p, status, body);
        }
    }

    /// The answer to a request that had to wait. Only the first one counts.
    fn complete(&self, id: u64, status: u32, body: Vec<u8>) {
        let mut flight = lock(&self.flight);
        match flight.pending.get_mut(&id) {
            None => {}
            Some(p) if !p.announced => {
                p.done.get_or_insert((status, body));
            }
            Some(_) => {
                if let Some(p) = flight.pending.remove(&id) {
                    drop(flight);
                    self.finish(id, &p, status, body);
                }
            }
        }
    }

    fn finish(&self, id: u64, p: &Pending, status: u32, body: Vec<u8>) {
        let mut out = vec![0; 4];
        // The credits came with the first answer.
        let flags = wire::ASYNC | wire::SIGNED;
        put_head(&mut out, &Head { command: p.command, status, credits: 0, flags, message: p.message, place: id, session: p.login.id });
        if body.is_empty() {
            out.extend(PLAIN);
        } else {
            out.extend(body);
        }
        p.login.signer.sign(&mut out[4..]);
        self.send(&mut out);
    }

    fn cancel(&self, h: &Header) {
        let mut flight = lock(&self.flight);
        let id = match h.flags & wire::ASYNC != 0 {
            true => Some(h.async_id),
            false => flight.pending.iter().find(|(_, p)| p.message == h.message).map(|(id, _)| *id),
        };
        let file = id.and_then(|id| flight.pending.get(&id)).filter(|p| p.login.id == h.session).map(|p| p.file.clone());
        if let (Some(id), Some(file)) = (id, file) {
            drop(flight);
            self.complete(id, CANCELLED, vec![]);
            file.forget(id);
        } else if let Some(cancelled) = flight.active.get_mut(&h.message) {
            // Not looked at yet. It will find out when it wants to wait.
            *cancelled = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_numbers_work_once_and_never_run_out() {
        let mut w = Window { low: 0, high: 1, used: BTreeSet::new() };
        assert!(!w.take(1, 1));
        assert!(w.take(0, 0));
        assert!(!w.take(0, 1), "used twice");
        assert_eq!(w.grant(0, 0), 1, "the last one is replaced");
        assert_eq!(w.grant(u16::MAX, 0) as u64, CREDITS - 1);
        assert!(!w.take(CREDITS - 1, 3), "more than there are");
        assert!(w.take(5, 3));
        assert!(!w.take(7, 1));
        assert!(w.take(1, 4));
        assert_eq!((w.low, w.used.len()), (8, 0));
        assert!(!w.take(u64::MAX, 2));
        // One number that never comes can't make the window grow without end.
        for _ in 0..10_000 {
            w.grant(100, 1);
            let at = w.high - 1;
            w.take(at, 1);
        }
        assert!(w.high - w.low <= 2 * CREDITS + 1, "{}", w.high - w.low);
    }
}
