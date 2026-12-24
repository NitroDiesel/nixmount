//! Running mounts: the registry the service owns, plus the periodic commit.
use crate::attempt::{within, Attempt, CANCELLED, LOOK_LIMIT, OPEN_LIMIT};
use crate::caller::{self, Caller};
use crate::config::Config;
use crate::disk::{safe, watch::{self, Watched}};
use crate::drive::{self, Drive, Drives, Why};
use crate::host::Mount;
use crate::volumes::{self, Devices, Target, Volume};
use fscore::{BlockDev, FileDev, Filesystem, MountOpts, VolumeInfo};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct HostOptions {
    pub read_only: bool,
    /// Mark dotfiles hidden, the Windows equivalent of how Linux treats them.
    pub hide_dotfiles: bool,
    /// Windows code page for legacy-encoded names; 0 means UTF-8.
    pub codepage: u32,
    /// Owner of newly created files, or inherited from the parent directory.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl Default for HostOptions {
    fn default() -> Self {
        HostOptions {
            read_only: true,
            hide_dotfiles: true,
            codepage: 0,
            uid: None,
            gid: None,
        }
    }
}

/// Live I/O counters, shown as statistics in the interface.
pub use nixmount_share::Counts as Stats;

/// How long unmounting waits for programs that are just closing their files.
const BUSY_PATIENCE: Duration = Duration::from_secs(3);
/// How long it waits for a drive's last changes. The disk can be a slow one.
const CLOSE_LIMIT: Duration = Duration::from_secs(60);
/// The same two when the service stops, which Windows gives a minute for.
const STOP_PATIENCE: Duration = Duration::from_secs(5);
const STOP_LIMIT: Duration = Duration::from_secs(40);
/// How many notices about lost drives are kept for people who aren't looking.
const NOTICES: usize = 32;
/// The most that a mount says about itself: how many notes, and characters in each. What is in an
/// image decides both, and an answer that gets too long doesn't arrive at all.
const NOTES: (usize, usize) = (16, 500);
/// The same for the names of its subvolumes, in bytes.
const NAMES: usize = 1 << 20;
/// How long a mounted image may take to show that it is still there.
const PROBE_LIMIT: Duration = Duration::from_secs(5);

const NOTHING_THERE: &str = "nothing is mounted there";
pub const NEEDS_ADMIN: &str = "administrator rights are needed for that";
const STOPPING: &str = "the service is stopping";
/// How many drives somebody without administrator rights can have.
const MAX_DRIVES: usize = 8;
const NO_ENCRYPTED: &str = "Encrypted volumes only get a drive letter on Windows 11 24H2 or later. In a read-only view, Windows would keep \
    decrypted copies of the files you open on this PC's disk. Browse files or export instead";

/// Said about a drive that was mounted with somebody else's administrator rights.
const ELSEWHERE: &str = "Only programs that run as the administrator who mounted this have the letter. Whoever is signed in to the desktop doesn't see it";
const OTHER_SIGN_IN: &str = "You mounted this in another sign-in, and only programs there have the letter";

/// How often pending changes are committed, matching ext4's and Btrfs's own default.
const COMMIT_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MountRequest {
    pub target: Target,
    #[serde(default)]
    pub expected_uuid: Option<String>,
    /// `X:`, or empty to take the next free letter.
    pub mount_point: String,
    pub write: bool,
    pub hide_dotfiles: bool,
    pub codepage: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl MountRequest {
    /// Reject unsupported modes before even opening a writable device.
    pub fn check_host(&self, encrypted: bool) -> Result<(), String> {
        if encrypted && !crate::host::SUPPORTS_ENCRYPTED {
            return Err(NO_ENCRYPTED.into());
        }
        if !crate::host::SUPPORTS_WRITES {
            if self.write { return Err("A read-only view can't be written to. That takes a drive letter you mount yourself, on Windows 11 24H2 or later".into()); }
            if self.codepage != 0 || self.uid.is_some() || self.gid.is_some() {
                return Err("Native mounts do not support legacy codepages or owner overrides".into());
            }
        }
        Ok(())
    }

    /// Resolve the drive before opening a writable filesystem. In particular,
    /// an occupied letter must not trigger recovery on a different disk.
    ///
    /// Everybody sees the letter, so it has to be free for `who` as well as for the service.
    /// `reserved` holds the letters of mounts that are under way.
    pub fn resolve_point(&self, who: Option<&Caller>, reserved: &[String]) -> Result<String, String> {
        self.pick_letter(letters(who, reserved), who.is_none_or(|w| w.admin))
    }

    /// Checks `point`, which [`Self::resolve_point`] gave out, just before it is used. Opening the
    /// image took as long as its owner liked, and the letter can have gone to a disk meanwhile.
    fn recheck_point(&self, point: &str, who: Option<&Caller>) -> Result<(), String> {
        let by_name = !self.mount_point.is_empty() && who.is_none_or(|w| w.admin);
        MountRequest { mount_point: point.into(), ..self.clone() }.pick_letter(letters(who, &[]), by_name).map(drop)
    }

    fn pick_letter(&self, state: impl Fn(char) -> Letter, admin: bool) -> Result<String, String> {
        let letter = match self.mount_point.as_bytes() {
            [] => ('D'..='Z').rev().find(|l| state(*l) == Letter::Free).ok_or("no free drive letters")?,
            [c @ (b'D'..=b'Z' | b'd'..=b'z'), b':'] => {
                let requested = c.to_ascii_uppercase() as char;
                match state(requested) {
                    Letter::Taken => return Err(format!("{requested}: is already in use")),
                    Letter::Remembered if !admin => {
                        return Err(format!("Windows keeps {requested}: for a disk that isn't connected now. Choose another letter"));
                    }
                    _ => requested,
                }
            }
            _ => return Err("choose a drive letter from D: through Z:".into()),
        };
        Ok(format!("{letter}:"))
    }

    pub fn host_options(&self) -> HostOptions {
        HostOptions {
            read_only: !self.write,
            hide_dotfiles: self.hide_dotfiles,
            codepage: self.codepage,
            uid: self.uid,
            gid: self.gid,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MountStatus {
    pub target: Target,
    pub mount_point: String,
    pub read_only: bool,
    pub ro_reasons: Vec<String>,
    pub notes: Vec<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    /// Name and read-only flag of each subvolume at the top of the volume.
    pub subvolumes: Vec<(String, bool)>,
    /// A real drive that programs can use as any other, and not a projection.
    #[serde(default)]
    pub drive: bool,
    /// Still being opened. Unmounting it cancels that.
    #[serde(default)]
    pub pending: bool,
    /// Whose it is, if it isn't the asker's own.
    #[serde(default)]
    pub owner: Option<String>,
}

impl MountStatus {
    /// All there is to say about a mount before its volume was read.
    pub fn pending(target: Target, mount_point: String) -> MountStatus {
        MountStatus {
            target,
            mount_point,
            pending: true,
            read_only: true,
            ro_reasons: vec![],
            notes: vec![],
            total_bytes: 0,
            free_bytes: 0,
            reads: 0,
            writes: 0,
            read_bytes: 0,
            written_bytes: 0,
            subvolumes: vec![],
            drive: false,
            owner: None,
        }
    }
}

/// A drive that went away without being unmounted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    /// Counts up, also over restarts of the service.
    pub id: u64,
    pub target: Target,
    pub mount_point: String,
    pub reason: String,
}

struct Entry {
    view: View,
    devs: Devices,
    host: Host,
}

/// What gives a mount its letter.
enum Host {
    Projected(Mount),
    Drive(Drive),
    /// Tests can't have one.
    #[cfg(test)]
    Nothing,
}

/// What a mount is and whose, from the moment somebody asks for it.
#[derive(Clone)]
struct Place {
    point: String,
    target: Target,
    drive: bool,
    /// The UUID that a volume an administrator set up has to have, if one was given.
    uuid: Option<String>,
    /// The SID of the account that asked for it, or that had it mount automatically.
    owner: Option<String>,
    /// What that account is called, if it was there to ask.
    owner_name: Option<String>,
    /// The Windows session it was asked for in.
    session: Option<u32>,
}

impl Place {
    /// Whether `who` may see and end this mount.
    fn is_for(&self, who: &Caller) -> bool {
        who.admin || self.owner.as_ref() == Some(&who.user)
    }

    fn at(&self, point: &str) -> bool {
        self.point.eq_ignore_ascii_case(point)
    }

    /// Whether an administrator chose the volume. A drive with an image doesn't count: that is
    /// somebody's own file, which can claim any UUID.
    fn trusted(&self) -> bool {
        !self.drive || !matches!(self.target, Target::Image { .. })
    }

    /// Whose it is, for `who`.
    fn owner_for(&self, who: &Caller) -> Option<String> {
        self.owner_name.clone().or_else(|| self.owner.clone()).filter(|_| self.owner.as_ref() != Some(&who.user))
    }
}

// Capture these under the registry lock, then do all engine I/O outside it.
#[derive(Clone)]
struct View {
    place: Place,
    fs: Arc<dyn Filesystem>,
    /// All of the image file, if it is one.
    file: Option<Arc<dyn BlockDev>>,
    stats: Arc<Stats>,
    encrypted: bool,
    /// The sign-ins that have the letter, if it is a drive.
    logons: Vec<u64>,
    /// More to say about it than the engine does.
    note: Option<&'static str>,
    /// Why it is read-only although writing was asked for, apart from what the engine says.
    refused: Vec<String>,
}

impl View {
    fn info(&self) -> VolumeInfo {
        let mut info = self.fs.info();
        let more = self.refused.iter().filter(|r| !info.ro_reasons.contains(r)).cloned().collect::<Vec<_>>();
        info.ro_reasons.splice(0..0, more);
        info.notes.extend(self.note.map(String::from));
        info
    }
}

/// Mounts that were asked for and aren't there yet. How long that takes can be up to whoever
/// owns the image, so these can be seen and ended like any other.
#[derive(Default)]
struct Pending {
    /// The service is stopping, so nothing may begin.
    closed: bool,
    list: Vec<(Place, Arc<Attempt>)>,
}

#[derive(Default)]
pub struct Mounts {
    list: Mutex<Vec<Entry>>,
    /// Taken before `list`, where both are.
    pending: Mutex<Pending>,
    /// One projection is taken down at a time, and the service waits for that before it ends.
    detaching: Mutex<()>,
    pub drives: Drives,
    notices: Mutex<Notices>,
}

/// Who a mount is for.
#[derive(Clone, Copy)]
enum By<'a> {
    Caller(&'a Caller),
    /// Nobody is there to ask. The SID is that of the administrator who set it up.
    Rule(Option<&'a str>),
}

impl<'a> By<'a> {
    fn caller(self) -> Option<&'a Caller> {
        match self { By::Caller(who) => Some(who), By::Rule(_) => None }
    }
}

/// A mount under way. It is no longer a pending one when this goes.
struct Starting<'a> {
    mounts: &'a Mounts,
    place: Place,
    attempt: Arc<Attempt>,
    /// All of the image file, once it is open.
    file: OnceCell<Arc<dyn BlockDev>>,
    /// The partitions, once they are open.
    watched: OnceCell<Vec<Arc<Watched>>>,
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        self.mounts.pending().list.retain(|(_, a)| !Arc::ptr_eq(a, &self.attempt));
    }
}

impl Starting<'_> {
    /// Opens the image or disk, an image as whoever asked for it. A disk that shouldn't be written
    /// to is only opened for reading, and the reasons come with it. `key` decrypts what is there.
    fn open(&self, by: By, write: bool, key: Option<&luks::Key>) -> Result<(Devices, Vec<String>), String> {
        let target = &self.place.target;
        let Target::Image { path, partition } = target else {
            return self.attempt.run(None, || {
                let (devs, refused) = if write {
                    volumes::devices_to_write(target, key)
                } else {
                    volumes::devices(target, false).and_then(|d| volumes::decrypt(d, key)).map(|d| (d, vec![]))
                }.map_err(volumes::reason)?;
                let (devs, watched) = volumes::watch(devs).map_err(volumes::reason)?;
                let _ = self.watched.set(watched);
                Ok((devs, refused))
            });
        };
        let file = self.attempt.run(Some(OPEN_LIMIT), || match by {
            By::Caller(who) => who.open_image(path, write),
            By::Rule(owner) => caller::open_automatic(path, write, owner),
        })?;
        let file: Arc<dyn BlockDev> = Arc::new(FileDev::from_file(file, write).map_err(|e| e.to_string())?);
        let file = self.attempt.guard(file);
        let _ = self.file.set(file.clone());
        self.attempt.run(None, || {
            volumes::image_devices(file, *partition).and_then(|d| volumes::decrypt(d, key)).map(|d| (d, vec![])).map_err(volumes::reason)
        })
    }

    /// What to say when the drive ends by itself.
    fn why(&self) -> Why {
        let watched = self.watched.get().cloned();
        Arc::new(move || match &watched {
            None => drive::FAILED,
            Some(w) if w.iter().any(|w| w.changed()) => watch::CHANGED,
            Some(_) => drive::DISK_FAILED,
        }.into())
    }

    /// Reads what is there. That may take as long as the disk needs, until somebody cancels.
    fn read(
        &self,
        devs: Devices,
        opts: MountOpts,
        uuid: Option<&str>,
    ) -> Result<(Arc<dyn Filesystem>, Devices), String> {
        let opened = self.attempt.run(None, || volumes::open_devices(devs, opts, None, uuid).map_err(|e| e.to_string()))?;
        self.attempt.settle();
        if self.attempt.cancelled() {
            let closed = opened.0.unmount();
            return Err(closed.map_or_else(|e| format!("{CANCELLED}. Closing the volume failed: {e}"), |()| CANCELLED.into()));
        }
        Ok(opened)
    }

    /// The mount that this becomes.
    fn view(&self, fs: Arc<dyn Filesystem>, stats: Arc<Stats>) -> View {
        View { place: self.place.clone(), fs, file: self.file.get().cloned(), stats, encrypted: false, logons: vec![], note: None, refused: vec![] }
    }

    /// Whether the letter is still to be had. If not, the volume is closed again.
    fn recheck(&self, r: &MountRequest, by: By, fs: &Arc<dyn Filesystem>) -> Result<(), String> {
        r.recheck_point(&self.place.point, by.caller()).map_err(|e| match fs.unmount() {
            Ok(()) => e,
            Err(c) => format!("{e}. Closing the volume failed: {c}"),
        })
    }

    /// Puts the finished mount in the list, unless somebody cancelled it meanwhile.
    fn finish(self, entry: Entry) -> Result<(), String> {
        let mut entry = Some(entry);
        {
            let mut pending = self.mounts.pending();
            if !self.attempt.cancelled() {
                self.mounts.lock().extend(entry.take());
                // From one list to the other in one step, so cancelling it comes in time or finds
                // that it didn't.
                pending.list.retain(|(_, a)| !Arc::ptr_eq(a, &self.attempt));
            }
        }
        // A cancelled one is still pending here, so whoever stops the service waits for this.
        entry.map_or(Ok(()), |e| Err(close(e, STOP_LIMIT).err().unwrap_or_else(|| CANCELLED.into())))
    }
}

/// What is at a drive letter, for somebody who may see and end it.
pub struct Found(What);

enum What {
    Pending(Place, Arc<Attempt>),
    Mounted(View),
}

impl Found {
    /// The UUID of a volume that an administrator chose.
    pub fn trusted_uuid(&self) -> Option<String> {
        match &self.0 {
            What::Mounted(v) if v.place.trusted() => Some(v.fs.info().uuid),
            What::Mounted(_) => None,
            What::Pending(p, _) => p.uuid.clone(),
        }
    }

    /// The engine, once it is mounted.
    pub fn filesystem(&self) -> Result<Arc<dyn Filesystem>, String> {
        match &self.0 {
            What::Mounted(v) => Ok(v.fs.clone()),
            What::Pending(..) => Err("it is still being opened".into()),
        }
    }
}

#[derive(Default)]
struct Notices {
    last: u64,
    list: Vec<(Option<String>, Notice)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Letter {
    Free,
    Taken,
    /// Windows gives it to a disk that isn't connected now.
    Remembered,
}

/// What each letter is now, for `who` as well as for the service.
fn letters<'a>(who: Option<&'a Caller>, reserved: &'a [String]) -> impl Fn(char) -> Letter + 'a {
    let remembered = remembered_letters();
    move |l| {
        if !unused(l) || reserved.contains(&format!("{l}:")) || who.is_some_and(|w| w.has_letter(l)) {
            Letter::Taken
        } else if remembered.contains(&l) {
            Letter::Remembered
        } else {
            Letter::Free
        }
    }
}

/// Whether no drive that this process can see has `letter`.
fn unused(letter: char) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: no arguments.
    unsafe { GetLogicalDrives() & (1 << (letter as u8 - b'A')) == 0 }
}

/// Drive letters to choose from, from Z down to D.
pub fn free_letters(admin: bool) -> impl Iterator<Item = char> {
    let remembered = if admin { vec![] } else { remembered_letters() };
    ('D'..='Z').rev().filter(move |l| unused(*l) && !remembered.contains(l))
}

/// The letters that Windows gives back to disks it knows, whether or not they are connected.
/// A drive that took one would make Windows forget the disk it belongs to. And whatever expects
/// that disk at its letter, such as a backup that runs as SYSTEM, would find the drive instead.
fn remembered_letters() -> Vec<char> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE};
    let mut found = vec![];
    let path = crate::wide(r"SYSTEM\MountedDevices");
    let mut key = null_mut();
    // SAFETY: the name is NUL-terminated, buffers are sized by the lengths passed, and the key
    // is closed once.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) != 0 {
            return found;
        }
        for i in 0.. {
            let mut name = [0u16; 256];
            let mut n = name.len() as u32;
            let e = RegEnumValueW(key, i, name.as_mut_ptr(), &mut n, null_mut(), null_mut(), null_mut(), null_mut());
            if e != 0 && e != ERROR_MORE_DATA {
                break;
            }
            let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
            let name = String::from_utf16_lossy(&name[..end]);
            let letter = name.strip_prefix(r"\DosDevices\").and_then(|l| l.strip_suffix(':')).and_then(|l| l.parse::<char>().ok());
            found.extend(letter);
        }
        RegCloseKey(key);
    }
    found
}

impl Mounts {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Entry>> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn detaching(&self) -> MutexGuard<'_, ()> {
        self.detaching.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Enters a mount among the pending ones and settles its letter. Nothing is opened before
    /// that, so the mount can be seen and ended however long opening takes.
    fn begin(&self, r: &MountRequest, by: By, drive: bool) -> Result<Starting<'_>, String> {
        let who = by.caller();
        // Outside the lock: Windows may have to ask another computer about an account.
        let owner_name = who.map(Caller::name);
        let mut pending = self.pending();
        if pending.closed { return Err(STOPPING.into()); }
        // Another person's drive isn't mentioned. Opening their image says that it is in use.
        let same = |p: &Place| p.target == r.target && who.is_none_or(|w| !drive || p.is_for(w));
        if pending.list.iter().any(|(p, _)| same(p)) {
            return Err("this volume is already being mounted".into());
        }
        if self.lock().iter().any(|e| same(&e.view.place)) {
            return Err("this volume is already mounted".into());
        }
        // Nobody can keep the service busy with images that never open, or with too many.
        if let Some(w) = who.filter(|w| !w.admin) {
            let theirs = |p: &&Place| p.owner.as_ref() == Some(&w.user);
            if pending.list.iter().any(|(p, _)| theirs(&p)) {
                return Err("another drive of yours is still being opened. Cancel that first".into());
            }
            if self.lock().iter().filter(|e| theirs(&&e.view.place)).count() >= MAX_DRIVES {
                return Err("you have as many drives as you can. Unmount one first".into());
            }
        }
        // Somebody else's drives have letters that this process can't see. Each letter is given out
        // only once, so that it says which mount is meant.
        let mut reserved: Vec<_> = pending.list.iter().map(|(p, _)| p.point.clone()).collect();
        reserved.extend(self.lock().iter().map(|e| e.view.place.point.clone()));
        let place = Place {
            point: r.resolve_point(who, &reserved)?,
            target: r.target.clone(),
            drive,
            uuid: r.expected_uuid.clone(),
            owner: match by { By::Caller(w) => Some(w.user.clone()), By::Rule(owner) => owner.map(String::from) },
            owner_name,
            session: who.map(|w| w.session),
        };
        let place = Place { uuid: place.uuid.clone().filter(|_| place.trusted()), ..place };
        let attempt = Arc::<Attempt>::default();
        pending.list.push((place.clone(), attempt.clone()));
        Ok(Starting { mounts: self, place, attempt, file: OnceCell::new(), watched: OnceCell::new() })
    }

    /// Mounts `r` for `who`. An encrypted volume needs `key`, which lives in the mount until
    /// unmount.
    ///
    /// Anybody signed in can have an image of theirs as a drive. Disks are for administrators, and
    /// so are projections, which everybody sees.
    pub fn mount(self: &Arc<Self>, r: MountRequest, key: Option<luks::Key>, who: &Caller) -> Result<MountStatus, String> {
        if !who.admin && !matches!(r.target, Target::Image { .. }) {
            return Err(NEEDS_ADMIN.into());
        }
        if self.drives.supported && who.is_person() {
            return self.mount_drive(r, key, who);
        }
        if r.write || !who.admin {
            return Err(if self.drives.supported { "only somebody who is signed in to this PC can have a drive".into() } else { drive::TOO_OLD.into() });
        }
        self.project(r, key, By::Caller(who))
    }

    /// Mounts `r` because a rule says so. `owner` is the SID of the administrator who made it.
    pub fn automount(&self, r: MountRequest, owner: Option<&str>) -> Result<MountStatus, String> {
        self.project(r, None, By::Rule(owner))
    }

    /// Mounts `r` as a drive. Unlike a projection, that leaves no copies of files on this PC's
    /// disk, so an encrypted volume can be one.
    fn mount_drive(self: &Arc<Self>, mut r: MountRequest, key: Option<luks::Key>, who: &Caller) -> Result<MountStatus, String> {
        if r.codepage != 0 || r.uid.is_some() || r.gid.is_some() {
            return Err("Native mounts do not support legacy codepages or owner overrides".into());
        }
        self.drives.clear();
        let mut refused = spread(&mut r);
        let start = self.begin(&r, By::Caller(who), true)?;
        let letter = start.place.point.chars().next().ok_or("no drive letter")?;
        let (devs, more) = start.open(By::Caller(who), r.write, key.as_ref())?;
        refused.extend(more);
        let encrypted = key.is_some();
        // Whatever still needs it has its own by now.
        drop(key);
        let opts = MountOpts { write: r.write && refused.is_empty(), cache_bytes: 0 };
        let (fs, devs) = start.read(devs, opts, r.expected_uuid.as_deref())?;
        let info = fs.info();
        if let Some(mount) = info.unclosed.as_ref().filter(|_| !info.read_only && start.watched.get().is_some()) {
            // Without this note it takes Linux to go on after the disk was unplugged, and no more.
            let _ = Config::update(|c| c.note_mount(&info.uuid, mount));
        }
        start.recheck(&r, By::Caller(who), &fs)?;
        let mounts = Arc::downgrade(self);
        let on_end = move || {
            if let Some(m) = mounts.upgrade() { m.drop_ended(); }
        };
        let drive = Drive::start(&self.drives, who, fs.clone(), &info, letter, start.why(), on_end)?;
        let note = who.on_foreign_desktop().then_some(ELSEWHERE);
        let view = View { encrypted, logons: drive.logons(), note, refused, ..start.view(fs, drive.counts()) };
        let status = status_of(&view);
        start.finish(Entry { view: view.clone(), devs, host: Host::Drive(drive) })?;
        // Lost before it was in the list, where nobody could find it.
        self.drop_ended();
        if !self.lock().iter().any(|e| Arc::ptr_eq(&e.view.fs, &view.fs)) {
            return Err("the volume went away while it was being mounted".into());
        }
        Ok(status)
    }

    /// Mounts `r` as a read-only view through Windows' Projected File System.
    fn project(&self, mut r: MountRequest, key: Option<luks::Key>, by: By) -> Result<MountStatus, String> {
        let mut refused = spread(&mut r);
        r.check_host(key.is_some())?;
        let start = self.begin(&r, by, false)?;
        let (devs, more) = start.open(by, r.write, key.as_ref())?;
        refused.extend(more);
        let opts = MountOpts { write: r.write && refused.is_empty(), cache_bytes: 0 };
        let (fs, devs) = start.read(devs, opts, r.expected_uuid.as_deref())?;
        start.recheck(&r, by, &fs)?;
        let mount = start_host(&fs, &start.place.point, r.host_options())?;
        let view = View { encrypted: key.is_some(), refused, ..start.view(fs, mount.stats.clone()) };
        let status = status_of(&view);
        if !status.read_only {
            let weak = Arc::downgrade(&view.fs);
            // Each writable volume has an independent timer. Never keep the
            // volume or its keys alive while waiting for the next interval.
            std::thread::spawn(move || loop {
                std::thread::sleep(COMMIT_INTERVAL);
                let Some(fs) = weak.upgrade() else { return };
                if fs.sync().is_err() { return; }
            });
        }
        start.finish(Entry { view, devs, host: Host::Projected(mount) })?;
        Ok(status)
    }

    /// Takes the first mount `which` picks out of the registry.
    fn take(&self, which: impl Fn(&Entry) -> bool) -> Option<Entry> {
        let mut l = self.lock();
        let i = l.iter().position(which)?;
        Some(l.remove(i))
    }

    /// Takes out drives that ended by themselves. If one was lost, its owner is told why.
    fn drop_ended(&self) {
        let ended: Vec<_> = {
            let mut l = self.lock();
            let gone = |e: &mut Entry| matches!(&e.host, Host::Drive(d) if d.ended());
            l.extract_if(.., gone).collect()
        };
        for e in ended {
            let Host::Drive(d) = &e.host else { continue };
            let Some(reason) = d.lost() else { continue };
            let mut n = self.notices.lock().unwrap_or_else(|e| e.into_inner());
            // Beyond what an earlier run of the service gave out, which a client may have seen.
            n.last = (n.last + 1).max(fscore::Time::now().sec.max(0) as u64);
            let notice = Notice {
                id: n.last,
                target: e.view.place.target.clone(),
                mount_point: e.view.place.point.clone(),
                reason,
            };
            if n.list.len() == NOTICES { n.list.remove(0); }
            n.list.push((e.view.place.owner.clone(), notice));
        }
    }

    /// What `who` should hear about drives of theirs. Up to `seen` they already have.
    pub fn notices(&self, who: &Caller, seen: u64) -> Vec<Notice> {
        let mut n = self.notices.lock().unwrap_or_else(|e| e.into_inner());
        let theirs = |owner: &Option<String>| owner.as_ref() == Some(&who.user);
        n.list.retain(|(owner, notice)| !(theirs(owner) && notice.id <= seen));
        n.list.iter().filter(|(owner, _)| theirs(owner)).map(|(_, notice)| notice.clone()).collect()
    }

    /// What is at `point`, if `who` may see and end it. Somebody else's gets the same answer as
    /// a letter without a mount: it is none of their business.
    pub fn find(&self, point: &str, who: &Caller) -> Result<Found, String> {
        let pending = self.pending();
        let theirs = |p: &Place| p.at(point) && p.is_for(who);
        let mounted = self.lock().iter().find(|e| theirs(&e.view.place)).map(|e| What::Mounted(e.view.clone()));
        let waiting = || pending.list.iter().find(|(p, _)| theirs(p)).map(|(p, a)| What::Pending(p.clone(), a.clone()));
        mounted.or_else(waiting).map(Found).ok_or_else(|| NOTHING_THERE.into())
    }

    /// Unmounts what was found, or stops mounting it. A drive with open files stays as it is, and
    /// the answer is false, unless `force` cuts them off.
    pub fn unmount(&self, found: Found, force: bool) -> Result<bool, String> {
        let view = match found.0 {
            What::Pending(place, attempt) => {
                let pending = self.pending();
                if pending.list.iter().any(|(_, a)| Arc::ptr_eq(a, &attempt)) {
                    attempt.cancel();
                    return Ok(true);
                }
                // Too late. It has been mounted since, or it failed.
                let same = |p: &Place| p.point == place.point && p.target == place.target && p.owner == place.owner;
                let mounted = self.lock().iter().find(|e| same(&e.view.place)).map(|e| e.view.clone());
                let Some(view) = mounted else { return Ok(true) };
                view
            }
            What::Mounted(view) => view,
        };
        // The mount that was found, not whatever has its letter by now.
        let it = |e: &Entry| Arc::ptr_eq(&e.view.fs, &view.fs);
        let control = self.lock().iter().find(|e| it(e)).map(|e| match &e.host {
            Host::Drive(d) => Some(d.control()),
            _ => None,
        });
        let mut _guard = None;
        if let Some(control) = control.ok_or(NOTHING_THERE)? {
            // With `force` this only gives programs a last chance.
            let released = control.release(BUSY_PATIENCE);
            if !force && !released? {
                return Ok(false);
            }
        } else {
            _guard = Some(self.detaching());
        }
        let entry = self.take(it).ok_or(NOTHING_THERE)?;
        drop(view);
        close(entry, CLOSE_LIMIT).map(|()| true)
    }

    /// Ends everything, for when the service stops. What is still being opened is cancelled.
    pub fn unmount_all(&self) -> Result<(), String> {
        let deadline = Instant::now() + STOP_LIMIT;
        {
            let mut pending = self.pending();
            pending.closed = true;
            pending.list.iter().for_each(|(_, attempt)| attempt.cancel());
        }
        let _guard = self.detaching();
        let mut all = std::mem::take(&mut *self.lock());
        // Drives last: whoever owns the image could hold up everything after it.
        all.sort_by_key(|e| e.view.place.drive);
        let failures: Vec<_> = all.into_iter().filter_map(|e| {
            if let Host::Drive(d) = &e.host {
                // Better cut off than kept waiting for: the PC may be shutting down.
                let _ = d.control().release(STOP_PATIENCE.min(deadline.saturating_duration_since(Instant::now())));
            }
            close(e, STOP_LIMIT).err()
        }).collect();
        // A mount that was cancelled, or a drive that somebody had just unmounted, may still be
        // writing its last changes.
        while (!self.pending().list.is_empty() || self.drives.busy()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if failures.is_empty() { Ok(()) } else { Err(failures.join(", ")) }
    }

    /// Drops mounts whose device has gone, freeing their drive letters. It asks the open
    /// handle, because a disk pulled and put straight back has its path again while this
    /// handle stays dead, and only mounting afresh gets a working one.
    pub fn prune_missing(&self) {
        let mut open: Vec<_> = self.lock().iter().map(|e| (e.view.place.drive, e.view.fs.clone(), e.devs.clone())).collect();
        open.sort_by_key(|e| e.0);
        for (drive, fs, devs) in open {
            let mut there = false;
            let _ = within(PROBE_LIMIT, |_| {
                there = devs.iter().all(|d| d.read_at(0, &mut [0; 512]).is_ok());
                Ok(())
            });
            if there {
                continue;
            }
            if drive {
                // It takes itself out of the list once its letter is gone.
                if let Some(Entry { host: Host::Drive(d), .. }) = self.lock().iter().find(|e| Arc::ptr_eq(&e.view.fs, &fs)) {
                    d.fail();
                }
                continue;
            }
            // The mount that was tested, not whatever holds its drive letter by now.
            let _guard = self.detaching();
            if let Some(e) = self.take(|e| Arc::ptr_eq(&e.view.fs, &fs)) {
                let _ = close(e, CLOSE_LIMIT);
            }
        }
    }

    /// Ends the drives of a Windows session that somebody has signed out of. Their letters went
    /// with it.
    pub fn signed_out(&self, session: u32) {
        let theirs = |e: &Entry| matches!(&e.host, Host::Drive(d) if d.session == session);
        {
            let pending = self.pending();
            pending.list.iter().filter(|(p, _)| p.drive && p.session == Some(session)).for_each(|(_, attempt)| attempt.cancel());
        }
        while let Some(e) = self.take(theirs) {
            let _ = close(e, CLOSE_LIMIT);
        }
    }

    /// Describes the mounted volumes that `who` may see, for the volume list.
    pub fn volumes(&self, who: &Caller) -> Vec<Volume> {
        self.views().iter().filter(|v| v.place.is_for(who)).map(describe).collect()
    }

    /// The UUIDs of the mounted volumes that administrators chose.
    pub fn trusted_uuids(&self) -> Vec<String> {
        self.views().iter().filter(|v| v.place.trusted()).map(|v| v.fs.info().uuid).collect()
    }

    fn views(&self) -> Vec<View> {
        self.lock().iter().map(|e| e.view.clone()).collect()
    }

    /// The mounts that `who` may see, as they are for them.
    pub fn status(&self, who: &Caller) -> Vec<MountStatus> {
        let (views, waiting) = {
            let pending = self.pending();
            let views = self.views();
            let there = |p: &Place| views.iter().any(|v| v.place.point == p.point);
            let waiting: Vec<_> = pending.list.iter().map(|(p, _)| p.clone()).filter(|p| p.is_for(who) && !there(p)).collect();
            (views, waiting)
        };
        views.iter().filter(|v| v.place.is_for(who)).map(|v| {
            let mut s = status_of(v);
            s.owner = v.place.owner_for(who);
            if v.place.drive && s.owner.is_none() && !v.logons.contains(&who.logon) {
                s.notes.push(OTHER_SIGN_IN.into());
            }
            s
        }).chain(waiting.iter().map(|p| MountStatus {
            drive: p.drive,
            owner: p.owner_for(who),
            ..MountStatus::pending(p.target.clone(), p.point.clone())
        })).collect()
    }

    /// Describes `target` if it is in an image that is mounted and `who` may see that. Nobody can
    /// open the image meanwhile, so this looks into it by way of the mount. Another partition of
    /// it isn't mounted, and is only read.
    pub fn describe(&self, target: &Target, who: &Caller) -> Option<Volume> {
        let view = self.views().into_iter().find(|v| v.place.is_for(who) && v.place.target.same_image(target))?;
        let (Target::Image { path, partition: mounted }, Target::Image { partition, .. }) = (&view.place.target, target) else { return None };
        if mounted == partition {
            return Some(describe(&view));
        }
        let file = view.file.as_ref()?;
        let look = |attempt: &Arc<Attempt>| {
            let file = attempt.guard(file.clone());
            let number = |p: &Option<u32>| nixmount_image::image_partition(&file, *p).map_err(|e| e.to_string());
            // Without a number it can be the one that is mounted all the same.
            Ok(if number(mounted)? == number(partition)? {
                describe(&view)
            } else {
                volumes::describe_partition(path, *partition, Ok(file.clone()))
            })
        };
        let failed = |e| volumes::describe_partition(path, *partition, Err(fscore::FsError::Unsupported(e)));
        Some(within(LOOK_LIMIT, look).unwrap_or_else(failed))
    }

    pub fn sync_all(&self) -> Result<(), String> {
        let mut failures = Vec::new();
        for view in self.views() {
            if let Err(e) = view.fs.sync() { failures.push(format!("{} {e}", view.place.point)); }
        }
        if failures.is_empty() { Ok(()) } else { Err(failures.join(", ")) }
    }

    /// The engine at `point`, to change something behind the back of whoever uses the letter.
    /// A drive remembers names and keeps files open, so there that can't be done.
    fn find_projected(&self, point: &str, who: &Caller) -> Result<Arc<dyn Filesystem>, String> {
        let found = self.find(point, who)?;
        if matches!(&found.0, What::Mounted(v) if v.place.drive) {
            return Err("snapshots and subvolumes can't be changed yet while the volume has a drive letter".into());
        }
        found.filesystem()
    }

    /// Snapshots the root subvolume to `name` at the top of the volume.
    pub fn snapshot(&self, point: &str, who: &Caller, name: &str, read_only: bool) -> Result<(), String> {
        let fs = self.find_projected(point, who)?;
        let root = fs.root();
        fs.snapshot(root, root, name.as_bytes(), read_only).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn create_subvolume(&self, point: &str, who: &Caller, name: &str) -> Result<(), String> {
        let fs = self.find_projected(point, who)?;
        fs.create_subvolume(fs.root(), name.as_bytes()).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn delete_subvolume(&self, point: &str, who: &Caller, name: &str) -> Result<(), String> {
        let fs = self.find_projected(point, who)?;
        fs.delete_subvolume(fs.root(), name.as_bytes()).map_err(|e| e.to_string())
    }

}

pub fn start_host(fs: &Arc<dyn Filesystem>, point: &str, opts: HostOptions) -> Result<Mount, String> {
    Mount::start(fs.clone(), point, opts).map_err(|e| match fs.unmount() {
        Ok(()) => e,
        Err(cleanup) => format!("{e}. Cleanup also failed: {cleanup}"),
    })
}

/// Detaches the drive letter first, so nothing can write while the volume closes.
fn close(e: Entry, limit: Duration) -> Result<(), String> {
    match e.host {
        Host::Projected(mount) => {
            let detach = mount.stop();
            e.view.fs.unmount().map_err(|e| e.to_string())?;
            detach
        }
        // The drive closes the engine itself.
        Host::Drive(drive) => drive.finish(limit),
        #[cfg(test)]
        Host::Nothing => e.view.fs.unmount().map_err(|e| e.to_string()),
    }
}

/// A volume on several disks is only ever read, and this says why.
fn spread(r: &mut MountRequest) -> Vec<String> {
    if !r.write || !matches!(r.target, Target::Group { .. }) {
        return vec![];
    }
    r.write = false;
    vec![safe::SPREAD.into()]
}

fn describe(v: &View) -> Volume {
    volumes::describe_mounted(&v.place.target, &v.info(), v.encrypted)
}

/// As much of a mount's notes as an answer has room for.
fn clip(notes: Vec<String>) -> Vec<String> {
    let more = notes.len().saturating_sub(NOTES.0);
    let short = |n: String| if n.len() <= NOTES.1 { n } else { n.chars().take(NOTES.1).chain(['…']).collect() };
    let rest = (more > 0).then(|| format!("and {more} more"));
    notes.into_iter().take(NOTES.0).map(short).chain(rest).collect()
}

fn status_of(e: &View) -> MountStatus {
    let info = e.info();
    let mut room = NAMES;
    MountStatus {
        target: e.place.target.clone(),
        mount_point: e.place.point.clone(),
        read_only: info.read_only,
        ro_reasons: clip(info.ro_reasons),
        notes: clip(info.notes),
        total_bytes: info.total_bytes,
        free_bytes: info.free_bytes,
        reads: e.stats.reads.load(Ordering::Relaxed),
        writes: e.stats.writes.load(Ordering::Relaxed),
        read_bytes: e.stats.read_bytes.load(Ordering::Relaxed),
        written_bytes: e.stats.written_bytes.load(Ordering::Relaxed),
        subvolumes: e
            .fs
            .subvolumes(e.fs.root())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| String::from_utf8(s.name).ok().map(|name| (name, s.read_only)))
            // With what JSON adds at worst.
            .take_while(|(name, _)| room.checked_sub(name.len() * 6 + 16).is_some_and(|left| { room = left; true }))
            .collect(),
        drive: e.place.drive,
        pending: false,
        owner: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn somebody(user: &str, admin: bool) -> Caller {
        let mut who = crate::caller::tests::me();
        (who.user, who.admin) = (user.into(), admin);
        who
    }

    fn request(target: Target, write: bool) -> MountRequest {
        MountRequest {
            target,
            expected_uuid: None,
            mount_point: String::new(),
            write,
            hide_dotfiles: true,
            codepage: 0,
            uid: None,
            gid: None,
        }
    }

    /// Refused before anything is opened, so the disk named here is never touched.
    #[test]
    fn disks_are_for_administrators_and_older_windows_is_pointed_to_0_2_4() {
        let image = || Target::Image { path: r"C:\no such folder\a.img".into(), partition: None };
        for supported in [true, false] {
            let mut mounts = Mounts::default();
            mounts.drives.supported = supported;
            let mounts = Arc::new(mounts);
            let ask = |r, admin| mounts.mount(r, None, &somebody("S-1-5-21-1", admin)).unwrap_err();
            for write in [false, true] {
                assert_eq!(ask(request(Target::Partition { disk: 9999, part: 1 }, write), false), NEEDS_ADMIN);
                assert_eq!(ask(request(Target::Group { members: vec![(9999, 1), (9999, 2)] }, write), false), NEEDS_ADMIN);
            }
            if !supported {
                assert_eq!(ask(request(image(), true), false), drive::TOO_OLD);
                assert_eq!(ask(request(image(), true), true), drive::TOO_OLD);
                assert_eq!(ask(request(image(), false), false), drive::TOO_OLD);
                assert_eq!(ask(request(Target::Partition { disk: 9999, part: 1 }, true), true), drive::TOO_OLD);
            }
        }
        assert!(drive::TOO_OLD.contains("24H2") && drive::TOO_OLD.contains("0.2.4"));
    }

    /// Only a volume on several disks loses the right to write because of that.
    #[test]
    fn a_volume_on_several_disks_is_only_read() {
        let mut one = request(Target::Partition { disk: 9999, part: 1 }, true);
        assert!(spread(&mut one).is_empty() && one.write);
        let mut two = request(Target::Group { members: vec![(9999, 1), (9999, 2)] }, true);
        assert_eq!(spread(&mut two), [safe::SPREAD]);
        assert!(!two.write && spread(&mut two).is_empty());
    }

    /// Letters go with the sign-in they belong to, and so does what is still being opened for it.
    #[test]
    fn signing_out_ends_what_was_being_opened_there() {
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", false);
        let r = request(Target::Image { path: r"C:\a.img".into(), partition: None }, false);
        let start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        mounts.signed_out(who.session + 1);
        assert!(!start.attempt.cancelled());
        mounts.signed_out(who.session);
        assert!(start.attempt.cancelled());
    }

    /// An image that never finishes opening, because whoever owns it holds on to it.
    #[test]
    fn a_mount_that_hangs_is_seen_and_ended_and_blocks_nobody() {
        let dir = std::env::temp_dir().join(format!("nixmount-pending-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::PathBuf::from(dir.canonicalize().unwrap().to_str().unwrap().trim_start_matches(r"\\?\"));
        let path = dir.join("held.img");
        std::fs::write(&path, [0; 4096]).unwrap();
        let held = crate::attempt::tests::Held::new(&path);
        let (user, other, admin) = (somebody("S-1-5-21-1", false), somebody("S-1-5-21-2", false), somebody("S-1-5-21-3", true));
        let r = request(Target::Image { path: path.clone(), partition: None }, false);
        let mounts = Mounts::default();
        let hang = |by: &Caller| {
            let start = mounts.begin(&r, By::Caller(by), true)?;
            start.open(By::Caller(by), false, None).map(drop)
        };
        let wait = |n| while mounts.pending().list.len() != n { std::thread::sleep(Duration::from_millis(5)) };
        std::thread::scope(|s| {
            let first = s.spawn(|| hang(&user));
            wait(1);
            // Its owner and administrators see it, and administrators also whose it is.
            let seen = mounts.status(&user);
            assert!(seen.len() == 1 && seen[0].pending && seen[0].drive && seen[0].owner.is_none());
            let point = seen[0].mount_point.clone();
            assert!(mounts.status(&other).is_empty() && mounts.find(&point, &other).is_err());
            assert_eq!(mounts.status(&admin)[0].owner, Some(user.name()));
            // It keeps its letter, and others can have another.
            assert!(mounts.begin(&MountRequest { mount_point: point.clone(), ..r.clone() }, By::Caller(&other), true).is_err_and(|e| e.contains("in use")));
            let second = mounts.begin(&r, By::Caller(&other), true).ok().unwrap();
            assert_ne!(second.place.point, point);
            drop(second);
            // The same person can't start another.
            let mut b = r.clone();
            b.target = Target::Image { path: dir.join("b.img"), partition: None };
            assert!(mounts.begin(&b, By::Caller(&user), true).is_err_and(|e| e.contains("still being opened")));
            assert!(mounts.begin(&r, By::Caller(&user), true).is_err_and(|e| e.contains("already being mounted")));
            assert!(!first.is_finished());
            assert_eq!(mounts.unmount(mounts.find(&point, &admin).unwrap(), false), Ok(true));
            assert_eq!(first.join().unwrap(), Err(CANCELLED.into()));
            assert!(mounts.status(&admin).is_empty() && mounts.find(&point, &admin).is_err());

            // The service stops without waiting for it, and nothing begins any more.
            let last = s.spawn(|| hang(&user));
            wait(1);
            let start = Instant::now();
            mounts.unmount_all().unwrap();
            assert!(start.elapsed() < Duration::from_secs(5) && mounts.pending().list.is_empty());
            assert_eq!(last.join().unwrap(), Err(CANCELLED.into()));
            assert_eq!(hang(&user), Err(STOPPING.into()));
        });
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Cancels an attempt at one of the image's reads and writes.
    struct Trip {
        dev: fscore::MemDev,
        left: AtomicU64,
        attempt: Arc<Attempt>,
    }

    impl Trip {
        fn step(&self) {
            if self.left.fetch_sub(1, Ordering::Relaxed) == 0 {
                self.attempt.cancel();
            }
        }
    }

    impl BlockDev for Trip {
        fn read_at(&self, off: u64, buf: &mut [u8]) -> fscore::Result<()> {
            self.step();
            self.dev.read_at(off, buf)
        }
        fn write_at(&self, off: u64, data: &[u8]) -> fscore::Result<()> {
            self.step();
            self.dev.write_at(off, data)
        }
        fn flush(&self) -> fscore::Result<()> {
            self.step();
            self.dev.flush()
        }
        fn len(&self) -> u64 {
            self.dev.len()
        }
    }

    /// Wherever a mount is cancelled, down to the moment its volume is open, it ends as one that
    /// was, and leaves an image that opens.
    #[test]
    fn a_mount_can_be_cancelled_at_any_moment() {
        use std::io::Read;
        let mut image = vec![];
        let packed = include_bytes!("../../tests/fixtures/ext4-default.img.gz");
        flate2::read::GzDecoder::new(&packed[..]).read_to_end(&mut image).unwrap();
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", false);
        let r = request(Target::Image { path: r"C:\a.img".into(), partition: None }, true);
        let opts = MountOpts { write: true, cache_bytes: 0 };
        let mut after = 0;
        loop {
            let start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
            let trip = Arc::new(Trip { dev: fscore::MemDev::new(image.clone()), left: after.into(), attempt: start.attempt.clone() });
            let opened = start.read(vec![start.attempt.guard(trip.clone())], opts, None);
            if !start.attempt.cancelled() {
                opened.ok().unwrap().0.unmount().unwrap();
                break;
            }
            assert_eq!(opened.err(), Some(CANCELLED.into()), "at {after}");
            let again: Arc<dyn BlockDev> = Arc::new(fscore::MemDev::new(trip.dev.snapshot()));
            volumes::open_devices(vec![again], opts, None, None).ok().unwrap().0.unmount().unwrap();
            after += 1;
        }
        assert!(after > 3, "{after}");
    }

    /// A volume of a test's own, opened for `start`.
    fn read(start: &Starting) -> (Arc<dyn Filesystem>, Devices) {
        use std::io::Read;
        let mut image = vec![];
        let packed = include_bytes!("../../tests/fixtures/ext4-default.img.gz");
        flate2::read::GzDecoder::new(&packed[..]).read_to_end(&mut image).unwrap();
        start.read(vec![Arc::new(fscore::MemDev::new(image))], MountOpts { write: true, cache_bytes: 0 }, None).ok().unwrap()
    }

    /// The reasons for not writing to a disk are told along with those of the engine.
    #[test]
    fn a_refused_mount_says_why() {
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", true);
        let start = mounts.begin(&request(Target::Partition { disk: 9999, part: 1 }, true), By::Caller(&who), true).ok().unwrap();
        let (fs, devs) = read(&start);
        let view = View { refused: vec![safe::HIBERNATED.into()], ..start.view(fs, Default::default()) };
        start.finish(Entry { view, devs, host: Host::Nothing }).unwrap();
        assert_eq!(mounts.status(&who)[0].ro_reasons, [safe::HIBERNATED]);
        assert_eq!(mounts.volumes(&who)[0].ro_reasons, [safe::HIBERNATED]);
    }

    /// A drive that ends by itself says what became of its disk.
    #[test]
    fn a_lost_disk_says_what_happened_to_it() {
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", true);
        let r = request(Target::Partition { disk: 9999, part: 1 }, true);
        let start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        assert_eq!(start.why()(), drive::FAILED);
        let mut image = vec![];
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&include_bytes!("../../tests/fixtures/ext4-default.img.gz")[..]), &mut image).unwrap();
        let disk = Arc::new(fscore::MemDev::new(image));
        let (devs, watched) = volumes::watch(vec![disk.clone()]).unwrap();
        let _ = start.watched.set(watched);
        assert_eq!(start.why()(), drive::DISK_FAILED);
        disk.write_at(1024 + 0x34, &[9; 2]).unwrap();
        assert!(devs[0].write_at(1024, &[0; 1024]).is_err());
        assert_eq!(start.why()(), watch::CHANGED);
    }

    /// Somebody chose to cancel it, and by the time that is done it is mounted.
    #[test]
    fn cancelling_a_mount_too_late_unmounts_it() {
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", false);
        let r = request(Target::Image { path: r"C:\a.img".into(), partition: None }, true);
        let start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        let found = mounts.find(&start.place.point, &who).unwrap();
        assert!(matches!(found.0, What::Pending(..)));
        let (fs, devs) = read(&start);
        let view = start.view(fs, Default::default());
        start.finish(Entry { view, devs, host: Host::Nothing }).unwrap();
        assert!(!mounts.status(&who)[0].pending);
        assert_eq!(mounts.unmount(found, false), Ok(true));
        assert!(mounts.status(&who).is_empty());

        // One that failed meanwhile isn't there either.
        let start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        let found = mounts.find(&start.place.point, &who).unwrap();
        drop(start);
        assert_eq!(mounts.unmount(found, false), Ok(true));
    }

    /// Whoever cancels an automatic mount doesn't want it back, and the UUID says which it is.
    #[test]
    fn an_automatic_mount_has_its_uuid_from_the_start() {
        let mounts = Mounts::default();
        let who = somebody("S-1-5-21-1", true);
        let image = Target::Image { path: r"C:\a.img".into(), partition: None };
        let disk = Target::Partition { disk: 9999, part: 1 };
        // A partition is an administrator's choice also when it is their drive.
        for (target, by, drive, known) in [
            (&image, By::Rule(None), false, true),
            (&image, By::Caller(&who), true, false),
            (&disk, By::Rule(None), false, true),
            (&disk, By::Caller(&who), true, true),
        ] {
            let r = MountRequest { expected_uuid: Some("1234".into()), ..request(target.clone(), false) };
            let start = mounts.begin(&r, by, drive).ok().unwrap();
            assert_eq!(mounts.find(&start.place.point, &who).unwrap().trusted_uuid(), known.then(|| "1234".into()));
        }
    }

    /// The key opens the volume and then stays with it. The passphrase never gets here.
    #[test]
    fn an_encrypted_image_is_opened_with_its_key() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("nixmount-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = std::path::PathBuf::from(dir.canonicalize().unwrap().to_str().unwrap().trim_start_matches(r"\\?\")).join("luks.img");
        let mut image = vec![];
        flate2::read::GzDecoder::new(&include_bytes!("../../tests/fixtures/luks2-btrfs.img.gz")[..]).read_to_end(&mut image).unwrap();
        std::fs::write(&path, image).unwrap();
        let target = Target::Image { path, partition: None };
        let key = volumes::unlock(&target, b"nixmount").unwrap();
        let who = crate::caller::tests::me();
        let mounts = Mounts::default();
        let r = request(target.clone(), true);
        let begin = || mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        let wrong = luks::Key::from_bytes(vec![1; 64]);
        assert_eq!(begin().open(By::Caller(&who), true, None).err().unwrap(), volumes::LOCKED);
        assert!(begin().open(By::Caller(&who), true, Some(&wrong)).err().unwrap().contains("doesn't belong"));
        let start = begin();
        let (devs, refused) = start.open(By::Caller(&who), true, Some(&key)).unwrap();
        drop(key);
        let (fs, devs) = start.read(devs, MountOpts { write: true, cache_bytes: 0 }, None).ok().unwrap();
        assert!(refused.is_empty() && fs.lookup(fs.root(), b"hello.txt").is_ok());
        let view = View { encrypted: true, ..start.view(fs, Default::default()) };
        start.finish(Entry { view, devs, host: Host::Nothing }).unwrap();
        let seen = mounts.describe(&target, &who).unwrap();
        assert!(seen.encrypted && !seen.locked && seen.kind == "btrfs" && seen.ro_reasons.is_empty());
        mounts.unmount_all().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Nobody else can open an image that is mounted, so what is in it has to come from the service.
    #[test]
    fn a_mounted_image_is_described_for_whoever_may_see_it() {
        use crate::ipc::{Request, Response};
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("nixmount-auto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::PathBuf::from(dir.canonicalize().unwrap().to_str().unwrap().trim_start_matches(r"\\?\"));
        // One partition after another. The last one is encrypted.
        let mut image = vec![0u8; 1 << 20];
        let packed: [&[u8]; 3] = [
            include_bytes!("../../tests/fixtures/ext4-default.img.gz"),
            include_bytes!("../../tests/fixtures/ext2-2k.img.gz"),
            include_bytes!("../../tests/fixtures/luks2-btrfs.img.gz"),
        ];
        for (i, packed) in packed.into_iter().enumerate() {
            let start = image.len();
            flate2::read::GzDecoder::new(packed).read_to_end(&mut image).unwrap();
            let entry = 446 + i * 16;
            image[entry + 4] = 0x83;
            image[entry + 8..entry + 12].copy_from_slice(&(start as u32 / 512).to_le_bytes());
            let len = (image.len() - start) as u32 / 512;
            image[entry + 12..entry + 16].copy_from_slice(&len.to_le_bytes());
        }
        image[510..512].copy_from_slice(&[0x55, 0xaa]);
        let path = dir.join("Mounted.img");
        std::fs::write(&path, image).unwrap();
        let (mut who, mut other) = (crate::caller::tests::me(), crate::caller::tests::me());
        who.admin = true;
        (other.user, other.admin) = ("S-1-5-21-2".into(), false);
        let mounts = Mounts::default();
        let ask = |r: &Request| match r {
            Request::Describe { target } => Ok(Response::Volumes(mounts.describe(target, &who).into_iter().collect())),
            r => panic!("{r:?}"),
        };
        let rule = |on, name: &str| match crate::cli::automount_request(on, dir.join(name).to_str().unwrap(), "", false, &ask) {
            Ok(Request::SetAutomount { uuid, mount }) => Ok((uuid, mount)),
            Ok(r) => panic!("{r:?}"),
            Err(e) => Err(e),
        };
        let part = |partition| Target::Image { path: path.clone(), partition };
        let uuids = ["Mounted.img#1", "Mounted.img#2"].map(|name| rule(true, name).unwrap().0);
        assert!(uuids[0] != uuids[1] && uuids.iter().all(|u| !u.is_empty()));
        assert!(mounts.describe(&part(None), &who).is_none());

        let r = request(part(None), false);
        let start = mounts.begin(&r, By::Caller(&who), false).ok().unwrap();
        let (devs, _) = start.open(By::Caller(&who), false, None).unwrap();
        let (fs, devs) = start.read(devs, MountOpts { write: false, cache_bytes: 0 }, None).ok().unwrap();
        let view = start.view(fs, Default::default());
        start.finish(Entry { view, devs, host: Host::Nothing }).unwrap();
        assert!(volumes::open(&part(None), MountOpts::default(), None).is_err_and(|e| e.to_string().contains("in use")));

        // Spelled another way it is still the same file. So is the partition that was chosen for
        // it, and the rule names what is mounted.
        for (name, uuid, target) in [
            ("Mounted.img", &uuids[0], None),
            ("MOUNTED.IMG", &uuids[0], None),
            ("mounted.img#1", &uuids[0], None),
            ("Mounted.img#2", &uuids[1], Some(2)),
        ] {
            let (known, mount) = rule(true, name).unwrap();
            let mount = mount.unwrap();
            assert!(known == *uuid && mount.expected_uuid.as_ref() == Some(uuid) && mount.target == part(target), "{name}: {mount:?}");
            crate::service::may_automount(&mount, &who, &mounts).unwrap();
            assert!(matches!(rule(false, name), Ok((known, None)) if known == *uuid));
        }
        assert_eq!(rule(true, "Mounted.img#3").unwrap_err(), crate::service::NO_AUTO_ENCRYPTED);
        let locked = MountRequest { target: part(Some(3)), ..r.clone() };
        assert_eq!(crate::service::may_automount(&locked, &who, &mounts).unwrap_err(), crate::service::NO_AUTO_ENCRYPTED);
        assert!(rule(true, "Mounted.img#4").unwrap_err().contains("no ext or btrfs"));
        // Another image isn't taken for it.
        assert!(rule(true, "other.img").is_err());

        // Somebody else gets the answer that an image without a mount gets.
        for p in [None, Some(1), Some(2), Some(4)] {
            assert!(mounts.describe(&part(p), &other).is_none());
        }
        mounts.unmount_all().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An answer that is too long would tell an administrator nothing at all.
    #[test]
    fn a_mount_can_only_say_so_much() {
        assert_eq!(clip(vec!["one".into()]), ["one"]);
        let many = clip(vec!["é".repeat(100_000); 100]);
        assert!(many.len() == NOTES.0 + 1 && many.last().unwrap() == "and 84 more");
        assert!(many.iter().all(|n| n.chars().count() <= NOTES.1 + 1));
    }

    #[test]
    fn letters_somebody_counts_on_are_not_given_away() {
        use Letter::*;
        let state = |l| match l { 'Z' => Taken, 'Y' | 'E' => Remembered, _ => Free };
        let ask = |point: &str, admin| MountRequest { mount_point: point.into(), ..request(Target::Partition { disk: 0, part: 1 }, false) }.pick_letter(state, admin);
        assert_eq!(ask("", false), Ok("X:".into()));
        assert_eq!(ask("", true), Ok("X:".into()));
        assert!(ask("z:", true).unwrap_err().contains("already in use"));
        assert!(ask("e:", false).unwrap_err().contains("isn't connected"));
        assert_eq!(ask("e:", true), Ok("E:".into()));
        assert_eq!(ask("d:", false), Ok("D:".into()));
        for bad in ["C:", "DD", "D", "1:", "D:\\"] {
            assert!(ask(bad, true).unwrap_err().contains("choose a drive letter"), "{bad}");
        }
        // Whatever this PC remembers, it doesn't include letters that make no sense.
        assert!(remembered_letters().iter().all(char::is_ascii_uppercase));
    }

    /// A network drive is somebody's own, and the service can't see it as itself.
    #[test]
    fn a_letter_the_caller_already_has_is_not_chosen() {
        let who = somebody("S-1-5-21-1", false);
        let r = request(Target::Partition { disk: 0, part: 1 }, false);
        let taken = crate::caller::tests::Letter::new(|| r.resolve_point(Some(&who), &[]).unwrap().chars().next().unwrap());
        let first = format!("{}:", taken.letter);
        let next = r.resolve_point(Some(&who), &[]);
        // It can also happen while the image is being opened, and then the image is closed again.
        let mounts = Mounts::default();
        let mut start = mounts.begin(&r, By::Caller(&who), true).ok().unwrap();
        let (fs, _devs) = read(&start);
        start.recheck(&r, By::Caller(&who), &fs).unwrap();
        start.place.point = first.clone();
        let late = start.recheck(&r, By::Caller(&who), &fs);
        let same = MountRequest { mount_point: first.clone(), ..r.clone() }.resolve_point(Some(&who), &[]);
        drop(taken);
        assert_ne!(next.unwrap(), first);
        assert!(late.unwrap_err().contains("already in use") && fs.info().read_only);
        assert!(same.unwrap_err().contains("already in use"));
        assert_ne!(r.resolve_point(Some(&who), std::slice::from_ref(&first)).unwrap(), first);
    }

    #[test]
    fn a_lost_drive_is_only_its_owners_business() {
        let mounts = Mounts::default();
        let notice = |id| Notice {
            id,
            target: Target::Image { path: r"C:\a.img".into(), partition: None },
            mount_point: "X:".into(),
            reason: "gone".into(),
        };
        mounts.notices.lock().unwrap().list =
            vec![(Some("S-1-5-21-1".into()), notice(5)), (Some("S-1-5-21-2".into()), notice(6)), (Some("S-1-5-21-1".into()), notice(7))];
        let ids = |who: &str, seen| mounts.notices(&somebody(who, false), seen).iter().map(|n| n.id).collect::<Vec<_>>();
        assert_eq!(ids("S-1-5-21-1", 0), [5, 7]);
        assert_eq!(ids("S-1-5-21-1", 5), [7]);
        // Saying what one has seen drops only one's own.
        assert_eq!(ids("S-1-5-21-1", 9), [0; 0]);
        assert_eq!(ids("S-1-5-21-2", 0), [6]);
    }
}
