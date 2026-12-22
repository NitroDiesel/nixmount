//! Running mounts: the registry the service owns, plus the periodic commit.
use crate::caller::Caller;
use crate::drive::{self, Claim, Drive};
use crate::host::Mount;
use crate::volumes::{self, Devices, Target, Volume};
use fscore::{Filesystem, MountOpts};
use nixmount_drive::host::Grant;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
#[derive(Default)]
pub struct Stats {
    pub reads: AtomicU64,
    pub writes: AtomicU64,
    pub read_bytes: AtomicU64,
    pub written_bytes: AtomicU64,
}

/// How long unmounting waits for programs that are just closing their files.
const BUSY_PATIENCE: Duration = Duration::from_secs(3);
/// How long it waits for a drive's last changes. The disk can be a slow one.
const CLOSE_LIMIT: Duration = Duration::from_secs(60);
/// The same two when the service stops, which Windows gives a minute for.
const STOP_PATIENCE: Duration = Duration::from_secs(5);
const STOP_LIMIT: Duration = Duration::from_secs(40);
/// How many notices about lost drives are kept for people who aren't looking.
const NOTICES: usize = 32;

const NOTHING_THERE: &str = "nothing is mounted there";
const NEEDS_ADMIN: &str = "administrator rights are needed for that";
const NO_ENCRYPTED: &str = "Use Browse or export for encrypted volumes. NixMount doesn't give them a drive letter.";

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
            if self.write { return Err("Only an image file can be mounted for writing, and only while the NixMount driver runs. Everything else is a read-only view.".into()); }
            if self.codepage != 0 || self.uid.is_some() || self.gid.is_some() {
                return Err("Native mounts do not support legacy codepages or owner overrides".into());
            }
        }
        Ok(())
    }

    /// Resolve the drive before opening a writable filesystem. In particular,
    /// an occupied letter must not trigger recovery on a different disk.
    pub fn resolve_point(&self) -> Result<String, String> {
        let mut free = free_letters();
        let letter = match self.mount_point.as_bytes() {
            [] => free.next().ok_or("no free drive letters")?,
            [c @ (b'D'..=b'Z' | b'd'..=b'z'), b':'] => {
                let requested = c.to_ascii_uppercase() as char;
                if !free.any(|letter| letter == requested) {
                    return Err(format!("{requested}: is already in use"));
                }
                requested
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
    /// A real drive that the NixMount driver serves, and not a projection.
    #[serde(default)]
    pub driver: bool,
}

/// What the NixMount driver can do now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriverState {
    #[default]
    Missing,
    Ready,
    /// It serves its one drive, which can be somebody else's.
    InUse,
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
    Driver(Drive),
}

// Capture these under the registry lock, then do all engine I/O outside it.
#[derive(Clone)]
struct View {
    point: String,
    target: Target,
    fs: Arc<dyn Filesystem>,
    stats: Arc<Stats>,
    encrypted: bool,
    driver: bool,
    /// The account that asked for it. None for one the service mounted by itself.
    owner: Option<String>,
    /// The logon that may write besides administrators.
    writer: Option<u64>,
}

impl View {
    /// Whether `who` may see and end this mount.
    fn is_for(&self, who: &Caller) -> bool {
        who.admin || self.owner.as_ref() == Some(&who.user)
    }

    fn at(&self, point: &str) -> bool {
        self.point.eq_ignore_ascii_case(point)
    }
}

#[derive(Default)]
pub struct Mounts {
    list: Mutex<Vec<Entry>>,
    /// Serialize attach, detach and shutdown. Once true, no mount may start. Nothing that
    /// depends on a file a user chose may happen under it: they can make that take forever.
    stopping: Mutex<bool>,
    /// The driver's one drive is taken.
    claimed: Arc<AtomicBool>,
    notices: Mutex<Notices>,
}

#[derive(Default)]
struct Notices {
    last: u64,
    list: Vec<(Option<String>, Notice)>,
}

/// Drive letters nothing is using, from Z down to D.
pub fn free_letters() -> impl Iterator<Item = char> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: no arguments.
    let used = unsafe { GetLogicalDrives() };
    (3..26u8).rev().filter(move |i| used & (1 << i) == 0).map(|i| (b'A' + i) as char)
}

impl Mounts {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Entry>> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stopping(&self) -> std::sync::MutexGuard<'_, bool> {
        self.stopping.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mounts `r` for `who`, or for the service itself. An encrypted volume needs `key`, which
    /// lives in the mount until unmount.
    ///
    /// Anybody signed in can have the driver serve an image of theirs. Projections are for
    /// administrators, as are disks: the letter stays when the driver isn't there.
    pub fn mount(self: &Arc<Self>, r: MountRequest, key: Option<luks::Key>, who: Option<&Caller>) -> Result<MountStatus, String> {
        if let (Target::Image { path, partition }, Some(who)) = (&r.target, who) {
            if drive::running() {
                return self.mount_drive(&r, path, *partition, key.is_some(), who);
            }
            if r.write {
                return Err(drive::MISSING.into());
            }
        }
        if who.is_some_and(|w| !w.admin) {
            return Err(match r.target {
                Target::Image { .. } => format!("{}. A read-only view needs administrator rights", drive::MISSING),
                _ => NEEDS_ADMIN.into(),
            });
        }
        self.project(r, key, who)
    }

    fn mount_drive(
        self: &Arc<Self>,
        r: &MountRequest,
        path: &std::path::Path,
        partition: Option<u32>,
        encrypted: bool,
        who: &Caller,
    ) -> Result<MountStatus, String> {
        if encrypted { return Err(NO_ENCRYPTED.into()); }
        if r.codepage != 0 || r.uid.is_some() || r.gid.is_some() {
            return Err("Native mounts do not support legacy codepages or owner overrides".into());
        }
        if *self.stopping() { return Err("service is stopping".into()); }
        if self.lock().iter().any(|e| e.view.is_for(who) && e.view.target == r.target) {
            return Err("this volume is already mounted".into());
        }
        // Everything that can fail without touching the image comes first.
        let point = r.resolve_point()?;
        let letter = point.chars().next().ok_or("no drive letter")?;
        let claim = Claim::take(&self.claimed).ok_or("the driver serves one drive at a time. Unmount the other image first")?;
        drive::ready()?;
        let file = who.open_image(path, r.write)?;
        let devs = volumes::image_devices(file, partition, r.write).map_err(|e| e.to_string())?;
        if devs.first().is_some_and(|d| fscore::part::probe(d.as_ref()) == fscore::part::FsKind::Luks) {
            return Err(NO_ENCRYPTED.into());
        }
        let opts = MountOpts { write: r.write, cache_bytes: 0 };
        let (fs, devs) = volumes::open_devices(devs, opts, None, r.expected_uuid.as_deref()).map_err(|e| e.to_string())?;
        let grant = if fs.info().read_only { Grant::ReadOnly } else { who.grant() };
        let stats = Arc::<Stats>::default();
        let mounts = Arc::downgrade(self);
        let on_loss = move || {
            if let Some(m) = mounts.upgrade() { m.drop_lost(); }
        };
        let drive = Drive::start(claim, fs.clone(), letter, grant, stats.clone(), on_loss)?;
        let view = View {
            point,
            target: r.target.clone(),
            fs,
            stats,
            encrypted: false,
            driver: true,
            owner: Some(who.user.clone()),
            writer: match grant { Grant::Logon(id) => Some(id), _ => None },
        };
        let status = status_of(&view);
        let entry = Entry { view: view.clone(), devs, host: Host::Driver(drive) };
        let stopping = self.stopping();
        if *stopping {
            drop(stopping);
            let _ = close(entry, STOP_LIMIT);
            return Err("service is stopping".into());
        }
        self.lock().push(entry);
        drop(stopping);
        // Lost before it was in the list, where nobody could find it.
        self.drop_lost();
        if !self.lock().iter().any(|e| Arc::ptr_eq(&e.view.fs, &view.fs)) {
            return Err("the image went away while it was being mounted".into());
        }
        Ok(status)
    }

    /// Mounts `r` as a read-only view through Windows' Projected File System.
    fn project(&self, r: MountRequest, key: Option<luks::Key>, who: Option<&Caller>) -> Result<MountStatus, String> {
        r.check_host(key.is_some())?;
        let opts = MountOpts { write: r.write, cache_bytes: 0 };
        // Opened here and not under the lock, where a file that never opens would block everyone.
        let image = match (&r.target, who) {
            (Target::Image { path, partition }, Some(who)) => {
                let file = who.open_image(path, r.write)?;
                Some(volumes::image_devices(file, *partition, r.write).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        let stopping = self.stopping();
        if *stopping { return Err("service is stopping".into()); }
        if self.lock().iter().any(|e| e.view.target == r.target) {
            return Err("this volume is already mounted".into());
        }
        let point = r.resolve_point()?;
        let (fs, devs) = match image {
            Some(devs) => volumes::open_devices(devs, opts, key.as_ref(), r.expected_uuid.as_deref()),
            None => volumes::open_with_devices(&r.target, opts, key.as_ref(), r.expected_uuid.as_deref()),
        }.map_err(|e| e.to_string())?;
        let mount = start_host(&fs, &point, r.host_options())?;
        let view = View {
            point,
            target: r.target,
            fs,
            stats: mount.stats.clone(),
            encrypted: key.is_some(),
            driver: false,
            owner: who.map(|w| w.user.clone()),
            writer: None,
        };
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
        self.lock().push(Entry { view, devs, host: Host::Projected(mount) });
        Ok(status)
    }

    /// Takes the first mount `which` picks out of the registry.
    fn take(&self, which: impl Fn(&Entry) -> bool) -> Option<Entry> {
        let mut l = self.lock();
        let i = l.iter().position(which)?;
        Some(l.remove(i))
    }

    /// Takes out drives that ended by themselves and remembers what to tell their owners.
    fn drop_lost(&self) {
        let lost: Vec<_> = {
            let mut l = self.lock();
            let gone = |e: &mut Entry| matches!(&e.host, Host::Driver(d) if d.lost().is_some());
            l.extract_if(.., gone).collect()
        };
        for e in lost {
            let Host::Driver(d) = &e.host else { continue };
            let mut n = self.notices.lock().unwrap_or_else(|e| e.into_inner());
            // Beyond what an earlier run of the service gave out, which a client may have seen.
            n.last = (n.last + 1).max(fscore::Time::now().sec.max(0) as u64);
            let notice = Notice {
                id: n.last,
                target: e.view.target.clone(),
                mount_point: e.view.point.clone(),
                reason: d.lost().unwrap_or_default(),
            };
            if n.list.len() == NOTICES { n.list.remove(0); }
            n.list.push((e.view.owner.clone(), notice));
        }
    }

    /// What `who` should hear about drives of theirs. Up to `seen` they already have.
    pub fn notices(&self, who: &Caller, seen: u64) -> Vec<Notice> {
        let mut n = self.notices.lock().unwrap_or_else(|e| e.into_inner());
        let theirs = |owner: &Option<String>| owner.as_ref() == Some(&who.user);
        n.list.retain(|(owner, notice)| !(theirs(owner) && notice.id <= seen));
        n.list.iter().filter(|(owner, _)| theirs(owner)).map(|(_, notice)| notice.clone()).collect()
    }

    pub fn driver(&self) -> DriverState {
        match (drive::running(), self.claimed.load(Ordering::Acquire)) {
            (false, _) => DriverState::Missing,
            (true, true) => DriverState::InUse,
            (true, false) => DriverState::Ready,
        }
    }

    /// Unmounts what is at `point`. A drive with open files stays as it is.
    pub fn unmount(&self, point: &str) -> Result<(), String> {
        let found = self.lock().iter().find(|e| e.view.at(point)).map(|e| {
            let control = match &e.host { Host::Driver(d) => Some(d.control()), Host::Projected(_) => None };
            (e.view.fs.clone(), control)
        });
        let (fs, control) = found.ok_or(NOTHING_THERE)?;
        let Some(control) = control else {
            drop(fs);
            let _guard = self.stopping();
            return close(self.take(|e| e.view.at(point) && !e.view.driver).ok_or(NOTHING_THERE)?, CLOSE_LIMIT);
        };
        if !drive::release(&control, BUSY_PATIENCE)? {
            return Err(format!("files on {point} are still open. Close the programs and folders that use it, then try again"));
        }
        // The drive that was tested, not whatever holds its letter by now.
        let entry = self.take(|e| Arc::ptr_eq(&e.view.fs, &fs)).ok_or(NOTHING_THERE)?;
        drop(fs);
        close(entry, CLOSE_LIMIT)
    }

    pub fn unmount_all(&self) -> Result<(), String> {
        let mut stopping = self.stopping();
        *stopping = true;
        let mut all = std::mem::take(&mut *self.lock());
        // Drives last: whoever owns the image could hold up everything after it.
        all.sort_by_key(|e| e.view.driver);
        let failures: Vec<_> = all.into_iter().filter_map(|e| {
            if let Host::Driver(d) = &e.host {
                // Better cut off than kept waiting for: the PC may be shutting down.
                let _ = drive::release(&d.control(), STOP_PATIENCE);
            }
            close(e, STOP_LIMIT).err()
        }).collect();
        if failures.is_empty() { Ok(()) } else { Err(failures.join(", ")) }
    }

    /// Drops mounts whose device has gone, freeing their drive letters. It asks the open
    /// handle, because a disk pulled and put straight back has its path again while this
    /// handle stays dead, and only mounting afresh gets a working one.
    pub fn prune_missing(&self) {
        let mut open: Vec<_> = self.lock().iter().map(|e| (e.view.driver, e.view.fs.clone(), e.devs.clone())).collect();
        open.sort_by_key(|e| e.0);
        for (driver, fs, devs) in open {
            if devs.iter().all(|d| d.read_at(0, &mut [0; 512]).is_ok()) {
                continue;
            }
            if driver {
                // It takes itself out of the list once its letter is gone.
                if let Some(Entry { host: Host::Driver(d), .. }) = self.lock().iter().find(|e| Arc::ptr_eq(&e.view.fs, &fs)) {
                    d.fail();
                }
                continue;
            }
            // The mount that was tested, not whatever holds its drive letter by now.
            let _guard = self.stopping();
            if let Some(e) = self.take(|e| Arc::ptr_eq(&e.view.fs, &fs)) {
                let _ = close(e, CLOSE_LIMIT);
            }
        }
    }

    /// Describes the mounted volumes that `who` may see, for the volume list.
    pub fn volumes(&self, who: &Caller) -> Vec<Volume> {
        self.views().iter().filter(|v| v.is_for(who)).map(describe).collect()
    }

    /// The UUIDs of mounts that administrators set up. A drive doesn't count: its image is
    /// somebody's own file, which can claim any UUID.
    pub fn projected_uuids(&self) -> Vec<String> {
        self.views().iter().filter(|v| !v.driver).map(|v| v.fs.info().uuid).collect()
    }

    fn views(&self) -> Vec<View> {
        self.lock().iter().map(|e| e.view.clone()).collect()
    }

    /// The mounts that `who` may see, as they are for them.
    pub fn status(&self, who: &Caller) -> Vec<MountStatus> {
        self.views().iter().filter(|v| v.is_for(who)).map(|v| {
            let mut s = status_of(v);
            if v.driver && !s.read_only && !who.admin && v.writer != Some(who.logon) {
                s.read_only = true;
                s.ro_reasons.push("You have signed in again since mounting this. Unmount it and mount it again to write".into());
            }
            s
        }).collect()
    }

    /// Whether `who` may see and end what is at `point`.
    pub fn is_for(&self, point: &str, who: &Caller) -> bool {
        self.lock().iter().any(|e| e.view.at(point) && e.view.is_for(who))
    }

    /// The UUID of the projection at `point`.
    pub fn uuid_at(&self, point: &str) -> Option<String> {
        self.views().iter().find(|v| v.at(point) && !v.driver).map(|v| v.fs.info().uuid)
    }

    pub fn sync_all(&self) -> Result<(), String> {
        let mut failures = Vec::new();
        for view in self.views() {
            if let Err(e) = view.fs.sync() { failures.push(format!("{} {e}", view.point)); }
        }
        if failures.is_empty() { Ok(()) } else { Err(failures.join(", ")) }
    }

    pub fn find(&self, point: &str) -> Result<Arc<dyn Filesystem>, String> {
        let l = self.lock();
        let e = l.iter().find(|e| e.view.at(point));
        e.map(|e| e.view.fs.clone()).ok_or_else(|| NOTHING_THERE.into())
    }

    /// The engine at `point`, to change something behind the back of whoever uses the letter.
    /// A drive remembers names and keeps files open, so there that can't be done.
    fn find_projected(&self, point: &str) -> Result<Arc<dyn Filesystem>, String> {
        if self.lock().iter().any(|e| e.view.at(point) && e.view.driver) {
            return Err("snapshots and subvolumes can't be changed on a drive that the driver serves yet".into());
        }
        self.find(point)
    }

    /// Snapshots the root subvolume to `name` at the top of the volume.
    pub fn snapshot(&self, point: &str, name: &str, read_only: bool) -> Result<(), String> {
        let fs = self.find_projected(point)?;
        let root = fs.root();
        fs.snapshot(root, root, name.as_bytes(), read_only).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn create_subvolume(&self, point: &str, name: &str) -> Result<(), String> {
        let fs = self.find_projected(point)?;
        fs.create_subvolume(fs.root(), name.as_bytes()).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn delete_subvolume(&self, point: &str, name: &str) -> Result<(), String> {
        let fs = self.find_projected(point)?;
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
        Host::Driver(drive) => drive.finish(limit),
    }
}

fn describe(v: &View) -> Volume {
    volumes::describe_mounted(&v.target, &v.fs.info(), v.encrypted)
}

fn status_of(e: &View) -> MountStatus {
    let info = e.fs.info();
    MountStatus {
        target: e.target.clone(),
        mount_point: e.point.clone(),
        read_only: info.read_only,
        ro_reasons: info.ro_reasons,
        notes: info.notes,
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
            .collect(),
        driver: e.driver,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn without_the_driver_only_administrators_mount_and_nobody_writes() {
        let mounts = Arc::<Mounts>::default();
        let image = || Target::Image { path: r"C:\no such folder\a.img".into(), partition: None };
        if drive::running() {
            eprintln!("skipped: the driver is running here");
            return;
        }
        let ask = |r, admin| mounts.mount(r, None, Some(&somebody("S-1-5-21-1", admin))).unwrap_err();
        assert!(ask(request(image(), true), false).contains("driver isn't running"));
        assert!(ask(request(image(), true), true).contains("driver isn't running"));
        assert!(ask(request(image(), false), false).contains("needs administrator rights"));
        assert_eq!(ask(request(Target::Partition { disk: 9999, part: 1 }, false), false), NEEDS_ADMIN);
        assert_eq!(mounts.driver(), DriverState::Missing);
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
