//! Running mounts: the registry the service owns, plus the periodic commit.
use crate::volumes::{self, Target, Volume};
use crate::host::Mount;
use std::sync::atomic::AtomicU64;
use fscore::{BlockDev, Filesystem, MountOpts};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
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
            return Err("Use Browse or export for encrypted volumes. Windows caches projected files on disk.".into());
        }
        if !crate::host::SUPPORTS_WRITES {
            if self.write { return Err("Writable drives require the upcoming signed NixMount driver. This version supports read-only projection only.".into()); }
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
}

struct Entry {
    view: View,
    devs: Vec<Arc<dyn BlockDev>>,
    mount: Mount,
}

// Capture these under the registry lock, then do all engine I/O outside it.
#[derive(Clone)]
struct View {
    point: String,
    target: Target,
    fs: Arc<dyn Filesystem>,
    stats: Arc<Stats>,
    encrypted: bool,
}

#[derive(Default)]
pub struct Mounts {
    list: Mutex<Vec<Entry>>,
    /// Serialize attach, detach and shutdown. Once true, no mount may start.
    stopping: Mutex<bool>,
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

    /// Mounts `r`. An encrypted volume needs `key`, which lives in the mount until unmount.
    pub fn mount(&self, r: MountRequest, key: Option<luks::Key>) -> Result<MountStatus, String> {
        let stopping = self.stopping.lock().unwrap_or_else(|e| e.into_inner());
        if *stopping { return Err("service is stopping".into()); }
        r.check_host(key.is_some())?;
        if self.lock().iter().any(|e| e.view.target == r.target) {
            return Err("this volume is already mounted".into());
        }
        let point = r.resolve_point()?;
        let opts = MountOpts { write: r.write, cache_bytes: 0 };
        let (fs, devs) = volumes::open_with_devices(&r.target, opts, key.as_ref(), r.expected_uuid.as_deref()).map_err(|e| e.to_string())?;
        let mount = start_host(&fs, &point, r.host_options())?;
        let stats = mount.stats.clone();
        let view = View { point, target: r.target, fs, stats, encrypted: key.is_some() };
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
        self.lock().push(Entry { view, devs, mount });
        Ok(status)
    }

    /// Takes the first mount `which` picks out of the registry.
    fn take(&self, which: impl Fn(&Entry) -> bool) -> Option<Entry> {
        let mut l = self.lock();
        let i = l.iter().position(which)?;
        Some(l.remove(i))
    }

    pub fn unmount(&self, point: &str) -> Result<(), String> {
        let _guard = self.stopping.lock().unwrap_or_else(|e| e.into_inner());
        close(self.take(|e| e.mount.mount_point.eq_ignore_ascii_case(point)).ok_or("nothing is mounted there")?)
    }

    pub fn unmount_all(&self) -> Result<(), String> {
        let mut stopping = self.stopping.lock().unwrap_or_else(|e| e.into_inner());
        *stopping = true;
        let all = std::mem::take(&mut *self.lock());
        let failures: Vec<_> = all.into_iter().filter_map(|e| close(e).err()).collect();
        if failures.is_empty() { Ok(()) } else { Err(failures.join(", ")) }
    }

    /// Drops mounts whose device has gone, freeing their drive letters. It asks the open
    /// handle, because a disk pulled and put straight back has its path again while this
    /// handle stays dead, and only mounting afresh gets a working one.
    pub fn prune_missing(&self) {
        let open: Vec<_> = self.lock().iter().map(|e| (e.view.fs.clone(), e.devs.clone())).collect();
        for (fs, devs) in open {
            if devs.iter().any(|d| d.read_at(0, &mut [0; 512]).is_err()) {
                // The mount that was tested, not whatever holds its drive letter by now.
                let _guard = self.stopping.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(e) = self.take(|e| Arc::ptr_eq(&e.view.fs, &fs)) {
                    let _ = close(e);
                }
            }
        }
    }

    /// Describes mounted volumes for the volume list.
    pub fn volumes(&self) -> Vec<Volume> {
        self.views().iter().map(|e| volumes::describe_mounted(&e.target, &e.fs.info(), e.encrypted)).collect()
    }

    fn views(&self) -> Vec<View> {
        self.lock().iter().map(|e| e.view.clone()).collect()
    }

    pub fn status(&self) -> Vec<MountStatus> {
        self.views().iter().map(status_of).collect()
    }

    pub fn uuid_at(&self, point: &str) -> Option<String> {
        self.find(point).ok().map(|fs| fs.info().uuid)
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
        let e = l.iter().find(|e| e.mount.mount_point.eq_ignore_ascii_case(point));
        e.map(|e| e.view.fs.clone()).ok_or_else(|| "nothing is mounted there".into())
    }

    /// Snapshots the root subvolume to `name` at the top of the volume.
    pub fn snapshot(&self, point: &str, name: &str, read_only: bool) -> Result<(), String> {
        let fs = self.find(point)?;
        let root = fs.root();
        fs.snapshot(root, root, name.as_bytes(), read_only).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn create_subvolume(&self, point: &str, name: &str) -> Result<(), String> {
        let fs = self.find(point)?;
        fs.create_subvolume(fs.root(), name.as_bytes()).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn delete_subvolume(&self, point: &str, name: &str) -> Result<(), String> {
        let fs = self.find(point)?;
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
fn close(e: Entry) -> Result<(), String> {
    let detach = e.mount.stop();
    e.view.fs.unmount().map_err(|e| e.to_string())?;
    detach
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
    }
}
