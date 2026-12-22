//! What can be mounted, and how to open it.
use crate::config::Config;
use crate::disk::{self, safe, watch::Watched, RawDev};
use btrfs::Btrfs;
use ext4::Ext4;
use fscore::part::{self, FsKind};
use fscore::{BlockDev, FileDev, Filesystem, FsError, MountOpts, Result, VolumeInfo};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Identifies a volume across the service boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// Image file, optionally a partition within it.
    Image { path: PathBuf, partition: Option<u32> },
    Partition { disk: u32, part: u32 },
    /// All the devices of a multi-device Btrfs filesystem.
    Group { members: Vec<(u32, u32)> },
}

impl Target {
    /// Its name on the command line: a path, or disk:partition for each disk it is on.
    pub fn name(&self) -> String {
        match self {
            Target::Partition { disk, part } => format!("{disk}:{part}"),
            Target::Group { members } => members.iter().map(|m| format!("{}:{}", m.0, m.1)).collect::<Vec<_>>().join("+"),
            Target::Image { path, .. } => path.display().to_string(),
        }
    }

    /// Whether both are in the same image file. Windows ignores case, and so does this.
    pub fn same_image(&self, other: &Target) -> bool {
        let (Target::Image { path: a, .. }, Target::Image { path: b, .. }) = (self, other) else { return false };
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
}

/// One row of the volume list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Volume {
    pub target: Target,
    pub title: String,
    pub location: String,
    pub size: u64,
    pub kind: String,
    pub mountable: bool,
    pub label: String,
    pub uuid: String,
    pub removable: bool,
    /// Detail gathered by reading the superblock.
    pub used: Option<u64>,
    pub features: Vec<String>,
    pub ro_reasons: Vec<String>,
    pub notes: Vec<String>,
    /// Why it can't be opened at all, if so.
    pub error: Option<String>,
    /// LUKS-encrypted.
    #[serde(default)]
    pub encrypted: bool,
    /// Encrypted and not unlocked yet, so all that is known comes from the LUKS header.
    #[serde(default)]
    pub locked: bool,
}

pub const LOCKED: &str = "this volume is encrypted, so it needs its passphrase";

/// How a volume is opened just to describe it.
const PEEK: MountOpts = MountOpts { write: false, cache_bytes: 1 << 20 };

impl Volume {
    /// A list entry with nothing read from the volume yet.
    pub fn new(target: Target, title: String, location: String, size: u64, kind: String) -> Volume {
        Volume {
            target,
            title,
            location,
            size,
            kind,
            mountable: true,
            label: String::new(),
            uuid: String::new(),
            removable: false,
            used: None,
            features: vec![],
            ro_reasons: vec![],
            notes: vec![],
            error: None,
            encrypted: false,
            locked: false,
        }
    }

    /// What to call it: its label, or failing that where it is.
    pub fn name(&self) -> &str {
        if self.label.is_empty() {
            &self.title
        } else {
            &self.label
        }
    }
}

impl Volume {
    /// As much as is known here of what the engine says about it.
    pub fn info(&self) -> VolumeInfo {
        VolumeInfo {
            fs_type: self.kind.clone(),
            label: self.label.clone(),
            uuid: self.uuid.clone(),
            total_bytes: self.size,
            free_bytes: self.size.saturating_sub(self.used.unwrap_or(0)),
            ro_reasons: self.ro_reasons.clone(),
            notes: self.notes.clone(),
            features: self.features.clone(),
            ..VolumeInfo::default()
        }
    }
}

pub type Devices = Vec<Arc<dyn BlockDev>>;

/// Opens every device of `target`.
pub fn devices(target: &Target, write: bool) -> Result<Devices> {
    match target {
        Target::Image { path, partition } => {
            let file: Arc<dyn BlockDev> = Arc::new(FileDev::stable(path, write)?);
            Ok(vec![nixmount_image::image_slice(file, *partition)?])
        }
        Target::Partition { disk, part } => Ok(vec![Arc::new(RawDev::open(*disk, *part, write)?)]),
        Target::Group { members } => members
            .iter()
            .map(|(d, p)| Ok(Arc::new(RawDev::open(*d, *p, write)?) as Arc<dyn BlockDev>))
            .collect(),
    }
}

/// Opens a volume for writing, if everything speaks for that. If not, it is only for reading, and
/// comes with the reasons. An image file is opened as it is: the engine's own checks do there.
///
/// A partition is looked at along with everything else that is on the disks of this PC, and once
/// more when nobody else can touch it any longer. What an encrypted one holds takes its key.
pub fn devices_to_write(target: &Target, key: Option<&luks::Key>) -> Result<(Devices, Vec<String>)> {
    if matches!(target, Target::Image { .. }) {
        return Ok((devices(target, true)?, vec![]));
    }
    let mut all = scan_disks();
    let Some(at) = all.iter().position(|v| v.target == *target) else {
        if let Some(v) = all.iter().find(|v| part_of(target, &v.target)) {
            return Err(FsError::Unsupported(format!("that is one disk of a volume that spans several. All of it is {}", v.target.name())));
        }
        if matches!(target, Target::Partition { disk, .. } if disk::offline(*disk)) {
            return Err(FsError::Unsupported(disk::OFFLINE.into()));
        }
        return Err(FsError::Unsupported("there is no Linux volume there, or Windows uses it itself".into()));
    };
    let listed = all.swap_remove(at);
    if listed.encrypted && key.is_none() || !listed.ro_reasons.is_empty() {
        return Ok((devices(target, false)?, listed.ro_reasons));
    }
    let devs = devices(target, true)?;
    let reasons = objections(&devs, &open_devices(devs.clone(), PEEK, key, None)?.0.info(), &saved_mounts());
    if reasons.is_empty() {
        return Ok((devs, reasons));
    }
    // The lock has to go first.
    drop(devs);
    Ok((devices(target, false)?, reasons))
}

/// Whether a partition is one of those that `whole` is on.
fn part_of(target: &Target, whole: &Target) -> bool {
    let (Target::Partition { disk, part }, Target::Group { members }) = (target, whole) else { return false };
    members.contains(&(*disk, *part))
}

/// Partitions that notice when something else has written to them, and those once more to ask.
pub fn watch(devs: Devices) -> Result<(Devices, Vec<Arc<Watched>>)> {
    let watched = devs.into_iter().map(|d| Watched::new(d).map(Arc::new)).collect::<Result<Vec<_>>>()?;
    Ok((watched.iter().map(|w| w.clone() as _).collect(), watched))
}

/// Opens a volume to change it right away, or says why that isn't safe.
pub fn open_to_write(target: &Target, key: Option<&luks::Key>, expected_uuid: &str) -> Result<Arc<dyn Filesystem>> {
    let (devs, reasons) = devices_to_write(target, key)?;
    if let Some(why) = reasons.first() {
        return Err(FsError::Unsupported(why.clone()));
    }
    let opts = MountOpts { write: true, cache_bytes: 0 };
    let devs = if matches!(target, Target::Image { .. }) { devs } else { watch(devs)?.0 };
    open_devices(devs, opts, key, Some(expected_uuid)).map(|(fs, _)| fs)
}

/// Everything that speaks against writing to a volume on a disk that is open, apart from what is
/// elsewhere on this PC.
fn objections(devs: &Devices, info: &VolumeInfo, saved: &Config) -> Vec<String> {
    let mut all = info.ro_reasons.clone();
    for d in devs {
        all.extend(safe::objections(d.as_ref(), info, saved.cut_off(&info.uuid)));
    }
    all.dedup();
    all
}

/// The settings, for the mounts that were cut off. Without them there were none.
fn saved_mounts() -> Config {
    Config::load().unwrap_or_default()
}

/// The encryption header, if `target` is a LUKS volume. Reading it needs no passphrase.
pub fn luks_header(target: &Target) -> Option<luks::Header> {
    luks_on(&devices(target, false).ok()?)
}

/// The same, for devices that are open already.
pub fn luks_on(devs: &Devices) -> Option<luks::Header> {
    let first = devs.first()?;
    (part::probe(first.as_ref()) == FsKind::Luks).then(|| luks::read_header(first.as_ref()).ok())?
}

/// Recovers the key of an encrypted volume from its passphrase.
pub fn unlock(target: &Target, passphrase: &[u8]) -> Result<luks::Key> {
    let devs = devices(target, false)?;
    let first = devs.first().ok_or(FsError::Invalid("no devices"))?;
    luks::read_header(first.as_ref())?.unlock(first.as_ref(), passphrase)
}

/// Opens a volume with the engine its signature calls for. Devices are opened read-only
/// unless writing was requested, so a read-only mount cannot write even by accident.
pub fn open(target: &Target, opts: MountOpts, key: Option<&luks::Key>) -> Result<Arc<dyn Filesystem>> {
    open_with_devices(target, opts, key, None).map(|(fs, _)| fs)
}

/// Also hands back the devices, so a mount can tell when they stop answering. LUKS devices
/// are decrypted with `key` on the way.
pub fn open_with_devices(
    target: &Target,
    opts: MountOpts,
    key: Option<&luks::Key>,
    expected_uuid: Option<&str>,
) -> Result<(Arc<dyn Filesystem>, Devices)> {
    open_devices(devices(target, opts.write)?, opts, key, expected_uuid)
}

/// The device inside an image file that is open already.
pub fn image_devices(file: Arc<dyn BlockDev>, partition: Option<u32>) -> Result<Devices> {
    Ok(vec![nixmount_image::image_slice(file, partition)?])
}

/// As [`open_with_devices`], for devices that are open already.
pub fn open_devices(
    mut devs: Devices,
    opts: MountOpts,
    key: Option<&luks::Key>,
    expected_uuid: Option<&str>,
) -> Result<(Arc<dyn Filesystem>, Devices)> {
    for d in &mut devs {
        if part::probe(d.as_ref()) == FsKind::Luks {
            let key = key.ok_or_else(|| FsError::Unsupported(LOCKED.into()))?;
            let header = luks::read_header(d.as_ref())?;
            *d = Arc::new(header.open(d.clone(), key)?);
        } else if key.is_some() {
            return Err(FsError::Invalid("expected an encrypted volume"));
        }
    }
    let Some(first) = devs.first() else { return Err(FsError::Invalid("no devices")) };
    // Resolve identity on the very handles about to be used. Writable ext4
    // initialization can replay a journal before the host even starts.
    let kind = part::probe(first.as_ref());
    if let Some(expected) = expected_uuid {
        let uuid = match kind {
            FsKind::Ext(_) => ext4::inspect(first.clone())?.uuid,
            FsKind::Btrfs => Btrfs::open(devs.clone(), PEEK)?.info().uuid,
            _ => return Err(FsError::Invalid("unrecognized volume")),
        };
        if expected.is_empty() || uuid != expected {
            return Err(FsError::Invalid("volume identity changed, refresh before mounting"));
        }
    }
    let fs: Arc<dyn Filesystem> = match kind {
        FsKind::Ext(_) => Arc::new(Ext4::open(first.clone(), opts)?),
        FsKind::Btrfs => Arc::new(Btrfs::open(devs.clone(), opts)?),
        k => return Err(FsError::Unsupported(format!("{} volumes can't be mounted", k.name()))),
    };
    Ok((fs, devs))
}

/// Fills in what a volume holds, and hands it back if it can be read.
fn enrich(v: &mut Volume, devs: Result<Devices>) -> Option<(Arc<dyn Filesystem>, Devices)> {
    if let Some(h) = devs.as_ref().ok().and_then(luks_on) {
        v.encrypted = true;
        v.locked = true;
        v.kind = format!("LUKS{}", h.version);
        v.label = h.label.clone();
        v.uuid = h.uuid.clone();
        v.features = h.summary();
        return None;
    }
    match devs.and_then(|d| open_devices(d, PEEK, None, None)) {
        Ok(opened) => {
            fill_from(v, &opened.0.info());
            return Some(opened);
        }
        Err(FsError::Io(e)) if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32) => {
            v.error = Some("In use by another program, or mounted by somebody else".into());
        }
        Err(e) => v.error = Some(reason(e)),
    }
    None
}

/// An error in the words that are meant for people.
pub fn reason(e: FsError) -> String {
    match e {
        FsError::Unsupported(s) => s,
        e => e.to_string(),
    }
}

/// What an unlocked volume holds, for the list.
pub fn describe_unlocked(v: &Volume, key: &luks::Key) -> Result<Volume> {
    let fs = open(&v.target, PEEK, Some(key))?;
    let mut out = v.clone();
    fill_from(&mut out, &fs.info());
    out.error = None;
    out.locked = false;
    Ok(out)
}

/// What write access would meet: the same checks as a real mount, without mounting.
pub fn fill_from(v: &mut Volume, info: &VolumeInfo) {
    v.label = info.label.clone();
    v.uuid = info.uuid.clone();
    v.used = Some(info.total_bytes.saturating_sub(info.free_bytes));
    v.features = info.features.clone();
    v.notes = info.notes.clone();
    v.ro_reasons = info.ro_reasons.clone();
    if !info.fs_type.is_empty() {
        v.kind = info.fs_type.clone();
    }
    if info.total_bytes > 0 {
        v.size = info.total_bytes;
    }
}

/// Lists Linux volumes on the physical disks, merging multi-device Btrfs filesystems. Whatever
/// speaks against writing to one is among its reasons.
pub fn scan_disks() -> Vec<Volume> {
    let found = disk::scan();
    let saved = saved_mounts();
    let is_asleep = |p: &disk::FoundPartition| {
        let dev = RawDev::open(p.disk, p.part, false).ok().filter(|_| p.kind == FsKind::Swap);
        dev.is_some_and(|d| part::hibernated(&mut |off, buf| d.read_at(off, buf)))
    };
    let mut hibernated = found.iter().any(is_asleep);
    let mut out: Vec<Volume> = vec![];
    // The filesystem id of each multi-device Btrfs, and the partitions that belong to it.
    type Group = ([u8; 16], Vec<(u32, u32)>);
    let mut groups: Vec<Group> = vec![];
    for p in &found {
        if p.letter.is_some() || matches!(p.kind, FsKind::Ntfs | FsKind::Fat | FsKind::ExFat | FsKind::Unknown) {
            continue;
        }
        let mut target = Target::Partition { disk: p.disk, part: p.part };
        if p.kind == FsKind::Btrfs {
            let Ok(d) = RawDev::open(p.disk, p.part, false) else { continue };
            let Ok((fsid, _, count)) = btrfs::group_devices(&d) else { continue };
            if count > 1 {
                match groups.iter_mut().find(|g| g.0 == fsid) {
                    Some(g) => {
                        g.1.push((p.disk, p.part));
                        continue;
                    }
                    None => groups.push((fsid, vec![(p.disk, p.part)])),
                }
                target = Target::Group { members: vec![(p.disk, p.part)] };
            }
        }
        let title = format!("Disk {} · Partition {}", p.disk, p.part);
        let mut v = Volume::new(target, title, p.disk_name.clone(), p.size, p.kind.name());
        v.mountable = p.kind.mountable() || p.kind == FsKind::Luks;
        v.removable = p.removable;
        if !v.mountable {
            v.error = Some(format!("{} volumes aren't supported", v.kind));
        }
        out.push(v);
    }
    for v in &mut out {
        if let Target::Group { members } = &mut v.target {
            if let Some(g) = groups.iter().find(|g| g.1.first() == members.first()) {
                *members = g.1.clone();
            }
        }
        if !v.mountable {
            continue;
        }
        let opened = enrich(v, devices(&v.target, false));
        let on = |p: &disk::FoundPartition| match &v.target {
            Target::Partition { disk, part } => (p.disk, p.part) == (*disk, *part),
            Target::Group { members } => members.contains(&(p.disk, p.part)),
            Target::Image { .. } => false,
        };
        let mut reasons = vec![];
        if found.iter().any(|p| p.protected && on(p)) {
            reasons.push(safe::PROTECTED.into());
        }
        if matches!(v.target, Target::Group { .. }) {
            reasons.push(safe::SPREAD.into());
        }
        if let Some((fs, devs)) = opened {
            reasons.extend(objections(&devs, &fs.info(), &saved));
            hibernated = hibernated || safe::hibernated_in_file(&*fs);
        }
        v.ro_reasons = reasons;
    }
    if hibernated {
        // Whatever it had mounted, on any disk, is only up to date in its memory.
        out.iter_mut().filter(|v| v.mountable).for_each(|v| v.ro_reasons.insert(0, safe::HIBERNATED.into()));
    }
    out
}

/// Describes an image file for the volume list.
pub fn describe_image(path: &Path) -> Volume {
    describe_opened(path, FileDev::stable(path, false).map(|f| Arc::new(f) as _))
}

/// The same for one that was opened already, or couldn't be.
pub fn describe_opened(path: &Path, file: Result<Arc<dyn BlockDev>>) -> Volume {
    describe_partition(path, None, file)
}

/// As [`describe_opened`], for a partition of the image.
pub fn describe_partition(path: &Path, partition: Option<u32>, file: Result<Arc<dyn BlockDev>>) -> Volume {
    let mut v = unread(&Target::Image { path: path.to_path_buf(), partition }, "image");
    v.size = file.as_ref().map_or(0, |f| f.len());
    let _ = enrich(&mut v, file.and_then(|f| image_devices(f, partition)));
    if v.error.is_some() {
        v.mountable = false;
    }
    v
}

/// A list entry that says where a volume is, and nothing about what is in it.
pub fn unread(target: &Target, kind: &str) -> Volume {
    let (title, location) = match target {
        Target::Partition { disk, part } => (format!("Disk {disk} · Partition {part}"), "Mounted partition".to_string()),
        Target::Group { members } => (format!("{} devices", members.len()), "Multi-device".to_string()),
        Target::Image { path, .. } => (
            path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()),
            path.parent().map_or_else(String::new, |p| p.display().to_string()),
        ),
    };
    Volume::new(target.clone(), title, location, 0, kind.into())
}

/// A list entry for a volume that is open, built from the engine's own view of it.
pub fn describe_mounted(target: &Target, info: &VolumeInfo, encrypted: bool) -> Volume {
    let mut v = unread(target, &info.fs_type);
    v.size = info.total_bytes;
    v.encrypted = encrypted;
    fill_from(&mut v, info);
    v
}
