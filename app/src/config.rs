//! Saved state: which volumes mount automatically, and remembered image files.
//!
//! It lives in `settings` beside the installed program. Only administrators can create
//! anything in `Program Files`, so nobody else can put a folder there first, hold it open, or
//! swap it for a link, which a folder in `%ProgramData%` allowed.
use crate::mounts::MountRequest;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Automount {
    /// Filesystem UUID: stable across drive reordering, unlike a disk number.
    pub uuid: String,
    pub mount: MountRequest,
    /// The SID of the administrator who set it up. Versions up to 0.3 didn't note it.
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub automounts: Vec<Automount>,
    /// Images added with versions up to 0.3, for everybody. Now each person has a list of
    /// their own, see `images`.
    #[serde(default)]
    pub images: Vec<PathBuf>,
    /// The last writable mount of each partition: its UUID, and how the volume identifies the
    /// mount. If that was cut off, this PC may pick it up again, and nobody else's mount.
    #[serde(default)]
    pub mounted: Vec<(String, String)>,
    /// The first of the network ports that Windows keeps for NixMount.
    #[serde(default)]
    pub ports: Option<u16>,
    /// The same of ports that it used before those, and that aren't given back yet.
    #[serde(default)]
    pub old_ports: Vec<u16>,
    /// The drive letters that are connected now.
    #[serde(default)]
    pub letters: Vec<Left>,
}

/// A drive letter that stays behind should the service be killed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Left {
    /// The SID of whoever has it.
    pub user: String,
    pub letter: char,
    /// The port that it leads to. Not what is there: its name is the volume's, and that one may be
    /// encrypted. 0 if an earlier build wrote this, which didn't say.
    #[serde(default)]
    pub port: u16,
}

/// How many of those are kept.
const MOUNTED: usize = 64;

const FILE: &str = "config.json";
const TEMPORARY: &str = "config.tmp";

fn dir() -> PathBuf {
    crate::install::program_dir().join("settings")
}

/// Where versions up to 0.2.1 kept their settings.
fn old_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
    base.join("NixMount")
}

impl Config {
    /// Remembers that this PC mounts a partition for writing.
    pub fn note_mount(&mut self, uuid: &str, mount: &str) {
        self.mounted.retain(|(u, _)| u != uuid);
        let extra = (self.mounted.len() + 1).saturating_sub(MOUNTED);
        self.mounted.drain(..extra);
        self.mounted.push((uuid.into(), mount.into()));
    }

    /// This PC's last writable mount of a partition.
    pub fn cut_off(&self, uuid: &str) -> Option<&str> {
        self.mounted.iter().find(|(u, _)| u == uuid).map(|(_, mount)| mount.as_str())
    }

    pub fn load() -> Result<Config, String> {
        let folder = dir();
        if folder.try_exists().map_err(|e| e.to_string())? && !locked_down(&folder) {
            return Err("Unsafe settings directory permissions".into());
        }
        read_settings(&folder)
    }

    pub fn update(edit: impl FnOnce(&mut Config)) -> Result<(), String> {
        prepare()?;
        update_settings(&dir(), edit)
    }
}

fn read_settings(dir: &Path) -> Result<Config, String> {
    match std::fs::read(dir.join(FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Invalid settings: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("Cannot read settings: {e}")),
    }
}

fn update_settings(dir: &Path, edit: impl FnOnce(&mut Config)) -> Result<(), String> {
    use std::io::Write;
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut config = read_settings(dir)?;
    edit(&mut config);
    let tmp = dir.join(TEMPORARY);
    let body = serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?;
    let save = || -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(FILE))
    };
    save().map_err(|e| format!("Cannot save settings: {e}"))
}

/// The settings folder's permissions: owned by Administrators, full control for SYSTEM and
/// Administrators that everything inside inherits, and nothing inherited from above. What the
/// service mounts is nobody else's to read, let alone change.
const LOCKED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Whether a folder with these permissions, in SDDL, belongs to SYSTEM or Administrators and
/// gives nobody else anything.
fn only_admins(sddl: &str) -> bool {
    let Some((owner, dacl)) = sddl.split_once("D:") else { return false };
    let mut aces = dacl.split('(').skip(1).map(|ace| ace.split(';').nth(5).map(|sid| sid.trim_end_matches(')')));
    matches!(owner, "O:BA" | "O:SY") && dacl.contains('(') && aces.all(|sid| matches!(sid, Some("SY" | "BA")))
}

/// Whether `d` is a folder an install locked, rather than one anybody could have put in its
/// place: a real folder, not a link, that only administrators control.
fn locked_down(d: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let real = std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
    let path = crate::wide(&d.to_string_lossy());
    let which = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let (mut sd, mut text) = (null_mut(), null_mut());
    // SAFETY: on success `sd` and then `text` are LocalAlloc'd, and both are freed below.
    // `text` is NUL-terminated.
    unsafe {
        if !real || GetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, which, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd) != 0 {
            return false;
        }
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, which, &mut text, null_mut()) != 0;
        LocalFree(sd);
        if !ok {
            return false;
        }
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        only_admins(&sddl)
    }
}

/// Creates the folder with its permissions already in place.
fn create_locked(d: &Path) -> Result<(), String> {
    create_private_dir(d, LOCKED)
}

pub(crate) fn create_private_dir(d: &Path, permissions: &str) -> Result<(), String> {
    let (sddl, path) = (crate::wide(permissions), crate::wide(&d.to_string_lossy()));
    let mut sd = null_mut();
    // SAFETY: strings are NUL-terminated; on success `sd` is LocalAlloc'd and freed below.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut()) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let made = CreateDirectoryW(path.as_ptr(), &sa);
        let e = std::io::Error::last_os_error();
        LocalFree(sd);
        if made == 0 {
            return Err(format!("could not create {}: {e}", d.display()));
        }
    }
    Ok(())
}

/// Makes sure the settings folder exists. The first time, settings an earlier version saved
/// are brought over.
pub fn prepare() -> Result<(), String> {
    let d = dir();
    if d.exists() {
        if !locked_down(&d) { return Err("Unsafe settings directory permissions".into()); }
        return bring_over(&old_dir(), &d);
    }
    if let Some(program) = d.parent() {
        std::fs::create_dir_all(program).map_err(|e| e.to_string())?;
    }
    create_locked(&d)?;
    bring_over(&old_dir(), &d)
}

/// Moves settings from where versions up to 0.2.1 kept them. Any user could create that
/// folder, so it is believed only if its permissions show that an install locked it, and
/// otherwise left exactly as it is: it isn't ours.
fn bring_over(old: &Path, new: &Path) -> Result<(), String> {
    if !new.join(FILE).try_exists().map_err(|e| e.to_string())? && locked_down(old) {
        move_settings(old, new).map_err(|e| format!("Cannot migrate settings: {e}"))?;
    }
    Ok(())
}

fn move_settings(old: &Path, new: &Path) -> std::io::Result<()> {
    let from = old.join(FILE);
    if from.try_exists()? {
        let tmp = new.join(TEMPORARY);
        std::fs::copy(&from, &tmp)?;
        std::fs::rename(tmp, new.join(FILE))?;
    }
    remove_from(old);
    Ok(())
}

fn remove_from(d: &Path) {
    let _ = std::fs::remove_file(d.join(FILE));
    let _ = std::fs::remove_file(d.join(TEMPORARY));
    let _ = std::fs::remove_dir(d);
}

/// Deletes saved settings when uninstalling.
pub fn remove() {
    remove_from(&dir());
    if locked_down(&old_dir()) {
        remove_from(&old_dir());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_edits_are_serialized_and_bad_settings_survive() {
        let dir = std::env::temp_dir().join(format!("nixmount-config-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::thread::scope(|scope| {
            for i in 0..8 {
                let d = &dir;
                scope.spawn(move || update_settings(d, |c| c.images.push(format!("{i}.img").into())).unwrap());
            }
        });
        assert_eq!(read_settings(&dir).unwrap().images.len(), 8);
        std::fs::write(dir.join(FILE), b"broken").unwrap();
        assert!(update_settings(&dir, |c| c.images.clear()).is_err());
        assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), b"broken");
        remove_from(&dir);
    }

    #[test]
    fn the_last_mount_of_each_volume_is_remembered() {
        let mut c = Config::default();
        c.note_mount("a", "1@1");
        c.note_mount("b", "1@1");
        c.note_mount("a", "2@5");
        assert_eq!((c.cut_off("a"), c.cut_off("b"), c.cut_off("c")), (Some("2@5"), Some("1@1"), None));
        (0..100).for_each(|i| c.note_mount(&format!("{i}"), "1@1"));
        assert!(c.mounted.len() == MOUNTED && c.cut_off("a").is_none() && c.cut_off("99").is_some());
        // Settings from before this was kept.
        assert!(serde_json::from_str::<Config>("{}").unwrap().mounted.is_empty());
    }

    #[test]
    fn only_a_folder_locked_to_administrators_is_trusted() {
        assert!(only_admins(LOCKED));
        assert!(only_admins("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(only_admins("O:SYD:P(A;;FA;;;SY)"));
        // Somebody else owns it, or has any entry at all, or there are no entries to speak of.
        assert!(!only_admins("O:S-1-5-21-1-2-3-1001D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(!only_admins("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"));
        assert!(!only_admins("O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)"));
        assert!(!only_admins("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!only_admins("O:BAD:P"));
        assert!(!only_admins("O:BA"));
        assert!(!locked_down(&std::env::temp_dir()));
    }

    /// A folder anybody could have made is neither believed nor touched.
    #[test]
    fn settings_in_an_unlocked_folder_stay_where_they_are() {
        let base = std::env::temp_dir().join(format!("nixmount-settings-{}", std::process::id()));
        let (old, new) = (base.join("old"), base.join("new"));
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(old.join(FILE), r#"{"images":["C:\\planted.img"]}"#).unwrap();
        bring_over(&old, &new).unwrap();
        assert!(old.join(FILE).exists() && !new.join(FILE).exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn settings_move_whole_or_not_at_all() {
        let base = std::env::temp_dir().join(format!("nixmount-move-{}", std::process::id()));
        let (old, new) = (base.join("old"), base.join("new"));
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join(FILE), "{}").unwrap();
        // Nowhere to copy to: the settings stay where they were.
        assert!(move_settings(&old, &new).is_err());
        assert!(old.join(FILE).exists());
        std::fs::create_dir_all(&new).unwrap();
        move_settings(&old, &new).unwrap();
        assert!(new.join(FILE).exists() && !old.exists());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
