//! The image files a person added to their list. They are remembered in that person's own
//! profile, so the service neither has to open them nor tell one person about another's.
use std::path::{Path, PathBuf};
use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;

/// The list holds this many. The oldest make room for new ones.
const MOST: usize = 100;

fn dir() -> Option<PathBuf> {
    let base = crate::install::known_folder(&FOLDERID_LocalAppData, "");
    (!base.as_os_str().is_empty()).then(|| base.join("NixMount"))
}

pub fn load() -> Vec<PathBuf> {
    dir().map_or_else(Vec::new, |d| read(&d))
}

/// Any program of this person's can put a link where the list is, and with administrator rights
/// that would let it decide which file gets written. So then nothing is.
pub fn add(path: &Path) -> Result<(), String> {
    if crate::install::elevated() {
        return Err("NixMount is running as administrator. Add it in an ordinary window to keep it in your list".into());
    }
    add_in(&dir().ok_or("there is no folder for settings")?, path).map_err(|e| e.to_string())
}

/// A list that is missing or damaged is an empty one: all it costs is adding images again.
fn read(dir: &Path) -> Vec<PathBuf> {
    std::fs::read(dir.join("images.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn add_in(dir: &Path, path: &Path) -> std::io::Result<()> {
    let mut all = read(dir);
    if all.iter().any(|p| p == path) {
        return Ok(());
    }
    all.push(path.to_path_buf());
    all.drain(..all.len().saturating_sub(MOST));
    std::fs::create_dir_all(dir)?;
    let fresh = dir.join("images.tmp");
    std::fs::write(&fresh, serde_json::to_vec_pretty(&all)?)?;
    std::fs::rename(&fresh, dir.join("images.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With administrator rights the list is only read. Never run without them: that would add to
    /// the list of whoever runs the tests.
    #[test]
    fn an_administrators_window_leaves_the_list_alone() {
        if crate::install::elevated() {
            let before = load();
            assert!(add(Path::new(r"C:\images\a.img")).unwrap_err().contains("ordinary window"));
            assert_eq!(load(), before);
        }
    }

    #[test]
    fn images_are_remembered_once_and_the_oldest_make_room() {
        let d = std::env::temp_dir().join(format!("nixmount-images-{}", std::process::id()));
        assert!(read(&d).is_empty());
        let image = |i: usize| PathBuf::from(format!(r"C:\images\{i}.img"));
        for i in [1, 2, 1] {
            add_in(&d, &image(i)).unwrap();
        }
        assert_eq!(read(&d), [image(1), image(2)]);
        for i in 3..MOST + 2 {
            add_in(&d, &image(i)).unwrap();
        }
        let all = read(&d);
        assert_eq!((all.len(), &all[0], &all[MOST - 1]), (MOST, &image(2), &image(MOST + 1)));
        // Damaged, it starts over.
        std::fs::write(d.join("images.json"), "{").unwrap();
        assert!(read(&d).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
