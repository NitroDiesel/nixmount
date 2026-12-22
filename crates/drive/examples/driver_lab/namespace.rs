//! Rename, move and delete through the writable lab view. Every change stays
//! inside one new directory with a unique name at the root of a fresh
//! exclusive delete-on-close scratch image, and every by-name step rechecks the
//! guest marker and the letter first. The caller remounts the final image and
//! compares it with the pristine tree plus exactly the model kept here.
use super::{
    view::Mapping,
    write::{create_new, fnv, guard, mkdir, on, pattern, reopen, same, Node, Step, Tree, BASE},
};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY, ERROR_SHARING_VIOLATION,
    },
    Storage::FileSystem::{MoveFileExW, FILE_SHARE_READ},
};

/// The file kept after the cross-directory move: pattern(MOVED_SEED, MOVED).
/// Not a multiple of a 4 KiB block.
const MOVED_SEED: u64 = 20;
const MOVED: usize = 3 * 4096 + 777;
const RENAMED: &[u8] = b"renamed through the NixMount lab view\n";
const REUSED: &[u8] = b"created under a name that was renamed away\n";
const CHILD: &[u8] = b"child of a renamed directory\n";
const LEAF: &[u8] = b"leaf below a renamed directory\n";
const KEEP_SOURCE: &[u8] = b"rename source that must survive a refused replace\n";
const KEEP_TARGET: &[u8] = b"rename target that must survive a refused replace\n";
const DOOMED: &[u8] = b"deleted through the NixMount lab view\n";
const SHARED: &[u8] = b"held open without delete sharing\n";
const AGAIN: &[u8] = b"created again after a delete\n";

/// The test tree and its model. `added` holds what exists now, `touched`
/// every path that ever existed, so the difference is what must be gone.
struct Ns<'a> {
    drive: &'a Mapping,
    root: String,
    added: &'a mut Tree,
    touched: BTreeSet<String>,
}

pub(super) fn checks(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let mut ns = Ns {
        drive,
        root: format!("{BASE}-ns-{stamp:x}-{:x}", std::process::id()),
        added,
        touched: BTreeSet::new(),
    };
    // create_dir refuses an existing name, so nothing already there is used.
    let root = ns.root.clone();
    ns.dir(&root)?;
    println!("{name}: namespace test tree /{root}");
    ns.rename_file()?;
    ns.move_across()?;
    ns.rename_dir()?;
    ns.replace()?;
    ns.cancel_delete()?;
    ns.delete_file()?;
    ns.remove_dirs()?;
    ns.sharing()?;
    ns.listings()?;
    ns.report(name);
    println!("namespace checks passed through {}", drive.root().display());
    Ok(())
}

/// The call must fail with exactly this Win32 error.
fn refused<T>(result: io::Result<T>, code: u32, step: &str) -> io::Result<()> {
    match result {
        Ok(_) => Err(io::Error::other(format!(
            "{step}: succeeded, must be refused"
        ))),
        Err(e) if e.raw_os_error() == Some(code as i32) => {
            println!("{step} refused: {e}");
            Ok(())
        }
        Err(e) => Err(e).at(format_args!("{step}: refused, but not with os code {code}")),
    }
}

/// MoveFileExW without MOVEFILE_REPLACE_EXISTING.
fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain([0]).collect() };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: NUL-terminated paths that outlive the call.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Ns<'_> {
    fn rel(&self, name: &str) -> String {
        format!("{}/{name}", self.root)
    }

    /// The path of `rel` on the verified letter. Refuses anything that is not
    /// the test root or below it.
    fn at(&self, rel: &str) -> io::Result<PathBuf> {
        let below = rel
            .strip_prefix(self.root.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        let clean = !rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == ".." || c.contains(['\\', ':']));
        if !(below && clean) {
            return Err(io::Error::other(format!(
                "refusing {rel}: outside the test tree /{}",
                self.root
            )));
        }
        Ok(on(self.drive, rel))
    }

    /// `at`, after rechecking the marker and the letter.
    fn guarded(&self, rel: &str, step: &str) -> io::Result<PathBuf> {
        let path = self.at(rel)?;
        guard(self.drive, step)?;
        Ok(path)
    }

    fn dir(&mut self, rel: &str) -> io::Result<()> {
        self.at(rel)?;
        mkdir(self.drive, rel, self.added)?;
        self.touched.insert(rel.to_owned());
        Ok(())
    }

    /// A new file with `data`, closed and read back on a fresh open.
    fn file(&mut self, rel: &str, data: &[u8]) -> io::Result<()> {
        self.at(rel)?;
        let mut f = create_new(self.drive, rel)?;
        f.write_all(data).at(format_args!("write {rel}"))?;
        f.sync_all().at(format_args!("flush {rel}"))?;
        drop(f);
        reopen(self.drive, rel, data, "create")?;
        self.added.insert(rel.to_owned(), Node::File(data.to_vec()));
        self.touched.insert(rel.to_owned());
        Ok(())
    }

    /// The entry matches the model.
    fn holds(&self, rel: &str, step: &str) -> io::Result<()> {
        match self.added.get(rel) {
            Some(Node::File(data)) => reopen(self.drive, rel, data, step),
            Some(Node::Dir) => {
                ensure!(
                    fs::metadata(self.at(rel)?)
                        .at(format_args!("{step}: {rel}"))?
                        .is_dir(),
                    "{step}: {rel} is not a directory"
                );
                Ok(())
            }
            _ => Err(io::Error::other(format!("{step}: {rel} is not modelled"))),
        }
    }

    fn gone(&self, rel: &str, step: &str) -> io::Result<()> {
        match fs::symlink_metadata(self.at(rel)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(io::Error::other(format!("{step}: {rel} still exists"))),
            Err(e) => Err(e).at(format_args!("{step}: {rel} is neither present nor missing")),
        }
    }

    /// The model entry and everything below it.
    fn subtree(&self, rel: &str) -> Vec<String> {
        let below = format!("{rel}/");
        self.added
            .keys()
            .filter(|k| *k == rel || k.starts_with(&below))
            .cloned()
            .collect()
    }

    /// std::fs::rename to a name that does not exist. The old name must be gone
    /// and everything that moved must read back at its new name.
    fn rename(&mut self, from: &str, to: &str, step: &str) -> io::Result<()> {
        ensure!(
            self.added.contains_key(from) && !self.added.contains_key(to),
            "{step}: the model expects {from} present and {to} free"
        );
        let target = self.at(to)?;
        let source = self.guarded(from, step)?;
        self.gone(to, step)?;
        fs::rename(&source, &target).at(step)?;
        self.gone(from, step)?;
        for old in self.subtree(from) {
            let node = self.added.remove(&old).expect("listed above");
            let new = format!("{to}{}", &old[from.len()..]);
            self.added.insert(new.clone(), node);
            self.touched.insert(new.clone());
            self.holds(&new, step)?;
        }
        Ok(())
    }

    /// remove_file or remove_dir by the modelled kind. Must succeed.
    fn remove(&mut self, rel: &str, step: &str) -> io::Result<()> {
        ensure!(
            self.subtree(rel) == [rel],
            "{step}: the model has entries below {rel}"
        );
        let path = self.guarded(rel, step)?;
        match self.added.get(rel) {
            Some(Node::File(_)) => fs::remove_file(path).at(step)?,
            Some(Node::Dir) => fs::remove_dir(path).at(step)?,
            _ => return Err(io::Error::other(format!("{step}: {rel} is not modelled"))),
        }
        self.gone(rel, step)?;
        self.added.remove(rel);
        Ok(())
    }

    /// Rename in place, then reuse the old name for a new file.
    fn rename_file(&mut self) -> io::Result<()> {
        let (a, b) = (self.rel("name-a.txt"), self.rel("name-b.txt"));
        self.file(&a, RENAMED)?;
        // Both spellings open the same file, so only a listing tells them apart.
        let mixed = self.rel("NAME-A.txt");
        let step = "case-only rename";
        fs::rename(self.guarded(&a, step)?, self.at(&mixed)?).at(step)?;
        let node = self.added.remove(&a).expect("just created");
        self.added.insert(mixed.clone(), node);
        self.touched.insert(mixed.clone());
        self.listing(&self.root.clone())?;
        reopen(self.drive, &a, RENAMED, step)?;
        self.rename(&mixed, &b, "rename a file")?;
        self.file(&a, REUSED)?;
        self.holds(&b, "after reusing the old name")?;
        println!("file rename and reuse of the old name passed");
        Ok(())
    }

    /// Move a file from one directory to another. It stays to the end.
    fn move_across(&mut self) -> io::Result<()> {
        let (from, to) = (self.rel("from"), self.rel("to"));
        self.dir(&from)?;
        self.dir(&to)?;
        let data = pattern(MOVED_SEED, MOVED);
        self.file(&format!("{from}/moved.bin"), &data)?;
        self.rename(
            &format!("{from}/moved.bin"),
            &format!("{to}/moved.bin"),
            "move between directories",
        )?;
        self.listing(&from)?;
        self.listing(&to)?;
        println!("move between directories passed");
        Ok(())
    }

    /// A directory with a file and a subdirectory, renamed as a whole.
    fn rename_dir(&mut self) -> io::Result<()> {
        let (old, new) = (self.rel("olddir"), self.rel("newdir"));
        self.dir(&old)?;
        self.file(&format!("{old}/child.txt"), CHILD)?;
        self.dir(&format!("{old}/sub"))?;
        self.file(&format!("{old}/sub/leaf.txt"), LEAF)?;
        self.rename(&old, &new, "rename a directory with children")?;
        self.listing(&new)?;
        self.listing(&format!("{new}/sub"))?;
        println!("directory rename with children passed");
        Ok(())
    }

    /// A save must preserve both names on refusal. A closed destination
    /// may be replaced only when the caller requested that behavior.
    fn replace(&mut self) -> io::Result<()> {
        let (a, b) = (self.rel("keep-source.txt"), self.rel("keep-target.txt"));
        self.file(&a, KEEP_SOURCE)?;
        self.file(&b, KEEP_TARGET)?;
        let step = "std::fs::rename over an open file";
        let target = self.at(&b)?;
        let mut reader = fs::File::open(&target)?;
        refused(
            fs::rename(self.guarded(&a, step)?, &target),
            ERROR_SHARING_VIOLATION,
            step,
        )?;
        let mut previous = Vec::new();
        reader.read_to_end(&mut previous)?;
        same(&previous, KEEP_TARGET, step)?;
        drop(reader);
        self.holds(&a, step)?;
        self.holds(&b, step)?;
        let step = "MoveFileExW without replace over an existing file";
        refused(
            move_no_replace(&self.guarded(&a, step)?, &target),
            ERROR_ALREADY_EXISTS,
            step,
        )?;
        self.holds(&a, step)?;
        self.holds(&b, step)?;
        println!("refused replacement kept both files");

        let saved = self.rel("saved.txt");
        self.file(&saved, b"previous version\n")?;
        for (draft, bytes) in [
            ("save.tmp", b"first revision\n".as_slice()),
            (
                "from/save.tmp",
                b"second revision after replacement\n".as_slice(),
            ),
        ] {
            let source = self.rel(draft);
            self.file(&source, bytes)?;
            let to = self.at(&saved)?;
            fs::rename(self.guarded(&source, "save by rename")?, to).at("save by rename")?;
            self.gone(&source, "save by rename")?;
            let moved = self.added.remove(&source).expect("just created");
            self.added.insert(saved.clone(), moved);
            self.holds(&saved, "replacement contents")?;
        }
        println!("same-directory and cross-directory file replacement passed");
        Ok(())
    }

    fn cancel_delete(&mut self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, FileStandardInfo, GetFileInformationByHandleEx,
            SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO, FILE_READ_ATTRIBUTES,
            FILE_STANDARD_INFO,
        };
        let rel = self.rel("cancel.txt");
        self.file(&rel, DOOMED)?;
        let path = self.guarded(&rel, "open for delete cancellation")?;
        let f = fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .open(&path)?;
        for pending in [true, false] {
            let mark = FILE_DISPOSITION_INFO {
                DeleteFile: pending,
            };
            let mut info = FILE_STANDARD_INFO::default();
            // SAFETY: The live file owns this handle. Both buffers use the
            // matching Win32 layout and remain valid until the calls return.
            unsafe {
                if SetFileInformationByHandle(
                    f.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const mark).cast(),
                    size_of_val(&mark) as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error()).at("change delete disposition");
                }
                if GetFileInformationByHandleEx(
                    f.as_raw_handle(),
                    FileStandardInfo,
                    (&raw mut info).cast(),
                    size_of_val(&info) as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error()).at("query delete disposition");
                }
            }
            ensure!(info.DeletePending == pending, "wrong delete-pending state");
            if pending {
                ensure!(fs::File::open(&path).is_err(), "reopened a pending delete");
            }
        }
        drop(f);
        self.holds(&rel, "canceled delete kept content")?;
        self.remove(&rel, "remove after cancellation")?;
        println!("delete pending, blocked reopen and cancellation passed");
        Ok(())
    }

    fn delete_file(&mut self) -> io::Result<()> {
        let doomed = self.rel("doomed.txt");
        self.file(&doomed, DOOMED)?;
        self.remove(&doomed, "delete a file")?;
        self.listing(&self.root.clone())?;
        println!("file delete passed");
        Ok(())
    }

    /// A non-empty directory stays with its children. An empty one goes, and
    /// its name can be used again.
    fn remove_dirs(&mut self) -> io::Result<()> {
        let full = self.rel("newdir");
        let step = "remove_dir of a non-empty directory";
        refused(
            fs::remove_dir(self.guarded(&full, step)?),
            ERROR_DIR_NOT_EMPTY,
            step,
        )?;
        for rel in self.subtree(&full) {
            self.holds(&rel, step)?;
        }
        let empty = self.rel("from");
        self.remove(&empty, "remove an empty directory")?;
        self.dir(&empty)?;
        self.listing(&empty)?;
        println!("non-empty directory refusal, empty directory removal and reuse passed");
        Ok(())
    }

    /// An open handle without FILE_SHARE_DELETE blocks delete and rename by
    /// name. After it closes the file deletes and the name takes a new file.
    fn sharing(&mut self) -> io::Result<()> {
        let rel = self.rel("shared.txt");
        let elsewhere = self.rel("shared-renamed.txt");
        self.file(&rel, SHARED)?;
        let step = "open without delete sharing";
        let mut held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(self.guarded(&rel, step)?)
            .at(step)?;
        let step = "delete while open without delete sharing";
        refused(
            fs::remove_file(self.guarded(&rel, step)?),
            ERROR_SHARING_VIOLATION,
            step,
        )?;
        let step = "rename while open without delete sharing";
        let target = self.at(&elsewhere)?;
        refused(
            fs::rename(self.guarded(&rel, step)?, target),
            ERROR_SHARING_VIOLATION,
            step,
        )?;
        self.gone(&elsewhere, step)?;
        let mut back = vec![];
        held.read_to_end(&mut back).at("read the held handle")?;
        same(&back, SHARED, "shared.txt on the held handle")?;
        drop(held);
        self.holds(&rel, "after the held handle closed")?;
        // A reader that shares delete keeps the file until it is done.
        let mut reader = fs::File::open(self.at(&rel)?)?;
        let step = "delete while another handle shares delete";
        fs::remove_file(self.guarded(&rel, step)?).at(step)?;
        refused(fs::File::open(self.at(&rel)?), ERROR_ACCESS_DENIED, step)?;
        let mut back = vec![];
        reader.read_to_end(&mut back).at(step)?;
        same(&back, SHARED, "shared.txt after its deletion")?;
        drop(reader);
        self.gone(&rel, step)?;
        self.added.remove(&rel);
        self.file(&rel, AGAIN)?;
        println!("sharing refusals, delete after close and name reuse passed");
        Ok(())
    }

    /// The directory lists exactly its modelled children.
    fn listing(&self, dir: &str) -> io::Result<()> {
        let step = format!("list {dir}");
        let mut listed: Vec<_> = fs::read_dir(self.at(dir)?)
            .at(&step)?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<_>>()
            .at(&step)?;
        listed.sort_unstable();
        let below = format!("{dir}/");
        let expected: Vec<_> = self
            .added
            .keys()
            .filter_map(|p| p.strip_prefix(&below))
            .filter(|p| !p.contains('/'))
            .map(str::to_owned)
            .collect();
        ensure!(
            listed == expected,
            "{dir} lists {listed:?}, expected {expected:?}"
        );
        Ok(())
    }

    fn listings(&self) -> io::Result<()> {
        for (rel, node) in self.added.iter() {
            if *node == Node::Dir {
                self.listing(rel)?;
            }
        }
        Ok(())
    }

    /// What a Linux check of the captured image must find, and must not.
    fn report(&self, name: &str) {
        let moved = self.rel("to/moved.bin");
        let data = pattern(MOVED_SEED, MOVED);
        println!(
            "{name}: expect /{moved} = pattern({MOVED_SEED}, {MOVED}), {MOVED} bytes, fnv1a64 {:016x}, first 16 bytes {}",
            fnv(&data),
            data[..16].iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        println!("{name}: pattern(seed, n) byte i = little-endian byte i%8 of splitmix64((seed<<48) ^ (i/8))");
        for (rel, node) in self.added.iter() {
            match node {
                Node::File(d) if d.len() < 128 => println!(
                    "{name}: expect /{rel} = {:?} ({} bytes, fnv1a64 {:016x})",
                    String::from_utf8_lossy(d),
                    d.len(),
                    fnv(d)
                ),
                Node::File(d) => println!(
                    "{name}: expect /{rel} {} bytes, fnv1a64 {:016x}",
                    d.len(),
                    fnv(d)
                ),
                _ => println!("{name}: expect /{rel}/"),
            }
        }
        for rel in self.touched.iter().filter(|p| !self.added.contains_key(*p)) {
            println!("{name}: expect no /{rel}");
        }
    }
}
