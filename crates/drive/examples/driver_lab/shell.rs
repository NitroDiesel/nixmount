//! Copy, rename, move and delete through SHFileOperationW, the Windows Shell's
//! file engine, between a new local temp directory and the writable lab view.
//!
//! Every view path is inside one new directory with a unique name at the root
//! of a fresh exclusive delete-on-close scratch image, every local path inside
//! one new temp directory, and each shell call rechecks the guest marker and
//! the letter first. Targets are checked absent before each call, because the
//! no-prompt flags would answer an overwrite confirmation with yes. Each call
//! runs on its own thread with a deadline, so a dialog that a headless session
//! cannot show fails the step instead of hanging the run. The caller remounts
//! the final image and compares it with the pristine tree plus exactly the
//! model kept here.
use super::{
    view::Mapping,
    write::{create_new, guard, mkdir, on, pattern, reopen, same, Local, Node, Step, Tree, BASE},
};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    ptr,
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Storage::FileSystem::{GetDriveTypeW, FILE_SHARE_READ},
    System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    },
    UI::Shell::{
        SHFileOperationW, FOF_NO_CONNECTED_ELEMENTS, FOF_NO_UI, FOF_RENAMEONCOLLISION, FO_COPY,
        FO_DELETE, FO_MOVE, FO_RENAME, SHFILEOPSTRUCTW,
    },
};

/// The copied file: pattern(SOURCE_SEED, SOURCE), many frames and not a
/// multiple of one.
const SOURCE_SEED: u64 = 30;
const SOURCE: usize = 1024 * 1024 + 4099;
const LEAF_SEED: u64 = 31;
const LEAF: usize = 3 * 4096 + 5;
const MOVER_SEED: u64 = 32;
const MOVER: usize = 2 * 4096 + 1;
const TOP: &[u8] = b"top of a tree copied by the Windows Shell\n";
const CHILD: &[u8] = b"child of a directory moved in by the Windows Shell\n";
const DOOMED: &[u8] = b"deleted by the Windows Shell\n";
const HELD: &[u8] = b"held open while the Windows Shell deletes it\n";

/// No progress, confirmation, error or new-directory UI, and no companion
/// "_files" elements. Without FOF_ALLOWUNDO a delete is permanent and never
/// reaches a Recycle Bin.
const QUIET: u16 = (FOF_NO_UI | FOF_NO_CONNECTED_ELEMENTS) as u16;
/// Bound on one shell call. A blocked dialog never returns on its own.
const PATIENCE: Duration = Duration::from_secs(120);

/// What SHFileOperationW reported. A nonzero code is a Win32 error or one of
/// the shell's legacy DE_* values, so only zero is interpreted.
struct Outcome {
    code: i32,
    aborted: bool,
}

/// Double-NUL-terminated list of absolute paths without wildcards.
fn list(paths: &[&Path], step: &str) -> io::Result<Vec<u16>> {
    let mut out = vec![];
    for path in paths {
        let text = path.as_os_str().to_string_lossy();
        ensure!(
            path.is_absolute() && !text.starts_with(r"\\") && !text.contains(['*', '?']),
            "{step}: {} is not a plain absolute path",
            path.display()
        );
        out.extend(path.as_os_str().encode_wide());
        out.push(0);
    }
    out.push(0);
    Ok(out)
}

/// One SHFileOperationW call on a new single-threaded apartment, with no
/// owner window and no name mappings. Waits at most PATIENCE: on timeout the
/// thread is left behind and the step fails.
fn shell(
    op: u32,
    from: &[&Path],
    to: Option<&Path>,
    flags: u16,
    step: &str,
) -> io::Result<Outcome> {
    ensure!(!from.is_empty(), "{step}: no source");
    let from = list(from, step)?;
    let to = to.map(|t| list(&[t], step)).transpose()?;
    let (done, outcome) = mpsc::channel();
    thread::Builder::new()
        .name("shell file operation".into())
        .spawn(move || {
            // SAFETY: a new thread, so this apartment is its own.
            let com = unsafe {
                CoInitializeEx(
                    ptr::null(),
                    (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                )
            };
            let mut request = SHFILEOPSTRUCTW {
                wFunc: op,
                pFrom: from.as_ptr(),
                pTo: to.as_ref().map_or(ptr::null(), |t| t.as_ptr()),
                fFlags: flags,
                ..Default::default()
            };
            // SAFETY: both lists are double-NUL-terminated and outlive the
            // call. No window and no name mapping handle are involved.
            let code = unsafe { SHFileOperationW(&mut request) };
            let aborted = request.fAnyOperationsAborted != 0;
            if com >= 0 {
                // SAFETY: balances the successful CoInitializeEx above.
                unsafe { CoUninitialize() };
            }
            let _ = done.send(Outcome { code, aborted });
        })
        .at(format_args!("{step}: start the shell thread"))?;
    outcome.recv_timeout(PATIENCE).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{step}: no result after {PATIENCE:?}, the shell is probably waiting on a dialog this session cannot show"
            ),
        ),
        mpsc::RecvTimeoutError::Disconnected => {
            io::Error::other(format!("{step}: the shell thread ended without a result"))
        }
    })
}

/// Slash-separated, no empty, dot or drive components.
fn clean(rel: &str) -> bool {
    !rel.split('/')
        .any(|c| c.is_empty() || c == "." || c == ".." || c.contains(['\\', ':', '*', '?']))
}

fn last(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Everything below `path`, contents included, keyed relative to it.
fn tree_at(path: &Path, what: &str) -> io::Result<Tree> {
    let mut tree = Tree::new();
    let mut pending = vec![(path.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let step = format!("{what}: list {}", dir.display());
        for entry in fs::read_dir(&dir).at(&step)? {
            let entry = entry.at(&step)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let kind = entry.file_type().at(&step)?;
            let node = if kind.is_dir() {
                pending.push((entry.path(), rel.clone()));
                Node::Dir
            } else if kind.is_file() {
                Node::File(fs::read(entry.path()).at(format_args!("{what}: read {rel}"))?)
            } else {
                return Err(io::Error::other(format!("{what}: {rel} is a {kind:?}")));
            };
            tree.insert(rel, node);
        }
    }
    Ok(tree)
}

fn compare(got: &Tree, want: &Tree, what: &str) -> io::Result<()> {
    let mut problems = vec![];
    for (rel, node) in want {
        match (got.get(rel), node) {
            (None, _) => problems.push(format!("{rel} is missing")),
            (Some(Node::File(g)), Node::File(w)) if g != w => problems.push(format!(
                "{rel}: {} bytes where {} were expected",
                g.len(),
                w.len()
            )),
            (Some(g), w) if g != w => problems.push(format!("{rel} has the wrong kind")),
            _ => {}
        }
    }
    for rel in got.keys().filter(|r| !want.contains_key(*r)) {
        problems.push(format!("{rel} is unexpected"));
    }
    ensure!(problems.is_empty(), "{what}: {}", problems.join("; "));
    Ok(())
}

/// The tree copied in, then renamed, moved within the view and moved out.
fn tree_model() -> Tree {
    Tree::from([
        ("empty".to_owned(), Node::Dir),
        ("sub".to_owned(), Node::Dir),
        (
            "sub/leaf.bin".to_owned(),
            Node::File(pattern(LEAF_SEED, LEAF)),
        ),
        ("top.txt".to_owned(), Node::File(TOP.to_vec())),
    ])
}

/// The directory moved into the view, kept to the end.
fn mover_dir_model() -> Tree {
    Tree::from([("child.txt".to_owned(), Node::File(CHILD.to_vec()))])
}

/// The view model of this test tree, as in namespace.rs, plus the local
/// directory. `added` holds what exists now on the view, `touched` every view
/// path that ever existed.
struct Sh<'a> {
    drive: &'a Mapping,
    root: String,
    local: Local,
    added: &'a mut Tree,
    touched: BTreeSet<String>,
}

pub(super) fn checks(name: &str, drive: &Mapping, added: &mut Tree) -> io::Result<()> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let local = Local::new("shell")?;
    ensure!(
        !local.dir.starts_with(drive.root()),
        "the local temp directory {} is on the lab view",
        local.dir.display()
    );
    let mut sh = Sh {
        drive,
        root: format!("{BASE}-shell-{stamp:x}-{:x}", std::process::id()),
        local,
        added,
        touched: BTreeSet::new(),
    };
    // create_dir refuses an existing name, so nothing already there is used.
    let letter = list(&[&drive.root()], "drive type")?;
    // SAFETY: NUL-terminated root path.
    let kind = unsafe { GetDriveTypeW(letter.as_ptr()) };
    ensure!(kind == 3, "drive type {kind}, not DRIVE_FIXED");
    guard(drive, "shell root")?;
    ensure!(fs::metadata(drive.root())?.is_dir(), "missing shell root");
    let root = sh.root.clone();
    sh.dir(&root)?;
    println!(
        "{name}: shell test tree /{root}, local {}",
        sh.local.dir.display()
    );
    sh.seed()?;
    sh.copy_in()?;
    sh.collision()?;
    sh.copy_out()?;
    sh.rename()?;
    sh.move_within()?;
    sh.move_in()?;
    sh.move_out()?;
    sh.delete()?;
    sh.delete_held()?;
    sh.delete_missing()?;
    // The shell prepares a recycle bin on every fixed drive, even though the
    // deletions above did not use it.
    let bin = drive.root().join("$RECYCLE.BIN");
    if bin.try_exists()? {
        guard(drive, "remove the recycle bin")?;
        fs::remove_dir_all(bin).at("remove the recycle bin")?;
    }
    sh.matches(&root, "final shell tree")?;
    sh.report(name);
    println!("shell checks passed through {}", drive.root().display());
    Ok(())
}

impl Sh<'_> {
    fn rel(&self, name: &str) -> String {
        format!("{}/{name}", self.root)
    }

    /// The view path of `rel`. Refuses anything outside the test tree.
    fn at(&self, rel: &str) -> io::Result<PathBuf> {
        let below = rel
            .strip_prefix(self.root.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        ensure!(
            below && clean(rel),
            "refusing {rel}: outside the test tree /{}",
            self.root
        );
        Ok(on(self.drive, rel))
    }

    /// The local path of `rel`. Refuses anything outside the local directory.
    fn local_at(&self, rel: &str) -> io::Result<PathBuf> {
        ensure!(clean(rel), "refusing local {rel}");
        Ok(self.local.dir.join(rel.replace('/', "\\")))
    }

    /// Records a local path that does not exist yet for removal.
    fn local_fresh(&mut self, rel: &str) -> io::Result<PathBuf> {
        self.local_at(rel)?;
        self.local.fresh(&rel.replace('/', "\\"))
    }

    fn local_dir(&mut self, rel: &str) -> io::Result<PathBuf> {
        let path = self.local_fresh(rel)?;
        fs::create_dir(&path).at(format_args!("create local {rel}"))?;
        Ok(path)
    }

    fn local_file(&mut self, rel: &str, data: &[u8]) -> io::Result<()> {
        let path = self.local_fresh(rel)?;
        let step = format!("create local {rel}");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .at(&step)?;
        f.write_all(data).at(&step)?;
        f.sync_all().at(&step)
    }

    /// `tree` below a new local directory `rel`.
    fn local_tree(&mut self, rel: &str, tree: &Tree) -> io::Result<()> {
        self.local_dir(rel)?;
        // Map order puts every directory before its children.
        for (below, node) in tree {
            let path = format!("{rel}/{below}");
            match node {
                Node::Dir => drop(self.local_dir(&path)?),
                Node::File(data) => self.local_file(&path, data)?,
                _ => unreachable!("local trees hold files and directories"),
            }
        }
        Ok(())
    }

    /// Records every path a shell copy or move will create below `dest`, so
    /// cleanup finds them and none of them exists beforehand.
    fn local_expect(&mut self, dest: &str, tree: &Tree) -> io::Result<()> {
        for rel in tree.keys() {
            self.local_fresh(&format!("{dest}/{rel}"))?;
        }
        Ok(())
    }

    fn local_gone(&self, rel: &str, step: &str) -> io::Result<()> {
        match fs::symlink_metadata(self.local_at(rel)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(io::Error::other(format!(
                "{step}: local {rel} still exists"
            ))),
            Err(e) => Err(e).at(format_args!("{step}: local {rel}")),
        }
    }

    fn add(&mut self, rel: &str, node: Node) {
        self.added.insert(rel.to_owned(), node);
        self.touched.insert(rel.to_owned());
    }

    /// `tree` below `rel`, and `rel` itself as a directory.
    fn graft(&mut self, rel: &str, tree: &Tree) {
        self.add(rel, Node::Dir);
        for (below, node) in tree {
            self.add(&format!("{rel}/{below}"), node.clone());
        }
    }

    fn dir(&mut self, rel: &str) -> io::Result<()> {
        self.at(rel)?;
        mkdir(self.drive, rel, self.added)?;
        self.touched.insert(rel.to_owned());
        Ok(())
    }

    /// A new view file written through std, closed and read back.
    fn file(&mut self, rel: &str, data: &[u8]) -> io::Result<()> {
        self.at(rel)?;
        let mut f = create_new(self.drive, rel)?;
        f.write_all(data).at(format_args!("write {rel}"))?;
        f.sync_all().at(format_args!("flush {rel}"))?;
        drop(f);
        reopen(self.drive, rel, data, "create")?;
        self.add(rel, Node::File(data.to_vec()));
        Ok(())
    }

    fn gone(&self, rel: &str, step: &str) -> io::Result<()> {
        match fs::symlink_metadata(self.at(rel)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(io::Error::other(format!("{step}: {rel} still exists"))),
            Err(e) => Err(e).at(format_args!("{step}: {rel} is neither present nor missing")),
        }
    }

    fn is_dir(&self, rel: &str, step: &str) -> io::Result<()> {
        ensure!(
            self.added.get(rel) == Some(&Node::Dir)
                && fs::metadata(self.at(rel)?).at(step)?.is_dir(),
            "{step}: {rel} is not a modelled directory"
        );
        Ok(())
    }

    /// The model below `rel`, keyed relative to it.
    fn expected(&self, rel: &str) -> Tree {
        let below = format!("{rel}/");
        self.added
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(&below)?.to_owned(), v.clone())))
            .collect()
    }

    /// Takes `rel` and everything below it out of the model.
    fn take(&mut self, rel: &str) -> Tree {
        let tree = self.expected(rel);
        for below in tree.keys() {
            self.added.remove(&format!("{rel}/{below}"));
        }
        self.added.remove(rel);
        tree
    }

    /// The view below `rel` matches the model exactly, contents included.
    fn matches(&self, rel: &str, step: &str) -> io::Result<()> {
        let got = tree_at(&self.at(rel)?, step)?;
        compare(&got, &self.expected(rel), &format!("{step}: view /{rel}"))
    }

    /// One shell call that must succeed without aborting anything.
    fn run(
        &self,
        op: u32,
        from: &[&Path],
        to: Option<&Path>,
        flags: u16,
        step: &str,
    ) -> io::Result<()> {
        guard(self.drive, step)?;
        let Outcome { code, aborted } = shell(op, from, to, flags, step)?;
        ensure!(
            code == 0 && !aborted,
            "{step}: SHFileOperationW returned {code:#x}, aborted={aborted}"
        );
        Ok(())
    }

    /// One shell call that must fail, and return rather than prompt.
    fn refuse(&self, op: u32, from: &[&Path], step: &str) -> io::Result<()> {
        guard(self.drive, step)?;
        let Outcome { code, aborted } = shell(op, from, None, QUIET, step)?;
        ensure!(code != 0 || aborted, "{step}: succeeded, must be refused");
        println!("{step} refused without a prompt: code {code:#x}, aborted={aborted}");
        Ok(())
    }

    /// Local sources: a multi-frame file, a tree with an empty directory, and
    /// a file and a directory to move in.
    fn seed(&mut self) -> io::Result<()> {
        self.local_dir("src")?;
        self.local_file("src/source.bin", &pattern(SOURCE_SEED, SOURCE))?;
        self.local_tree("src/tree", &tree_model())?;
        self.local_file("src/mover.bin", &pattern(MOVER_SEED, MOVER))?;
        self.local_tree("src/mover-dir", &mover_dir_model())
    }

    /// A file and a tree in one call into a new view directory. The copy keeps
    /// the source's last write time, as CopyFileExW does.
    fn copy_in(&mut self) -> io::Result<()> {
        let step = "shell copy of a file and a tree into the view";
        let into = self.rel("in");
        self.dir(&into)?;
        let (file, tree) = (self.local_at("src/source.bin")?, self.local_at("src/tree")?);
        self.gone(&format!("{into}/source.bin"), step)?;
        self.gone(&format!("{into}/tree"), step)?;
        self.run(
            FO_COPY,
            &[&file, &tree],
            Some(&self.at(&into)?),
            QUIET,
            step,
        )?;
        self.add(
            &format!("{into}/source.bin"),
            Node::File(pattern(SOURCE_SEED, SOURCE)),
        );
        self.graft(&format!("{into}/tree"), &tree_model());
        self.matches(&into, step)?;
        let local_time = fs::metadata(&file).at(step)?.modified().at(step)?;
        let view_time = fs::metadata(self.at(&format!("{into}/source.bin"))?)
            .at(step)?
            .modified()
            .at(step)?;
        ensure!(
            local_time == view_time,
            "{step}: last write time {view_time:?} on the view, {local_time:?} at the source"
        );
        println!("shell copy into the view passed");
        Ok(())
    }

    /// The same file again with FOF_RENAMEONCOLLISION: the existing copy must
    /// survive and exactly one new name must appear. The shell picks the name.
    fn collision(&mut self) -> io::Result<()> {
        let step = "shell copy onto an existing name with rename on collision";
        let into = self.rel("in");
        let before = self.expected(&into);
        let file = self.local_at("src/source.bin")?;
        self.run(
            FO_COPY,
            &[&file],
            Some(&self.at(&into)?),
            QUIET | FOF_RENAMEONCOLLISION as u16,
            step,
        )?;
        let got = tree_at(&self.at(&into)?, step)?;
        let new: Vec<_> = got.keys().filter(|k| !before.contains_key(*k)).collect();
        ensure!(
            new.len() == 1 && !new[0].contains('/'),
            "{step}: new entries {new:?}, expected one file"
        );
        let new = format!("{into}/{}", new[0]);
        println!("{step}: the shell named the copy /{new}");
        self.add(&new, Node::File(pattern(SOURCE_SEED, SOURCE)));
        // The original is checked by content here too.
        self.matches(&into, step)?;
        println!("shell rename on collision kept the existing file");
        Ok(())
    }

    /// The whole view directory out into a new local directory.
    fn copy_out(&mut self) -> io::Result<()> {
        let step = "shell copy of a tree out of the view";
        let into = self.rel("in");
        let mut want = Tree::from([("in".to_owned(), Node::Dir)]);
        want.extend(
            self.expected(&into)
                .into_iter()
                .map(|(k, v)| (format!("in/{k}"), v)),
        );
        let out = self.local_dir("out")?;
        self.local_expect("out", &want)?;
        self.run(FO_COPY, &[&self.at(&into)?], Some(&out), QUIET, step)?;
        compare(&tree_at(&out, step)?, &want, &format!("{step}: local out"))?;
        self.matches(&into, step)?;
        println!("shell copy out of the view passed");
        Ok(())
    }

    /// FO_RENAME of `from` to the free sibling `to`, then the model follows.
    fn rename_one(&mut self, from: &str, to: &str, step: &str) -> io::Result<()> {
        ensure!(
            self.added.contains_key(from) && !self.added.contains_key(to),
            "{step}: the model expects {from} present and {to} free"
        );
        self.gone(to, step)?;
        self.run(
            FO_RENAME,
            &[&self.at(from)?],
            Some(&self.at(to)?),
            QUIET,
            step,
        )?;
        self.gone(from, step)?;
        let node = self.added[from].clone();
        let tree = self.take(from);
        match node {
            Node::Dir => self.graft(to, &tree),
            node => self.add(to, node),
        }
        Ok(())
    }

    fn rename(&mut self) -> io::Result<()> {
        let into = self.rel("in");
        self.rename_one(
            &format!("{into}/source.bin"),
            &format!("{into}/renamed.bin"),
            "shell rename of a file",
        )?;
        self.rename_one(
            &format!("{into}/tree"),
            &format!("{into}/tree-renamed"),
            "shell rename of a directory with children",
        )?;
        self.matches(&into, "shell rename")?;
        println!("shell rename of a file and a directory passed");
        Ok(())
    }

    /// A file and a directory in one call into another view directory.
    fn move_within(&mut self) -> io::Result<()> {
        let step = "shell move of a file and a tree within the view";
        let (into, dest) = (self.rel("in"), self.rel("moved"));
        self.dir(&dest)?;
        let sources = [
            format!("{into}/renamed.bin"),
            format!("{into}/tree-renamed"),
        ];
        let mut paths = vec![];
        for rel in &sources {
            ensure!(
                self.added.contains_key(rel),
                "{step}: {rel} is not modelled"
            );
            self.gone(&format!("{dest}/{}", last(rel)), step)?;
            paths.push(self.at(rel)?);
        }
        let from: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
        self.run(FO_MOVE, &from, Some(&self.at(&dest)?), QUIET, step)?;
        for rel in &sources {
            self.gone(rel, step)?;
            let node = self.added[rel].clone();
            let tree = self.take(rel);
            let to = format!("{dest}/{}", last(rel));
            match node {
                Node::Dir => self.graft(&to, &tree),
                node => self.add(&to, node),
            }
        }
        self.matches(&into, step)?;
        self.matches(&dest, step)?;
        println!("shell move within the view passed");
        Ok(())
    }

    /// Across volumes the shell copies, then deletes the local sources.
    fn move_in(&mut self) -> io::Result<()> {
        let step = "shell move of a file and a directory into the view";
        let dest = self.rel("moved");
        self.is_dir(&dest, step)?;
        self.gone(&format!("{dest}/mover.bin"), step)?;
        self.gone(&format!("{dest}/mover-dir"), step)?;
        let (file, dir) = (
            self.local_at("src/mover.bin")?,
            self.local_at("src/mover-dir")?,
        );
        self.run(FO_MOVE, &[&file, &dir], Some(&self.at(&dest)?), QUIET, step)?;
        self.local_gone("src/mover.bin", step)?;
        self.local_gone("src/mover-dir", step)?;
        self.add(
            &format!("{dest}/mover.bin"),
            Node::File(pattern(MOVER_SEED, MOVER)),
        );
        self.graft(&format!("{dest}/mover-dir"), &mover_dir_model());
        self.matches(&dest, step)?;
        println!("shell move into the view passed");
        Ok(())
    }

    /// Across volumes the shell copies, then deletes the tree on the view.
    fn move_out(&mut self) -> io::Result<()> {
        let step = "shell move of a tree out of the view";
        let dest = self.rel("moved");
        let rel = format!("{dest}/tree-renamed");
        self.is_dir(&rel, step)?;
        let mut want = Tree::from([("tree-renamed".to_owned(), Node::Dir)]);
        want.extend(
            self.expected(&rel)
                .into_iter()
                .map(|(k, v)| (format!("tree-renamed/{k}"), v)),
        );
        let back = self.local_dir("back")?;
        self.local_expect("back", &want)?;
        self.run(FO_MOVE, &[&self.at(&rel)?], Some(&back), QUIET, step)?;
        self.gone(&rel, step)?;
        self.take(&rel);
        compare(
            &tree_at(&back, step)?,
            &want,
            &format!("{step}: local back"),
        )?;
        self.matches(&dest, step)?;
        println!("shell move out of the view passed");
        Ok(())
    }

    /// A file and a non-empty tree, permanently, in one call.
    fn delete(&mut self) -> io::Result<()> {
        let step = "shell delete of a file and a tree";
        let (file, dir) = (self.rel("doomed.txt"), self.rel("doomed-dir"));
        self.file(&file, DOOMED)?;
        self.dir(&dir)?;
        self.dir(&format!("{dir}/inner"))?;
        self.file(&format!("{dir}/inner/doomed.txt"), DOOMED)?;
        self.run(
            FO_DELETE,
            &[&self.at(&file)?, &self.at(&dir)?],
            None,
            QUIET,
            step,
        )?;
        self.gone(&file, step)?;
        self.gone(&dir, step)?;
        self.take(&file);
        self.take(&dir);
        self.matches(&self.root.clone(), step)?;
        println!("shell delete passed");
        Ok(())
    }

    /// A handle without delete sharing makes the delete fail, without a
    /// prompt. After it closes the same delete succeeds.
    fn delete_held(&mut self) -> io::Result<()> {
        let rel = self.rel("held.txt");
        self.file(&rel, HELD)?;
        let step = "open without delete sharing";
        guard(self.drive, step)?;
        let mut held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(self.at(&rel)?)
            .at(step)?;
        self.refuse(
            FO_DELETE,
            &[&self.at(&rel)?],
            "shell delete of a file held open",
        )?;
        let mut back = vec![];
        held.read_to_end(&mut back).at("read the held handle")?;
        same(&back, HELD, "held.txt on the held handle")?;
        drop(held);
        reopen(self.drive, &rel, HELD, "after the refused shell delete")?;
        let step = "shell delete after the handle closed";
        self.run(FO_DELETE, &[&self.at(&rel)?], None, QUIET, step)?;
        self.gone(&rel, step)?;
        self.take(&rel);
        println!("shell delete of a held file refused, then passed after close");
        Ok(())
    }

    /// A missing source must fail and return rather than prompt.
    fn delete_missing(&mut self) -> io::Result<()> {
        let step = "shell delete of a missing file";
        let rel = self.rel("missing.txt");
        self.gone(&rel, step)?;
        self.refuse(FO_DELETE, &[&self.at(&rel)?], step)?;
        self.gone(&rel, step)
    }

    /// What a Linux check of the captured image must not find. The capture
    /// lists what it must find.
    fn report(&self, name: &str) {
        println!("{name}: pattern(seed, n) byte i = little-endian byte i%8 of splitmix64((seed<<48) ^ (i/8))");
        println!(
            "{name}: shell files are pattern({SOURCE_SEED}, {SOURCE}), pattern({LEAF_SEED}, {LEAF}) and pattern({MOVER_SEED}, {MOVER})"
        );
        for rel in self.touched.iter().filter(|p| !self.added.contains_key(*p)) {
            println!("{name}: expect no /{rel}");
        }
    }
}
