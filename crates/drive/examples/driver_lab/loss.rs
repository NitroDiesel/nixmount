//! Losing the service or the disk in the middle of saves and copies. Every
//! pending request must fail soon, nothing may hang, the next session must get
//! the letter back, and the image must hold everything that was flushed.
use super::{
    apps::Mapped,
    decompress, mount,
    view::{delete_points, managed, Mapping, HELLO},
    write::{marker, pattern, walk, Node, Step, CAPTURE},
    FIXTURES,
};
use fscore::{BlockDev, FileDev};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{fs::FileExt, fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{atomic::Ordering, Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const LAB: &str = r"C:\NixMount-Lab";
const ROUNDS: u64 = 4;
/// Far below the 30 seconds after which the driver gives up on a service.
const SOON: Duration = Duration::from_secs(5);

pub(super) fn run() -> io::Result<()> {
    marker()?;
    for (kind, compressed) in FIXTURES {
        for round in 0..ROUNDS {
            killed(kind, round).at(format_args!("{kind} killed service {round}"))?;
        }
        unplugged(kind, compressed).at(format_args!("{kind} detached disk"))?;
    }
    println!("loss checks passed");
    Ok(())
}

fn stamp() -> io::Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos())
}

/// A session in another process, ended without any chance to clean up.
fn killed(kind: &str, round: u64) -> io::Result<()> {
    let id = format!("{:032x}", stamp()?);
    let file = |ext: &str| Path::new(LAB).join(format!("mount-{id}-{kind}-Z-0.{ext}"));
    let mut service = Command::new(std::env::current_exe()?)
        .args(["--lab-session", kind, "Z", &id, "0"])
        .stdout(Stdio::null())
        .spawn()?;
    let result = (|| {
        let start = Instant::now();
        while !file("ready").try_exists()? {
            ensure!(
                service.try_wait()?.is_none() && start.elapsed() < Duration::from_secs(20),
                "the session did not start"
            );
            thread::sleep(Duration::from_millis(50));
        }
        let drive = Mapping::of_session('Z')?;
        let kept = storm(kind, &drive, 150 + round * 230, || service.kill())?;
        let start = Instant::now();
        ensure!(
            fs::read(drive.path("hello.txt")).is_err()
                && fs::read_dir(drive.root()).is_err()
                && File::create(drive.path("late")).is_err(),
            "the letter still works without its service"
        );
        ensure!(start.elapsed() < SOON, "the dead letter is slow");
        Ok(kept)
    })();
    let _ = service.kill();
    service.wait()?;
    let kept = result?;
    ensure!(!file("clean").try_exists()?, "the session ended cleanly");
    recovered(
        kind,
        &format!("loss-{kind}-killed-{round}"),
        &file("img"),
        &kept,
    )?;
    fs::remove_file(file("img"))?;
    fs::remove_file(file("ready"))?;
    // Every other round leaves the dead letter to the next session.
    if round % 2 == 1 {
        delete_points()?;
        ensure!(
            !Path::new(r"Z:\").try_exists()?,
            "the dead letter is still there"
        );
    }
    Ok(())
}

/// The service survives, but the disk with the image does not.
fn unplugged(kind: &str, compressed: &[u8]) -> io::Result<()> {
    let disk = Path::new(LAB).join(format!("loss-{:x}.vhdx", stamp()?));
    let select = format!("select vdisk file=\"{}\"\n", disk.display());
    ensure!(!Path::new(r"L:\").try_exists()?, "L: is in use");
    diskpart(&format!(
        "create vdisk file=\"{}\" maximum=600 type=expandable\n{select}attach vdisk\n\
         create partition primary\nformat fs=ntfs quick\nassign letter=L\n",
        disk.display()
    ))?;
    let path = Path::new(r"L:\image.img");
    let result = (|| {
        let bytes = decompress(compressed)?;
        let dev = FileDev::new_lab_image(path, bytes.len() as u64).map_err(io::Error::other)?;
        dev.write_at(0, &bytes).map_err(io::Error::other)?;
        dev.flush().map_err(io::Error::other)?;
        let fs = mount(kind, Arc::new(dev), true)?;
        let mut kept = None;
        let ended = managed(fs, true, Some('Z'), None, &|_| {}, |drive, _, stopped| {
            kept = Some(storm(kind, drive, 400, || {
                diskpart(&format!("{select}detach vdisk\n"))
            })?);
            let start = Instant::now();
            while !stopped.load(Ordering::Acquire) {
                ensure!(start.elapsed() < SOON, "the service ignores the loss");
                thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        });
        let kept = match (kept, ended) {
            (Some(kept), Err(_)) => kept,
            (None, Err(e)) => return Err(e),
            (_, Ok(_)) => return Err(io::Error::other("the loss was not reported")),
        };
        ensure!(
            !Path::new(r"Z:\").try_exists()?,
            "the letter outlived the image"
        );
        diskpart(&format!(
            "{select}attach vdisk\nselect partition 1\nassign letter=L noerr\n"
        ))?;
        recovered(kind, &format!("loss-{kind}-detached"), path, &kept)
    })();
    let detached = diskpart(&format!("{select}detach vdisk noerr\n"));
    result?;
    detached?;
    fs::remove_file(disk)
}

fn diskpart(script: &str) -> io::Result<()> {
    let path = Path::new(LAB).join(format!("diskpart-{:x}.txt", stamp()?));
    fs::write(&path, script)?;
    let out = Command::new(r"C:\Windows\System32\diskpart.exe")
        .arg("/s")
        .arg(&path)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    fs::remove_file(&path)?;
    ensure!(
        out.status.success(),
        "diskpart: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    Ok(())
}

/// What a flush had confirmed when the drive was lost.
#[derive(Default)]
struct Kept {
    files: BTreeMap<String, Vec<u8>>,
    /// The document may already be one version further.
    version: u64,
}

fn document(version: u64) -> Vec<u8> {
    pattern(5000 + version, 20_000 + (version % 7) as usize * 3000)
}

fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Keeps several applications busy, cuts the drive off after `delay`
/// milliseconds and waits for all of them to notice.
fn storm(
    kind: &str,
    drive: &Mapping,
    delay: u64,
    cut: impl FnOnce() -> io::Result<()>,
) -> io::Result<Kept> {
    drive.verify()?;
    let home = drive.path("loss");
    fs::create_dir(&home)?;
    let kept = Mutex::new(Kept::default());
    create(&home.join("document"), &document(0))?;
    let held = File::open(home.join("document"))?;
    let view = {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(home.join("mapped"))?;
        file.set_len(65_536)?;
        Mapped::new(&file, 65_536, true)?
    };
    let bulk = |i: usize| home.join(format!("bulk-{i}"));

    let flushed = || -> io::Result<()> {
        for n in 0u64.. {
            let name = format!("flushed-{n}");
            let data = pattern(n, 1 + (n as usize * 7919) % 90_000);
            create(&home.join(&name), &data)?;
            kept.lock().unwrap().files.insert(name, data);
            // The ext4 fixture is small.
            if let Some(old) = n.checked_sub(12) {
                let old = format!("flushed-{old}");
                kept.lock().unwrap().files.remove(&old);
                fs::remove_file(home.join(old))?;
            }
        }
        Ok(())
    };
    let saves = || -> io::Result<()> {
        let (draft, target) = (home.join("draft"), home.join("saved"));
        create(&target, &document(0))?;
        for version in 1.. {
            create(&draft, &document(version))?;
            fs::rename(&draft, &target)?;
            OpenOptions::new().write(true).open(&target)?.sync_all()?;
            kept.lock().unwrap().version = version;
        }
        Ok(())
    };
    let size = if kind == "ext4" { 1 << 20 } else { 16 << 20 };
    let copies = |i: usize| -> io::Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(bulk(i))?;
        let mut back = vec![0; 1 << 18];
        for n in 0u64.. {
            let part = pattern(n, back.len());
            let at = (n * part.len() as u64) % size;
            file.seek_write(&part, at)?;
            let got = file.seek_read(&mut back, at)?;
            ensure!(back[..got] == part[..], "read back something else");
        }
        Ok(())
    };
    let lists = || -> io::Result<()> {
        loop {
            for entry in fs::read_dir(&home)? {
                entry?;
            }
            // Uncached, so each pass asks the service.
            OpenOptions::new()
                .read(true)
                .custom_flags(0x2000_0000)
                .open(home.join("document"))?
                .metadata()?;
        }
    };
    thread::scope(|scope| {
        let timed = |job: &(dyn Fn() -> io::Result<()> + Sync)| {
            let error = job().expect_err("the job only ends with an error");
            (error, Instant::now())
        };
        let jobs = [
            scope.spawn(move || timed(&flushed)),
            scope.spawn(move || timed(&saves)),
            scope.spawn(move || timed(&|| copies(0))),
            scope.spawn(move || timed(&|| copies(1))),
            scope.spawn(move || timed(&lists)),
        ];
        thread::sleep(Duration::from_millis(delay));
        view.put(100, b"never written back");
        let start = Instant::now();
        cut()?;
        let gone = Instant::now();
        let mut last = Duration::ZERO;
        let mut codes = vec![];
        for (i, job) in jobs.into_iter().enumerate() {
            let (error, ended) = job.join().expect("job panicked");
            ensure!(ended >= start, "job {i} failed before the loss: {error}");
            last = last.max(ended.saturating_duration_since(gone));
            codes.push(error.raw_os_error().unwrap_or(-1));
        }
        ensure!(last < SOON, "a request took {last:?} to fail");
        println!("{kind}: cut off after {delay} ms, all requests failed within {last:?}, codes {codes:?}");
        Ok(())
    })?;
    ensure!(
        held.metadata().is_err(),
        "a file opened before the loss still works"
    );
    let start = Instant::now();
    let flushed = view.flush();
    drop((view, held));
    ensure!(flushed.is_err(), "a mapped change was reported as saved");
    ensure!(start.elapsed() < SOON, "closing a mapped file is slow");
    Ok(kept.into_inner().unwrap())
}

/// Mounts the image the way the next session would and compares it. The
/// state before that is kept for Linux, with the hashes it must find.
fn recovered(kind: &str, name: &str, image: &Path, kept: &Kept) -> io::Result<()> {
    if Path::new(CAPTURE).is_dir() {
        let to = |ext: &str| PathBuf::from(CAPTURE).join(format!("{name}.{ext}"));
        fs::copy(image, to("img"))?;
        let mut list = String::new();
        let mut add = |name: &str, data: &[u8]| {
            let hash: String = Sha256::digest(data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            list += &format!("{hash}  loss/{name}\n");
        };
        for (name, data) in &kept.files {
            add(name, data);
        }
        add("document", &document(0));
        if kept.version > 0 {
            add("saved", &document(kept.version));
            add("saved", &document(kept.version + 1));
        }
        fs::write(to("sha256"), list)?;
    }
    let dev = FileDev::open(image, true).map_err(io::Error::other)?;
    let fs = mount(kind, Arc::new(dev), true)?;
    ensure!(!fs.info().read_only, "{:?}", fs.info().ro_reasons);
    let tree = walk(&*fs)?;
    let holds =
        |name: &str, want: &[u8]| matches!(tree.get(name), Some(Node::File(d)) if d == want);
    ensure!(holds("hello.txt", HELLO), "the fixture changed");
    ensure!(holds("loss/document", &document(0)), "the document changed");
    for (name, data) in &kept.files {
        ensure!(
            holds(&format!("loss/{name}"), data),
            "{name} was flushed and is not there"
        );
    }
    ensure!(
        kept.version == 0
            || [kept.version, kept.version + 1]
                .iter()
                .any(|v| holds("loss/saved", &document(*v))),
        "the saved document is neither version {} nor the next",
        kept.version
    );
    fs.unmount().map_err(io::Error::other)?;
    println!(
        "{name}: recovered, {} flushed files and version {} are intact",
        kept.files.len(),
        kept.version
    );
    Ok(())
}
