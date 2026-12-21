//! Standalone image tool. No service, WinFsp, elevation, or raw-device support.
#![forbid(unsafe_code)]
use fscore::{
    part::{probe, FsKind},
    resolve, FileDev, Filesystem, MountOpts,
};
use nixmount_image::{export_inode, image_slice};
use std::{
    io::{self, IsTerminal, Read},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const USAGE: &str = "nixmount-image info|verify IMAGE [--partition N]
nixmount-image ls IMAGE [PATH] [--partition N]
nixmount-image export IMAGE PATH NEW_DESTINATION [--partition N]
LUKS images require the passphrase on the first line of piped standard input.";

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let partition = if args.len() >= 4 && args[args.len() - 2] == "--partition" {
        let n = args.pop().unwrap().parse::<u32>()?;
        args.pop();
        Some(n)
    } else {
        None
    };
    let [cmd, path, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    match (cmd.as_str(), rest.len()) {
        ("info" | "verify", 0) | ("ls", 0..=1) | ("export", 2) => {}
        _ => return Err(USAGE.into()),
    }
    let path = Path::new(path);
    if !path.is_file() {
        return Err("expected a regular image file".into());
    }
    let mut dev = image_slice(Arc::new(FileDev::stable(path, false)?), partition)?;
    if probe(dev.as_ref()) == FsKind::Luks {
        let h = luks::read_header(dev.as_ref())?;
        if io::stdin().is_terminal() {
            return Err("pipe the LUKS passphrase on standard input".into());
        }
        let mut pass = Zeroizing::new(Vec::with_capacity(4096));
        for b in io::stdin().lock().bytes() {
            let b = b?;
            if b == b'\n' {
                break;
            }
            if pass.len() == 4096 {
                return Err("passphrase too long".into());
            }
            pass.push(b);
        }
        if pass.last() == Some(&b'\r') {
            pass.pop();
        }
        let key = h.unlock(dev.as_ref(), &pass)?;
        dev = Arc::new(h.open(dev, &key)?);
    }
    if dev.writable() {
        return Err("expected a read-only handle".into());
    }
    let ro = MountOpts::default();
    let fs: Box<dyn Filesystem> = match probe(dev.as_ref()) {
        FsKind::Ext(_) => Box::new(ext4::Ext4::open(dev, ro)?),
        FsKind::Btrfs => Box::new(btrfs::Btrfs::open(vec![dev], ro)?),
        _ => return Err("expected an ext or Btrfs filesystem".into()),
    };
    match cmd.as_str() {
        "info" => {
            let i = fs.info();
            println!(
                "{} {:?} {} ({} bytes, read-only)",
                i.fs_type, i.label, i.uuid, i.total_bytes
            );
            for note in i.notes {
                println!("{note}")
            }
        }
        "verify" => {
            let r = fs.scrub(&mut |_, _| {})?;
            println!("{} errors", r.error_count);
            for e in r.errors {
                eprintln!("{e}")
            }
            if r.error_count != 0 {
                return Err("verification failed".into());
            }
        }
        "ls" => {
            let dir = resolve(fs.as_ref(), rest.first().map_or("/", String::as_str))?;
            fs.read_dir(dir, 0, &mut |_, e| {
                println!(
                    "{:?} {}",
                    e.kind,
                    String::from_utf8_lossy(&e.name).escape_default()
                );
                true
            })?;
        }
        "export" => {
            let ino = resolve(fs.as_ref(), &rest[0])?;
            let n = export_inode(fs.as_ref(), ino, Path::new(&rest[1]))?;
            println!("Copied {n} files.");
        }
        _ => unreachable!(),
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
