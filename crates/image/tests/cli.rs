use std::{
    io::Write,
    process::{Command, Stdio},
};
fn tool() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nixmount-image"))
}

#[test]
fn reads_and_exports_without_modifying_or_replacing_files() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["ext4-default", "btrfs-default", "luks2-btrfs"] {
        let file = dir.path().join(format!("{name}.img"));
        {
            let gz = std::fs::File::open(format!("../../tests/fixtures/{name}.img.gz")).unwrap();
            std::io::copy(
                &mut flate2::read::GzDecoder::new(gz),
                &mut std::fs::File::create(&file).unwrap(),
            )
            .unwrap();
        }
        let before = std::fs::read(&file).unwrap();
        let run = |cmd: &str, args: &[&str]| {
            let mut child = tool()
                .current_dir(dir.path())
                .arg(cmd)
                .arg(&file)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if name.starts_with("luks") {
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(b"nixmount\r\n")
                    .unwrap();
            }
            child.wait_with_output().unwrap()
        };
        let output = run("ls", &["/"]);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("hello.txt"));
        let output = run("verify", &[]);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let exported = dir.path().join(name);
        let output = run("export", &["/hello.txt", name]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&exported).unwrap(), b"hello from linux\n");
        std::fs::write(&exported, b"preserve").unwrap();
        assert!(!run("export", &["/hello.txt", name]).status.success());
        assert_eq!(std::fs::read(&exported).unwrap(), b"preserve");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert!(
            std::fs::read(&file).unwrap() == before,
            "source image was changed"
        );
        std::fs::remove_file(exported).unwrap();
        std::fs::remove_file(file).unwrap();
    }
}
