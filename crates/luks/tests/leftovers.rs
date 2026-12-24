#![cfg(windows)]
//! Whether a volume's key is still in memory once nothing needs it any more. Alone in its program,
//! because it looks through all of that.
use fscore::{BlockDev, MemDev};
use std::io::Read;
use std::sync::Arc;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// How often each half of the key is in this process's memory, given as `secret` XOR 0xa5 so that
/// asking doesn't add to it. HMAC mixes a key with a constant byte, which hides nothing.
fn copies(secret: &[u8]) -> usize {
    let mut page = vec![0u8; 1 << 20];
    let (mut at, mut found) = (0usize, 0);
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: the structure has the size that is given.
        if unsafe { VirtualQuery(at as _, &mut info, size_of_val(&info)) } == 0 {
            return found;
        }
        let end = info.BaseAddress as usize + info.RegionSize;
        if info.State == MEM_COMMIT && info.Protect == PAGE_READWRITE {
            for from in (info.BaseAddress as usize..end).step_by(page.len()) {
                let mut got = 0;
                // SAFETY: writes no more than fits. What can't be read is an error and nothing else.
                unsafe { ReadProcessMemory(GetCurrentProcess(), from as _, page.as_mut_ptr().cast(), page.len().min(end - from), &mut got) };
                for half in secret.chunks(secret.len() / 2) {
                    for mask in [0xa5, 0xa5 ^ 0x36, 0xa5 ^ 0x5c] {
                        let same = |w: &[u8]| w.iter().zip(half).all(|(a, b)| *a == b ^ mask);
                        found += page[..got].windows(half.len()).filter(|w| w[0] == half[0] ^ mask && same(w)).count();
                    }
                }
                page.fill(0);
            }
        }
        at = end;
    }
}

#[test]
fn nothing_keeps_a_key_after_its_volume() {
    for (name, passphrase) in [("luks1-cbc-essiv", "compatkey"), ("luks1-v1.0-cbc-plain", "compatkey"), ("luks2-metadata-4m", "Qx3qn46vq0v")] {
        let path = format!("{}/../../tests/fixtures/cryptsetup/{name}.img.gz", env!("CARGO_MANIFEST_DIR"));
        let mut data = vec![];
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap()).read_to_end(&mut data).unwrap();
        let dev: Arc<dyn BlockDev> = Arc::new(MemDev::new(data));
        let header = luks::read_header(&*dev).unwrap();
        let key = header.unlock(&*dev, passphrase.as_bytes()).unwrap();
        let secret: Vec<u8> = key.as_bytes().iter().map(|b| b ^ 0xa5).collect();
        assert!(copies(&secret) >= 2, "{name}: this wouldn't notice");
        drop(key);
        assert_eq!(copies(&secret), 0, "{name}: after unlocking");
        let key = luks::Key::from_bytes(secret.iter().map(|b| b ^ 0xa5).collect());
        let volume: Arc<dyn BlockDev> = Arc::new(header.open(dev.clone(), &key).unwrap());
        let mut some = [0; 4096];
        volume.read_at(0, &mut some).unwrap();
        drop((key, volume));
        assert_eq!(copies(&secret), 0, "{name}: after closing");
    }
}
