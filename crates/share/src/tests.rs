//! Plays the client over a real connection. Nothing here gets a drive letter or changes anything on
//! this PC. How Windows' own client gets along with the server is tested in a virtual machine.
#![allow(unsafe_code)]
use super::*;
use crate::crypto::{derive, sha512, Signer};
use crate::status::*;
use fscore::testkit::Rng;
use nixmount_protocol::request as rq;
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::num::NonZeroU64;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::*;
use windows_sys::Win32::Security::Credentials::SecHandle;

/// The client's half of a login with this program's own account.
struct Sspi {
    cred: SecHandle,
    context: Option<SecHandle>,
}

impl Drop for Sspi {
    fn drop(&mut self) {
        unsafe {
            if let Some(c) = &self.context {
                DeleteSecurityContext(c);
            }
            FreeCredentialsHandle(&self.cred);
        }
    }
}

impl Sspi {
    fn new() -> Sspi {
        let name: Vec<u16> = "Negotiate\0".encode_utf16().collect();
        let (mut cred, mut expiry) = (SecHandle::default(), 0);
        let r = unsafe { AcquireCredentialsHandleW(null(), name.as_ptr(), SECPKG_CRED_OUTBOUND, null(), null(), None, null(), &mut cred, &mut expiry) };
        assert_eq!(r, SEC_E_OK);
        Sspi { cred, context: None }
    }

    fn step(&mut self, token: &[u8]) -> Vec<u8> {
        let target: Vec<u16> = "cifs/127.0.0.1\0".encode_utf16().collect();
        unsafe {
            let mut input = SecBuffer { cbBuffer: token.len() as u32, BufferType: SECBUFFER_TOKEN, pvBuffer: token.as_ptr() as *mut c_void };
            let input = SecBufferDesc { ulVersion: SECBUFFER_VERSION, cBuffers: 1, pBuffers: &mut input };
            let mut out = SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_TOKEN, pvBuffer: null_mut() };
            let mut output = SecBufferDesc { ulVersion: SECBUFFER_VERSION, cBuffers: 1, pBuffers: &mut out };
            let old = self.context.as_ref().map_or(null(), |c| c as *const SecHandle);
            let (mut new, mut got, mut expiry) = (self.context.unwrap_or_default(), 0, 0);
            let first = if token.is_empty() { null() } else { &raw const input };
            let flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MUTUAL_AUTH;
            let r = InitializeSecurityContextW(&self.cred, old, target.as_ptr(), flags, 0, SECURITY_NATIVE_DREP, first, 0, &mut new, &mut output, &mut got, &mut expiry);
            assert!(r == SEC_E_OK || r == SEC_I_CONTINUE_NEEDED, "{r:#x}");
            self.context = Some(new);
            if out.pvBuffer.is_null() {
                return vec![];
            }
            let v = std::slice::from_raw_parts(out.pvBuffer.cast::<u8>(), out.cbBuffer as usize).to_vec();
            FreeContextBuffer(out.pvBuffer);
            v
        }
    }

    fn key(&self) -> [u8; 16] {
        unsafe {
            let mut key: SecPkgContext_SessionKey = std::mem::zeroed();
            assert_eq!(QueryContextAttributesW(self.context.as_ref().unwrap(), SECPKG_ATTR_SESSION_KEY, (&raw mut key).cast()), SEC_E_OK);
            let k = *std::slice::from_raw_parts(key.SessionKey, key.SessionKeyLength as usize).first_chunk().unwrap();
            FreeContextBuffer(key.SessionKey.cast());
            k
        }
    }
}

struct Client {
    s: TcpStream,
    message: u64,
    session: u64,
    tree: u32,
    signer: Option<(Signer, bool, [u8; 16])>,
}

fn header(command: u16, message: u64, tree: u32, session: u64) -> Vec<u8> {
    let mut m = b"\xfeSMB\x40\0\x01\0\0\0\0\0".to_vec();
    m.extend(command.to_le_bytes());
    m.extend(64u16.to_le_bytes());
    m.extend([0; 8]);
    m.extend(message.to_le_bytes());
    m.extend([0; 4]);
    m.extend(tree.to_le_bytes());
    m.extend(session.to_le_bytes());
    m.extend([0; 16]);
    m
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Captured from Windows 11.
const OLD_HELLO: &[u8] = b"\xffSMB\x72\0\0\0\0\x18\x53\xc8\0\0\0\0\0\0\0\0\0\0\0\0\xff\xff\xff\xfe\0\0\0\0\0\x22\0\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0";

/// A negotiation that offers both kinds of signature, or only the first.
fn hello(gmac: bool) -> Vec<u8> {
    let mut b = vec![36, 0, 2, 0, 1, 0, 0, 0, 0x7f, 0, 0, 0];
    b.extend([9; 16]);
    b.extend(((64 + 36 + 4) as u32).to_le_bytes());
    b.extend([2, 0, 0, 0, 0x02, 0x03, 0x11, 0x03]);
    b.extend([1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]);
    b.extend([5; 32]);
    b.extend([0; 2]);
    b.extend(if gmac { &[8, 0, 6, 0, 0, 0, 0, 0, 2, 0, 2, 0, 1, 0][..] } else { &[8, 0, 4, 0, 0, 0, 0, 0, 1, 0, 1, 0] });
    b
}

struct Answer {
    status: u32,
    flags: u32,
    tree: u32,
    async_id: u64,
    message: u64,
    /// The whole message, with its header.
    all: Vec<u8>,
}

impl Answer {
    fn body(&self) -> &[u8] {
        &self.all[64..]
    }

    fn file(&self) -> [u8; 16] {
        assert_eq!(self.status, SUCCESS);
        self.body()[64..80].try_into().unwrap()
    }
}

impl Client {
    fn new(port: u16) -> Client {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_nodelay(true).unwrap();
        Client { s, message: 0, session: 0, tree: 0, signer: None }
    }

    fn raw(&mut self, m: &[u8]) -> bool {
        let mut f = (m.len() as u32).to_be_bytes().to_vec();
        f.extend(m);
        self.s.write_all(&f).is_ok()
    }

    /// None once the server has hung up.
    fn frame(&mut self) -> Option<Vec<u8>> {
        let mut n = [0; 4];
        self.s.read_exact(&mut n).ok()?;
        let mut m = vec![0; u32::from_be_bytes(n) as usize];
        self.s.read_exact(&mut m).ok()?;
        Some(m)
    }

    fn answer(&mut self) -> Option<Answer> {
        let m = self.frame()?;
        let at = |i: usize| wire::u32_at(&m, i).unwrap();
        let a = Answer { status: at(8), flags: at(16), tree: at(36), async_id: wire::u64_at(&m, 32).unwrap(), message: wire::u64_at(&m, 24).unwrap(), all: m };
        if a.flags & wire::SIGNED != 0 {
            let (signer, ..) = self.signer.as_ref().unwrap();
            let mut again = a.all.clone();
            signer.sign(&mut again);
            assert!(again == a.all, "wrong signature");
        }
        Some(a)
    }

    fn login(&mut self, gmac: bool) -> u32 {
        // As Windows begins, or right away.
        if gmac {
            assert!(self.raw(OLD_HELLO));
            let a = self.answer().unwrap();
            assert_eq!((a.status, &a.body()[4..6]), (SUCCESS, &[0xff, 2][..]));
            self.message = 1;
        }
        let mut m = header(0, self.message, 0, 0);
        m.extend(hello(gmac));
        self.message += 1;
        assert!(self.raw(&m));
        let a = self.answer().unwrap();
        assert_eq!(a.status, SUCCESS);
        assert_eq!(a.body()[..6], [65, 0, 3, 0, 0x11, 3], "signed SMB 3.1.1");
        let mut hash = sha512(&[&sha512(&[&[0; 64], &m]), &a.all]);
        let mut sspi = Sspi::new();
        let mut token = sspi.step(&[]);
        loop {
            let mut m = header(1, self.message, 0, self.session);
            m.extend([25, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0]);
            m.extend((token.len() as u16).to_le_bytes());
            m.extend([0; 8]);
            m.extend(&token);
            self.message += 1;
            assert!(self.raw(&m));
            hash = sha512(&[&hash, &m]);
            let f = self.frame().unwrap();
            let status = wire::u32_at(&f, 8).unwrap();
            self.session = wire::u64_at(&f, 40).unwrap();
            let back = &f[wire::u16_at(&f, 68).unwrap() as usize..];
            match status {
                MORE_PROCESSING_REQUIRED => {
                    token = sspi.step(back);
                    hash = sha512(&[&hash, &f]);
                }
                SUCCESS => {
                    if !back.is_empty() {
                        sspi.step(back);
                    }
                    let key = derive(&sspi.key(), b"SMBSigningKey\0", &hash);
                    let signer = Signer::new(key, gmac);
                    let mut again = f.clone();
                    signer.sign(&mut again);
                    assert!(again == f, "the login itself is signed");
                    self.signer = Some((signer, gmac, key));
                    return SUCCESS;
                }
                e => return e,
            }
        }
    }

    fn packed(&mut self, command: u16, body: &[u8]) -> Vec<u8> {
        let mut m = header(command, self.message, self.tree, self.session);
        m[6] = 16;
        m.extend(body);
        self.message += 16;
        m
    }

    fn sign(&self, m: &mut [u8]) {
        m[16] |= wire::SIGNED as u8;
        let (_, gmac, key) = self.signer.as_ref().unwrap();
        crypto::sign_as_client(*key, *gmac, m);
    }

    fn post(&mut self, command: u16, body: &[u8]) -> bool {
        let mut m = self.packed(command, body);
        self.sign(&mut m);
        self.raw(&m)
    }

    fn ask(&mut self, command: u16, body: &[u8]) -> Answer {
        assert!(self.post(command, body));
        self.answer().expect("an answer")
    }

    fn connect(&mut self, share: &str) -> u32 {
        let path = utf16(&format!(r"\\127.0.0.1\{share}"));
        let mut b = vec![9, 0, 0, 0, 72, 0];
        b.extend((path.len() as u16).to_le_bytes());
        b.extend(path);
        let a = self.ask(3, &b);
        self.tree = a.tree;
        if a.status == SUCCESS {
            assert_eq!(wire::u32_at(a.body(), 4).unwrap(), 0x30, "never kept by Offline Files");
        }
        a.status
    }

    fn close(&mut self, file: [u8; 16]) -> u32 {
        self.ask(6, &[&[24, 0, 1, 0, 0, 0, 0, 0][..], &file].concat()).status
    }

    fn read(&mut self, file: [u8; 16], offset: u64, n: u32) -> Answer {
        self.ask(8, &reading(file, offset, n))
    }

    fn write(&mut self, file: [u8; 16], offset: u64, data: &[u8]) -> u32 {
        self.ask(9, &writing(file, offset, data)).status
    }
}

fn reading(file: [u8; 16], offset: u64, n: u32) -> Vec<u8> {
    [&[49, 0, 0x50, 0][..], &n.to_le_bytes(), &offset.to_le_bytes(), &file, &[0; 17]].concat()
}

fn writing(file: [u8; 16], offset: u64, data: &[u8]) -> Vec<u8> {
    [&[49, 0, 112, 0][..], &(data.len() as u32).to_le_bytes(), &offset.to_le_bytes(), &file, &[0; 16], data].concat()
}

fn opening(name: &str, access: u32, share: u32, disposition: u32, options: u32) -> Vec<u8> {
    let name = utf16(name);
    let mut b = vec![57, 0, 0, 0xff, 2, 0, 0, 0];
    b.extend([0; 16]);
    for n in [access, 0, share, disposition, options] {
        b.extend(n.to_le_bytes());
    }
    b.extend([120, 0]);
    b.extend((name.len() as u16).to_le_bytes());
    b.extend([0; 8]);
    b.extend(name);
    b.push(0);
    b
}

const ALL: u32 = 0x1f_01ff;

fn locking(file: [u8; 16], ranges: &[(u64, u64, u32)]) -> Vec<u8> {
    let mut b = [&[48, 0, ranges.len() as u8, 0, 0, 0, 0, 0][..], &file].concat();
    for (at, n, flags) in ranges {
        b.extend([&at.to_le_bytes()[..], &n.to_le_bytes(), &flags.to_le_bytes(), &[0; 4]].concat());
    }
    b
}

fn volume(write: bool) -> Volume {
    volume_on(write, |dev| dev)
}

fn volume_on(write: bool, disk: impl FnOnce(Arc<dyn fscore::BlockDev>) -> Arc<dyn fscore::BlockDev>) -> Volume {
    let gz = include_bytes!("../../../tests/fixtures/ext4-default.img.gz");
    let mut img = vec![];
    flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut img).unwrap();
    let fs = ext4::Ext4::open(disk(Arc::new(fscore::MemDev::new(img))), fscore::MountOpts { write, cache_bytes: 0 }).unwrap();
    let fs: Arc<dyn fscore::Filesystem> = Arc::new(fs);
    Volume { session: Session::new(fs, NonZeroU64::MIN, write), label: "Daten Ã¼".into(), kind: "ext4".into(), serial: 7 }
}

/// A server for this program's own user and logon session, with one volume.
fn server(write: bool) -> (Server, Arc<Share>) {
    let me = login::myself();
    let s = Server::start(me.user, Port::Any, Peers::Anyone).unwrap();
    let share = s.add("Linux", vec![me.logon], volume(write)).map_err(|_| ()).unwrap();
    (s, share)
}

fn client(s: &Server) -> Client {
    let mut c = Client::new(s.port());
    assert_eq!(c.login(true), SUCCESS);
    assert_eq!(c.connect("linux"), SUCCESS);
    c
}

#[test]
fn files_work_with_either_signature() {
    let (s, share) = server(true);
    for gmac in [true, false] {
        let mut c = Client::new(s.port());
        assert_eq!(c.login(gmac), SUCCESS);
        assert_eq!(c.connect("nothing"), BAD_NETWORK_NAME);
        assert_eq!(c.connect("LINUX"), SUCCESS);
        let f = c.ask(5, &opening("new.txt", ALL, 7, 5, 0x40)).file();
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(c.write(f, 0, &data), SUCCESS);
        let a = c.read(f, 0, 1 << 20);
        assert_eq!(a.status, SUCCESS);
        assert!(a.all[80..] == data[..]);
        assert_eq!(c.read(f, 999_999, 100).all.len(), 81);
        assert_eq!(c.read(f, 1_000_000, 100).status, END_OF_FILE);
        assert_eq!(c.ask(7, &[&[24, 0, 0, 0, 0, 0, 0, 0][..], &f].concat()).status, SUCCESS);
        // Marked for deletion, it goes with its last handle.
        assert_eq!(c.ask(17, &[&[33, 0, 1, 13, 1, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0][..], &f, &[1]].concat()).status, SUCCESS);
        assert_eq!(c.close(f), SUCCESS);
        assert_eq!(c.close(f), FILE_CLOSED);
        assert_eq!(c.ask(5, &opening("new.txt", 0x80, 7, 1, 0)).status, OBJECT_NAME_NOT_FOUND);
    }
    drop(s);
    assert_eq!(share.handles(), 0);
}

/// Requests in one frame, each about what the one before it opened.
fn chain(c: &mut Client, bodies: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut chain = vec![];
    for (i, (command, body)) in bodies.iter().enumerate() {
        let mut m = c.packed(*command, body);
        if i > 0 {
            m[16] |= 4;
            m[36..48].fill(0xff);
        }
        if i + 1 < bodies.len() {
            m.resize(m.len().next_multiple_of(8), 0);
            let n = m.len() as u32;
            m[20..24].copy_from_slice(&n.to_le_bytes());
        }
        c.sign(&mut m);
        chain.extend(m);
    }
    chain
}

const LAST: [u8; 16] = [0xff; 16];

/// The answers in the next frame, each of which has its own signature.
fn answers(c: &mut Client) -> Vec<Vec<u8>> {
    let f = c.frame().unwrap();
    let (mut at, mut all) = (0, vec![]);
    loop {
        let next = wire::u32_at(&f, at + 20).unwrap() as usize;
        let end = if next == 0 { f.len() } else { at + next };
        let mut again = f[at..end].to_vec();
        assert!(again[16] & 8 != 0);
        c.signer.as_ref().unwrap().0.sign(&mut again);
        assert!(again == f[at..end], "each part has its signature");
        // That it goes with the one before it is only true if there is one.
        assert!(!all.is_empty() || again[16] & 4 == 0);
        all.push(again);
        if next == 0 {
            return all;
        }
        at = end;
    }
}

fn status_of(answer: &[u8]) -> u32 {
    wire::u32_at(answer, 8).unwrap()
}

#[test]
fn a_chain_passes_its_file_on() {
    let (s, _share) = server(true);
    let mut c = client(&s);
    for (name, status) in [("hello.txt", SUCCESS), ("missing.txt", OBJECT_NAME_NOT_FOUND)] {
        let bodies = [(5, opening(name, 0x81, 7, 1, 0)), (16, [&[41, 0, 1, 5, 24, 0, 0, 0][..], &[0; 16], &LAST, &[0]].concat()), (6, [&[24, 0, 0, 0, 0, 0, 0, 0][..], &LAST].concat())];
        let m = chain(&mut c, &bodies);
        assert!(c.raw(&m));
        assert_eq!(answers(&mut c).iter().map(|a| status_of(a)).collect::<Vec<_>>(), [status; 3]);
    }
}

/// What doesn't fit into one answer comes in several, and the chain goes on through all of them.
#[test]
fn a_long_chain_is_answered_in_pieces() {
    let (s, share) = server(true);
    let mut c = client(&s);
    let data: Vec<u8> = (0..1u32 << 18).flat_map(|n| n.to_le_bytes()).collect();
    let f = c.ask(5, &opening("large", ALL, 7, 3, 0)).file();
    assert_eq!((c.write(f, 0, &data), c.close(f)), (SUCCESS, SUCCESS));
    let close = (6, [&[24, 0, 0, 0, 0, 0, 0, 0][..], &LAST].concat());
    let read = (8, reading(LAST, 0, 1 << 20));
    for (reads, pieces) in [(1, vec![3]), (3, vec![2, 1, 2])] {
        let mut bodies = vec![(5, opening("large", 1, 7, 1, 0))];
        bodies.extend(vec![read.clone(); reads]);
        bodies.push(close.clone());
        let m = chain(&mut c, &bodies);
        assert!(c.raw(&m));
        for n in pieces {
            let all = answers(&mut c);
            assert_eq!(all.iter().map(|a| status_of(a)).collect::<Vec<_>>(), vec![SUCCESS; n]);
            assert!(all.iter().filter(|a| a[12] == 8).all(|a| a[80..80 + data.len()] == data));
        }
    }
    assert_eq!(share.handles(), 0);
}

#[test]
fn rights_sharing_and_a_read_only_volume() {
    let (s, _share) = server(true);
    let mut c = client(&s);
    let f = c.ask(5, &opening("hello.txt", 0x1, 1, 1, 0)).file();
    assert_eq!(c.write(f, 0, b"x"), ACCESS_DENIED);
    assert_eq!(c.ask(5, &opening("hello.txt", 0x2, 7, 1, 0)).status, SHARING_VIOLATION);
    assert_eq!(c.ask(17, &[&[33, 0, 1, 13, 1, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0][..], &f, &[1]].concat()).status, ACCESS_DENIED);
    assert_eq!(c.close(f), SUCCESS);
    // A handle that may only append does so, wherever it says.
    let f = c.ask(5, &opening("log", 0x4 | 0x1, 7, 2, 0)).file();
    assert_eq!(c.write(f, 0, b"one"), SUCCESS);
    assert_eq!(c.write(f, 0, b"two"), SUCCESS);
    assert_eq!(&c.read(f, 0, 100).all[80..], b"onetwo");
    assert_eq!(c.ask(5, &opening("log", 0, 7, 1, 0)).status, ACCESS_DENIED);
    assert_eq!(c.ask(5, &opening("log", 0x0100_0001, 7, 1, 0)).status, PRIVILEGE_NOT_HELD);
    assert_eq!(c.ask(5, &opening("log", 1, 7, 6, 0)).status, INVALID_PARAMETER);

    let (s, _share) = server(false);
    let mut c = client(&s);
    let f = c.ask(5, &opening("hello.txt", 0x0200_0000, 7, 3, 0)).file();
    assert_eq!(c.read(f, 0, 100).status, SUCCESS);
    assert_eq!(c.write(f, 0, b"x"), ACCESS_DENIED);
    for (name, access, disposition) in [("hello.txt", 2, 1), ("hello.txt", 1, 5), ("new", 1, 3), ("new", 1, 2)] {
        assert_eq!(c.ask(5, &opening(name, access, 7, disposition, 0)).status, MEDIA_WRITE_PROTECTED, "{name} {access} {disposition}");
    }
}

#[test]
fn locks_and_news_come_when_they_are_ready() {
    let (s, _share) = server(true);
    let mut c = client(&s);
    let mut d = client(&s);
    let f = c.ask(5, &opening("shared", ALL, 7, 3, 0)).file();
    let g = d.ask(5, &opening("shared", ALL, 7, 3, 0)).file();
    assert_eq!(c.write(f, 0, &[1; 100]), SUCCESS);
    assert_eq!(c.ask(10, &locking(f, &[(0, 10, 2 | 16), (50, 10, 2 | 16)])).status, SUCCESS);
    assert_eq!(d.ask(10, &locking(g, &[(5, 10, 1 | 16)])).status, LOCK_NOT_GRANTED);
    assert_eq!(d.read(g, 0, 20).status, FILE_LOCK_CONFLICT);
    assert_eq!(d.write(g, 55, &[2]), FILE_LOCK_CONFLICT);
    assert_eq!(c.read(f, 0, 20).status, SUCCESS);
    assert_eq!(d.read(g, 10, 20).status, SUCCESS);
    // One that waits, and gets it when the other lets go.
    let a = d.ask(10, &locking(g, &[(5, 1, 2)]));
    assert_eq!((a.status, a.flags & wire::SIGNED), (PENDING, 0));
    assert_eq!(c.ask(10, &locking(f, &[(0, 10, 4)])).status, SUCCESS);
    let done = d.answer().unwrap();
    assert_eq!((done.status, done.async_id, done.message), (SUCCESS, a.async_id, a.message));
    // One that is taken back.
    let a = d.ask(10, &locking(g, &[(50, 1, 2)]));
    assert_eq!(a.status, PENDING);
    let mut m = header(12, 0, 0, d.session);
    m[16] |= 2;
    m[32..40].copy_from_slice(&a.async_id.to_le_bytes());
    m.extend([4, 0, 0, 0]);
    d.sign(&mut m);
    assert!(d.raw(&m));
    assert_eq!(d.answer().unwrap().status, CANCELLED);
    assert_eq!(c.close(f), SUCCESS);
    assert_eq!(d.write(g, 55, &[2]), SUCCESS, "closing lets go of every lock");

    let root = c.ask(5, &opening("", 0x81, 7, 1, 1)).file();
    let watch = [&[32, 0, 1, 0][..], &4096u32.to_le_bytes(), &root, &[0xff, 1, 0, 0], &[0; 4]].concat();
    assert_eq!(c.ask(15, &watch).status, PENDING);
    let h = d.ask(5, &opening("fresh", ALL, 7, 2, 0)).file();
    let a = c.answer().unwrap();
    assert_eq!(a.status, SUCCESS);
    let n = &a.all[72..];
    assert_eq!((n[4], n[8], &n[12..22]), (1, 10, &utf16("fresh")[..]));
    // A rename is told as one, also when nobody was waiting.
    let to = utf16("later");
    let b = [&[33, 0, 1, 10, 30, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0][..], &h, &[0; 16], &10u32.to_le_bytes(), &to].concat();
    assert_eq!(d.ask(17, &b).status, SUCCESS);
    let a = c.ask(15, &watch);
    assert_eq!((a.status, a.all[72 + 4]), (SUCCESS, 4));
    assert_eq!(c.ask(15, &watch).status, PENDING);
    assert_eq!(c.close(root), NOTIFY_CLEANUP, "its answer comes first");
    assert_eq!(c.answer().unwrap().status, SUCCESS);
}

fn watching(folder: [u8; 16]) -> Vec<u8> {
    [&[32, 0, 1, 0][..], &4096u32.to_le_bytes(), &folder, &[0xff, 1, 0, 0], &[0; 4]].concat()
}

/// Programs that ask for news and never collect it: together they cost what the person may use,
/// and each is told to look again.
#[test]
fn news_nobody_collects_has_a_limit_for_the_person() {
    let (s, share) = server(true);
    let budget = &s.door.budgets.news;
    let all = budget.left();
    let mut c = client(&s);
    let folders: Vec<_> = (0..600).map(|_| c.ask(5, &opening("", 0x81, 7, 1, 1)).file()).collect();
    for f in &folders {
        let a = c.ask(15, &watching(*f));
        assert_eq!(a.status, PENDING);
        let mut m = header(12, 0, 0, c.session);
        m[16] |= 2;
        m[32..40].copy_from_slice(&a.async_id.to_le_bytes());
        m.extend([4, 0, 0, 0]);
        c.sign(&mut m);
        assert!(c.raw(&m));
        assert_eq!(c.answer().unwrap().status, CANCELLED);
    }
    let name: Vec<u16> = r"\".encode_utf16().chain([b'n' as u16; 200]).collect();
    let mut least = all;
    for i in 0..100 {
        share.watches.report(notify::ADDED + i % 2, &name, notify::FILE_NAME);
        least = least.min(budget.left());
    }
    assert!(least < all / 4, "{least} of {all} left");
    // Whoever had to give up its news gives back the memory, and hears about it when it asks.
    let told = folders.iter().filter(|f| c.ask(15, &watching(**f)).status == NOTIFY_ENUM_DIR).count();
    assert!(told > 0);
    drop(c);
    let end = Instant::now() + Duration::from_secs(20);
    while share.handles() > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(budget.left(), all);
}

#[test]
fn locks_and_open_files_have_a_limit_for_the_person() {
    let (s, share) = server(true);
    let second = s.add("Second", share.logons.clone(), volume(true)).map_err(|_| ()).unwrap();
    let (locks, files) = (s.door.budgets.locks.left(), s.door.budgets.room.paths.left());
    let mut c = client(&s);
    let ranges = |file, from: u64| (0..64).map(|i| (from + i * 2, 1, 2 | 16)).collect::<Vec<_>>().chunks(64).map(|r| locking(file, r)).next().unwrap();
    let mut held = 0;
    let (mut full, mut last) = ([0; 16], [0; 16]);
    'all: for n in 0.. {
        // Over two drives.
        if n == 8 {
            assert_eq!(c.connect("second"), SUCCESS);
        }
        full = last;
        last = c.ask(5, &opening(&format!("locked {n}"), ALL, 7, 3, 0)).file();
        for i in 0..4096 / 64 {
            match c.ask(10, &ranges(last, i * 128)).status {
                SUCCESS => held += 64,
                e => {
                    assert_eq!(e, INSUFFICIENT_RESOURCES);
                    break 'all;
                }
            }
        }
    }
    assert_eq!((held, s.door.budgets.locks.left()), (locks, 0));
    // Letting go of one makes room for one.
    assert_eq!(c.ask(10, &locking(last, &[(1_000_000, 1, 2 | 16)])).status, INSUFFICIENT_RESOURCES);
    assert_eq!(c.close(full), SUCCESS);
    assert_eq!(c.ask(10, &locking(last, &[(1_000_000, 1, 2 | 16)])).status, SUCCESS);
    drop(c);
    let end = Instant::now() + Duration::from_secs(20);
    while share.handles() + second.handles() > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!((s.door.budgets.locks.left(), s.door.budgets.room.paths.left()), (locks, files));
}

/// Sixteen reads in one frame, each as large as it may be.
fn many_reads(c: &mut Client, file: [u8; 16]) -> Vec<u8> {
    let mut chain = vec![];
    for i in 0..16 {
        let mut m = c.packed(8, &reading(file, 0, 1 << 20));
        m.resize(m.len().next_multiple_of(8), 0);
        if i < 15 {
            let n = m.len() as u32;
            m[20..24].copy_from_slice(&n.to_le_bytes());
        }
        c.sign(&mut m);
        chain.extend(m);
    }
    chain
}

/// Whoever asks for much and never takes the answers costs what the person may use, and holds up
/// nobody else.
#[test]
fn answers_nobody_collects_have_a_limit_for_the_person() {
    let (s, share) = server(true);
    let budgets = &s.door.budgets;
    let left = || (budgets.requests.left(), budgets.answers.left(), budgets.extra.left(), share.answers.left());
    let all = left();
    let data: Vec<u8> = (0..1u32 << 18).flat_map(|n| n.to_le_bytes()).collect();
    let mut c = client(&s);
    let f = c.ask(5, &opening("large", ALL, 7, 3, 0)).file();
    assert_eq!(c.write(f, 0, &data), SUCCESS);
    let mut greedy: Vec<_> = (0..20)
        .map(|_| {
            let mut g = client(&s);
            let f = g.ask(5, &opening("large", 1, 7, 1, 0)).file();
            // Until it has all the credits there are.
            for _ in 0..12 {
                assert_eq!(g.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
            }
            for _ in 0..2 {
                let chain = many_reads(&mut g, f);
                assert!(g.raw(&chain));
            }
            g
        })
        .collect();
    let one = wire::MAX_IO + 64 * 1024;
    let end = Instant::now() + Duration::from_secs(20);
    while (share.answers.left() >= one || budgets.extra.left() == all.2) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(share.answers.left() < one && budgets.extra.left() < all.2, "{:?}", left());
    assert!(budgets.answers.left() > all.1 / 2, "the rest is for other drives");
    // Neither the others on this drive nor those who are new notice.
    let a = c.read(f, 4096, 4096);
    assert!(a.status == SUCCESS && a.body()[16..] == data[4096..8192]);
    assert_eq!(client(&s).ask(13, &[4, 0, 0, 0]).status, SUCCESS);
    // The answers come once somebody takes them, in more than one piece.
    for g in &mut greedy {
        let (mut got, mut frames) = (0, 0);
        while got < 32 {
            let f = g.frame().unwrap();
            assert!(f.len() <= one, "{}", f.len());
            frames += 1;
            let mut at = 0;
            loop {
                let next = wire::u32_at(&f, at + 20).unwrap() as usize;
                let part = &f[at..if next == 0 { f.len() } else { at + next }];
                assert_eq!(wire::u32_at(part, 8).unwrap(), SUCCESS);
                assert!(part[80..][..data.len()] == data);
                got += 1;
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
        assert_eq!((got, frames), (32, 32));
    }
    drop(greedy);
    let end = Instant::now() + Duration::from_secs(20);
    while left() != all && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(left(), all);
}

/// Logins that are begun and never finished, on a connection that others use too.
#[test]
fn unfinished_logins_do_not_keep_others_out() {
    let (s, _share) = server(true);
    let mut c = client(&s);
    for _ in 0..40 {
        let token = Sspi::new().step(&[]);
        let mut m = header(1, c.message, 0, 0);
        m.extend([25, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0]);
        m.extend((token.len() as u16).to_le_bytes());
        m.extend([0; 8]);
        m.extend(&token);
        c.message += 1;
        assert!(c.raw(&m));
        assert_eq!(wire::u32_at(&c.frame().unwrap(), 8).unwrap(), MORE_PROCESSING_REQUIRED);
    }
    assert_eq!(c.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
}

#[test]
fn only_the_right_logon_session_gets_in() {
    let me = login::myself();
    let s = Server::start(me.user.clone(), Port::Any, Peers::Anyone).unwrap();
    assert_eq!(Client::new(s.port()).login(true), ACCESS_DENIED, "nothing is served yet");
    let share = s.add("other", vec![me.logon ^ 1], volume(false)).map_err(|_| ()).unwrap();
    assert_eq!(Client::new(s.port()).login(true), ACCESS_DENIED, "another logon session of the same user");
    let _mine = s.add("mine", vec![me.logon], volume(false)).map_err(|_| ()).unwrap();
    assert!(s.add("MINE", vec![me.logon], volume(false)).is_err());
    let mut c = Client::new(s.port());
    assert_eq!(c.login(true), SUCCESS);
    assert_eq!(c.connect("other"), BAD_NETWORK_NAME, "looks like it isn't there");
    assert_eq!(c.connect("mine"), SUCCESS);
    let mut user = me.user;
    *user.last_mut().unwrap() ^= 1;
    let other = Server::start(user, Port::Any, Peers::Anyone).unwrap();
    let _theirs = other.add("x", vec![me.logon], volume(false)).map_err(|_| ()).unwrap();
    assert_eq!(Client::new(other.port()).login(true), ACCESS_DENIED, "another user");
    assert!(s.remove(&share).is_some());
}

#[test]
fn a_share_ends_with_open_files_and_waiting_requests() {
    let (s, share) = server(true);
    let mut c = client(&s);
    let f = c.ask(5, &opening("open", ALL, 7, 3, 0)).file();
    assert_eq!(c.write(f, 0, b"kept"), SUCCESS);
    let root = c.ask(5, &opening("", 0x81, 7, 1, 1)).file();
    let watch = [&[32, 0, 1, 0][..], &4096u32.to_le_bytes(), &root, &[0xff, 1, 0, 0], &[0; 4]].concat();
    assert_eq!(c.ask(15, &watch).status, PENDING);
    assert_eq!(share.handles(), 2);
    // Only the file keeps anybody from unmounting, and not where it is only looked at.
    let look = c.ask(5, &opening("open", 0x10_0080, 7, 1, 0)).file();
    assert_eq!((share.handles(), share.in_use()), (3, 1));
    assert_eq!(c.close(look), SUCCESS);
    let v = s.remove(&share).unwrap();
    assert_eq!(share.handles(), 0);
    assert_eq!(c.answer().unwrap().status, NOTIFY_CLEANUP);
    assert_eq!(c.read(f, 0, 4).status, NETWORK_NAME_DELETED);
    assert_eq!(c.connect("linux"), BAD_NETWORK_NAME);
    let args = rq::OpenArgs { rights: 1, attributes: 0, share: 7, disposition: rq::OPEN, flags: 0 };
    let kept = v.session.direct().open(&"open".encode_utf16().collect::<Vec<_>>(), args).unwrap();
    assert_eq!(kept.info.size, 4);
    v.session.direct().close(kept.handle).unwrap();
    v.session.detach().unwrap();
}

/// A disk that can stop answering, or make the engine crash.
struct Bad {
    dev: Arc<dyn fscore::BlockDev>,
    how: Arc<Mutex<How>>,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Fine,
    Hangs,
    Crashes,
}

impl fscore::BlockDev for Bad {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> fscore::Result<()> {
        while *lock(&self.how) == How::Hangs {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(*lock(&self.how) != How::Crashes, "on purpose");
        self.dev.read_at(off, buf)
    }
    fn write_at(&self, off: u64, data: &[u8]) -> fscore::Result<()> {
        self.dev.write_at(off, data)
    }
    fn flush(&self) -> fscore::Result<()> {
        self.dev.flush()
    }
    fn len(&self) -> u64 {
        self.dev.len()
    }
}

/// A server whose disk does what the last part says, with a client that has a file open.
fn on_a_bad_disk() -> (Server, Arc<Share>, Client, [u8; 16], Arc<Mutex<How>>) {
    let how = Arc::new(Mutex::new(How::Fine));
    let me = login::myself();
    let s = Server::start(me.user, Port::Any, Peers::Anyone).unwrap();
    let disk = how.clone();
    let v = volume_on(true, |dev| Arc::new(Bad { dev, how: disk }));
    let share = s.add("Linux", vec![me.logon], v).map_err(|_| ()).unwrap();
    let mut c = client(&s);
    let f = c.ask(5, &opening("big", ALL, 7, 3, 0)).file();
    assert_eq!(c.write(f, 0, &[7; 300_000]), SUCCESS);
    assert_eq!(c.ask(7, &[&[24, 0, 0, 0, 0, 0, 0, 0][..], &f].concat()).status, SUCCESS);
    (s, share, c, f, how)
}

/// The disk was pulled out, and a request hangs on it. Nobody else may have to wait for that.
#[test]
fn a_share_can_end_while_its_disk_hangs() {
    let (s, share, mut c, f, how) = on_a_bad_disk();
    let mut other = client(&s);
    *lock(&how) = How::Hangs;
    assert!(c.post(8, &reading(f, 0, 300_000)));
    std::thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    share.end();
    assert_eq!(other.ask(5, &opening("big", 1, 7, 1, 0)).status, NETWORK_NAME_DELETED);
    assert!(start.elapsed() < Duration::from_secs(5));
    std::thread::scope(|scope| {
        let gone = scope.spawn(|| s.remove(&share));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!gone.is_finished(), "closed under a request that is still working on it");
        *lock(&how) = How::Fine;
        assert!(gone.join().unwrap().is_some());
    });
}

/// So many requests as one connection can have hang on one drive, of the kind that costs most. The
/// other drive on the same connection is as quick as before.
#[test]
fn a_drive_that_hangs_leaves_the_others_their_share() {
    let (s, share, mut c, f, how) = on_a_bad_disk();
    let second = s.add("Second", share.logons.clone(), volume(true)).map_err(|_| ()).unwrap();
    let slow = c.tree;
    let folder = c.ask(5, &opening("", 1, 7, 1, 0)).file();
    assert_eq!(c.connect("second"), SUCCESS);
    let healthy = c.tree;
    let data = vec![3; 1 << 20];
    let g = c.ask(5, &opening("large", ALL, 7, 3, 0)).file();
    assert_eq!(c.write(g, 0, &data), SUCCESS);
    for _ in 0..12 {
        assert_eq!(c.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
    }
    *lock(&how) = How::Hangs;
    c.tree = slow;
    let listing = [&[33, 0, 37, 1, 0, 0, 0, 0][..], &folder, &[96, 0, 2, 0], &(1u32 << 20).to_le_bytes(), &utf16("*"), &[0]].concat();
    for _ in 0..12 {
        assert!(c.post(14, &listing) && c.post(8, &reading(f, 0, 300_000)));
    }
    std::thread::sleep(Duration::from_millis(300));
    c.tree = healthy;
    let start = Instant::now();
    for _ in 0..20 {
        assert!(c.read(g, 0, 1 << 20).all[80..] == data[..]);
        assert_eq!(c.write(g, 0, &data), SUCCESS);
    }
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    *lock(&how) = How::Fine;
    for _ in 0..24 {
        assert_eq!(c.answer().unwrap().status, SUCCESS);
    }
    drop(second);
}

#[test]
fn queued_writes_leave_room_for_other_drives_on_the_same_connection() {
    let (s, share) = server(true);
    let mut c = client(&s);
    let f = c.ask(5, &opening("slow", ALL, 7, 3, 0)).file();
    let second = s.add("Second", share.logons.clone(), volume(true)).map_err(|_| ()).unwrap();
    let slow = c.tree;
    assert_eq!(c.connect("second"), SUCCESS);
    let healthy = c.tree;
    let g = c.ask(5, &opening("large", ALL, 7, 3, 0)).file();
    for _ in 0..12 {
        assert_eq!(c.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
    }
    c.tree = slow;
    // Hold every write at the volume until the other drive has answered.
    let blocked = share.volume.write().unwrap();
    let data = vec![3; 1 << 20];
    let write = writing(f, 0, &data);
    for _ in 0..9 {
        assert!(c.post(9, &write));
    }
    // An active write holds an answer slot. Use up the rest before the refusal.
    let answers = &s.door.budgets.answers;
    let mut held = answers.part();
    let end = Instant::now() + Duration::from_secs(5);
    while answers.left() == 32 << 20 && Instant::now() < end {
        std::thread::yield_now();
    }
    assert!(answers.left() < 32 << 20);
    while !held.hold(answers.left()) {
        std::thread::yield_now();
    }
    let last = c.ask(9, &writing(f, 0, &vec![4; 1 << 20]));
    drop(held);
    assert_eq!(last.status, INSUFFICIENT_RESOURCES);
    assert_ne!(last.flags & wire::SIGNED, 0);
    assert!(share.requests.left() < data.len());
    assert!(s.door.budgets.requests.left() >= 22 << 20);
    c.tree = healthy;
    assert_eq!(c.write(g, 0, &data), SUCCESS);
    drop(blocked);
    for _ in 0..9 {
        assert_eq!(c.answer().unwrap().status, SUCCESS);
    }
    c.tree = slow;
    assert_eq!(c.read(f, 0, 1).body()[16], 3);
    let end = Instant::now() + Duration::from_secs(5);
    while share.requests.left() != budget::MAX_PER_DRIVE && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(share.requests.left(), budget::MAX_PER_DRIVE);
    drop(second);
}

/// Somebody connects, asks and leaves again and again, while the disk doesn't answer.
#[test]
fn connections_that_ended_keep_little_while_a_disk_hangs() {
    let (s, share, _first, _, how) = on_a_bad_disk();
    let second = s.add("Second", share.logons.clone(), volume(true)).map_err(|_| ()).unwrap();
    let budgets = &s.door.budgets;
    let left = || (budgets.requests.left(), budgets.answers.left(), budgets.extra.left(), share.answers.left());
    let all = left();
    let mut waiting: Vec<_> = (0..20)
        .map(|_| {
            let mut c = client(&s);
            let f = c.ask(5, &opening("big", 1, 7, 1, 0)).file();
            (c, f)
        })
        .collect();
    *lock(&how) = How::Hangs;
    for (c, f) in &mut waiting {
        assert!(c.post(8, &reading(*f, 0, 1 << 20)));
    }
    std::thread::sleep(Duration::from_millis(300));
    drop(waiting);
    std::thread::sleep(Duration::from_millis(300));
    let (_, answers, extra, drive) = left();
    // Those of the drive came first, and what is beyond them is counted too.
    assert!(drive < 2 << 20 && answers > 20 << 20, "{:?}", left());
    assert!((all.2 - extra) + (all.3 - drive) / (1 << 20) >= 20, "{:?}", left());
    let mut c = Client::new(s.port());
    assert_eq!((c.login(true), c.connect("second")), (SUCCESS, SUCCESS));
    let g = c.ask(5, &opening("hello.txt", 1, 7, 1, 0)).file();
    let start = Instant::now();
    assert_eq!(c.read(g, 0, 1 << 20).status, SUCCESS);
    assert!(start.elapsed() < Duration::from_secs(1));
    *lock(&how) = How::Fine;
    drop(c);
    let end = Instant::now() + Duration::from_secs(20);
    while left() != all && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(left(), all);
    drop(second);
}

/// What the engine remembers can't be trusted after a crash, so the share is of no more use. The
/// server and other shares are.
#[test]
fn a_crash_in_the_engine_ends_only_its_share() {
    let (s, share, mut c, f, how) = on_a_bad_disk();
    let second = s.add("Second", share.logons.clone(), volume(true)).map_err(|_| ()).unwrap();
    assert!(share.tick());
    *lock(&how) = How::Crashes;
    assert_eq!(c.read(f, 0, 300_000).status, INTERNAL_ERROR);
    *lock(&how) = How::Fine;
    assert_eq!(c.read(f, 0, 100).status, NETWORK_NAME_DELETED);
    assert!(!share.tick() && second.tick());
    assert_eq!(c.connect("second"), SUCCESS);
    assert_eq!(c.ask(5, &opening("hello.txt", 1, 7, 1, 0)).status, SUCCESS);
    assert!(s.remove(&share).is_some());
}

#[test]
fn files_are_closed_when_the_client_goes_away() {
    let (s, share) = server(true);
    let mut c = client(&s);
    c.ask(5, &opening("temp", ALL, 7, 2, 0x1000)).file();
    assert_eq!(share.handles(), 1);
    c.s.shutdown(Shutdown::Both).unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while share.handles() > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(share.handles(), 0);
    let mut c = client(&s);
    assert_eq!(c.ask(5, &opening("temp", 1, 7, 1, 0)).status, OBJECT_NAME_NOT_FOUND, "delete on close");
}

#[test]
fn closing_says_nothing_about_a_file_that_it_deletes() {
    let (s, _share) = server(true);
    let mut c = client(&s);
    let mut close = |options| {
        let f = c.ask(5, &opening("temp", ALL, 7, 3, options)).file();
        let a = c.ask(6, &[&[24, 0, 1, 0, 0, 0, 0, 0][..], &f].concat());
        assert_eq!(a.status, SUCCESS);
        (a.body()[2], a.body()[8..60].iter().any(|b| *b != 0))
    };
    assert_eq!(close(0), (1, true));
    assert_eq!(close(0x1000), (0, false));
}

/// As DeleteFile does it. Somebody else still has the file open, and goes on with it.
#[test]
fn a_deleted_name_is_gone_though_somebody_has_the_file_open() {
    let (s, share) = server(true);
    let (mut c, mut watcher) = (client(&s), client(&s));
    let folder = watcher.ask(5, &opening("", 1, 7, 1, 0)).file();
    assert_eq!(watcher.ask(15, &watching(folder)).status, PENDING);
    let deleting = |f: &[u8; 16], class: u8, flags: u32| [&[33, 0, 1, class, 4, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0][..], f, &flags.to_le_bytes()].concat();
    for (class, flags, gone) in [(64, 1, false), (13, 1, true), (64, 3, true), (64, 0x13, true)] {
        let mut other = client(&s);
        let held = other.ask(5, &opening("temp", ALL, 7, 3, 0)).file();
        assert_eq!(other.write(held, 0, b"still here"), SUCCESS);
        let f = c.ask(5, &opening("temp", 0x1_0000, 7, 1, 0)).file();
        assert_eq!(c.ask(17, &deleting(&f, class, flags)).status, SUCCESS);
        let a = c.ask(6, &[&[24, 0, 1, 0, 0, 0, 0, 0][..], &f].concat());
        assert_eq!((a.status, a.body()[2]), (SUCCESS, 0), "it says nothing about the file");
        let wanted = if gone { OBJECT_NAME_NOT_FOUND } else { DELETE_PENDING };
        assert_eq!(c.ask(5, &opening("temp", 1, 7, 1, 0)).status, wanted);
        if gone {
            let new = c.ask(5, &opening("temp", ALL, 7, 2, 0)).file();
            assert_eq!(c.write(new, 0, b"new"), SUCCESS);
            assert_eq!(c.ask(17, &deleting(&new, 13, 1)).status, SUCCESS);
            assert_eq!(c.close(new), SUCCESS);
        }
        assert_eq!(other.read(held, 0, 100).body()[16..], b"still here"[..]);
        assert_eq!(other.close(held), SUCCESS);
        assert_eq!(c.ask(5, &opening("temp", 1, 7, 1, 0)).status, OBJECT_NAME_NOT_FOUND);
    }
    assert_eq!(share.handles(), 1);
    // Each name came and went once, as far as anybody could tell.
    c.ask(5, &opening("end", ALL, 7, 2, 0)).file();
    let mut seen = vec![];
    let mut a = watcher.answer().unwrap();
    while !seen.contains(&(notify::ADDED, "end".into())) {
        assert_eq!(a.status, SUCCESS);
        let mut b = &a.body()[8..];
        loop {
            let number = |at| wire::u32_at(b, at).unwrap();
            let name: Vec<u16> = b[12..12 + number(8) as usize].as_chunks().0.iter().map(|u| u16::from_le_bytes(*u)).collect();
            seen.push((number(4), String::from_utf16(&name).unwrap()));
            match number(0) {
                0 => break,
                next => b = &b[next as usize..],
            }
        }
        a = watcher.ask(15, &watching(folder));
    }
    seen.retain(|(what, name)| *what != notify::MODIFIED && name == "temp");
    let wanted: Vec<_> = (0..14).map(|i| (if i % 2 == 0 { notify::ADDED } else { notify::REMOVED }, "temp".to_string())).collect();
    assert_eq!(seen, wanted);
}

#[test]
fn a_folder_that_somebody_watches_can_be_deleted() {
    let (s, share) = server(true);
    let (mut c, mut watcher) = (client(&s), client(&s));
    let made = c.ask(5, &opening("folder", ALL, 7, 2, 1)).file();
    assert_eq!(c.close(made), SUCCESS);
    let [above, folder] = ["", "folder"].map(|name| watcher.ask(5, &opening(name, 1, 7, 1, 1)).file());
    assert_eq!(watcher.ask(15, &watching(folder)).status, PENDING);
    let f = c.ask(5, &opening("folder", 0x1_0000, 7, 1, 1)).file();
    assert_eq!(c.ask(17, &[&[33, 0, 1, 13, 1, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0][..], &f, &[1]].concat()).status, SUCCESS);
    assert_eq!(watcher.answer().unwrap().status, DELETE_PENDING);
    // Asking again doesn't help, and other folders don't matter.
    assert_eq!(watcher.ask(15, &watching(folder)).status, PENDING);
    assert_eq!(watcher.answer().unwrap().status, DELETE_PENDING);
    assert_eq!(watcher.ask(15, &watching(above)).status, PENDING);
    assert_eq!(c.close(f), SUCCESS);
    assert_eq!(c.ask(5, &opening("folder", 1, 7, 1, 1)).status, OBJECT_NAME_NOT_FOUND);
    assert_eq!(watcher.answer().unwrap().status, SUCCESS, "it went");
    assert_eq!(watcher.close(folder), SUCCESS);
    assert_eq!(watcher.close(above), SUCCESS);
    assert_eq!(share.handles(), 0);
}

/// Waits for the server to end this connection without another word.
fn hung_up(mut c: Client) -> bool {
    matches!(c.s.read(&mut [0]), Ok(0) | Err(_))
}

#[test]
fn strangers_get_nothing_but_a_login() {
    let (s, _share) = server(true);
    // Everything but a negotiation, first of all.
    for command in (1..20).chain([0xffff]) {
        let mut c = Client::new(s.port());
        c.raw(&[header(command, 0, 0, 0), vec![0; 100]].concat());
        assert!(hung_up(c), "command {command}");
    }
    // SMB 1 is good for one question, once.
    let mut c = Client::new(s.port());
    c.raw(OLD_HELLO);
    assert_eq!(c.answer().unwrap().status, SUCCESS);
    c.raw(OLD_HELLO);
    assert!(hung_up(c));
    let mut c = Client::new(s.port());
    c.raw(&OLD_HELLO.iter().map(|b| if *b == b'?' { b'0' } else { *b }).collect::<Vec<_>>());
    assert!(hung_up(c));
    // Everything but a login, after one.
    for command in (0..20).filter(|c| *c != 1) {
        let mut c = Client::new(s.port());
        c.raw(&[header(0, 0, 0, 0), hello(true)].concat());
        assert_eq!(c.answer().unwrap().status, SUCCESS);
        c.raw(&[header(command, 1, 0, 1), vec![0; 100]].concat());
        assert!(hung_up(c), "command {command}");
    }
    // Sizes that are too small, too large for a stranger, or not SMB at all.
    for n in [0u32, 1, 63, 64 * 1024 + 1, 0x00ff_ffff, 0x8100_0044, u32::MAX] {
        let mut c = Client::new(s.port());
        c.s.write_all(&n.to_be_bytes()).unwrap();
        assert!(hung_up(c), "{n}");
    }
    // Older dialects are told so.
    let mut c = Client::new(s.port());
    let mut m = [header(0, 0, 0, 0), hello(true)].concat();
    m[102] = 2;
    c.raw(&m);
    assert_eq!(c.answer().unwrap().status, NOT_SUPPORTED);
    assert!(hung_up(c));
}

#[test]
fn a_message_without_the_right_signature_ends_the_connection() {
    let (s, share) = server(true);
    for how in 0..5 {
        let mut c = client(&s);
        let mut m = c.packed(5, &opening("planted", ALL, 7, 2, 0));
        c.sign(&mut m);
        match how {
            0 => m[16] &= !8,
            1 => m[48] ^= 1,
            2 => *m.last_mut().unwrap() ^= 1,
            // A number that was used before.
            3 => {
                m[24..32].copy_from_slice(&1u64.to_le_bytes());
                c.sign(&mut m);
            }
            // The login of someone else.
            _ => m[40] ^= 1,
        }
        c.raw(&m);
        if how == 4 {
            assert_eq!(c.answer().unwrap().status, USER_SESSION_DELETED);
        } else {
            assert!(hung_up(c), "{how}");
        }
    }
    assert_eq!(share.handles(), 0);
    let mut c = client(&s);
    assert_eq!(c.ask(5, &opening("planted", 1, 7, 1, 0)).status, OBJECT_NAME_NOT_FOUND);
}

#[test]
fn many_strangers_do_not_lock_the_owner_out() {
    let (s, _share) = server(true);
    let mut idle: Vec<_> = (0..200).map(|_| TcpStream::connect(("127.0.0.1", s.port())).unwrap()).collect();
    // Half a message each.
    for i in &mut idle {
        let _ = i.write_all(&[0, 0, 0xff, 0xff, 0xfe]);
    }
    let mut c = client(&s);
    assert_eq!(c.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
    let there = |c: &Weak<Conn>| c.upgrade().is_some_and(|c| !c.gone());
    assert!(lock(&s.door.conns).iter().filter(|(c, _)| there(c)).count() <= MAX_STRANGERS + 1);
}

/// The newest gets in, however many came just before it.
#[test]
fn a_burst_of_strangers_does_not_turn_the_next_one_away() {
    let (s, _share) = server(true);
    for round in 0..3 {
        let burst: Vec<_> = (0..150).map(|_| TcpStream::connect(("127.0.0.1", s.port())).unwrap()).collect();
        let mut c = Client::new(s.port());
        assert_eq!(c.login(true), SUCCESS, "{round}");
        drop(burst);
    }
}

/// The same port of a program can lead to another address of this PC as well.
#[test]
fn a_connection_to_another_address_is_not_taken_for_ours() {
    let ours = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ours.local_addr().unwrap().port();
    let Ok(_other) = std::net::TcpListener::bind(("127.0.0.2", port)) else { return };
    let c = TcpStream::connect(("127.0.0.2", port)).unwrap();
    let from = std::net::SocketAddr::from(([127, 0, 0, 1], c.local_addr().unwrap().port()));
    assert_eq!(net::owner(from, port), None);
    let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    assert_eq!(net::owner(c.local_addr().unwrap(), port), Some(std::process::id()));
}

/// And another address of this PC can have the same port. Whoever is there isn't Windows' client.
#[test]
fn a_connection_from_another_address_is_not_taken_for_ours() {
    let ours = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ours.local_addr().unwrap().port();
    let first = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let from = first.local_addr().unwrap().port();
    let Ok(_second) = net::connect_from("127.0.0.2", from, port) else { panic!("somebody has 127.0.0.2:{from}") };
    for _ in 0..2 {
        let (_, peer) = ours.accept().unwrap();
        assert_eq!(peer.port(), from);
        let known = (peer.ip() == std::net::Ipv4Addr::LOCALHOST).then(std::process::id);
        assert_eq!(net::owner(peer, port), known, "{peer}");
    }
}

#[test]
fn no_other_program_can_take_the_port() {
    let (s, _share) = server(true);
    assert_eq!(net::listener(s.port()), Some(std::process::id()));
    // The one for all addresses is kept free by a reservation, which needs an administrator.
    for reuse in [false, true] {
        assert!(!net::squat("127.0.0.1", s.port(), reuse), "{reuse}");
    }
    let port = s.port();
    drop(s);
    // It is free as soon as the server is gone, so the next one can have it.
    assert_eq!(net::listener(port), None);
    assert!(net::squat("127.0.0.1", port, false));
}

#[test]
fn a_program_that_is_not_windows_is_cut_off() {
    let me = login::myself();
    let s = Server::start(me.user, Port::Any, Peers::Windows).unwrap();
    let mut c = Client::new(s.port());
    c.raw(&[header(0, 0, 0, 0), hello(true)].concat());
    assert!(hung_up(c));
}

/// Every kind of request that a client can make, valid as it is.
fn samples(file: [u8; 16]) -> Vec<(u16, Vec<u8>)> {
    let query = |kind: u8, class: u8| (16, [&[41, 0, kind, class, 0, 16, 0, 0][..], &[0; 16], &file, &[0]].concat());
    let set = |class: u8, data: &[u8]| (17, [&[33, 0, 1, class][..], &(data.len() as u32).to_le_bytes(), &[96, 0, 0, 0, 0, 0, 0, 0], &file, data].concat());
    let mut with_contexts = opening("hello.txt", 1, 7, 1, 0);
    with_contexts.resize(72, 0);
    let at = (64 + with_contexts.len()) as u32;
    with_contexts[48..52].copy_from_slice(&at.to_le_bytes());
    with_contexts[52..56].copy_from_slice(&48u32.to_le_bytes());
    for (name, next) in [(b"MxAc", 24u8), (b"QFid", 0)] {
        with_contexts.extend([next, 0, 0, 0, 16, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        with_contexts.extend(name);
        with_contexts.extend([0; 4]);
    }
    let pattern = utf16("*");
    let list = [&[33, 0, 37, 0, 0, 0, 0, 0][..], &file, &[96, 0, pattern.len() as u8, 0, 0, 16, 0, 0], &pattern].concat();
    let rename = [&[0; 16][..], &8u32.to_le_bytes(), &utf16("name")].concat();
    let mut all = vec![
        (3, [&[9, 0, 0, 0, 72, 0, 10, 0][..], &utf16(r"\\a\b")].concat()),
        (5, opening("a", ALL, 7, 3, 0)),
        (5, with_contexts),
        (7, [&[24, 0, 0, 0, 0, 0, 0, 0][..], &file].concat()),
        (8, reading(file, 0, 4096)),
        (9, writing(file, 0, &[1; 64])),
        (10, locking(file, &[(0, 10, 2 | 16)])),
        (10, locking(file, &[(0, 10, 4)])),
        (11, [&[57, 0, 0, 0, 4, 2, 0x14, 0][..], &file, &[0; 33]].concat()),
        (13, vec![4, 0, 0, 0]),
        (14, list),
        (15, [&[32, 0, 1, 0, 0, 16, 0, 0][..], &file, &[0xff, 1, 0, 0, 0, 0, 0, 0]].concat()),
        set(4, &[0; 40]),
        set(10, &rename),
        set(13, &[0]),
        set(20, &64u64.to_le_bytes()),
        set(19, &64u64.to_le_bytes()),
        (6, [&[24, 0, 0, 0, 0, 0, 0, 0][..], &file].concat()),
    ];
    all.extend([4, 5, 6, 7, 8, 14, 16, 17, 18, 22, 34, 35, 48, 59].map(|c| query(1, c)));
    all.extend([1, 3, 4, 5, 7, 11, 99].map(|c| query(2, c)));
    all.push(query(3, 0));
    all
}

fn spoil(rng: &mut Rng, b: &mut Vec<u8>) {
    for _ in 0..=rng.below(3) {
        if b.is_empty() {
            return;
        }
        let i = rng.below(b.len() as u64) as usize;
        match rng.below(6) {
            0 => b[i] = rng.below(256) as u8,
            1 => b[i] ^= 1 << rng.below(8),
            2 => b[i] = 0xff,
            3 => b.truncate(i),
            4 => {
                let end = (i + 4).min(b.len());
                b[i..end].fill([0, 0xff, 0x7f, 0x80][rng.below(4) as usize]);
            }
            _ => b.extend(vec![0; rng.below(40) as usize]),
        }
    }
}

/// The parsers alone, with far more input than a connection could bring.
#[test]
fn no_message_upsets_the_parsers() {
    let mut rng = Rng(11);
    let rounds = std::env::var("FUZZ_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(200_000);
    let mut whole: Vec<(u16, Vec<u8>)> = samples([1; 16]);
    whole.push((0, hello(true)));
    whole.push((1, [&[25, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, 4, 0][..], &[0; 8], b"abcd"].concat()));
    let whole: Vec<_> = whole.into_iter().map(|(c, b)| (c, [header(c, 5, 1, 1), b].concat())).collect();
    for (c, m) in &whole {
        // As they are, all of them are understood.
        assert_eq!(wire::split(m).unwrap().len(), 1);
        match c {
            0 => assert!(wire::negotiate(m).unwrap().usable && wire::negotiate(m).unwrap().gmac),
            1 => assert_eq!(wire::setup(m).unwrap().token, b"abcd"),
            c => drop(wire::command(*c, m).unwrap().unwrap()),
        }
    }
    let mut understood = 0;
    for _ in 0..rounds {
        let (c, m) = &whole[rng.below(whole.len() as u64) as usize];
        let mut m = m.clone();
        spoil(&mut rng, &mut m);
        if let Ok(parts) = wire::split(&m) {
            assert!(parts.iter().all(|(_, r)| r.end <= m.len() && r.len() >= 64));
        }
        understood += usize::from(wire::command(*c, &m).is_ok());
        let _ = wire::command(rng.below(20) as u16, &m);
        let _ = (wire::is_old_hello(&m), wire::negotiate(&m), wire::setup(&m), wire::rename(&m));
        let mut chained = m.clone();
        chained.extend(m);
        let _ = wire::split(&chained);
    }
    assert!(understood > rounds / 20 && understood < rounds, "{understood} of {rounds}");
}

/// Spoiled requests with good signatures: from a client that went wrong after its login.
#[test]
fn no_request_upsets_the_server() {
    let (s, share) = server(true);
    let mut rng = Rng(12);
    let rounds = std::env::var("FUZZ_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(4_000);
    let mut c = client(&s);
    let (mut answered, mut lost) = (0, 0);
    let mut file = [0; 16];
    for i in 0..rounds {
        if i % 40 == 0 {
            let folder = u32::from(rng.below(2) == 0);
            let a = c.ask(5, &opening(if folder == 1 { "" } else { "hello.txt" }, 0x0200_0000, 7, 1, folder));
            file = if a.status == SUCCESS { a.file() } else { [0; 16] };
        }
        let all = samples(file);
        let (command, body) = &all[rng.below(all.len() as u64) as usize];
        let mut body = body.clone();
        if rng.below(4) != 0 {
            spoil(&mut rng, &mut body);
        }
        if body.is_empty() || !c.post(*command, &body) {
            continue;
        }
        // An answer, and maybe one to an earlier request. Never silence.
        let wanted = c.message - 16;
        let ok = loop {
            match c.answer() {
                Some(a) if a.message == wanted => break true,
                Some(_) => {}
                None => break false,
            }
        };
        if ok {
            answered += 1;
        } else {
            lost += 1;
            c = client(&s);
        }
    }
    // The signature was right each time, so nothing here is a reason to hang up.
    assert_eq!(lost, 0);
    assert!(answered > rounds * 9 / 10);
    drop(c);
    let mut c = client(&s);
    assert_eq!(c.ask(13, &[4, 0, 0, 0]).status, SUCCESS);
    assert!(share.tick(), "the volume is still fine");
}

/// Bytes from a program that never speaks the protocol properly.
#[test]
fn no_stranger_upsets_the_server() {
    let (s, _share) = server(true);
    let mut rng = Rng(13);
    for _ in 0..600 {
        let mut c = Client::new(s.port());
        let mut first = [header(0, 0, 0, 0), hello(rng.below(2) == 0)].concat();
        if rng.below(2) == 0 {
            spoil(&mut rng, &mut first);
        }
        if first.is_empty() || !c.raw(&first) || c.answer().is_none() {
            continue;
        }
        let token = if rng.below(2) == 0 { Sspi::new().step(&[]) } else { (0..rng.below(300)).map(|_| rng.below(256) as u8).collect() };
        let mut m = [header(1, 1, 0, 0), vec![25, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0], (token.len() as u16).to_le_bytes().to_vec(), vec![0; 8], token].concat();
        spoil(&mut rng, &mut m);
        let _ = c.raw(&m);
        let _ = c.s.shutdown(Shutdown::Write);
        while c.frame().is_some() {}
    }
    client(&s);
}
