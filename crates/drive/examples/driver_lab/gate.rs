//! An engine whose file contents can be made unreadable for a while. Loading
//! the pages of a mapped file then fails, but writing the file still works.
use fscore::*;
use std::sync::atomic::{AtomicBool, Ordering};

static CLOSED: AtomicBool = AtomicBool::new(false);

/// Contents cannot be read while this exists.
pub(super) struct Closed(());

impl Closed {
    pub(super) fn new() -> Self {
        CLOSED.store(true, Ordering::Release);
        Self(())
    }
}

impl Drop for Closed {
    fn drop(&mut self) {
        CLOSED.store(false, Ordering::Release);
    }
}

pub(super) struct Gate(pub(super) Box<dyn Filesystem>);

impl Filesystem for Gate {
    fn read(&self, ino: Ino, off: u64, buf: &mut [u8]) -> Result<usize> {
        if CLOSED.load(Ordering::Acquire) {
            return Err(std::io::Error::other("the test refuses to read").into());
        }
        self.0.read(ino, off, buf)
    }

    fn info(&self) -> VolumeInfo {
        self.0.info()
    }
    fn root(&self) -> Ino {
        self.0.root()
    }
    fn lookup(&self, dir: Ino, name: &[u8]) -> Result<Ino> {
        self.0.lookup(dir, name)
    }
    fn stat(&self, ino: Ino) -> Result<Stat> {
        self.0.stat(ino)
    }
    fn read_dir(
        &self,
        dir: Ino,
        start: u64,
        out: &mut dyn FnMut(u64, DirEntry) -> bool,
    ) -> Result<()> {
        self.0.read_dir(dir, start, out)
    }
    fn read_link(&self, ino: Ino) -> Result<Vec<u8>> {
        self.0.read_link(ino)
    }
    fn list_xattrs(&self, ino: Ino) -> Result<Vec<Vec<u8>>> {
        self.0.list_xattrs(ino)
    }
    fn get_xattr(&self, ino: Ino, name: &[u8]) -> Result<Vec<u8>> {
        self.0.get_xattr(ino, name)
    }
    fn create(&self, dir: Ino, name: &[u8], node: NewNode, owner: Owner) -> Result<Ino> {
        self.0.create(dir, name, node, owner)
    }
    fn link(&self, ino: Ino, dir: Ino, name: &[u8]) -> Result<()> {
        self.0.link(ino, dir, name)
    }
    fn unlink(&self, dir: Ino, name: &[u8]) -> Result<()> {
        self.0.unlink(dir, name)
    }
    fn rmdir(&self, dir: Ino, name: &[u8]) -> Result<()> {
        self.0.rmdir(dir, name)
    }
    fn rename(&self, from: Ino, name: &[u8], to: Ino, new: &[u8], replace: bool) -> Result<()> {
        self.0.rename(from, name, to, new, replace)
    }
    fn write(&self, ino: Ino, off: u64, data: &[u8]) -> Result<usize> {
        self.0.write(ino, off, data)
    }
    fn write_full(&self, ino: Ino, off: u64, data: &[u8]) -> Result<()> {
        self.0.write_full(ino, off, data)
    }
    fn set_attr(&self, ino: Ino, attr: &SetAttr) -> Result<Stat> {
        self.0.set_attr(ino, attr)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn unmount(&self) -> Result<()> {
        self.0.unmount()
    }
}
