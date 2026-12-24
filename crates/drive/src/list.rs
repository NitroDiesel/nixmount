//! Directory searches, formatted as the native directory information classes.
use super::*;

/// Position of one directory handle.
#[derive(Default)]
pub(super) struct Scan {
    /// Captured by the first query and kept across restarts.
    pattern: Option<Vec<u16>>,
    cookie: u64,
    /// How many of "." and ".." have been considered.
    dots: usize,
    found: bool,
    done: bool,
}

/// Entries in the caller's buffer. They take no other memory, however many there are.
struct Page<'a> {
    out: &'a mut [u8],
    name_at: usize,
    used: usize,
    /// Where the last entry begins.
    last: Option<usize>,
    single: bool,
    /// One didn't fit.
    full: bool,
}

impl Page<'_> {
    /// Adds a name, and for [`Page::entries`] what it stands for. False if there is no room.
    fn add(&mut self, name: &[u16], ino: Ino) -> bool {
        let start = self.used.next_multiple_of(8);
        let bytes = name.len() * 2;
        let end = start + self.name_at + bytes;
        if end > self.out.len() || self.single && self.last.is_some() {
            self.full = true;
            return false;
        }
        self.out[self.used..end].fill(0);
        let b = &mut self.out[start..end];
        let length_at = if self.name_at == 12 { 8 } else { 60 };
        b[length_at..length_at + 4].copy_from_slice(&(bytes as u32).to_le_bytes());
        if self.name_at > 12 {
            b[8..16].copy_from_slice(&ino.tree.to_le_bytes());
            b[16..24].copy_from_slice(&ino.id.to_le_bytes());
        }
        for (dst, unit) in b[self.name_at..].as_chunks_mut::<2>().0.iter_mut().zip(name) {
            *dst = unit.to_le_bytes();
        }
        if let Some(last) = self.last {
            self.out[last..last + 4].copy_from_slice(&((start - last) as u32).to_le_bytes());
        }
        (self.last, self.used) = (Some(start), end);
        true
    }

    /// Completes each entry with what `fill` writes over the first 60 bytes.
    fn entries(&mut self, fill: impl Fn(Ino, &mut [u8]) -> Result<()>) -> Result<()> {
        let Some(last) = self.last.filter(|_| self.name_at > 12) else {
            return Ok(());
        };
        let mut at = 0;
        loop {
            let b = &mut self.out[at..self.used];
            let number = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or_default());
            let ino = Ino { tree: number(8), id: number(16) };
            let next = number(0) as u32 as usize;
            fill(ino, b)?;
            if at == last {
                return Ok(());
            }
            at += next;
        }
    }
}

/// Offsets of the file ID and the name. Every class but the names one shares
/// the first 64 bytes.
fn layout(class: u8) -> Option<(Option<usize>, usize)> {
    Some(match class {
        1 => (None, 64),
        2 => (None, 68),
        3 => (None, 94),
        12 => (None, 12),
        37 => (Some(96), 104),
        38 => (Some(72), 80),
        60 => (Some(72), 88),
        63 => (Some(72), 114),
        _ => return None,
    })
}

impl Session {
    pub(super) fn list(
        &self,
        state: &State,
        dir: &Open,
        ino: Ino,
        args: &ListArgs,
        wanted: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let (id_at, name_at) = layout(args.class).ok_or(Fail::Status(Status::Unsupported))?;
        if self.fs.stat(ino)?.kind != FileKind::Dir {
            return refuse(Status::NotDir);
        }
        let out = out
            .get_mut(..args.capacity as usize)
            .ok_or(Fail::Status(Status::Invalid))?;
        let mut scan = lock(&dir.scan);
        if args.restart {
            *scan = Scan {
                pattern: scan.pattern.take(),
                ..Scan::default()
            };
        }
        let pattern = match (&scan.pattern, wanted) {
            (Some(pattern), _) => pattern.clone(),
            (None, []) => vec![u16::from(b'*')],
            (None, data) => units(data),
        };
        // Programs retry with a full path when they see this status.
        if !names::searchable(&pattern) {
            return refuse(Status::BadName);
        }
        scan.pattern = Some(pattern.clone());
        let mut page = Page {
            out,
            name_at,
            used: 0,
            last: None,
            single: args.single,
            full: false,
        };
        let mut at = (scan.dots, scan.cookie);
        if scan.done {
        } else if names::has_wildcards(&pattern) {
            let hidden = |name: &[u8]| state.hides(ino, name);
            self.search(dir, ino, &names::fold(&pattern), &hidden, &mut at, &mut page)?;
        } else {
            let found = match self.resolve(state, ino, &pattern) {
                Err(Fail::Status(Status::BadName)) => None,
                other => other?,
            };
            if let Some((name, ino)) = found {
                let kind = self.fs.stat(ino).map(|st| st.kind);
                if !matches!(kind, Ok(kind) if !matches!(kind, FileKind::File | FileKind::Dir)) {
                    page.add(&names::to_windows(&name), ino);
                }
            }
        }
        page.entries(|ino, b| {
            let info = self.info(ino)?;
            for (dst, t) in b[8..40].as_chunks_mut::<8>().0.iter_mut().zip(info.times) {
                *dst = t.to_le_bytes();
            }
            b[40..48].copy_from_slice(&info.size.to_le_bytes());
            b[48..56].copy_from_slice(&info.allocated.to_le_bytes());
            b[56..60].copy_from_slice(&info.attributes(self.writable).to_le_bytes());
            if let Some(at) = id_at {
                b[at..at + 8].copy_from_slice(&info.object.to_le_bytes());
            }
            Ok(())
        })?;
        (scan.dots, scan.cookie) = at;
        scan.done |= !page.full;
        if page.last.is_some() {
            scan.found = true;
            return Ok(page.used);
        }
        refuse(if page.full {
            Status::TooSmall
        } else if scan.found {
            Status::End
        } else {
            Status::NoMatch
        })
    }

    /// Adds the matches after `at`, how many dots and the engine's cookie, which it moves on.
    /// Symbolic links and special files stay hidden.
    fn search(
        &self,
        dir: &Open,
        ino: Ino,
        pattern: &[u16],
        hidden: &dyn Fn(&[u8]) -> bool,
        at: &mut (usize, u64),
        page: &mut Page<'_>,
    ) -> Result<()> {
        for (n, dots) in [".", ".."].into_iter().enumerate().skip(at.0) {
            let name: Vec<_> = dots.encode_utf16().collect();
            if dir.path.is_empty() || !names::matches(pattern, &name) {
                continue;
            }
            if !page.add(&name, if n == 0 { ino } else { dir.parent }) {
                return Ok(());
            }
            *at = (n + 1, 0);
        }
        self.fs.read_dir(ino, at.1, &mut |cookie, e| {
            if !matches!(e.kind, FileKind::File | FileKind::Dir) || hidden(&e.name) {
                return true;
            }
            let name = names::to_windows(&e.name);
            if !names::matches(pattern, &name) {
                return true;
            }
            if !page.add(&name, e.ino) {
                return false;
            }
            *at = (2, cookie);
            true
        })?;
        Ok(())
    }
}
