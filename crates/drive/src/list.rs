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

/// Entries that one answer has at most, however short their names are.
const MAX_ENTRIES: usize = 8192;

struct Entry {
    name: Vec<u16>,
    ino: Ino,
    /// Position after this entry: dots, cookie.
    next: (usize, u64),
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
        let limit = if args.single {
            1
        } else {
            MAX_ENTRIES
        };
        let (entries, more) = if names::has_wildcards(&pattern) {
            let size = |name: &[u16]| name_at + name.len() * 2;
            self.page(dir, ino, &scan, &names::fold(&pattern), limit, out.len(), size)?
        } else if scan.done {
            (vec![], false)
        } else {
            let found = match self.resolve(ino, &pattern) {
                Err(Fail::Status(Status::BadName)) => None,
                other => other?,
            };
            let found = found.filter(|(_, ino)| {
                let kind = self.fs.stat(*ino).map(|st| st.kind);
                !matches!(kind, Ok(kind) if !matches!(kind, FileKind::File | FileKind::Dir))
            });
            let entry = found.map(|(name, ino)| Entry {
                name: names::to_windows(&name),
                ino,
                next: (0, 0),
            });
            (entry.into_iter().collect(), false)
        };
        let count = entries.len();
        let mut used = 0usize;
        let mut last = 0;
        let mut written = 0;
        for e in entries {
            let start = used.next_multiple_of(8);
            let bytes = e.name.len() * 2;
            let end = start + name_at + bytes;
            if end > out.len() {
                break;
            }
            out[used..end].fill(0);
            let b = &mut out[start..end];
            if name_at == 12 {
                b[8..12].copy_from_slice(&(bytes as u32).to_le_bytes());
            } else {
                let info = self.info(e.ino)?;
                for (dst, t) in b[8..40].as_chunks_mut::<8>().0.iter_mut().zip(info.times) {
                    *dst = t.to_le_bytes();
                }
                b[40..48].copy_from_slice(&info.size.to_le_bytes());
                b[48..56].copy_from_slice(&info.allocated.to_le_bytes());
                b[56..60].copy_from_slice(&info.attributes(self.writable).to_le_bytes());
                b[60..64].copy_from_slice(&(bytes as u32).to_le_bytes());
                if let Some(at) = id_at {
                    b[at..at + 8].copy_from_slice(&info.object.to_le_bytes());
                }
            }
            for (dst, unit) in b[name_at..].as_chunks_mut::<2>().0.iter_mut().zip(&e.name) {
                *dst = unit.to_le_bytes();
            }
            if written > 0 {
                out[last..last + 4].copy_from_slice(&((start - last) as u32).to_le_bytes());
            }
            (last, used) = (start, end);
            written += 1;
            (scan.dots, scan.cookie) = e.next;
        }
        if written == count && !more {
            scan.done = true;
        }
        if written > 0 {
            scan.found = true;
            return Ok(used);
        }
        refuse(if count > 0 {
            Status::TooSmall
        } else if scan.found {
            Status::End
        } else {
            Status::NoMatch
        })
    }

    /// Up to `limit` matches from the current position, but not many more than
    /// fit in `room`, and whether there may be more. Symbolic links and special
    /// files stay hidden.
    #[allow(clippy::too_many_arguments)]
    fn page(
        &self,
        dir: &Open,
        ino: Ino,
        scan: &Scan,
        pattern: &[u16],
        limit: usize,
        room: usize,
        size: impl Fn(&[u16]) -> usize,
    ) -> Result<(Vec<Entry>, bool)> {
        let mut entries = vec![];
        if scan.done {
            return Ok((entries, false));
        }
        for (n, dots) in [".", ".."].into_iter().enumerate().skip(scan.dots) {
            let name: Vec<_> = dots.encode_utf16().collect();
            if dir.path.is_empty() || !names::matches(pattern, &name) {
                continue;
            }
            if entries.len() == limit {
                return Ok((entries, true));
            }
            entries.push(Entry {
                name,
                ino: if n == 0 { ino } else { dir.parent },
                next: (n + 1, 0),
            });
        }
        let mut more = false;
        let mut used = 0;
        self.fs.read_dir(ino, scan.cookie, &mut |cookie, e| {
            if !matches!(e.kind, FileKind::File | FileKind::Dir) {
                return true;
            }
            let name = names::to_windows(&e.name);
            if !names::matches(pattern, &name) {
                return true;
            }
            if entries.len() == limit || used > room {
                more = true;
                return false;
            }
            used += size(&name);
            entries.push(Entry {
                name,
                ino: e.ino,
                next: (2, cookie),
            });
            true
        })?;
        Ok((entries, more))
    }
}
