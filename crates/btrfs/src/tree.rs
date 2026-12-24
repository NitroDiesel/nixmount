//! Reading B-trees. Every node is checksum-verified, structurally validated and compared
//! with what its parent says about it before any field in it is used.
use crate::{bad, Fs, Key, Root, K_ROOT_ITEM};
use fscore::{FsError, Le, Result};
use std::sync::Arc;

pub const HDR: usize = 0x65;
pub const LEAF_ITEM: usize = 25;
pub const KEY_PTR: usize = 33;
/// Linux has no trees higher than this.
const MAX_LEVEL: u8 = 8;

pub fn nritems(b: &[u8]) -> usize {
    b.u32_at(0x60) as usize
}
pub fn level(b: &[u8]) -> u8 {
    b.u8_at(0x64)
}
pub fn owner(b: &[u8]) -> u64 {
    b.u64_at(0x58)
}
pub fn generation(b: &[u8]) -> u64 {
    b.u64_at(0x50)
}

pub fn key_at(b: &[u8], o: usize) -> Key {
    Key { obj: b.u64_at(o), ty: b.u8_at(o + 8), off: b.u64_at(o + 9) }
}

pub fn item_key(b: &[u8], i: usize) -> Key {
    key_at(b, HDR + i * LEAF_ITEM)
}

/// Byte range of a leaf item's data within the node.
pub fn item_range(b: &[u8], i: usize) -> std::ops::Range<usize> {
    let o = HDR + i * LEAF_ITEM;
    let (off, size) = (b.u32_at(o + 17) as usize, b.u32_at(o + 21) as usize);
    HDR + off..HDR + off + size
}

pub fn item_data(b: &[u8], i: usize) -> &[u8] {
    &b[item_range(b, i)]
}

pub fn node_key(b: &[u8], i: usize) -> Key {
    key_at(b, HDR + i * KEY_PTR)
}

pub fn node_ptr(b: &[u8], i: usize) -> u64 {
    b.u64_at(HDR + i * KEY_PTR + 17)
}

/// What a parent block, root item or superblock records about the tree block it points to.
/// A copy that disagrees is stale or misplaced, however good its checksum.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub bytenr: u64,
    pub level: u8,
    pub gen: u64,
    /// The block's first key. Only a parent block records it.
    pub first: Option<Key>,
    /// The key at which the next block of the same level takes over. Keys at or past it belong
    /// there, so a tree can't lead to one block twice, and going through it has an end.
    pub end: Option<Key>,
}

impl From<Root> for Link {
    fn from(r: Root) -> Link {
        Link { bytenr: r.bytenr, level: r.level, gen: r.gen, first: None, end: None }
    }
}

impl Link {
    /// Pointer number i of an interior node, whose own keys stop at `end`.
    pub fn child(b: &[u8], i: usize, end: Option<Key>) -> Link {
        Link {
            bytenr: node_ptr(b, i),
            level: level(b).saturating_sub(1),
            gen: b.u64_at(HDR + i * KEY_PTR + 25),
            first: Some(node_key(b, i)),
            end: if i + 1 < nritems(b) { Some(node_key(b, i + 1)) } else { end },
        }
    }

    /// The block that a path of (node, slot) leads to.
    fn below(path: &[(Arc<[u8]>, usize)]) -> Option<Link> {
        path.iter().fold(None, |at: Option<Link>, (b, slot)| Some(Link::child(b, *slot, at.and_then(|l| l.end))))
    }

    fn check(&self, b: &[u8]) -> Result<()> {
        let at = self.bytenr;
        if level(b) != self.level || level(b) >= MAX_LEVEL {
            return bad(format!("tree block {at:#x} has the wrong level"));
        }
        if generation(b) != self.gen {
            let found = generation(b);
            return bad(format!("tree block {at:#x} is from generation {found}, not {}", self.gen));
        }
        let key = |i| if level(b) > 0 { node_key(b, i) } else { item_key(b, i) };
        let n = nritems(b);
        if self.first.is_some() && self.first != (n > 0).then(|| key(0)) {
            return bad(format!("tree block {at:#x} doesn't start where its parent says"));
        }
        if self.end.is_some_and(|end| n > 0 && key(n - 1) >= end) {
            return bad(format!("tree block {at:#x} has keys that belong to the next one"));
        }
        Ok(())
    }
}

impl Root {
    pub fn from_item(d: &[u8]) -> Root {
        Root { bytenr: d.u64_at(176), level: d.u8_at(238), gen: d.u64_at(160) }
    }

    /// The root tree and chunk tree a superblock commits to.
    pub fn from_super(sb: &[u8]) -> (Root, Root) {
        (
            Root { bytenr: sb.u64_at(0x50), level: sb.u8_at(0xC6), gen: sb.u64_at(0x48) },
            Root { bytenr: sb.u64_at(0x58), level: sb.u8_at(0xC7), gen: sb.u64_at(0xA4) },
        )
    }
}

/// Rejects a node whose structure could mislead later reads.
pub fn validate(b: &[u8], nodesize: usize) -> Result<()> {
    let n = nritems(b);
    if level(b) > 0 {
        if HDR + n * KEY_PTR > nodesize {
            return bad("too many pointers in node");
        }
        if n == 0 {
            return bad("empty interior node");
        }
        for i in 1..n {
            if node_key(b, i - 1) >= node_key(b, i) {
                return bad("node keys out of order");
            }
        }
        return Ok(());
    }
    if HDR + n * LEAF_ITEM > nodesize {
        return bad("too many items in leaf");
    }
    let mut prev_end = nodesize - HDR;
    for i in 0..n {
        let o = HDR + i * LEAF_ITEM;
        let (off, size) = (b.u32_at(o + 17) as usize, b.u32_at(o + 21) as usize);
        if off + size != prev_end || off < n * LEAF_ITEM {
            return bad("leaf item data overlaps");
        }
        prev_end = off;
        if i > 0 && item_key(b, i - 1) >= item_key(b, i) {
            return bad("leaf keys out of order");
        }
    }
    Ok(())
}

/// A position in a tree: one (node, slot) per level, root first, leaf last.
pub struct Path {
    pub nodes: Vec<(Arc<[u8]>, usize)>,
}

impl Path {
    pub fn leaf(&self) -> &[u8] {
        &self.nodes[self.nodes.len() - 1].0
    }
    pub fn slot(&self) -> usize {
        self.nodes[self.nodes.len() - 1].1
    }
    pub fn key(&self) -> Option<Key> {
        (self.slot() < nritems(self.leaf())).then(|| item_key(self.leaf(), self.slot()))
    }
    pub fn data(&self) -> &[u8] {
        item_data(self.leaf(), self.slot())
    }
}

impl Fs {
    /// Whether bytes read from disk are the block `at` refers to, whole and up to date.
    pub fn check_node(&self, at: &Link, b: &[u8]) -> Result<()> {
        if b.u64_at(0x30) != at.bytenr
            || b[0x20..0x30] != self.fsid
            || !self.csum_matches(&b[0x20..], &b[..self.csum_size])
        {
            return bad(format!("checksum mismatch at {:#x}", at.bytenr));
        }
        at.check(b)?;
        validate(b, self.nodesize)
    }

    /// Fetches a tree block, taking the first copy that passes every check.
    pub fn node(&self, at: impl Into<Link>) -> Result<Arc<[u8]>> {
        let at = at.into();
        if let Some(b) = self.txn_node(at.bytenr) {
            // The parent's copy of the keys can lag behind an edit in progress.
            Link { first: None, end: None, ..at }.check(&b)?;
            return Ok(b);
        }
        if let Some(b) = self.cache.get(at.bytenr).filter(|b| at.check(b).is_ok()) {
            return Ok(b);
        }
        let mut v = vec![0u8; self.nodesize];
        let mut why = FsError::Corrupt("no readable copy".into());
        for m in 0..self.chunk_at(at.bytenr)?.mirrors() {
            match self.read_mirror(at.bytenr, &mut v, m).and_then(|()| self.check_node(&at, &v)) {
                Ok(()) => {
                    let b: Arc<[u8]> = v.into();
                    self.cache.insert(at.bytenr, b.clone());
                    return Ok(b);
                }
                Err(e) => why = e,
            }
        }
        Err(why)
    }

    /// Finds the first item with key `>= key`.
    pub fn search(&self, root: Root, key: Key) -> Result<Path> {
        let mut nodes = vec![];
        let mut cur = self.node(root)?;
        for lvl in (0..=root.level).rev() {
            let n = nritems(&cur);
            if lvl == 0 {
                let (mut lo, mut hi) = (0, n);
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    if item_key(&cur, mid) < key {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                nodes.push((cur.clone(), lo));
                break;
            }
            if n == 0 {
                return bad("empty interior node");
            }
            // The last child whose first key is <= key.
            let (mut lo, mut hi) = (0, n);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if node_key(&cur, mid) <= key {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let slot = lo.saturating_sub(1);
            nodes.push((cur, slot));
            let Some(below) = Link::below(&nodes) else { break };
            cur = self.node(below)?;
        }
        let mut p = Path { nodes };
        if p.slot() >= nritems(p.leaf()) {
            self.next_leaf(&mut p)?;
        }
        Ok(p)
    }

    /// Moves to the following leaf. At the end of the tree the path stays past-the-end.
    fn next_leaf(&self, p: &mut Path) -> Result<bool> {
        let depth = p.nodes.len();
        for up in (0..depth.saturating_sub(1)).rev() {
            let (node, slot) = &p.nodes[up];
            if slot + 1 < nritems(node) {
                let start = slot + 1;
                p.nodes[up].1 = start;
                for d in up..depth - 1 {
                    let Some(below) = Link::below(&p.nodes[..=d]) else { return Ok(false) };
                    p.nodes[d + 1] = (self.node(below)?, 0);
                }
                return Ok(true);
            }
        }
        let n = nritems(p.leaf());
        let last = depth - 1;
        p.nodes[last].1 = n;
        Ok(false)
    }

    pub fn advance(&self, p: &mut Path) -> Result<bool> {
        let last = p.nodes.len() - 1;
        p.nodes[last].1 += 1;
        if p.slot() < nritems(p.leaf()) {
            return Ok(true);
        }
        self.next_leaf(p)
    }

    /// Exact-match lookup.
    pub fn get(&self, root: Root, key: Key) -> Result<Option<Vec<u8>>> {
        let p = self.search(root, key)?;
        Ok((p.key() == Some(key)).then(|| p.data().to_vec()))
    }

    /// Visits items from `start`, ascending, until `f` returns false.
    pub fn scan(&self, root: Root, start: Key, f: &mut dyn FnMut(Key, &[u8]) -> Result<bool>) -> Result<()> {
        let mut p = self.search(root, start)?;
        while let Some(k) = p.key() {
            if !f(k, p.data())? || !self.advance(&mut p)? {
                break;
            }
        }
        Ok(())
    }

    /// Last item with key `<= key`, searching back across leaves if needed.
    pub fn find_le(&self, root: Root, key: Key) -> Result<Option<(Key, Vec<u8>)>> {
        let p = self.search(root, key)?;
        if p.key() == Some(key) {
            return Ok(Some((key, p.data().to_vec())));
        }
        let last = p.nodes.len() - 1;
        if p.slot() > 0 && p.slot() <= nritems(p.leaf()) {
            let i = p.slot() - 1;
            return Ok(Some((item_key(p.leaf(), i), item_data(p.leaf(), i).to_vec())));
        }
        // `key` sorts before everything in this leaf: step to the previous leaf.
        for up in (0..last).rev() {
            let (node, slot) = &p.nodes[up];
            if *slot > 0 {
                let mut at = Link::child(node, slot - 1, None);
                let mut cur = self.node(at)?;
                while level(&cur) > 0 {
                    let i = nritems(&cur).saturating_sub(1);
                    at = Link::child(&cur, i, at.end);
                    cur = self.node(at)?;
                }
                let n = nritems(&cur);
                return Ok((n > 0).then(|| (item_key(&cur, n - 1), item_data(&cur, n - 1).to_vec())));
            }
        }
        Ok(None)
    }

    /// Reads a root item's tree location by subvolume id.
    pub fn root_item(&self, id: u64) -> Result<(Key, Vec<u8>)> {
        let mut out = None;
        let start = Key { obj: id, ty: K_ROOT_ITEM, off: 0 };
        self.scan(self.root_tree, start, &mut |k, d| {
            if k.obj == id && k.ty == K_ROOT_ITEM {
                out = Some((k, d.to_vec()));
            }
            Ok(false)
        })?;
        out.ok_or(FsError::NotFound)
    }

    /// Whether tree `id` exists. Failing to find out is an error, not a no.
    pub fn has_tree(&self, id: u64) -> Result<bool> {
        match self.root_item(id) {
            Ok(_) => Ok(true),
            Err(FsError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Current root of tree `id`, seeing uncommitted changes.
    pub fn tree(&self, id: u64) -> Result<Root> {
        if let Some(r) = self.txn_root(id) {
            return Ok(r);
        }
        let (_, item) = self.root_item(id)?;
        Ok(Root::from_item(&item))
    }
}
