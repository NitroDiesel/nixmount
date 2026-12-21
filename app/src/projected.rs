//! Windows Projected File System provider. The source is opened read-only.
//! Windows owns a disposable NTFS cache. No cached change is written back.
use crate::mounts::{HostOptions, Stats};
use crate::wide;
use fscore::{FileKind, Filesystem, FsError, Ino, Stat, Time};
use std::collections::HashMap;
use std::ffi::{c_void, OsString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{atomic::Ordering, Arc, Mutex, OnceLock};
use windows_sys::core::{GUID, HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::{FileSystem::*, ProjectedFileSystem::*};
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

type Context = PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT;
type Hr<T> = Result<T, HRESULT>;
const MISSING: HRESULT = 0x80070002u32 as i32;
const FULL: HRESULT = 0x8007007au32 as i32;
const LIMIT: usize = 100_000;
const CHUNK: usize = 1 << 20;
fn success(h: HRESULT) -> Hr<()> {
    if h < 0 {
        Err(h)
    } else {
        Ok(())
    }
}
fn io_error(e: FsError) -> HRESULT {
    match e {
        FsError::NotFound => MISSING,
        _ => E_FAIL,
    }
}

// Keep the optional DLL out of the import table. Browsing and setup must work
// even when Windows Projected File System has never been enabled.
macro_rules! imports {
    ($($name:ident: ($($arg:ty),*) -> $ret:ty),+ $(,)?) => {
        #[allow(non_snake_case)]
        struct Api { $($name: unsafe extern "system" fn($($arg),*) -> $ret),+ }
        impl Api {
            #[cfg(test)]
            fn stub() -> Self {
                Self { $($name: {
                    unsafe extern "system" fn empty($(_: $arg),*) -> $ret { Default::default() }
                    empty
                }),+ }
            }

            fn load() -> Option<Self> {
                // SAFETY: load only the System32 module, kept for process lifetime.
                // Signatures match projectedfslib.h, including BOOLEAN vs BOOL.
                unsafe {
                    let h = LoadLibraryExW(wide("ProjectedFSLib.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
                    if h.is_null() { return None; }
                    Some(Self { $($name: std::mem::transmute::<unsafe extern "system" fn() -> isize,
                        unsafe extern "system" fn($($arg),*) -> $ret>(
                            match GetProcAddress(h, concat!(stringify!($name), "\0").as_ptr()) {
                                Some(addr) => addr,
                                None => {
                                    FreeLibrary(h);
                                    return None;
                                }
                            }
                        )),+ })
                }
            }
        }
    };
}
imports! {
    PrjStartVirtualizing: (PCWSTR,*const PRJ_CALLBACKS,*const c_void,*const PRJ_STARTVIRTUALIZING_OPTIONS,*mut Context) -> HRESULT,
    PrjStopVirtualizing: (Context) -> (),
    PrjMarkDirectoryAsPlaceholder: (PCWSTR,PCWSTR,*const PRJ_PLACEHOLDER_VERSION_INFO,*const GUID) -> HRESULT,
    PrjFillDirEntryBuffer: (PCWSTR,*const PRJ_FILE_BASIC_INFO,PRJ_DIR_ENTRY_BUFFER_HANDLE) -> HRESULT,
    PrjFileNameMatch: (PCWSTR,PCWSTR) -> bool,
    PrjFileNameCompare: (PCWSTR,PCWSTR) -> i32,
    PrjWritePlaceholderInfo: (Context,PCWSTR,*const PRJ_PLACEHOLDER_INFO,u32) -> HRESULT,
    PrjAllocateAlignedBuffer: (Context,usize) -> *mut c_void,
    PrjFreeAlignedBuffer: (*const c_void) -> (),
    PrjWriteFileData: (Context,*const GUID,*const c_void,u64,u32) -> HRESULT,
    PrjGetVirtualizationInstanceInfo: (Context,*mut PRJ_VIRTUALIZATION_INSTANCE_INFO) -> HRESULT,
}
fn api() -> Option<&'static Api> {
    // Keep only a successful load, so turning the feature on later is noticed.
    static API: OnceLock<Api> = OnceLock::new();
    static LOAD: Mutex<()> = Mutex::new(());
    if let Some(api) = API.get() {
        return Some(api);
    }
    let _guard = LOAD.lock().unwrap_or_else(|e| e.into_inner());
    API.get().or_else(|| {
        let api = Api::load()?;
        Some(API.get_or_init(|| api))
    })
}
pub const SUPPORTS_WRITES: bool = false;
pub const SUPPORTS_ENCRYPTED: bool = false;

pub fn available() -> bool {
    api().is_some()
}

fn timestamp(time: Time) -> i64 {
    time.sec
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
        .saturating_add((time.nsec / 100) as i64)
        .max(0)
}
fn basic(st: &Stat, hidden: bool) -> Hr<PRJ_FILE_BASIC_INFO> {
    let dir = st.kind == FileKind::Dir;
    if !dir && st.kind != FileKind::File {
        return Err(MISSING);
    }
    Ok(PRJ_FILE_BASIC_INFO {
        IsDirectory: dir,
        FileSize: if dir {
            0
        } else {
            st.size.try_into().map_err(|_| E_FAIL)?
        },
        CreationTime: timestamp(st.crtime),
        LastAccessTime: timestamp(st.atime),
        LastWriteTime: timestamp(st.mtime),
        ChangeTime: timestamp(st.ctime),
        FileAttributes: FILE_ATTRIBUTE_READONLY
            | if dir { FILE_ATTRIBUTE_DIRECTORY } else { 0 }
            | if hidden { FILE_ATTRIBUTE_HIDDEN } else { 0 },
    })
}

struct Row {
    name: Vec<u16>,
    ino: Ino,
    info: PRJ_FILE_BASIC_INFO,
}
type Id = (u32, u16, u16, [u8; 8]);
fn id(g: &GUID) -> Id {
    (g.data1, g.data2, g.data3, g.data4)
}
struct Search {
    rows: Arc<Vec<Row>>,
    index: usize,
    pattern: Option<Vec<u16>>,
}
struct Provider {
    fs: Arc<dyn Filesystem>,
    hide_dotfiles: bool,
    stats: Arc<Stats>,
    api: &'static Api,
    searches: Mutex<HashMap<Id, Search>>,
    // Path lookup walks from the root. Keep parent listings too, or every
    // nested file read would enumerate all its ancestors again.
    recent: Mutex<Recent>,
}

#[derive(Default)]
struct Recent {
    entries: Vec<(Ino, Arc<Vec<Row>>)>,
    rows: usize,
}
impl Recent {
    fn get(&mut self, dir: Ino) -> Option<Arc<Vec<Row>>> {
        let i = self.entries.iter().position(|(saved, _)| *saved == dir)?;
        let entry = self.entries.remove(i);
        let rows = entry.1.clone();
        self.entries.push(entry);
        Some(rows)
    }

    fn insert(&mut self, dir: Ino, rows: Arc<Vec<Row>>) {
        // Another callback may have loaded the directory concurrently.
        if self.get(dir).is_some() {
            return;
        }
        while self.entries.len() >= 32 || self.rows + rows.len() > LIMIT {
            self.rows -= self.entries.remove(0).1.len();
        }
        self.rows += rows.len();
        self.entries.push((dir, rows));
    }
}

fn listing(
    fs: &dyn Filesystem,
    dir: Ino,
    hide: bool,
    cmp: impl Fn(&[u16], &[u16]) -> std::cmp::Ordering,
) -> Hr<Vec<Row>> {
    let mut entries = vec![];
    // Do not call back into the engine from its read_dir closure.
    fs.read_dir(dir, 0, &mut |_, e| {
        entries.push(e);
        entries.len() <= LIMIT
    })
    .map_err(io_error)?;
    if entries.len() > LIMIT {
        return Err(E_OUTOFMEMORY);
    }
    let mut rows = Vec::with_capacity(entries.len());
    for e in entries {
        let Some(component) = nixmount_image::host_component(&e.name) else {
            continue;
        };
        let name = wide(&component);
        if name.len() > 256 {
            return Err(E_INVALIDARG);
        }
        let st = fs.stat(e.ino).map_err(io_error)?;
        if !matches!(st.kind, FileKind::Dir | FileKind::File) {
            continue;
        }
        let info = basic(&st, hide && e.name.starts_with(b"."))?;
        rows.push(Row {
            name,
            ino: e.ino,
            info,
        });
    }
    rows.sort_unstable_by(|a, b| cmp(&a.name, &b.name));
    // Two Linux names can compare equal on NTFS. Never hydrate the wrong one.
    if rows
        .windows(2)
        .any(|pair| cmp(&pair[0].name, &pair[1].name).is_eq())
    {
        return Err(0x800700b7u32 as i32);
    }
    Ok(rows)
}

impl Provider {
    fn compare(&self, a: &[u16], b: &[u16]) -> std::cmp::Ordering {
        // SAFETY: both names are produced by wide() and terminated.
        unsafe { (self.api.PrjFileNameCompare)(a.as_ptr(), b.as_ptr()) }.cmp(&0)
    }
    fn list(&self, dir: Ino) -> Hr<Arc<Vec<Row>>> {
        if let Some(rows) = self.recent.lock().map_err(|_| E_FAIL)?.get(dir) {
            return Ok(rows);
        }
        let rows = Arc::new(listing(&*self.fs, dir, self.hide_dotfiles, |a, b| {
            self.compare(a, b)
        })?);
        self.recent
            .lock()
            .map_err(|_| E_FAIL)?
            .insert(dir, rows.clone());
        Ok(rows)
    }
    fn lookup(&self, path: &[u16]) -> Hr<(Ino, PRJ_FILE_BASIC_INFO)> {
        let mut ino = self.fs.root();
        let mut info = None;
        if !path.is_empty() {
            for part in path.split(|&c| c == 92) {
                if part.is_empty() || part.contains(&0) {
                    return Err(MISSING);
                }
                let rows = self.list(ino)?;
                let mut key = part.to_vec();
                key.push(0);
                let i = rows
                    .binary_search_by(|r| self.compare(&r.name, &key))
                    .map_err(|_| MISSING)?;
                ino = rows[i].ino;
                info = Some(rows[i].info);
            }
        }
        Ok((
            ino,
            match info {
                Some(i) => i,
                None => basic(&self.fs.stat(ino).map_err(io_error)?, false)?,
            },
        ))
    }
}

// SAFETY: ProjFS supplies NUL-terminated strings valid for this invocation.
unsafe fn text(p: PCWSTR) -> Hr<Vec<u16>> {
    if p.is_null() {
        return Err(E_INVALIDARG);
    }
    for n in 0..=32767 {
        if unsafe { *p.add(n) } == 0 {
            return Ok(unsafe { std::slice::from_raw_parts(p, n) }.to_vec());
        }
    }
    Err(E_INVALIDARG)
}

// All calls complete synchronously. No callback borrows Windows memory after returning.
fn callback(
    ptr: *const PRJ_CALLBACK_DATA,
    f: impl FnOnce(&Provider, &PRJ_CALLBACK_DATA) -> Hr<()>,
) -> HRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: called only by ProjFS. Mount holds the boxed provider until Stop returns.
        let data = unsafe { ptr.as_ref() }.ok_or(E_INVALIDARG)?;
        let p = unsafe { data.InstanceContext.cast::<Provider>().as_ref() }.ok_or(E_INVALIDARG)?;
        f(p, data)
    }))
    .unwrap_or(Err(E_FAIL))
    .err()
    .unwrap_or(S_OK)
}
unsafe extern "system" fn begin(d: *const PRJ_CALLBACK_DATA, g: *const GUID) -> HRESULT {
    callback(d, |p, d| {
        let (dir, info) = p.lookup(&unsafe { text(d.FilePathName) }?)?;
        if !info.IsDirectory {
            return Err(MISSING);
        }
        let rows = p.list(dir)?;
        let mut searches = p.searches.lock().map_err(|_| E_FAIL)?;
        if searches.len() >= 256
            || searches.values().map(|s| s.rows.len()).sum::<usize>() + rows.len() > LIMIT * 2
        {
            return Err(E_OUTOFMEMORY);
        }
        searches.insert(
            id(unsafe { &*g }),
            Search {
                rows,
                index: 0,
                pattern: None,
            },
        );
        Ok(())
    })
}
unsafe extern "system" fn end(d: *const PRJ_CALLBACK_DATA, g: *const GUID) -> HRESULT {
    callback(d, |p, _| {
        p.searches
            .lock()
            .map_err(|_| E_FAIL)?
            .remove(&id(unsafe { &*g }));
        Ok(())
    })
}
unsafe extern "system" fn enumerate(
    d: *const PRJ_CALLBACK_DATA,
    g: *const GUID,
    filter: PCWSTR,
    buffer: PRJ_DIR_ENTRY_BUFFER_HANDLE,
) -> HRESULT {
    callback(d, |p, d| {
        let mut searches = p.searches.lock().map_err(|_| E_FAIL)?;
        let s = searches.get_mut(&id(unsafe { &*g })).ok_or(E_INVALIDARG)?;
        if d.Flags & PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN != 0 {
            s.index = 0;
            s.pattern = None;
        }
        if s.pattern.is_none() {
            let mut v = if filter.is_null() {
                vec![]
            } else {
                unsafe { text(filter) }?
            };
            v.push(0);
            s.pattern = Some(v);
        }
        let mut sent = false;
        while let Some(r) = s.rows.get(s.index) {
            if let Some(pat) = &s.pattern {
                if pat.len() > 1
                    && !unsafe { (p.api.PrjFileNameMatch)(r.name.as_ptr(), pat.as_ptr()) }
                {
                    s.index += 1;
                    continue;
                }
            }
            // Leave the first row that did not fit for the next call.
            let result = unsafe { (p.api.PrjFillDirEntryBuffer)(r.name.as_ptr(), &r.info, buffer) };
            if sent && result == FULL {
                break;
            }
            success(result)?;
            sent = true;
            s.index += 1;
            if d.Flags & PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY != 0 {
                break;
            }
        }
        Ok(())
    })
}
unsafe extern "system" fn placeholder(d: *const PRJ_CALLBACK_DATA) -> HRESULT {
    callback(d, |p, d| {
        let (ino, info) = p.lookup(&unsafe { text(d.FilePathName) }?)?;
        let mut data = PRJ_PLACEHOLDER_INFO {
            FileBasicInfo: info,
            ..Default::default()
        };
        data.VersionInfo.ContentID[..8].copy_from_slice(&ino.tree.to_le_bytes());
        data.VersionInfo.ContentID[8..16].copy_from_slice(&ino.id.to_le_bytes());
        success(unsafe {
            (p.api.PrjWritePlaceholderInfo)(
                d.NamespaceVirtualizationContext,
                d.FilePathName,
                &data,
                size_of::<PRJ_PLACEHOLDER_INFO>() as u32,
            )
        })
    })
}
unsafe extern "system" fn deny(
    _: *const PRJ_CALLBACK_DATA,
    _: bool,
    _: PRJ_NOTIFICATION,
    _: PCWSTR,
    _: *mut PRJ_NOTIFICATION_PARAMETERS,
) -> HRESULT {
    E_ACCESSDENIED
}

fn span(offset: u64, len: u32, size: u64, align: u64) -> Hr<std::ops::Range<u64>> {
    if !align.is_power_of_two() || align > CHUNK as u64 || offset > size {
        return Err(E_INVALIDARG);
    }
    if len == 0 {
        return Ok(offset..offset);
    }
    let mask = align - 1;
    let hi = offset
        .checked_add(len as u64)
        .and_then(|v| v.checked_add(mask))
        .ok_or(E_INVALIDARG)?;
    Ok((offset & !mask)..(hi & !mask).min(size))
}
struct Buffer(*mut c_void, &'static Api);
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { (self.1.PrjFreeAlignedBuffer)(self.0) }
    }
}
unsafe extern "system" fn contents(d: *const PRJ_CALLBACK_DATA, offset: u64, len: u32) -> HRESULT {
    callback(d, |p, d| {
        let (ino, info) = p.lookup(&unsafe { text(d.FilePathName) }?)?;
        if info.IsDirectory {
            return Err(MISSING);
        }
        let ctx = d.NamespaceVirtualizationContext;
        let mut instance = PRJ_VIRTUALIZATION_INSTANCE_INFO::default();
        success(unsafe { (p.api.PrjGetVirtualizationInstanceInfo)(ctx, &mut instance) })?;
        let range = span(
            offset,
            len,
            info.FileSize as u64,
            instance.WriteAlignment as u64,
        )?;
        let mut pos = range.start;
        if pos == range.end {
            return Ok(());
        }
        let capacity = (range.end - pos).min(CHUNK as u64) as usize;
        let ptr = unsafe { (p.api.PrjAllocateAlignedBuffer)(ctx, capacity) };
        if ptr.is_null() {
            return Err(E_OUTOFMEMORY);
        }
        let buf = Buffer(ptr, p.api);
        // SAFETY: the API allocated capacity bytes. Each write is synchronous.
        unsafe {
            std::ptr::write_bytes(ptr.cast::<u8>(), 0, capacity);
        }
        while pos < range.end {
            let n = (range.end - pos).min(capacity as u64) as usize;
            let dst = unsafe { std::slice::from_raw_parts_mut(buf.0.cast::<u8>(), n) };
            let mut done = 0;
            while done < n {
                let got =
                    p.fs.read(ino, pos + done as u64, &mut dst[done..])
                        .map_err(io_error)?;
                if got == 0 {
                    return Err(E_FAIL);
                }
                done += got;
            }
            success(unsafe {
                (p.api.PrjWriteFileData)(ctx, &d.DataStreamId, buf.0, pos, n as u32)
            })?;
            p.stats.reads.fetch_add(1, Ordering::Relaxed);
            p.stats.read_bytes.fetch_add(n as u64, Ordering::Relaxed);
            pos += n as u64;
        }
        Ok(())
    })
}

pub struct Mount {
    pub mount_point: String,
    pub stats: Arc<Stats>,
    provider: Box<Provider>,
    context: usize,
    root: PathBuf,
    mapped: bool,
}
fn check_letter(point: &str) -> Result<(), String> {
    if !matches!(point.as_bytes(), [b'D'..=b'Z' | b'd'..=b'z', b':']) {
        return Err("Choose a free drive letter from D: to Z:".into());
    }
    let mut target = [0u16; 1024];
    // SAFETY: null terminated drive name and a buffer of the stated length.
    if unsafe {
        QueryDosDeviceW(
            wide(point).as_ptr(),
            target.as_mut_ptr(),
            target.len() as u32,
        )
    } != 0
        || std::io::Error::last_os_error().raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32)
    {
        return Err(format!("{point} is already in use or cannot be queried"));
    }
    Ok(())
}

impl Mount {
    pub fn start(fs: Arc<dyn Filesystem>, point: &str, opts: HostOptions) -> Result<Self, String> {
        if !fs.info().read_only
            || !opts.read_only
            || opts.codepage != 0
            || opts.uid.is_some()
            || opts.gid.is_some()
        {
            return Err("Projected drives require a read-only UTF-8 volume".into());
        }
        let api = api().ok_or(
            "Enable Windows Projected File System in Windows Features and restart NixMount",
        )?;
        check_letter(point)?;
        let mut guid = GUID::default();
        // SAFETY: guid is an owned output value.
        success(unsafe { CoCreateGuid(&mut guid) })
            .map_err(|_| "Cannot allocate a projection ID")?;
        let parent = crate::install::program_dir();
        std::fs::create_dir_all(&parent)
            .map_err(|e| format!("Cannot create the projection directory. Run setup first. {e}"))?;
        let (a, b, c, d) = id(&guid);
        let root = parent.join(format!(
            "view-{a:08x}{b:04x}{c:04x}{:016x}",
            u64::from_be_bytes(d)
        ));
        // Only SYSTEM and administrators may change this directory. Read-only
        // access matches the permissions of other service-mounted volumes.
        crate::config::create_private_dir(
            &root,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;AU)",
        )?;
        let stats = Arc::new(Stats::default());
        let provider = Box::new(Provider {
            fs,
            hide_dotfiles: opts.hide_dotfiles,
            stats: stats.clone(),
            api,
            searches: Mutex::default(),
            recent: Mutex::default(),
        });
        let mut mount = Mount {
            mount_point: point.to_string(),
            stats,
            provider,
            context: 0,
            root,
            mapped: false,
        };
        let path = wide(&mount.root.to_string_lossy());
        let callbacks = PRJ_CALLBACKS {
            StartDirectoryEnumerationCallback: Some(begin),
            EndDirectoryEnumerationCallback: Some(end),
            GetDirectoryEnumerationCallback: Some(enumerate),
            GetPlaceholderInfoCallback: Some(placeholder),
            GetFileDataCallback: Some(contents),
            QueryFileNameCallback: None,
            NotificationCallback: Some(deny),
            CancelCommandCallback: None,
        };
        let mut mapping = PRJ_NOTIFICATION_MAPPING {
            NotificationBitMask: PRJ_NOTIFY_PRE_DELETE
                | PRJ_NOTIFY_PRE_RENAME
                | PRJ_NOTIFY_PRE_SET_HARDLINK
                | PRJ_NOTIFY_FILE_PRE_CONVERT_TO_FULL,
            NotificationRoot: windows_sys::core::w!(""),
        };
        let options = PRJ_STARTVIRTUALIZING_OPTIONS {
            NotificationMappings: &mut mapping,
            NotificationMappingsCount: 1,
            PoolThreadCount: 4,
            ConcurrentThreadCount: 2,
            ..Default::default()
        };
        let mut ctx = null_mut();
        // SAFETY: callbacks have the declared ABI. The provider allocation stays
        // pinned in its Box for the whole lifetime of the virtualization context.
        unsafe {
            success((api.PrjMarkDirectoryAsPlaceholder)(
                path.as_ptr(),
                null(),
                null(),
                &guid,
            ))
            .map_err(|hr| format!("Cannot mark ProjFS root ({hr:#x})"))?;
            success((api.PrjStartVirtualizing)(
                path.as_ptr(),
                &callbacks,
                (&*mount.provider as *const Provider).cast(),
                &options,
                &mut ctx,
            ))
            .map_err(|hr| format!("Cannot start Windows projection ({hr:#x})"))?;
            mount.context = ctx as usize;
            check_letter(point)?;
            if DefineDosDeviceW(0, wide(point).as_ptr(), path.as_ptr()) == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        mount.mapped = true;
        Ok(mount)
    }

    fn detach(&mut self) -> Result<(), String> {
        let mut error = None;
        if self.mapped {
            let flags = DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE;
            // Remove only this exact mapping, even if a letter was reassigned.
            let target = wide(&self.root.to_string_lossy());
            if unsafe { DefineDosDeviceW(flags, wide(&self.mount_point).as_ptr(), target.as_ptr()) }
                == 0
            {
                error = Some(std::io::Error::last_os_error().to_string());
            }
            self.mapped = false;
        }
        if self.context != 0 {
            // SAFETY: this is the matching context returned by Start, stopped once.
            unsafe { (self.provider.api.PrjStopVirtualizing)(self.context as Context) };
            self.context = 0;
        }
        if !self.root.as_os_str().is_empty() {
            let path = std::mem::take(&mut self.root);
            remove_cache(&path)
                .map_err(|e| format!("Projection cache remains at {}. {e}", path.display()))?;
        }
        error.map_or(Ok(()), Err)
    }

    pub fn stop(mut self) -> Result<(), String> {
        self.detach()
    }
}
impl Drop for Mount {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

/// Deletes a stopped projection's cache. Short retries cover handles that
/// Explorer or a reader releases just after the drive letter goes away.
fn remove_cache(root: &Path) -> Result<(), String> {
    let mut wait = 50;
    loop {
        match remove_tree(root) {
            Err(_) if wait <= 800 => {
                std::thread::sleep(std::time::Duration::from_millis(wait));
                wait *= 2;
            }
            done => return done,
        }
    }
}

// ProjFS placeholder and tombstone tags. With no provider running, ProjFS fails
// listing or deleting anything still carrying them with error 369.
const PROJFS_TAGS: [u32; 2] = [0x9000_001C, 0xA000_0022];

/// Each entry loses its ProjFS tag before it is listed or deleted. Entries are
/// opened as themselves, so any other reparse point is deleted as a link and
/// never followed. Directories stay open without delete sharing until they are
/// emptied, so no one can rename them under the walk.
fn remove_tree(root: &Path) -> Result<(), String> {
    let fail = |what: &str, path: &Path, e: std::io::Error| {
        format!("Cannot {what} {}: {e}", path.display())
    };
    let mut next = match open_entry(root, true) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        file => Some((root.to_path_buf(), file.map_err(|e| fail("open", root, e))?)),
    };
    let mut stack = vec![];
    loop {
        if let Some((path, file)) = next.take() {
            let attributes = unprotect(&file).map_err(|e| fail("unprotect", &path, e))?;
            if attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            {
                let names = entries(&file).map_err(|e| fail("list", &path, e))?;
                stack.push((path, file, names));
            } else {
                delete(&file).map_err(|e| fail("delete", &path, e))?;
            }
        }
        let Some((dir, _, names)) = stack.last_mut() else {
            return Ok(());
        };
        if let Some((name, is_dir)) = names.pop() {
            let path = dir.join(name);
            match open_entry(&path, is_dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                file => next = Some((path.clone(), file.map_err(|e| fail("open", &path, e))?)),
            }
        } else if let Some((dir, file, _)) = stack.pop() {
            delete(&file).map_err(|e| fail("delete", &dir, e))?;
        }
    }
}

fn open_entry(path: &Path, dir: bool) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // No data access, so ProjFS never hydrates or converts a placeholder.
    let list = if dir { FILE_LIST_DIRECTORY } else { 0 };
    std::fs::OpenOptions::new()
        .access_mode(DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | list)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

fn tag_info(h: HANDLE) -> std::io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the output buffer is exactly one FILE_ATTRIBUTE_TAG_INFO.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info)
}

/// Strips a ProjFS tag from the open entry and returns its attributes after.
fn unprotect(file: &std::fs::File) -> std::io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    let h = file.as_raw_handle();
    let info = tag_info(h)?;
    if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        || !PROJFS_TAGS.contains(&info.ReparseTag)
    {
        return Ok(info.FileAttributes);
    }
    // Microsoft tags take the bare header: tag, zero data length, reserved.
    let header = [info.ReparseTag, 0u32];
    let mut n = 0;
    // SAFETY: an 8-byte input buffer, no output, synchronous handle.
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            h,
            windows_sys::Win32::System::Ioctl::FSCTL_DELETE_REPARSE_POINT,
            header.as_ptr().cast(),
            size_of_val(&header) as u32,
            null_mut(),
            0,
            &mut n,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(tag_info(h)?.FileAttributes)
}

/// Names in the open directory, with whether each is a directory.
fn entries(dir: &std::fs::File) -> std::io::Result<Vec<(OsString, bool)>> {
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    let mut names = vec![];
    // u64 keeps the buffer aligned for FILE_FULL_DIR_INFO.
    let mut buf = vec![0u64; 8192];
    loop {
        // SAFETY: the buffer is writable for the stated byte length.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                FileFullDirectoryInfo,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
            )
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(c) if c == ERROR_NO_MORE_FILES as i32 => Ok(names),
                _ => Err(e),
            };
        }
        let mut at = 0;
        loop {
            // SAFETY: Windows filled the buffer with a chain of aligned entries,
            // each followed by FileNameLength bytes of name.
            let (name, attributes, step) = unsafe {
                let e = buf
                    .as_ptr()
                    .cast::<u8>()
                    .add(at)
                    .cast::<FILE_FULL_DIR_INFO>();
                let len = (*e).FileNameLength as usize / 2;
                let name =
                    std::slice::from_raw_parts((&raw const (*e).FileName).cast::<u16>(), len);
                (name, (*e).FileAttributes, (*e).NextEntryOffset as usize)
            };
            if name != [46] && name != [46, 46] {
                names.push((
                    OsString::from_wide(name),
                    attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                ));
            }
            if step == 0 {
                break;
            }
            at += step;
        }
    }
}

fn delete(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let set = |flags| {
        let info = FILE_DISPOSITION_INFO_EX { Flags: flags };
        // SAFETY: deletes only the entry this handle opened.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfoEx,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        };
        ok != 0
    };
    // POSIX semantics drop the name at once, even while a stale handle stays open.
    let flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
    if set(flags | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS) || set(flags) {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fscore::{MemDev, MountOpts, NewNode, Owner};
    use std::io::Read;

    #[derive(Default)]
    struct Sink {
        names: Vec<Vec<u16>>,
        data: Vec<u8>,
        scratch: Vec<u8>,
        size: i64,
    }
    // Model a one-row ProjFS buffer and aligned reads without requiring the
    // optional component, administrator rights or a drive letter on test hosts.
    fn test_api() -> &'static Api {
        static API: OnceLock<Api> = OnceLock::new();
        unsafe extern "system" fn compare(a: PCWSTR, b: PCWSTR) -> i32 {
            unsafe { text(a) }
                .unwrap_or_default()
                .cmp(&unsafe { text(b) }.unwrap_or_default()) as i32
        }
        unsafe extern "system" fn fill(
            name: PCWSTR,
            _: *const PRJ_FILE_BASIC_INFO,
            h: Context,
        ) -> HRESULT {
            let sink = unsafe { &mut *h.cast::<Sink>() };
            if !sink.names.is_empty() {
                return FULL;
            }
            sink.names.push(unsafe { text(name) }.unwrap_or_default());
            S_OK
        }
        unsafe extern "system" fn info(
            _: Context,
            i: *mut PRJ_VIRTUALIZATION_INSTANCE_INFO,
        ) -> HRESULT {
            unsafe {
                (*i).WriteAlignment = 4096;
            }
            S_OK
        }
        unsafe extern "system" fn alloc(h: Context, n: usize) -> *mut c_void {
            let scratch = unsafe { &mut (*h.cast::<Sink>()).scratch };
            scratch.resize(n, 0);
            scratch.as_mut_ptr().cast()
        }
        unsafe extern "system" fn write(
            h: Context,
            _: *const GUID,
            b: *const c_void,
            pos: u64,
            n: u32,
        ) -> HRESULT {
            let out = unsafe { &mut (*h.cast::<Sink>()).data };
            if pos != out.len() as u64 {
                return E_FAIL;
            }
            out.extend_from_slice(unsafe {
                std::slice::from_raw_parts(b.cast::<u8>(), n as usize)
            });
            S_OK
        }
        unsafe extern "system" fn record(
            h: Context,
            _: PCWSTR,
            i: *const PRJ_PLACEHOLDER_INFO,
            _: u32,
        ) -> HRESULT {
            unsafe {
                (*h.cast::<Sink>()).size = (*i).FileBasicInfo.FileSize;
            }
            S_OK
        }
        API.get_or_init(|| Api {
            PrjFileNameCompare: compare,
            PrjFillDirEntryBuffer: fill,
            PrjGetVirtualizationInstanceInfo: info,
            PrjAllocateAlignedBuffer: alloc,
            PrjWriteFileData: write,
            PrjWritePlaceholderInfo: record,
            ..Api::stub()
        })
    }

    #[test]
    fn projection_resumes_directory_reads_and_serves_placeholder_contents() {
        let mut img = vec![];
        flate2::read::GzDecoder::new(
            &include_bytes!("../../tests/fixtures/btrfs-default.img.gz")[..],
        )
        .read_to_end(&mut img)
        .unwrap();
        let fs = Arc::new(
            btrfs::Btrfs::open(vec![Arc::new(MemDev::new(img))], MountOpts::default()).unwrap(),
        );
        let provider = Provider {
            fs,
            hide_dotfiles: true,
            api: test_api(),
            stats: Arc::default(),
            searches: Mutex::default(),
            recent: Mutex::default(),
        };
        let mut sink = Sink::default();
        let mut data = PRJ_CALLBACK_DATA {
            NamespaceVirtualizationContext: (&raw mut sink).cast(),
            InstanceContext: (&raw const provider).cast_mut().cast(),
            FilePathName: windows_sys::core::w!(""),
            ..Default::default()
        };
        let g = GUID::from_u128(1);
        // SAFETY: callbacks are synchronous and all inputs live for the test.
        unsafe {
            assert_eq!(begin(&data, &g), S_OK);
            let mut names = vec![];
            for _ in 0..100 {
                assert_eq!(
                    enumerate(&data, &g, null(), data.NamespaceVirtualizationContext),
                    S_OK
                );
                let Some(row) = sink.names.pop() else {
                    break;
                };
                names.push(row);
            }
            assert!(names.windows(2).all(|p| p[0] < p[1]));
            assert!(names.contains(&"hello.txt".encode_utf16().collect()));
            assert!(!names.contains(&"link".encode_utf16().collect()));
            assert_eq!(end(&data, &g), S_OK);
            data.FilePathName = windows_sys::core::w!("hello.txt");
            assert_eq!(placeholder(&data), S_OK);
            assert_eq!(sink.size, 17);
            assert_eq!(contents(&data, 3, 4), S_OK);
            assert_eq!(sink.data, b"hello from linux\n");
            data.FilePathName = windows_sys::core::w!("..\\hello.txt");
            assert_eq!(placeholder(&data), MISSING);
        }
    }

    #[test]
    fn cache_removal_deletes_read_only_entries_without_following_links() {
        let base = std::env::temp_dir().join(format!("nixmount-cache-{}", std::process::id()));
        let (root, outside) = (base.join("view"), base.join("outside"));
        std::fs::create_dir_all(root.join("a\\b")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
        for file in [root.join("top.txt"), root.join("a\\b\\deep.txt")] {
            std::fs::write(&file, b"x").unwrap();
            let mut p = std::fs::metadata(&file).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&file, p).unwrap();
        }
        // Symbolic links need Developer Mode or elevation; the rest still runs.
        let _ = std::os::windows::fs::symlink_dir(&outside, root.join("a\\link"));
        remove_cache(&root).unwrap();
        assert!(!root.exists());
        assert!(outside.join("keep.txt").exists());
        remove_cache(&root).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn aligned_reads_are_bounded_by_eof() {
        assert_eq!(span(999, 5000, 9000, 4096).unwrap(), 0..8192);
        assert_eq!(span(8193, 2000, 9000, 4096).unwrap(), 8192..9000);
        assert!(span(u64::MAX, 1, u64::MAX, 512).is_err());
        assert!(span(1, 1, 2, 0).is_err());
        assert!(span(0, 1, 2, 3).is_err());
    }

    #[test]
    fn projected_listing_skips_links_and_rejects_ambiguous_names() {
        let mut img = vec![];
        flate2::read::GzDecoder::new(
            &include_bytes!("../../tests/fixtures/ext4-default.img.gz")[..],
        )
        .read_to_end(&mut img)
        .unwrap();
        let fs = ext4::Ext4::open(
            Arc::new(MemDev::new(img)),
            MountOpts {
                write: true,
                cache_bytes: 0,
            },
        )
        .unwrap();
        let cmp = |a: &[u16], b: &[u16]| {
            String::from_utf16_lossy(a)
                .to_lowercase()
                .cmp(&String::from_utf16_lossy(b).to_lowercase())
        };
        let rows = listing(&fs, fs.root(), true, cmp).unwrap();
        let hello = rows.iter().find(|r| r.name == wide("hello.txt")).unwrap();
        assert_eq!(hello.info.FileSize, 17);
        assert_eq!(
            hello.info.FileAttributes & FILE_ATTRIBUTE_READONLY,
            FILE_ATTRIBUTE_READONLY
        );
        assert!(!rows.iter().any(|r| r.name == wide("link")));
        fs.create(
            fs.root(),
            b"HELLO.txt",
            NewNode::File,
            Owner {
                mode: 0o600,
                uid: 0,
                gid: 0,
            },
        )
        .unwrap();
        assert!(listing(&fs, fs.root(), true, cmp).is_err());
    }
}
