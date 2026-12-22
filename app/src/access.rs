//! What the window shows, for screen readers and other programs that work it for people.
//!
//! Everything is painted, so to Windows the window is one blank area. This describes it as a
//! list of elements through IAccessible, which Windows also translates to UI Automation. The
//! list is taken down as the window paints, and only once somebody has asked for it.
use crate::canvas::Rect;
use crate::gui::Act;
use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::core::{BSTR, GUID, HRESULT};
use windows_sys::Win32::Foundation::{SysAllocStringLen, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, HWND, LRESULT, POINT, S_FALSE, S_OK, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{ClientToScreen, ScreenToClient};
use windows_sys::Win32::System::Variant::{VARIANT, VT_I4};
use windows_sys::Win32::UI::Accessibility::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

// These two aren't in windows-sys.
const STATE_SYSTEM_UNAVAILABLE: u32 = 0x1;
const STATE_SYSTEM_FOCUSABLE: u32 = 0x10_0000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    Text,
    /// Text that tells about something that just happened.
    Alert,
    Button,
    Switch,
    Item,
}

/// One thing in the window.
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    pub role: Role,
    pub name: String,
    pub description: String,
    /// Where it is in the window.
    pub rect: Rect,
    /// What pressing it does.
    pub act: Option<Act>,
    pub enabled: bool,
    /// Switched on, for a switch, or selected, for an item.
    pub on: bool,
    pub focused: bool,
}

impl Element {
    fn state(&self) -> u32 {
        const FOCUSABLE: u32 = STATE_SYSTEM_FOCUSABLE;
        let own = match self.role {
            Role::Text | Role::Alert => return STATE_SYSTEM_READONLY,
            Role::Button => FOCUSABLE,
            Role::Switch if self.on => FOCUSABLE | STATE_SYSTEM_CHECKED,
            Role::Switch => FOCUSABLE,
            Role::Item if self.on => FOCUSABLE | STATE_SYSTEM_SELECTABLE | STATE_SYSTEM_SELECTED,
            Role::Item => FOCUSABLE | STATE_SYSTEM_SELECTABLE,
        };
        let focus = if self.focused { STATE_SYSTEM_FOCUSED } else { 0 };
        if self.enabled { own | focus } else { STATE_SYSTEM_UNAVAILABLE }
    }

    fn role(&self) -> u32 {
        match self.role {
            Role::Text => ROLE_SYSTEM_STATICTEXT,
            Role::Alert => ROLE_SYSTEM_ALERT,
            Role::Button => ROLE_SYSTEM_PUSHBUTTON,
            Role::Switch => ROLE_SYSTEM_CHECKBUTTON,
            Role::Item => ROLE_SYSTEM_LISTITEM,
        }
    }

    fn action(&self) -> Option<&'static str> {
        match self.role {
            _ if !self.enabled => None,
            Role::Text | Role::Alert => None,
            Role::Button => Some("Press"),
            Role::Switch if self.on => Some("Uncheck"),
            Role::Switch => Some("Check"),
            Role::Item => Some("Select"),
        }
    }
}

/// The COM object for one window. It never touches the window's own state, because Windows
/// can call it while that is being changed. What it is asked to press goes out as a message.
#[repr(C)]
pub struct Tree {
    calls: &'static Calls,
    count: AtomicU32,
    hwnd: HWND,
    elements: RefCell<Vec<Element>>,
    press: Box<dyn Fn(Act)>,
}

/// The one reference the window itself has.
pub struct Access(*mut Tree);

impl Access {
    pub fn new(hwnd: HWND, press: impl Fn(Act) + 'static) -> Access {
        let tree = Tree { calls: &CALLS, count: AtomicU32::new(1), hwnd, elements: RefCell::default(), press: Box::new(press) };
        Access(Box::into_raw(Box::new(tree)))
    }

    fn tree(&self) -> &Tree {
        // SAFETY: the reference this holds keeps it alive.
        unsafe { &*self.0 }
    }

    /// The answer to WM_GETOBJECT.
    pub fn answer(&self, wp: WPARAM) -> LRESULT {
        // SAFETY: a live COM object that has this interface.
        unsafe { LresultFromObject(&IID_ACCESSIBLE, wp, self.0.cast()) }
    }

    /// Takes in what was painted and tells whoever listens what is new about it.
    pub fn update(&self, now: Vec<Element>) {
        let t = self.tree();
        let before = t.elements.replace(now);
        let now = t.elements.borrow();
        // SAFETY: no pointers involved. Listeners are told later, on their own time.
        let tell = |event, i: usize| unsafe { NotifyWinEvent(event, t.hwnd, OBJID_CLIENT, i as i32) };
        let what = |l: &[Element]| l.iter().map(|e| (e.role, e.name.clone(), e.state() & !STATE_SYSTEM_FOCUSED)).collect::<Vec<_>>();
        if what(&before) != what(&now) {
            tell(EVENT_OBJECT_REORDER, 0);
        }
        for (i, e) in now.iter().enumerate() {
            if e.role == Role::Alert && !before.iter().any(|b| b.role == Role::Alert && b.name == e.name) {
                tell(EVENT_SYSTEM_ALERT, i + 1);
            }
            if e.focused && !before.iter().any(|b| b.focused && b.name == e.name) {
                tell(EVENT_OBJECT_FOCUS, i + 1);
            }
        }
    }
}

impl Drop for Access {
    fn drop(&mut self) {
        // SAFETY: gives up the reference from `new`, once.
        unsafe { release(self.0) };
    }
}

const IID_UNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const IID_DISPATCH: GUID = GUID::from_u128(0x00020400_0000_0000_c000_000000000046);
const IID_ACCESSIBLE: GUID = GUID::from_u128(0x618736e0_3c3d_11cf_810c_00aa00389b71);

type This = *mut Tree;

/// IAccessible, which IDispatch comes before. Nobody uses that part, so it only says so.
#[repr(C)]
struct Calls {
    query_interface: unsafe extern "system" fn(This, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(This) -> u32,
    release: unsafe extern "system" fn(This) -> u32,
    get_type_info_count: unsafe extern "system" fn(This, *mut u32) -> HRESULT,
    get_type_info: unsafe extern "system" fn(This, u32, u32, *mut *mut c_void) -> HRESULT,
    get_ids_of_names: unsafe extern "system" fn(This, *const GUID, *const *const u16, u32, u32, *mut i32) -> HRESULT,
    invoke: unsafe extern "system" fn(
        This, i32, *const GUID, u32, u16, *const c_void, *mut VARIANT, *mut c_void, *mut u32,
    ) -> HRESULT,
    parent: unsafe extern "system" fn(This, *mut *mut c_void) -> HRESULT,
    child_count: unsafe extern "system" fn(This, *mut i32) -> HRESULT,
    child: unsafe extern "system" fn(This, VARIANT, *mut *mut c_void) -> HRESULT,
    name: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    value: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    description: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    role: unsafe extern "system" fn(This, VARIANT, *mut VARIANT) -> HRESULT,
    state: unsafe extern "system" fn(This, VARIANT, *mut VARIANT) -> HRESULT,
    help: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    help_topic: unsafe extern "system" fn(This, *mut BSTR, VARIANT, *mut i32) -> HRESULT,
    shortcut: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    focus: unsafe extern "system" fn(This, *mut VARIANT) -> HRESULT,
    selection: unsafe extern "system" fn(This, *mut VARIANT) -> HRESULT,
    default_action: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT,
    select: unsafe extern "system" fn(This, i32, VARIANT) -> HRESULT,
    location: unsafe extern "system" fn(This, *mut i32, *mut i32, *mut i32, *mut i32, VARIANT) -> HRESULT,
    navigate: unsafe extern "system" fn(This, i32, VARIANT, *mut VARIANT) -> HRESULT,
    hit_test: unsafe extern "system" fn(This, i32, i32, *mut VARIANT) -> HRESULT,
    do_default_action: unsafe extern "system" fn(This, VARIANT) -> HRESULT,
    put_name: unsafe extern "system" fn(This, VARIANT, BSTR) -> HRESULT,
    put_value: unsafe extern "system" fn(This, VARIANT, BSTR) -> HRESULT,
}

static CALLS: Calls = Calls {
    query_interface,
    add_ref,
    release,
    get_type_info_count,
    get_type_info,
    get_ids_of_names,
    invoke,
    parent,
    child_count,
    child,
    name,
    value: no_text,
    description,
    role,
    state,
    help: no_text,
    help_topic,
    shortcut: no_text,
    focus,
    selection,
    default_action,
    select,
    location,
    navigate,
    hit_test,
    do_default_action,
    put_name: put,
    put_value: put,
};

// SAFETY, for all of the functions below: COM calls them with a live object and with
// out-pointers that are valid or null, on the thread that made the object.

unsafe extern "system" fn query_interface(this: This, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    // SAFETY: see above.
    unsafe {
        let same = |a: &GUID| (a.data1, a.data2, a.data3, a.data4) == ((*iid).data1, (*iid).data2, (*iid).data3, (*iid).data4);
        if [IID_UNKNOWN, IID_DISPATCH, IID_ACCESSIBLE].iter().any(same) {
            add_ref(this);
            *out = this.cast();
            return S_OK;
        }
        *out = null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn add_ref(this: This) -> u32 {
    // SAFETY: see above.
    unsafe { (*this).count.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "system" fn release(this: This) -> u32 {
    // SAFETY: see above. The last reference frees what `Access::new` allocated.
    unsafe {
        let left = (*this).count.fetch_sub(1, Ordering::AcqRel) - 1;
        if left == 0 {
            drop(Box::from_raw(this));
        }
        left
    }
}

unsafe extern "system" fn get_type_info_count(_: This, n: *mut u32) -> HRESULT {
    // SAFETY: see above.
    unsafe { *n = 0 };
    S_OK
}

unsafe extern "system" fn get_type_info(_: This, _: u32, _: u32, _: *mut *mut c_void) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn get_ids_of_names(_: This, _: *const GUID, _: *const *const u16, _: u32, _: u32, _: *mut i32) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn invoke(
    _: This, _: i32, _: *const GUID, _: u32, _: u16, _: *const c_void, _: *mut VARIANT, _: *mut c_void, _: *mut u32,
) -> HRESULT {
    E_NOTIMPL
}

/// The number in `v`: 0 for the window itself, or the place of an element counted from 1.
fn number(v: &VARIANT) -> Option<usize> {
    // SAFETY: the tag says which member is in use.
    unsafe { (v.Anonymous.Anonymous.vt == VT_I4).then_some(v.Anonymous.Anonymous.Anonymous.lVal as usize) }
}

fn numbered(n: u32) -> VARIANT {
    let mut v = VARIANT::default();
    v.Anonymous.Anonymous.vt = VT_I4;
    v.Anonymous.Anonymous.Anonymous.lVal = n as i32;
    v
}

/// Answers a question about the element `id` names, or about the window as a whole, which is
/// None. `f` returns None if there is no answer.
unsafe fn about<T>(this: This, id: &VARIANT, out: *mut T, f: impl FnOnce(Option<&Element>) -> Option<T>) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: see above.
    let all = unsafe { (*this).elements.borrow() };
    let which = match number(id) {
        Some(0) => None,
        Some(n) if n <= all.len() => Some(&all[n - 1]),
        _ => return E_INVALIDARG,
    };
    match f(which) {
        // SAFETY: see above. What was there before is not a value.
        Some(v) => unsafe { out.write(v) },
        None => {
            // SAFETY: every type used here is all zeros when empty.
            unsafe { out.write_bytes(0, 1) };
            return S_FALSE;
        }
    }
    S_OK
}

/// A string that the caller frees.
fn text(s: &str) -> Option<BSTR> {
    let wide: Vec<u16> = s.encode_utf16().collect();
    // SAFETY: the buffer is as long as it says.
    (!s.is_empty()).then(|| unsafe { SysAllocStringLen(wide.as_ptr(), wide.len() as u32) })
}

unsafe extern "system" fn parent(this: This, out: *mut *mut c_void) -> HRESULT {
    // SAFETY: see above.
    unsafe { AccessibleObjectFromWindow((*this).hwnd, OBJID_WINDOW as u32, &IID_DISPATCH, out) }
}

unsafe extern "system" fn child_count(this: This, out: *mut i32) -> HRESULT {
    // SAFETY: see above.
    unsafe { *out = (*this).elements.borrow().len() as i32 };
    S_OK
}

/// Elements have no objects of their own. The caller asks this one about them, by number.
unsafe extern "system" fn child(this: This, id: VARIANT, out: *mut *mut c_void) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |_| None) }
}

unsafe extern "system" fn name(this: This, id: VARIANT, out: *mut BSTR) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |e| text(e.map_or("NixMount", |e| &e.name))) }
}

unsafe extern "system" fn description(this: This, id: VARIANT, out: *mut BSTR) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |e| text(&e?.description)) }
}

unsafe extern "system" fn no_text(this: This, id: VARIANT, out: *mut BSTR) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |_| None) }
}

unsafe extern "system" fn role(this: This, id: VARIANT, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |e| Some(numbered(e.map_or(ROLE_SYSTEM_CLIENT, Element::role)))) }
}

unsafe extern "system" fn state(this: This, id: VARIANT, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |e| Some(numbered(e.map_or(STATE_SYSTEM_FOCUSABLE, Element::state)))) }
}

unsafe extern "system" fn help_topic(_: This, _: *mut BSTR, _: VARIANT, _: *mut i32) -> HRESULT {
    E_NOTIMPL
}

/// The number of the first element that `f` picks, or nothing.
unsafe fn first(this: This, out: *mut VARIANT, f: impl Fn(&Element) -> bool) -> HRESULT {
    // SAFETY: see above.
    unsafe {
        let at = (*this).elements.borrow().iter().position(f);
        out.write(at.map_or_else(VARIANT::default, |i| numbered(i as u32 + 1)));
        if at.is_some() { S_OK } else { S_FALSE }
    }
}

unsafe extern "system" fn focus(this: This, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe { first(this, out, |e| e.focused) }
}

unsafe extern "system" fn selection(this: This, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe { first(this, out, |e| e.role == Role::Item && e.on) }
}

unsafe extern "system" fn default_action(this: This, id: VARIANT, out: *mut BSTR) -> HRESULT {
    // SAFETY: see above.
    unsafe { about(this, &id, out, |e| text(e?.action()?)) }
}

unsafe fn press(this: This, id: &VARIANT, which: impl Fn(&Element) -> bool) -> HRESULT {
    // SAFETY: see above.
    let t = unsafe { &*this };
    let e = number(id).and_then(|n| t.elements.borrow().get(n.checked_sub(1)?).cloned());
    match e.filter(|e| e.action().is_some() && which(e)).and_then(|e| e.act) {
        Some(act) => {
            (t.press)(act);
            S_OK
        }
        None => E_INVALIDARG,
    }
}

unsafe extern "system" fn select(this: This, flags: i32, id: VARIANT) -> HRESULT {
    if flags as u32 & SELFLAG_TAKESELECTION == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: see above.
    unsafe { press(this, &id, |e| e.role == Role::Item) }
}

unsafe extern "system" fn do_default_action(this: This, id: VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe { press(this, &id, |_| true) }
}

unsafe extern "system" fn location(this: This, x: *mut i32, y: *mut i32, w: *mut i32, h: *mut i32, id: VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe {
        let mut r = Rect::default();
        let whole = || {
            let mut rc = std::mem::zeroed();
            GetClientRect((*this).hwnd, &mut rc);
            Rect::new(0, 0, rc.right, rc.bottom)
        };
        let done = about(this, &id, &mut r, |e| Some(e.map_or_else(whole, |e| e.rect)));
        let mut p = POINT { x: r.x, y: r.y };
        ClientToScreen((*this).hwnd, &mut p);
        (*x, *y, *w, *h) = (p.x, p.y, r.w, r.h);
        done
    }
}

unsafe extern "system" fn navigate(this: This, way: i32, from: VARIANT, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe {
        let n = (*this).elements.borrow().len();
        let to = match (way as u32, number(&from)) {
            (NAVDIR_FIRSTCHILD, Some(0)) => 1,
            (NAVDIR_LASTCHILD, Some(0)) => n,
            (NAVDIR_NEXT, Some(i)) if i > 0 => i + 1,
            (NAVDIR_PREVIOUS, Some(i)) if i > 0 => i - 1,
            _ => 0,
        };
        let there = (1..=n).contains(&to);
        out.write(if there { numbered(to as u32) } else { VARIANT::default() });
        if there { S_OK } else { S_FALSE }
    }
}

unsafe extern "system" fn hit_test(this: This, x: i32, y: i32, out: *mut VARIANT) -> HRESULT {
    // SAFETY: see above.
    unsafe {
        let mut p = POINT { x, y };
        ScreenToClient((*this).hwnd, &mut p);
        if first(this, out, |e| e.rect.contains(p.x, p.y)) == S_FALSE {
            out.write(numbered(0));
        }
    }
    S_OK
}

unsafe extern "system" fn put(_: This, _: VARIANT, _: BSTR) -> HRESULT {
    E_NOTIMPL
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;
    use windows_sys::Win32::Foundation::{SysFreeString, SysStringLen};

    fn element(role: Role, name: &str, on: bool, enabled: bool) -> Element {
        let rect = Rect::new(1, 2, 30, 40);
        Element { role, name: name.into(), description: String::new(), rect, act: Some(Act::ToggleWrite), enabled, on, focused: false }
    }

    /// Asks through the table of functions, as Windows does.
    #[test]
    fn a_client_can_read_and_press_what_is_there() {
        let pressed = Rc::new(RefCell::new(vec![]));
        let log = pressed.clone();
        let a = Access::new(null_mut(), move |act| log.borrow_mut().push(act));
        a.tree().elements.replace(vec![
            element(Role::Text, "Volumes", false, true),
            element(Role::Switch, "Allow writing", true, true),
            element(Role::Button, "Mount", false, false),
        ]);
        let c = a.tree().calls;
        // SAFETY: a live object, and out-pointers to locals.
        unsafe {
            let mut same = null_mut();
            assert_eq!((c.query_interface)(a.0, &IID_DISPATCH, &mut same), S_OK);
            assert_eq!((c.release)(same.cast()), 1);
            assert_eq!((c.query_interface)(a.0, &GUID::from_u128(5), &mut same), E_NOINTERFACE);

            let mut n = 0;
            assert_eq!(((c.child_count)(a.0, &mut n), n), (S_OK, 3));
            let read = |f: unsafe extern "system" fn(This, VARIANT, *mut BSTR) -> HRESULT, i| {
                let mut s: BSTR = null_mut();
                let r = f(a.0, numbered(i), &mut s);
                let out = if s.is_null() { String::new() } else { String::from_utf16_lossy(std::slice::from_raw_parts(s, SysStringLen(s) as usize)) };
                SysFreeString(s);
                (r, out)
            };
            assert_eq!(read(c.name, 0), (S_OK, "NixMount".into()));
            assert_eq!(read(c.name, 2), (S_OK, "Allow writing".into()));
            assert_eq!(read(c.name, 4).0, E_INVALIDARG);
            assert_eq!(read(c.description, 2), (S_FALSE, String::new()));
            assert_eq!(read(c.default_action, 2), (S_OK, "Uncheck".into()));
            let state = |i| {
                let mut v = VARIANT::default();
                assert_eq!((c.state)(a.0, numbered(i), &mut v), S_OK);
                number(&v).unwrap() as u32
            };
            assert_eq!(state(2) & STATE_SYSTEM_CHECKED, STATE_SYSTEM_CHECKED);
            assert_eq!(state(3), STATE_SYSTEM_UNAVAILABLE);

            assert_eq!((c.do_default_action)(a.0, numbered(2)), S_OK);
            // Not text, not a button out of reach, and not something that isn't there.
            for i in [0, 1, 3, 9] {
                assert_eq!((c.do_default_action)(a.0, numbered(i)), E_INVALIDARG);
            }
            assert_eq!((c.do_default_action)(a.0, VARIANT::default()), E_INVALIDARG);
        }
        assert_eq!(*pressed.borrow(), [Act::ToggleWrite]);
    }
}
