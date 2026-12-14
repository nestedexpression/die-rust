//! Narrow Win32 integration for BinaryFacet's own windows.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod file_identity;

pub mod text;

use raw_window_handle::{RawWindowHandle, WindowHandle};
use std::marker::PhantomData;
use std::num::NonZeroIsize;
use std::rc::Rc;

#[link(name = "user32")]
unsafe extern "system" {
    fn EnableWindow(window: isize, enable: i32) -> i32;
    fn IsWindowEnabled(window: isize) -> i32;
    fn GetWindowThreadProcessId(window: isize, process: *mut u32) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentProcessId() -> u32;
}

fn owned_by_ui_thread(handle: NonZeroIsize) -> bool {
    let mut process = 0;
    // SAFETY: HWND identity is checked before use. The out pointer refers to
    // a live u32 and the API writes it only if the given HWND is valid.
    unsafe {
        let thread = GetWindowThreadProcessId(handle.get(), &mut process);
        thread != 0 && thread == GetCurrentThreadId() && process == GetCurrentProcessId()
    }
}

/// Disable only the application's borrowed Win32 root window. Restore the
/// native state when its inspector closes. No title searches, hooks or window
/// handles supplied by an inspected document.
#[derive(Default)]
pub struct ModalOwner {
    disabled: Option<NonZeroIsize>,
    owner_thread: PhantomData<Rc<()>>,
}

impl ModalOwner {
    pub fn reconcile(&mut self, window: Option<WindowHandle<'_>>, blocked: bool) {
        let handle = window.and_then(|window| match window.as_raw() {
            RawWindowHandle::Win32(raw) => Some(raw.hwnd),
            _ => None,
        });
        self.reconcile_handle(handle, blocked);
    }

    fn reconcile_handle(&mut self, handle: Option<NonZeroIsize>, blocked: bool) {
        if !blocked || handle != self.disabled {
            self.restore();
        }
        let Some(handle) = handle.filter(|_| blocked && self.disabled.is_none()) else {
            return;
        };
        if !owned_by_ui_thread(handle) {
            return;
        }
        // SAFETY: this is a live HWND borrowed from the application's root
        // frame on this thread. Disabling it must not affect other processes.
        // Leave alone a window already disabled by an unrelated native modal.
        unsafe {
            if IsWindowEnabled(handle.get()) != 0 {
                EnableWindow(handle.get(), 0);
                if IsWindowEnabled(handle.get()) == 0 {
                    self.disabled = Some(handle);
                }
            }
        }
    }

    fn restore(&mut self) {
        if let Some(window) = self.disabled.take().filter(|h| owned_by_ui_thread(*h)) {
            // SAFETY: the stored HWND is a window of the current UI thread;
            // this guard is responsible for disabling it.
            unsafe {
                EnableWindow(window.get(), 1);
            }
        }
    }
}

impl Drop for ModalOwner {
    fn drop(&mut self) {
        self.restore();
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetWindow(window: isize, command: u32) -> isize;
    fn GetForegroundWindow() -> isize;
    fn GetActiveWindow() -> isize;
    fn SetActiveWindow(window: isize) -> isize;
    fn SetFocus(window: isize) -> isize;
    fn SetWindowPos(window: isize, after: isize, x: i32, y: i32, w: i32, h: i32, flags: u32)
    -> i32;
    fn GetLastActivePopup(window: isize) -> isize;
    fn IsIconic(window: isize) -> i32;
    fn ShowWindow(window: isize, command: i32) -> i32;
    fn SetForegroundWindow(window: isize) -> i32;
    #[cfg_attr(target_pointer_width = "32", link_name = "SetWindowLongW")]
    fn SetWindowLongPtrW(window: isize, index: i32, value: isize) -> isize;
    #[cfg_attr(target_pointer_width = "32", link_name = "GetWindowLongW")]
    fn GetWindowLongPtrW(window: isize, index: i32) -> isize;
}

const GW_OWNER: u32 = 4;
const GWLP_HWNDPARENT: i32 = -8;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_APPWINDOW: isize = 0x0004_0000;
const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const SW_SHOWNA: i32 = 8;
const SWP_OWNER_FRAME: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020;

fn get_owner(window: NonZeroIsize) -> Option<NonZeroIsize> {
    // SAFETY: this reads the owner of the verified application window.
    NonZeroIsize::new(unsafe { GetWindow(window.get(), GW_OWNER) })
}

fn group_depth(window: NonZeroIsize, root: NonZeroIsize) -> Option<usize> {
    let mut node = window;
    for depth in 1..=12 {
        if !owned_by_ui_thread(node) {
            return None;
        }
        node = get_owner(node)?;
        if node == root {
            return Some(depth);
        }
    }
    None
}

#[derive(Default)]
pub struct DesktopModal {
    guard: ModalOwner,
    // Only the two nested Hex tools are modal here. Other inspectors and
    // their YARA/PE guards keep their existing independent ownership rules.
    hex_owner: ModalOwner,
    hex_child: Option<NonZeroIsize>,
    last_hex_child: Option<NonZeroIsize>,
    hidden_hex: Option<NonZeroIsize>,
    root: Option<NonZeroIsize>,
    primary: Option<NonZeroIsize>,
    linked: Vec<NonZeroIsize>,
    named: std::collections::BTreeMap<String, NonZeroIsize>,
}

impl DesktopModal {
    pub fn begin(&mut self, root: Option<WindowHandle<'_>>) {
        let root = root
            .and_then(|w| match w.as_raw() {
                RawWindowHandle::Win32(raw) => Some(raw.hwnd),
                _ => None,
            })
            .filter(|w| owned_by_ui_thread(*w));
        if root != self.root {
            self.hex_owner.restore();
            self.last_hex_child = None;
            self.hidden_hex = None;
            self.guard.restore();
            self.linked.clear();
            self.named.clear();
        }
        self.root = root;
        self.primary = None;
        self.hex_child = None;
        self.linked
            .retain(|w| root.is_some_and(|r| group_depth(*w, r).is_some()));
    }

    fn resolve_title(&mut self, title: &str, root: NonZeroIsize) -> Vec<NonZeroIsize> {
        if title != "Error" {
            if let Some(&known) = self.named.get(title)
                && group_depth(known, root).is_some()
            {
                return vec![known];
            }
            self.named.remove(title);
        }
        named_windows(title, false)
    }

    /// The caller obtained this title from a live app viewport, not from input
    /// being analyzed. The only intentionally duplicate HWND title is Error.
    pub fn adopt(&mut self, title: &str, parent_title: Option<&str>, primary: bool) {
        let Some(root) = self.root else {
            return;
        };
        let parent = parent_title
            .and_then(|title| {
                let peers = self.resolve_title(title, root);
                match peers.as_slice() {
                    [w] if group_depth(*w, root).is_some() => Some(*w),
                    _ => None,
                }
            })
            .unwrap_or(root);
        let matches = self.resolve_title(title, root);
        if matches.len() != 1 && title != "Error" {
            return;
        }
        for child in matches {
            if child == root || child == parent || !owned_by_ui_thread(child) {
                continue;
            }
            let old = get_owner(child);
            if old != Some(parent) {
                if old.is_some() && group_depth(child, root).is_none() {
                    // A separate native modal may already own this HWND.
                    continue;
                }
                if old.is_some() && parent == root {
                    continue;
                }
                if group_depth(parent, child).is_some() {
                    continue;
                }
                // SAFETY: both HWNDs are top-level windows enumerated from
                // our UI thread. GWLP_HWNDPARENT changes the OWNER of a
                // top-level popup, not its WS_CHILD status or its geometry.
                unsafe {
                    SetWindowLongPtrW(child.get(), GWLP_HWNDPARENT, parent.get());
                    if GetWindow(child.get(), GW_OWNER) == parent.get() {
                        // Refresh the cached frame/owner state with no
                        // geometry, Z-order, or activation change.
                        SetWindowPos(child.get(), 0, 0, 0, 0, 0, SWP_OWNER_FRAME);
                    }
                }
            }
            if group_depth(child, root).is_some() {
                // winit may leave WS_EX_APPWINDOW even with taskbar(false).
                // That flag gives an owned dialog its own switcher identity.
                // Keep the real app frame's style, and remove it only from
                // our verified owned popup.
                unsafe {
                    let style = GetWindowLongPtrW(child.get(), GWL_EXSTYLE);
                    if style & WS_EX_APPWINDOW != 0 {
                        SetWindowLongPtrW(child.get(), GWL_EXSTYLE, style & !WS_EX_APPWINDOW);
                        SetWindowPos(child.get(), 0, 0, 0, 0, 0, SWP_OWNER_FRAME);
                    }
                }
                if title != "Error" {
                    if self.named.len() >= 32 {
                        self.named.clear();
                    }
                    if self.named.get(title) != Some(&child) {
                        self.named.insert(title.to_owned(), child);
                    }
                }
                if !self.linked.contains(&child) {
                    self.linked.push(child);
                }
                if primary && title != "Error" {
                    self.primary = Some(child);
                }
            }
        }
    }

    /// The caller has just rendered the Hex child. Only adopt the
    /// application's known dialog names, attached to its own current primary
    /// format window. A missing or ambiguous child must never block input.
    pub fn adopt_hex_modal(&mut self, parent_title: &str, title: &str) {
        if !matches!(title, "Strings" | "Inspector") {
            return;
        }
        let (Some(root), Some(parent)) = (self.root, self.primary) else {
            return;
        };
        if self.named.get(parent_title) != Some(&parent) || get_owner(parent) != Some(root) {
            return;
        }
        self.adopt(title, Some(parent_title), false);
        self.hex_child = self
            .named
            .get(title)
            .copied()
            .filter(|w| group_depth(*w, root) == Some(2) && get_owner(*w) == Some(parent));
    }

    pub fn finish(&mut self, modal_requested: bool) {
        let Some(root) = self.root.filter(|_| modal_requested) else {
            self.hex_owner.restore();
            self.last_hex_child = None;
            self.hidden_hex = None;
            self.guard.restore();
            self.linked.clear();
            self.named.clear();
            return;
        };
        // SAFETY: root is our live UI window; these getters do not mutate
        // any OS foreground window. Do not interrogate unrelated HWNDs.
        let (minimized, foreground, thread_active, last) = unsafe {
            (
                IsIconic(root.get()) != 0,
                GetForegroundWindow(),
                GetActiveWindow(),
                GetLastActivePopup(root.get()),
            )
        };
        let nested = self
            .hex_child
            .filter(|w| group_depth(*w, root) == Some(2) && get_owner(*w) == self.primary);
        if minimized {
            // Win32 hides only the directly owned format viewport when its
            // root minimizes. Hide our nested Hex tool as well. Remember only
            // a window we actually hid, not a separately hidden/closing one.
            if let Some(child) = nested {
                // SAFETY: nested verifies our own two-level owner chain and
                // the UI thread, not just a window caption.
                unsafe {
                    if IsWindowVisible(child.get()) != 0 && IsIconic(child.get()) == 0 {
                        ShowWindow(child.get(), SW_HIDE);
                        self.hidden_hex = Some(child);
                    }
                }
            }
            self.hex_owner.restore();
            // Let the taskbar restore our group; never reactivate a minimized
            // app merely because another application's foreground changes.
            self.guard.restore();
            return;
        }
        if let Some(child) = self.hidden_hex.take().filter(|w| Some(*w) == nested) {
            // SAFETY: re-check membership in the same live owned group before
            // showing without activation. Normal focus gates below still apply.
            unsafe {
                if IsWindowVisible(child.get()) == 0 && IsIconic(child.get()) == 0 {
                    ShowWindow(child.get(), SW_SHOWNA);
                }
            }
        }
        let usable = |w: NonZeroIsize, require_visible: bool| {
            if group_depth(w, root).is_none() {
                return false;
            }
            // SAFETY: group_depth has just checked the application HWND.
            unsafe {
                IsWindowEnabled(w.get()) != 0
                    && (!require_visible
                        || (IsWindowVisible(w.get()) != 0 && IsIconic(w.get()) == 0))
            }
        };
        // A closing egui viewport can still be present in raw viewport
        // metadata this frame. Do not select it as the activation target.
        let closing = self.last_hex_child.filter(|w| Some(*w) != self.hex_child);
        self.last_hex_child = self.hex_child;
        if let Some(hwnd) = closing {
            self.linked.retain(|w| *w != hwnd);
        }
        let hex_parent = self.primary.filter(|parent| {
            self.hex_child.is_some_and(|w| {
                usable(w, true)
                    && get_owner(w) == Some(*parent)
                    && group_depth(*parent, root) == Some(1)
            })
        });
        if hex_parent.is_none() {
            self.hex_owner.restore();
        }
        let pick = |visible| {
            let mut candidates = self.linked.iter().copied().filter(|w| usable(*w, visible));
            let (depth, best) = candidates
                .by_ref()
                .filter_map(|w| Some((group_depth(w, root)?, w)))
                .max_by_key(|(d, _)| *d)?;
            let preferred = NonZeroIsize::new(last)
                .filter(|w| usable(*w, visible) && group_depth(*w, root) == Some(depth));
            let primary = self
                .primary
                .filter(|w| usable(*w, visible) && group_depth(*w, root) == Some(depth));
            Some(preferred.or(primary).unwrap_or(best))
        };
        let visible = pick(true);
        // A non-input desktop has no global foreground HWND, but still
        // tracks this app's active window. Never use thread-local activity
        // to override a real foreground HWND owned by another application.
        let active = if foreground == 0 {
            thread_active
        } else {
            foreground
        };
        let root_or_disabled_popup = active == root.get()
            || NonZeroIsize::new(active).is_some_and(|w| {
                group_depth(w, root).is_some()
                    && (Some(w) == hex_parent || Some(w) == closing || !usable(w, true))
            });
        if root_or_disabled_popup && let Some(popup) = visible.or_else(|| pick(false)) {
            // SAFETY: the foreground is our own root or one of its owned
            // popups, and popup is a live enabled window in the same group.
            // Never raise the app while a different application is active.
            let activated = unsafe {
                if IsIconic(popup.get()) != 0 {
                    ShowWindow(popup.get(), SW_SHOWNOACTIVATE);
                } else if IsWindowVisible(popup.get()) == 0 {
                    ShowWindow(popup.get(), SW_SHOWNA);
                }
                if foreground == 0 {
                    SetActiveWindow(popup.get());
                    if GetActiveWindow() == popup.get() {
                        SetFocus(popup.get());
                        true
                    } else {
                        false
                    }
                } else {
                    SetForegroundWindow(popup.get()) != 0 || GetForegroundWindow() == popup.get()
                }
            };
            self.guard.reconcile_handle(Some(root), activated);
        } else {
            // Fail open if no usable HWND exists. In this case the main frame
            // still blocks modal actions in egui but Escape can recover it.
            self.guard.reconcile_handle(Some(root), visible.is_some());
        }
        // Activate an already visible nested peer before blocking its parent.
        // Never disable an unrelated application, nor leave an orphaned
        // disabled parent when a child disappears or fails to materialize.
        self.hex_owner
            .reconcile_handle(hex_parent, hex_parent.is_some());
    }
}

/// The pinned Binary inspector is natively disabled while it owns a YARA
/// message box. Only the single visible Binary window of this GUI thread
/// can be touched. Refuse an ambiguous title.
#[derive(Default)]
pub struct BinaryModalOwner(ModalOwner);

impl BinaryModalOwner {
    pub fn reconcile(&mut self, blocked: bool) {
        if !blocked {
            self.0.restore();
        } else if self.0.disabled.is_none() {
            if let Some(window) = binary_owner_window() {
                self.0.reconcile_handle(Some(window), true);
            }
        }
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumThreadWindows(
        thread: u32,
        callback: unsafe extern "system" fn(isize, isize) -> i32,
        context: isize,
    ) -> i32;
    fn GetWindowTextW(window: isize, text: *mut u16, count: i32) -> i32;
    fn IsWindowVisible(window: isize) -> i32;
}

fn named_windows(title: &str, visible_only: bool) -> Vec<NonZeroIsize> {
    struct Found {
        title: Vec<u16>,
        visible_only: bool,
        windows: Vec<NonZeroIsize>,
    }
    unsafe extern "system" fn visit(window: isize, context: isize) -> i32 {
        let Some(window) = NonZeroIsize::new(window) else {
            return 1;
        };
        if !owned_by_ui_thread(window) {
            return 1;
        }
        // SAFETY: EnumThreadWindows invokes its callback synchronously with
        // the address of the Found local below.
        let found = unsafe { &mut *(context as *mut Found) };
        let mut title = [0u16; 64];
        // SAFETY: this live HWND belongs to the calling UI thread; title is
        // a stack buffer whose exact capacity is passed to the Win32 API.
        let len = unsafe {
            if found.visible_only && IsWindowVisible(window.get()) == 0 {
                return 1;
            }
            GetWindowTextW(window.get(), title.as_mut_ptr(), title.len() as i32)
        };
        if len as usize == found.title.len() && title[..found.title.len()] == *found.title {
            found.windows.push(window);
        }
        i32::from(found.windows.len() < 32)
    }
    let title: Vec<_> = title.encode_utf16().take(64).collect();
    if title.is_empty() || title.len() >= 64 {
        return Vec::new();
    }
    let mut found = Found {
        title,
        visible_only,
        windows: Vec::new(),
    };
    // SAFETY: enumeration is limited to this thread, and the callback's
    // context remains live until the call returns.
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            visit,
            (&mut found as *mut Found) as isize,
        );
    }
    found.windows
}

fn binary_owner_window() -> Option<NonZeroIsize> {
    let own = named_windows("Binary", true);
    (own.len() == 1).then(|| own[0])
}

struct ErrorWindow {
    hwnd: NonZeroIsize,
    owner: ModalOwner,
}

/// Only HWNDs observed appearing during a known compiler-error viewport
/// creation enter this stack. Unrelated or ambiguous windows stay untouched.
#[derive(Default)]
pub struct YaraModalStack(std::collections::BTreeMap<usize, ErrorWindow>);

pub struct YaraWindowSnapshot(Vec<NonZeroIsize>);
impl YaraModalStack {
    pub fn before(&mut self, index: usize) -> Option<YaraWindowSnapshot> {
        if self
            .0
            .get(&index)
            .is_some_and(|w| owned_by_ui_thread(w.hwnd))
        {
            return None;
        }
        self.0.remove(&index);
        Some(YaraWindowSnapshot(named_windows("Error", false)))
    }
    pub fn after(&mut self, index: usize, snapshot: YaraWindowSnapshot) {
        let mut created = named_windows("Error", false)
            .into_iter()
            .filter(|h| !snapshot.0.contains(h));
        if let Some(hwnd) = created.next()
            && created.next().is_none()
        {
            self.0.insert(
                index,
                ErrorWindow {
                    hwnd,
                    owner: ModalOwner::default(),
                },
            );
        }
    }
    pub fn active(&mut self, top: Option<usize>) {
        if let Some(index) = top {
            // Restore the next active HWND before its focus command is sent.
            if let Some(window) = self.0.get_mut(&index) {
                window.owner.restore();
            }
            for (&n, window) in &mut self.0 {
                if n != index {
                    window.owner.reconcile_handle(Some(window.hwnd), true);
                }
            }
        } else {
            self.0.clear();
        }
    }
}

/// Native modal guard for an Import tool inside the PE inspector. Like the
/// Binary guard, this never changes another thread's windows.
#[derive(Default)]
pub struct PeModalOwner(ModalOwner);

impl PeModalOwner {
    pub fn reconcile(&mut self, blocked: bool) {
        if !blocked {
            self.0.restore();
        } else if self.0.disabled.is_none() {
            let peers = named_windows("PE", true);
            if let [window] = peers.as_slice() {
                self.0.reconcile_handle(Some(*window), true);
            }
        }
    }
}

#[link(name = "dbghelp")]
unsafe extern "system" {
    fn UnDecorateSymbolName(
        decorated: *const u8,
        output: *mut u8,
        capacity: u32,
        flags: u32,
    ) -> u32;
}

/// Decode a Microsoft C++ symbol as text. No modules are loaded for lookup,
/// no target is executed, and the system implementation is called serially.
pub fn undecorate(name: &str) -> Option<String> {
    static DBGHELP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if !name.is_ascii() || name.len() > 4096 || !name.starts_with('?') {
        return None;
    }
    let input = std::ffi::CString::new(name).ok()?;
    let mut output = [0u8; 8192];
    let _guard = DBGHELP.lock().ok()?;
    // SAFETY: input is NUL terminated, output is disjoint and writable for
    // exactly the supplied capacity, and DbgHelp is serialized in this crate.
    let len = unsafe {
        UnDecorateSymbolName(
            input.as_ptr().cast(),
            output.as_mut_ptr(),
            output.len() as u32,
            0,
        )
    } as usize;
    let decoded = std::str::from_utf8(output.get(..len)?).ok()?;
    (!decoded.is_empty() && decoded != name && !decoded.contains('\0')).then(|| decoded.to_owned())
}
