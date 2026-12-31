//! 极简交互:原生密码输入框 + 消息/确认框(native-dialog)。

use native_dialog::{MessageDialog, MessageType};

pub fn info(msg: &str) {
    let _ = MessageDialog::new()
        .set_title("FolderCrypt")
        .set_text(msg)
        .set_type(MessageType::Info)
        .show_alert();
}

pub fn error(msg: &str) {
    let _ = MessageDialog::new()
        .set_title("FolderCrypt - 出错了")
        .set_text(msg)
        .set_type(MessageType::Error)
        .show_alert();
}

pub fn confirm(msg: &str) -> bool {
    MessageDialog::new()
        .set_title("FolderCrypt - 请确认")
        .set_text(msg)
        .set_type(MessageType::Warning)
        .show_confirm()
        .unwrap_or(false)
}

/// 弹密码框。返回 None 表示用户取消。
pub fn ask_password(prompt: &str) -> Option<String> {
    native_dialog::FileDialog::new(); // no-op,保持链接
    password_dialog(prompt)
}

#[cfg(windows)]
fn password_dialog(prompt: &str) -> Option<String> {
    win_password::prompt(prompt)
}

#[cfg(not(windows))]
fn password_dialog(_prompt: &str) -> Option<String> {
    None
}

/// Win32 对话框:一个带 ES_PASSWORD 编辑框的小窗口。
/// 直接用 windows-sys 绑定,避免引入 GUI 框架。
#[cfg(windows)]
mod win_password {
    use std::ptr::{null, null_mut};

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateWindowExW(
            exstyle: u32, class: *const u16, name: *const u16, style: u32,
            x: i32, y: i32, w: i32, h: i32,
            parent: *mut core::ffi::c_void, menu: *mut core::ffi::c_void,
            inst: *mut core::ffi::c_void, param: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn DefWindowProcW(h: *mut core::ffi::c_void, msg: u32, w: usize, l: isize) -> isize;
        fn RegisterClassW(cls: *const WNDCLASSW) -> u16;
        fn GetMessageW(msg: *mut MSG, h: *mut core::ffi::c_void, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MSG) -> i32;
        fn DispatchMessageW(msg: *const MSG) -> isize;
        fn SendMessageW(h: *mut core::ffi::c_void, msg: u32, w: usize, l: isize) -> isize;
        fn GetWindowTextW(h: *mut core::ffi::c_void, buf: *mut u16, max: i32) -> i32;
        fn SetFocus(h: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn DestroyWindow(h: *mut core::ffi::c_void) -> i32;
        fn PostQuitMessage(code: i32);
        fn MessageBoxW(h: *mut core::ffi::c_void, text: *const u16, cap: *const u16, t: u32) -> i32;
        fn GetSystemMetrics(idx: i32) -> i32;
        fn SetForegroundWindow(h: *mut core::ffi::c_void) -> i32;
        fn IsDialogMessageW(h: *mut core::ffi::c_void, msg: *const MSG) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    }

    type HWND = *mut core::ffi::c_void;

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        wndproc: unsafe extern "system" fn(HWND, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        instance: HWND,
        icon: HWND,
        cursor: HWND,
        background: HWND,
        menu_name: *const u16,
        class_name: *const u16,
    }
    #[repr(C)]
    struct POINT { x: i32, y: i32 }
    #[repr(C)]
    struct MSG {
        hwnd: HWND, message: u32, wparam: usize, lparam: isize,
        time: u32, pt: POINT,
    }

    const WS_OVERLAPPED: u32 = 0x0000_0000;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_SYSMENU: u32 = 0x0008_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    const WS_BORDER: u32 = 0x0080_0000;
    const ES_PASSWORD: u32 = 0x0020;
    const ES_AUTOHSCROLL: u32 = 0x0080;
    const WM_DESTROY: u32 = 0x0002;
    const WM_COMMAND: u32 = 0x0111;
    const WM_SETFONT: u32 = 0x0030;
    const BM_SETSTYLE: u32 = 0x00F4;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const IDC_EDIT: usize = 101;
    const IDC_OK: usize = 102;
    const IDC_CANCEL: usize = 103;

    // 对话框是模态的,同一时刻只有一个实例访问这些状态。
    static RESULT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    static EDIT_HWND: std::sync::atomic::AtomicPtr<core::ffi::c_void> =
        std::sync::atomic::AtomicPtr::new(null_mut());

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wndproc(h: HWND, msg: u32, w: usize, l: isize) -> isize {
        unsafe {
        match msg {
            WM_COMMAND => {
                match w & 0xffff {
                    IDC_OK => {
                        let mut buf = [0u16; 512];
                        let edit = EDIT_HWND.load(std::sync::atomic::Ordering::SeqCst);
                        let n = GetWindowTextW(edit, buf.as_mut_ptr(), 511);
                        let s = String::from_utf16_lossy(&buf[..n.max(0) as usize]);
                        // 清空缓冲
                        for b in buf.iter_mut() { *b = 0; }
                        *RESULT.lock().unwrap() = Some(s);
                        DestroyWindow(h);
                    }
                    IDC_CANCEL => {
                        *RESULT.lock().unwrap() = None;
                        DestroyWindow(h);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(h, msg, w, l),
        }
        }
    }

    pub fn prompt(text: &str) -> Option<String> {
        unsafe {
            *RESULT.lock().unwrap() = None;
            let inst = GetModuleHandleW(null());
            let class_name = wide("FolderCryptPwdDlg");
            let wc = WNDCLASSW {
                style: 0,
                wndproc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                instance: inst,
                icon: null_mut(),
                cursor: null_mut(),
                background: 16 as HWND, // COLOR_BTNFACE+1
                menu_name: null(),
                class_name: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let (w, h) = (420i32, 150i32);
            let x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
            let y = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
            let title = wide("FolderCrypt");
            let hwnd = CreateWindowExW(
                0x0000_0080, // WS_EX_DLGMODALFRAME
                class_name.as_ptr(), title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                x, y, w, h, null_mut(), null_mut(), inst, null_mut(),
            );
            if hwnd.is_null() {
                return None;
            }

            let label_cls = wide("STATIC");
            let label_txt = wide(text);
            let label = CreateWindowExW(
                0, label_cls.as_ptr(), label_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16, 12, w - 40, 20, hwnd, null_mut(), inst, null_mut(),
            );
            let edit_cls = wide("EDIT");
            let edit = CreateWindowExW(
                0, edit_cls.as_ptr(), null(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                16, 38, w - 48, 24, hwnd, IDC_EDIT as _, inst, null_mut(),
            );
            EDIT_HWND.store(edit, std::sync::atomic::Ordering::SeqCst);
            let btn_cls = wide("BUTTON");
            let ok_txt = wide("确定");
            let ok = CreateWindowExW(
                0, btn_cls.as_ptr(), ok_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                w - 200, 74, 84, 28, hwnd, IDC_OK as _, inst, null_mut(),
            );
            let cancel_txt = wide("取消");
            let _cancel = CreateWindowExW(
                0, btn_cls.as_ptr(), cancel_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                w - 106, 74, 84, 28, hwnd, IDC_CANCEL as _, inst, null_mut(),
            );
            // 使用系统默认 GUI 字体
            let font = SendMessageW(label, 0x0031, 0, 0); // WM_GETFONT
            for ctl in [label, edit, ok] {
                SendMessageW(ctl, WM_SETFONT, font as usize, 1);
            }
            let _ = BM_SETSTYLE;
            SetFocus(edit);
            SetForegroundWindow(hwnd);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            EDIT_HWND.store(null_mut(), std::sync::atomic::Ordering::SeqCst);
            RESULT.lock().unwrap().take()
        }
    }
}