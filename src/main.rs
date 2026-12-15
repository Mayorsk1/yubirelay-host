#![windows_subsystem = "windows"]

use std::{
    env, fs, mem,
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicIsize, Ordering},
        Arc,
    },
};
use tokio::sync::mpsc;
use windows_sys::Win32::{
    Foundation::{GlobalFree, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::{
        Dwm::{
            DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
            DWMWCP_ROUND,
        },
        Gdi::*,
    },
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        LibraryLoader::GetModuleHandleW,
        Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
    },
    UI::{
        Controls::{
            DRAWITEMSTRUCT, EM_SETLIMITTEXT, EM_SETPASSWORDCHAR, ODS_DISABLED, ODS_FOCUS,
            ODS_SELECTED, ODT_STATIC,
        },
        HiDpi::{
            GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        },
        Input::KeyboardAndMouse::{
            GetFocus, GetKeyState, SetFocus, VK_ESCAPE, VK_RETURN, VK_SHIFT, VK_TAB,
        },
        WindowsAndMessaging::*,
    },
};
use yubirelay_host::{
    check_yubikey_usb, forget_activation, has_activation, run_host_with_window, validated_host_url,
    OperationKind, PromptId, RejectionReason, UiCommand, UiEvent,
};

mod orbit;
use orbit::{Scale, BAD, GOOD, HEIGHT, LILAC, MUTED, TEXT, WARN, WIDTH};

const ID_CONNECT: usize = 101;
const ID_APPROVE: usize = 102;
const ID_REJECT: usize = 103;
const ID_DISCONNECT: usize = 104;
const ID_LANGUAGE: usize = 105;
const ID_COPY: usize = 106;
const ID_SAVE_RELAY: usize = 107;
const ID_EDIT: usize = 108;
const ID_EN: usize = 110;
const ID_CLOSE: usize = 111;
const ID_MIN: usize = 112;
const ID_BACK: usize = 113;
const ID_URL: usize = 114;
const ID_CODE: usize = 115;

const ID_TITLE: usize = 201;
const ID_SUB: usize = 202;
const ID_SERVER: usize = 203;
const ID_KEY: usize = 204;
const ID_BADGE: usize = 205;
const ID_DIGITS: usize = 206;
const ID_DETAILS: usize = 207;
const ID_HEADING: usize = 208;
const ID_URL_LABEL: usize = 209;
const ID_CODE_LABEL: usize = 210;
const ID_HINT: usize = 211;
const BUTTONS: &[usize] = &[
    ID_LANGUAGE,
    ID_EN,
    ID_EDIT,
    ID_CHECK_KEY,
    ID_COPY,
    ID_CONNECT,
    ID_DISCONNECT,
    ID_BACK,
    ID_SAVE_RELAY,
    ID_MIN,
    ID_CLOSE,
];
const EDIT_CHANGED: u32 = WM_APP + 1;
const ID_CHECK_KEY: usize = 109;
const ID_TIMER: usize = 1;
const CF_UNICODETEXT: u32 = 13;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Pending {
    #[default]
    None,
    Pair(PromptId),
    Operation(PromptId),
    Fingerprint(PromptId),
}

#[derive(Default)]
struct PromptButtons {
    prompt: Pending,
    approve: HWND,
    reject: HWND,
}

impl PromptButtons {
    unsafe fn show_for(&mut self, parent: HWND, font: HFONT, prompt: Pending) {
        if self.prompt == prompt {
            return;
        }
        // Retire both controls before accepting clicks on a different prompt.
        let previous = mem::take(self);
        for control in [previous.approve, previous.reject] {
            if !control.is_null() {
                DestroyWindow(control);
            }
        }
        if prompt == Pending::None {
            return;
        }
        let instance = GetModuleHandleW(null());
        self.approve = button(parent, instance, ID_APPROVE, font);
        self.reject = button(parent, instance, ID_REJECT, font);
        if self.approve.is_null() || self.reject.is_null() {
            for control in [self.approve, self.reject] {
                if !control.is_null() {
                    DestroyWindow(control);
                }
            }
            *self = Self::default();
            return;
        }
        for control in [self.approve, self.reject] {
            SetWindowPos(
                control,
                HWND_TOP,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
        self.prompt = prompt;
    }

    fn command(&self, wparam: WPARAM, source: LPARAM) -> Option<UiCommand> {
        if source == 0 || wparam >> 16 != BN_CLICKED as usize {
            return None;
        }
        let approve = match wparam & 0xffff {
            ID_APPROVE if source as HWND == self.approve => true,
            ID_REJECT if source as HWND == self.reject => false,
            _ => return None,
        };
        Some(match (self.prompt, approve) {
            (Pending::Pair(id), true) => UiCommand::ApprovePair(id),
            (Pending::Pair(id), false) => UiCommand::RejectPair(id),
            (Pending::Operation(id), true) => UiCommand::ApproveOperation(id),
            (Pending::Operation(id), false) => UiCommand::RejectOperation(id),
            (Pending::Fingerprint(id), true) => UiCommand::ApproveFingerprint(id),
            (Pending::Fingerprint(id), false) => UiCommand::RejectFingerprint(id),
            (Pending::None, _) => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionText {
    Disconnected,
    Connecting,
    Waiting,
    Pairing,
    Connected,
}
#[derive(Clone, Copy)]
enum KeyText {
    Unchecked,
    Detected,
    Waiting,
    Success,
    Missing,
    Unknown,
}
#[derive(Clone, Copy)]
enum RequestText {
    None,
    NeedActivation,
    ShareCode,
    Pairing,
    AwaitingSession,
    Waiting,
    Operation(OperationKind),
    ConfirmLocally,
    ProcessedLocally,
    Failed,
    Cancelled,
    Unavailable(RejectionReason),
    Error(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Main,
    Offline,
    Server,
    Prompt,
}

struct App {
    tx: mpsc::UnboundedSender<UiCommand>,
    rx: mpsc::UnboundedReceiver<UiEvent>,
    main_hwnd: HWND,
    prompt_buttons: PromptButtons,
    relay_edit: HWND,
    activation_edit: HWND,
    font_body: HFONT,
    scale: Scale,
    art: orbit::Art,
    edit_server: bool,
    last_page: Option<Page>,
    hover: HWND,
    float_offset: i32,
    started: std::time::Instant,
    copied_until: Option<std::time::Instant>,
    preview: bool,
    russian: bool,
    connection_text: ConnectionText,
    code_value: Option<String>,
    code_used: bool,
    key_text: KeyText,
    request_text: RequestText,

    pending: Pending,
    fingerprint: Option<String>,
    relay_url: String,
    auth_mode: bool,
    activated: bool,
    motion_enabled: bool,
}

fn system_animations_enabled() -> bool {
    let mut value = 1i32;
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut value as *mut i32).cast(),
            0,
        )
    };
    ok == 0 || value != 0
}

fn config_path() -> Option<PathBuf> {
    let namespace = "YubiRelayHost";
    env::var_os("LOCALAPPDATA").map(|root| PathBuf::from(root).join(namespace).join("host-url.txt"))
}

fn initial_relay_url() -> String {
    env::var("YUBIRELAY_URL")
        .ok()
        .or_else(|| config_path().and_then(|path| fs::read_to_string(path).ok()))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_default()
}

fn save_relay_url(url: &str) -> Result<(), &'static str> {
    let path = config_path().ok_or("Не удалось сохранить адрес relay")?;
    fs::create_dir_all(path.parent().expect("config parent"))
        .map_err(|_| "Не удалось сохранить адрес relay")?;
    fs::write(path, url).map_err(|_| "Не удалось сохранить адрес relay")
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

impl App {
    fn page(&self) -> Page {
        if self.pending != Pending::None {
            Page::Prompt
        } else if self.edit_server {
            Page::Server
        } else if self.connection_text == ConnectionText::Disconnected {
            Page::Offline
        } else {
            Page::Main
        }
    }
    fn show_id(&self) -> bool {
        !self.auth_mode && !self.code_used && self.code_value.is_some() && self.page() == Page::Main
    }
}

unsafe fn cursor() -> POINT {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt);
    pt
}

unsafe fn button(parent: HWND, instance: HINSTANCE, id: usize, font: HFONT) -> HWND {
    let h = CreateWindowExW(
        0,
        wide("BUTTON").as_ptr(),
        null(),
        WS_CHILD | WS_TABSTOP | BS_OWNERDRAW as u32,
        0,
        0,
        0,
        0,
        parent,
        id as HMENU,
        instance,
        null(),
    );
    SendMessageW(h, WM_SETFONT, font as usize, 0);
    h
}

unsafe fn create_controls(a: &mut App) {
    let hwnd = a.main_hwnd;
    let instance = GetModuleHandleW(null());
    a.font_body = a.scale.font(14, 400, "Segoe UI");
    for id in ID_TITLE..=ID_HINT {
        CreateWindowExW(
            0,
            wide("STATIC").as_ptr(),
            null(),
            WS_CHILD | 13, /* SS_OWNERDRAW */
            0,
            0,
            0,
            0,
            hwnd,
            id as HMENU,
            instance,
            null(),
        );
    }
    let field = |id: usize, style: u32| {
        let h = CreateWindowExW(
            0,
            wide("EDIT").as_ptr(),
            null(),
            WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32 | style,
            0,
            0,
            a.scale.px(324),
            a.scale.px(22),
            hwnd,
            id as HMENU,
            instance,
            null(),
        );
        SendMessageW(h, WM_SETFONT, a.font_body as usize, 0);
        SendMessageW(h, EM_SETLIMITTEXT, 512, 0);
        h
    };
    a.relay_edit = field(ID_URL, 0);
    a.activation_edit = field(ID_CODE, ES_PASSWORD as u32);
    SendMessageW(a.activation_edit, EM_SETPASSWORDCHAR, '•' as usize, 0);
    set_text(a.relay_edit, &a.relay_url);
    for &id in BUTTONS {
        button(hwnd, instance, id, a.font_body);
    }
}

unsafe fn control(parent: HWND, id: usize) -> HWND {
    GetDlgItem(parent, id as i32)
}

unsafe fn set_scale(a: &mut App, scale: Scale) {
    a.scale = scale;
    let old = mem::replace(&mut a.font_body, scale.font(14, 400, "Segoe UI"));
    for h in [a.relay_edit, a.activation_edit] {
        SendMessageW(h, WM_SETFONT, a.font_body as usize, 0);
    }
    for &id in BUTTONS.iter().chain([ID_APPROVE, ID_REJECT].iter()) {
        let h = control(a.main_hwnd, id);
        if !h.is_null() {
            SendMessageW(h, WM_SETFONT, a.font_body as usize, 0);
        }
    }
    DeleteObject(old);
    a.float_offset = 0;
}

unsafe fn copy_id(hwnd: HWND, code: &str) -> bool {
    let value = wide(code);
    let bytes = value.len() * mem::size_of::<u16>();
    if OpenClipboard(hwnd) == 0 {
        return false;
    }
    let mut result = false;
    if EmptyClipboard() != 0 {
        let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if !memory.is_null() {
            let destination = GlobalLock(memory) as *mut u16;
            if !destination.is_null() {
                std::ptr::copy_nonoverlapping(value.as_ptr(), destination, value.len());
                GlobalUnlock(memory);
                if !SetClipboardData(CF_UNICODETEXT, memory).is_null() {
                    result = true;
                }
            }
            if !result {
                GlobalFree(memory);
            }
        }
    }
    CloseClipboard();
    result
}
unsafe fn set_text(hwnd: HWND, value: &str) {
    SetWindowTextW(hwnd, wide(value).as_ptr());
}
unsafe fn read_text(hwnd: HWND) -> Option<String> {
    let length = GetWindowTextLengthW(hwnd);
    if !(1..=512).contains(&length) {
        return None;
    }
    let mut units = vec![0u16; length as usize + 1];
    let written = GetWindowTextW(hwnd, units.as_mut_ptr(), units.len() as i32);
    String::from_utf16(&units[..written as usize]).ok()
}
unsafe fn app(hwnd: HWND) -> Option<&'static mut App> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}
fn request_summary(a: &App) -> (&'static str, u32) {
    let pick = |en, ru| if a.russian { ru } else { en };
    match a.request_text {
        RequestText::Error(m) => (if a.russian { m } else { english_error(m) }, BAD),
        RequestText::Failed => (pick("Operation failed", "Не удалось выполнить запрос"), BAD),
        RequestText::Cancelled => (pick("Request cancelled", "Запрос отменён"), MUTED),
        RequestText::Unavailable(reason) => (
            match reason {
                RejectionReason::Platform => pick(
                    "Site requires a built-in authenticator",
                    "Нужен встроенный аутентификатор",
                ),
                RejectionReason::UnsupportedOptions => pick(
                    "Unsupported request options",
                    "Параметры запроса не поддерживаются",
                ),
                RejectionReason::InvalidRequest => {
                    pick("Request validation failed", "Запрос не прошёл проверку")
                }
            },
            BAD,
        ),
        RequestText::ConfirmLocally => (
            pick("Follow the Windows prompt", "Следуйте подсказкам Windows"),
            WARN,
        ),
        RequestText::ProcessedLocally => (
            pick("Key processed the request", "Ключ обработал запрос"),
            GOOD,
        ),
        RequestText::AwaitingSession => (pick("Waiting for session", "Ожидание сеанса"), WARN),
        RequestText::ShareCode => (
            pick("Share this ID with the client", "Передайте ID клиенту"),
            WARN,
        ),
        _ => match a.connection_text {
            ConnectionText::Waiting => (pick("Relay is online", "Связь с сервером есть"), WARN),
            ConnectionText::Connecting => (
                pick("Connecting to relay…", "Подключаемся к серверу…"),
                WARN,
            ),
            _ => (pick("Waiting for a request", "Ожидание запроса"), GOOD),
        },
    }
}

unsafe fn connect_label(a: &App) {
    let activate = a.auth_mode
        && (!a.activated
            || GetWindowTextLengthW(a.activation_edit) > 0
            || read_text(a.relay_edit)
                .and_then(|v| validated_host_url(&v).ok())
                .as_deref()
                != Some(a.relay_url.as_str()));
    let caption = match (activate, a.russian) {
        (true, true) => "Активировать",
        (true, false) => "Activate",
        (false, true) => "Подключиться",
        (false, false) => "Connect",
    };
    set_text(control(a.main_hwnd, ID_CONNECT), caption);
}

unsafe fn render(a: &mut App) {
    let parent = a.main_hwnd;
    let page = a.page();
    let new_page = a.last_page != Some(page);
    let new_prompt = a.pending != Pending::None && a.prompt_buttons.prompt != a.pending;
    a.prompt_buttons.show_for(parent, a.font_body, a.pending);
    let ru = a.russian;
    let t = |en, ru_text| if ru { ru_text } else { en };
    let s = a.scale;
    // Diff visibility so timer events and language changes never replace the edit contents.
    let mut visible = [false; ID_HINT + 1];
    let mut show = |id: usize, bounds: [i32; 4], label: &str, style: u32| {
        visible[id] = true;
        let handle = control(parent, id);
        if handle.is_null() {
            return;
        }
        s.place(handle, bounds);
        SetWindowLongPtrW(handle, GWLP_USERDATA, style as isize);
        if !matches!(id, ID_URL | ID_CODE) {
            set_text(handle, label);
        }
        ShowWindow(handle, SW_SHOWNA);
    };
    show(ID_MIN, [315, 12, 30, 30], t("Minimize", "Свернуть"), 0);
    show(ID_CLOSE, [346, 12, 30, 30], t("Close", "Закрыть"), 0);
    if page != Page::Prompt {
        show(ID_LANGUAGE, [236, 15, 34, 25], "RU", u32::from(ru));
        show(ID_EN, [270, 15, 34, 25], "EN", u32::from(!ru));
    }
    let (key, key_color) = match a.key_text {
        KeyText::Unchecked => (t("YubiKey · Not checked", "YubiKey · Не проверен"), MUTED),
        KeyText::Detected => (t("YubiKey detected via USB", "YubiKey найден по USB"), TEXT),
        KeyText::Waiting => (
            t("YubiKey · Waiting for touch", "YubiKey · Ждём касания"),
            WARN,
        ),
        KeyText::Success => (
            t("YubiKey · Last request signed", "YubiKey · Запрос выполнен"),
            TEXT,
        ),
        KeyText::Missing => (t("YubiKey not found", "YubiKey не найден"), BAD),
        KeyText::Unknown => (
            t("YubiKey · Status unknown", "YubiKey · Статус неизвестен"),
            MUTED,
        ),
    };
    let check = t("Check", "Проверить");
    let caption;
    match page {
        Page::Main => {
            caption = match a.connection_text {
                ConnectionText::Connected => t("Connected", "Подключено"),
                ConnectionText::Waiting => t("Waiting for extension", "Ждём расширение"),
                ConnectionText::Connecting => t("Connecting…", "Подключение…"),
                ConnectionText::Pairing => t("Pairing", "Сопряжение"),
                ConnectionText::Disconnected => unreachable!(),
            };
            let (info, color) = request_summary(a);
            if a.show_id() {
                show(ID_TITLE, [16, 174, 356, 31], caption, TEXT);
                show(
                    ID_DIGITS,
                    [49, 208, 174, 28],
                    a.code_value.as_deref().unwrap_or(""),
                    LILAC,
                );
                show(
                    ID_COPY,
                    [225, 208, 100, 28],
                    if a.copied_until.is_some() {
                        t("Copied", "Скопировано")
                    } else {
                        t("Copy ID", "Копировать")
                    },
                    0,
                );
            } else {
                show(ID_TITLE, [16, 202, 356, 34], caption, TEXT);
            }
            show(ID_SUB, [11, 236, 366, 26], info, color);
            let server = a
                .relay_url
                .trim_start_matches("wss://")
                .trim_end_matches("/host");
            show(ID_SERVER, [59, 275, 253, 32], server, TEXT);
            show(
                ID_EDIT,
                [322, 276, 32, 32],
                t("Edit server", "Сменить сервер"),
                0,
            );
            show(ID_KEY, [59, 323, 191, 32], key, key_color);
            show(ID_CHECK_KEY, [255, 325, 101, 29], check, 0);
            show(
                ID_DISCONNECT,
                [20, 376, 348, 41],
                t("Disconnect", "Отключить"),
                0,
            );
        }
        Page::Offline | Page::Server => {
            let editing = page == Page::Server;
            caption = if editing {
                t("Change server", "Сменить сервер")
            } else if !a.activated && a.auth_mode {
                t("Activate host", "Активация хоста")
            } else {
                t("Disconnected", "Отключено")
            };
            show(ID_HEADING, [22, 62, 344, 38], caption, TEXT);
            show(
                ID_URL_LABEL,
                [23, 111, 341, 24],
                t("Relay address", "Адрес сервера"),
                MUTED,
            );
            show(ID_URL, [32, 152, 324, 22], "", 0);
            if !editing && a.auth_mode {
                show(
                    ID_CODE_LABEL,
                    [23, 189, 343, 24],
                    t("Host code", "Код хоста"),
                    MUTED,
                );
                show(ID_CODE, [32, 228, 324, 22], "", 0);
            }
            let (hint, color) = match a.request_text {
                RequestText::Error(_) => request_summary(a),
                _ if editing => (
                    t(
                        "Changing servers requires a new host code.",
                        "После смены сервера потребуется новый код хоста.",
                    ),
                    MUTED,
                ),
                _ if !a.auth_mode => (
                    t(
                        "Connect to get a pairing ID.",
                        "Подключитесь, чтобы получить ID пары.",
                    ),
                    MUTED,
                ),
                _ if a.activated => (
                    t(
                        "Leave the code blank to reconnect. Enter a new code to switch pairs.",
                        "Оставьте код пустым для прежней пары. Для смены пары введите новый код.",
                    ),
                    MUTED,
                ),
                _ => (
                    t(
                        "Enter the host code from the admin panel.",
                        "Введите код хоста из панели администратора.",
                    ),
                    MUTED,
                ),
            };
            show(
                ID_HINT,
                [23, if editing || !a.auth_mode { 200 } else { 269 }, 342, 51],
                hint,
                color,
            );
            if editing {
                show(ID_BACK, [22, 376, 166, 41], t("Cancel", "Отмена"), 0);
                show(
                    ID_SAVE_RELAY,
                    [199, 376, 167, 41],
                    t("Save", "Сохранить"),
                    0,
                );
            } else {
                show(ID_KEY, [36, 323, 209, 32], key, key_color);
                show(ID_CHECK_KEY, [255, 325, 101, 29], check, 0);
                show(ID_CONNECT, [20, 376, 348, 41], "", 0);
                connect_label(a);
            }
        }
        Page::Prompt => {
            let (title,detail) = match a.pending {
                Pending::Pair(_) => (
                    t("Allow connection?", "Разрешить подключение?"),
                    t("The extension on another computer wants to connect to this host.",
                        "Расширение на другом компьютере запрашивает подключение к хосту."),
                ),
                Pending::Fingerprint(_) => (
                    t("Verify fingerprint", "Сверьте отпечаток"),
                    t("Compare with the extension on the other PC. Approve only if all groups match.",
                        "Сравните с расширением на втором ПК. Подтвердите, если совпали все группы."),
                ),
                Pending::Operation(_) => match a.request_text {
                    RequestText::Operation(OperationKind::Create) => (
                        t("Add a passkey?", "Добавить ключ доступа?"),
                        t("The other computer wants to register\na passkey on your YubiKey.",
                            "На другом компьютере хотят создать\nключ доступа на вашем YubiKey."),
                    ),
                    RequestText::Operation(OperationKind::Get) => (
                        t("Allow sign-in?", "Разрешить вход?"),
                        t("The other computer is requesting\na sign-in with your YubiKey.",
                            "На другом компьютере запрошен\nвход с вашим YubiKey."),
                    ),
                    _ => (t("YubiKey request", "Запрос YubiKey"),
                        t("Allow this key operation?", "Разрешить операцию с ключом?")),
                },
                Pending::None => unreachable!(),
            };
            caption = title;
            let fingerprint = matches!(a.pending, Pending::Fingerprint(_));
            let y = if fingerprint { 176 } else { 214 };
            show(
                ID_BADGE,
                [24, y, 340, 23],
                t("Extension request", "Запрос расширения"),
                LILAC,
            );
            show(ID_TITLE, [10, y + 29, 368, 36], title, TEXT);
            show(ID_DETAILS, [36, y + 73, 316, 63], detail, MUTED);
            if fingerprint {
                show(
                    ID_DIGITS,
                    [13, 311, 362, 32],
                    a.fingerprint.as_deref().unwrap_or(""),
                    LILAC,
                );
            }
            show(ID_REJECT, [20, 374, 169, 43], t("Reject", "Отклонить"), 0);
            show(
                ID_APPROVE,
                [199, 374, 169, 43],
                t("Approve", "Разрешить"),
                0,
            );
        }
    }
    for id in (ID_CONNECT..=ID_CODE).chain(ID_TITLE..=ID_HINT) {
        if !visible[id] {
            let h = control(parent, id);
            if !h.is_null() {
                ShowWindow(h, SW_HIDE);
            }
        }
    }
    set_text(parent, &format!("YubiKey Relay — {caption}"));
    a.last_page = Some(page);
    if (new_page || new_prompt) && GetForegroundWindow() == parent {
        SetFocus(match page {
            Page::Prompt => a.prompt_buttons.reject,
            Page::Server => a.relay_edit,
            Page::Offline if a.relay_url.is_empty() => a.relay_edit,
            Page::Offline if a.auth_mode => a.activation_edit,
            Page::Offline => control(parent, ID_CONNECT),
            Page::Main => control(parent, ID_CHECK_KEY),
        });
    }
    RedrawWindow(
        parent,
        null(),
        null_mut(),
        RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_NOERASE,
    );
}

fn english_error(message: &'static str) -> &'static str {
    match message {
        "Нет запроса подключения" => "No pairing request",
        "Срок подключения истёк" => "Pairing expired",
        "Подключение уже подтверждено" => "Pairing already approved",
        "Нет ожидающей операции" => "No pending operation",
        "Операция уже выполняется" => "Operation already running",
        "Срок операции истёк" => "Operation expired",
        "Уже подключаемся" => "Already connecting",
        "Нет соединения с relay" => "No relay connection",
        "Неверный код активации" => "Invalid activation code",
        "Нужен код активации" => "Activation code required",
        "Код активации отклонён" => "Activation code rejected",
        "Сервер не подтвердил сохранение активации" => {
            "Relay could not confirm that activation was saved"
        }
        "Авторизация устройства отклонена" => {
            "Device authorization rejected"
        }
        "Тайм-аут авторизации" => "Authorization timed out",
        "Сервер закрыл авторизацию" => "Server closed authorization",
        "Активация отозвана" => "Activation revoked",
        "Ошибка авторизации" => "Authorization failed",
        "Некорректный ответ авторизации" => {
            "Invalid authorization response"
        }
        "Некорректный вызов авторизации" => {
            "Invalid authorization challenge"
        }
        "Некорректный ответ активации" => "Invalid activation response",
        "Не удалось защитить ключ устройства" => {
            "Could not protect device key"
        }
        "Не удалось сохранить активацию" => "Could not save activation",
        "Требуется адрес wss://…/host" => "A wss://…/host address is required",
        "Неверный адрес relay" => "Invalid relay address",
        "Не удалось сохранить адрес relay" => "Could not save relay address",
        "В адресе relay нет хоста" => "Relay address has no host",
        "В адресе relay нет порта" => "Relay address has no port",
        "Тайм-аут подключения" => "Relay connection timed out",
        "Не удалось подключиться к relay" => "Could not connect to relay",
        "Тайм-аут TLS" => "Relay TLS connection timed out",
        "Ошибка TLS-сертификата relay" => {
            "Relay TLS certificate failed validation"
        }
        "Тайм-аут WebSocket" => "Relay WebSocket timed out",
        "Ошибка WebSocket relay" => "Relay WebSocket connection failed",
        "Соединение с relay потеряно" => "Relay connection lost; reconnecting",
        "Неожиданный бинарный WebSocket кадр" => {
            "Unexpected relay WebSocket message"
        }
        "Некорректное сообщение relay" => "Invalid relay message",
        "Некорректный запрос pairing" => "Invalid pairing request",
        "Чужой запрос pairing" => "Unexpected pairing request",
        "Неожиданный запрос pairing" => "Unexpected pairing request",
        "Нет подтверждённого pairing" => "Pairing has not been approved",
        "Чужое подтверждение сессии" => "Unexpected session approval",
        "Операция вне сессии" => "Operation outside session",
        "Некорректный WebAuthn-запрос" => "Invalid WebAuthn request",
        "Повторный ID операции" => "Duplicate operation ID",
        "Нет операции для отмены" => "No operation to cancel",
        "Чужая отмена" => "Unexpected cancellation",
        _ => "Host error",
    }
}
unsafe fn event(app: &mut App, event: UiEvent) {
    if matches!(
        event,
        UiEvent::Pairing { .. }
            | UiEvent::VerifyPair { .. }
            | UiEvent::Operation { .. }
            | UiEvent::Disconnected
            | UiEvent::NeedActivation
    ) && app.edit_server
    {
        app.edit_server = false;
        set_text(app.relay_edit, &app.relay_url);
    }
    match event {
        UiEvent::NeedActivation => {
            app.activated = false;

            app.pending = Pending::None;
            app.fingerprint = None;
            app.connection_text = ConnectionText::Disconnected;
            if !matches!(app.request_text, RequestText::Error(_)) {
                app.request_text = RequestText::NeedActivation;
            }
        }
        UiEvent::Activated => {
            app.activated = true;
            set_text(app.activation_edit, "");
            app.request_text = RequestText::Waiting;
        }
        UiEvent::RelayReady => {
            if matches!(app.key_text, KeyText::Waiting) {
                app.key_text = KeyText::Unknown;
            }
            app.pending = Pending::None;
            app.fingerprint = None;
            app.connection_text = ConnectionText::Waiting;
            app.request_text = RequestText::Waiting;
        }
        UiEvent::Connecting => {
            app.pending = Pending::None;
            app.connection_text = ConnectionText::Connecting;
            app.code_value = None;
            app.code_used = false;
            if !matches!(app.request_text, RequestText::Error(_)) {
                app.request_text = RequestText::None;
            }
        }
        UiEvent::Offer { code } => {
            app.connection_text = ConnectionText::Waiting;
            app.code_value = Some(code);
            app.request_text = RequestText::ShareCode;
        }
        UiEvent::Pairing { prompt } => {
            app.pending = Pending::Pair(prompt);
            app.connection_text = ConnectionText::Pairing;
            app.request_text = RequestText::Pairing;
            FlashWindow(app.main_hwnd, 1);
        }
        UiEvent::AwaitingSession => {
            app.pending = Pending::None;
            app.request_text = RequestText::AwaitingSession;
        }
        UiEvent::Connected => {
            app.pending = Pending::None;
            app.connection_text = ConnectionText::Connected;
            app.code_value = None;
            app.code_used = true;
            app.request_text = RequestText::Waiting;
        }
        UiEvent::VerifyPair {
            fingerprint,
            prompt,
        } => {
            app.fingerprint = Some(fingerprint);
            app.pending = Pending::Fingerprint(prompt);
            FlashWindow(app.main_hwnd, 1);
        }
        UiEvent::PairVerified => {
            app.fingerprint = None;
            app.pending = Pending::None;
        }
        UiEvent::Operation { kind, prompt } => {
            app.pending = Pending::Operation(prompt);
            app.request_text = RequestText::Operation(kind);
            FlashWindow(app.main_hwnd, 1);
        }
        UiEvent::OperationExecuting => {
            app.pending = Pending::None;
            app.key_text = KeyText::Waiting;
            app.request_text = RequestText::ConfirmLocally;
        }
        UiEvent::OperationComplete {
            success,
            key_missing,
        } => {
            app.pending = Pending::None;
            if success {
                app.key_text = KeyText::Success;
                app.request_text = RequestText::ProcessedLocally;
            } else if key_missing {
                app.key_text = KeyText::Missing;
                app.request_text = RequestText::Failed;
            } else {
                app.key_text = KeyText::Unknown;
                app.request_text = RequestText::Failed;
            }
        }
        UiEvent::OperationCancelled => {
            app.pending = Pending::None;
            app.key_text = KeyText::Unknown;
            app.request_text = RequestText::Cancelled;
        }
        UiEvent::OperationUnavailable(reason) => {
            app.pending = Pending::None;
            app.request_text = RequestText::Unavailable(reason);
        }
        UiEvent::Disconnected => {
            app.pending = Pending::None;
            app.fingerprint = None;
            app.connection_text = ConnectionText::Disconnected;
            if matches!(app.key_text, KeyText::Waiting) {
                app.key_text = KeyText::Unknown;
            }
            app.code_value = None;
            app.code_used = false;
            app.request_text = RequestText::None;
        }
        UiEvent::Error(message) => {
            app.request_text = RequestText::Error(message);
        }
    }
    render(app);
}

unsafe fn apply_form(a: &mut App, editing: bool) -> Result<(), &'static str> {
    let url = read_text(a.relay_edit)
        .ok_or("Неверный адрес relay")
        .and_then(|s| validated_host_url(&s))?;
    let changed = url != a.relay_url;
    let code = if editing || !a.auth_mode {
        None
    } else {
        read_text(a.activation_edit).map(|s| s.trim().to_owned())
    };
    if let Some(code) = &code {
        if code.len() != 27 {
            return Err("Неверный код активации");
        }
    } else if !editing && a.auth_mode && (changed || !a.activated) {
        return Err("Нужен код активации");
    }
    if a.preview {
        return Ok(());
    }
    save_relay_url(&url)?;
    if changed {
        if a.auth_mode {
            forget_activation();
        }
        a.activated = false;
        a.relay_url = url.clone();
        let _ = a.tx.send(UiCommand::Configure(url.clone()));
    }
    a.edit_server = false;
    set_text(a.relay_edit, &url);
    a.request_text = RequestText::None;
    if editing {
        return Ok(());
    }
    if let Some(code) = code {
        set_text(a.activation_edit, "");
        let _ = a.tx.send(UiCommand::Activate(code));
    } else if !changed {
        let _ = a.tx.send(UiCommand::Connect);
    }
    Ok(())
}

unsafe fn command(a: &mut App, wparam: WPARAM, source: LPARAM) {
    let id = wparam & 0xffff;
    if source == 0
        || wparam >> 16 != BN_CLICKED as usize
        || control(a.main_hwnd, id) != source as HWND
    {
        return;
    }
    if matches!(id, ID_MIN | ID_CLOSE) {
        PostMessageW(
            a.main_hwnd,
            WM_SYSCOMMAND,
            if id == ID_CLOSE {
                SC_CLOSE
            } else {
                SC_MINIMIZE
            } as usize,
            0,
        );
        return;
    }
    if a.pending != Pending::None {
        if a.prompt_buttons.prompt == a.pending {
            if let Some(cmd) = a.prompt_buttons.command(wparam, source) {
                a.pending = Pending::None;
                render(a);
                let _ = a.tx.send(cmd);
            }
        }
        return;
    }
    if !BUTTONS.contains(&id)
        || GetWindowLongPtrW(source as HWND, GWL_STYLE) as u32 & WS_VISIBLE == 0
    {
        return;
    }
    match id {
        ID_LANGUAGE | ID_EN => a.russian = id == ID_LANGUAGE,
        ID_CHECK_KEY => {
            a.key_text = match check_yubikey_usb() {
                Some(true) => KeyText::Detected,
                Some(false) => KeyText::Missing,
                None => KeyText::Unknown,
            };
        }
        ID_COPY => {
            if a.show_id()
                && a.code_value
                    .as_deref()
                    .is_some_and(|code| copy_id(a.main_hwnd, code))
            {
                a.copied_until =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(2));
            }
        }
        ID_EDIT => {
            a.edit_server = true;
            set_text(a.relay_edit, &a.relay_url);
        }
        ID_BACK => {
            a.edit_server = false;
            set_text(a.relay_edit, &a.relay_url);
            if matches!(a.request_text, RequestText::Error(_)) {
                a.request_text = RequestText::Waiting;
            }
        }
        ID_SAVE_RELAY | ID_CONNECT => {
            if let Err(message) = apply_form(a, id == ID_SAVE_RELAY) {
                a.request_text = RequestText::Error(message);
            }
        }
        ID_DISCONNECT => {
            let _ = a.tx.send(UiCommand::Disconnect);
        }
        _ => return,
    }
    render(a);
}

unsafe fn tick(a: &mut App) {
    for _ in 0..32 {
        match a.rx.try_recv() {
            Ok(msg) => event(a, msg),
            Err(_) => break,
        }
    }
    let hwnd = a.main_hwnd;
    if a.copied_until
        .is_some_and(|until| std::time::Instant::now() >= until)
    {
        a.copied_until = None;
        render(a);
    }
    if IsIconic(hwnd) != 0 {
        return;
    }
    let hit = WindowFromPoint(cursor());
    let next = if GetParent(hit) == hwnd {
        hit
    } else {
        null_mut()
    };
    if next != a.hover {
        for h in [a.hover, next] {
            if !h.is_null()
                && GetParent(h) == hwnd
                && (ID_CONNECT..=ID_BACK).contains(&(GetDlgCtrlID(h) as usize))
            {
                InvalidateRect(h, null(), 0);
            }
        }
        a.hover = next;
    }
    if matches!(a.page(), Page::Main | Page::Prompt) {
        let offset = if a.motion_enabled {
            let phase = a.started.elapsed().as_secs_f32() * std::f32::consts::TAU / 5.;
            (phase.sin() * a.scale.px(3) as f32).round() as i32
        } else {
            0
        };
        if offset != a.float_offset {
            a.float_offset = offset;
            InvalidateRect(hwnd, &a.scale.bounds([0, 50, WIDTH, 157]), 0);
        }
    }
}
unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            let create = &*(lparam as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CREATE => {
            let Some(a) = app(hwnd) else {
                return -1;
            };
            a.main_hwnd = hwnd;
            a.scale = Scale(GetDpiForWindow(hwnd).max(96));
            create_controls(a);
            render(a);
            SetTimer(hwnd, ID_TIMER, 80, None);
            0
        }
        WM_NCHITTEST => {
            let mut pos = POINT {
                x: lparam as i16 as i32,
                y: (lparam >> 16) as i16 as i32,
            };
            ScreenToClient(hwnd, &mut pos);
            if pos.y < Scale(GetDpiForWindow(hwnd)).px(54)
                && ChildWindowFromPointEx(hwnd, pos, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED) == hwnd
            {
                HTCAPTION as isize
            } else {
                HTCLIENT as isize
            }
        }
        WM_DPICHANGED => {
            let scale = Scale((wparam as u32 & 0xffff).max(96));
            let r = &*(lparam as *const RECT);
            SetWindowPos(
                hwnd,
                null_mut(),
                r.left,
                r.top,
                scale.px(WIDTH),
                scale.px(HEIGHT),
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
            if let Some(a) = app(hwnd) {
                set_scale(a, scale);
                render(a);
            }
            0
        }
        WM_SETTINGCHANGE => {
            if let Some(a) = app(hwnd) {
                a.motion_enabled = system_animations_enabled();
            }
            0
        }
        WM_TIMER if wparam == ID_TIMER => {
            if let Some(a) = app(hwnd) {
                tick(a);
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            if let Some(a) = app(hwnd) {
                orbit::paint(dc, a);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_PRINTCLIENT => {
            if let Some(a) = app(hwnd) {
                orbit::paint(wparam as HDC, a);
            }
            0
        }
        WM_COMMAND if matches!(wparam & 0xffff, ID_CODE | ID_URL) => {
            let change = (wparam >> 16) as u32;
            if change == EN_CHANGE {
                PostMessageW(hwnd, EDIT_CHANGED, 0, 0);
            }
            if change == EN_SETFOCUS || change == EN_KILLFOCUS {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        EDIT_CHANGED => {
            if let Some(a) = app(hwnd) {
                if a.page() == Page::Offline {
                    connect_label(a);
                }
            }
            0
        }
        WM_COMMAND => {
            if let Some(a) = app(hwnd) {
                command(a, wparam, lparam);
            }
            0
        }
        WM_DRAWITEM => {
            orbit::draw_item(&*(lparam as *const DRAWITEMSTRUCT));
            1
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let dc = wparam as HDC;
            SetTextColor(dc, orbit::bgr(TEXT));
            SetBkColor(dc, orbit::bgr(orbit::FIELD));
            SetDCBrushColor(dc, orbit::bgr(orbit::FIELD));
            GetStockObject(DC_BRUSH) as isize
        }
        WM_DESTROY => {
            if let Some(a) = app(hwnd) {
                let _ = a.tx.send(UiCommand::Disconnect);
            }
            KillTimer(hwnd, ID_TIMER);
            PostQuitMessage(0);
            0
        }
        WM_NCDESTROY => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !ptr.is_null() {
                let state = Box::from_raw(ptr);
                DeleteObject(state.font_body);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// Keep Enter scoped to the focused button. In particular a new prompt has no default approval.
unsafe fn handle_key(hwnd: HWND, msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN {
        return false;
    }
    let focus = GetFocus();
    match msg.wParam as u16 {
        VK_TAB => {
            let prev = GetKeyState(VK_SHIFT as i32) < 0;
            let next = GetNextDlgTabItem(
                hwnd,
                if focus == hwnd { null_mut() } else { focus },
                prev as i32,
            );
            if !next.is_null() {
                SetFocus(next);
            }
        }
        VK_ESCAPE => {
            for id in [ID_REJECT, ID_BACK] {
                let h = control(hwnd, id);
                if !h.is_null() && IsWindowVisible(h) != 0 {
                    SendMessageW(h, BM_CLICK, 0, 0);
                    break;
                }
            }
        }
        VK_RETURN => {
            if msg.lParam & (1 << 30) != 0 {
                return true;
            }
            let id = GetDlgCtrlID(focus) as usize;
            let target = if id == ID_CODE || id == ID_URL {
                let save = control(hwnd, ID_SAVE_RELAY);
                if IsWindowVisible(save) != 0 {
                    save
                } else {
                    control(hwnd, ID_CONNECT)
                }
            } else {
                focus
            };
            if GetParent(target) == hwnd && IsWindowVisible(target) != 0 {
                SendMessageW(target, BM_CLICK, 0, 0);
            }
        }
        _ => return false,
    }
    true
}

unsafe fn create_host(
    tx: mpsc::UnboundedSender<UiCommand>,
    rx: mpsc::UnboundedReceiver<UiEvent>,
    url: String,
    preview: bool,
) -> HWND {
    let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    let instance = GetModuleHandleW(null());
    let class_name = wide("YubiKeyRelayHostWindow");
    let class = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        hIcon: LoadIconW(instance, 1 as *const u16),
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        lpszClassName: class_name.as_ptr(),
        ..Default::default()
    };
    RegisterClassW(&class);
    let scale = Scale(GetDpiForSystem().max(96));
    let activated = !preview && has_activation(&url);
    let auth_mode = env::var("YUBIRELAY_LEGACY_TEST").as_deref() != Ok("1");
    let state = Box::new(App {
        tx,
        rx,
        main_hwnd: null_mut(),
        prompt_buttons: PromptButtons::default(),
        relay_edit: null_mut(),
        activation_edit: null_mut(),
        font_body: null_mut(),
        scale,
        art: orbit::Art::load(),
        edit_server: false,
        last_page: None,
        hover: null_mut(),
        float_offset: 0,
        started: std::time::Instant::now(),
        copied_until: None,
        preview,
        russian: false,
        connection_text: ConnectionText::Disconnected,
        code_value: None,
        code_used: false,
        key_text: KeyText::Unchecked,
        request_text: RequestText::None,
        pending: Pending::None,
        fingerprint: None,
        activated,
        motion_enabled: system_animations_enabled(),
        auth_mode,
        relay_url: url,
    });
    let (w, h) = (scale.px(WIDTH), scale.px(HEIGHT));
    let mut work = RECT::default();
    SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0);
    let hwnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        class_name.as_ptr(),
        wide("YubiKey Relay").as_ptr(),
        WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
        work.left + ((work.right - work.left - w) / 2).max(0),
        work.top + ((work.bottom - work.top - h) / 2).max(0),
        w,
        h,
        null_mut(),
        null_mut(),
        instance,
        Box::into_raw(state).cast(),
    );
    if !hwnd.is_null() {
        for (attr, value) in [
            (DWMWA_USE_IMMERSIVE_DARK_MODE, 1i32),
            (DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND),
        ] {
            DwmSetWindowAttribute(hwnd, attr as u32, (&value as *const i32).cast(), 4);
        }
    }
    hwnd
}

#[cfg(any(debug_assertions, test))]
unsafe fn preview_state(a: &mut App, preview: &str) {
    a.russian = preview.ends_with("-ru");
    a.activated = true;
    a.key_text = KeyText::Detected;
    let name = preview.trim_end_matches("-ru");
    let prompt = PromptId::fresh();
    match name {
        "off" => event(a, UiEvent::Disconnected),
        "offer" => {
            a.auth_mode = false;
            event(
                a,
                UiEvent::Offer {
                    code: "DEMO-4728".into(),
                },
            );
        }
        "pair" => event(a, UiEvent::Pairing { prompt }),
        "wait" => event(a, UiEvent::RelayReady),
        "create" | "get" => {
            event(a, UiEvent::Connected);
            event(
                a,
                UiEvent::Operation {
                    kind: if name == "create" {
                        OperationKind::Create
                    } else {
                        OperationKind::Get
                    },
                    prompt,
                },
            );
        }
        "fingerprint" => event(
            a,
            UiEvent::VerifyPair {
                fingerprint: "DEAD BEEF 1234 5678 ABCD 0000".to_string(),
                prompt,
            },
        ),
        _ => event(a, UiEvent::Connected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    unsafe fn snapshot(hwnd: HWND, name: &str) {
        // Only a hidden, offline preview with synthetic values can be exported.
        let Some(dir) = env::var_os("ORBIT_PREVIEW_DIR") else {
            return;
        };
        assert!(app(hwnd).unwrap().preview);
        assert_eq!(IsWindowVisible(hwnd), 0);
        use windows_sys::Win32::Graphics::GdiPlus as gp;
        let mut r = RECT::default();
        GetClientRect(hwnd, &mut r);
        let window_dc = GetDC(hwnd);
        let dc = CreateCompatibleDC(window_dc);
        let bitmap = CreateCompatibleBitmap(window_dc, r.right, r.bottom);
        ReleaseDC(hwnd, window_dc);
        assert!(!bitmap.is_null());
        let old = SelectObject(dc, bitmap);
        SendMessageW(
            hwnd,
            WM_PRINT,
            dc as usize,
            (PRF_CLIENT | PRF_CHILDREN) as isize,
        );
        SelectObject(dc, old);
        DeleteDC(dc);
        let mut image = null_mut();
        assert_eq!(
            gp::GdipCreateBitmapFromHBITMAP(bitmap, null_mut(), &mut image),
            0
        );
        let png = windows_sys::core::GUID::from_u128(0x557cf406_1a04_11d3_9a73_0000f81ef32e);
        let path = PathBuf::from(dir).join(format!("orbit-{name}.png"));
        let outcome = gp::GdipSaveImageToFile(
            image.cast(),
            wide(&path.to_string_lossy()).as_ptr(),
            &png,
            null(),
        );
        gp::GdipDisposeImage(image.cast());
        DeleteObject(bitmap);
        assert_eq!(outcome, 0);
    }

    #[test]
    fn orbit_prompt_excludes_background_controls_and_restores_offline_fields() {
        unsafe {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (_, events) = mpsc::unbounded_channel();
            let hwnd = create_host(tx, events, "wss://relay.example/host".to_owned(), true);
            assert!(!hwnd.is_null());
            let visible =
                |id| GetWindowLongPtrW(control(hwnd, id), GWL_STYLE) as u32 & WS_VISIBLE != 0;
            for state in [
                "online-ru",
                "wait",
                "get-ru",
                "create",
                "fingerprint-ru",
                "off-ru",
            ] {
                preview_state(app(hwnd).unwrap(), state);
                let overlay = matches!(state, "get-ru" | "create" | "fingerprint-ru");
                assert_eq!(visible(ID_APPROVE), overlay);
                assert_eq!(visible(ID_REJECT), overlay);
                assert_eq!(visible(ID_CHECK_KEY), !overlay);
                assert_eq!(visible(ID_LANGUAGE), !overlay);
                assert_eq!(visible(ID_URL), state == "off-ru");
                assert_eq!(visible(ID_CODE), state == "off-ru");
                assert_eq!(visible(ID_CONNECT), state == "off-ru");
                if state == "off-ru" {
                    assert_eq!(
                        SendMessageW(
                            control(hwnd, ID_URL),
                            windows_sys::Win32::UI::Controls::EM_GETFIRSTVISIBLELINE,
                            0,
                            0
                        ),
                        0
                    );
                    assert!(
                        read_text(control(hwnd, ID_URL)).as_deref()
                            == Some("wss://relay.example/host")
                    );
                }
                assert_eq!(
                    visible(ID_DISCONNECT),
                    matches!(state, "online-ru" | "wait")
                );
                // Windows omits the EDIT text on a hidden form. Capture that page
                // with capture-preview.ps1 on the running offline preview instead.
                if state != "off-ru" {
                    snapshot(hwnd, state);
                }
            }
            preview_state(app(hwnd).unwrap(), "online");
            event(app(hwnd).unwrap(), UiEvent::OperationExecuting);
            event(app(hwnd).unwrap(), UiEvent::RelayReady);
            assert!(!matches!(app(hwnd).unwrap().key_text, KeyText::Waiting));
            preview_state(app(hwnd).unwrap(), "off");
            let a = app(hwnd).unwrap();
            a.auth_mode = true;
            set_text(a.relay_edit, "wss://another.example/host");
            assert!(apply_form(a, false).is_err());
            assert!(a.activated && a.relay_url == "wss://relay.example/host");
            preview_state(app(hwnd).unwrap(), "online");
            let click = |id| SendMessageW(hwnd, WM_COMMAND, id, control(hwnd, id) as LPARAM);
            click(ID_EDIT);
            assert!(visible(ID_URL) && visible(ID_BACK) && !visible(ID_CODE));
            let prompt = PromptId::fresh();
            event(
                app(hwnd).unwrap(),
                UiEvent::Operation {
                    kind: OperationKind::Get,
                    prompt,
                },
            );
            assert!(!visible(ID_BACK) && !visible(ID_URL));
            click(ID_DISCONNECT);
            assert!(rx.try_recv().is_err());
            click(ID_REJECT);
            assert!(matches!(rx.try_recv(),Ok(UiCommand::RejectOperation(p)) if p==prompt));
            assert!(!visible(ID_APPROVE));
            DestroyWindow(hwnd);
        }
    }

    #[test]
    fn native_prompt_rejects_notifications_from_retired_buttons() {
        unsafe {
            // A hidden standard parent creates real child HWNDs without a host or a security key.
            let parent = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                null(),
                WS_POPUP,
                0,
                0,
                600,
                480,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            assert!(!parent.is_null());
            let mut buttons = PromptButtons::default();
            let first = PromptId::fresh();
            buttons.show_for(parent, null_mut(), Pending::Pair(first));
            let old_approve = buttons.approve;
            let old_reject = buttons.reject;
            assert!(!old_approve.is_null() && !old_reject.is_null());
            buttons.show_for(parent, null_mut(), Pending::Pair(first));
            assert_eq!(buttons.approve, old_approve);
            let next = PromptId::fresh();
            buttons.show_for(parent, null_mut(), Pending::Operation(next));
            assert_eq!(IsWindow(old_approve), 0);
            assert_eq!(IsWindow(old_reject), 0);
            assert!(buttons.command(ID_APPROVE, old_approve as LPARAM).is_none());
            assert!(buttons.command(ID_REJECT, old_reject as LPARAM).is_none());
            assert!(buttons.command(ID_APPROVE, 0).is_none());
            assert!(buttons
                .command(ID_APPROVE, buttons.reject as LPARAM)
                .is_none());
            assert!(buttons
                .command(ID_APPROVE | (1 << 16), buttons.approve as LPARAM)
                .is_none());
            assert!(
                matches!(buttons.command(ID_APPROVE, buttons.approve as LPARAM),
                Some(UiCommand::ApproveOperation(id)) if id == next)
            );
            assert!(
                matches!(buttons.command(ID_REJECT, buttons.reject as LPARAM),
                Some(UiCommand::RejectOperation(id)) if id == next)
            );
            let last = buttons.approve;
            buttons.show_for(parent, null_mut(), Pending::None);
            assert!(buttons.command(ID_APPROVE, last as LPARAM).is_none());
            DestroyWindow(parent);
        }
    }
}

fn main() {
    #[cfg(debug_assertions)]
    let preview = env::args()
        .find_map(|arg| arg.strip_prefix("--ui-preview=").map(str::to_owned))
        .or_else(|| {
            let stem = env::current_exe().ok()?.file_stem()?.to_str()?.to_owned();
            stem.strip_prefix("yubirelay-host-preview-")
                .map(str::to_owned)
        });
    #[cfg(not(debug_assertions))]
    let preview: Option<String> = None;
    let (commands_tx, commands_rx) = mpsc::unbounded_channel();
    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let url = if preview.is_some() {
        "wss://relay.example/host".to_string()
    } else {
        initial_relay_url()
    };
    let host_url = url.clone();
    let window = Arc::new(AtomicIsize::new(0));
    let window_for_host = window.clone();
    if preview.is_none() {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let mut tls = native_tls::TlsConnector::builder();
            if let Ok(path) = env::var("YUBIRELAY_CA_CERT") {
                let der = fs::read(path).expect("CA certificate file");
                tls.add_root_certificate(
                    native_tls::Certificate::from_der(&der).expect("CA certificate"),
                );
            }
            let connector = tls.build().expect("TLS connector");
            runtime.block_on(run_host_with_window(
                host_url,
                connector,
                commands_rx,
                events_tx,
                window_for_host,
            ));
        });
    }
    unsafe {
        let hwnd = create_host(commands_tx.clone(), events_rx, url, preview.is_some());
        if hwnd.is_null() {
            return;
        }
        window.store(hwnd as isize, Ordering::SeqCst);
        #[cfg(debug_assertions)]
        if let Some(ref scenario) = preview {
            if let Some(a) = app(hwnd) {
                preview_state(a, scenario);
            }
        }
        ShowWindow(hwnd, SW_SHOW);
        if preview.is_none() {
            let _ = commands_tx.send(UiCommand::Connect);
        }
        let mut msg: MSG = mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if !handle_key(hwnd, &msg) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
