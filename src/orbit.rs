//! Native drawing for the Orbit window. All layout coordinates are 96-DPI units.
use super::*;
use std::ffi::c_void;
use windows_sys::{
    core::IUnknown_Vtbl,
    Win32::{Graphics::GdiPlus as gp, UI::Shell::SHCreateMemStream},
};

pub const WIDTH: i32 = 388;
pub const HEIGHT: i32 = 436;
pub const BG: u32 = 0x151525;
pub const HEADER: u32 = 0x1c1c34;
pub const FIELD: u32 = 0x10101e;
pub const PANEL: u32 = 0x1b1b30;
pub const BORDER: u32 = 0x3d3c58;
pub const TEXT: u32 = 0xf5f6fc;
pub const MUTED: u32 = 0xb4b5ce;
pub const LILAC: u32 = 0xbabaff;
pub const GOOD: u32 = 0x69e7b3;
pub const WARN: u32 = 0xffc06c;
pub const BAD: u32 = 0xff999e;

pub const fn bgr(hex: u32) -> u32 {
    (hex & 255) << 16 | (hex & 0xff00) | (hex >> 16)
}

#[derive(Clone, Copy)]
pub struct Scale(pub u32);
impl Scale {
    pub fn px(self, n: i32) -> i32 {
        (n * self.0 as i32 + 48) / 96
    }
    pub fn bounds(self, [x, y, w, h]: [i32; 4]) -> RECT {
        RECT {
            left: self.px(x),
            top: self.px(y),
            right: self.px(x + w),
            bottom: self.px(y + h),
        }
    }
    pub unsafe fn place(self, control: HWND, rect: [i32; 4]) {
        let r = self.bounds(rect);
        MoveWindow(
            control,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            0,
        );
    }
    pub unsafe fn font(self, size: i32, weight: i32, face: &str) -> HFONT {
        CreateFontW(
            -self.px(size),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide(face).as_ptr(),
        )
    }
}

pub struct Art {
    token: usize,
    image: *mut gp::GpImage,
    stream: *mut c_void,
}

impl Art {
    pub unsafe fn load() -> Self {
        let bytes = include_bytes!("../art/orbit.png");
        let mut art = Self {
            token: 0,
            image: null_mut(),
            stream: null_mut(),
        };
        let options = gp::GdiplusStartupInput {
            GdiplusVersion: 1,
            SuppressExternalCodecs: 1,
            ..Default::default()
        };
        if gp::GdiplusStartup(&mut art.token, &options, null_mut()) == 0 {
            art.stream = SHCreateMemStream(bytes.as_ptr(), bytes.len() as u32);
            if !art.stream.is_null() {
                gp::GdipLoadImageFromStream(art.stream, &mut art.image);
            }
        }
        art
    }
}
impl Drop for Art {
    fn drop(&mut self) {
        unsafe {
            if !self.image.is_null() {
                gp::GdipDisposeImage(self.image);
            }
            // GDI+ can read the stream until the image is disposed.
            if !self.stream.is_null() {
                let vt = *(self.stream as *const *const IUnknown_Vtbl);
                ((*vt).Release)(self.stream);
            }
            if self.token != 0 {
                gp::GdiplusShutdown(self.token);
            }
        }
    }
}

struct Graphics(*mut gp::GpGraphics);
impl Drop for Graphics {
    fn drop(&mut self) {
        unsafe {
            gp::GdipDeleteGraphics(self.0);
        }
    }
}
impl Graphics {
    unsafe fn new(dc: HDC) -> Self {
        let mut g = null_mut();
        gp::GdipCreateFromHDC(dc, &mut g);
        gp::GdipSetSmoothingMode(g, gp::SmoothingModeAntiAlias);
        Self(g)
    }
    unsafe fn panel(&self, r: RECT, radius: i32, color: u32, edge: u32) {
        let mut path = null_mut();
        let mut brush = null_mut();
        let mut pen = null_mut();
        let diameter = radius * 2;
        let right = r.right - diameter - 1;
        let bottom = r.bottom - diameter - 1;
        gp::GdipCreatePath(gp::FillModeWinding, &mut path);
        for (x, y, start) in [
            (r.left, r.top, 180.),
            (right, r.top, 270.),
            (right, bottom, 0.),
            (r.left, bottom, 90.),
        ] {
            gp::GdipAddPathArcI(path, x, y, diameter, diameter, start, 90.);
        }
        gp::GdipClosePathFigure(path);
        gp::GdipCreateSolidFill(0xff000000 | color, &mut brush);
        gp::GdipFillPath(self.0, brush.cast(), path);
        gp::GdipDeleteBrush(brush.cast());
        gp::GdipCreatePen1(0xff000000 | edge, 1., gp::UnitPixel, &mut pen);
        gp::GdipDrawPath(self.0, pen, path);
        gp::GdipDeletePen(pen);
        gp::GdipDeletePath(path);
    }
    unsafe fn circle(&self, x: i32, y: i32, r: i32, argb: u32) {
        let mut b = null_mut();
        gp::GdipCreateSolidFill(argb, &mut b);
        gp::GdipFillEllipseI(self.0, b.cast(), x - r, y - r, r * 2, r * 2);
        gp::GdipDeleteBrush(b.cast());
    }
    unsafe fn line(&self, scale: Scale, from: (i32, i32), to: (i32, i32), color: u32) {
        let mut pen = null_mut();
        gp::GdipCreatePen1(
            0xff000000 | color,
            scale.0 as f32 / 96.,
            gp::UnitPixel,
            &mut pen,
        );
        gp::GdipDrawLineI(
            self.0,
            pen,
            scale.px(from.0),
            scale.px(from.1),
            scale.px(to.0),
            scale.px(to.1),
        );
        gp::GdipDeletePen(pen);
    }
}
unsafe fn fill(dc: HDC, r: RECT, color: u32) {
    let brush = CreateSolidBrush(bgr(color));
    FillRect(dc, &r, brush);
    DeleteObject(brush);
}
unsafe fn text(dc: HDC, mut r: RECT, font: HFONT, color: u32, value: &str, style: u32) {
    let old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT as i32);
    SetTextColor(dc, bgr(color));
    DrawTextW(dc, wide(value).as_ptr(), -1, &mut r, style | DT_NOPREFIX);
    SelectObject(dc, old);
}
const CENTER: u32 = DT_VCENTER | DT_SINGLELINE | DT_CENTER;
const LEFT: u32 = DT_VCENTER | DT_SINGLELINE | DT_LEFT;

unsafe fn glyph(dc: HDC, s: Scale, rect: RECT, value: &str, color: u32) {
    let font = s.font(15, 400, "Segoe MDL2 Assets");
    text(dc, rect, font, color, value, CENTER);
    DeleteObject(font);
}

unsafe fn background(dc: HDC, app: &App) {
    let s = app.scale;
    let page = app.page();
    let main = page == Page::Main;
    let form = matches!(page, Page::Offline | Page::Server);
    fill(dc, s.bounds([0, 0, WIDTH, HEIGHT]), BG);
    fill(dc, s.bounds([0, 0, WIDTH, 55]), HEADER);
    let g = Graphics::new(dc);
    if !form {
        // The glow is part of the picture. Fade the header into the solid label area.
        let mut blend = null_mut();
        let area = gp::Rect {
            X: 0,
            Y: s.px(55),
            Width: s.px(WIDTH),
            Height: s.px(141),
        };
        if gp::GdipCreateLineBrushFromRectI(
            &area,
            0xff000000 | HEADER,
            0xff000000 | BG,
            gp::LinearGradientModeVertical,
            gp::WrapModeTileFlipY,
            &mut blend,
        ) == 0
        {
            gp::GdipFillRectangleI(g.0, blend.cast(), area.X, area.Y, area.Width, area.Height);
            gp::GdipDeleteBrush(blend.cast());
        }
        if !app.art.image.is_null() {
            gp::GdipSetInterpolationMode(g.0, gp::InterpolationModeHighQualityBicubic);
            gp::GdipSetPixelOffsetMode(g.0, gp::PixelOffsetModeHalf);
            let compact = matches!(app.pending, Pending::Fingerprint(_)) || app.show_id();
            let [x, y, w, h] = if compact {
                [58, 55, 272, 117]
            } else {
                [21, 54, 346, 149]
            };
            gp::GdipDrawImageRectI(
                g.0,
                app.art.image,
                s.px(x),
                s.px(y) + app.float_offset,
                s.px(w),
                s.px(h),
            );
        }
    }
    if main {
        g.panel(s.bounds([20, 269, 348, 95]), s.px(13), PANEL, 0x32324c);
        g.line(s, (32, 316), (355, 316), 0x33334a);
    } else if form {
        if page == Page::Offline {
            g.panel(s.bounds([20, 317, 348, 46]), s.px(11), PANEL, 0x32324c);
        }
        for (y, edit) in [(142, app.relay_edit), (218, app.activation_edit)] {
            if y == 218 && (page == Page::Server || !app.auth_mode) {
                continue;
            }
            let outline = if GetFocus() == edit { LILAC } else { BORDER };
            g.panel(s.bounds([22, y, 344, 40]), s.px(10), FIELD, outline);
        }
    }
    let logo = s.bounds([18, 15, 25, 25]);
    g.panel(logo, s.px(6), 0x2454ed, 0x3968ff);
    drop(g);
    let mark = s.font(17, 800, "Segoe UI");
    text(dc, logo, mark, TEXT, "Y", CENTER);
    DeleteObject(mark);
    let face = s.font(15, 600, "Segoe UI");
    text(
        dc,
        s.bounds([52, 0, 153, 55]),
        face,
        TEXT,
        "YubiKey Relay",
        LEFT,
    );
    DeleteObject(face);
    if main {
        glyph(dc, s, s.bounds([29, 271, 24, 43]), "\u{e968}", LILAC);
        glyph(dc, s, s.bounds([29, 318, 24, 43]), "\u{e8d7}", LILAC);
    }
}

pub unsafe fn paint(dc: HDC, app: &App) {
    let w = app.scale.px(WIDTH);
    let h = app.scale.px(HEIGHT);
    let buffer = CreateCompatibleDC(dc);
    let bitmap = CreateCompatibleBitmap(dc, w, h);
    if !buffer.is_null() && !bitmap.is_null() {
        let old = SelectObject(buffer, bitmap);
        background(buffer, app);
        BitBlt(dc, 0, 0, w, h, buffer, 0, 0, SRCCOPY);
        SelectObject(buffer, old);
    } else {
        background(dc, app);
    }
    DeleteObject(bitmap);
    DeleteDC(buffer);
}

pub unsafe fn draw_item(item: &DRAWITEMSTRUCT) {
    let id = item.CtlID as usize;
    let hwnd = item.hwndItem;
    let dc = item.hDC;
    let s = Scale(GetDpiForWindow(hwnd).max(96));
    let r = item.rcItem;
    let data = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as u32;
    let label = read_text(hwnd).unwrap_or_default();
    let fg = if data == 0 { TEXT } else { data };
    let backdrop = match id {
        ID_MIN | ID_CLOSE | ID_LANGUAGE | ID_EN => HEADER,
        ID_EDIT | ID_CHECK_KEY | ID_SERVER | ID_KEY => PANEL,
        _ => BG,
    };
    fill(dc, r, backdrop);
    if item.CtlType == ODT_STATIC {
        let (size, weight, style) = match id {
            ID_TITLE => (24, 600, CENTER),
            ID_HEADING => (22, 600, LEFT),
            ID_BADGE => (13, 600, CENTER),
            ID_DETAILS => (14, 400, DT_CENTER | DT_WORDBREAK),
            ID_HINT => (13, 400, DT_LEFT | DT_WORDBREAK),
            ID_SUB => (13, 400, CENTER | DT_END_ELLIPSIS),
            ID_DIGITS => (16, 600, CENTER),
            ID_SERVER | ID_KEY => (13, 500, LEFT | DT_END_ELLIPSIS),
            _ => (13, 500, LEFT),
        };
        let font = s.font(
            size,
            weight,
            if id == ID_DIGITS {
                "Consolas"
            } else {
                "Segoe UI"
            },
        );
        let mut bounds = r;
        let mut color = fg;
        if matches!(id, ID_SUB | ID_BADGE) {
            let mut measure = r;
            let old = SelectObject(dc, font);
            DrawTextW(
                dc,
                wide(&label).as_ptr(),
                -1,
                &mut measure,
                DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX,
            );
            SelectObject(dc, old);
            let x = (r.right - measure.right - s.px(16)) / 2 + s.px(3);
            if id == ID_BADGE {
                glyph(
                    dc,
                    s,
                    RECT {
                        left: x - s.px(8),
                        right: x + s.px(8),
                        ..r
                    },
                    "\u{e8d7}",
                    LILAC,
                );
                bounds.left += s.px(23);
            } else if x >= s.px(7) {
                let g = Graphics::new(dc);
                let y = r.bottom / 2;
                g.circle(x, y, s.px(6), 0x23000000 | fg);
                g.circle(x, y, s.px(3), 0xff000000 | fg);
                bounds.left += s.px(16);
            }
            if fg == GOOD || fg == WARN {
                color = MUTED;
            }
        }
        text(dc, bounds, font, color, &label, style);
        DeleteObject(font);
        return;
    }

    let selected = item.itemState & ODS_SELECTED != 0;
    let focused = item.itemState & ODS_FOCUS != 0;
    let disabled = item.itemState & ODS_DISABLED != 0;
    let primary = matches!(id, ID_APPROVE | ID_CONNECT | ID_SAVE_RELAY);
    let compact = matches!(id, ID_CHECK_KEY | ID_COPY);
    let lang = matches!(id, ID_LANGUAGE | ID_EN);
    let icon = match id {
        ID_EDIT => Some("\u{e70f}"),
        ID_MIN => Some("\u{e921}"),
        ID_CLOSE => Some("\u{e8bb}"),
        _ => None,
    };
    let hover = WindowFromPoint(crate::cursor()) == hwnd && IsWindowVisible(hwnd) != 0;
    let (base, edge, mut ink) = if primary {
        (0x6d62ed, 0x918aff, TEXT)
    } else if lang && data != 0 {
        (BORDER, 0x50506e, TEXT)
    } else if lang {
        (0x111122, 0x22223a, MUTED)
    } else if compact {
        (0x353555, 0x414164, 0xd7d6ff)
    } else if icon.is_some() {
        (
            backdrop,
            backdrop,
            if id == ID_EDIT { LILAC } else { MUTED },
        )
    } else {
        (0x24253e, BORDER, TEXT)
    };
    let color = if disabled {
        ink = MUTED;
        0x28293e
    } else if selected {
        if primary {
            0x5048c6
        } else {
            0x30304a
        }
    } else if hover {
        if primary {
            0x7a70fc
        } else if id == ID_CLOSE {
            0xb73046
        } else {
            0x404161
        }
    } else {
        base
    };
    let radius = if lang || icon.is_some() {
        6
    } else if compact {
        8
    } else {
        11
    };
    {
        let g = Graphics::new(dc);
        g.panel(r, s.px(radius), color, if focused { LILAC } else { edge });
    }
    if let Some(symbol) = icon {
        let font = s.font(
            if id == ID_EDIT { 15 } else { 11 },
            400,
            "Segoe MDL2 Assets",
        );
        text(dc, r, font, ink, symbol, CENTER);
        DeleteObject(font);
        return;
    }
    let font = s.font(
        if lang {
            11
        } else if compact {
            12
        } else {
            14
        },
        600,
        "Segoe UI",
    );
    let mark = match id {
        ID_DISCONNECT => Some("\u{e7e8}"),
        ID_APPROVE => Some("\u{e73e}"),
        ID_REJECT => Some("\u{e711}"),
        _ => None,
    };
    let mut bounds = r;
    if let Some(symbol) = mark {
        let old = SelectObject(dc, font);
        let mut measured = r;
        DrawTextW(
            dc,
            wide(&label).as_ptr(),
            -1,
            &mut measured,
            DT_SINGLELINE | DT_CALCRECT,
        );
        SelectObject(dc, old);
        let x = (r.right - measured.right - s.px(23)) / 2;
        glyph(
            dc,
            s,
            RECT {
                left: x,
                right: x + s.px(16),
                ..r
            },
            symbol,
            ink,
        );
        bounds.left += s.px(23);
    }
    text(dc, bounds, font, ink, &label, CENTER);
    DeleteObject(font);
}
