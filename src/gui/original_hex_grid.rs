// Read-only virtual byte grid used by Hex, Memory map and Extractor.
// All positions are file offsets. The scrollbar maps relative u64 row indices
// into the current viewport, unlike a giant f32 content height which loses
// adjacent offsets on large files.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum HexMode {
    #[default]
    Hex,
    Byte,
    Word,
    Dword,
    Qword,
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
}
impl HexMode {
    const ALL: [Self; 13] = [
        Self::Hex,
        Self::Byte,
        Self::Word,
        Self::Dword,
        Self::Qword,
        Self::U8,
        Self::I8,
        Self::U16,
        Self::I16,
        Self::U32,
        Self::I32,
        Self::U64,
        Self::I64,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::Hex => "Hex",
            Self::Byte => "byte",
            Self::Word => "word",
            Self::Dword => "dword",
            Self::Qword => "qword",
            Self::U8 => "uint8",
            Self::I8 => "int8",
            Self::U16 => "uint16",
            Self::I16 => "int16",
            Self::U32 => "uint32",
            Self::I32 => "int32",
            Self::U64 => "uint64",
            Self::I64 => "int64",
        }
    }
    fn width(self) -> usize {
        match self {
            Self::Hex | Self::Byte | Self::I8 | Self::U8 => 1,
            Self::Word | Self::I16 | Self::U16 => 2,
            Self::Dword | Self::I32 | Self::U32 => 4,
            _ => 8,
        }
    }
    fn digits(self) -> usize {
        match self {
            Self::Hex => 2,
            Self::U8 => 3,
            Self::I8 => 4,
            Self::U16 => 5,
            Self::I16 => 6,
            Self::U32 => 10,
            Self::I32 => 11,
            Self::U64 => 18,
            Self::I64 => 19,
            _ => self.width() * 2,
        }
    }
    fn render(self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let mut buf = [0; 8];
        let n = bytes.len().min(8);
        buf[..n].copy_from_slice(&bytes[..n]);
        let value = u64::from_le_bytes(buf);
        match self {
            Self::U8 | Self::U16 | Self::U32 | Self::U64 => value.to_string(),
            Self::I8 | Self::I16 | Self::I32 | Self::I64 => {
                let shift = 64 - self.width() * 8;
                (((value << shift) as i64) >> shift).to_string()
            }
            _ => format!("{value:0width$x}", width = self.width() * 2),
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum HexEncoding {
    #[default]
    Ansi,
    Ascii,
    Utf8,
    Windows1252,
    Latin1,
}
impl HexEncoding {
    const ALL: [Self; 5] = [
        Self::Ansi,
        Self::Ascii,
        Self::Utf8,
        Self::Windows1252,
        Self::Latin1,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::Ansi => "Symbols",
            Self::Ascii => "ASCII",
            Self::Utf8 => "UTF-8",
            Self::Windows1252 => "Windows-1252",
            Self::Latin1 => "ISO-8859-1",
        }
    }
    fn symbol(self, chunk: &[u8], i: usize) -> char {
        let b = chunk[i];
        match b {
            0x20..=0x7e => b as char,
            0..=0x1f | 0x7f => '.',
            _ => match self {
                Self::Ascii => '.',
                Self::Utf8 => {
                    let n = match b {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return '.',
                    };
                    chunk
                        .get(i..i + n)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .and_then(|s| s.chars().next())
                        .filter(|c| !c.is_control())
                        .unwrap_or('.')
                }
                Self::Windows1252 if b < 0xa0 => "€.‚ƒ„…†‡ˆ‰Š‹Œ.Ž..‘’“”•–—˜™š›œ.žŸ"
                    .chars()
                    .nth(usize::from(b - 128))
                    .unwrap_or('.'),
                _ if b < 0xa0 || matches!(b, 0xad) => '.',
                _ => b as char,
            },
        }
    }
}
// Qt paints the table body on a transparent pixmap, where subpixel ink
// resolves to a grayscale mask. Headers instead paint directly on the window.
// Cache two fixed-pitch glyph strips, not labels derived from arbitrary input:
// a large scroll has the same GPU cost as revisiting the first page.
#[derive(Clone)]
struct HexInk {
    texture: egui::TextureHandle,
    pitch: f32,
    height: f32,
}
impl HexInk {
    const COLUMNS: usize = 32;
    const ROWS: usize = (95usize + 96).div_ceil(Self::COLUMNS);
    fn get(ctx: &egui::Context, font: &FontId) -> Option<Self> {
        #[cfg(not(all(windows, not(test))))]
        {
            let _ = (ctx, font);
            None
        }
        #[cfg(all(windows, not(test)))]
        {
            use strata_winui::text::{self, Face};
            if font.family != egui::FontFamily::Monospace {
                return None;
            }
            let height = (font.size * ctx.pixels_per_point()).round() as i32;
            let id = egui::Id::new(("qt-hex-glyphs", height));
            if let Some(ink) = ctx.data(|d| d.get_temp::<Self>(id)) {
                return Some(ink);
            }
            let [pitch, rows] = text::measure("M", Face::Courier, height)?;
            // One space between neighbors isolates overhangs such as the
            // left-bearing of a bold "b". Keep a pixel of that overhang on
            // either side when drawing a standalone glyph.
            let width = pitch.checked_mul(Self::COLUMNS * 2 + 1)?;
            let full_height = rows.checked_mul(2 * Self::ROWS)?;
            if width.max(full_height) > ctx.input(|i| i.max_texture_side) || width > 4096 {
                return None;
            }
            let mut pixels = Vec::with_capacity(width * full_height);
            for face in [Face::Courier, Face::CourierBold] {
                let mut chars = (32u8..=126).chain(160..=255).map(char::from);
                for _ in 0..Self::ROWS {
                    let mut line = String::from(" ");
                    for _ in 0..Self::COLUMNS {
                        line.push(chars.next().unwrap_or(' '));
                        line.push(' ');
                    }
                    let strip = text::render(&line, face, height, [0; 3], [255; 3])?;
                    if strip.width != width || strip.height != rows {
                        return None;
                    }
                    for px in strip.rgba.chunks_exact(4) {
                        let gray = (u16::from(px[0]) + u16::from(px[1]) + u16::from(px[2]) + 1) / 3;
                        pixels.push(if px[3] == 0 {
                            Color32::TRANSPARENT
                        } else {
                            Color32::from_black_alpha(255 - gray as u8)
                        });
                    }
                }
            }
            let image = egui::ColorImage {
                size: [width, full_height],
                pixels,
            };
            let ink = Self {
                texture: ctx.load_texture("Hex text", image, egui::TextureOptions::NEAREST),
                pitch: pitch as f32,
                height: rows as f32,
            };
            ctx.data_mut(|d| d.insert_temp(id, ink.clone()));
            Some(ink)
        }
    }
    fn index(c: char) -> Option<usize> {
        match c as u32 {
            32..=126 => Some(c as usize - 32),
            160..=255 => Some(c as usize - 160 + 95),
            _ => None,
        }
    }
    fn paint(
        &self,
        p: &egui::Painter,
        at: egui::Pos2,
        align: Align2,
        value: &str,
        bold: bool,
    ) -> bool {
        if !value.chars().all(|c| Self::index(c).is_some()) {
            return false;
        }
        let scale = p.ctx().pixels_per_point();
        let size = vec2(self.pitch + 2., self.height);
        let width = self.pitch * value.chars().count() as f32;
        let origin = align.anchor_size(at * scale, vec2(width, self.height)).min;
        let mut at = pos2(origin.x.floor() - 1., origin.y.ceil());
        let v = if bold { 0.5 } else { 0. };
        let row_height = 0.5 / Self::ROWS as f32;
        let width_px = self.pitch * (Self::COLUMNS * 2 + 1) as f32;
        for i in value.chars().filter_map(Self::index) {
            let r = Rect::from_min_size(at / scale, size / scale);
            if i != 0 && r.intersects(p.clip_rect()) {
                let x = (self.pitch * ((i % Self::COLUMNS) * 2 + 1) as f32 - 1.) / width_px;
                let y = v + (i / Self::COLUMNS) as f32 * row_height;
                let uv = Rect::from_min_size(pos2(x, y), vec2(size.x / width_px, row_height));
                p.image(self.texture.id(), r, uv, Color32::WHITE);
            }
            at.x += self.pitch;
        }
        true
    }
}

#[derive(Default)]
struct HexViewport {
    // A descriptor is a bounded subdevice, not the parent file's byte map.
    descriptor: bool,
    first: u64,
    // An explicit jump preserves the sub-row start. A keyboard or
    // scrollbar movement subsequently moves by whole logical rows.
    phase: u64,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    header_popup: bool,
    dx: f32,
    metric: usize,
    mode: HexMode,
    columns: usize,
    encoding: HexEncoding,
    relative: Option<u64>,
}
impl HexViewport {
    fn navigate(&mut self, byte: u64, cols: usize) {
        let cols = cols.max(1) as u64;
        self.first = byte / cols;
        self.phase = byte % cols;
    }
    fn first_byte(&self, cols: usize) -> u64 {
        self.first
            .saturating_mul(cols as u64)
            .saturating_add(self.phase)
    }
}
#[derive(Clone)]
struct HexLayout {
    outer: Rect,
    header: Rect,
    data: Rect,
    map: Rect,
    vbar: Rect,
    hbar: Rect,
    cols: usize,
    rows: u64,
    label: f32,
    elem: f32,
    data_width: f32,
    symbol: f32,
    scroll_width: f32,
    row_h: f32,
    mode: HexMode,
    font: FontId,
}
impl HexLayout {
    fn new(ui: &Ui, panel: Rect, font: FontId, cols: usize, mode: HexMode) -> Self {
        let cols = cols.clamp(4, 64);
        let glyph = ui.fonts(|f| f.glyph_width(&font, '0')).round().max(6.);
        let row_h = ui.fonts(|f| f.row_height(&font)).ceil().max(16.);
        let elem = ((glyph + 2.) * mode.digits() as f32 + 3.).max(21.);
        let symbol = (glyph + 2.).max(9.);
        let label = (glyph * 11. + 3.).max(82.);
        let data_width = cols as f32 / mode.width() as f32 * elem + 20.;
        let total = label + data_width + cols as f32 * symbol + 20.;
        let outer = panel.shrink(1.);
        let map_right = outer.right() - 14.;
        let right = map_right - 20.;
        let scroll_width = (total - (right - outer.left())).max(0.);
        let h = if scroll_width > 0. { 14. } else { 0. };
        let bottom = outer.bottom() - h;
        let header = Rect::from_min_max(outer.min, pos2(right, outer.top() + 20.));
        let data = Rect::from_min_max(header.left_bottom(), pos2(right, bottom));
        let map = Rect::from_min_max(header.right_bottom(), pos2(map_right, bottom));
        let vbar = Rect::from_min_max(pos2(map_right, outer.top()), pos2(outer.right(), bottom));
        let hbar = Rect::from_min_max(data.left_bottom(), pos2(map_right, outer.bottom()));
        let rows = (data.height() / row_h).floor().max(1.) as u64;
        Self {
            outer,
            header,
            data,
            map,
            vbar,
            hbar,
            cols,
            rows,
            label,
            elem,
            data_width,
            symbol,
            scroll_width,
            row_h,
            mode,
            font,
        }
    }
    fn point(&self, pos: egui::Pos2, view: &HexViewport, base: u64, end: u64) -> (u64, u64) {
        let x = pos.x - self.data.left() + view.dx;
        let y = pos.y - self.data.top();
        let delta = (y / self.row_h).floor() as i64;
        let row = view.first.saturating_add_signed(delta);
        let (col, width) = if x < self.label {
            (0, self.mode.width().min(self.cols))
        } else if x >= self.label + self.data_width {
            (
                ((x - self.label - self.data_width - self.symbol - 3.) / self.symbol).max(0.)
                    as usize,
                1,
            )
        } else {
            let n = self.mode.width();
            (
                ((x - self.label - self.symbol - 3.) / self.elem).max(0.) as usize * n,
                n,
            )
        };
        let row = base
            .saturating_add(view.phase)
            .saturating_add(row.saturating_mul(self.cols as u64));
        let at = row
            .saturating_add(col.min(self.cols - 1) as u64)
            .min(end - 1);
        (at, at.saturating_add(width as u64 - 1).min(end - 1))
    }
    fn rows_range(&self, view: &HexViewport, base: u64, end: u64) -> std::ops::Range<u64> {
        let from = base.saturating_add(view.first_byte(self.cols)).min(end);
        from..from.saturating_add(self.rows * self.cols as u64).min(end)
    }
}
// Traditional always-visible scrollbar. The two arrow buttons step by one
// row/column and track clicks move a full page, including for sparse files.
fn hex_scrollbar(
    ui: &mut Ui,
    area: Rect,
    vertical: bool,
    value: u64,
    maximum: u64,
    page: u64,
) -> u64 {
    if !area.is_positive() {
        return value.min(maximum);
    }
    let start = if vertical { area.top() } else { area.left() };
    let length = if vertical {
        area.height()
    } else {
        area.width()
    };
    let unit = 14.0_f32.min(length / 3.);
    let movement = |p: egui::Pos2| if vertical { p.y } else { p.x };
    let segment = |at: f32, size: f32| {
        if vertical {
            Rect::from_min_size(pos2(area.left(), at), vec2(area.width(), size))
        } else {
            Rect::from_min_size(pos2(at, area.top()), vec2(size, area.height()))
        }
    };
    let p = ui.painter();
    // Fusion runs the gradient across the scrollbar's short axis. Draw
    // device-aligned strips instead of scaling a bitmap of the controls.
    let fill = |r: Rect, kind: Option<bool>| {
        let size = if vertical { r.width() } else { r.height() };
        let scale = p.ctx().pixels_per_point();
        let count = (size * scale).round().clamp(1., 256.) as u32;
        let mut mesh = egui::epaint::Mesh::default();
        for row in 0..count {
            let d = row as f32 / count as f32;
            let (origin, step) = if vertical {
                (vec2(d * size, 0.), vec2(size / count as f32, r.height()))
            } else {
                (vec2(0., d * size), vec2(r.width(), size / count as f32))
            };
            let gray = match kind {
                Some(hover) => {
                    if row == 0 {
                        196
                    } else if row == count - 1 {
                        244
                    } else {
                        (255. - 14. * d - if hover { 12. } else { 0. }).round() as u8
                    }
                }
                None => {
                    if row == 0 {
                        188
                    } else if row == 1 && vertical {
                        221
                    } else if row + 1 == count {
                        226
                    } else if row + 2 == count {
                        228
                    } else {
                        230
                    }
                }
            };
            mesh.add_colored_rect(
                Rect::from_min_size(r.min + origin, step),
                Color32::from_gray(gray),
            );
        }
        p.add(mesh);
    };
    fill(area, None);
    let track = (length - 2. * unit).max(0.);
    let thumb = (track * page as f32 / (maximum + page).max(1) as f32)
        .ceil()
        .max(27.)
        .min(track);
    let travel = track - thumb;
    let at =
        start + unit + (travel as f64 * value.min(maximum) as f64 / maximum.max(1) as f64) as f32;
    let handle = segment(at, thumb);
    let response = ui.interact(
        area,
        ui.id().with(("hex-scroll", vertical)),
        Sense::click_and_drag(),
    );
    let mut next = value.min(maximum);
    if maximum > 0
        && let Some(point) = response.interact_pointer_pos()
    {
        let pos = movement(point);
        if response.clicked() {
            next = if pos < start + unit {
                next.saturating_sub(1)
            } else if pos > start + length - unit {
                next.saturating_add(1)
            } else if pos < at {
                next.saturating_sub(page)
            } else if pos > at + thumb {
                next.saturating_add(page)
            } else {
                next
            };
        }
        let memory = response.id.with("origin");
        if response.drag_started() {
            let origin = ui
                .input(|i| i.pointer.press_origin())
                .map(movement)
                .unwrap_or(pos);
            ui.data_mut(|d| d.insert_temp(memory, (origin - at).clamp(0., thumb)));
        }
        if response.dragged() && travel > 0. {
            let grab = ui.data(|d| d.get_temp::<f32>(memory)).unwrap_or(thumb / 2.);
            next = (((pos - start - unit - grab) / travel).clamp(0., 1.) as f64 * maximum as f64)
                .round() as u64
        }
    }
    let edge = |at: f32| {
        p.rect_filled(segment(at, 1.), 0., Color32::from_gray(192));
    };
    for (a, dir) in [(start, -1.), (start + length - unit, 1.)] {
        let rect = segment(a, unit);
        fill(rect, Some(false));
        edge(if dir < 0. { a + unit - 1. } else { a });
        let c = rect.center();
        let pt = |a: f32, b: f32| {
            c + if vertical {
                vec2(a, b * dir)
            } else {
                vec2(b * dir, a)
            }
        };
        p.add(egui::Shape::convex_polygon(
            vec![pt(-4., -2.), pt(4., -2.), pt(0., 2.)],
            Color32::from_gray(if maximum > 0 { 92 } else { 174 }),
            Stroke::NONE,
        ));
    }
    if maximum > 0 {
        fill(handle, Some(response.hovered()));
        if at > start + unit {
            edge(at);
        }
        edge(at + thumb - 1.);
    }
    next.min(maximum)
}

// Equivalent to a translucent gray (alpha 50) over Qt's premultiplied pixmap.
const HEX_TINT: Color32 = Color32::from_rgba_premultiplied(31, 31, 31, 50);
#[derive(Clone, Copy, Default)]
struct HexBand {
    metrics: [f32; 4],
}
impl HexBand {
    fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::default();
        }
        let mut counts = [0usize; 256];
        for &b in bytes {
            counts[b as usize] += 1
        }
        let mut entropy = 0.;
        let mut sum = 0;
        let mut text = 0;
        for (i, &n) in counts.iter().enumerate() {
            if n > 0 {
                let p = n as f64 / bytes.len() as f64;
                entropy -= p * p.log2();
                sum += n * i;
                if matches!(i, 8 | 10 | 13 | 32..=126) {
                    text += n
                }
            }
        }
        let n = bytes.len() as f32;
        Self {
            metrics: [
                (entropy / 8.) as f32,
                sum as f32 / (255. * n),
                counts[0] as f32 / n,
                text as f32 / n,
            ],
        }
    }
}
#[derive(Clone)]
struct HexBands {
    stamp: model::Stamp,
    result: std::sync::Arc<std::sync::OnceLock<Result<Vec<HexBand>, String>>>,
}
impl HexBands {
    fn scan(path: &Path, stamp: model::Stamp) -> Result<Vec<HexBand>, String> {
        use std::io::{Seek, SeekFrom};
        let mut file = stamp.checked_file(path)?;
        let bands = stamp.len.min(256);
        let mut data = vec![0u8; 65536];
        let mut map = Vec::with_capacity(bands as usize);
        for i in 0..bands {
            let off = |j| stamp.len / bands * j + stamp.len % bands * j / bands;
            let at = off(i);
            let n = (off(i + 1) - at).min(65536) as usize;
            file.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
            file.read_exact(&mut data[..n]).map_err(|e| e.to_string())?;
            map.push(HexBand::from_bytes(&data[..n]));
        }
        if model::Stamp::from_path(path)? != stamp {
            return Err("The file changed during overview.".into());
        }
        Ok(map)
    }
    fn cached(ui: &Ui, report: &Report) -> Self {
        let id = egui::Id::new(("hex-overview", &report.path));
        if let Some(map) = ui.data(|d| d.get_temp::<Self>(id))
            && map.stamp == report.stamp
        {
            return map;
        }
        let stamp = report.stamp;
        let map = Self {
            stamp,
            result: Default::default(),
        };
        ui.data_mut(|d| d.insert_temp(id, map.clone()));
        let path = report.path.clone();
        let ctx = ui.ctx().clone();
        let vp = ctx.viewport_id();
        let result = map.result.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("hex-overview".into())
            .spawn(move || {
                let _ = result.set(Self::scan(&path, stamp));
                ctx.request_repaint_of(vp)
            })
        {
            let _ = map.result.set(Err(e.to_string()));
        }
        map
    }
}

impl HexTools {
    fn paint_map(
        &mut self,
        ui: &mut Ui,
        g: &HexLayout,
        report: &Report,
        base: u64,
        end: u64,
        max_row: u64,
    ) {
        // The entire short descriptor is visible. Drawing the parent-file
        // entropy bands here would both mislabel unrelated bytes and schedule
        // an unnecessary full-file overview read. Keep the viewport tint.
        let show_bands = !self.grid.descriptor || end - base > g.rows.saturating_mul(g.cols as u64);
        let r = g.map;
        let p = ui.painter_at(r.intersect(ui.clip_rect()));
        p.rect_filled(r, 0., Color32::WHITE);
        let rel = |at: u64| {
            r.top() + ((at - base) as f64 * r.height() as f64 / (end - base) as f64) as f32
        };
        let seen = g.rows_range(&self.grid, base, end);
        let indicator_h = (g.rows as f64 * g.cols as f64 * r.height() as f64 / (end - base) as f64)
            .floor() as f32;
        let indicator_h = indicator_h.max(2.).min(r.height());
        let top = rel(seen.start).floor().min(r.bottom() - indicator_h);

        if show_bands && let Some(Ok(bands)) = HexBands::cached(ui, report).result.get() {
            for (i, b) in bands.iter().enumerate() {
                let at = |j| {
                    report.stamp.len / bands.len() as u64 * j
                        + report.stamp.len % bands.len() as u64 * j / bands.len() as u64
                };
                let start = at(i as u64).max(base);
                let stop = at(i as u64 + 1).min(end);
                if stop <= start {
                    continue;
                }
                let value = b.metrics[self.grid.metric];
                if value <= 0. {
                    continue;
                }
                let width = (value * r.width()).floor().max(1.);
                let y = rel(start).floor();
                let height = (rel(stop).floor() - y).max(1.);
                let f = 1. + 2. * value;
                p.rect_filled(
                    Rect::from_min_size(pos2(r.left(), y), vec2(width, height)),
                    0.,
                    Color32::from_rgb(0, (120. / f) as u8, (215. / f) as u8),
                );
            }
        }
        // The visible range tints both the bar and the unfilled portion.
        p.rect_filled(
            Rect::from_min_size(pos2(r.left(), top), vec2(r.width(), indicator_h)),
            0.,
            HEX_TINT,
        );
        let response = ui.interact(r, ui.id().with("hex-map"), Sense::click_and_drag());
        if (response.clicked() || response.dragged())
            && let Some(p) = response.interact_pointer_pos()
        {
            self.grid.first = (((p.y - r.top()) / r.height()).clamp(0., 1.) as f64
                * ((end - base).div_ceil(g.cols as u64)) as f64)
                as u64;
            self.grid.first = self.grid.first.min(max_row);
        }
        response.context_menu(|ui| self.map_choices(ui));
    }
    fn map_choices(&mut self, ui: &mut Ui) {
        // Width must not inherit the 20-point overview column.
        ui.set_width(124.);
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        for (i, name) in ["Entropy", "Byte density", "Zeros", "Text"]
            .iter()
            .enumerate()
        {
            if ui
                .selectable_value(&mut self.grid.metric, i, *name)
                .clicked()
            {
                ui.memory_mut(|m| m.close_popup());
                ui.close_menu()
            }
        }
    }
    fn grid_headers(&mut self, ui: &mut Ui, g: &HexLayout) {
        let start = g.header.left() - self.grid.dx;
        let element = start + g.label;
        let symbols = element + g.data_width;
        let title = if self.grid.relative.is_some() {
            ""
        } else if self.address {
            "Address"
        } else {
            "Offset"
        };
        let p = ui.painter_at(g.header.intersect(ui.clip_rect()));
        for (i, (x, w, name)) in [
            (start, g.label, title),
            (element, g.data_width, ""),
            (
                symbols,
                g.symbol * g.cols as f32 + 20.,
                self.grid.encoding.name(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let rect = Rect::from_min_size(pos2(x, g.header.top()), vec2(w, g.header.height()));
            widgets::fusion_frame(&p, rect, true, false, false);
            widgets::text(
                &p,
                rect.left_center() + vec2(4., 0.),
                Align2::LEFT_CENTER,
                name,
                g.font.clone(),
                widgets::TEXT,
                Color32::from_gray(245),
            );
            let hit = rect.intersect(g.header);
            if !hit.is_positive() {
                continue;
            }
            let b = ui.interact(hit, ui.id().with(("hex-column", i)), Sense::click());
            egui::popup_below_widget(
                ui,
                ui.id().with(("hex-column-popup", i)),
                &b,
                egui::PopupCloseBehavior::CloseOnClickOutside,
                |ui| match i {
                    0 => {
                        ui.menu_button("Base", |ui| {
                            for (v, t) in [(true, "10"), (false, "16")] {
                                if ui.selectable_value(&mut self.decimal, v, t).clicked() {
                                    ui.memory_mut(|m| m.close_popup())
                                }
                            }
                        });
                        ui.menu_button("Location", |ui| {
                            for (v, t) in [(true, "Address"), (false, "Offset")] {
                                if ui.selectable_value(&mut self.address, v, t).clicked() {
                                    self.grid.relative = None;
                                    ui.memory_mut(|m| m.close_popup())
                                }
                            }
                        });
                    }
                    1 => {
                        ui.menu_button("Mode", |ui| {
                            for mode in HexMode::ALL {
                                if ui
                                    .selectable_value(&mut self.grid.mode, mode, mode.name())
                                    .clicked()
                                {
                                    ui.memory_mut(|m| m.close_popup())
                                }
                            }
                        });
                        ui.menu_button("Width", |ui| {
                            for width in [8, 16, 24, 32, 48, 64] {
                                if ui
                                    .selectable_label(g.cols == width, width.to_string())
                                    .clicked()
                                {
                                    self.grid.navigate(self.grid.first_byte(g.cols), width);
                                    self.grid.columns = width;
                                    ui.memory_mut(|m| m.close_popup())
                                }
                            }
                        });
                    }
                    _ => {
                        ui.set_width(142.);
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        for encoding in HexEncoding::ALL {
                            if ui
                                .selectable_value(
                                    &mut self.grid.encoding,
                                    encoding,
                                    encoding.name(),
                                )
                                .clicked()
                            {
                                ui.memory_mut(|m| m.close_popup())
                            }
                        }
                    }
                },
            );
            if b.clicked() || b.secondary_clicked() {
                ui.memory_mut(|m| m.toggle_popup(ui.id().with(("hex-column-popup", i))))
            }
        }
        for j in (0..g.cols).step_by(g.mode.width()) {
            let x = element + 9. + (j / g.mode.width()) as f32 * g.elem + g.elem / 2.;
            let text = if self.decimal {
                format!("{j:02}")
            } else {
                format!("{j:02x}")
            };
            widgets::text(
                &p,
                pos2(x + 1., g.header.center().y),
                Align2::CENTER_CENTER,
                &text,
                g.font.clone(),
                widgets::TEXT,
                Color32::from_gray(245),
            );
        }
        let map = Rect::from_min_size(g.header.right_top(), vec2(g.map.width(), g.header.height()));
        let response = ui.interact(map, ui.id().with("hex-map-header"), Sense::click());
        widgets::fusion_frame(
            ui.painter(),
            map,
            true,
            response.hovered(),
            response.is_pointer_button_down_on(),
        );
        let popup = response.id.with("metrics");
        if response.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup))
        }
        egui::popup_below_widget(
            ui,
            popup,
            &response,
            egui::PopupCloseBehavior::CloseOnClickOutside,
            |ui| self.map_choices(ui),
        );
    }
    fn grid_surface(
        &mut self,
        ui: &mut Ui,
        report: &Report,
        page: &HexPage,
        g: &HexLayout,
        span: std::ops::Range<u64>,
        seek: Option<u64>,
    ) -> (egui::Response, Option<u64>) {
        let (base, end) = (span.start, span.end);
        let cols = g.cols as u64;
        self.grid.phase = self.grid.phase.min(cols - 1).min(end - base - 1);
        if let Some(at) = seek
            && !g.rows_range(&self.grid, base, end).contains(&at)
        {
            self.grid.navigate(at.clamp(base, end - 1) - base, g.cols);
        }
        let max_row = (end - base - self.grid.phase)
            .div_ceil(cols)
            .saturating_sub(1);
        self.grid.first = self.grid.first.min(max_row);
        if ui.rect_contains_pointer(g.outer)
            && ui.is_enabled()
            && !ui.memory(|m| m.any_popup_open())
        {
            let delta = ui.input(|i| i.raw_scroll_delta);
            if delta.y.abs() >= 0.1 {
                self.grid.first = self
                    .grid
                    .first
                    .saturating_add_signed((-delta.y / g.row_h).round() as i64)
                    .min(max_row)
            }
            if delta.x.abs() >= 0.1 {
                self.grid.dx = (self.grid.dx - delta.x).clamp(0., g.scroll_width)
            }
        }
        ui.painter().rect(
            g.outer.expand(1.),
            0.,
            Color32::WHITE,
            Stroke::new(1_f32, widgets::EDGE),
            egui::StrokeKind::Inside,
        );
        self.grid.first = hex_scrollbar(ui, g.vbar, true, self.grid.first, max_row, 10);
        self.grid.dx = hex_scrollbar(
            ui,
            g.hbar,
            false,
            self.grid.dx as u64,
            g.scroll_width.ceil() as u64,
            g.hbar.width() as u64,
        ) as f32;
        if g.hbar.height() > 0. {
            let corner = Rect::from_min_max(g.vbar.left_bottom(), g.outer.right_bottom());
            ui.painter().rect_filled(corner, 0., widgets::WINDOW);
            ui.painter().rect_filled(
                Rect::from_min_size(corner.min, vec2(corner.width(), 1.)),
                0.,
                Color32::from_gray(192),
            );
            ui.painter().rect_filled(
                Rect::from_min_size(corner.min, vec2(1., corner.height())),
                0.,
                Color32::from_gray(192),
            );
        }
        self.paint_map(ui, g, report, base, end, max_row);
        self.grid_headers(ui, g);
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        {
            self.grid.header_popup = ui.memory(|m| m.any_popup_open());
        }
        let r = ui.interact(g.data, ui.id().with("hex-cells"), Sense::click_and_drag());
        let mut double = None;
        if let Some(p) = r.interact_pointer_pos()
            && (r.clicked() || r.dragged() || r.drag_started() || r.secondary_clicked())
        {
            let (at, last) = g.point(p, &self.grid, base, end);
            if r.double_clicked() && p.x < g.data.left() - self.grid.dx + g.label {
                self.grid.relative = Some(at)
            } else if r.double_clicked() {
                double = Some(at)
            }
            if !r.secondary_clicked() || !(self.range().0..=self.range().1).contains(&at) {
                if !ui.input(|i| i.modifiers.shift)
                    && (r.clicked() || r.drag_started() || r.secondary_clicked())
                {
                    let origin = ui.input(|i| i.pointer.press_origin()).unwrap_or(p);
                    self.anchor = g.point(origin, &self.grid, base, end).0;
                }
                self.caret = if at < self.anchor { at } else { last };
                if r.dragged() && (p.y < g.data.top() || p.y >= g.data.bottom()) {
                    let n = if p.y < g.data.top() { -1 } else { 1 };
                    self.grid.first = self.grid.first.saturating_add_signed(n).min(max_row);
                    ui.ctx().request_repaint()
                }
            }
        }
        let range = g.rows_range(&self.grid, base, end);
        self.request(ui.ctx(), report, page, range.start, range.end);
        let p = ui.painter_at(g.data.intersect(ui.clip_rect()));
        let start = g.data.left() - self.grid.dx;
        let x = start + g.label + 9.;
        let symbols = start + g.label + g.data_width + 10.;
        let (lo, hi) = self.range();
        let ink = HexInk::get(ui.ctx(), &g.font);
        for (row, off) in (range.start..range.end).step_by(g.cols).enumerate() {
            let y = g.data.top() + g.row_h * (row as f32 + 0.5);
            let n = (end - off).min(cols) as usize;
            let number = if let Some(origin) = self.grid.relative {
                let delta = origin.abs_diff(off);
                let sign = if off < origin { "-" } else { "+" };
                if delta == 0 {
                    "$ ==>".to_owned()
                } else if self.decimal {
                    format!("${sign}{delta}")
                } else {
                    format!("${sign}{delta:x}")
                }
            } else {
                self.offset(
                    if self.address && !self.flat {
                        hex_address(report, off).unwrap_or(off)
                    } else {
                        off
                    },
                    self.grid_colons,
                )
            };
            let at = pos2(start + 10., y);
            if !ink
                .as_ref()
                .is_some_and(|ink| ink.paint(&p, at, Align2::LEFT_CENTER, &number, false))
            {
                widgets::text(
                    &p,
                    at,
                    Align2::LEFT_CENTER,
                    &number,
                    g.font.clone(),
                    widgets::TEXT,
                    Color32::WHITE,
                );
            }
            let Some(chunk) = hex_row_bytes(page, self.buffer.as_ref(), off, n) else {
                continue;
            };
            for (j, data) in chunk.chunks(g.mode.width()).enumerate() {
                let center = x + (j as f32 + 0.5) * g.elem;
                let label = g.mode.render(data);
                let caption = pos2(
                    center
                        + if j + 1 == g.cols / g.mode.width() {
                            0.
                        } else {
                            1.
                        },
                    y,
                );
                if ink.as_ref().is_some_and(|ink| {
                    ink.paint(&p, caption, Align2::CENTER_CENTER, &label, data[0] != 0)
                }) {
                    continue;
                }
                if g.mode.width() == 1 {
                    widgets::text(
                        &p,
                        pos2(center + 1., y),
                        Align2::CENTER_CENTER,
                        &label,
                        g.font.clone(),
                        widgets::TEXT,
                        Color32::WHITE,
                    );
                } else {
                    p.text(
                        pos2(center, y),
                        Align2::CENTER_CENTER,
                        label,
                        g.font.clone(),
                        widgets::TEXT,
                    );
                }
            }
            for j in 0..chunk.len() {
                let center = symbols + (j as f32 + 0.5) * g.symbol;
                if center > g.data.right() + g.symbol {
                    break;
                }
                let sym = self.grid.encoding.symbol(chunk, j);
                let mut buf = [0u8; 4];
                let text = sym.encode_utf8(&mut buf);
                let at = pos2(center - g.symbol / 2., y);
                if !ink
                    .as_ref()
                    .is_some_and(|ink| ink.paint(&p, at, Align2::LEFT_CENTER, text, chunk[j] != 0))
                {
                    p.text(
                        pos2(center, y),
                        Align2::CENTER_CENTER,
                        text,
                        g.font.clone(),
                        widgets::TEXT,
                    );
                }
            }
            // Paint a contiguous, pixel-aligned selection over the rendered
            // glyphs (including all selected rows), not a border per byte.
            if lo < off + n as u64 && hi >= off {
                let left = lo.saturating_sub(off) as usize;
                let right = (hi - off).min(n as u64 - 1) as usize;
                let top = y - g.row_h / 2.;
                let first = lo >= off;
                let last = hi < off + n as u64;
                let bottom = top + g.row_h;
                let outline = |a: f32, b: f32| {
                    let line = |x: f32, y: f32, w: f32, h: f32| {
                        p.rect_filled(
                            Rect::from_min_size(pos2(x, y), vec2(w, h)),
                            0.,
                            Color32::BLACK,
                        );
                    };
                    p.rect_filled(
                        Rect::from_min_max(pos2(a, top), pos2(b, bottom)),
                        0.,
                        HEX_TINT,
                    );
                    let edge_bottom = if !last && off + n as u64 == range.end {
                        g.data.bottom()
                    } else {
                        bottom
                    };
                    for x in [a, b - 1.] {
                        line(x, top, 1., edge_bottom - top)
                    }
                    if first {
                        line(a, top, b - a, 1.)
                    }
                    if last {
                        line(a, bottom, b - a, 1.)
                    }
                };
                let k = g.mode.width();
                outline(
                    x + 1. + (left / k) as f32 * g.elem,
                    x - 1. + (right / k + 1) as f32 * g.elem,
                );
                outline(
                    symbols + left as f32 * g.symbol,
                    symbols + (right + 1) as f32 * g.symbol + 1.,
                );
            }
        }
        (r, double)
    }
}

/// Embedded read-only selection. A parent should pass a selection only on
/// explicit navigation; the live selected offset and length are returned.
pub(super) fn binary_hex_control(
    ui: &mut Ui,
    report: &Report,
    offset: u64,
    size: u64,
    select: Option<(u64, u64)>,
) -> (Option<u64>, (u64, u64)) {
    binary_hex_embed(ui, report, offset, size, select, false)
}

/// The import descriptor is a bounded subdevice. Qt labels the first column
/// Address while displaying the flat file location, not the PE virtual address.
pub(super) fn binary_hex_descriptor(
    ui: &mut Ui,
    report: &Report,
    offset: u64,
    size: u64,
    select: Option<(u64, u64)>,
) -> (Option<u64>, (u64, u64)) {
    binary_hex_embed(ui, report, offset, size, select, true)
}

fn binary_hex_embed(
    ui: &mut Ui,
    report: &Report,
    offset: u64,
    size: u64,
    select: Option<(u64, u64)>,
    descriptor: bool,
) -> (Option<u64>, (u64, u64)) {
    type Preview = std::sync::Arc<std::sync::Mutex<(model::Stamp, PathBuf, u64, u64, HexTools)>>;
    let rect = ui.available_rect_before_wrap();
    let end = offset.saturating_add(size).min(report.stamp.len);
    if end <= offset || rect.width() < 100. || rect.height() < 60. {
        ui.painter().rect_filled(rect, 0., Color32::WHITE);
        return (None, (offset, 0));
    }
    let id = ui.id().with(("embedded-hex", descriptor));
    let new_state = || {
        (
            report.stamp,
            report.path.clone(),
            offset,
            end,
            HexTools {
                anchor: offset,
                caret: offset,
                address: descriptor,
                flat: descriptor,
                grid: HexViewport {
                    descriptor,
                    ..Default::default()
                },
                grid_colons: true,
                ..Default::default()
            },
        )
    };
    let cache = ui.data_mut(|d| {
        d.get_temp_mut_or_insert_with::<Preview>(id, || {
            std::sync::Arc::new(std::sync::Mutex::new(new_state()))
        })
        .clone()
    });
    let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
    if slot.0 != report.stamp || slot.1 != report.path || slot.2 != offset || slot.3 != end {
        *slot = new_state()
    }
    let state = &mut slot.4;
    state.poll(ui.ctx());
    let page = HexPage {
        start: 0,
        selected: offset,
        bytes: Vec::new(),
    };
    let g = HexLayout::new(
        ui,
        rect,
        FontId::monospace(13.),
        if state.grid.columns == 0 {
            16
        } else {
            state.grid.columns
        },
        state.grid.mode,
    );
    let seek = select.map(|(at, len)| {
        let at = at.clamp(offset, end - 1);
        state.set(at, len, end);
        if !descriptor {
            state.grid.navigate(at - offset, g.cols);
        }
        at
    });
    let (_, double) = state.grid_surface(ui, report, &page, &g, offset..end, seek);
    if let Some(e) = &state.error {
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            e,
            FontId::proportional(12.),
            Color32::DARK_RED,
        );
    }
    let (lo, hi) = state.range();
    (double, (lo, hi - lo + 1))
}
