// XPlotWidget 7487d25: automatic 1/2/5 scales, five minor ticks per
// interval, grouped locale labels and a fixed 0..8 entropy range.
struct Plot<'a> {
    points: &'a [(usize, f64)],
    x_max: f64,
    y_max: f64,
    x_step: f64,
    y_step: f64,
    histogram: bool,
    grid: bool,
}

fn region_axis(range: f64, intervals: usize) -> (f64, f64) {
    let v = range.max(1.);
    let raw = v / (intervals.max(1) as f64);
    let scale = 10f64.powf(raw.log10().floor());
    let norm = raw / scale;
    let step = scale
        * if norm <= 1. {
            1.
        } else if norm <= 2. {
            2.
        } else if norm <= 5. {
            5.
        } else {
            10.
        };
    ((v / step).ceil() * step, step)
}
fn region_number(value: f64) -> String {
    if value.abs() < 1e-12 {
        return "0".into();
    }
    let exp = value.abs().log10().floor() as i32;
    if !(-4..6).contains(&exp) {
        let s = format!("{value:.5e}");
        let (mantissa, exponent) = s.split_once('e').unwrap_or((&s, "0"));
        let num = mantissa.trim_end_matches('0').trim_end_matches('.');
        return format!("{num}e{:+03}", exponent.parse::<i32>().unwrap_or_default());
    }
    let digits = (5 - exp).max(0) as usize;
    let n = format!("{value:.digits$}");
    let (a, b) = n.split_once('.').unwrap_or((&n, ""));
    let mut out = String::new();
    for (i, c) in a.chars().enumerate() {
        if i != 0 && (a.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    let dec = b.trim_end_matches('0');
    if !dec.is_empty() {
        out.push('.');
        out.push_str(dec);
    }
    out
}
impl Plot<'_> {
    fn ticks(&self) -> (usize, usize) {
        (
            (self.x_max / self.x_step).round().clamp(1., 16.) as usize,
            (self.y_max / self.y_step).round().clamp(1., 16.) as usize,
        )
    }
    fn point(&self, r: Rect, offset: usize, value: f64) -> egui::Pos2 {
        pos2(
            r.left() + r.width() * (offset as f64 / self.x_max).clamp(0., 1.) as f32,
            r.bottom() - r.height() * (value / self.y_max).clamp(0., 1.) as f32,
        )
    }
    fn draw(&self, ui: &mut Ui, r: Rect, zone: Option<&TableRow>, len: usize) -> Option<Action> {
        if r.width() < 70. || r.height() < 42. {
            return None;
        }
        let font = widgets::controls(ui);
        let (nx, ny) = self.ticks();
        let x_label = |i: usize| region_number(self.x_step * i as f64);
        let y_label = |i: usize| region_number(self.y_step * i as f64);
        let left = (0..=ny)
            .map(|i| widgets::text_width(ui, &y_label(i), &font))
            .fold(1., f32::max)
            + 10.;
        let right = widgets::text_width(ui, &x_label(nx), &font) * 0.5 + 4.;
        let chart = Rect::from_min_max(r.min + vec2(left, 10.), r.max - vec2(right, 25.));
        if chart.width() < 15. || chart.height() < 4. {
            return None;
        }
        let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
        let bg = Color32::from_gray(if self.histogram { 252 } else { 249 });
        let gray = Color32::from_gray(160);
        let black = Color32::BLACK;
        let x_at = |i: usize| chart.left() + chart.width() * i as f32 / (nx * 5) as f32;
        let y_at = |i: usize| chart.bottom() - chart.height() * i as f32 / (ny * 5) as f32;
        let mut mesh = egui::epaint::Mesh::default();
        mesh.add_colored_rect(chart, Color32::WHITE);
        if self.grid {
            let mut dot = |x: f32, y: f32, color: Color32| {
                mesh.add_colored_rect(widgets::rect(x.floor(), y.floor(), 1., 1.), color);
            };
            for i in 1..nx * 5 {
                let c = if i % 5 == 0 {
                    gray
                } else {
                    Color32::from_gray(218)
                };
                for y in (0..chart.height() as usize).step_by(3) {
                    dot(x_at(i), chart.top() + y as f32, c);
                }
            }
            for i in 1..ny {
                for x in (0..chart.width() as usize).step_by(3) {
                    dot(chart.left() + x as f32, y_at(i * 5), gray);
                }
            }
        }
        if self.histogram {
            let w = (chart.width() / self.x_max as f32 - 1.).max(1.);
            for &(n, v) in self.points {
                let point = self.point(chart, n, v);
                let bar = Rect::from_min_max(
                    pos2(point.x.round(), point.y.round()),
                    pos2((point.x + w).round(), chart.bottom()),
                );
                if bar.is_positive() {
                    mesh.add_colored_rect(bar, Color32::BLUE);
                }
            }
        }
        p.add(egui::Shape::mesh(mesh));
        let inside = p.with_clip_rect(chart.intersect(p.clip_rect()));
        if !self.histogram {
            if self.points.len() > 1 {
                let points = self
                    .points
                    .iter()
                    .map(|&(n, v)| self.point(chart, n, v))
                    .collect();
                inside.add(egui::Shape::line(
                    points,
                    Stroke::new(1.0_f32, Color32::RED),
                ));
            }
            if let Some(z) = zone
                && let Some(off) = z.offset
            {
                let start = self.point(chart, off, self.y_max);
                let end = self.point(chart, off.saturating_add(z.size), 0.);
                inside.rect_filled(
                    Rect::from_min_max(start, end),
                    0,
                    Color32::from_rgba_premultiplied(0, 0, 10, 20),
                );
                for x in [start.x, end.x] {
                    inside.vline(
                        x,
                        chart.y_range(),
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 0, 255, 100)),
                    );
                }
            }
        }
        let line = Stroke::new(1.0_f32, gray);
        for x in [chart.left(), chart.right()] {
            p.vline(x.floor() + 0.5, chart.y_range(), line);
        }
        for y in [chart.top(), chart.bottom()] {
            p.hline(chart.x_range(), y.floor() + 0.5, line);
        }
        let ink = Stroke::new(1.0_f32, black);
        for i in 0..=nx * 5 {
            let x = x_at(i);
            let major = i % 5 == 0;
            let tick = if major { 5. } else { 2.5 };
            p.vline(x.floor() + 0.5, chart.bottom()..=chart.bottom() + tick, ink);
            if major {
                widgets::text(
                    &p,
                    pos2(x, chart.bottom() + 15.),
                    Align2::CENTER_CENTER,
                    &x_label(i / 5),
                    font.clone(),
                    black,
                    bg,
                );
            }
        }
        for i in 0..=ny * 5 {
            let y = y_at(i);
            let major = i % 5 == 0;
            let tick = if major { 5. } else { 2.5 };
            p.hline(chart.left() - tick..=chart.left(), y.floor() + 0.5, ink);
            if major {
                widgets::text(
                    &p,
                    pos2(chart.left() - 8., y + 1.),
                    Align2::RIGHT_CENTER,
                    &y_label(i / 5),
                    font.clone(),
                    black,
                    bg,
                );
            }
        }
        let resp = ui.interact(chart, ui.id().with("curve"), Sense::click());
        if let Some(pt) = resp.hover_pos()
            && !self.histogram
        {
            let x = f64::from((pt.x - chart.left()) / chart.width()) * self.x_max;
            let y = f64::from((chart.bottom() - pt.y) / chart.height()) * self.y_max;
            let label = format!("{}, {}", region_number(x), region_number(y));
            let w = widgets::text_width(ui, &label, &font);
            inside.vline(pt.x, chart.y_range(), Stroke::new(1.0_f32, Color32::GREEN));
            inside.hline(chart.x_range(), pt.y, Stroke::new(1.0_f32, Color32::GREEN));
            let x_pos = if pt.x + 6. + w > chart.right() {
                pt.x - 6. - w
            } else {
                pt.x + 6.
            };
            let y_pos = if pt.y - 21. < chart.top() {
                pt.y + 13.
            } else {
                pt.y - 11.
            };
            widgets::text(
                &inside,
                pos2(x_pos, y_pos),
                Align2::LEFT_CENTER,
                &label,
                font,
                Color32::RED,
                Color32::WHITE,
            );
            if resp.double_clicked() && x >= 0. && x < (len as f64) {
                return Some(Action::OpenHex(x as u64));
            }
        }
        None
    }
    #[cfg(test)]
    fn png(&self) -> Result<Vec<u8>, String> {
        self.export_png(None)
    }
    /// Draw onto a light document at the pinned XPlotWidget export size.
    /// No desktop capture, and no dependence on the current viewport size.
    fn export_png(&self, zone: Option<&TableRow>) -> Result<Vec<u8>, String> {
        use eframe::icon_data::IconDataExt;
        const W: usize = 1004;
        const H: usize = 669;
        let mut pixels = vec![255u8; W * H * 4];
        let (nx, ny) = self.ticks();
        let xtick = |i: usize| region_number(self.x_step * i as f64);
        let ytick = |i: usize| region_number(self.y_step * i as f64);
        let measure = |s: &str| -> usize {
            #[cfg(windows)]
            if let Some([w, _]) =
                strata_winui::text::measure(s, strata_winui::text::Face::Segoe, 12)
            {
                return w;
            }
            s.len() * 7
        };
        let left = (0..=ny).map(|i| measure(&ytick(i))).max().unwrap_or(8) + 10;
        let right = W - 4 - measure(&xtick(nx)) / 2;
        let (top, bottom) = (10, H - 25);
        let chart = Rect::from_min_max(
            pos2(left as f32, top as f32),
            pos2(right as f32, bottom as f32),
        );
        let x_at = |i: usize| left + (right - left) * i / (nx * 5);
        let y_at = |i: usize| bottom - (bottom - top) * i / (ny * 5);
        let mut pixel = |x: usize, y: usize, color: Color32| {
            if x < W && y < H {
                let idx = (y * W + x) * 4;
                pixels[idx..idx + 4].copy_from_slice(&color.to_array());
            }
        };
        let gray = Color32::from_gray(160);
        if self.grid {
            for i in 1..nx * 5 {
                let color = if i % 5 == 0 {
                    gray
                } else {
                    Color32::from_gray(218)
                };
                for y in (top..bottom).step_by(3) {
                    pixel(x_at(i), y, color);
                }
            }
            for i in 1..ny {
                for x in (left..right).step_by(3) {
                    pixel(x, y_at(i * 5), gray);
                }
            }
        }
        let mut previous: Option<egui::Pos2> = None;
        for &(off, value) in self.points {
            let at = self.point(chart, off, value);
            if self.histogram {
                let x2 = at.x + (chart.width() / self.x_max as f32 - 1.).max(1.);
                for x in at.x.round() as usize..x2.round() as usize {
                    for y in at.y.round() as usize..bottom {
                        pixel(x, y, Color32::BLUE);
                    }
                }
            } else if let Some(start) = previous {
                let delta = at - start;
                let n = delta.x.abs().max(delta.y.abs()).ceil().max(1.) as usize;
                for k in 0..=n {
                    let p = start + delta * (k as f32 / n as f32);
                    pixel(p.x.round() as usize, p.y.round() as usize, Color32::RED);
                }
            }
            previous = Some(at);
        }
        for y in top..=bottom {
            pixel(left, y, gray);
            pixel(right, y, gray);
        }
        for x in left..=right {
            pixel(x, top, gray);
            pixel(x, bottom, gray);
        }
        for i in 0..=nx * 5 {
            let l = if i % 5 == 0 { 5 } else { 2 };
            for d in 0..=l {
                pixel(x_at(i), bottom + d, Color32::BLACK);
            }
        }
        for i in 0..=ny * 5 {
            let l = if i % 5 == 0 { 5 } else { 2 };
            for d in 0..=l {
                pixel(left - d, y_at(i), Color32::BLACK);
            }
        }
        if !self.histogram
            && let Some(row) = zone
            && let Some(start) = row.offset
        {
            let x1 = self.point(chart, start, 0.).x.round() as usize;
            let x2 = self
                .point(chart, start.saturating_add(row.size), 0.)
                .x
                .round() as usize;
            for y in top + 1..bottom {
                for x in x1.max(left + 1)..=x2.min(right - 1) {
                    let idx = (y * W + x) * 4;
                    let a = if x == x1 || x == x2 { 100u16 } else { 20 };
                    for (ch, ink) in pixels[idx..idx + 3].iter_mut().zip([0u16, 0, 128]) {
                        *ch = ((u16::from(*ch) * (255 - a) + ink * a) / 255) as u8;
                    }
                }
            }
        }
        // Use the same Segoe face as the live widget; the bitmap is
        // generated from these axis labels only, not from a screen.
        #[cfg(windows)]
        {
            let mut label = |s: &str, x: usize, y: usize, center: bool| {
                if let Some(g) = strata_winui::text::render(
                    s,
                    strata_winui::text::Face::Segoe,
                    12,
                    [0; 3],
                    [255; 3],
                ) {
                    let x = x.saturating_sub(if center { g.width / 2 } else { g.width });
                    let y = y.saturating_sub(g.height / 2);
                    if g.width <= W.saturating_sub(x) && g.height <= H.saturating_sub(y) {
                        for dy in 0..g.height {
                            let i = ((dy + y) * W + x) * 4;
                            pixels[i..i + g.width * 4]
                                .copy_from_slice(&g.rgba[dy * g.width * 4..(dy + 1) * g.width * 4]);
                        }
                    }
                }
            };
            for i in 0..=nx {
                label(&xtick(i), x_at(i * 5), bottom + 15, true);
            }
            for i in 0..=ny {
                label(&ytick(i), left - 8, y_at(i * 5) + 1, false);
            }
        }
        egui::IconData {
            width: W as u32,
            height: H as u32,
            rgba: pixels,
        }
        .to_png_bytes()
        .map_err(|e| e.to_string())
    }
}
