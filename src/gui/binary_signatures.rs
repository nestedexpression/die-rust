// Read-only Binary byte-signature search. The database is data, never JS.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ByteDb {
    #[default]
    Crypto,
    Junks,
}
impl ByteDb {
    fn source(self) -> &'static str {
        match self {
            Self::Crypto => include_str!("../../resources/signatures/crypto.db"),
            Self::Junks => include_str!("../../resources/signatures/junks.db"),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Crypto => "crypto",
            Self::Junks => "junks",
        }
    }
}
struct ByteRule {
    name: &'static str,
    order: &'static str,
    bytes: Vec<(u8, bool)>,
    anchor: Vec<u8>,
    at: usize,
}
struct ByteRules {
    rules: Vec<ByteRule>,
    scanner: aho_corasick::AhoCorasick,
}
impl ByteRules {
    fn new(db: ByteDb) -> Result<Self, String> {
        let mut rules = Vec::new();
        for line in db.source().lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut fields = line.splitn(3, ';');
            let name = fields.next().ok_or("Missing name")?;
            let order = fields
                .next()
                .and_then(|s| s.split_ascii_whitespace().next())
                .ok_or("Missing byte order")?;
            let source = fields.next().ok_or("Missing pattern")?.as_bytes();
            let (mut bytes, mut pos, mut run, mut best) =
                (Vec::new(), 0usize, 0usize, (0usize, 0usize));
            while pos < source.len() {
                let threshold = source[pos] == b'+';
                pos += usize::from(threshold);
                let text = source
                    .get(pos..pos + 2)
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .ok_or("Bad byte pattern")?;
                let value = u8::from_str_radix(text, 16).map_err(|_| "Bad byte pattern")?;
                bytes.push((value, threshold));
                pos += 2;
                if threshold {
                    run = 0
                } else {
                    run += 1;
                    if run > best.1 {
                        best = (bytes.len() - run, run)
                    }
                }
            }
            if best.1 == 0 {
                return Err("A signature must have a fixed anchor.".into());
            }
            let anchor = bytes[best.0..best.0 + best.1.min(32)]
                .iter()
                .map(|b| b.0)
                .collect();
            rules.push(ByteRule {
                name,
                order,
                bytes,
                anchor,
                at: best.0,
            });
        }
        let scanner = aho_corasick::AhoCorasick::new(rules.iter().map(|r| &r.anchor))
            .map_err(|e| e.to_string())?;
        Ok(Self { rules, scanner })
    }
}
#[derive(Clone)]
struct ByteHit {
    offset: usize,
    len: usize,
    name: &'static str,
    idx: usize,
}

fn byte_signature_scan(data: &[u8], db: ByteDb, big: bool) -> Result<Vec<ByteHit>, String> {
    use std::sync::OnceLock;
    static COMMON: OnceLock<Result<ByteRules, String>> = OnceLock::new();
    static X86: OnceLock<Result<ByteRules, String>> = OnceLock::new();
    let rules = match db {
        ByteDb::Crypto => &COMMON,
        ByteDb::Junks => &X86,
    }
    .get_or_init(|| ByteRules::new(db))
    .as_ref()
    .map_err(Clone::clone)?;
    let wanted = if big { "BE" } else { "LE" };
    let mut hits = Vec::new();
    for (checks, found) in rules.scanner.find_overlapping_iter(data).enumerate() {
        if checks >= 2_000_000 {
            return Err("Search stopped at the candidate safety limit.".into());
        }
        let idx = found.pattern().as_usize();
        let r = &rules.rules[idx];
        if r.order != "0" && r.order != wanted {
            continue;
        }
        let Some(offset) = found.start().checked_sub(r.at) else {
            continue;
        };
        let Some(bytes) = data.get(offset..offset.saturating_add(r.bytes.len())) else {
            continue;
        };
        if bytes
            .iter()
            .zip(&r.bytes)
            .all(|(&b, &(v, t))| if t { b >= v } else { b == v })
        {
            hits.push(ByteHit {
                offset,
                len: bytes.len(),
                name: r.name,
                idx,
            });
            if hits.len() >= 16_384 {
                break;
            }
        }
    }
    hits.sort_by_key(|r| (r.offset, r.idx));
    Ok(hits)
}
#[derive(Default)]
struct BinarySignatures {
    source: Option<(PathBuf, model::Stamp)>,
    mode: usize,
    big: bool,
    db: ByteDb,
    pending: Option<Pending<Vec<ByteHit>>>,
    searched: bool,
    hits: Vec<ByteHit>,
    selected: Option<usize>,
    filters: [String; 7],
    sort: Option<(usize, bool)>,
    error: Option<String>,
}
impl BinarySignatures {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    fn capture_state(&self) -> (bool, usize) {
        (self.pending.is_some(), usize::from(self.searched))
    }
    fn follow_len(&self, at: u64) -> Option<u64> {
        let hit = self.hits.get(self.selected?)?;
        (hit.offset as u64 == at).then_some(hit.len as u64)
    }
    fn draw(&mut self, ui: &mut Ui, report: &Report, _icons: &Icons) -> Option<Action> {
        let id = (report.path.clone(), report.stamp);
        if self.source.as_ref() != Some(&id) {
            *self = Self {
                source: Some(id),
                ..Default::default()
            };
        }
        if let Some(result) = self.pending.as_ref().and_then(|j| j.poll(ui.ctx())) {
            self.pending = None;
            self.searched = true;
            match result {
                Ok(rows) => self.hits = rows,
                Err(e) => self.error = Some(e),
            }
        }
        let modes = disasm::mode_choices();
        let (mode, label) = modes
            .get(self.mode)
            .copied()
            .unwrap_or(("8086", "8086 mode"));
        let x86 = mode == "8086" || mode.starts_with("X86");
        let before = (self.mode, self.big, self.db);
        let busy = self.pending.is_some();
        let b = ui.available_rect_before_wrap();
        let x = b.min.x;
        let y = b.min.y;
        let right = b.width();
        let put = |dx: f32, dy: f32, w: f32, h: f32| widgets::rect(x + dx, y + dy, w, h);
        widgets::combo(
            ui,
            put(0., 0., 120., 23.),
            "byte-sig-file",
            "Binary",
            |ui| {
                ui.label("Binary");
            },
        );
        ui.add_enabled_ui(!busy, |ui| {
            widgets::combo(ui, put(126., 0., 136., 23.), "byte-sig-mode", label, |ui| {
                for (i, &(_, label)) in modes.iter().enumerate() {
                    ui.selectable_value(&mut self.mode, i, label);
                }
            });
            widgets::combo(
                ui,
                put(0., 29., 72., 23.),
                "byte-sig-endian",
                if self.big { "BE" } else { "LE" },
                |ui| {
                    ui.selectable_value(&mut self.big, false, "LE");
                    ui.selectable_value(&mut self.big, true, "BE");
                },
            );
            widgets::combo(
                ui,
                put(78., 29., 120., 23.),
                "byte-sig-db",
                self.db.name(),
                |ui| {
                    ui.selectable_value(&mut self.db, ByteDb::Crypto, "crypto");
                    if x86 {
                        ui.selectable_value(&mut self.db, ByteDb::Junks, "junks");
                    }
                },
            );
        });
        if !x86 && self.db == ByteDb::Junks {
            self.db = ByteDb::Crypto
        }
        let count = match self.db {
            ByteDb::Crypto => 2287,
            ByteDb::Junks => 1,
        };
        ui.painter().text(
            put(204., 29., 0., 23.).left_center(),
            Align2::LEFT_CENTER,
            if busy {
                "Searching…".into()
            } else {
                format!("Signatures: {count}")
            },
            widgets::controls(ui),
            widgets::TEXT,
        );
        let scan = widgets::icon_button(
            ui,
            put(right - 69., 0., 69., 23.),
            "Search",
            "Search",
            !busy,
        )
        .clicked()
            || self.searched && before != (self.mode, self.big, self.db);
        if widgets::icon_button(ui, put(right - 133., 0., 58., 23.), "Save", "Save", !busy)
            .clicked()
        {
            let out = self
                .hits
                .iter()
                .map(|h| {
                    format!(
                        "{:04x}\t{:04x}\t{:x}\t{}\r\n",
                        h.offset, h.offset, h.len, h.name
                    )
                })
                .collect::<String>();
            self.error = save_new(report, "signatures", "txt", out.as_bytes()).err();
        }
        widgets::button(ui, put(right - 44., 29., 44., 23.), "Patch", false)
            .on_disabled_hover_text("This inspector only reads the input.");
        if scan && !busy {
            self.hits.clear();
            self.selected = None;
            self.error = None;
            let (big, db) = (self.big, self.db);
            match Pending::start(ui.ctx(), report, move |data| {
                byte_signature_scan(data, db, big)
            }) {
                Ok(task) => self.pending = Some(task),
                Err(e) => self.error = Some(e),
            }
        }
        let mut action = None;
        body(
            ui,
            Rect::from_min_max(pos2(x, y + 58.), b.max),
            "binary-signature-results",
            |ui| {
                show_error(ui, &mut self.error);

                if !self.searched || self.hits.is_empty() {
                    return;
                }
                let headings = [
                    "#",
                    "Offset",
                    "Address",
                    "Region",
                    "Size",
                    "Info",
                    "Signature",
                ];
                let hints = [
                    "Filter #",
                    "Filter Offset",
                    "Filter Address",
                    "Filter Region",
                    "Filter Size",
                    "Filter Info",
                    "Filter Signature",
                ];
                let w = ui.available_width();
                let widths = [36., 74., 82., 74., 58., 73., (w - 397.).max(60.)];
                let font = egui::FontId::monospace(13.);
                let gray = Color32::from_gray(239);
                let white = Color32::WHITE;
                ui.spacing_mut().item_spacing.y = 0.;
                let (header, _) = ui.allocate_exact_size(vec2(w, 21.), Sense::hover());
                ui.painter().rect_filled(header, 0., gray);
                widgets::border(ui, header);
                let mut x = header.min.x;
                for (i, (name, width)) in headings.into_iter().zip(widths).enumerate() {
                    let cell = widgets::rect(x, header.min.y, width, 21.);
                    if ui
                        .interact(cell, ui.id().with(("sig-sort", i)), Sense::click())
                        .clicked()
                    {
                        let asc = !self.sort.is_some_and(|s| s.0 == i && s.1);
                        self.sort = Some((i, asc));
                    }
                    let arrow = self
                        .sort
                        .filter(|s| s.0 == i)
                        .or_else(|| (i == 0 && self.sort.is_none()).then_some((0, true)));
                    let (p, a) = if matches!(i, 0 | 1 | 2 | 4) {
                        (
                            cell.right_center() - vec2(if arrow.is_some() { 13. } else { 3. }, 0.),
                            Align2::RIGHT_CENTER,
                        )
                    } else {
                        (cell.left_center() + vec2(4., 0.), Align2::LEFT_CENTER)
                    };
                    widgets::text(ui.painter(), p, a, name, font.clone(), widgets::TEXT, gray);
                    if let Some((_, asc)) = arrow {
                        let p = cell.right_center() - vec2(8., 0.);
                        let y = if asc { -2. } else { 2. };
                        ui.painter().add(egui::Shape::convex_polygon(
                            vec![p + vec2(-3., y), p + vec2(3., y), p - vec2(0., y)],
                            Color32::DARK_GRAY,
                            Stroke::NONE,
                        ));
                    }
                    ui.painter().vline(
                        cell.right() - 0.5,
                        cell.y_range(),
                        Stroke::new(1.0_f32, Color32::from_gray(200)),
                    );
                    x += width;
                }
                let (filter, _) = ui.allocate_exact_size(vec2(w, 25.), Sense::hover());
                x = filter.min.x;
                for (i, (hint, width)) in hints.into_iter().zip(widths).enumerate() {
                    widgets::inside(
                        ui,
                        widgets::rect(x + 1., filter.top() + 1., width - 3., 23.),
                        &format!("byte-filter-{i}"),
                        |ui| {
                            ui.add_sized(
                                vec2(width - 3., 23.),
                                egui::TextEdit::singleline(&mut self.filters[i])
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text(hint),
                            );
                        },
                    );
                    x += width;
                }
                let fields = |n: usize, h: &ByteHit| {
                    [
                        n.to_string(),
                        format!("{:04x}", h.offset),
                        format!("{:04x}", h.offset),
                        "Data".into(),
                        format!("{:x}", h.len),
                        String::new(),
                        h.name.to_owned(),
                    ]
                };
                let filters: Vec<_> = self
                    .filters
                    .iter()
                    .map(|f| f.trim().to_ascii_lowercase())
                    .collect();
                let needs_filter = filters.iter().any(|f| !f.is_empty());
                let mut order: Vec<usize> = (0..self.hits.len())
                    .filter(|&i| {
                        !needs_filter
                            || fields(i, &self.hits[i])
                                .iter()
                                .zip(&filters)
                                .all(|(value, f)| value.to_ascii_lowercase().contains(f))
                    })
                    .collect();
                if let Some((sort, asc)) = self.sort {
                    order.sort_by(|&a, &b| {
                        let x = &self.hits[a];
                        let y = &self.hits[b];
                        let cmp = match sort {
                            0 => a.cmp(&b),
                            1 | 2 => x.offset.cmp(&y.offset),
                            4 => x.len.cmp(&y.len),
                            6 => x.name.cmp(y.name),
                            _ => std::cmp::Ordering::Equal,
                        };
                        if asc { cmp } else { cmp.reverse() }
                    });
                }
                ScrollArea::both()
                    .id_salt("byte-sig-result-rows")
                    .auto_shrink([false, false])
                    .show_rows(ui, 20., order.len(), |ui, range| {
                        for &n in &order[range] {
                            let h = &self.hits[n];
                            let (r, response) =
                                ui.allocate_exact_size(vec2(w, 20.), Sense::click());
                            let picked = self.selected == Some(n);
                            let bg = if picked { widgets::HIGHLIGHT } else { white };
                            let fg = if picked { white } else { widgets::TEXT };
                            if picked {
                                ui.painter().rect_filled(r, 0., bg);
                            }
                            let mut x = r.left();
                            for (i, (val, width)) in
                                fields(n, h).into_iter().zip(widths).enumerate()
                            {
                                let cell = widgets::rect(x, r.top(), width, 20.);
                                let p = ui.painter().with_clip_rect(cell.shrink(1.));
                                let (point, align) = if matches!(i, 0 | 1 | 2 | 4) {
                                    (cell.right_center() - vec2(4., 0.), Align2::RIGHT_CENTER)
                                } else {
                                    (cell.left_center() + vec2(4., 0.), Align2::LEFT_CENTER)
                                };
                                let val = widgets::elide(ui, &val, &font, (width - 8.).max(1.));
                                widgets::text(&p, point, align, &val, font.clone(), fg, bg);
                                ui.painter().vline(
                                    cell.right() - 0.5,
                                    cell.y_range(),
                                    Stroke::new(1.0_f32, Color32::from_gray(198)),
                                );
                                x += width;
                            }
                            ui.painter().hline(
                                r.x_range(),
                                r.bottom() - 0.5,
                                Stroke::new(1.0_f32, Color32::from_gray(198)),
                            );
                            if response.clicked() {
                                self.selected = Some(n)
                            }
                            if response.double_clicked() && (h.offset as u64) < report.stamp.len {
                                action = Some(Action::OpenHex(h.offset as u64));
                            }
                        }
                    });
            },
        );
        ui.advance_cursor_after_rect(b);
        action
    }
}
#[cfg(test)]
mod binary_byte_signature_tests {
    use super::*;
    #[test]
    fn exact_stock_records_and_inert_prefix() {
        let db = ByteRules::new(ByteDb::Crypto).unwrap();
        assert_eq!(db.rules.len(), 2287);
        let known = &db.rules[0];
        let mut fixture = vec![0x51; 16];
        fixture.extend(known.bytes.iter().map(|p| p.0));
        let hits = byte_signature_scan(&fixture, ByteDb::Crypto, false).unwrap();
        assert!(
            hits.iter()
                .any(|r| r.offset == 16 && r.name == known.name && r.len == known.bytes.len())
        );
        assert!(
            byte_signature_scan(&fixture, ByteDb::Crypto, true)
                .unwrap()
                .iter()
                .all(|r| r.idx != 0)
        );
    }
}
