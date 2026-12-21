// Read-only signature preview underneath DiEWidgetAdvanced's tree. Input
// bytes never serve as a source filename; only validated local .sg entries
// from the active database may be opened.
#[derive(Default)]
struct EngineScript {
    name: String,
    pending: Option<Pending<EngineText>>,
    text: EngineText,
    error: Option<String>,
    first: usize,
    left: usize,
    chosen: Option<usize>,
    drag: Option<(bool, f32)>,
}
#[derive(Default)]
struct EngineText {
    lines: Vec<(bool, String)>,
    max_chars: usize,
}
impl EngineText {
    fn load(rule: &str, roots: &[PathBuf]) -> Result<Self, String> {
        let id = Path::new(rule);
        let mut parts = id.components();
        let (Some(Component::Normal(group)), Some(Component::Normal(name)), None) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err("Invalid signature identifier.".into());
        };
        if rule.contains(':') || !id.extension().is_some_and(|x| x.eq_ignore_ascii_case("sg")) {
            return Err("Invalid signature filename.".into());
        }
        let mut data = None;
        for base in roots {
            let parent = base.join(group);
            let path = parent.join(name);
            if catalog::plain(base, true)
                && catalog::plain(&parent, true)
                && catalog::plain(&path, false)
            {
                data = Some(catalog::read_text(&path, 2 * 1024 * 1024)?);
                break;
            }
        }
        let data = data.ok_or("Signature source not available in the selected database.")?;
        let mut out = Self::default();
        let mut comment = false;
        for s in data.split('\n') {
            if out.lines.len() >= 100_000 {
                return Err("Signature exceeds the 100,000-line preview limit.".into());
            }
            let line = s.trim_end_matches('\r').replace('\t', "    ");
            out.max_chars = out.max_chars.max(line.chars().count());
            let start = comment;
            engine_lex(&line, &mut comment, |_, _| {});
            out.lines.push((start, line));
        }
        Ok(out)
    }
}
const SCRIPT_COMMENT: Color32 = Color32::from_rgb(255, 0, 0);
const SCRIPT_IDENT: Color32 = Color32::from_rgb(0, 0, 255);
const SCRIPT_STRING: Color32 = Color32::from_rgb(0, 128, 0);
// Preserve UTF-8 byte boundaries and track multiline comments. This is
// purely presentation, not a second script interpreter.
fn engine_lex(mut line: &str, block: &mut bool, mut emit: impl FnMut(&str, Color32)) {
    while !line.is_empty() {
        let c = line.chars().next().unwrap();
        let (len, ink) = if *block || line.starts_with("/*") {
            let at = if *block { 0 } else { 2 };
            let end = line[at..].find("*/").map(|x| x + at + 2);
            *block = end.is_none();
            (end.unwrap_or(line.len()), SCRIPT_COMMENT)
        } else if line.starts_with("//") {
            (line.len(), SCRIPT_COMMENT)
        } else if matches!(c, '\'' | '"' | '\u{60}') {
            let mut escaped = false;
            let mut len = line.len();
            for (i, ch) in line.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == c {
                    len = i + ch.len_utf8();
                    break;
                }
            }
            (len, SCRIPT_STRING)
        } else if c.is_alphanumeric() || matches!(c, '_' | '$') {
            let len = line
                .find(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '$'))
                .unwrap_or(line.len());
            let token = &line[..len];
            let ink = if matches!(
                token,
                "function"
                    | "if"
                    | "else"
                    | "var"
                    | "let"
                    | "const"
                    | "true"
                    | "false"
                    | "return"
                    | "for"
                    | "while"
                    | "switch"
                    | "case"
                    | "break"
                    | "continue"
                    | "new"
                    | "null"
                    | "this"
                    | "typeof"
            ) || line[len..].starts_with('(')
            {
                SCRIPT_IDENT
            } else if token.starts_with("0x") || c.is_ascii_digit() {
                Color32::from_rgb(128, 0, 128)
            } else {
                widgets::TEXT
            };
            (len, ink)
        } else if c == ' ' {
            (
                line.len() - line.trim_start_matches(' ').len(),
                widgets::TEXT,
            )
        } else {
            (c.len_utf8(), widgets::TEXT)
        };
        emit(&line[..len], ink);
        line = &line[len..];
    }
}
impl EngineScript {
    fn open(&mut self, rule: &str, options: &Flags) {
        self.name = Path::new(rule)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let roots: Vec<PathBuf> = std::iter::once(options.db_dir.clone())
            .chain(options.custom_db.clone())
            .collect();
        let rule = rule.to_owned();
        let (tx, rx) = mpsc::channel();
        match std::thread::Builder::new()
            .name("signature-preview".into())
            .spawn(move || {
                let _ = tx.send(EngineText::load(&rule, &roots));
            }) {
            Ok(_) => self.pending = Some(Pending(rx)),
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn draw(&mut self, ui: &mut Ui, r: Rect, font: FontId) -> bool {
        let before = (self.first, self.left, self.chosen, self.pending.is_some());
        if let Some(result) = self.pending.as_ref().and_then(|job| job.poll(ui.ctx())) {
            self.pending = None;
            match result {
                Ok(text) => self.text = text,
                Err(error) => self.error = Some(error),
            }
        }
        body(ui, r, "die-rule-text", |ui| {
            if let Some(error) = self.error.as_ref() {
                ui.colored_label(Color32::DARK_RED, error);
                return;
            }
            let bounds = ui.available_rect_before_wrap();
            let lh = (font.size + 3.).max(13.);
            let cw = widgets::text_width(ui, "0", &font).max(1.);
            let n = self.text.lines.len().max(1);
            let page = ((bounds.height() - 18.) / lh).floor().max(1.) as usize;
            let has_bar = n > page;
            let (x, y) = (bounds.min.x, bounds.min.y);
            let right = bounds.right() - if has_bar { 14. } else { 0. };
            let bottom = bounds.bottom() - 14.;
            let cols = (((right - x - 54.).max(1.) / cw).floor() as usize).max(1);
            let canvas = Rect::from_min_max(bounds.min, pos2(right, bottom));
            let handle = ui.interact(canvas, ui.id().with("text-view"), Sense::click());
            if handle.hovered() {
                let delta = ui.input(|i| i.smooth_scroll_delta);
                if delta.y.abs() >= 0.5 {
                    self.first = self
                        .first
                        .saturating_add_signed((-delta.y / lh).round() as isize);
                }
                if delta.x.abs() >= 0.5 {
                    self.left = self
                        .left
                        .saturating_add_signed((-delta.x / cw).round() as isize);
                }
            }
            if handle.clicked()
                && let Some(p) = handle.interact_pointer_pos()
            {
                handle.request_focus();
                self.chosen =
                    Some((self.first + ((p.y - y - 4.) / lh).max(0.) as usize).min(n - 1));
            }
            if handle.has_focus() {
                let step = if ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                    1
                } else if ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                    -1
                } else if ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::PageDown)) {
                    page as isize
                } else if ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::PageUp)) {
                    -(page as isize)
                } else {
                    0
                };
                if step != 0 {
                    let i = self
                        .chosen
                        .unwrap_or(self.first)
                        .saturating_add_signed(step)
                        .min(n - 1);
                    self.chosen = Some(i);
                    self.first = self.first.clamp((i + 1).saturating_sub(page), i);
                }
                if ui.input_mut(|x| x.consume_key(Modifiers::COMMAND, Key::C))
                    && let Some((_, line)) = self.text.lines.get(self.chosen.unwrap_or(self.first))
                {
                    ui.ctx().copy_text(line.clone());
                }
            }
            handle.context_menu(|ui| {
                if ui.button("Copy").clicked() {
                    let line = self.chosen.unwrap_or(self.first);
                    if let Some((_, s)) = self.text.lines.get(line) {
                        ui.ctx().copy_text(s.clone());
                    }
                    ui.close_menu();
                }
                if ui.button("Copy all").clicked() {
                    ui.ctx().copy_text(
                        self.text
                            .lines
                            .iter()
                            .map(|(_, s)| s.as_str())
                            .collect::<Vec<_>>()
                            .join("\r\n"),
                    );
                    ui.close_menu();
                }
            });
            let stripe = Color32::from_gray(190);
            let p = ui
                .painter()
                .with_clip_rect(canvas.intersect(ui.clip_rect()));
            p.rect_filled(widgets::rect(x, y, 34., canvas.height()), 0., stripe);
            p.rect_filled(
                widgets::rect(x + 34., y, 12., canvas.height()),
                0.,
                Color32::from_gray(239),
            );
            if has_bar {
                crate::app::strings::surface::scrollbar(
                    ui,
                    widgets::rect(right, y, 14., bottom - y),
                    true,
                    &mut self.first,
                    n,
                    page,
                    &mut self.drag,
                );
                ui.painter().rect_filled(
                    widgets::rect(right, bottom, 14., 14.),
                    0.,
                    widgets::WINDOW,
                );
            }
            let track = widgets::rect(x, bottom, right - x, 14.);
            if self.text.max_chars > cols {
                crate::app::strings::surface::scrollbar(
                    ui,
                    track,
                    false,
                    &mut self.left,
                    self.text.max_chars,
                    cols,
                    &mut self.drag,
                );
            } else {
                let p = ui.painter();
                p.rect_filled(track, 0., Color32::from_gray(246));
                widgets::border(ui, track);
                for (mid, dir) in [
                    (track.left_center() + vec2(7., 0.), -1.),
                    (track.right_center() - vec2(7., 0.), 1.),
                ] {
                    p.vline(
                        mid.x - dir * 7.,
                        track.y_range(),
                        Stroke::new(1.0_f32, widgets::EDGE),
                    );
                    p.add(egui::Shape::convex_polygon(
                        vec![
                            mid + vec2(dir * 2., 0.),
                            mid + vec2(-dir * 2., -3.),
                            mid + vec2(-dir * 2., 3.),
                        ],
                        Color32::from_gray(89),
                        Stroke::NONE,
                    ));
                }
            }
            self.first = self.first.min(n.saturating_sub(page));
            self.left = self.left.min(self.text.max_chars.saturating_sub(cols));
            let clip = Rect::from_min_max(pos2(x + 50., y), pos2(right - 3., bottom));
            let code = p.with_clip_rect(clip.intersect(p.clip_rect()));
            for i in self.first..(self.first + page + 1).min(n) {
                let cy = y + 4. + (i - self.first) as f32 * lh;
                widgets::text(
                    &p,
                    pos2(x + 29., cy + lh / 2.),
                    Align2::RIGHT_CENTER,
                    &(i + 1).to_string(),
                    font.clone(),
                    widgets::TEXT,
                    stripe,
                );
                let bg = if self.chosen == Some(i) || self.text.lines.is_empty() {
                    Color32::from_rgb(255, 255, 164)
                } else {
                    Color32::WHITE
                };
                if bg != Color32::WHITE {
                    code.rect_filled(widgets::rect(x + 50., cy, clip.width(), lh), 0., bg);
                }
                if let Some((is_block, line)) = self.text.lines.get(i) {
                    let mut block = *is_block;
                    let mut col = 0usize;
                    let mut end = line.len().min((self.left + cols + 2).saturating_mul(4));
                    while !line.is_char_boundary(end) {
                        end -= 1;
                    }
                    engine_lex(&line[..end], &mut block, |token, color| {
                        let len = token.chars().count();
                        if col + len > self.left
                            && col < self.left + cols + 1
                            && !token.trim().is_empty()
                        {
                            let skip = self.left.saturating_sub(col);
                            let text: String = token.chars().skip(skip).take(cols + 1).collect();
                            let at = x + 50. + col.saturating_sub(self.left) as f32 * cw;
                            widgets::text(
                                &code,
                                pos2(at, cy + lh / 2.),
                                Align2::LEFT_CENTER,
                                &text,
                                font.clone(),
                                color,
                                bg,
                            );
                        }
                        col += len;
                    });
                }
            }
        });
        before != (self.first, self.left, self.chosen, self.pending.is_some())
    }
}

#[cfg(test)]
mod advanced_engine_tests {
    use super::*;
    #[test]
    fn structured_labels_colours_nested_tsv_and_selected_identity() {
        let sample = serde_json::json!({"signatures":[
            {"kind":"~language","name":"ASMx64","version":"","options":"","rule":"PE/w.sg"},
            {"kind":"operation system","name":"Windows","version":"Vista","options":"AMD64, 64-bit, Console","rule":"PE/_PE.0.sg"}
        ], "children":[{"part":"Overlay","name":"note","offset":512,"report":{"format":{"format":"Binary"},"size":128,"signatures":[]}}]});
        let rows = inspection_rows(
            &sample,
            "PE64".into(),
            Engine::Die,
            true,
            false,
            true,
            false,
        );
        assert_eq!(rows[0].title, "PE64");
        assert_eq!(
            rows[1].title,
            "Operation system: Windows (Vista) [AMD64, 64-bit, Console]"
        );
        assert_eq!(rows[1].color, Color32::from_rgb(128, 128, 0));
        assert_eq!(rows[1].source, "PE/_PE.0.sg");
        assert_eq!(rows[2].title, "(Heur) Language: ASMx64");
        assert_eq!(rows[2].color, Color32::from_rgb(0, 128, 128));
        let txt = engine_export(&rows);
        assert!(txt.starts_with("PE64\r\n    Operation system: Windows"));
        assert!(txt.ends_with("        Unknown: Unknown\r\n"));
        let mut view = BinaryEngineView {
            rows,
            ..Default::default()
        };
        view.refresh();
        assert_eq!(view.visible, vec![0, 1, 2, 3, 4]);
        view.collapsed.insert(0);
        view.refresh();
        assert_eq!(view.visible, vec![0]);
        let compact = inspection_rows(
            &sample,
            "PE64".into(),
            Engine::Die,
            false,
            true,
            true,
            false,
        );
        assert_eq!(
            compact[1].title,
            "Operation system: Windows(Vista)[AMD64, 64-bit, Console]"
        );
        assert_eq!(compact.len(), 3);
    }
    #[test]
    fn supported_views_and_nfd_offset_mapping() {
        assert_eq!(engine_types("PE64"), vec!["Binary", "MSDOS", "PE64"]);
        assert_eq!(engine_types("Binary"), vec!["Binary"]);
        assert_eq!(engine_types("ELF64"), vec!["Binary", "ELF64"]);
        assert!(engine_dos_view(&[]).is_err());
        let mut fixture = [0u8; 96];
        fixture[..2].copy_from_slice(b"MZ");
        fixture[8] = 3;
        let view = engine_dos_view(&fixture).unwrap();
        assert_eq!(view.entry_offset, Some(48));
        let sample = serde_json::json!({"nfd":[{"kind":"compiler","name":"Example","offset":47},{"kind":"operation system","name":"Windows","offset":92}]});
        let rows = inspection_rows(
            &sample,
            "PE32".into(),
            Engine::Nfd,
            true,
            false,
            true,
            false,
        );
        assert_eq!(rows[1].offset, Some(92));
        assert_eq!(rows[2].offset, Some(47));
    }
    #[test]
    fn selected_rule_source_is_read_only_scoped_text() {
        let roots = [PathBuf::from("db")];
        for bad in [
            "../escape.sg",
            "PE/../../.sg",
            "PE/test.txt",
            "C:/secret.sg",
            "PE/test:secret.sg",
            "/PE/_PE.0.sg",
        ] {
            assert!(EngineText::load(bad, &roots).is_err());
        }
        let text = EngineText::load("PE/_PE.0.sg", &roots).unwrap();
        assert!(
            text.lines
                .iter()
                .any(|(_, s)| s.contains("operation system"))
        );
        let mut state = false;
        for line in [
            "/* a λ",
            " █ ├ */, \"Добрый день\"; // note",
            "let x = '🌸';",
        ] {
            let mut actual = String::new();
            engine_lex(line, &mut state, |piece, _| actual.push_str(piece));
            assert_eq!(actual, line);
        }
        assert!(!state);
    }
}
