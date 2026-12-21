// The released Windows build delivers the compiler callbacks in file order.
// While the first QMessageBox is executing its event loop the following
// callbacks open more boxes, so the *last* error is dismissed first.
const YARA_MAX_WINDOWS: usize = 8;
impl YaraDialog {
    fn prepare(&mut self, ctx: &egui::Context, report: &Report, path: &Path) {
        if let Some(result) = self.pending.as_ref().and_then(|job| job.poll(ctx)) {
            self.pending = None;
            match result {
                Ok(data) => self.report = Some(data),
                Err(e) => self.error = Some(e),
            }
        }
        if (!self.started || self.folder != path) && self.pending.is_none() {
            self.scan(ctx, report, path);
        }
    }
    fn error_count(&self) -> usize {
        self.report
            .as_ref()
            .map_or(0, |r| r.diagnostics.len().saturating_sub(self.diagnostic))
    }
}
impl OriginalDialogs {
    pub(crate) fn yara_modal_active(&self) -> bool {
        self.yara.pending.is_some() || self.yara.error_count() != 0
    }

    pub(crate) fn format_has_history(&self) -> bool {
        !self.history.is_empty()
    }

    pub(crate) fn binary_yara_native_owner(&mut self, blocked: bool) {
        #[cfg(windows)]
        self.binary_yara_owner.reconcile(blocked);
        #[cfg(not(windows))]
        let _ = blocked;
    }

    pub(crate) fn close_tools(&mut self) {
        self.binary_yara_native_owner(false);
        self.binary_signatures = Default::default();
        self.binary_nfd = Default::default();
        self.binary_die = Default::default();
        self.history.clear();
        self.cursor = 0;
        self.hex_tools.popup = None;
        // A newly opened advanced YARA window must rescan and deliver fresh
        // diagnostics. Do not start a second worker while one is running.
        if self.yara.pending.is_none() {
            self.yara = YaraDialog::default();
        }
    }
}

fn error_size(ctx: &egui::Context, message: &str) -> egui::Vec2 {
    let height = ctx.fonts(|f| {
        f.layout(
            message.to_string(),
            FontId::proportional(12.),
            widgets::TEXT,
            427.,
        )
        .size()
        .y
    });
    vec2(500., (height.ceil() + 54.).clamp(102., 328.))
}
fn error_body(ui: &mut Ui, msg: &str, icons: &Icons, active: bool) -> bool {
    let area = ui.available_rect_before_wrap();
    let center = area.left_top() + vec2(27., 27.);
    // The Windows critical-message glyph has a 32 px orange/red disc.
    let p = ui.painter();
    p.circle_filled(center, 16., Color32::from_rgb(227, 74, 14));
    for n in -15_i32..=15 {
        let d = (255. - (n * n) as f32).sqrt();
        let c = Color32::from_rgb((234 - n) as u8, (77 - n) as u8, (17 - n / 2) as u8);
        p.hline(
            (center.x - d)..=(center.x + d),
            center.y + n as f32,
            Stroke::new(1.0_f32, c),
        );
    }
    for k in [-1., 1.] {
        let v = vec2(5.5, 5.5 * k);
        p.line_segment(
            [center - v, center + v],
            Stroke::new(2.0_f32, Color32::WHITE),
        );
    }
    let text_area = Rect::from_min_max(area.min + vec2(62., 10.), area.max - vec2(11., 35.));
    widgets::inside(ui, text_area, "yara-error-text", |ui| {
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(msg).size(12.))
                        .wrap()
                        .selectable(true),
                );
            });
    });
    let r = Rect::from_min_size(area.right_bottom() - vec2(91., 34.), vec2(80., 23.));
    let response = icons.button(ui, r, "", "OK", true);
    if active {
        ui.painter().rect_stroke(
            r,
            3,
            Stroke::new(1.0_f32, Color32::from_rgb(0, 120, 215)),
            egui::StrokeKind::Inside,
        );
    }
    let clicked = response.clicked();
    ui.advance_cursor_after_rect(area);
    active
        && (clicked
            || ui.input_mut(|i| {
                i.consume_key(Modifiers::NONE, Key::Enter)
                    || i.consume_key(Modifiers::NONE, Key::Escape)
                    || i.consume_key(Modifiers::NONE, Key::Space)
            }))
}
impl Inspector {
    /// Called by the desktop dispatcher before creating the main inspector.
    /// This keeps the result tree hidden until every compiler dialog is closed.
    pub(crate) fn yara_before_viewport(&mut self, ctx: &egui::Context) -> bool {
        let Some(report) = self.report.as_deref() else {
            return false;
        };
        let yara = &mut self.classic.original.yara;
        yara.prepare(ctx, report, &self.options.yara_dir);
        if yara.pending.is_some() {
            // The async worker repaints the root when the scan completes.
            ctx.set_cursor_icon(egui::CursorIcon::Progress);
            ctx.request_repaint_after(Duration::from_millis(100));
            return true;
        }
        let count = yara.error_count();
        if count == 0 {
            #[cfg(windows)]
            yara.native_errors.active(None);
            return false;
        }
        let Some(data) = yara.report.as_ref() else {
            return false;
        };
        let (parent, monitor) = ctx.input(|i| (i.viewport().outer_rect, i.viewport().monitor_size));
        let mut dismissed = false;
        let mut focus_next = None;
        let top = count - 1;
        let id_for = |n| egui::ViewportId::from_hash_of(("yara-compiler-error", n));
        #[cfg(windows)]
        yara.native_errors.active(Some(top));
        for n in count.saturating_sub(YARA_MAX_WINDOWS)..count {
            let active = n == top;
            let message = &data.diagnostics[n];
            let size = error_size(ctx, message);
            let mut viewport = egui::ViewportBuilder::default()
                .with_app_id("BinaryFacet")
                .with_title("Error")
                .with_active(active)
                .with_taskbar(false)
                .with_resizable(false)
                .with_maximize_button(false)
                .with_minimize_button(false)
                .with_inner_size(size)
                .with_drag_and_drop(false)
                .with_clamp_size_to_monitor_size(true);
            if self.classic.stay_on_top {
                viewport = viewport.with_always_on_top();
            }
            if let Some(r) = parent {
                let mut pos = r.center() - (size + vec2(16., 39.)) * 0.5;
                if let Some(m) = monitor.filter(|m| {
                    r.left() >= 0. && r.top() >= 0. && r.center().x < m.x && r.center().y < m.y
                }) {
                    pos = pos
                        .max(egui::Pos2::ZERO)
                        .min(egui::Pos2::ZERO + (m - size - vec2(16., 39.)).max(egui::Vec2::ZERO));
                }
                viewport = viewport.with_position(pos);
            }
            #[cfg(windows)]
            let before = yara.native_errors.before(n);
            ctx.show_viewport_immediate(id_for(n), viewport, |child, class| {
                if class == egui::ViewportClass::Embedded {
                    if active {
                        egui::Modal::new(egui::Id::new(("yara-error", n))).show(child, |ui| {
                            ui.set_min_size(size);
                            ui.set_max_size(size);
                            dismissed = error_body(ui, message, &self.icons, true);
                        });
                    }
                    return;
                }
                let close = child.input(|i| i.viewport().close_requested());
                if !active && close {
                    child.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    child.send_viewport_cmd_to(id_for(top), egui::ViewportCommand::Focus);
                }
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(widgets::WINDOW))
                    .show(child, |ui| {
                        if !active {
                            ui.disable();
                        }
                        let ok = error_body(ui, message, &self.icons, active);
                        if active && (close || ok) {
                            dismissed = true;
                        }
                    });
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                if active {
                    self.capture.tick(child, false, &format!("yara-error-{n}"));
                }
            });
            #[cfg(windows)]
            if let Some(snapshot) = before {
                yara.native_errors.after(n, snapshot);
            }
        }
        #[cfg(windows)]
        yara.native_errors.active(if dismissed {
            top.checked_sub(1)
        } else {
            Some(top)
        });
        if dismissed {
            yara.diagnostic += 1;
            if top > 0 {
                focus_next = Some(id_for(top - 1));
            }
            ctx.request_repaint();
        }
        if let Some(id) = focus_next {
            ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
        }
        true
    }
}
