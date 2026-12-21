// PEWidget context menus. QShortcuts builds the Copy submenu in two
// passes: first all labels (including duplicate "Name"), then nonempty
// values. A header item copies that column's value, not its caption.
enum Command {
    Header(usize),
    Demangle(String),
    Menu(RowMenu),
}
enum MenuResult {
    Open,
    Close,
    Invoke(Command),
}

struct RowMenu {
    kind: Kind,
    source: usize,
    values: Vec<String>,
    point: Pos2,
    top: Option<usize>,
    child: Option<usize>,
    expanded: bool,
}

impl RowMenu {
    fn new(kind: Kind, source: usize, values: Vec<String>, point: Pos2) -> Self {
        Self {
            kind,
            source,
            values,
            point,
            top: None,
            child: None,
            expanded: false,
        }
    }
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    fn capture(&self) -> usize {
        1 + self.top.map_or(0, |i| i + 1) * 32
            + self.child.map_or(0, |i| i + 1)
            + usize::from(self.expanded) * 256
    }
    fn copy_columns(&self) -> Vec<usize> {
        (0..self.values.len())
            .chain(
                self.values
                    .iter()
                    .enumerate()
                    .filter_map(|(i, value)| (!value.is_empty()).then_some(i)),
            )
            .collect()
    }
    fn draw(&mut self, ui: &mut Ui) -> MenuResult {
        let labels: &[&str] = match self.kind {
            Kind::Libraries => &["Edit", "Copy"],
            Kind::Functions => &["Demangle", "Copy"],
            Kind::Info => &["Copy"],
        };
        let columns = self.copy_columns();
        let captions = self.kind.labels();
        let copy_at = labels.len() - 1;
        let screen = ui.ctx().screen_rect();
        let font = FontId::proportional(12.);
        let at = |point: Pos2, w: f32, h: f32| {
            rect(
                point.x.min(screen.right() - w).max(screen.left()),
                point.y.min(screen.bottom() - h).max(screen.top()),
                w,
                h,
            )
        };
        let pane = at(self.point, 120., 23. * labels.len() as f32);
        let name = |index: usize| {
            if index < captions.len() {
                captions[index]
            } else {
                self.values[columns[index]].as_str()
            }
        };
        let width = (0..columns.len())
            .map(|i| widgets::text_width(ui, name(i), &font) + 57.)
            .fold(120., f32::max)
            .min((screen.width() - 130.).max(120.))
            .ceil();
        let left = if pane.right() + width <= screen.right() {
            pane.right() - 1.
        } else {
            pane.left() - width + 1.
        };
        let sub = at(
            pos2(left, pane.top() + 23. * copy_at as f32),
            width,
            23. * columns.len() as f32 + 2.,
        );
        let on_parent =
            |i: usize| rect(pane.left(), pane.top() + 23. * i as f32, pane.width(), 23.);
        let on_child = |i: usize| {
            rect(
                sub.left(),
                sub.top() + 23. * i as f32 + if i >= captions.len() { 2. } else { 0. },
                sub.width(),
                23.,
            )
        };
        let (point, moved, click, press) = ui.input(|i| {
            (
                i.pointer.interact_pos(),
                i.pointer.delta() != egui::Vec2::ZERO,
                i.pointer.primary_clicked(),
                i.pointer.any_pressed(),
            )
        });
        let mut invoke = false;
        if let Some(point) = point {
            if self.expanded && sub.contains(point) {
                if moved || click {
                    self.child = (0..columns.len()).find(|&i| on_child(i).contains(point));
                    invoke = click && self.child.is_some();
                }
            } else if pane.contains(point) {
                if moved || click {
                    self.top = (0..labels.len()).find(|&i| on_parent(i).contains(point));
                    self.expanded = self.top == Some(copy_at);
                    self.child = None;
                    invoke = click && !self.expanded;
                }
            } else if press || click {
                return MenuResult::Close;
            }
        }
        let key = ui.input_mut(|input| {
            [
                Key::ArrowDown,
                Key::ArrowUp,
                Key::ArrowLeft,
                Key::ArrowRight,
                Key::Enter,
            ]
            .into_iter()
            .find(|&key| input.consume_key(Modifiers::NONE, key))
        });
        match key {
            Some(Key::ArrowUp | Key::ArrowDown) => {
                let (index, len) = if self.expanded {
                    (&mut self.child, columns.len())
                } else {
                    (&mut self.top, labels.len())
                };
                *index = Some(if key == Some(Key::ArrowDown) {
                    index.map_or(0, |i| (i + 1) % len)
                } else {
                    index.map_or(len - 1, |i| (i + len - 1) % len)
                });
            }
            Some(Key::ArrowLeft) => {
                self.expanded = false;
                self.child = None;
            }
            Some(Key::ArrowRight) if self.top == Some(copy_at) => {
                self.expanded = true;
                self.child = Some(0);
            }
            Some(Key::Enter) => invoke = true,
            _ => {}
        }
        if invoke {
            if self.expanded
                && let Some(index) = self.child
            {
                ui.ctx().copy_text(self.values[columns[index]].clone());
                return MenuResult::Close;
            }
            if self.top == Some(copy_at) {
                self.expanded = true;
                self.child = Some(0);
            } else if self.top == Some(0) {
                return MenuResult::Invoke(if self.kind == Kind::Libraries {
                    Command::Header(self.source)
                } else {
                    Command::Demangle(self.values.last().cloned().unwrap_or_default())
                });
            }
        }
        let layer = egui::LayerId::new(egui::Order::Foreground, ui.id().with("import-menu"));
        let p = ui.ctx().layer_painter(layer);
        // The menu is drawn above the scroll viewport. Keep its icons on
        // that layer too, not behind the table's white backing.
        let mut menu_ui = ui.new_child(egui::UiBuilder::new().layer_id(layer).max_rect(screen));
        menu_ui.set_clip_rect(screen);
        let frame = |r| {
            p.rect(
                r,
                0,
                WHITE,
                Stroke::new(1.0_f32, Color32::from_gray(143)),
                StrokeKind::Inside,
            );
        };
        let item = |cell: Rect, label: &str, active: bool, arrow: bool, copy: bool| {
            let (ink, bg) = if active {
                (WHITE, HIGHLIGHT)
            } else {
                (TEXT, WHITE)
            };
            if active {
                p.rect_filled(cell.shrink(1.), 0, bg);
            }
            // PEWidget uses an unadorned QAction for Edit/Demangle;
            // XShortcuts::adjustRowCopyMenu gives both the Copy group
            // and every generated record the original Copy icon.
            if copy {
                widgets::paint_icon(
                    &menu_ui,
                    "Copy",
                    rect(cell.left() + 5., cell.center().y - 8., 16., 16.),
                    true,
                );
            }
            let rendered = widgets::elide(ui, label, &font, cell.width() - 43.);
            text(
                &p,
                cell.left_center() + vec2(28., 0.),
                Align2::LEFT_CENTER,
                &rendered,
                font.clone(),
                ink,
                bg,
            );
            if arrow {
                let base = cell.right_center() - vec2(8., 0.);
                p.add(egui::Shape::convex_polygon(
                    vec![
                        base + vec2(-2., -4.),
                        base + vec2(-2., 4.),
                        base + vec2(2., 0.),
                    ],
                    if active {
                        WHITE
                    } else {
                        Color32::from_gray(94)
                    },
                    Stroke::NONE,
                ));
            }
        };
        frame(pane);
        for (i, &label) in labels.iter().enumerate() {
            item(
                on_parent(i),
                label,
                self.top == Some(i),
                i == copy_at,
                i == copy_at,
            );
        }
        if self.expanded {
            frame(sub);
            for i in 0..columns.len() {
                if i == captions.len() {
                    p.rect_filled(
                        rect(
                            sub.left() + 5.,
                            on_child(i).top() - 2.,
                            sub.width() - 10.,
                            1.,
                        ),
                        0,
                        Color32::from_gray(194),
                    );
                }
                item(on_child(i), name(i), self.child == Some(i), false, true);
            }
        }
        MenuResult::Open
    }
}
