use super::*;
const CATEGORIES: [(&str, &str, &str); 5] = [
    (
        "breakpoints",
        "Making program stop at certain points",
        "break clear condition delete disable enable ignore tbreak",
    ),
    ("files", "Examining files", "list"),
    (
        "running",
        "Running the program",
        "advance continue eval finish interrupt next step",
    ),
    ("stack", "Examining the stack", "backtrace down frame up"),
    ("status", "Status inquiries", "info print"),
];
const USAGES: [(&str, &str); 22] = [
    (
        "break",
        "[file:line | line]  Set a breakpoint at a statement.",
    ),
    ("tbreak", "[file:line | line]  Set a temporary breakpoint."),
    (
        "clear",
        "[file:line | line]  Remove a breakpoint at a location.",
    ),
    (
        "condition",
        "ID [expression]  Set or clear a conditional breakpoint.",
    ),
    ("delete", "[ID]  Delete one or all breakpoints."),
    ("disable", "[ID]  Disable one or all breakpoints."),
    ("enable", "[ID]  Enable one or all breakpoints."),
    ("ignore", "ID count  Skip this many hits before stopping."),
    ("list", "[line]  Show nearby source lines."),
    ("advance", "[file:line | line]  Run to a statement."),
    ("continue", "Resume execution."),
    ("eval", "expression  Evaluate a watch expression."),
    ("finish", "Run until control returns to a caller."),
    ("interrupt", "Interrupt execution at the next statement."),
    ("next", "Step over a statement."),
    ("step", "Step into the next executed statement."),
    ("backtrace", "Display suspended script calls."),
    ("down", "[count]  Move toward the innermost frame."),
    ("frame", "[number]  Select a frame or print its location."),
    ("up", "[count]  Move toward the caller."),
    (
        "info",
        "breakpoints | scripts | locals | frame  Examine debugger state.",
    ),
    ("print", "expression  Evaluate a watch expression."),
];
fn resolve_command(word: &str) -> Result<&'static str, &'static str> {
    match word {
        "b" => return Ok("break"),
        "c" => return Ok("continue"),
        "n" => return Ok("next"),
        "s" => return Ok("step"),
        "p" => return Ok("print"),
        "bt" => return Ok("backtrace"),
        "h" => return Ok("help"),
        "l" => return Ok("list"),
        "f" => return Ok("frame"),
        "return" => {
            return Err("Forced return is not supported. Use .finish to step out normally.");
        }
        _ => {}
    }
    let mut matching = USAGES
        .iter()
        .map(|(name, _)| *name)
        .chain(["help"])
        .filter(|n| n.starts_with(word));
    let name = matching
        .next()
        .ok_or("Unknown command. Type .help for help.")?;
    if matching.next().is_some() {
        Err("Ambiguous command. Type .help all for help.")
    } else {
        Ok(name)
    }
}
fn help(arg: &str) -> String {
    let mut lines = Vec::new();
    if arg.is_empty() {
        for (category, desc, _) in CATEGORIES {
            lines.push(format!("{category} :: {desc}"))
        }
        lines.push("\nType \".help\" followed by a category or command name for details.\nType \".help all\" for the list of commands.\nUnambiguous command abbreviations are allowed.".into());
    } else if arg == "all" || CATEGORIES.iter().any(|(category, _, _)| *category == arg) {
        for (category, _, words) in CATEGORIES {
            if arg == "all" || arg == category {
                lines.push(format!("{category}:"));
                for word in words.split_whitespace() {
                    if let Some((_, usage)) = USAGES.iter().find(|(cmd, _)| *cmd == word) {
                        lines.push(format!("  .{word} {usage}"))
                    }
                }
            }
        }
    } else if let Ok(word) = resolve_command(arg)
        && let Some((_, usage)) = USAGES.iter().find(|(cmd, _)| *cmd == word)
    {
        lines.push(format!(".{word} {usage}"))
    } else {
        lines.push("No help for that topic. Try .help all.".into())
    }
    lines.join("\n")
}

impl Panel {
    pub(super) fn console(&mut self, ui: &mut Ui) {
        if !self.visible[self.tab] {
            self.tab = (4..=6).rev().find(|i| self.visible[*i]).unwrap_or(6)
        }
        if panes::title(ui, self.tab) {
            self.visible[self.tab] = false
        }
        let height = (ui.available_height() - 24. - if self.tab == 6 { 23. } else { 0. }).max(5.);
        let w = ui.available_width();
        cell(ui, w, height, |ui| {
            ui.painter().rect_filled(ui.max_rect(), 0., WHITE);
            ScrollArea::vertical()
                .id_salt(("debug-log", self.tab))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&self.logs[self.tab - 4]).size(13.))
                            .wrap()
                            .selectable(true),
                    );
                });
        });
        if self.tab == 6 {
            ui.allocate_ui_with_layout(vec2(w, 23.), Layout::left_to_right(Align::Center), |ui| {
                ui.painter().rect_filled(ui.max_rect(), 0., WHITE);
                ui.label("qsdb>");
                let input = ui.add(
                    TextEdit::singleline(&mut self.input)
                        .char_limit(2048)
                        .desired_width(f32::INFINITY)
                        .frame(false),
                );
                if input.has_focus() {
                    if ui.input(|k| k.key_pressed(Key::ArrowUp)) {
                        self.history_at = self.history_at.saturating_sub(1);
                        self.input = self
                            .history
                            .get(self.history_at)
                            .cloned()
                            .unwrap_or_default()
                    }
                    if ui.input(|k| k.key_pressed(Key::ArrowDown)) {
                        self.history_at = (self.history_at + 1).min(self.history.len());
                        self.input = self
                            .history
                            .get(self.history_at)
                            .cloned()
                            .unwrap_or_default()
                    }
                }
                if input.lost_focus() && ui.input(|k| k.key_pressed(Key::Enter)) {
                    let command = std::mem::take(&mut self.input);
                    let command = command.trim();
                    if !command.is_empty() {
                        self.log(6, &format!("qsdb> {command}"));
                        if self.history.len() >= 100 {
                            self.history.remove(0);
                        }
                        self.history.push(command.to_owned());
                        self.history_at = self.history.len();
                        if let Err(e) = self.command(command) {
                            self.error(&e)
                        }
                    }
                    input.request_focus();
                }
            });
        }
        ui.horizontal(|ui| {
            for tab in 4..=6 {
                if self.visible[tab]
                    && ui
                        .add(
                            egui::Button::new(TITLES[tab])
                                .fill(if self.tab == tab { WHITE } else { LIGHT })
                                .min_size(vec2(64., 20.)),
                        )
                        .clicked()
                {
                    self.tab = tab
                }
            }
        });
    }
    fn location(&self, arg: &str) -> Result<(usize, usize), String> {
        if arg.trim().is_empty() {
            return Ok((self.file, self.line));
        }
        let (file, line) = if let Some((name, line)) = arg.rsplit_once(':') {
            let file = self
                .documents
                .iter()
                .position(|doc| doc.title == name || doc.title.rsplit('/').next() == Some(name))
                .ok_or("Unknown script.")?;
            (file, line)
        } else {
            (self.file, arg)
        };
        let line = line
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Expected a positive line number.")?;
        Ok((file, line))
    }
    fn command(&mut self, line: &str) -> Result<(), String> {
        let (cmd, arg) = if let Some(word) = line.strip_prefix('.') {
            let (word, arg) = word.split_once(char::is_whitespace).unwrap_or((word, ""));
            (resolve_command(word)?, arg.trim())
        } else {
            ("print", line)
        };
        if cmd == "help" {
            self.log(6, &help(arg));
            return Ok(());
        }
        if cmd == "interrupt" {
            self.invoke(1);
            return Ok(());
        }
        if !self.paused {
            return Err("Interrupt the running script first.".into());
        }
        match cmd {
            "print" | "eval" => self.send(Command::Evaluate {
                frame: self.level,
                source: arg.to_owned(),
            }),
            "continue" => self.invoke(0),
            "next" => self.invoke(3),
            "step" => self.invoke(2),
            "finish" => self.invoke(4),
            "advance" => {
                let (file, line) = self.location(arg)?;
                self.run_to(file, line)
            }
            "break" | "tbreak" | "clear" => {
                let (file, line) = self.location(arg)?;
                let Some(line) = self.resolve(file, line) else {
                    return Ok(());
                };
                let id = self
                    .bps
                    .iter()
                    .position(|b| b.file == file && b.line == line);
                if cmd == "clear" {
                    self.bps.remove(id.ok_or("No breakpoint at this line.")?);
                    self.selected = None;
                    self.editing = false
                } else if id.is_none() {
                    if self.bps.len() >= 1024 {
                        return Err("Breakpoint limit reached.".into());
                    }
                    let mut b = Breakpoint::new(file, line);
                    b.once = cmd == "tbreak";
                    self.bps.push(b);
                    self.selected = Some(self.bps.len() - 1);
                    self.log(
                        6,
                        &format!(
                            "Breakpoint {} at {}:{line}",
                            self.bps.len(),
                            self.documents[file].title
                        ),
                    )
                }
                self.sync_bp()
            }
            "condition" | "ignore" | "enable" | "disable" | "delete" => {
                let (number, value) = arg.split_once(char::is_whitespace).unwrap_or((arg, ""));
                if number.is_empty() && matches!(cmd, "enable" | "disable" | "delete") {
                    if cmd == "delete" {
                        self.bps.clear()
                    } else {
                        for b in &mut self.bps {
                            b.enabled = cmd == "enable"
                        }
                    }
                } else {
                    let id = number
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .filter(|n| *n < self.bps.len())
                        .ok_or("Expected a valid breakpoint ID.")?;
                    match cmd {
                        "condition" => self.bps[id].condition = value.trim().to_owned(),
                        "ignore" => {
                            self.bps[id].ignore =
                                value.trim().parse().map_err(|_| "Expected a hit count.")?
                        }
                        "delete" => {
                            self.bps.remove(id);
                        }
                        _ => self.bps[id].enabled = cmd == "enable",
                    }
                }
                self.selected = None;
                self.editing = false;
                self.sync_bp()
            }
            "list" => {
                let (file, line) = self.location(arg)?;
                self.select(file, line);
                let start = line.saturating_sub(5);
                let lines = self.documents[file]
                    .source
                    .lines()
                    .enumerate()
                    .skip(start)
                    .take(10)
                    .map(|(i, l)| {
                        format!("{:4}  {}", i + 1, l.chars().take(2048).collect::<String>())
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                self.log(6, &lines)
            }
            "backtrace" => self.trace(false),
            "frame" if arg.is_empty() => self.trace(true),
            "frame" | "up" | "down" => {
                let n = if arg.is_empty() {
                    1
                } else {
                    arg.parse::<usize>()
                        .map_err(|_| "Expected a frame number.")?
                };
                self.frame(match cmd {
                    "up" => self.level.saturating_add(n),
                    "down" => self.level.saturating_sub(n),
                    _ => n,
                })
            }
            "info" => {
                let lines = match arg {
                    "breakpoints" | "b" => self
                        .bps
                        .iter()
                        .enumerate()
                        .map(|(i, b)| {
                            format!(
                                "{}  {}  {}:{}   {}   ignore {}",
                                i + 1,
                                if b.enabled { "on" } else { "off" },
                                self.documents[b.file].title,
                                b.line,
                                b.condition,
                                b.ignore
                            )
                        })
                        .collect::<Vec<_>>(),
                    "scripts" | "files" => self.documents.iter().map(|d| d.title.clone()).collect(),
                    "locals" => self
                        .locals
                        .iter()
                        .map(|v| format!("{} = {}", v.name, v.value))
                        .collect(),
                    "frame" => {
                        self.trace(true);
                        return Ok(());
                    }
                    _ => return Err("Use .info breakpoints, scripts, locals, or frame.".into()),
                };
                self.log(6, &lines.join("\n"))
            }
            _ => return Err("Unknown command.".into()),
        }
        Ok(())
    }
    fn trace(&mut self, single: bool) {
        let s = self
            .frames
            .iter()
            .enumerate()
            .filter(|(level, _)| !single || *level == self.level)
            .map(|(level, f)| {
                format!(
                    "#{level} {} at {}:{}:{}",
                    f.function, self.documents[f.file].title, f.line, f.column
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        self.log(6, &s)
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn categories_and_aliases() {
        assert_eq!(super::resolve_command("bt").unwrap(), "backtrace");
        assert!(super::resolve_command("in").is_err());
        let all = super::help("all");
        for (cmd, _) in super::USAGES {
            assert!(all.contains(&format!(".{cmd} ")))
        }
    }
}
