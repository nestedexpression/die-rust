//! Cooperative debugger for explicitly selected, trusted DiE JavaScript.
//! A worker owns the same isolated Boa context as the editor. Only the text
//! of the selected rule and its normal database includes is evaluated. The
//! selected input is inert bytes, with no executable or debugger OS API.
use super::*;
use boa_engine::{JsNativeError, JsResult};
use boa_gc::GcRefCell;
use std::{
    cell::Cell,
    collections::BTreeSet,
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    time::{Duration, Instant},
};
#[path = "debugger_source.rs"]
mod syntax;
use syntax::Plan;

#[derive(Debug)]
pub struct Request {
    pub db: PathBuf,
    pub group: String,
    pub rule: String,
    pub filename: String,
    pub source: String,
    pub options: SignatureOptions,
}
#[derive(Clone, Debug)]
pub struct Document {
    pub title: String,
    pub source: Arc<str>,
    pub executable: BTreeSet<usize>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub file: usize,
    pub line: usize,
    pub enabled: bool,
    pub condition: String,
    pub ignore: usize,
    pub once: bool,
}
impl Breakpoint {
    pub fn new(file: usize, line: usize) -> Self {
        Self {
            file,
            line,
            enabled: true,
            condition: String::new(),
            ignore: 0,
            once: false,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Continue,
    StepInto,
    StepOver,
    StepOut,
    RunTo { file: usize, line: usize },
    NewScript,
}
#[derive(Debug)]
pub enum Command {
    Resume(Action),
    Breakpoints(Vec<Breakpoint>),
    Evaluate { frame: usize, source: String },
    Inspect(usize),
    Stop,
}
#[derive(Debug, Clone)]
pub struct Frame {
    pub file: usize,
    pub line: usize,
    pub column: usize,
    pub function: String,
}
#[derive(Debug, Clone)]
pub struct Local {
    pub name: String,
    pub value: String,
    pub scope: usize,
    pub children: Vec<Local>,
}
#[derive(Debug)]
pub enum Event {
    Ready(Vec<Document>),
    Paused {
        reason: String,
        frames: Vec<Frame>,
        locals: Vec<Local>,
    },
    Locals {
        level: usize,
        values: Vec<Local>,
    },
    BreakpointHit {
        file: usize,
        line: usize,
        remaining: usize,
        removed: bool,
    },
    Output(String),
    Evaluation(Result<String, String>),
    Finished(Result<editor::Run, String>),
}
pub struct Session {
    commands: SyncSender<Command>,
    events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
}
impl Session {
    pub fn start(
        mut req: Request,
        load: impl FnOnce() -> Result<Arc<[u8]>, String> + Send + 'static,
    ) -> Result<Self, String> {
        let (commands, receiver) = mpsc::sync_channel(64);
        let (sender, events) = mpsc::sync_channel(256);
        let cancel = req.options.cancel.clone().unwrap_or_default();
        req.options.cancel = Some(cancel.clone());
        let interrupt = Arc::<AtomicBool>::default();
        let signal = interrupt.clone();
        std::thread::Builder::new()
            .name("signature-debugger".into())
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let bytes = load()?;
                    execute(req, bytes, receiver, sender.clone(), signal).map_err(|e| e.to_string())
                }))
                .unwrap_or_else(|_| {
                    Err("The signature engine stopped while debugging this rule.".into())
                });
                let _ = sender.send(Event::Finished(result));
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            commands,
            events,
            cancel,
            interrupt,
        })
    }
    pub fn send(&self, c: Command) -> Result<(), String> {
        if matches!(c, Command::Stop) {
            self.cancel.store(true, Ordering::Relaxed)
        }
        self.commands
            .try_send(c)
            .map_err(|e| format!("Debugger command: {e}"))
    }
    pub fn interrupt(&self) {
        self.interrupt.store(true, Ordering::Relaxed)
    }
    pub fn try_recv(&self) -> Result<Event, mpsc::TryRecvError> {
        self.events.try_recv()
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.send(Command::Stop);
    }
}

const MAX_PROBES: usize = 1_000_000;
const ACTIVE_LIMIT: Duration = Duration::from_secs(60);
struct State {
    plan: Plan,
    events: SyncSender<Event>,
    commands: Receiver<Command>,
    cancel: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
    armed: Cell<bool>,
    evaluating: Cell<bool>,
    entered: Cell<bool>,
    started: Instant,
    paused: Cell<Duration>,
    probes: Cell<usize>,
    action: Cell<Action>,
    anchor: Cell<usize>,
    visited: RefCell<HashSet<usize>>,
    breakpoints: RefCell<Vec<Breakpoint>>,
    positions: RefCell<Vec<(usize, usize)>>,
}
impl State {
    fn check(&self) -> Result<(), JsNativeError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(JsNativeError::typ().with_message("Signature debugging cancelled."));
        }
        if self.probes.get() > MAX_PROBES
            || self.started.elapsed().saturating_sub(self.paused.get()) > ACTIVE_LIMIT
        {
            return Err(JsNativeError::typ()
                .with_message("Signature debugger exceeded its execution limit."));
        }
        Ok(())
    }
    fn signal(&self, event: Event) -> JsResult<()> {
        self.events
            .send(event)
            .map_err(|_| JsNativeError::typ().with_message("Debugger closed.").into())
    }
    fn frames(&self) -> Vec<Frame> {
        self.positions
            .borrow()
            .iter()
            .rev()
            .map(|(_, i)| {
                let s = &self.plan.sites[*i];
                Frame {
                    file: s.file,
                    line: s.line,
                    column: s.column,
                    function: self.plan.function(s).to_owned(),
                }
            })
            .collect()
    }
    fn update(&self, bps: Vec<Breakpoint>) {
        *self.breakpoints.borrow_mut() = bps
            .into_iter()
            .filter(|b| {
                b.condition.len() <= 2048
                    && self
                        .plan
                        .documents
                        .get(b.file)
                        .is_some_and(|d| d.executable.contains(&b.line))
            })
            .take(1024)
            .collect();
    }
}
// Only the closures hold JS references. Their lifetime must be traced across
// nested guest calls and collections, including while a caller is suspended.
#[derive(JsData, Trace, Finalize)]
struct Hook {
    #[unsafe_ignore_trace]
    state: Rc<State>,
    closures: GcRefCell<Vec<JsValue>>,
}
fn hidden(ctx: &Context) -> &Hook {
    ctx.get_data::<Hook>().expect("debug context")
}
fn preview(value: &JsValue) -> String {
    if let Some(s) = value.as_string() {
        let text: String = s.to_std_string_lossy().chars().take(2048).collect();
        return format!("{text:?}");
    }
    if value.is_callable() {
        return "[Function]".into();
    }
    if value.is_object() {
        return "[Object]".into();
    }
    value.display().to_string().chars().take(2048).collect()
}
fn eval_at(ctx: &mut Context, level: usize, expr: &str) -> Result<JsValue, String> {
    let state = hidden(ctx).state.clone();
    let closure = hidden(ctx)
        .closures
        .borrow()
        .iter()
        .rev()
        .nth(level)
        .cloned()
        .ok_or("Frame is no longer available.")?;
    let eval = closure.as_callable().ok_or("Frame has no evaluator.")?;
    state.evaluating.set(true);
    let result = eval
        .call(&JsValue::undefined(), &[JsString::from(expr).into()], ctx)
        .map_err(|e| e.to_string());
    state.evaluating.set(false);
    result
}
/// Inspect only real own data descriptors. Do not call object[key], use
/// Object.keys, inspect prototypes, or invoke getters / proxy traps. Bound
/// traversal separately from the total number of lexical names.
fn own_fields(value: &JsValue, scope: usize, depth: usize, budget: &mut usize) -> Vec<Local> {
    let Some(object) = value
        .as_object()
        .filter(|o| o.is_ordinary() || o.is_array())
    else {
        return Vec::new();
    };
    if depth >= 3 || *budget == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let raw = object.borrow();
    let props = raw.properties();
    let mut entries = Vec::new();
    for (index, desc) in props.index_properties().take(32) {
        if let Some(value) = desc.value() {
            entries.push((index.to_string(), value.clone()))
        }
    }
    for key in raw.shape().keys().into_iter().take(256) {
        if entries.len() >= 32 {
            break;
        }
        if let boa_engine::property::PropertyKey::String(name) = &key {
            let name: String = name.to_std_string_lossy().chars().take(128).collect();
            if name.starts_with("__") {
                continue;
            }
            if let Some(desc) = props.get(&key)
                && let Some(v) = desc.value()
            {
                entries.push((name, v.clone()))
            }
        }
    }
    drop(raw);
    for (name, field) in entries {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let children = own_fields(&field, scope, depth + 1, budget);
        out.push(Local {
            name,
            value: preview(&field),
            scope,
            children,
        })
    }
    out
}

fn locals(ctx: &mut Context, level: usize) -> Vec<Local> {
    let state = hidden(ctx).state.clone();
    let Some((_, site)) = state.positions.borrow().iter().rev().nth(level).copied() else {
        return Vec::new();
    };
    let names = state.plan.bindings(&state.plan.sites[site]);
    let mut values = vec![];
    let mut budget = 192;
    for (name, scope) in names {
        if state.cancel.load(Ordering::Relaxed) {
            break;
        }
        let (value, children) = match eval_at(ctx, level, &name) {
            Ok(x) => (preview(&x), own_fields(&x, scope, 0, &mut budget)),
            Err(_) if scope == 0 => continue,
            Err(_) => ("<not initialized>".into(), vec![]),
        };
        values.push(Local {
            name,
            value,
            scope,
            children,
        })
    }
    values
}
fn log(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = args
        .iter()
        .take(8)
        .map(|a| {
            a.as_string()
                .map(|s| s.to_std_string_lossy().chars().take(2048).collect())
                .unwrap_or_else(|| preview(a))
        })
        .collect::<Vec<_>>()
        .join(" ");
    let _ = hidden(ctx).state.events.try_send(Event::Output(text));
    Ok(JsValue::undefined())
}
fn arm(_: &JsValue, _: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    hidden(ctx).state.armed.set(true);
    Ok(JsValue::undefined())
}
fn pause(ctx: &mut Context, state: &State, depth: usize, reason: String) -> JsResult<()> {
    let start = Instant::now();
    state.signal(Event::Paused {
        reason,
        frames: state.frames(),
        locals: locals(ctx, 0),
    })?;
    let mut idle = start;
    loop {
        if state.cancel.load(Ordering::Relaxed) {
            return Err(JsNativeError::typ()
                .with_message("Signature debugging cancelled.")
                .into());
        }
        let command = state.commands.recv_timeout(Duration::from_millis(100));
        state.paused.set(state.paused.get() + idle.elapsed());
        state.check()?;
        match command {
            Ok(Command::Breakpoints(b)) => state.update(b),
            Ok(Command::Resume(action)) => {
                state.anchor.set(depth);
                state.action.set(action);
                return Ok(());
            }
            Ok(Command::Inspect(level)) => state.signal(Event::Locals {
                level,
                values: locals(ctx, level),
            })?,
            Ok(Command::Evaluate { frame, source }) => {
                let value = syntax::expression(&source)
                    .and_then(|expr| eval_at(ctx, frame, &expr))
                    .map(|v| preview(&v));
                state.signal(Event::Evaluation(value))?
            }
            Err(RecvTimeoutError::Timeout) => {}
            _ => {
                return Err(JsNativeError::typ()
                    .with_message("Signature debugging cancelled.")
                    .into());
            }
        }
        idle = Instant::now();
    }
}

fn probe(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let state = hidden(ctx).state.clone();
    state.probes.set(state.probes.get() + 1);
    state.check()?;
    if !state.armed.get() || state.evaluating.get() {
        return Ok(JsValue::undefined());
    }
    let Some(index) = args
        .first()
        .and_then(JsValue::as_number)
        .map(|n| n as usize)
    else {
        return Ok(JsValue::undefined());
    };
    let Some(site) = state.plan.sites.get(index) else {
        return Ok(JsValue::undefined());
    };
    let Some(closure) = args.get(1).filter(|c| c.is_callable()) else {
        return Ok(JsValue::undefined());
    };
    let depth = ctx.stack_trace().count();
    let same_line = {
        let mut positions = state.positions.borrow_mut();
        let mut closures = hidden(ctx).closures.borrow_mut();
        let same = positions.last().is_some_and(|&(d, i)| {
            d == depth
                && i < index
                && state.plan.sites[i].line == site.line
                && state.plan.sites[i].file == site.file
        });
        while positions.last().is_some_and(|&(d, _)| d >= depth) {
            positions.pop();
            closures.pop();
        }
        positions.push((depth, index));
        closures.push(closure.clone());
        same
    };
    while let Ok(command) = state.commands.try_recv() {
        match command {
            Command::Breakpoints(b) => state.update(b),
            Command::Stop => state.cancel.store(true, Ordering::Relaxed),
            _ => {}
        }
    }
    let file = site.file;
    let line = site.line;
    let new_script = state.visited.borrow_mut().insert(file);
    let mut reason = if !state.entered.replace(true) {
        Some("Entry".to_owned())
    } else if state.interrupt.swap(false, Ordering::Relaxed) {
        Some("Interrupted".into())
    } else if site.explicit {
        Some("debugger statement".into())
    } else {
        None
    };
    if reason.is_none() && !same_line {
        let bp = state
            .breakpoints
            .borrow()
            .iter()
            .find(|b| b.enabled && b.file == file && b.line == line)
            .cloned();
        if let Some(mut bp) = bp {
            let hit = if bp.condition.trim().is_empty() {
                Ok(true)
            } else {
                syntax::expression(&bp.condition)
                    .and_then(|expr| eval_at(ctx, 0, &expr))
                    .map(|v| v.to_boolean())
            };
            match hit {
                Err(e) => reason = Some(format!("Condition error: {e}")),
                Ok(true) => {
                    let removed = bp.ignore == 0 && bp.once;
                    if bp.ignore == 0 {
                        reason = Some("Breakpoint".into())
                    } else {
                        bp.ignore -= 1
                    }
                    let mut bps = state.breakpoints.borrow_mut();
                    if removed {
                        bps.retain(|b| b.file != file || b.line != line)
                    } else if let Some(existing) =
                        bps.iter_mut().find(|b| b.file == file && b.line == line)
                    {
                        existing.ignore = bp.ignore
                    }
                    let _ = state.events.try_send(Event::BreakpointHit {
                        file,
                        line,
                        remaining: bp.ignore,
                        removed,
                    });
                }
                Ok(false) => {}
            }
        }
    }
    if reason.is_none() {
        let should_stop = match state.action.get() {
            Action::Continue => false,
            Action::StepInto => true,
            Action::StepOver => depth <= state.anchor.get(),
            Action::StepOut => depth < state.anchor.get(),
            Action::RunTo { file: f, line: l } => file == f && line == l,
            Action::NewScript => new_script,
        };
        if should_stop {
            reason = Some("Step".into())
        }
    }
    if let Some(reason) = reason {
        pause(ctx, &state, depth, reason)?
    }
    Ok(JsValue::undefined())
}

fn execute(
    req: Request,
    data: Arc<[u8]>,
    commands: Receiver<Command>,
    events: SyncSender<Event>,
    interrupt: Arc<AtomicBool>,
) -> ResultBox<editor::Run> {
    let started = Instant::now();
    let Request {
        db,
        group,
        rule,
        filename,
        source: mut text,
        options,
    } = req;
    let valid =
        |s: &str| !s.is_empty() && !matches!(s, "." | "..") && !s.contains(['/', '\\', ':', '\0']);
    if !valid(&group) || !valid(&rule) || !rule.to_ascii_lowercase().ends_with(".sg") {
        return Err("Choose a signature in the local database.".into());
    }
    options.check_cancelled()?;
    plain(&db, true)?;
    plain(&db.join(&group), true)?;
    let mut plan = Plan::default();
    let mut initializers = Vec::new();
    for title in ["_init".to_owned(), format!("{group}/_init")] {
        let path = db.join(&title);
        if !path.try_exists()? {
            continue;
        }
        initializers.push((title.clone(), plan.prepare(&db, title, source(&path)?, 0)?));
        options.check_cancelled()?;
    }
    if group == "Binary"
        && rule == "format_bin.Nintendo-certified-file.1.sg"
        && text.contains("const attr = X.U16(8, e), tp = X.U16(0xA, e)")
    {
        text = text.replacen("var tp, e;", "var e;", 1);
    }
    let name = format!("{group}/{rule}");
    let script = plan.prepare(&db, name.clone(), text, 0)?;
    let info = crate::formats::inspect(&data);
    let filename = Path::new(&filename)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let meta = group_image(&group, &info, &data, &options, &filename);
    let mut ctx = context_host(&info, data, &options, &[], &meta)?;
    let state = Rc::new(State {
        plan,
        events,
        commands,
        cancel: options.cancel.clone().unwrap_or_default(),
        interrupt,
        armed: Cell::new(false),
        evaluating: Cell::new(false),
        entered: Cell::new(false),
        started,
        paused: Cell::new(Duration::ZERO),
        probes: Cell::new(0),
        action: Cell::new(Action::Continue),
        anchor: Cell::new(0),
        visited: RefCell::default(),
        breakpoints: RefCell::default(),
        positions: RefCell::default(),
    });
    ctx.insert_data(Hook {
        state: state.clone(),
        closures: GcRefCell::default(),
    });
    for (name, arity, callback) in [
        (
            "__strata_debug_probe__",
            2,
            NativeFunction::from_fn_ptr(probe),
        ),
        (
            "__strata_debug_start__",
            0,
            NativeFunction::from_fn_ptr(arm),
        ),
        ("__strata_debug_log__", 1, NativeFunction::from_fn_ptr(log)),
    ] {
        ctx.register_global_builtin_callable(JsString::from(name), arity, callback)?;
    }
    ctx.eval(Source::from_bytes("_log=__strata_debug_log__;"))?;
    for (title, script) in initializers {
        ctx.eval(Source::from_bytes(&script))
            .map_err(|e| format!("{title}: {e}"))?;
        options.check_cancelled()?;
    }
    *ctx.get_data::<Host>()
        .expect("initialized")
        .current
        .borrow_mut() = name;
    state.signal(Event::Ready(state.plan.documents.clone()))?;
    let body = format!(
        "(function(){{\nbDetected=false; sType=sName=sVersion=sOptions=sLang=sLangVersion='';\n{script}\n__strata_debug_start__();return detect();\n}})();"
    );
    let value = ctx.eval(Source::from_bytes(&body));
    options.check_cancelled()?;
    let value = value.map_err(|e| format!("{group}/{rule}: {e}"))?;
    if !state.entered.get() {
        return Err("This detect() has no debuggable statement boundary.".into());
    }
    let result = if value.is_undefined() || value.is_null() {
        String::new()
    } else {
        value
            .to_string(&mut ctx)?
            .to_std_string_escaped()
            .chars()
            .take(16384)
            .collect()
    };
    let matches = ctx
        .get_data::<Host>()
        .expect("initialized")
        .results
        .borrow()
        .clone();
    Ok(editor::Run {
        result,
        matches,
        elapsed: started.elapsed().saturating_sub(state.paused.get()),
    })
}

#[cfg(test)]
#[path = "debugger_tests.rs"]
mod tests;
