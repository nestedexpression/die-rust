//! Statement probes for the *signature script*, never for the inspected data.
//! Use parser byte ranges instead of rewriting lines. We insert only complete
//! statements in existing lists. In particular we don't wrap control flow,
//! split expressions, rewrite parameters, or convert expression-bodied arrows.
use super::*;
use tree_sitter::{Node, Parser};

const MAX_SITES: usize = 65_536;
const MAX_CHECKPOINTS: usize = 196_608;
const MAX_PARSE_DEPTH: usize = 256;
const HOOK: &str = "__strata_debug_probe__";
const EXPR: &str = "__strata_debug_expression__";

#[derive(Default)]
struct Scope {
    parent: Option<usize>,
    function: Option<usize>,
    name: Option<String>,
    bindings: Vec<String>,
}
#[derive(Debug)]
pub(super) struct Site {
    pub file: usize,
    pub line: usize,
    pub column: usize,
    pub explicit: bool,
    scope: usize,
}
#[derive(Default)]
pub(super) struct Plan {
    pub documents: Vec<Document>,
    pub sites: Vec<Site>,
    scopes: Vec<Scope>,
    loaded: HashSet<String>,
    bytes: usize,
    nodes: usize,
}
#[derive(Clone, Copy, Default)]
struct Position {
    scope: usize,
    file: usize,
    depth: usize,
}
fn javascript() -> Result<Parser, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .map_err(|e| e.to_string())?;
    Ok(parser)
}
fn slice<'a>(s: &'a str, node: Node<'_>) -> &'a str {
    &s[node.byte_range()]
}

impl Plan {
    pub(super) fn function(&self, site: &Site) -> &str {
        self.scopes[site.scope]
            .function
            .and_then(|id| self.scopes[id].name.as_deref())
            .unwrap_or("anonymous")
    }
    pub(super) fn bindings(&self, site: &Site) -> Vec<(String, usize)> {
        let mut scope = Some(site.scope);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut level = 0;
        while let Some(i) = scope {
            let frame = &self.scopes[i];
            if !frame.bindings.is_empty() {
                level += 1;
                for name in &frame.bindings {
                    if out.len() >= 128 {
                        return out;
                    }
                    if seen.insert(name.as_str()) {
                        out.push((name.clone(), level))
                    }
                }
            }
            scope = frame.parent;
        }
        for name in [
            "this",
            "bDetected",
            "sType",
            "sName",
            "sVersion",
            "sOptions",
            "sLang",
            "sLangVersion",
        ] {
            if seen.insert(name) {
                out.push((name.to_owned(), 0))
            }
        }
        out
    }

    /// Keep a separate source map for _init files, each declared helper, and
    /// the editor buffer. The same allowlist and nesting limits as expand().
    pub(super) fn prepare(
        &mut self,
        db: &Path,
        title: String,
        s: String,
        depth: usize,
    ) -> ResultBox<String> {
        if depth > 16 || self.loaded.len() > 256 {
            return Err("Debugger include depth/count exceeded.".into());
        }
        self.bytes = self
            .bytes
            .checked_add(s.len())
            .ok_or("Debugger source too large.")?;
        if self.bytes > MAX_GROUP || s.len() > editor::MAX_EDIT_BYTES {
            return Err("Debugger source too large.".into());
        }
        if s.contains(HOOK) || s.contains(EXPR) || s.contains("__strata_debug_log__") {
            return Err("Reserved debugger identifier in signature.".into());
        }
        let mut parser = javascript()?;
        let tree = parser.parse(&s, None).ok_or("Could not parse signature.")?;
        let root = tree.root_node();
        if root.has_error() {
            let mut n = root;
            while let Some(child) = (0..n.child_count())
                .filter_map(|i| n.child(i))
                .find(Node::has_error)
            {
                n = child
            }
            return Err(format!(
                "{title}: syntax error near {}:{}",
                n.start_position().row + 1,
                n.start_position().column + 1
            )
            .into());
        }
        let file = self.documents.len();
        self.documents.push(Document {
            title,
            source: Arc::from(s.as_str()),
            executable: BTreeSet::new(),
        });
        let scope = self.scopes.len();
        self.scopes.push(Scope::default());
        let mut insertions = Vec::new();
        self.visit(
            root,
            &s,
            Position {
                file,
                scope,
                depth: 0,
            },
            &mut insertions,
        )?;
        let mut text = String::with_capacity(s.len() + insertions.len() * 100);
        let mut cursor = 0;
        for (start, site) in insertions {
            text.push_str(&s[cursor..start]);
            // Arrow closures capture the paused frame's lexical this and
            // variables. Only an explicit debugger expression / a declared
            // identifier is ever evaluated here, not bytes from the sample.
            text.push_str(&format!(";{HOOK}({site},({EXPR})=>eval({EXPR}));"));
            cursor = start;
        }
        text.push_str(&s[cursor..]);
        let mut expanded = String::with_capacity(text.len());
        cursor = 0;
        for captures in INCLUDE.captures_iter(&text) {
            let span = captures.get(0).expect("entire match");
            expanded.push_str(&text[cursor..span.start()]);
            let key = &captures[1];
            if self.loaded.insert(key.to_owned()) {
                let body = source(&db.join(key))?;
                expanded.push_str(&self.prepare(db, key.to_owned(), body, depth + 1)?);
                expanded.push('\n');
            }
            if expanded.len() > MAX_GROUP {
                return Err("Expanded debug script too large.".into());
            }
            cursor = span.end();
        }
        expanded.push_str(&text[cursor..]);
        if expanded.len() > MAX_GROUP {
            return Err("Expanded debug script too large.".into());
        }
        Ok(expanded)
    }

    fn declare(&mut self, node: Node<'_>, s: &str, scope: usize, depth: usize) {
        if depth > MAX_PARSE_DEPTH || self.scopes[scope].bindings.len() >= 128 {
            return;
        }
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = slice(s, node);
                if name.len() <= 256
                    && !matches!(name, "eval" | "arguments")
                    && !name.contains('\\')
                {
                    self.scopes[scope].bindings.push(name.to_owned())
                }
            }
            "assignment_pattern" | "object_assignment_pattern" | "pair_pattern" => {
                if let Some(value) = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("value"))
                {
                    self.declare(value, s, scope, depth + 1);
                }
            }
            "array_pattern" | "object_pattern" | "rest_pattern" | "formal_parameters" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.declare(child, s, scope, depth + 1)
                }
            }
            _ => {}
        }
    }

    fn visit(
        &mut self,
        n: Node<'_>,
        s: &str,
        at: Position,
        insertions: &mut Vec<(usize, usize)>,
    ) -> ResultBox<()> {
        // Some stock audio tables are generated as long else-if chains.
        // Walk these on the heap so the parser depth is not the Rust stack.
        let mut pending = vec![(n, at)];
        while let Some((n, mut at)) = pending.pop() {
            self.nodes += 1;
            if self.nodes > MAX_CHECKPOINTS * 4 || at.depth > 8192 {
                return Err("Debugger syntax tree exceeds limits.".into());
            }
            let kind = n.kind();
            let function = self.scopes[at.scope].function;
            let standalone = matches!(
                n.parent().map(|p| p.kind()),
                Some("statement_block" | "switch_case" | "switch_default")
            );
            let directive = kind == "expression_statement"
                && n.named_child(0).is_some_and(|c| c.kind() == "string");
            if function.is_some()
                && standalone
                && !directive
                && (matches!(kind, "variable_declaration" | "lexical_declaration")
                    || (kind.ends_with("_statement")
                        && !matches!(kind, "empty_statement" | "labeled_statement")))
                && !(kind == "expression_statement" && slice(s, n).starts_with("includeScript"))
            {
                if self.sites.len() >= MAX_SITES {
                    return Err("Too many debugger statement locations.".into());
                }
                let start = n.start_position();
                let site = Site {
                    file: at.file,
                    line: start.row + 1,
                    column: start.column + 1,
                    scope: at.scope,
                    explicit: kind == "debugger_statement",
                };
                insertions.push((n.start_byte(), self.sites.len()));
                self.documents[at.file].executable.insert(site.line);
                self.sites.push(site)
            }
            match kind {
                "function_declaration"
                | "function_expression"
                | "generator_function_declaration"
                | "generator_function"
                | "arrow_function"
                | "method_definition" => {
                    let name = n
                        .child_by_field_name("name")
                        .or_else(|| n.parent().and_then(|p| p.child_by_field_name("name")))
                        .map(|name| slice(s, name).chars().take(128).collect());
                    let id = self.scopes.len();
                    self.scopes.push(Scope {
                        parent: Some(at.scope),
                        function: Some(id),
                        name,
                        ..Default::default()
                    });
                    at.scope = id;
                    if let Some(params) = n
                        .child_by_field_name("parameters")
                        .or_else(|| n.child_by_field_name("parameter"))
                    {
                        self.declare(params, s, at.scope, 0)
                    }
                }
                "statement_block" | "catch_clause" | "for_statement" | "for_in_statement"
                | "switch_body" => {
                    self.scopes.push(Scope {
                        parent: Some(at.scope),
                        function,
                        ..Default::default()
                    });
                    at.scope = self.scopes.len() - 1;
                    if let Some(p) = n.child_by_field_name("parameter") {
                        self.declare(p, s, at.scope, 0)
                    }
                    if kind == "for_in_statement"
                        && n.child_by_field_name("kind").is_some()
                        && let Some(p) = n.child_by_field_name("left")
                    {
                        self.declare(p, s, at.scope, 0)
                    }
                }
                "variable_declarator" => {
                    let target = if n
                        .parent()
                        .is_some_and(|p| p.kind() == "variable_declaration")
                    {
                        function.unwrap_or(at.scope)
                    } else {
                        at.scope
                    };
                    if let Some(name) = n.child_by_field_name("name") {
                        self.declare(name, s, target, 0)
                    }
                }
                _ => {}
            }
            let mut c = n.walk();
            at.depth += 1;
            let start = pending.len();
            pending.extend(n.named_children(&mut c).map(|child| (child, at)));
            pending[start..].reverse();
        }
        Ok(())
    }
}

/// A console/condition accepts one expression, not a second script or host
/// command. No assignment, dynamic code creation, imports, or statement bodies.
pub(super) fn expression(src: &str) -> Result<String, String> {
    if src.trim().is_empty() || src.len() > 2048 || src.contains("__") || src.contains('\\') {
        return Err("Enter a nonempty expression (at most 2048 bytes).".into());
    }
    let text = format!("({src}\n)");
    let mut parser = javascript()?;
    let tree = parser.parse(&text, None).ok_or("Invalid expression.")?;
    let root = tree.root_node();
    if root.has_error()
        || root.named_child_count() != 1
        || root
            .named_child(0)
            .and_then(|n| n.named_child(0))
            .is_none_or(|n| {
                n.kind() != "parenthesized_expression" || n.byte_range() != (0..text.len())
            })
    {
        return Err("Expected one JavaScript expression.".into());
    }
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        if matches!(
            n.kind(),
            "program"
                | "expression_statement"
                | "parenthesized_expression"
                | "identifier"
                | "this"
                | "member_expression"
                | "property_identifier"
                | "subscript_expression"
                | "binary_expression"
                | "unary_expression"
                | "ternary_expression"
                | "string"
                | "string_fragment"
                | "number"
                | "true"
                | "false"
                | "null"
                | "undefined"
                | "arguments"
                | "call_expression"
                | "optional_chain"
                | "array"
                | "comment"
        ) && !matches!(
            slice(&text, n),
            "eval"
                | "Function"
                | "constructor"
                | "prototype"
                | "globalThis"
                | "require"
                | "process"
                | "import"
                | "delete"
        ) {
            if n.kind() == "unary_expression" && slice(&text, n).starts_with("delete") {
                return Err("Deletion is not a watch expression.".into());
            }
            let mut c = n.walk();
            pending.extend(n.named_children(&mut c));
        } else {
            return Err("Use a watch expression, not statements or assignments.".into());
        }
    }
    Ok(text)
}
