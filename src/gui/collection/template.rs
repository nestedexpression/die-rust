//! NFD/DiE 4.1 Collection path formats. Parse before scanning, expand once,
//! and validate every resulting component before any filesystem operation.
use super::storage::valid_name;
use std::io;
use std::path::{Path, PathBuf};
use binaryfacet::nfd::NfdMatch;

pub(super) const CATALOG: &str = "{ft}.{type}.{name}.{version}.{info}.txt";
pub(super) const COPY: &str = "{ft}/{type}/{name}({version})[{info}]/{md5}_{original_filename}";
pub(super) const KEYS: [(&str, &str); 10] = [
    ("ft", "File type"),
    ("arch", "Architecture"),
    ("type", "Type"),
    ("name", "Name"),
    ("version", "Version"),
    ("info", "Info"),
    ("md5", "MD5"),
    ("original_filename", "Original file name"),
    ("original_filebasename", "Original file base name"),
    ("original_fileextension", "Original file extension"),
];

#[derive(Debug)]
enum Token {
    Literal(String),
    Key(usize),
}
#[derive(Debug)]
pub(super) struct Template {
    components: Vec<Vec<Token>>,
    pub md5: bool,
}

fn sanitize(s: &str) -> String {
    if s.is_empty() {
        return "_".into();
    }
    s.chars()
        .map(|c| {
            if c.is_control()
                || r#"/\:?*<>|"{}"#.contains(c)
                || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            {
                '_'
            } else {
                c
            }
        })
        .collect()
}

impl Template {
    pub fn parse(spec: &str) -> io::Result<Self> {
        let mut components = Vec::new();
        let mut md5 = false;
        if spec.len() > 2048 {
            return Err(io::Error::other("template too long"));
        }
        for part in spec.split(['\\', '/']) {
            if part.is_empty() || matches!(part, "." | "..") || components.len() >= 24 {
                return Err(io::Error::other(
                    "template must use relative nonempty components",
                ));
            }
            let mut pieces = Vec::new();
            let mut rest = part;
            while !rest.is_empty() {
                let (literal, tail) = rest
                    .split_once('{')
                    .map_or((rest, None), |(a, b)| (a, Some(b)));
                if literal.contains('}') {
                    return Err(io::Error::other("unmatched } in template"));
                }
                if !literal.is_empty() {
                    pieces.push(Token::Literal(literal.into()));
                }
                let Some(tail) = tail else { break };
                let (key, next) = tail
                    .split_once('}')
                    .ok_or_else(|| io::Error::other("unmatched { in template"))?;
                let index = KEYS
                    .iter()
                    .position(|(name, _)| *name == key)
                    .ok_or_else(|| io::Error::other(format!("unknown template variable: {key}")))?;
                md5 |= key == "md5";
                pieces.push(Token::Key(index));
                rest = next;
            }
            components.push(pieces);
        }
        let result = Self { components, md5 };
        result.expand(&["x"; 10])?;
        Ok(result)
    }

    fn expand(&self, fields: &[&str; 10]) -> io::Result<PathBuf> {
        let mut path = PathBuf::new();
        for part in &self.components {
            let mut name = String::new();
            for token in part {
                match token {
                    Token::Literal(text) => name.push_str(text),
                    Token::Key(i) => {
                        if fields[*i].len() > 1020 {
                            return Err(io::Error::other("template field too long"));
                        }
                        name.push_str(&sanitize(fields[*i]));
                    }
                }
                if name.len() > 1020 {
                    return Err(io::Error::other("template produced an oversized component"));
                }
            }
            if !valid_name(&name) {
                return Err(io::Error::other(format!(
                    "unsafe filename component: {name}"
                )));
            }
            path.push(name);
        }
        if path.as_os_str().len() > 4096 {
            return Err(io::Error::other("template produced an oversized path"));
        }
        Ok(path)
    }

    pub fn render(
        &self,
        file: &Path,
        ft: &str,
        arch: &str,
        hit: &NfdMatch,
        md5: &str,
    ) -> io::Result<PathBuf> {
        let full = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::other("unsupported original filename"))?;
        let base = full.rsplit_once('.').map_or(full, |(a, _)| a);
        let extension = full.split_once('.').map_or("", |(_, b)| b);
        self.expand(&[
            ft,
            arch,
            &hit.kind,
            &hit.name,
            &hit.version,
            &hit.info,
            md5,
            full,
            base,
            extension,
        ])
    }
}
