//! Independent, optional PEiD-compatible byte-pattern scanner.
use aho_corasick::AhoCorasick;
use serde::Serialize;
use std::{collections::BTreeMap, fs, path::Path};

const RULE_LIMIT: usize = 100_000;
const PATTERN_LIMIT: usize = 4096;
const MAX_CHECKS: usize = 20_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct PeidMatch {
    pub name: String,
    pub offset: usize,
    pub entry_point_only: bool,
}

#[derive(Default)]
struct Rule {
    name: String,
    pattern: Vec<(u8, u8)>,
    entry_only: bool,
}

fn nibble(n: u8) -> Option<(u8, u8)> {
    match n {
        b'0'..=b'9' => Some((n - b'0', 15)),
        b'a'..=b'f' => Some((n - b'a' + 10, 15)),
        b'A'..=b'F' => Some((n - b'A' + 10, 15)),
        b'?' => Some((0, 0)),
        _ => None,
    }
}

fn parse_pattern(s: &str) -> Option<Vec<(u8, u8)>> {
    let mut pattern = Vec::new();
    for token in s.split_whitespace() {
        let t = token.as_bytes();
        let byte = if t == b"?" {
            (0, 0)
        } else {
            if t.len() != 2 || pattern.len() >= PATTERN_LIMIT {
                return None;
            }
            let (hi, hi_mask) = nibble(t[0])?;
            let (lo, lo_mask) = nibble(t[1])?;
            (hi << 4 | lo, hi_mask << 4 | lo_mask)
        };
        pattern.push(byte);
        if pattern.len() > PATTERN_LIMIT {
            return None;
        }
    }
    (!pattern.is_empty()).then_some(pattern)
}

fn parse(text: &str) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    let mut current = Rule::default();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !current.pattern.is_empty() {
                rules.push(std::mem::take(&mut current));
            }
            current = Rule {
                name: name.into(),
                ..Rule::default()
            };
        } else if let Some((name, value)) = line.split_once('=') {
            if current.name.is_empty() {
                continue;
            }
            match name.trim().to_ascii_lowercase().as_str() {
                "signature" => {
                    current.pattern =
                        parse_pattern(value.split(';').next().unwrap_or("")).unwrap_or_default()
                }
                "ep_only" => {
                    current.entry_only = value
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("true")
                }
                _ => {}
            }
        }
        if rules.len() >= RULE_LIMIT {
            return Err("too many PEiD entries".into());
        }
    }
    if !current.pattern.is_empty() {
        rules.push(current);
    }
    if rules.is_empty() {
        return Err("no valid PEiD signatures".into());
    }
    Ok(rules)
}

fn matches(data: &[u8], pattern: &[(u8, u8)], at: usize) -> bool {
    data.get(at..)
        .and_then(|s| s.get(..pattern.len()))
        .is_some_and(|s| {
            s.iter()
                .zip(pattern)
                .all(|(byte, &(value, mask))| byte & mask == value)
        })
}

fn anchor(pattern: &[(u8, u8)]) -> (usize, Vec<u8>) {
    let mut best = (0, 0);
    let mut start = 0;
    for (i, &(_, mask)) in pattern.iter().enumerate() {
        if mask == 255 {
            if i + 1 - start > best.1 {
                best = (start, i + 1 - start);
            }
        } else {
            start = i + 1;
        }
    }
    (
        best.0,
        pattern[best.0..best.0 + best.1]
            .iter()
            .map(|p| p.0)
            .collect(),
    )
}

fn scan_parsed(
    data: &[u8],
    entry: Option<usize>,
    rules: Vec<Rule>,
) -> Result<Vec<PeidMatch>, String> {
    let mut hits = vec![None; rules.len()];
    let mut anchors = BTreeMap::<Vec<u8>, Vec<(usize, usize)>>::new();
    let mut checks = 0usize;
    for (id, rule) in rules.iter().enumerate() {
        if rule.entry_only {
            hits[id] = entry.filter(|&o| matches(data, &rule.pattern, o));
        } else {
            let (offset, fixed) = anchor(&rule.pattern);
            if fixed.is_empty() {
                if rule.pattern.len() > data.len() {
                    continue;
                }
                for at in 0..=data.len() - rule.pattern.len() {
                    checks += 1;
                    if checks > MAX_CHECKS {
                        return Err("PEiD candidate match limit exceeded".into());
                    }
                    if matches(data, &rule.pattern, at) {
                        hits[id] = Some(at);
                        break;
                    }
                }
            } else {
                anchors.entry(fixed).or_default().push((id, offset));
            }
        }
    }
    if !anchors.is_empty() {
        let matcher = AhoCorasick::new(anchors.keys()).map_err(|e| e.to_string())?;
        let groups: Vec<_> = anchors.values().collect();
        let mut remaining: usize = groups.iter().map(|g| g.len()).sum();
        for found in matcher.find_overlapping_iter(data) {
            for &(id, offset) in groups[found.pattern().as_usize()] {
                checks += 1;
                if checks > MAX_CHECKS {
                    return Err("PEiD candidate match limit exceeded".into());
                }
                if hits[id].is_some() {
                    continue;
                }
                if let Some(start) = found.start().checked_sub(offset) {
                    if matches(data, &rules[id].pattern, start) {
                        hits[id] = Some(start);
                        remaining -= 1;
                    }
                }
            }
            if remaining == 0 {
                break;
            }
        }
    }
    Ok(rules
        .into_iter()
        .zip(hits)
        .filter_map(|(rule, hit)| {
            hit.map(|offset| PeidMatch {
                name: rule.name,
                offset,
                entry_point_only: rule.entry_only,
            })
        })
        .collect())
}

pub fn scan(data: &[u8], entry: Option<usize>, db: &Path) -> Result<Vec<PeidMatch>, String> {
    let metadata = fs::metadata(db).map_err(|e| format!("{}: {e}", db.display()))?;
    if !metadata.is_file() || metadata.len() > 32 * 1024 * 1024 {
        return Err("PEiD database must be a regular file no larger than 32 MiB".into());
    }
    let bytes = fs::read(db).map_err(|e| format!("{}: {e}", db.display()))?;
    scan_parsed(data, entry, parse(&String::from_utf8_lossy(&bytes))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_entry_and_partial_nibbles() {
        let db = "[Global]\nsignature = A? BB 9?\nep_only = false\n[At entry]\nsignature=?? BB CC\nep_only=true";
        let result = scan_parsed(
            &[0xAA, 0xBB, 0x9E, 0, 0xBB, 0xCC],
            Some(3),
            parse(db).unwrap(),
        )
        .unwrap();
        assert_eq!(result.iter().map(|m| m.offset).collect::<Vec<_>>(), [0, 3]);
    }
    #[test]
    fn short_input_and_missing_entry_are_safe() {
        let db = "[Only]\nsignature = FF FF\nep_only = true";
        assert!(
            scan_parsed(&[0xFF], None, parse(db).unwrap())
                .unwrap()
                .is_empty()
        );
        assert!(
            scan_parsed(&[0xFF], Some(usize::MAX), parse(db).unwrap())
                .unwrap()
                .is_empty()
        );
    }
}
