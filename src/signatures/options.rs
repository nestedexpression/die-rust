//! DiE 4.1 selects tags from _metadata/<group>.txt, keyed by filename.
use super::{SignatureOptions, plain, source};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::Path,
};

#[derive(Default)]
pub(super) struct TagFilter {
    included: HashSet<String>,
    excluded: HashSet<String>,
    tags: HashMap<String, HashSet<String>>,
}

fn normalized_tags(raw: &[String]) -> HashSet<String> {
    raw.iter()
        .flat_map(|x| x.split(';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

impl TagFilter {
    pub(super) fn load(db: &Path, group: &str, options: &SignatureOptions) -> io::Result<Self> {
        let mut f = Self {
            included: normalized_tags(&options.include_tags),
            excluded: normalized_tags(&options.exclude_tags),
            ..Self::default()
        };
        if options.extra {
            f.included.insert("extra".into());
        }
        if f.included.is_empty() && f.excluded.is_empty() {
            return Ok(f);
        }
        let dir = db.join("_metadata");
        if !dir.try_exists()? {
            return Ok(f);
        }
        plain(&dir, true)?;
        let p = dir.join(format!("{group}.txt"));
        if p.try_exists()? {
            f.add(&source(&p)?);
        }
        Ok(f)
    }
    fn add(&mut self, text: &str) {
        for line in text.lines() {
            let Some((name, tags)) = line.rsplit_once('#') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || name.contains(['/', '\\']) {
                continue;
            }
            let stored = self.tags.entry(name.to_lowercase()).or_default();
            stored.extend(
                tags.split([';', ','])
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_lowercase),
            );
        }
    }
    pub(super) fn allows(&self, p: &Path, options: &SignatureOptions) -> bool {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        let prefix = name.split('.').next().unwrap_or("");
        if (!options.deep && matches!(prefix, "ds" | "ep"))
            || (!options.heuristic && prefix == "heur")
        {
            return false;
        }
        let Some(tags) = self.tags.get(&name) else {
            return self.included.is_empty();
        };
        self.excluded.is_disjoint(tags)
            && (self.included.is_empty() || !self.included.is_disjoint(tags))
    }
}
/// XScanEngine::typeToPrio orders result categories independently of the
/// script evaluation order, preserving emission order among equal priorities.
pub(super) fn type_priority(kind: &str) -> u16 {
    match kind.to_ascii_lowercase().replace(['~', '!'], "").as_str() {
        "operation system" | "virtual machine" => 10,
        "format" => 12,
        "platform" | "dos extender" => 14,
        "linker" => 20,
        "compiler" => 30,
        "language" => 40,
        "library" => 50,
        "tool" | "pe tool" | "sign tool" | "apk tool" => 60,
        "protector" | "cryptor" | "crypter" | "virus" | "malware" | "trojan" | "corrupted data"
        | "personal data" | "author" => 70,
        ".net obfuscator" | "apk obfuscator" | "jar obfuscator" => 80,
        "dongle protection" | "protection" => 90,
        "packer" | ".net compressor" => 100,
        "joiner" => 110,
        "sfx" | "installer" => 120,
        "debug data" => 200,
        _ => 1000,
    }
}
pub(super) fn wrapper(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "protector"
            | "apk obfuscator"
            | "jar obfuscator"
            | ".net obfuscator"
            | ".net compressor"
            | "dongle protection"
            | "joiner"
            | "packer"
            | "protection"
            | "crypter"
            | "cryptor"
            | "installer"
            | "sfx"
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filters_use_last_hash_and_prefer_exclusions() {
        let mut f = TagFilter::default();
        f.add("archive_A#B.2.sg# EXTRA;BUILD, tool \n");
        let o = SignatureOptions::default();
        let rule = Path::new("ARCHIVE_A#b.2.sg");
        f.included = normalized_tags(&[" source ; Extra".into()]);
        assert!(f.allows(rule, &o));
        assert!(!f.allows(Path::new("no_tags.sg"), &o));
        f.excluded.insert("tool".into());
        assert!(!f.allows(rule, &o));
    }
    #[test]
    fn rule_prefixes_require_their_scan_modes() {
        let f = TagFilter::default();
        let mut o = SignatureOptions::default();
        for n in ["DS.name.1.sg", "Ep.sample.4.sg", "HEUR.present.1.sg"] {
            assert!(!f.allows(Path::new(n), &o));
        }
        o.deep = true;
        o.heuristic = true;
        assert!(f.allows(Path::new("HEUR.test.sg"), &o));
        assert!(f.allows(Path::new("EP.sample.4.sg"), &o));
    }
}
