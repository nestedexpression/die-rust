//! Runtime preferences owned by this application. No DiE settings or global
//! environment are imported into the scanner. User secrets never enter JSON.
use super::*;
use egui::{Context, FontFamily, FontId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const DB_URL: &str = "https://github.com/horsicq/Detect-It-Easy/releases/tag/db";
pub(crate) const INFO_URL: &str = "https://github.com/horsicq/XInfoDB/releases/tag/info";
pub(crate) const ROLES: [&str; 6] = [
    "Controls",
    "Table views",
    "Tree views",
    "Hex",
    "Disasm",
    "Text editors",
];
pub(crate) const FACE_NAMES: [&str; 8] = [
    "Segoe UI",
    "Courier New",
    "Consolas",
    "Arial",
    "Tahoma",
    "Verdana",
    "Lucida Console",
    "Times New Roman",
];
pub(crate) const FACE_FILES: [&str; 8] = [
    "segoeui.ttf",
    "cour.ttf",
    "consola.ttf",
    "arial.ttf",
    "tahoma.ttf",
    "verdana.ttf",
    "lucon.ttf",
    "times.ttf",
];
pub(crate) const READ_SIZES: [usize; 11] = [
    0, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288,
];
pub(crate) const FILE_SIZES: [usize; 14] = [
    0,
    1 << 20,
    2 << 20,
    4 << 20,
    8 << 20,
    16 << 20,
    32 << 20,
    64 << 20,
    128 << 20,
    256 << 20,
    512 << 20,
    1 << 30,
    2 << 30,
    4 << 30,
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Face {
    pub family: usize,
    pub points: u8,
}
impl Face {
    pub fn qt(self) -> String {
        format!(
            "{},{},-1,5,50,0,0,0,0,0",
            FACE_NAMES[self.family.min(FACE_NAMES.len() - 1)],
            self.points
        )
    }
    pub fn id(self) -> FontId {
        let family = match self.family {
            0 => FontFamily::Proportional,
            1 => FontFamily::Monospace,
            i => FontFamily::Name(FACE_NAMES[i.min(FACE_NAMES.len() - 1)].into()),
        };
        FontId::new(
            (f32::from(self.points.clamp(6, 24)) * 96. / 72.).round(),
            family,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct Preferences {
    pub single: bool,
    pub save_backup: bool,
    pub read_buffer: usize,
    pub file_buffer: usize,
    pub sse2: bool,
    pub avx2: bool,
    pub cache: bool,
    pub profiling: bool,
    pub hex_colons: bool,
    pub disasm_colons: bool,
    pub disasm_syntax: String,
    pub disasm_uppercase: bool,
    pub disasm_highlight: bool,
    pub db_update_url: String,
    pub yara_update_url: String,
    pub info_update_url: String,
    pub signature_dir: Option<PathBuf>,
    pub info_dir: Option<PathBuf>,
    pub language: String,
    pub fonts: [Face; 6],
    pub scan_colors: BTreeMap<String, [u8; 3]>,
    pub disasm_colors: BTreeMap<String, [u8; 3]>,
    #[serde(skip)]
    pub vt_api_key: String,
}
impl Default for Preferences {
    fn default() -> Self {
        let standard = Face {
            family: 0,
            points: 9,
        };
        let fixed = Face {
            family: 1,
            points: 10,
        };
        Self {
            single: false,
            save_backup: true,
            read_buffer: 8192,
            file_buffer: 2 * 1024 * 1024,
            sse2: true,
            avx2: true,
            cache: false,
            profiling: false,
            hex_colons: true,
            disasm_colons: true,
            disasm_syntax: "Default".into(),
            disasm_uppercase: false,
            disasm_highlight: true,
            db_update_url: DB_URL.into(),
            yara_update_url: DB_URL.into(),
            info_update_url: INFO_URL.into(),
            signature_dir: None,
            info_dir: None,
            language: "System".into(),
            fonts: [standard, fixed, standard, fixed, fixed, fixed],
            scan_colors: BTreeMap::new(),
            disasm_colors: BTreeMap::new(),
            vt_api_key: String::new(),
        }
    }
}
impl Preferences {
    pub fn worker_settings(&self) -> model::WorkerSettings {
        model::WorkerSettings {
            chunk: self.file_buffer,
            read: self.read_buffer,
            cache: self.cache,
            profiling: self.profiling,
            sse2: self.sse2,
            avx2: self.avx2,
        }
    }
    pub fn sanitize(&mut self) {
        if !READ_SIZES.contains(&self.read_buffer) {
            self.read_buffer = 8192;
        }
        if !FILE_SIZES.contains(&self.file_buffer) {
            self.file_buffer = 2097152;
        }
        for face in &mut self.fonts {
            face.family = face.family.min(FACE_NAMES.len() - 1);
            face.points = face.points.clamp(6, 24);
        }
        if !matches!(self.disasm_syntax.as_str(), "Default" | "Intel" | "AT&T") {
            self.disasm_syntax = "Default".into();
        }
        if !matches!(self.language.as_str(), "System" | "English") {
            self.language = "System".into();
        }
        for (url, default) in [
            (&mut self.db_update_url, DB_URL),
            (&mut self.yara_update_url, DB_URL),
            (&mut self.info_update_url, INFO_URL),
        ] {
            if url.len() > 2048 || url.chars().any(char::is_control) || !url.starts_with("https://")
            {
                *url = default.into();
            }
        }
        for path in [&mut self.signature_dir, &mut self.info_dir] {
            if path
                .as_deref()
                .is_some_and(|p| !super::profile::local_absolute(p))
            {
                *path = None;
            }
        }
        for colors in [&mut self.scan_colors, &mut self.disasm_colors] {
            colors.retain(|key, _| key.len() <= 72 && !key.chars().any(char::is_control));
            if colors.len() > 128 {
                colors.clear();
            }
        }
    }
    pub fn font(&self, index: usize) -> FontId {
        self.fonts[index.min(5)].id()
    }
    pub fn configure(&self, ctx: &Context) {
        let controls = self.font(0);
        let fixed = self.font(5);
        // Keep the installed Windows faces local and load only those in use.
        let mut definitions = egui::FontDefinitions::default();
        for index in 0..FACE_NAMES.len() {
            if index > 1 && !self.fonts.iter().any(|f| f.family == index) {
                continue;
            }
            let family = Face {
                family: index,
                points: 9,
            }
            .id()
            .family;
            let name = FACE_NAMES[index].to_owned();
            let mono = matches!(index, 1 | 2 | 6);
            let mut list = definitions.families[&if mono {
                FontFamily::Monospace
            } else {
                FontFamily::Proportional
            }]
                .clone();
            if let Some(bytes) = installed_face(FACE_FILES[index]) {
                definitions
                    .font_data
                    .insert(name.clone(), egui::FontData::from_owned(bytes).into());
                list.insert(0, name);
            }
            definitions.families.insert(family, list);
        }
        if let Some(bytes) = installed_face("segoeuib.ttf") {
            definitions.font_data.insert(
                "Segoe UI Bold".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            definitions.families.insert(
                FontFamily::Name("qt-bold".into()),
                vec!["Segoe UI Bold".into()],
            );
        }
        ctx.set_fonts(definitions);
        ctx.style_mut(|style| {
            for kind in [egui::TextStyle::Body, egui::TextStyle::Button] {
                style.text_styles.insert(kind, controls.clone());
            }
            style.text_styles.insert(egui::TextStyle::Monospace, fixed);
        });
    }
}
pub(crate) fn installed_face(file: &str) -> Option<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        let dir = PathBuf::from(std::env::var_os("WINDIR")?).join("Fonts");
        std::fs::read(dir.join(file)).ok()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = file;
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preferences_roundtrip_without_secret() {
        let mut p = Preferences {
            save_backup: false,
            profiling: true,
            disasm_uppercase: true,
            vt_api_key: "nonsecret-test-sentinel".into(),
            ..Default::default()
        };
        p.fonts[3] = Face {
            family: 2,
            points: 12,
        };
        let serialized = serde_json::to_string(&p).unwrap();
        assert!(!serialized.contains("sentinel"));
        let saved: Preferences = serde_json::from_str(&serialized).unwrap();
        p.vt_api_key.clear();
        assert_eq!(saved, p);
        assert_eq!(saved.fonts[3].qt(), "Consolas,12,-1,5,50,0,0,0,0,0");
    }
}
