//! Headless layout verification. No window manager, desktop capture, graphics
//! driver or external process is used. Set STRATA_GUI_PREVIEWS=1 for local PNGs.
use super::*;
use eframe::egui::{
    self, Pos2, Rect,
    epaint::{ImageData, Primitive, Shape},
};
use eframe::icon_data::IconDataExt;
use std::collections::HashMap;

fn input(w: f32, h: f32) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(w, h))),
        ..Default::default()
    }
}

pub(crate) fn render_png(
    ctx: &egui::Context,
    output: egui::FullOutput,
    w: usize,
    h: usize,
    name: &str,
) {
    if std::env::var("STRATA_GUI_PREVIEWS").as_deref() != Ok("1") {
        return;
    }
    let mut textures = HashMap::new();
    for (id, delta) in output.textures_delta.set {
        let [tw, th] = delta.image.size();
        let pixels = match delta.image {
            ImageData::Color(c) => c.pixels.clone(),
            ImageData::Font(f) => f.srgba_pixels(None).collect(),
        };
        textures.insert(id, (tw, th, pixels));
    }
    let mut rgba = vec![255u8; w * h * 4];
    let cross = |a: Pos2, b: Pos2, c: Pos2| (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
    for clipped in ctx.tessellate(output.shapes, output.pixels_per_point) {
        let Primitive::Mesh(mesh) = clipped.primitive else {
            continue;
        };
        let Some((tw, th, tex)) = textures.get(&mesh.texture_id) else {
            continue;
        };
        for tri in mesh.indices.chunks_exact(3) {
            let va = mesh.vertices[tri[0] as usize];
            let vb = mesh.vertices[tri[1] as usize];
            let vc = mesh.vertices[tri[2] as usize];
            let (a, b, c) = (va.pos, vb.pos, vc.pos);
            let area = cross(a, b, c);
            if area.abs() < 0.0001 {
                continue;
            }
            let bounds =
                Rect::from_min_max(a.min(b).min(c), a.max(b).max(c)).intersect(clipped.clip_rect);
            let ca = va.color.to_array();
            let cb = vb.color.to_array();
            let cc = vc.color.to_array();
            for y in bounds.top().max(0.).floor() as usize..(bounds.bottom().ceil() as usize).min(h)
            {
                for x in
                    bounds.left().max(0.).floor() as usize..(bounds.right().ceil() as usize).min(w)
                {
                    let p = egui::pos2(x as f32 + 0.5, y as f32 + 0.5);
                    let u = cross(b, c, p) / area;
                    let v = cross(c, a, p) / area;
                    let z = 1. - u - v;
                    if u < -0.0001 || v < -0.0001 || z < -0.0001 {
                        continue;
                    }
                    let tx = ((va.uv.x * u + vb.uv.x * v + vc.uv.x * z) * *tw as f32) as usize;
                    let ty = ((va.uv.y * u + vb.uv.y * v + vc.uv.y * z) * *th as f32) as usize;
                    let px = tex[ty.min(th - 1) * tw + tx.min(tw - 1)].to_array();
                    let color = |k: usize| {
                        px[k] as f32 * (u * ca[k] as f32 + v * cb[k] as f32 + z * cc[k] as f32)
                            / 255.
                    };
                    let alpha = color(3) / 255.;
                    for k in 0..3 {
                        let dst = &mut rgba[4 * (y * w + x) + k];
                        *dst = (color(k) + *dst as f32 * (1. - alpha))
                            .round()
                            .clamp(0., 255.) as u8;
                    }
                }
            }
        }
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/gui-check");
    std::fs::create_dir_all(&path).unwrap();
    let data = egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
    .to_png_bytes()
    .unwrap();
    std::fs::write(path.join(format!("{name}.png")), data).unwrap();
}

#[test]
fn original_geometry_and_control_order() {
    for (width, height, advanced, name) in [
        (942, 500, false, "startup"),
        (942, 500, true, "advanced"),
        (720, 500, true, "minimum"),
        (1130, 700, true, "large"),
    ] {
        let ctx = egui::Context::default();
        let mut app = Inspector::new(&ctx, None);
        app.classic.advanced = advanced;
        if advanced {
            // A real, local PE (this test executable), inspected only as data.
            let flags = Flags {
                analysis: false,
                yara: false,
                signatures: false,
                peid: false,
                ..Default::default()
            };
            let mut r = Report::from_file(std::env::current_exe().unwrap(), flags).unwrap();
            app.path = "binaryfacet-gui.test.exe".into();
            r.flags.signatures = true;
            r.value["signatures"] = serde_json::json!([
                {"kind":"Operation system","name":"Windows","version":"10","options":"AMD64, 64-bit, Console","rule":"test"},
                {"kind":"Language","name":"Rust","version":"","options":"","rule":"test"}
            ]);
            app.report = Some(Box::new(r));
        }
        let output = ctx.run(input(width as f32, height as f32), |ctx| app.draw(ctx));
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|s| {
                if let Shape::Text(t) = &s.shape {
                    Some((t.galley.text(), t.pos))
                } else {
                    None
                }
            })
            .collect();
        let pos = |label: &str| {
            labels
                .iter()
                .find(|(t, _)| *t == label)
                .map(|p| p.1)
                .unwrap_or_else(|| panic!("Missing {label} in {name}: {labels:?}"))
        };
        let order = |list: &[&str], vertical: bool| {
            for pair in list.windows(2) {
                let a = pos(pair[0]);
                let b = pos(pair[1]);
                assert!(
                    if vertical { a.y < b.y } else { a.x < b.x },
                    "Wrong order in {name}: {pair:?} at {a:?}, {b:?}"
                );
            }
        };
        order(&["File name", "File type", "Scan", "Directory"], true);
        order(&["File type", "File size", "Advanced"], false);
        order(
            &[
                "Advanced",
                "Update database",
                "Shortcuts",
                "Options",
                "About",
                "Exit",
            ],
            true,
        );
        order(
            &["Scan", "Endianness", "Mode", "Architecture", "Type"],
            false,
        );
        order(
            &["Flags", "Database", "Include tags", "Exclude tags"],
            false,
        );
        order(&["Directory", "Log"], false);
        if advanced {
            order(
                &["File type", "File size", "Base address", "Entry point"],
                false,
            );
            order(
                &[
                    "File info",
                    "Memory map",
                    "Disasm",
                    "Hex",
                    "Strings",
                    "Signatures",
                    "VirusTotal",
                ],
                false,
            );
            order(
                &[
                    "MIME",
                    "Visualization",
                    "Search",
                    "Hash",
                    "Entropy",
                    "Extractor",
                    "YARA",
                ],
                false,
            );
            order(&["Advanced", "Demangle", "Update database"], true);
            #[cfg(windows)]
            {
                order(
                    &[
                        "PE",
                        "Export",
                        "Import",
                        "Resources",
                        ".NET",
                        "TLS",
                        "Overlay",
                    ],
                    false,
                );
                order(&["Sections", "Time date stamp", "Size of image"], false);
                assert!(pos("Language: Rust").y < pos("Flags").y);
            }
        } else {
            for removed in [
                "Demangle",
                "File info",
                "Base address",
                "Entry point",
                "Overview",
                "Settings",
                "STATIC FILE INSPECTOR",
            ] {
                assert!(
                    !labels.iter().any(|(s, _)| *s == removed),
                    "{removed} should be hidden at startup"
                );
            }
        }
        assert!(pos("Exit").y < height as f32);
        render_png(&ctx, output, width, height, name);
    }
}

#[test]
fn symbols_and_dates() {
    assert_eq!(dialogs::demangle("_Z3foov", 1), "foo()");
    assert_eq!(
        dialogs::demangle("_ZN4test4main17h0123456789abcdefE", 2),
        "test::main"
    );
    assert_eq!(advanced::timestamp(0), "1970-01-01 00:00:00");
    assert_eq!(advanced::timestamp(951782400), "2000-02-29 00:00:00");
    assert_eq!(advanced::timestamp(u32::MAX as u64), "2106-02-07 06:28:15");
}
