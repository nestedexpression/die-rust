//! Font fallback is deliberately retained for other platforms, unsupported
//! user-configured fonts, high zoom factors and multiline labels.
#![cfg_attr(test, allow(dead_code))]
use super::{Color32, FontId, egui};
use std::collections::{HashMap, VecDeque};
use strata_winui::text::{self, Face};

const MAX_LABELS: usize = 512;
const MAX_PIXEL_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Backdrop {
    Button,
    Header(u8),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    value: String,
    font: Face,
    height: i32,
    color: [u8; 3],
    background: [u8; 3],
    gradient: Option<(i32, Backdrop)>,
}
#[derive(Clone, Default)]
struct Labels {
    values: HashMap<Key, egui::TextureHandle>,
    order: VecDeque<Key>,
    bytes: usize,
}

fn native_face(font: &FontId) -> Option<Face> {
    Some(match &font.family {
        egui::FontFamily::Proportional => Face::Segoe,
        egui::FontFamily::Monospace => Face::Courier,
        egui::FontFamily::Name(name) if name.as_ref() == "qt-bold" => Face::SegoeBold,
        _ => return None,
    })
}

pub(super) fn measure(ctx: &egui::Context, value: &str, font: &FontId) -> Option<f32> {
    let face = native_face(font)?;
    let scale = ctx.pixels_per_point();
    let height = (font.size * scale).round() as i32;
    if face == Face::Courier && value.chars().all(super::fixed_pitch_glyph) {
        let id = egui::Id::new(("win32-pitch", height));
        let width = if let Some(px) = ctx.data(|s| s.get_temp::<usize>(id)) {
            px
        } else {
            let px = text::measure("M", face, height)?[0];
            ctx.data_mut(|s| s.insert_temp(id, px));
            px
        };
        return Some((value.chars().count() * width) as f32 / scale);
    }
    if value.len() > 4096 {
        return None;
    }
    text::measure(value, face, height).map(|[width, _]| width as f32 / scale)
}

fn rgb(color: Color32) -> [u8; 3] {
    [color.r(), color.g(), color.b()]
}

fn bitmap(ctx: &egui::Context, key: Key) -> Option<egui::TextureHandle> {
    let store = egui::Id::new("win32-static-labels");
    if let Some(texture) = ctx.data_mut(|state| {
        let cache = state.get_temp_mut_or_default::<Labels>(store);
        cache.values.get(&key).cloned()
    }) {
        return Some(texture);
    }
    let mut image = text::render(
        &key.value,
        key.font,
        key.height,
        key.color,
        if key.gradient.is_some() {
            [255; 3]
        } else {
            key.background
        },
    )?;
    if image.width > ctx.input(|i| i.max_texture_side) {
        return None;
    }
    if let Some((height, backdrop)) = key.gradient {
        // GDI on a white DIB measures the per-channel coverage of the glyphs;
        // composite this against the *current* Fusion button or section gradient.
        for (row, line) in image.rgba.chunks_exact_mut(image.width * 4).enumerate() {
            let y = row as i32 + (height - image.height as i32 + 1) / 2;
            let luma = match backdrop {
                Backdrop::Button => super::button_gray(y, height),
                Backdrop::Header(lines) => {
                    let shades = super::header_shades(lines as usize);
                    let n = (y * (lines as i32) / height.max(1)).clamp(0, lines as i32 - 1);
                    shades[n as usize]
                }
            } as u16;
            for pixel in line.chunks_exact_mut(4).filter(|px| px[3] != 0) {
                for (channel, &ink) in pixel[..3].iter_mut().zip(&key.color) {
                    let delta = 255 - ink as u16;
                    if delta != 0 {
                        let amount = (*channel as u16).saturating_sub(ink as u16);
                        *channel = (ink as u16
                            + (amount * luma.saturating_sub(ink as u16) + delta / 2) / delta)
                            as u8;
                    }
                }
            }
        }
    }
    let size = image.rgba.len();
    let data = egui::ColorImage::from_rgba_unmultiplied([image.width, image.height], &image.rgba);
    let handle = ctx.load_texture("Windows label", data, egui::TextureOptions::NEAREST);
    ctx.data_mut(|state| {
        let cache = state.get_temp_mut_or_default::<Labels>(store);
        while cache.values.len() >= MAX_LABELS || cache.bytes + size > MAX_PIXEL_BYTES {
            let Some(removed) = cache.order.pop_front() else {
                break;
            };
            if let Some(texture) = cache.values.remove(&removed) {
                cache.bytes = cache.bytes.saturating_sub(texture.byte_size());
            }
        }
        cache.order.push_back(key.clone());
        cache.bytes += size;
        cache.values.insert(key, handle.clone());
    });
    Some(handle)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw(
    p: &egui::Painter,
    at: egui::Pos2,
    align: egui::Align2,
    value: &str,
    font: &FontId,
    ink: Color32,
    bg: Color32,
    gradient: Option<(f32, Backdrop)>,
) -> bool {
    if value.is_empty() {
        return true;
    }
    if ink.a() != 255 || bg.a() != 255 || value.len() > 4096 {
        return false;
    }
    let Some(face) = native_face(font) else {
        return false;
    };
    let ctx = p.ctx();
    let scale = ctx.pixels_per_point();
    let Some(texture) = bitmap(
        ctx,
        Key {
            value: value.to_owned(),
            font: face,
            height: (font.size * scale).round() as i32,
            color: rgb(ink),
            background: rgb(bg),
            gradient: gradient.map(|(h, backdrop)| ((h * scale).round() as i32, backdrop)),
        },
    ) else {
        return false;
    };
    // Place on device pixel boundaries: the RGB samples are subpixel coverage,
    // not scalable artwork. Fractional screen DPI is handled in the font size.
    let size = texture.size_vec2();
    let origin = align.anchor_size(at * scale, size).min;
    let origin = egui::pos2(origin.x.floor(), origin.y.ceil()) / scale;
    p.image(
        texture.id(),
        egui::Rect::from_min_size(origin, size / scale),
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
        Color32::WHITE,
    );
    true
}
