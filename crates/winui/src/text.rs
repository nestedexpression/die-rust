//! Single-line Windows labels rendered into an application-owned 32-bit DIB.
//! No window, screen DC, desktop pixels or files are read. Unsupported fonts
//! and oversized text are left to the cross-platform text renderer.
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::SIZE;
use windows_sys::Win32::Graphics::Gdi::*;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Face {
    Segoe,
    SegoeBold,
    Courier,
    CourierBold,
}

pub struct Label {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

struct Surface {
    dc: HDC,
    font: HFONT,
    bitmap: HBITMAP,
}
impl Drop for Surface {
    fn drop(&mut self) {
        // SAFETY: all non-null handles are owned here. Deleting the memory DC
        // first deselects both objects. No GDI handle escapes this module.
        unsafe {
            if !self.dc.is_null() {
                DeleteDC(self.dc);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
            if !self.font.is_null() {
                DeleteObject(self.font);
            }
        }
    }
}

// Kerning in QFontMetrics affects both centering and the distance between
// individual glyphs (e.g. "Type", "Version", "YARA"). Cache a small table of
// the current face's ASCII pairs, never font data from the inspected file.
type Kerning = std::collections::HashMap<(u16, u16), i32>;
thread_local! {
    static TABLES: std::cell::RefCell<std::collections::HashMap<(Face,i32), Kerning>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn advances(
    surface: &Surface,
    face: Face,
    height: i32,
    words: &[u16],
    size: &mut SIZE,
) -> Option<Vec<i32>> {
    if words.len() < 2
        || !words.iter().all(|&c| c < 128)
        || matches!(face, Face::Courier | Face::CourierBold)
    {
        return None;
    }
    let count = i32::try_from(words.len()).ok()?;
    TABLES.with(|storage| {
        let mut tables = storage.borrow_mut();
        if tables.len() > 24 {
            tables.clear();
        }
        let pairs = tables.entry((face, height)).or_insert_with(|| {
            // SAFETY: the live memory DC owns the selected font. The first
            // call asks only for the size, the second writes at most that many
            // initialized records. Ignore excessive or changing font data.
            unsafe {
                let n = GetKerningPairsW(surface.dc, 0, null_mut());
                if !(1..=65536).contains(&n) {
                    return Kerning::new();
                }
                let mut all = vec![KERNINGPAIR::default(); n as usize];
                let got = GetKerningPairsW(surface.dc, n, all.as_mut_ptr()).min(n);
                all[..got as usize]
                    .iter()
                    .filter(|pair| pair.wFirst < 128 && pair.wSecond < 128 && pair.iKernAmount != 0)
                    .map(|pair| ((pair.wFirst, pair.wSecond), pair.iKernAmount))
                    .collect()
            }
        });
        if !words.windows(2).any(|p| pairs.contains_key(&(p[0], p[1]))) {
            return None;
        }
        let mut extents = vec![0i32; words.len()];
        let mut measured = SIZE::default();
        // SAFETY: words and extents each hold exactly count entries. GDI
        // writes cumulative advances, converted below to per-code-unit deltas.
        if unsafe {
            GetTextExtentExPointW(
                surface.dc,
                words.as_ptr(),
                count,
                i32::MAX,
                null_mut(),
                extents.as_mut_ptr(),
                &mut measured,
            )
        } == 0
        {
            return None;
        }
        let mut prev = 0;
        let mut width = 0i32;
        for (i, total) in extents.iter_mut().enumerate() {
            let advance = total.checked_sub(prev)?;
            prev = *total;
            let kern = words
                .get(i + 1)
                .and_then(|next| pairs.get(&(words[i], *next)))
                .copied()
                .unwrap_or(0);
            *total = advance.checked_add(kern)?;
            if *total < 0 {
                return None;
            }
            width = width.checked_add(*total)?;
        }
        if !(1..=4096).contains(&width) {
            return None;
        }
        size.cx = width;
        Some(extents)
    })
}

fn color_ref([r, g, b]: [u8; 3]) -> u32 {
    u32::from_le_bytes([r, g, b, 0])
}

struct GlyphRun {
    surface: Surface,
    input: Vec<u16>,
    offsets: Option<Vec<i32>>,
    size: SIZE,
}

// Measure and render with the same metrics. In particular a measurement
// must not allocate a bitmap/texture for each candidate elision prefix.
fn shape(text: &str, face: Face, pixels: i32) -> Option<GlyphRun> {
    if text.is_empty()
        || text.len() > 4096
        || !(6..=72).contains(&pixels)
        || text.chars().any(|c| c.is_control())
    {
        return None;
    }
    let input: Vec<u16> = text.encode_utf16().collect();
    let n = i32::try_from(input.len()).ok()?;
    let name = match face {
        Face::Courier | Face::CourierBold => windows_sys::core::w!("Courier New"),
        _ => windows_sys::core::w!("Segoe UI"),
    };
    let weight = if matches!(face, Face::SegoeBold | Face::CourierBold) {
        FW_BOLD
    } else {
        FW_NORMAL
    };
    // SAFETY: the UTF-16 name is nul terminated, the input string has exactly
    // n code units and stays alive for the measurement. The memory DC
    // and selected font are checked before use and scoped by Drop.
    unsafe {
        let mut surface = Surface {
            dc: CreateCompatibleDC(null_mut()),
            font: null_mut(),
            bitmap: null_mut(),
        };
        let dc = surface.dc;
        if dc.is_null() {
            return None;
        }
        surface.font = CreateFontW(
            -pixels,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET.into(),
            0,
            0,
            CLEARTYPE_QUALITY.into(),
            0,
            name,
        );
        if surface.font.is_null() || SelectObject(dc, surface.font).is_null() {
            return None;
        }
        let mut size = SIZE::default();
        if GetTextExtentPoint32W(dc, input.as_ptr(), n, &mut size) == 0
            || !(1..=4096).contains(&size.cx)
            || !(1..=128).contains(&size.cy)
        {
            return None;
        }
        let offsets = advances(&surface, face, pixels, &input, &mut size);
        Some(GlyphRun {
            surface,
            input,
            offsets,
            size,
        })
    }
}

pub fn measure(text: &str, face: Face, pixels: i32) -> Option<[usize; 2]> {
    let run = shape(text, face, pixels)?;
    Some([run.size.cx as usize, run.size.cy as usize])
}

/// RGB subpixel coverage only makes sense against a known background. Pixels
/// with no ink are returned fully transparent so the UI can draw gradients,
/// hover/focus frames and selection behind the glyphs.
pub fn render(text: &str, face: Face, pixels: i32, fg: [u8; 3], bg: [u8; 3]) -> Option<Label> {
    let GlyphRun {
        mut surface,
        input,
        offsets,
        size,
    } = shape(text, face, pixels)?;
    let n = i32::try_from(input.len()).ok()?;
    let dc = surface.dc;
    // SAFETY: shape validated the bounded extent and input lengths and
    // selected a checked font into our private DC. The input, advances,
    // bitmap and DC all stay alive through the final GdiFlush.
    unsafe {
        let width = size.cx as usize;
        let height = size.cy as usize;
        // A 32-bit BI_RGB image has width*4-byte scanlines, already DWORD
        // aligned. Negative height selects top-down order.
        let len = width * height * 4;
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size.cx,
                biHeight: -size.cy,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = null_mut();
        surface.bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if surface.bitmap.is_null() || bits.is_null() || SelectObject(dc, surface.bitmap).is_null()
        {
            return None;
        }
        // Initialize even the unused high byte before reading the backing
        // store as bytes. New memory DCs use OPAQUE text background mode.
        std::ptr::write_bytes(bits.cast::<u8>(), 0, len);
        if SetBkColor(dc, color_ref(bg)) == u32::MAX
            || SetTextColor(dc, color_ref(fg)) == u32::MAX
            || match &offsets {
                Some(dx) => ExtTextOutW(
                    dc,
                    0,
                    0,
                    0,
                    std::ptr::null(),
                    input.as_ptr(),
                    n as u32,
                    dx.as_ptr(),
                ),
                None => TextOutW(dc, 0, 0, input.as_ptr(), n),
            } == 0
            || GdiFlush() == 0
        {
            return None;
        }
        // SAFETY: fixed-size DIB, byte count checked above, GDI access has
        // finished; copy prior to releasing its owning bitmap.
        let mut rgba = std::slice::from_raw_parts(bits.cast::<u8>(), len).to_vec();
        for px in rgba.chunks_exact_mut(4) {
            px.swap(0, 2);
            px[3] = if px[..3] == bg { 0 } else { 255 };
        }
        Some(Label {
            width,
            height,
            rgba,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_only_labels_have_ink_and_transparent_background() {
        for face in [Face::Segoe, Face::SegoeBold, Face::Courier] {
            let label = render("File name", face, 12, [0; 3], [240; 3]).unwrap();
            assert_eq!(label.rgba.len(), label.width * label.height * 4);
            assert!(label.rgba.chunks_exact(4).any(|p| p[3] == 255));
            assert!(label.rgba.chunks_exact(4).any(|p| p[3] == 0));
        }
    }
    #[test]
    fn glyph_measurement_matches_courier_segoe_and_kerning() {
        for (face, value) in [
            (Face::Courier, "Vault \u{410}\u{411}\u{412} \u{2026}"),
            (Face::Segoe, "Type"),
            (Face::SegoeBold, "00400000"),
        ] {
            for pixels in [12, 13, 16, 18, 24] {
                let metrics = measure(value, face, pixels).unwrap();
                let bitmap = render(value, face, pixels, [0; 3], [255; 3]).unwrap();
                assert_eq!(metrics, [bitmap.width, bitmap.height]);
            }
        }
        let pitch = measure("M", Face::Courier, 13).unwrap()[0];
        assert_eq!(
            measure("AB\u{410}\u{411}", Face::Courier, 13).unwrap()[0],
            pitch * 4
        );
    }
    #[test]
    fn large_or_multiline_strings_are_declined() {
        for value in ["".to_owned(), "Line\nbreak".to_owned(), "A".repeat(8192)] {
            assert!(render(&value, Face::Segoe, 12, [0; 3], [255; 3]).is_none());
        }
    }
}
