//! File-to-grid semantics of XVisualization, including first-enabled region
//! precedence and the independent DATA highlight layer.
use super::{Color32, bp_data};
use std::ops::Range;

pub(super) const METHODS: [&str; 7] = [
    "None",
    "Entropy",
    "Gradient",
    "Zeros",
    "Zeros(Gradient)",
    "Text",
    "Text(Gradient)",
];
pub(super) const FLAGS: [bool; 7] = [true, true, false, true, true, false, false];
const REGIONS: [u32; 11] = [
    0x808000, 0x008b8b, 0xcd853f, 0x9acd32, 0x8fbc8f, 0xb03060, 0xf08080, 0xda70d6, 0xf0e68c,
    0x87ceeb, 0x7b68ee,
];
const HIGHLIGHTS: [u32; 7] = [
    0xdc143c, 0x0000ff, 0xa020f0, 0x00ff00, 0x7f007f, 0xff4500, 0x006400,
];

pub(super) fn initial_extent(len: u64) -> [usize; 2] {
    let pieces = (len / 0x300).min(100) as usize;
    if pieces > 3 {
        [pieces.max(10), (pieces * 2).max(10)]
    } else {
        [10, 10]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct Config {
    pub dims: [usize; 2],
    pub block: usize,
    pub flags: [bool; 7],
    pub pe: bool,
    pub mode: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            dims: [10, 10],
            block: 3,
            flags: FLAGS,
            pe: false,
            mode: 0,
        }
    }
}
impl Config {
    pub fn first_method(&self) -> usize {
        self.flags
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(i, &on)| on.then_some(i))
            .unwrap_or(0)
    }
}

#[derive(Clone)]
pub(super) struct Area {
    pub name: String,
    pub on: bool,
    pub color: Color32,
    pub blocks: Range<usize>,
}
impl Area {
    fn new(
        name: String,
        off: usize,
        size: usize,
        stride: f64,
        idx: usize,
        highlight: bool,
    ) -> Self {
        let first = if stride > 0. {
            (off as f64 / stride) as usize
        } else {
            0
        };
        let count = if stride > 0. {
            (size as f64 / stride).ceil() as usize
        } else {
            0
        };
        let palette = if highlight {
            HIGHLIGHTS.as_slice()
        } else {
            REGIONS.as_slice()
        };
        let rgb = palette[idx % palette.len()];
        Self {
            name,
            on: true,
            color: Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8),
            blocks: first..first.saturating_add(count),
        }
    }
}

pub(super) struct Grid {
    pub config: Config,
    pub cells: Vec<bp_data::Cell>,
    pub regions: Vec<Area>,
    pub highlights: Vec<Area>,
}

impl Grid {
    pub fn compute(data: &[u8], mut config: Config) -> Self {
        config.dims = config.dims.map(|n| n.clamp(1, 1000));
        config.block = config.block.clamp(1, 10);
        let [nx, ny] = config.dims;
        let cells = bp_data::tiles(data, nx, ny);
        let regions = if config.pe && config.mode == 0 {
            pe_regions(data, data.len() as f64 / cells.len() as f64)
        } else {
            Vec::new()
        };
        // The pinned XBinary and XPE HLTYPE_DATA masks are both empty.
        // Do not invent highlights for zeroes or printable strings.
        Self {
            config,
            cells,
            regions,
            highlights: Vec::new(),
        }
    }
    pub fn pixels(&self, method: usize) -> Vec<Color32> {
        // Only transition between areas at their boundaries. Scanning 96
        // section headers per tile is prohibitive on a 1000 x 1000 grid.
        let mut events = vec![];
        for (highlight, list) in [(false, &self.regions), (true, &self.highlights)] {
            for (i, area) in list.iter().enumerate() {
                if !area.on || area.blocks.is_empty() {
                    continue;
                }
                let key = (!highlight, i);
                events.push((area.blocks.start, true, key));
                events.push((area.blocks.end, false, key));
            }
        }
        events.sort_unstable();
        let mut active = std::collections::BTreeSet::<(bool, usize)>::new();
        let mut out = Vec::with_capacity(self.cells.len());
        let mut begin = 0;
        for (end, entering, key) in
            events
                .into_iter()
                .chain(std::iter::once((self.cells.len(), false, (true, 0))))
        {
            let end = end.min(self.cells.len());
            if end > begin {
                let (base, solid) = match active.first().copied() {
                    Some((true, i)) => (self.regions[i].color, false),
                    Some((false, i)) => (
                        self.highlights[i].color,
                        self.highlights[i].blocks.len() == 1,
                    ),
                    None => (Color32::from_gray(240), false),
                };
                if solid || method == 0 {
                    out.resize(end, base);
                } else {
                    out.extend(
                        self.cells[begin..end]
                            .iter()
                            .map(|c| darker(base, factor(c, method))),
                    );
                }
                begin = end;
            }
            if entering {
                active.insert(key);
            } else {
                active.remove(&key);
            }
        }
        out
    }
}
fn factor(c: &bp_data::Cell, method: usize) -> u32 {
    let value = match method {
        1 => c.entropy / 8.,
        2 => c.gradient,
        3 => {
            if c.zero == 1. {
                1.
            } else {
                0.
            }
        }
        4 => c.zero,
        5 => {
            if c.printable == 1. {
                1.
            } else {
                0.
            }
        }
        6 => c.printable,
        _ => 0.,
    };
    (100. + 200. * value) as u32
}
pub(super) fn darker(color: Color32, factor: u32) -> Color32 {
    // QColor::darker rescales HSV value in 16 bit space before converting
    // back to 8 bits. Both gray and saturated tile colors use this path.
    let channel =
        |v: u8| -> u8 { ((v as u32 * 257 * 100 / factor.max(1) + 128) / 257).min(255) as u8 };
    Color32::from_rgb(channel(color.r()), channel(color.g()), channel(color.b()))
}
fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..)?.get(..2)?.try_into().ok()?) as usize)
}
fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..)?.get(..4)?.try_into().ok()?) as usize)
}
fn section_name(name: &[u8], strings: Option<&[u8]>) -> String {
    let raw = name.split(|&v| v == 0).next().unwrap_or_default();
    let long = raw
        .strip_prefix(b"/")
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse::<usize>().ok())
        .and_then(|offset| strings?.get(offset..));
    long.unwrap_or(raw)
        .iter()
        .copied()
        .take(256)
        .take_while(|&v| v != 0)
        .map(char::from)
        .collect()
}
fn pe_regions(data: &[u8], stride: f64) -> Vec<Area> {
    let Some(pe) = u32_at(data, 0x3c).and_then(|p| data.get(p..)) else {
        return vec![];
    };
    if !data.starts_with(b"MZ") || !pe.starts_with(b"PE\0\0") {
        return vec![];
    }
    let Some(optional) = pe.get(24..) else {
        return vec![];
    };
    let optional_size = u16_at(pe, 20).unwrap_or_default();
    if optional_size < 64
        || optional_size > optional.len()
        || !matches!(u16_at(optional, 0), Some(0x10b | 0x20b))
    {
        return vec![];
    }
    let count = u16_at(pe, 6).unwrap_or_default().min(96);
    let align = match u32_at(optional, 36) {
        Some(n @ 1..=0x10000) => n,
        _ => 0x200,
    };
    let header = u32_at(optional, 60).unwrap_or_default().min(data.len());
    let mut list = vec![Area::new("Header".into(), 0, header, stride, 0, false)];
    let strings = u32_at(pe, 12)
        .filter(|&p| p != 0)
        .and_then(|ptr| ptr.checked_add(u32_at(pe, 16)?.checked_mul(18)?))
        .and_then(|offset| data.get(offset..))
        .and_then(|t| t.get(..u32_at(t, 0)?));
    let mut last = header;
    for (i, section) in optional[optional_size..]
        .chunks_exact(40)
        .take(count)
        .enumerate()
    {
        let off = u32_at(section, 20)
            .filter(|&n| n < data.len())
            .unwrap_or_default();
        let size = u32_at(section, 16)
            .unwrap_or_default()
            .min(data.len() - off);
        let start = off / align * align;
        let name = section_name(&section[..8], strings);
        let label = format!("Section ({}) [\"{}\"]", i + 1, name);
        list.push(Area::new(
            label,
            start,
            off + size - start,
            stride,
            i + 1,
            false,
        ));
        last = last.max(off + size);
    }
    if last < data.len() {
        list.push(Area::new(
            "Overlay".into(),
            last,
            data.len() - last,
            stride,
            list.len(),
            false,
        ));
    }
    list
}
