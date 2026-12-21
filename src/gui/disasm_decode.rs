//! Decode just the visible, file-backed rows. The capped window caches bytes,
//! not JSON report text. A row is never allowed to span two mapped regions.
use super::*;
use iced_x86::{Decoder, DecoderOptions, OpKind, Register};
use binaryfacet::disassembly::capstone_rows;

const CACHE: u64 = 128 * 1024;
const LOOKBACK: u64 = 80;
#[derive(Clone, Debug)]
pub(super) struct Window {
    at: u64,
    bytes: Arc<Vec<u8>>,
}
impl Default for Window {
    fn default() -> Self {
        Self {
            at: 0,
            bytes: Arc::new(Vec::new()),
        }
    }
}
impl Window {
    pub fn from<'a>(&'a mut self, r: &Report, off: u64, need: usize) -> Result<&'a [u8], String> {
        if off > r.stamp.len {
            return Err("Offset is outside the input.".into());
        }
        let n = (r.stamp.len - off).min(need as u64);
        if off < self.at || off + n > self.at + self.bytes.len() as u64 {
            let at = off
                .saturating_sub(CACHE / 4)
                .min(r.stamp.len.saturating_sub(CACHE));
            self.bytes = Arc::new(checked_bytes(r, at, CACHE as usize)?);
            self.at = at;
        }
        let start = (off - self.at) as usize;
        self.bytes
            .get(start..start + n as usize)
            .ok_or("Input changed. Reload the file.".into())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub off: u64,
    pub addr: Option<u64>,
    pub len: u64,
    pub hex: String,
    pub code: String,
    pub target: Option<u64>,
    pub branch: bool,
    pub conditional: bool,
}
impl Row {
    pub fn last(&self) -> u64 {
        self.off + self.len - 1
    }
}
fn reference(
    mode: &str,
    bytes: &[u8],
    addr: Option<u64>,
    text: &mut String,
) -> (Option<u64>, bool, bool) {
    let op = text.split_ascii_whitespace().next().unwrap_or("");
    let jump = op.starts_with('j') || op.starts_with("loop");
    let branch = jump || op == "call" || op == "callq";
    let conditional = jump && !matches!(op, "jmp" | "jmpq");
    let bits = match mode {
        "8086" => 16,
        "X86_32" => 32,
        "X86_64" => 64,
        _ => return (None, false, false),
    };
    // Use the independent decoder only for operand metadata. All mnemonic /
    // syntax rendering comes from the same Capstone API as the original.
    if !branch && !text.contains('[') && !text.contains("(%rip)") {
        return (None, false, false);
    }
    let mut dec = Decoder::with_ip(bits, bytes, addr.unwrap_or(u64::MAX), DecoderOptions::NONE);
    let inst = dec.decode();
    if inst.is_invalid() {
        return (None, false, false);
    }
    let mut destination = None;
    if branch
        && matches!(
            inst.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    {
        let at = inst.near_branch_target();
        destination = Some(at);
        if addr.is_none() {
            // The native ELF view passes -1 for each unmapped instruction.
            let prefix = if at < 10 {
                at.to_string()
            } else {
                format!("0x{at:x}")
            };
            if let Some(i) = text.find(' ') {
                text.truncate(i + 1);
                text.push_str(&prefix);
            }
        }
    } else if inst.is_ip_rel_memory_operand() {
        let at = inst.ip_rel_memory_address();
        destination = Some(at);
        if let Some(i) = text.find("[rip")
            && let Some(j) = text[i..].find(']')
        {
            text.replace_range(i + 1..i + j, &format!("0x{at:x}"));
        }
    } else if inst.op_kinds().any(|k| k == OpKind::Memory)
        && inst.memory_base() == Register::None
        && inst.memory_index() == Register::None
    {
        destination = Some(inst.memory_displacement64());
    }
    (destination, branch, conditional)
}
pub(super) fn lines(
    map: &Layout,
    bytes: &[u8],
    base: u64,
    mode: &str,
    syntax: &str,
    uppercase: bool,
    limit: usize,
) -> Result<Vec<Row>, String> {
    let limit = limit.min(1024);
    let mut rows = Vec::with_capacity(limit);
    let mut pos = 0;
    while pos < bytes.len() && rows.len() < limit {
        let at = base + pos as u64;
        let Some(seg) = map.segment(at) else {
            break;
        };
        let address = seg.address(at);
        let chunk = &bytes[pos..pos + (seg.end - at).min((bytes.len() - pos) as u64) as usize];
        let decoded = capstone_rows(
            chunk,
            address.unwrap_or(0),
            mode,
            syntax,
            limit - rows.len(),
        )?;
        if decoded.is_empty() {
            break;
        }
        let mut used = 0;
        for ins in decoded {
            let hex = ins.bytes.replace(' ', "");
            let size = hex.len() / 2;
            if ins.offset != used || size == 0 || used + size > chunk.len() {
                return Err("Decoder returned an invalid instruction span.".into());
            }
            let off = at + used as u64;
            let addr = seg.address(off);
            let mut code = ins.text;
            let (target, branch, conditional) =
                reference(mode, &chunk[used..used + size], addr, &mut code);
            if uppercase {
                code.make_ascii_uppercase();
            }
            rows.push(Row {
                off,
                addr,
                len: size as u64,
                hex,
                code,
                target,
                branch,
                conditional,
            });
            used += size;
        }
        pos += used;
    }
    Ok(rows)
}
/// Snap a thumb, wheel or keyboard move to an instruction boundary using the
/// same bounded look-back as XDisasmView::getDisasmViewPos.
pub(super) fn aligned(
    r: &Report,
    window: &mut Window,
    map: &Layout,
    wanted: u64,
    forward: bool,
    mode: &str,
    syntax: &str,
) -> Result<u64, String> {
    let at = wanted.min(map.len.saturating_sub(1));
    let Some(segment) = map.segment(at) else {
        return Ok(0);
    };
    let (begin, end) = match mode {
        "8086" | "X86_32" | "X86_64" | "M68K" | "M68K00" | "M68K10" | "M68K20" | "M68K30"
        | "M68K40" | "M68K60" | "EVM" | "WASM" | "MOS65XX" | "RISKVC" | "THUMB_LE" | "THUMB_BE"
        | "CORTEXM" => (
            at.saturating_sub(LOOKBACK).max(segment.start),
            at.saturating_add(LOOKBACK).min(segment.end),
        ),
        _ => {
            let rel = at - segment.start;
            let n = if forward {
                rel.saturating_add(3) & !3
            } else {
                rel & !3
            };
            return Ok((segment.start + n).min(map.len.saturating_sub(1)));
        }
    };
    let bytes = window.from(r, begin, (end - begin) as usize)?;
    let records = capstone_rows(
        bytes,
        segment.address(begin).unwrap_or(0),
        mode,
        syntax,
        2 * LOOKBACK as usize,
    )?;
    let mut last = begin;
    for row in records {
        let current = begin + row.offset as u64;
        if current == at {
            return Ok(at);
        }
        if current > at {
            return Ok(if forward { current } else { last });
        }
        last = current;
    }
    Ok(last)
}

/// Reader-local hot strip. Reuse an instruction only when the requested start
/// is an exact boundary in this same mapping, syntax, mode and input snapshot.
/// Keep recent boundaries on both sides so reversing a wheel gesture doesn't
/// try to rediscover an x86 boundary from an unrelated 80-byte alignment.
#[derive(Clone, Default)]
pub(super) struct Strip {
    rows: std::collections::VecDeque<Arc<Row>>,
}
pub(super) type Visible = Arc<Vec<Arc<Row>>>;
const TRAIL: usize = 256;
const AHEAD: usize = 32;

#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    pub report: &'a Report,
    pub map: &'a Layout,
    pub mode: &'static str,
    pub prefs: &'a Preferences,
}
impl Source<'_> {
    fn decode(
        self,
        window: &mut Window,
        base: u64,
        limit: usize,
        bytes: usize,
    ) -> Result<Vec<Row>, String> {
        lines(
            self.map,
            window.from(self.report, base, bytes)?,
            base,
            self.mode,
            &self.prefs.disasm_syntax,
            self.prefs.disasm_uppercase,
            limit,
        )
    }
}
impl Strip {
    pub fn clear(&mut self) {
        self.rows.clear();
    }
    pub fn at_end(&self, first: u64, len: u64) -> bool {
        self.rows
            .back()
            .is_some_and(|row| row.off == first && row.last() + 1 == len)
    }
    fn index(&self, first: u64) -> Option<usize> {
        self.rows.binary_search_by_key(&first, |r| r.off).ok()
    }
    /// Return a local alignment only inside the range we really decoded.
    pub fn align(&self, at: u64, forward: bool) -> Option<u64> {
        if at < self.rows.front()?.off || at > self.rows.back()?.last() {
            return None;
        }
        let idx = match self.rows.binary_search_by_key(&at, |r| r.off) {
            Ok(i) => i,
            Err(i) if forward => i,
            Err(i) => i.checked_sub(1)?,
        };
        self.rows.get(idx).map(|row| row.off)
    }
    pub fn visible(
        &mut self,
        src: Source<'_>,
        window: &mut Window,
        first: u64,
        count: usize,
    ) -> Result<Visible, String> {
        // Some decoders carry state (e.g. IT blocks); an unmapped segment
        // also gets its own synthetic instruction pointer on each new page.
        // Leave those paths to the authoritative per-page decoder.
        let reusable =
            matches!(src.mode, "8086" | "X86_32" | "X86_64") && src.map.address(first).is_some();
        let start = match self.index(first) {
            Some(i) if reusable => i,
            _ => {
                self.rows.clear();
                0
            }
        };
        let available = self.rows.len() - start;
        if available < count {
            let at = self.rows.back().map_or(first, |row| row.last() + 1);
            if at < src.map.len {
                let need = count - available;
                let batch = if reusable { need + AHEAD } else { need };
                // Speculative lookahead must not surface an error from a
                // region outside the requested screen.
                let extra = match src.decode(window, at, batch, batch * 32) {
                    Err(_) if batch > need => src.decode(window, at, need, need * 32)?,
                    result => result?,
                };
                self.rows.extend(extra.into_iter().map(Arc::new));
            }
        }
        let visible = self.rows.range(start..).take(count).cloned().collect();
        if start > TRAIL {
            self.rows.drain(..start - TRAIL);
        }
        self.rows.truncate(start.min(TRAIL) + count + TRAIL);
        Ok(Arc::new(visible))
    }
    /// Fill just enough preceding context, ending *at* a known boundary.
    /// No row may straddle a region, the selected start, or either file end.
    fn preceding(
        &mut self,
        src: Source<'_>,
        window: &mut Window,
        first: u64,
        minimum: usize,
    ) -> Result<(), String> {
        for _ in 0..4 {
            if self.index(first).is_none_or(|i| i >= minimum) {
                break;
            }
            let end = self.rows.front().map_or(0, |r| r.off);
            if end == 0 {
                break;
            }
            let Some(seg) = src.map.segment(end - 1) else {
                break;
            };
            let begin = end.saturating_sub(LOOKBACK * 2).max(seg.start);
            let n = (end - begin) as usize;
            let prefix = src.decode(window, begin, n, n)?;
            if prefix.is_empty() || prefix.last().is_none_or(|r| r.last() + 1 != end) {
                break;
            }
            for row in prefix.into_iter().rev() {
                self.rows.push_front(Arc::new(row));
            }
        }
        Ok(())
    }
    // Tiny windows and fast touchpad bursts can request a destination beyond
    // the visible strip. Extend it only as far as the gesture requires.
    fn upcoming(
        &mut self,
        src: Source<'_>,
        window: &mut Window,
        first: u64,
        delta: usize,
    ) -> Result<(), String> {
        let Some(i) = self.index(first) else {
            return Ok(());
        };
        let count = (i + delta + 1).saturating_sub(self.rows.len()).min(256);
        if count != 0
            && let Some(at) = self
                .rows
                .back()
                .map(|r| r.last() + 1)
                .filter(|at| *at < src.map.len)
        {
            let rows = src.decode(window, at, count, count * 32)?;
            self.rows.extend(rows.into_iter().map(Arc::new));
        }
        Ok(())
    }
    pub fn move_rows(
        &mut self,
        src: Source<'_>,
        window: &mut Window,
        first: u64,
        by: isize,
    ) -> Result<(u64, bool), String> {
        if by > 0 {
            self.upcoming(src, window, first, by as usize)?;
        }
        if by < 0 {
            self.preceding(src, window, first, by.unsigned_abs())?;
        }
        let Some(i) = self.index(first) else {
            return Ok((first, true));
        };
        let j = i.saturating_add_signed(by).min(self.rows.len() - 1);
        Ok((self.rows[j].off, j as isize - i as isize != by))
    }
    /// A conventional wheel notch in XDisasmView requests ten file bytes.
    /// Interpolate between actual rows rather than stepping through raw bytes.
    pub fn notch(
        &mut self,
        src: Source<'_>,
        window: &mut Window,
        first: u64,
        queued: isize,
        detents: i64,
    ) -> Result<f32, String> {
        if detents > 0 {
            self.upcoming(
                src,
                window,
                first,
                queued.max(0) as usize + (detents as usize) * 10,
            )?;
        }
        if detents < 0 {
            self.preceding(
                src,
                window,
                first,
                queued.min(0).unsigned_abs() + (detents.unsigned_abs() * 10) as usize,
            )?;
        }
        let Some(i) = self.index(first) else {
            return Ok(0.);
        };
        let logical = i.saturating_add_signed(queued).min(self.rows.len() - 1);
        let target = self.rows[logical].off.saturating_add_signed(detents * 10);
        let j = match self.rows.binary_search_by_key(&target, |r| r.off) {
            Ok(j) => j,
            Err(j) if detents < 0 => j.saturating_sub(1),
            Err(j) => j.min(self.rows.len() - 1),
        };
        Ok(j as f32 - i as f32)
    }
}
