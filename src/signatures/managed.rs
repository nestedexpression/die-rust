//! Bounded, read-only CLR metadata for PE signatures.
//!
//! Layouts follow ECMA-335 II.22-24. The behavior of the script-facing
//! queries follows the project's pinned XScanEngine DotNetQueries and
//! XCLIAssembly. All positions are offsets into the immutable scanned bytes.
//! This reader never loads an assembly, resolves a dependency or runs IL.

#[path = "managed_il.rs"]
mod il;
#[cfg(test)]
#[path = "managed_tests.rs"]
mod tests;
use super::Host;
use crate::formats::FileInfo;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::atomic::Ordering;

const MAX_RID: usize = 0x00ff_ffff;
const MAX_STRING: usize = 4096;
const MAX_SIGNATURE: usize = 256;
const MAX_ROWS_CHECKED: usize = 1 << 20;
type ParseResult<T> = Result<T, &'static str>;

#[derive(Debug, Clone, Copy, Default)]
struct Span {
    start: usize,
    len: usize,
}
impl Span {
    fn new(info: &Value, key: &str, file_size: usize) -> ParseResult<Self> {
        let Some(pair) = info.get(key) else {
            return Ok(Self::default());
        };
        let read = |i: usize| {
            pair[i]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("invalid CLR heap location")
        };
        let s = Self {
            start: read(0)?,
            len: read(1)?,
        };
        if s.start.checked_add(s.len).is_none_or(|end| end > file_size) {
            return Err("CLR heap outside the file");
        }
        Ok(s)
    }
    fn bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        data.get(self.start..self.start.checked_add(self.len)?)
    }
}

fn read16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn read32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn index(data: &[u8], at: usize, width: usize) -> Option<usize> {
    match width {
        2 => Some(read16(data, at)? as usize),
        4 => usize::try_from(read32(data, at)?).ok(),
        _ => None,
    }
}

/// A compressed unsigned length is 1, 2 or 4 bytes and must be canonical.
/// A truncated prefix or payload is never read across a stream boundary.
fn compressed(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let s = data.get(at..)?;
    let (n, len) = match *s.first()? {
        v @ 0..=0x7f => (1, usize::from(v)),
        0x80..=0xbf => (
            2,
            usize::from(u16::from_be_bytes(s.get(..2)?.try_into().ok()?) & 0x3fff),
        ),
        0xc0..=0xdf => (
            4,
            (u32::from_be_bytes(s.get(..4)?.try_into().ok()?) & 0x1fff_ffff) as usize,
        ),
        _ => return None,
    };
    if (n == 2 && len < 128) || (n == 4 && len < 16384) {
        return None;
    }
    Some((s.get(n..n + len)?, at.checked_add(n + len)?))
}

#[derive(Clone, Copy, Debug, Default)]
struct Table {
    start: usize,
    rows: usize,
    stride: usize,
}
#[derive(Debug)]
pub(super) struct Metadata {
    tables: [Table; 64],
    strings: Span,
    blob: Span,
    user: Span,
    string_width: usize,
    blob_width: usize,
    base: u64,
    headers: usize,
}
#[derive(Debug)]
pub(super) enum State {
    Absent,
    Ready(Box<Metadata>),
    Unsupported(&'static str),
}
impl State {
    pub(super) fn read(data: &[u8], meta: &Value) -> Self {
        if meta["group"] != "PE" || meta["directories"][14][0].as_u64().unwrap_or_default() == 0 {
            return Self::Absent;
        }
        match Metadata::parse(data, meta) {
            Ok(m) => Self::Ready(Box::new(m)),
            Err(e) => Self::Unsupported(e),
        }
    }
}

#[derive(Clone, Copy)]
struct Widths<'a> {
    rows: &'a [usize; 64],
    strings: usize,
    blob: usize,
    guid: usize,
}
impl Widths<'_> {
    fn simple(self, table: usize) -> usize {
        if self.rows[table] >= 0x10000 { 4 } else { 2 }
    }
    fn coded(self, bits: u32, targets: &[usize]) -> usize {
        if targets
            .iter()
            .any(|&i| self.rows[i] >= (65536usize >> bits))
        {
            4
        } else {
            2
        }
    }
    fn stride(self, id: usize) -> Option<usize> {
        let s = self.strings;
        let b = self.blob;
        let ix = |k| self.simple(k);
        let ty = self.coded(2, &[2, 1, 27]);
        let method = self.coded(1, &[6, 10]);
        let semantics = self.coded(1, &[20, 23]);
        Some(match id {
            0 => 2 + s + 3 * self.guid,                  // Module
            1 => self.coded(2, &[0, 26, 35, 1]) + 2 * s, // TypeRef
            2 => 4 + 2 * s + ty + ix(4) + ix(6),         // TypeDef
            3 => ix(4),
            4 => 2 + s + b,
            5 => ix(6),
            6 => 8 + s + b + ix(8), // MethodDef
            7 => ix(8),
            8 => 4 + s,
            9 => ix(2) + ty,
            10 => self.coded(3, &[2, 1, 26, 6, 27]) + s + b,
            11 => 2 + self.coded(2, &[4, 8, 23]) + b,
            12 => {
                self.coded(
                    5,
                    &[
                        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42,
                        44, 43,
                    ],
                ) + self.coded(3, &[6, 10])
                    + b
            }
            13 => self.coded(1, &[4, 8]) + b,
            14 => 2 + self.coded(2, &[2, 6, 32]) + b,
            15 => 6 + ix(2),
            16 => 4 + ix(4),
            17 => b,
            18 => ix(2) + ix(20),
            19 => ix(20),
            20 => 2 + s + ty,
            21 => ix(2) + ix(23),
            22 => ix(23),
            23 => 2 + s + b,
            24 => 2 + ix(6) + semantics,
            25 => ix(2) + 2 * method,
            26 => s,
            27 => b,
            28 => 2 + self.coded(1, &[4, 6]) + s + ix(26),
            29 => 4 + ix(4),
            30 => 8,
            31 => 4,
            32 => 16 + b + 2 * s, // Assembly
            33 => 4,
            34 => 12,
            35 => 12 + 2 * b + 2 * s,
            36 => 4 + ix(35),
            37 => 12 + ix(35),
            38 => 4 + s + b,
            39 => 8 + 2 * s + self.coded(2, &[38, 35, 39]),
            40 => 8 + s + self.coded(2, &[38, 35, 39]),
            41 => 2 * ix(2),
            42 => 4 + self.coded(1, &[2, 6]) + s,
            43 => method + b,
            44 => ix(42) + ty,
            _ => return None,
        })
    }
}

impl Metadata {
    fn parse(data: &[u8], meta: &Value) -> ParseResult<Self> {
        let streams = &meta["streams"];
        let key = if streams.get("#~").is_some() {
            "#~"
        } else {
            "#-"
        };
        let layout = Span::new(streams, key, data.len())?;
        let bytes = layout
            .bytes(data)
            .filter(|b| b.len() >= 24)
            .ok_or("CLR #~/#- table header is absent or truncated")?;
        let valid = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let heap_sizes = bytes[6];
        let width = |bit| {
            if heap_sizes & bit != 0 {
                4usize
            } else {
                2usize
            }
        };
        let mut rows = [0usize; 64];
        let mut at = 24usize;
        for (i, n) in rows.iter_mut().enumerate() {
            if valid & (1u64 << i) == 0 {
                continue;
            }
            *n = read32(bytes, at).ok_or("truncated CLR row counts")? as usize;
            if *n > MAX_RID {
                return Err("CLR table row count exceeds token space");
            }
            at += 4;
        }
        if heap_sizes & 0x40 != 0 {
            at += 4;
        }
        let widths = Widths {
            rows: &rows,
            strings: width(1u8),
            guid: width(2u8),
            blob: width(4u8),
        };
        let mut tables = [Table::default(); 64];
        // Script queries use only the ordinary assembly tables. A trailing
        // portable-PDB stream does not alter any earlier table offsets.
        for i in 0..=44 {
            if rows[i] == 0 {
                continue;
            }
            let stride = widths.stride(i).ok_or("unsupported CLR table layout")?;
            let n = stride
                .checked_mul(rows[i])
                .ok_or("CLR table size overflow")?;
            let end = at
                .checked_add(n)
                .filter(|&p| p <= bytes.len())
                .ok_or("CLR table extends beyond metadata stream")?;
            tables[i] = Table {
                start: layout.start + at,
                rows: rows[i],
                stride,
            };
            at = end;
        }
        let strings = Span::new(streams, "#Strings", data.len())?;
        let user = Span::new(streams, "#US", data.len())?;
        let blob = Span::new(streams, "#Blob", data.len())?;
        if strings.len == 0 && [0, 1, 2, 4, 6, 32].iter().any(|&t| rows[t] != 0) {
            return Err("CLR name heap is missing");
        }
        Ok(Self {
            tables,
            strings,
            user,
            blob,
            string_width: widths.strings,
            blob_width: widths.blob,
            base: meta["base"].as_u64().unwrap_or_default(),
            headers: meta["headers"].as_u64().unwrap_or_default() as usize,
        })
    }
    fn width(&self, table: usize) -> usize {
        if self.tables[table].rows >= 65536 {
            4
        } else {
            2
        }
    }
    fn row<'a>(&self, data: &'a [u8], table: usize, rid: usize) -> Option<&'a [u8]> {
        let t = self.tables.get(table)?;
        if rid == 0 || rid > t.rows {
            return None;
        }
        let start = t.start.checked_add(t.stride.checked_mul(rid - 1)?)?;
        data.get(start..start.checked_add(t.stride)?)
    }
    fn string<'a>(&self, data: &'a [u8], at: usize) -> Option<(&'a [u8], bool)> {
        let heap = self.strings.bytes(data)?;
        if at == 0 && heap.first() != Some(&0) {
            return None;
        }
        let bytes = heap.get(at..)?;
        let sample = &bytes[..bytes.len().min(MAX_STRING)];
        if let Some(len) = memchr::memchr(0, sample) {
            Some((&sample[..len], false))
        } else if bytes.len() > MAX_STRING {
            Some((sample, true))
        } else {
            None
        }
    }
    fn name_at<'a>(&self, data: &'a [u8], row: &[u8], at: usize) -> Option<(&'a [u8], bool)> {
        self.string(data, index(row, at, self.string_width)?)
    }
    fn primary_name(&self, data: &[u8], table: usize) -> ParseResult<String> {
        if self.tables[table].rows == 0 {
            return Ok(String::new());
        }
        let row = self
            .row(data, table, 1)
            .ok_or("truncated CLR name record")?;
        let at = if table == 0 { 2 } else { 16 + self.blob_width };
        let (name, _) = self
            .name_at(data, row, at)
            .ok_or("invalid CLR name offset")?;
        Ok(String::from_utf8_lossy(name).into_owned())
    }
    fn member_list_start(&self, data: &[u8], owner: usize, table: usize) -> Option<usize> {
        let row = self.row(data, 2, owner)?;
        let tail = if table == 4 {
            self.width(4) + self.width(6)
        } else {
            self.width(6)
        };
        index(row, row.len().checked_sub(tail)?, self.width(table))
    }
    fn member_range(&self, data: &[u8], owner: usize, table: usize) -> Option<Range<usize>> {
        let first = self.member_list_start(data, owner, table)?;
        let count = self.tables[table - 1].rows;
        let limit = 1 + if count > 0 {
            count
        } else {
            self.tables[table].rows
        };
        let end = if owner == self.tables[2].rows {
            limit
        } else {
            self.member_list_start(data, owner + 1, table)?
        };
        (first > 0 && first <= end && end <= limit).then_some(first..end)
    }
    fn owner(&self, data: &[u8], rid: usize) -> usize {
        if self.tables[5].rows != 0 {
            return 0;
        }
        let (mut low, mut high) = (1usize, self.tables[2].rows + 1);
        while low < high {
            let mid = low + (high - low) / 2;
            let Some(first) = self.member_list_start(data, mid, 6) else {
                return 0;
            };
            if first == 0 || first > self.tables[6].rows + 1 {
                return 0;
            }
            if first <= rid {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let candidate = low - 1;
        if self
            .member_range(data, candidate, 6)
            .is_some_and(|r| r.contains(&rid))
        {
            candidate
        } else {
            0
        }
    }
    fn type_member(
        &self,
        host: &Host,
        namespace: &str,
        name: &str,
        member: Option<(usize, &str)>,
    ) -> ParseResult<bool> {
        let data = &host.bytes;
        let count = self.tables[2].rows;
        if count > MAX_ROWS_CHECKED {
            return Err("CLR type search exceeds the row budget");
        }
        for owner in 1..=count {
            if owner & 1023 == 0 {
                alive(host)?;
            }
            let ty = self
                .row(data, 2, owner)
                .ok_or("truncated CLR type record")?;
            // XCLIAssembly treats omitted namespace or type components as
            // wildcards. Names themselves are case-sensitive.
            if !name.is_empty()
                && self.name_at(data, ty, 4).ok_or("invalid CLR type name")?.0 != name.as_bytes()
            {
                continue;
            }
            if !namespace.is_empty()
                && self
                    .name_at(data, ty, 4 + self.string_width)
                    .ok_or("invalid CLR namespace")?
                    .0
                    != namespace.as_bytes()
            {
                continue;
            }
            let Some((table, key)) = member else {
                return Ok(true);
            };
            let range = self
                .member_range(data, owner, table)
                .ok_or("invalid CLR member list")?;
            if range.len() > MAX_ROWS_CHECKED {
                return Err("CLR member search exceeds the row budget");
            }
            for item in range {
                if item & 1023 == 0 {
                    alive(host)?;
                }
                let rid = if self.tables[table - 1].rows != 0 {
                    let ptr = self
                        .row(data, table - 1, item)
                        .ok_or("invalid CLR member pointer")?;
                    index(ptr, 0, self.width(table)).ok_or("invalid CLR member indirection")?
                } else {
                    item
                };
                let row = self.row(data, table, rid).ok_or("missing CLR member")?;
                let at = if table == 6 { 8 } else { 2 };
                if self
                    .name_at(data, row, at)
                    .ok_or("invalid CLR member name")?
                    .0
                    == key.as_bytes()
                {
                    return Ok(true);
                }
            }
            // Native queries stop after the first matching declaring type.
            return Ok(false);
        }
        Ok(false)
    }
    fn contains_name(&self, data: &[u8], name: &str) -> bool {
        let Some(heap) = self.strings.bytes(data) else {
            return false;
        };
        let key = name.as_bytes();
        if key.is_empty() {
            return heap.windows(2).any(|p| p == [0, 0]);
        }
        memchr::memmem::find_iter(heap, key)
            .any(|at| at > 0 && heap[at - 1] == 0 && heap.get(at + key.len()) == Some(&0))
    }
    fn user_string(&self, data: &[u8], token: u32) -> Option<String> {
        let offset = (token & 0xffffff) as usize;
        if token >> 24 != 0x70 || offset == 0 {
            return None;
        }
        let (payload, _) = compressed(self.user.bytes(data)?, offset)?;
        let (&flag, raw) = payload.split_last()?;
        if flag > 1 || raw.len() % 2 != 0 || raw.len() > 0x20000 {
            return None;
        }
        let units = raw
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>();
        Some(String::from_utf16_lossy(&units))
    }
    fn contains_user(&self, host: &Host, name: &str) -> ParseResult<bool> {
        let heap = self
            .user
            .bytes(&host.bytes)
            .ok_or("invalid CLR user-string heap")?;
        let key = name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let mut at = 1;
        for i in 0..MAX_ROWS_CHECKED {
            if at >= heap.len() {
                return Ok(false);
            }
            if i & 1023 == 0 {
                alive(host)?;
            }
            let (payload, next) = compressed(heap, at).ok_or("invalid CLR user-string length")?;
            if payload.len() == key.len() + 1
                && payload.last().is_some_and(|&n| n < 2)
                && payload[..key.len()] == key
            {
                return Ok(true);
            }
            at = next;
        }
        Err("CLR user-string search exceeds the row budget")
    }

    fn method_info(&self, data: &[u8], info: &FileInfo, rid: usize) -> Option<Value> {
        let row = self.row(data, 6, rid)?;
        let rva = read32(row, 0)?;
        let impl_flags = read16(row, 4)?;
        let flags = read16(row, 6)?;
        let (name, name_cut) = self.name_at(data, row, 8)?;
        let blob_index = index(row, 8 + self.string_width, self.blob_width)?;
        let (signature, _) = compressed(self.blob.bytes(data)?, blob_index)?;
        if signature.len() > MAX_SIGNATURE || (blob_index == 0 && !signature.is_empty()) {
            return None;
        }
        let mut hex = String::with_capacity(signature.len() * 2);
        for b in signature {
            let _ = write!(hex, "{b:02X}");
        }
        let owner = self.owner(data, rid);
        let mut ty: &[u8] = &[];
        let mut ns: &[u8] = &[];
        let mut type_cut = false;
        if let Some(t) = self.row(data, 2, owner) {
            let (n, c1) = self.name_at(data, t, 4)?;
            let (space, c2) = self.name_at(data, t, 4 + self.string_width)?;
            ty = n;
            ns = space;
            type_cut = c1 || c2;
        }
        let body = self.body(data, info, row);
        let has_body = body.is_some();
        let body = body.unwrap_or_default();
        Some(json!({
            "rid":rid,"token":0x06000000usize+rid,"rva":rva,"flags":flags,
            "implFlags":impl_flags,"owner":owner,
            "name":String::from_utf8_lossy(name),"typeName":String::from_utf8_lossy(ty),
            "namespace":String::from_utf8_lossy(ns),"signature":hex,"nameTruncated":name_cut,
            "typeNameTruncated":type_cut,"hasBody":has_body,"codeOffset":body.start,
            "codeSize":body.len,"localSignatureToken":body.locals,"hasExceptionHandlers":body.has_eh
        }))
    }
}

fn alive(host: &Host) -> ParseResult<()> {
    if host
        .cancel
        .as_ref()
        .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        return Err("scan cancelled");
    }
    Ok(())
}

/// Convert only the requested record to a JavaScript value. Keeping heap
/// contents and candidate rows in Rust avoids duplicating entire assemblies.
pub(super) fn query(
    host: &Host,
    operation: &str,
    number: impl Fn(usize) -> u32,
    string: impl Fn(usize) -> String,
) -> ParseResult<Value> {
    alive(host)?;
    let m = match &host.managed {
        State::Absent => return Err("CLR metadata requested for a non-CLR image"),
        State::Unsupported(reason) => return Err(reason),
        State::Ready(m) => m,
    };
    let data = &host.bytes;
    let value = match operation {
        "clr.module" => json!(m.primary_name(data, 0)?),
        "clr.assembly" => json!(m.primary_name(data, 32)?),
        "clr.cctor" => json!(m.type_member(host, "", "<Module>", Some((6, ".cctor")))?),
        "clr.type" => json!(m.type_member(host, &string(0), &string(1), None)?),
        "clr.field" => json!(m.type_member(host, &string(0), &string(1), Some((4, &string(2))))?),
        "clr.method" => {
            json!(m.type_member(host, &string(0), &string(1), Some((6, &string(2))))?)
        }
        "clr.name" => json!(m.contains_name(data, &string(0))),
        "clr.string" => json!(m.contains_user(host, &string(0))?),
        "clr.user" => json!(m.user_string(data, number(0))),
        "clr.count" => json!(m.tables[6].rows),
        "clr.info" => m
            .method_info(data, &host.info, number(0) as usize)
            .unwrap_or(Value::Null),
        "clr.called" => json!(m.called_by(host, number(0) as usize, number(1) as usize)?),
        _ => return Err("unknown CLR metadata query"),
    };
    Ok(value)
}
