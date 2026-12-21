//! Native operations over the immutable file image and result list.
#[path = "header_class.rs"]
mod header_class;
use super::{Host, SignatureMatch, pattern::Pattern};
use boa_engine::{Context, JsNativeError, JsResult, JsString, JsValue, object::builtins::JsArray};
use memchr::memmem;
use std::fmt::Write as _;
const MAX_COPY: usize = 1 << 20;
fn number(v: Option<&JsValue>, fallback: i64) -> i64 {
    v.and_then(|x| x.as_number())
        .filter(|n| n.is_finite())
        .map(|n| n as i64)
        .unwrap_or(fallback)
}
fn text(v: Option<&JsValue>) -> String {
    v.and_then(|x| x.as_string())
        .map(|s| s.to_std_string_lossy())
        .unwrap_or_default()
}
fn js(s: &str) -> JsValue {
    JsString::from(s).into()
}
fn size(i: i64) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}
fn word(bytes: &[u8], big: bool) -> u64 {
    bytes.iter().enumerate().fold(0, |v, (i, b)| {
        let n = if big { bytes.len() - 1 - i } else { i };
        v | ((*b as u64) << (n * 8))
    })
}
fn half(raw: u16) -> f64 {
    let sign = if raw & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = (raw >> 10) & 31;
    let m = (raw & 1023) as f64;
    match exp {
        0 => sign * m * 2.0_f64.powi(-24),
        31 if m == 0.0 => sign * f64::INFINITY,
        31 => f64::NAN,
        _ => sign * (1.0 + m / 1024.0) * 2.0_f64.powi(exp as i32 - 15),
    }
}
fn checked_range(data: &[u8], offset: i64, len: i64) -> Option<(usize, usize)> {
    let begin = usize::try_from(offset).ok()?;
    if begin > data.len() || len < -1 {
        return None;
    }
    let end = if len == -1 {
        data.len()
    } else {
        begin.saturating_add(size(len)).min(data.len())
    };
    Some((begin, end))
}
fn offset(pos: Option<usize>) -> JsValue {
    pos.map_or(-1., |p| p as f64).into()
}
fn err(s: &str) -> boa_engine::JsError {
    JsNativeError::typ().with_message(s.to_owned()).into()
}

pub(super) fn dispatch(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let method = text(args.first());
    let args = args.get(1..).unwrap_or_default();
    if method == "inspect_header_list" {
        let signal = ctx.get_data::<Host>().and_then(|h| h.cancel.clone());
        let Some(obj) = args.first().and_then(JsValue::as_object) else {
            return Ok(js(""));
        };
        let list = JsArray::from_object(obj.clone())?;
        let limit = list.length(ctx)?.min(size(number(args.get(1), -1)) as u64);
        if limit > MAX_COPY as u64 {
            return Err(err("header array exceeds copy budget"));
        }
        let mut bytes = Vec::with_capacity(limit as usize);
        for i in 0..limit {
            let item = list.get(i as u32, ctx)?;
            bytes.push(number(Some(&item), 0) as u8);
        }
        return header_class::classify(&bytes, signal.as_deref())
            .map(js)
            .map_err(err);
    }
    let host = ctx
        .get_data::<Host>()
        .ok_or_else(|| err("missing scanner state"))?;
    let data = &*host.bytes;
    let n = |i: usize, d: i64| number(args.get(i), d);
    let s = |i: usize| text(args.get(i));
    let yes = |i: usize| args.get(i).is_some_and(|v| v.to_boolean());
    let range = |default: i64| checked_range(data, n(0, -1), n(1, default));
    let slice = |default: i64| range(default).map(|(a, b)| &data[a..b]).unwrap_or_default();
    match method.as_str() {
        "dexString" => {
            let index = host.dex.get_or_init(|| super::dex::Index::parse(data));
            let index = index
                .as_ref()
                .ok_or_else(|| err("invalid or oversized DEX string tables"))?;
            Ok(index.contains(data, &s(0), yes(1)).into())
        }
        "literalCount" => {
            let exact = |i: usize| {
                args.get(i)?
                    .as_number()
                    .filter(|n| n.is_finite() && *n >= 0. && n.fract() == 0.)
                    .map(|n| n as usize)
            };
            let result = (|| {
                super::specialize::literal_count(data, &s(0), exact(1)?, exact(2)?, exact(3)?)
            })();
            Ok(result.map_or_else(JsValue::undefined, |n| JsValue::from(n as u32)))
        }
        "inspect_header_range" => {
            if n(1, -1) <= 0 {
                return Ok(js(""));
            }
            header_class::classify(slice(0), host.cancel.as_deref())
                .map(js)
                .map_err(err)
        }
        method if method.starts_with("clr.") => {
            let uint = |i: usize| {
                args.get(i)
                    .and_then(|v| v.as_number())
                    .filter(|n| {
                        n.is_finite() && *n > 0.0 && *n <= f64::from(u32::MAX) && n.fract() == 0.0
                    })
                    .map_or(0, |n| n as u32)
            };
            let result = super::managed::query(host, method, uint, s).map_err(err)?;
            JsValue::from_json(&result, ctx)
        }
        "stopped" => Ok(host
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
            .into()),
        "emit" => {
            let mut list = host.results.borrow_mut();
            let trim = |i| s(i).chars().take(4096).collect::<String>();
            let (kind, name, version, options) = (trim(0), trim(1), trim(2), trim(3));
            if host.first_wrapper && (!list.is_empty() || !super::options::wrapper(&kind)) {
                return Ok(JsValue::undefined());
            }
            if list.len() >= 1024 {
                return Err(err("result limit exceeded"));
            }
            if !name.is_empty()
                && !list.iter().any(|r| {
                    r.kind == kind && r.name == name && r.version == version && r.options == options
                })
            {
                list.push(SignatureMatch {
                    kind,
                    name,
                    version,
                    options,
                    rule: host.current.borrow().clone(),
                });
            }
            Ok(JsValue::undefined())
        }
        "count" | "remove" => {
            let (kind, name) = (s(0), s(1));
            let hit = |r: &SignatureMatch| {
                (kind.is_empty() || r.kind == kind) && (name.is_empty() || r.name == name)
            };
            let mut list = host.results.borrow_mut();
            let count = list.iter().filter(|r| hit(r)).count();
            if method == "remove" {
                list.retain(|r| !hit(r));
            }
            Ok((count as f64).into())
        }
        "div64" | "divu64" | "shl64" | "shr64" | "shlu64" | "shru64" => {
            let a = n(0, 0);
            let b = n(1, 0);
            let shift = b as u32;
            let uint = |i: usize| {
                args.get(i)
                    .and_then(|v| v.as_number())
                    .map_or(0u64, |x| if x < 0. { x as i64 as u64 } else { x as u64 })
            };
            let value = match method.as_str() {
                "div64" => a.checked_div(b).unwrap_or(0) as f64,
                "divu64" => uint(0).checked_div(uint(1)).unwrap_or(0) as f64,
                "shl64" => a.checked_shl(shift).unwrap_or(0) as f64,
                "shr64" => a.checked_shr(shift).unwrap_or(0) as f64,
                "shlu64" => uint(0).checked_shl(shift).unwrap_or(0) as f64,
                _ => uint(0).checked_shr(shift).unwrap_or(0) as f64,
            };
            Ok(value.into())
        }
        "read" => {
            let start = size(n(0, -1));
            let width = size(n(1, 1));
            if !matches!(width, 1 | 2 | 3 | 4 | 8) {
                return Err(err("invalid read width"));
            }
            let Some(part) = data.get(start..start.saturating_add(width)) else {
                return Ok(0.into());
            };
            let v = word(part, yes(2));
            let value = match n(3, 0) {
                1 => {
                    let shift = 64 - width * 8;
                    (((v << shift) as i64) >> shift) as f64
                }
                2 => match width {
                    2 => half(v as u16),
                    4 => f32::from_bits(v as u32) as f64,
                    8 => f64::from_bits(v),
                    _ => 0.0,
                },
                _ => v as f64,
            };
            Ok(value.into())
        }
        "bytes" => {
            let part = slice(0);
            if part.len() > MAX_COPY {
                return Err(err("readBytes exceeds 1 MiB per-call budget"));
            }
            let replace = yes(2);
            let out: Vec<JsValue> = part
                .iter()
                .map(|&v| JsValue::from(if replace && v == 0 { 32 } else { v as i32 }))
                .collect();
            Ok(JsArray::from_iter(out, ctx).into())
        }
        "string" | "utf8" | "utf16" | "hex" => {
            let part = slice(50);
            if part.len() > MAX_COPY {
                return Err(err("string read exceeds 1 MiB per-call budget"));
            }
            let value = match method.as_str() {
                "hex" => {
                    let mut result = String::with_capacity(part.len() * 2);
                    for b in part {
                        let _ = write!(result, "{b:02X}");
                    }
                    result
                }
                "utf16" => String::from_utf16_lossy(
                    &part
                        .chunks_exact(2)
                        .map(|b| u16::from_le_bytes([b[0], b[1]]))
                        .take_while(|v| *v != 0)
                        .collect::<Vec<_>>(),
                ),
                "utf8" => {
                    String::from_utf8_lossy(part.split(|b| *b == 0).next().unwrap_or_default())
                        .into_owned()
                }
                _ => part
                    .iter()
                    .copied()
                    .take_while(|x| *x != 0)
                    .map(char::from)
                    .collect(),
            };
            Ok(js(&value))
        }
        "find" | "test" | "valid" => {
            let expr = s(2);
            let mut cache = host.patterns.borrow_mut();
            if cache.len() >= 8192 {
                cache.clear();
            }
            let pat = cache
                .entry(expr.clone())
                .or_insert_with(|| Pattern::parse(&expr));
            if method == "valid" {
                return Ok(pat.is_some().into());
            }
            let fail = || {
                if method == "test" {
                    JsValue::from(false)
                } else {
                    JsValue::from(-1)
                }
            };
            let Some(pat) = pat.as_ref() else {
                return Ok(fail());
            };
            let Some((a, b)) = range(-1) else {
                return Ok(fail());
            };
            let map = |addr| host.info.address_to_offset(addr);
            let big = matches!(host.info.format.as_str(), "Amiga" | "GEMDOS")
                || (host.info.format == "ELF" && data.get(5) == Some(&2));
            if method == "test" {
                Ok(pat.matches(data, a, b, big, &map).into())
            } else {
                Ok(offset(pat.find(data, a, b, big, &map)))
            }
        }
        "findString" | "findWide" => {
            let Some((a, b)) = range(-1) else {
                return Ok((-1).into());
            };
            let query = s(2);
            if query.is_empty() || query.len() > MAX_COPY {
                return Ok((-1).into());
            }
            let needle = if method == "findWide" {
                query
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>()
            } else {
                query.into_bytes()
            };
            Ok(offset(
                memmem::find(&data[a..b], &needle).map(|pos| pos + a),
            ))
        }
        "stringTable" => {
            let query = s(2);
            let section = slice(0);
            Ok(
                (!query.is_empty() && section.split(|b| *b == 0).any(|x| x == query.as_bytes()))
                    .into(),
            )
        }
        "instruction" | "instructionSize" | "instructionNext" => {
            let va = n(0, -1);
            let selected = usize::try_from(n(1, -1)).ok().and_then(|i| data.get(i..));
            let absent = || {
                if method == "instruction" {
                    js("")
                } else {
                    JsValue::from(0)
                }
            };
            let Some(buf) = selected.filter(|buf| !buf.is_empty() && va >= 0) else {
                return Ok(absent());
            };
            let arch = host.info.architecture.as_deref().unwrap_or("");
            if !matches!(arch, "x86" | "x86-64" | "i386" | "AMD64" | "I386") {
                return Err(err("unsupported instruction architecture"));
            }
            let bits = host
                .info
                .bitness
                .filter(|&b| matches!(b, 16 | 32 | 64))
                .ok_or_else(|| err("missing instruction mode"))?;
            use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, OpKind};
            let mut decoder = Decoder::with_ip(
                bits.into(),
                &buf[..buf.len().min(15)],
                va as u64,
                DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                return Ok(absent());
            }
            if method == "instructionSize" {
                return Ok((instruction.len() as f64).into());
            }
            if method == "instructionNext" {
                let target = if matches!(
                    instruction.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    instruction.near_branch_target()
                } else {
                    instruction.next_ip()
                };
                return Ok((target as f64).into());
            }
            let mut fmt = IntelFormatter::new();
            let opts = fmt.options_mut();
            opts.set_uppercase_all(true);
            opts.set_hex_prefix("0X");
            opts.set_hex_suffix("");
            opts.set_small_hex_numbers_in_decimal(true);
            opts.set_space_after_operand_separator(true);
            let mut label = String::new();
            fmt.format(&instruction, &mut label);
            Ok(js(&label))
        }
        "entropy" => Ok(crate::analysis::entropy(slice(-1)).into()),
        "crc32" => Ok((crate::analysis::crc32(slice(-1)) as f64).into()),
        "adler32" => Ok((crate::analysis::adler32(slice(-1)) as f64).into()),
        "md5" => Ok(js(&crate::analysis::md5(slice(-1)))),
        "sha1" => Ok(js(&crate::analysis::sha1(slice(-1)))),
        "sha256" => Ok(js(&crate::analysis::sha256(slice(-1)))),
        "zero" => Ok(slice(-1).iter().all(|&b| b == 0).into()),
        "va" => Ok(offset(host.info.address_to_offset(n(0, -1) as u64))),
        "off" => Ok(host
            .info
            .offset_to_address(size(n(0, -1)))
            .map_or(-1., |p| p as f64)
            .into()),
        _ => Err(err("unsupported native operation")),
    }
}
