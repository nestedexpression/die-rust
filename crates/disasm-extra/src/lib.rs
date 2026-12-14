//! Safe narrow access to two statically linked Capstone modes not yet
//! exposed by the capstone-rs 0.14 typed builder. No execution or callbacks.
#![deny(unsafe_op_in_unsafe_fn)]

use capstone_sys as sys;
use std::ptr;

#[derive(Clone, Copy)]
pub enum Mode {
    M68060,
    Wasm,
}

pub struct Row {
    pub offset: usize,
    pub size: usize,
    pub name: String,
    pub operands: String,
    pub invalid: bool,
}

struct Engine(sys::csh);
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: Engine exclusively owns a handle returned by cs_open.
        unsafe {
            sys::cs_close(&mut self.0);
        }
    }
}

struct InstructionList(*mut sys::cs_insn, usize);
impl Drop for InstructionList {
    fn drop(&mut self) {
        // SAFETY: both pointer and count came from the same successful cs_disasm.
        unsafe {
            sys::cs_free(self.0, self.1);
        }
    }
}

fn copy_text(input: &[std::ffi::c_char]) -> String {
    let bytes: Vec<_> = input
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn decode(bytes: &[u8], address: u64, mode: Mode, limit: usize) -> Result<Vec<Row>, String> {
    if bytes.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let limit = limit.min(2048);
    let bytes = &bytes[..bytes.len().min(limit.saturating_mul(32))];
    if address.checked_add((bytes.len() - 1) as u64).is_none() {
        return Err("Virtual address range overflows.".into());
    }
    let (arch, mode) = match mode {
        Mode::M68060 => (
            sys::cs_arch::CS_ARCH_M68K,
            sys::cs_mode::CS_MODE_M68K_060 | sys::cs_mode::CS_MODE_BIG_ENDIAN,
        ),
        Mode::Wasm => (
            sys::cs_arch::CS_ARCH_WASM,
            sys::cs_mode::CS_MODE_LITTLE_ENDIAN,
        ),
    };
    let mut raw = 0;
    // SAFETY: valid constant architecture and mode; live handle out parameter.
    if unsafe { sys::cs_open(arch, mode, &mut raw) } != sys::cs_err::CS_ERR_OK {
        return Err("Unable to initialize the requested static decoder.".into());
    }
    let engine = Engine(raw);
    // SAFETY: engine is live and no callbacks or caller pointers are set.
    let enabled = unsafe {
        sys::cs_option(
            engine.0,
            sys::cs_opt_type::CS_OPT_SKIPDATA,
            sys::cs_opt_value::CS_OPT_ON as usize,
        )
    };
    if enabled != sys::cs_err::CS_ERR_OK {
        return Err("Unable to configure the requested static decoder.".into());
    }
    let mut list = ptr::null_mut();
    // SAFETY: bytes is a readable slice for the duration of this call. No
    // callbacks; the final argument is a valid out pointer.
    let count = unsafe {
        sys::cs_disasm(
            engine.0,
            bytes.as_ptr(),
            bytes.len(),
            address,
            limit,
            &mut list,
        )
    };
    if count == 0 || list.is_null() {
        return Ok(Vec::new());
    }
    let list = InstructionList(list, count);
    if count > limit {
        return Err("Decoder returned too many rows.".into());
    }
    // SAFETY: on success cs_disasm returns count initialized contiguous records
    // owned by list, which stays live until after conversion.
    let native = unsafe { std::slice::from_raw_parts(list.0, count) };
    let mut result = Vec::with_capacity(count);
    let mut next = 0;
    for insn in native {
        let offset = insn
            .address
            .checked_sub(address)
            .and_then(|n| usize::try_from(n).ok());
        let Some(offset) = offset.filter(|&o| o >= next && o < bytes.len()) else {
            break;
        };
        let size = usize::from(insn.size);
        let Some(end) = offset
            .checked_add(size)
            .filter(|&n| n > offset && n <= bytes.len())
        else {
            break;
        };
        result.push(Row {
            offset,
            size,
            name: copy_text(&insn.mnemonic),
            operands: copy_text(&insn.op_str),
            invalid: insn.id == 0,
        });
        next = end;
    }
    Ok(result)
}
