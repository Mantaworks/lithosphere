//! Independent A64 scalar encoding; source-known compiler oracles check the fields.
use super::*;
#[derive(Clone, Copy)]
struct Reg {
    n: u32,
    width: u32,
    stack: bool,
    zero: bool,
}
fn fail(message: impl Into<String>) -> Error {
    Error::new("assembly_operand", message)
}
fn reg(text: &str) -> Result<Reg> {
    let text = text.trim().to_ascii_lowercase();
    let (n, width, stack, zero) = match text.as_str() {
        "sp" => (31, 64, true, false),
        "wsp" => (31, 32, true, false),
        "xzr" => (31, 64, false, true),
        "wzr" => (31, 32, false, true),
        "fp" => (29, 64, false, false),
        "lr" => (30, 64, false, false),
        _ => {
            let (prefix, number) = text.split_at(text.len().min(1));
            let width = match prefix {
                "x" => 64,
                "w" => 32,
                _ => return Err(fail("expected an AArch64 x/w GPR, sp or zero register")),
            };
            let n = number
                .parse::<u32>()
                .map_err(|_| fail("invalid GPR number"))?;
            if n > 30 {
                return Err(fail(
                    "register31 requires an explicit sp/wsp/xzr/wzr spelling",
                ));
            }
            (n, width, false, false)
        }
    };
    Ok(Reg {
        n,
        width,
        stack,
        zero,
    })
}
fn same(registers: &[Reg]) -> Result<u32> {
    let width = registers[0].width;
    if registers.iter().any(|r| r.width != width) {
        return Err(fail("AArch64 register widths differ"));
    }
    Ok(width)
}
fn plain(registers: &[Reg]) -> Result<()> {
    if registers.iter().any(|r| r.stack) {
        Err(fail(
            "stack pointer is not a data register for this encoding",
        ))
    } else {
        Ok(())
    }
}
fn sf(width: u32) -> u32 {
    if width == 64 {
        1 << 31
    } else {
        0
    }
}
fn bounded(value: i128, bits: u32) -> Result<u64> {
    if value < -(1i128 << (bits - 1)) || value > (1i128 << bits) - 1 {
        return Err(Error::new(
            "assembly_range",
            "immediate exceeds register width",
        ));
    }
    Ok((value as u64)
        & if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        })
}
fn unsigned(text: &str, max: u32) -> Result<u32> {
    let n = number(text)?;
    if n < 0 || n > max as i128 {
        return Err(Error::new(
            "assembly_range",
            format!("immediate must be0..{max}"),
        ));
    }
    Ok(n as u32)
}
fn shift(text: &str, width: u32) -> Result<(u32, u32)> {
    let (kind, amount) = text
        .trim()
        .split_once(char::is_whitespace)
        .ok_or_else(|| fail("shift requires a kind and amount"))?;
    let kind = match kind.to_ascii_lowercase().as_str() {
        "lsl" => 0,
        "lsr" => 1,
        "asr" => 2,
        "ror" => 3,
        _ => return Err(fail("unsupported shift kind")),
    };
    Ok((kind, unsigned(amount, width - 1)?))
}
fn displacement(
    text: &str,
    labels: &BTreeMap<String, Address>,
    pc: u64,
    bits: u32,
    provisional: bool,
) -> Result<u32> {
    let delta = target(text, labels, pc, provisional)? as i128 - pc as i128;
    if delta % 4 != 0 || delta / 4 < -(1i128 << (bits - 1)) || delta / 4 >= (1i128 << (bits - 1)) {
        return Err(Error::new(
            "assembly_range",
            "branch/literal target is unaligned or outside signed encoding range",
        ));
    }
    Ok((delta / 4) as u32 & ((1u32 << bits) - 1))
}
fn condition(text: &str) -> Result<u32> {
    Ok(match text.to_ascii_lowercase().as_str() {
        "eq" => 0,
        "ne" => 1,
        "hs" | "cs" => 2,
        "lo" | "cc" => 3,
        "mi" => 4,
        "pl" => 5,
        "vs" => 6,
        "vc" => 7,
        "hi" => 8,
        "ls" => 9,
        "ge" => 10,
        "lt" => 11,
        "gt" => 12,
        "le" => 13,
        "al" => 14,
        "nv" => 15,
        _ => return Err(fail("unknown condition code")),
    })
}
fn logical_immediate(value: u64, width: u32) -> Option<(u32, u32, u32)> {
    for size in [2, 4, 8, 16, 32, 64].into_iter().filter(|s| *s <= width) {
        let mask = if size == 64 {
            u64::MAX
        } else {
            (1u64 << size) - 1
        };
        for ones in 1..size {
            let run = (1u64 << ones) - 1;
            for rotation in 0..size {
                let pattern = if rotation == 0 {
                    run
                } else {
                    ((run >> rotation) | (run << (size - rotation))) & mask
                };
                let mut repeated = 0;
                for offset in (0..width).step_by(size as usize) {
                    repeated |= pattern << offset;
                }
                if repeated == value {
                    return Some((
                        u32::from(size == 64),
                        rotation,
                        ((!(size - 1) << 1) | (ones - 1)) & 63,
                    ));
                }
            }
        }
    }
    None
}
fn move_constant(destination: Reg, value: i128) -> Result<Vec<u32>> {
    plain(&[destination])?;
    let value = bounded(value, destination.width)?;
    let count = destination.width / 16;
    let nonzero = (0..count)
        .filter(|i| (value >> (i * 16)) & 65535 != 0)
        .count();
    let nonones = (0..count)
        .filter(|i| (value >> (i * 16)) & 65535 != 65535)
        .count();
    let inverted = nonones < nonzero;
    let default = if inverted { 65535 } else { 0 };
    let mut result = vec![];
    for i in 0..count {
        let part = ((value >> (i * 16)) & 65535) as u32;
        if part == default {
            continue;
        }
        let code = if result.is_empty() {
            if inverted {
                0x12800000
            } else {
                0x52800000
            }
        } else {
            0x72800000
        };
        let immediate = if result.is_empty() && inverted {
            !part & 65535
        } else {
            part
        };
        result.push(sf(destination.width) | code | (i << 21) | (immediate << 5) | destination.n);
    }
    if result.is_empty() {
        result.push(
            sf(destination.width) | if inverted { 0x12800000 } else { 0x52800000 } | destination.n,
        );
    }
    Ok(result)
}
#[derive(Clone)]
struct Memory {
    base: Reg,
    offset: i128,
    index: Option<Reg>,
    extension: Option<String>,
    mode: u32,
}
fn memory(text: &str, post: Option<&str>) -> Result<Memory> {
    let text = text.trim();
    let pre = text.ends_with("]!");
    let body = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(if pre { "]!" } else { "]" }))
        .ok_or_else(|| fail("memory requires [xbase, #offset] with optional ! or post-index"))?;
    let parts = operands(body)?;
    if parts.is_empty() || parts.len() > 3 {
        return Err(fail("invalid memory operand"));
    }
    let base = reg(&parts[0])?;
    if base.width != 64 || base.zero {
        return Err(fail("memory base requires an x register or sp"));
    }
    if pre && post.is_some() {
        return Err(fail("memory cannot be both pre/post indexed"));
    }
    let mut result = Memory {
        base,
        offset: 0,
        index: None,
        extension: None,
        mode: if pre {
            3
        } else if post.is_some() {
            1
        } else {
            0
        },
    };
    if let Some(post) = post {
        if parts.len() != 1 {
            return Err(fail("post-index memory must have no inner offset"));
        }
        result.offset = number(post)?;
    } else if parts.len() > 1 {
        if let Ok(index) = reg(&parts[1]) {
            plain(&[index])?;
            result.index = Some(index);
            if parts.len() == 3 {
                result.extension = Some(parts[2].clone());
            }
        } else {
            result.offset = number(&parts[1])?;
            if parts.len() != 2 {
                return Err(fail("immediate memory has an unexpected extension"));
            }
        }
    }
    if result.index.is_some() && result.mode != 0 {
        return Err(fail("register-offset memory has no writeback form"));
    }
    Ok(result)
}
fn load_store(
    name: &str,
    args: &[String],
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Option<u32>> {
    let pair = matches!(name, "ldp" | "stp");
    if pair {
        if !matches!(args.len(), 3 | 4) {
            return Err(fail("load/store pair needs two registers and memory"));
        }
        let a = reg(&args[0])?;
        let b = reg(&args[1])?;
        let width = same(&[a, b])?;
        plain(&[a, b])?;
        let mem = memory(&args[2], args.get(3).map(String::as_str))?;
        if mem.index.is_some() {
            return Err(fail("pair register offsets are unsupported"));
        }
        if mem.mode != 0 && mem.base.n != 31 && (mem.base.n == a.n || mem.base.n == b.n) {
            return Err(fail("writeback overlaps a pair data register"));
        }
        if name == "ldp" && a.n == b.n {
            return Err(fail("load pair destinations must be distinct"));
        }
        let scale = (width / 8) as i128;
        let value = mem.offset / scale;
        if mem.offset % scale != 0 || !(-64..=63).contains(&value) {
            return Err(Error::new(
                "assembly_range",
                "pair offset requires signed7-bit scaled alignment",
            ));
        }
        let base: u32 = if width == 64 { 0xa9000000 } else { 0x29000000 };
        let mode = match mem.mode {
            3 => 0x00800000,
            1 => 0xff800000u32,
            _ => 0,
        };
        return Ok(Some(
            base.wrapping_add(mode)
                | if name == "ldp" { 1 << 22 } else { 0 }
                | ((value as u32 & 127) << 15)
                | (b.n << 10)
                | (mem.base.n << 5)
                | a.n,
        ));
    }
    let load = name.starts_with('l');
    let unscaled = matches!(
        name,
        "ldur" | "stur" | "ldurb" | "sturb" | "ldurh" | "sturh" | "ldursb" | "ldursh" | "ldursw"
    );
    if !matches!(
        name,
        "ldr"
            | "str"
            | "ldrb"
            | "strb"
            | "ldrh"
            | "strh"
            | "ldrsb"
            | "ldrsh"
            | "ldrsw"
            | "ldur"
            | "stur"
            | "ldurb"
            | "sturb"
            | "ldurh"
            | "sturh"
            | "ldursb"
            | "ldursh"
            | "ldursw"
    ) {
        return Ok(None);
    }
    if !matches!(args.len(), 2 | 3) {
        return Err(fail("load/store needs a data register and address"));
    }
    let data = reg(&args[0])?;
    plain(&[data])?;
    if !args[1].starts_with('[') {
        if !matches!(name, "ldr" | "ldrsw") || args.len() != 2 {
            return Err(fail("this load/store form requires memory brackets"));
        }
        if name == "ldrsw" && data.width != 64 {
            return Err(fail("ldrsw destination requires an x register"));
        }
        let base = if name == "ldrsw" {
            0x98000000
        } else if data.width == 64 {
            0x58000000
        } else {
            0x18000000
        };
        return Ok(Some(
            base | (displacement(&args[1], labels, pc, 19, provisional)? << 5) | data.n,
        ));
    }
    let signed = name.ends_with("sb") || name.ends_with("sh") || name.ends_with("sw");
    let size = if name.ends_with('b') {
        0
    } else if name.ends_with('h') {
        1
    } else if name.ends_with("sw") || data.width == 32 {
        2
    } else {
        3
    };
    if (size < 2 && !signed) && data.width != 32 {
        return Err(fail("unsigned byte/halfword data requires a w register"));
    }
    if name.ends_with("sw") && data.width != 64 {
        return Err(fail("signed word load requires an x destination"));
    }
    let opc = if !load {
        0
    } else if signed {
        if data.width == 64 {
            2
        } else {
            3
        }
    } else {
        1
    };
    let mem = memory(&args[1], args.get(2).map(String::as_str))?;
    if mem.mode != 0 && mem.base.n != 31 && mem.base.n == data.n {
        return Err(fail("writeback overlaps data register"));
    }
    let common = (size << 30) | (opc << 22) | (mem.base.n << 5) | data.n;
    if let Some(index) = mem.index {
        if unscaled {
            return Err(fail(
                "explicit unscaled instruction has no register-offset form",
            ));
        }
        let (option, scaled) = if let Some(extension) = mem.extension {
            let mut tokens = extension.split_whitespace();
            let kind = tokens.next().unwrap_or("");
            let shift = tokens
                .next()
                .map(|v| unsigned(v, size))
                .transpose()?
                .unwrap_or(0);
            if tokens.next().is_some() || shift != 0 && shift != size {
                return Err(fail("register offset shift must be0or element size"));
            }
            let option = match (kind.to_ascii_lowercase().as_str(), index.width) {
                ("lsl", 64) => 3,
                ("uxtw", 32) => 2,
                ("sxtw", 32) => 6,
                ("sxtx", 64) => 7,
                _ => return Err(fail("index width and extension disagree")),
            };
            (
                option,
                u32::from(shift == size && extension.split_whitespace().count() > 1),
            )
        } else {
            if index.width != 64 {
                return Err(fail("w index requires explicit uxtw/sxtw"));
            }
            (3, 0)
        };
        return Ok(Some(
            0x38200800 | common | (index.n << 16) | (option << 13) | (scaled << 12),
        ));
    }
    if !unscaled
        && mem.mode == 0
        && mem.offset >= 0
        && mem.offset % (1 << size) == 0
        && mem.offset / (1 << size) < 4096
    {
        return Ok(Some(
            0x39000000 | common | ((mem.offset as u32 >> size) << 10),
        ));
    }
    if !(-256..=255).contains(&mem.offset) {
        return Err(Error::new(
            "assembly_range",
            "unscaled/pre/post byte offset must fit signed9bits",
        ));
    }
    if unscaled && mem.mode != 0 {
        return Err(fail("explicit unscaled mnemonic has no writeback"));
    }
    Ok(Some(
        0x38000000 | common | ((mem.offset as u32 & 511) << 12) | (mem.mode << 10),
    ))
}
fn arithmetic(name: &str, args: &[String]) -> Result<Option<u32>> {
    let mut values = args.to_vec();
    let (sub, flags) = match name {
        "add" => (false, false),
        "adds" | "cmn" => (false, true),
        "sub" | "neg" => (true, false),
        "subs" | "cmp" | "negs" => (true, true),
        _ => return Ok(None),
    };
    if matches!(name, "cmp" | "cmn") {
        let first = values
            .first()
            .ok_or_else(|| fail("comparison requires operands"))?;
        let width = reg(first)?.width;
        values.insert(0, if width == 64 { "xzr" } else { "wzr" }.into());
    } else if matches!(name, "neg" | "negs") {
        let width = reg(values
            .first()
            .ok_or_else(|| fail("negation requires operands"))?)?
        .width;
        values.insert(1, if width == 64 { "xzr" } else { "wzr" }.into());
    }
    if !matches!(values.len(), 3 | 4) {
        return Err(fail(
            "arithmetic requires destination, source, operand and optional shift",
        ));
    }
    let d = reg(&values[0])?;
    let n = reg(&values[1])?;
    let width = same(&[d, n])?;
    if flags && d.stack {
        return Err(fail("flag-setting arithmetic cannot write sp"));
    }
    let common = sf(width) | (u32::from(sub) << 30) | (u32::from(flags) << 29) | (n.n << 5) | d.n;
    if let Ok(m) = reg(&values[2]) {
        same(&[d, m])?;
        if m.stack {
            return Err(fail("arithmetic operand cannot be sp"));
        }
        let (kind, amount) = values
            .get(3)
            .map(|v| shift(v, width))
            .transpose()?
            .unwrap_or((0, 0));
        if n.stack || d.stack {
            if kind != 0 || amount > 4 || (!flags && d.zero) {
                return Err(fail(
                    "stack-pointer register arithmetic requires lsl0..4 and a real destination/sp",
                ));
            }
            return Ok(Some(
                0x0b200000
                    | common
                    | (m.n << 16)
                    | (if width == 64 { 3 } else { 2 } << 13)
                    | (amount << 10),
            ));
        }
        if kind == 3 {
            return Err(fail("add/sub shifted registers do not support ror"));
        }
        Ok(Some(
            0x0b000000 | common | (kind << 22) | (m.n << 16) | (amount << 10),
        ))
    } else {
        if n.zero || (!flags && d.zero) {
            return Err(fail("immediate arithmetic register31 means sp; use explicit sp or a flag-setting zero destination"));
        }
        let value = number(&values[2])?;
        if value < 0 {
            return Err(fail("add/sub immediate must be nonnegative; choose the opposite operation for subtraction"));
        }
        let (amount, value) = if let Some(shift_) = values.get(3) {
            let (kind, amount) = shift(shift_, width)?;
            if kind != 0 || !matches!(amount, 0 | 12) {
                return Err(fail("immediate arithmetic supports lsl0or12"));
            }
            (amount, value)
        } else if value > 4095 && value % 4096 == 0 {
            (12, value / 4096)
        } else {
            (0, value)
        };
        if value > 4095 {
            return Err(Error::new(
                "assembly_range",
                "arithmetic immediate must fit12bits with optional12-bit shift",
            ));
        }
        Ok(Some(
            0x11000000 | common | (u32::from(amount == 12) << 22) | ((value as u32) << 10),
        ))
    }
}
fn logical(name: &str, args: &[String]) -> Result<Option<u32>> {
    let (opc, invert) = match name {
        "and" => (0, false),
        "orr" => (1, false),
        "eor" => (2, false),
        "ands" | "tst" => (3, false),
        "bic" => (0, true),
        "orn" | "mvn" => (1, true),
        "eon" => (2, true),
        "bics" => (3, true),
        _ => return Ok(None),
    };
    let mut args = args.to_vec();
    if name == "tst" {
        let width = reg(args.first().ok_or_else(|| fail("tst requires operands"))?)?.width;
        args.insert(0, if width == 64 { "xzr" } else { "wzr" }.into());
    }
    if name == "mvn" {
        let width = reg(args.first().ok_or_else(|| fail("mvn requires operands"))?)?.width;
        args.insert(1, if width == 64 { "xzr" } else { "wzr" }.into());
    }
    if !matches!(args.len(), 3 | 4) {
        return Err(fail(
            "logical operation requires destination, source, operand and optional shift",
        ));
    }
    let d = reg(&args[0])?;
    let n = reg(&args[1])?;
    let width = same(&[d, n])?;
    plain(&[d, n])?;
    let common = sf(width) | (opc << 29) | (n.n << 5) | d.n;
    if let Ok(m) = reg(&args[2]) {
        same(&[d, m])?;
        plain(&[m])?;
        let (kind, amount) = args
            .get(3)
            .map(|v| shift(v, width))
            .transpose()?
            .unwrap_or((0, 0));
        Ok(Some(
            0x0a000000
                | common
                | (kind << 22)
                | (u32::from(invert) << 21)
                | (m.n << 16)
                | (amount << 10),
        ))
    } else {
        if invert || args.len() != 3 || d.zero && opc != 3 {
            return Err(fail(
                "this logical immediate destination/form is unsupported",
            ));
        }
        let value = bounded(number(&args[2])?, width)?;
        let (n, rotation, mask) = logical_immediate(value, width).ok_or_else(|| {
            Error::new(
                "assembly_range",
                "immediate is not an AArch64 repeated rotated contiguous bit mask",
            )
        })?;
        Ok(Some(
            0x12000000 | common | (n << 22) | (rotation << 16) | (mask << 10),
        ))
    }
}
fn bit_operation(name: &str, args: &[String]) -> Result<Option<u32>> {
    let operation = match name {
        "lsl" | "lslv" => 0,
        "lsr" | "lsrv" => 1,
        "asr" | "asrv" => 2,
        "ror" | "rorv" => 3,
        _ => return Ok(None),
    };
    if args.len() != 3 {
        return Err(fail("shift requires destination, source and count"));
    }
    let d = reg(&args[0])?;
    let n = reg(&args[1])?;
    let width = same(&[d, n])?;
    plain(&[d, n])?;
    let common = sf(width) | (n.n << 5) | d.n;
    if let Ok(m) = reg(&args[2]) {
        same(&[d, m])?;
        plain(&[m])?;
        return Ok(Some(0x1ac02000 | common | (m.n << 16) | (operation << 10)));
    }
    if name.ends_with('v') {
        return Err(fail("variable shift requires a register count"));
    }
    let amount = unsigned(&args[2], width - 1)?;
    if operation == 3 {
        return Ok(Some(
            0x13800000 | common | (u32::from(width == 64) << 22) | (n.n << 16) | (amount << 10),
        ));
    }
    let (rotation, mask) = if operation == 0 {
        ((width - amount) % width, width - amount - 1)
    } else {
        (amount, width - 1)
    };
    Ok(Some(
        (if operation == 2 {
            0x13000000
        } else {
            0x53000000
        }) | common
            | (u32::from(width == 64) << 22)
            | (rotation << 16)
            | (mask << 10),
    ))
}
fn one_word(
    s: &Statement,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Vec<u32>> {
    let name = s.mnemonic.as_str();
    let args = &s.operands;
    if name == "nop" && args.is_empty() {
        return Ok(vec![0xd503201f]);
    }
    if name == "brk" && args.len() == 1 {
        return Ok(vec![0xd4200000 | (unsigned(&args[0], 65535)? << 5)]);
    }
    if matches!(name, "br" | "blr" | "ret") {
        let n = if name == "ret" && args.is_empty() {
            reg("x30")?
        } else if args.len() == 1 {
            reg(&args[0])?
        } else {
            return Err(fail(
                "register branch expects one x register; ret can omit x30",
            ));
        };
        if n.width != 64 || n.n == 31 {
            return Err(fail("branch register must be x0..x30"));
        }
        return Ok(vec![
            (match name {
                "br" => 0xd61f0000,
                "blr" => 0xd63f0000,
                _ => 0xd65f0000,
            }) | (n.n << 5),
        ]);
    }
    if matches!(name, "b" | "bl") && args.len() == 1 {
        return Ok(vec![
            (if name == "bl" { 0x94000000 } else { 0x14000000 })
                | displacement(&args[0], labels, pc, 26, provisional)?,
        ]);
    }
    if let Some(cond) = name.strip_prefix("b.") {
        if args.len() != 1 {
            return Err(fail("conditional branch requires one target"));
        }
        return Ok(vec![
            0x54000000
                | (displacement(&args[0], labels, pc, 19, provisional)? << 5)
                | condition(cond)?,
        ]);
    }
    if matches!(name, "cbz" | "cbnz") && args.len() == 2 {
        let n = reg(&args[0])?;
        plain(&[n])?;
        return Ok(vec![
            0x34000000
                | sf(n.width)
                | (u32::from(name == "cbnz") << 24)
                | (displacement(&args[1], labels, pc, 19, provisional)? << 5)
                | n.n,
        ]);
    }
    if matches!(name, "tbz" | "tbnz") && args.len() == 3 {
        let n = reg(&args[0])?;
        plain(&[n])?;
        let bit = unsigned(&args[1], n.width - 1)?;
        return Ok(vec![
            0x36000000
                | ((bit >> 5) << 31)
                | (u32::from(name == "tbnz") << 24)
                | ((bit & 31) << 19)
                | (displacement(&args[2], labels, pc, 14, provisional)? << 5)
                | n.n,
        ]);
    }
    if matches!(name, "adr" | "adrp") && args.len() == 2 {
        let d = reg(&args[0])?;
        plain(&[d])?;
        if d.width != 64 {
            return Err(fail("address generation requires an x destination"));
        }
        let destination = target(&args[1], labels, pc, provisional)?;
        let delta = if name == "adrp" {
            ((destination & !4095) as i128 - (pc & !4095) as i128) / 4096
        } else {
            destination as i128 - pc as i128
        };
        if !(-(1i128 << 20)..(1i128 << 20)).contains(&delta) {
            return Err(Error::new(
                "assembly_range",
                "address generation target exceeds signed21bits",
            ));
        }
        let bits = delta as u32 & 0x1fffff;
        return Ok(vec![
            (if name == "adrp" {
                0x90000000
            } else {
                0x10000000
            }) | ((bits & 3) << 29)
                | ((bits >> 2) << 5)
                | d.n,
        ]);
    }
    if name == "mov" && args.len() == 2 {
        let d = reg(&args[0])?;
        if let Ok(n) = reg(&args[1]) {
            let width = same(&[d, n])?;
            if d.stack || n.stack {
                if d.zero || n.zero {
                    return Err(fail("sp move alias cannot use a zero register"));
                }
                return Ok(vec![0x11000000 | sf(width) | (n.n << 5) | d.n]);
            }
            return Ok(vec![0x2a0003e0 | sf(width) | (n.n << 16) | d.n]);
        }
        return move_constant(d, number(&args[1])?);
    }
    if matches!(name, "movz" | "movn" | "movk") && matches!(args.len(), 2 | 3) {
        let d = reg(&args[0])?;
        plain(&[d])?;
        let immediate = unsigned(&args[1], 65535)?;
        let amount = if let Some(text) = args.get(2) {
            let (kind, amount) = shift(text, d.width)?;
            if kind != 0 || !amount.is_multiple_of(16) {
                return Err(fail(
                    "wide move shift must be lsl0/16/32/48 within register width",
                ));
            }
            amount
        } else {
            0
        };
        let base = match name {
            "movz" => 0x52800000,
            "movn" => 0x12800000,
            _ => 0x72800000,
        };
        return Ok(vec![
            base | sf(d.width) | ((amount / 16) << 21) | (immediate << 5) | d.n,
        ]);
    }
    if let Some(word) = load_store(name, args, pc, labels, provisional)? {
        return Ok(vec![word]);
    }
    if let Some(word) = arithmetic(name, args)? {
        return Ok(vec![word]);
    }
    if let Some(word) = logical(name, args)? {
        return Ok(vec![word]);
    }
    if let Some(word) = bit_operation(name, args)? {
        return Ok(vec![word]);
    }
    if matches!(name, "mul" | "mneg" | "madd" | "msub" | "sdiv" | "udiv") {
        let expected = if matches!(name, "madd" | "msub") {
            4
        } else {
            3
        };
        if args.len() != expected {
            return Err(fail("multiply/divide operand count differs"));
        }
        let d = reg(&args[0])?;
        let n = reg(&args[1])?;
        let m = reg(&args[2])?;
        let width = same(&[d, n, m])?;
        plain(&[d, n, m])?;
        let common = sf(width) | (m.n << 16) | (n.n << 5) | d.n;
        if matches!(name, "sdiv" | "udiv") {
            return Ok(vec![
                (if name == "sdiv" {
                    0x1ac00c00
                } else {
                    0x1ac00800
                }) | common,
            ]);
        }
        let a = if expected == 4 {
            reg(&args[3])?
        } else {
            reg(if width == 64 { "xzr" } else { "wzr" })?
        };
        same(&[d, a])?;
        plain(&[a])?;
        return Ok(vec![
            0x1b000000 | common | (u32::from(matches!(name, "mneg" | "msub")) << 15) | (a.n << 10),
        ]);
    }
    if matches!(
        name,
        "csel" | "csinc" | "csinv" | "csneg" | "cset" | "csetm"
    ) {
        let alias = matches!(name, "cset" | "csetm");
        if args.len() != if alias { 2 } else { 4 } {
            return Err(fail("conditional select operand count differs"));
        }
        let d = reg(&args[0])?;
        plain(&[d])?;
        let (n, m, cond) = if alias {
            let c = condition(&args[1])?;
            if c >= 14 {
                return Err(fail("conditional set requires a non-always condition"));
            }
            let z = reg(if d.width == 64 { "xzr" } else { "wzr" })?;
            (z, z, c ^ 1)
        } else {
            (reg(&args[1])?, reg(&args[2])?, condition(&args[3])?)
        };
        same(&[d, n, m])?;
        plain(&[n, m])?;
        let op = match name {
            "csinc" | "cset" => 1 << 10,
            "csinv" | "csetm" => 1 << 30,
            "csneg" => (1 << 30) | (1 << 10),
            _ => 0,
        };
        return Ok(vec![
            0x1a800000 | sf(d.width) | op | (m.n << 16) | (cond << 12) | (n.n << 5) | d.n,
        ]);
    }
    if matches!(name, "clz" | "cls" | "rbit" | "rev" | "rev16" | "rev32") && args.len() == 2 {
        let d = reg(&args[0])?;
        let n = reg(&args[1])?;
        let width = same(&[d, n])?;
        plain(&[d, n])?;
        if name == "rev32" && width != 64 {
            return Err(fail("rev32 requires x registers"));
        }
        let op = match name {
            "rbit" => 0,
            "rev16" => 1,
            "rev32" => 2,
            "rev" => {
                if width == 64 {
                    3
                } else {
                    2
                }
            }
            "clz" => 4,
            _ => 5,
        };
        return Ok(vec![0x5ac00000 | sf(width) | (op << 10) | (n.n << 5) | d.n]);
    }
    Err(fail(
        "unsupported AArch64 scalar instruction/form in this assembly profile",
    ))
}
pub(super) fn encode(
    s: &Statement,
    pc: u64,
    labels: &BTreeMap<String, Address>,
    provisional: bool,
) -> Result<Vec<u8>> {
    Ok(one_word(s, pc, labels, provisional)?
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect())
}
