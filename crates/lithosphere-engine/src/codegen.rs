//! Defined C11 for the scalar value graph. All machine arithmetic uses unsigned values.
use crate::{
    high::{Function, Node, Parameter, Value},
    ir::{mask, Binary, Unary},
    Error, Result,
};

pub(crate) const HELPERS: &str = r#"#include <stdint.h>
static inline uint64_t litho_mask(unsigned w) { return w == 64 ? UINT64_MAX : (UINT64_C(1) << w) - 1; }
static inline uint64_t litho_shl(uint64_t x,uint64_t n,unsigned w) { return n >= w ? 0 : (x << n) & litho_mask(w); }
static inline uint64_t litho_shr(uint64_t x,uint64_t n,unsigned w) { return n >= w ? 0 : x >> n; }
static inline uint64_t litho_sar(uint64_t x,uint64_t n,unsigned w) {
    uint64_t m=litho_mask(w), negative=(x >> (w-1)) & 1;
    if (n >= w) return negative ? m : 0;
    if (n == 0) return x & m;
    return ((x >> n) | (negative ? m ^ (m >> n) : 0)) & m;
}
static inline uint64_t litho_parity(uint64_t x) { unsigned p=0; for (unsigned i=0;i<8;i++) p ^= (unsigned)(x >> i) & 1; return p ^ 1; }
static inline uint64_t litho_popcount(uint64_t x,unsigned w) { unsigned n=0; for(unsigned i=0;i<w;i++) n+=(unsigned)(x>>i)&1; return n; }
static inline uint64_t litho_clz(uint64_t x,unsigned w) { unsigned n=0; while(n<w && !((x>>(w-1-n))&1)) n++; return n; }
static inline uint64_t litho_ctz(uint64_t x,unsigned w) { unsigned n=0; while(n<w && !((x>>n)&1)) n++; return n; }
static inline uint64_t litho_bswap(uint64_t x,unsigned w) { uint64_t y=0; for(unsigned i=0;i<w;i+=8) y=(y<<8)|((x>>i)&255); return y; }
static inline uint64_t litho_umul_high(uint64_t a,uint64_t b,unsigned w) {
    uint64_t m=litho_mask(w); a &= m; b &= m;
    uint64_t a0=(uint32_t)a, a1=a>>32, b0=(uint32_t)b, b1=b>>32;
    uint64_t p00=a0*b0, p01=a0*b1, p10=a1*b0, p11=a1*b1;
    uint64_t carry=(p00>>32)+(uint32_t)p01+(uint32_t)p10;
    uint64_t high=p11+(p01>>32)+(p10>>32)+(carry>>32);
    return w == 64 ? high : (((a*b)>>w) | (high<<(64-w))) & m;
}
static inline uint64_t litho_smul_high(uint64_t a,uint64_t b,unsigned w) {
    uint64_t m=litho_mask(w), sign=UINT64_C(1)<<(w-1); a &= m; b &= m;
    return (litho_umul_high(a,b,w)-((a & sign)?b:0)-((b & sign)?a:0)) & m;
}
static inline uint64_t litho_smul_overflow(uint64_t a,uint64_t b,unsigned w) {
    uint64_t sign=UINT64_C(1) << (w-1), m=litho_mask(w), na=(a & sign)!=0, nb=(b & sign)!=0;
    uint64_t aa=na ? (UINT64_C(0)-a)&m : a, bb=nb ? (UINT64_C(0)-b)&m : b;
    uint64_t limit=(na ^ nb) ? sign : sign-1;
    return bb != 0 && aa > limit / bb;
}
static inline uint64_t litho_divide(uint64_t hi,uint64_t lo,uint64_t d,unsigned w,unsigned is_signed,unsigned remainder,uint64_t *fault) {
    if (*fault) return 0;
    uint64_t m=litho_mask(w), sign=UINT64_C(1)<<(w-1); hi &= m; lo &= m; d &= m;
    if (!d) { *fault=7; return 0; }
    unsigned negative_n=is_signed && (hi & sign), negative_d=is_signed && (d & sign);
    if (negative_n) { lo=(UINT64_C(0)-lo)&m; hi=(~hi+(lo==0))&m; }
    if (negative_d) d=(UINT64_C(0)-d)&m;
    if (hi >= d) { *fault=7; return 0; }
    uint64_t q=0,r=hi;
    for (unsigned bit=w;bit-- > 0;) {
        unsigned carry=(unsigned)(r>>(w-1));
        r=((r<<1)&m)|((lo>>bit)&1);
        unsigned take=carry || r>=d;
        if (take) r=(r-d)&m;
        q=(q<<1)|take;
    }
    unsigned negative_q=negative_n ^ negative_d;
    if (is_signed && q > (negative_q ? sign : sign-1)) { *fault=7; return 0; }
    if (negative_q) q=(UINT64_C(0)-q)&m;
    if (negative_n) r=(UINT64_C(0)-r)&m;
    return remainder ? r : q;
}
"#;
fn signature(f: &Function) -> String {
    format!(
        "uint{}_t lithosphere_function({})",
        f.return_width,
        if f.parameters.is_empty() {
            "void".into()
        } else {
            f.parameters
                .iter()
                .map(|p| format!("uint64_t arg{}", p.index))
                .collect::<Vec<_>>()
                .join(", ")
        }
    )
}
pub(crate) fn node_expression(nodes: &[Node], n: usize) -> Result<String> {
    let node = &nodes[n];
    let expression = match &node.value {
        Value::Constant { value } => format!("UINT64_C({value})"),
        Value::Argument { index } => format!("arg{index}"),
        Value::Unknown { .. }
        | Value::Phi { .. }
        | Value::Load { .. }
        | Value::Divide { .. }
        | Value::ContextRead { .. }
        | Value::Float { .. }
        | Value::FloatIntrinsic { .. }
        | Value::AtomicOld { .. }
        | Value::SystemRegister { .. }
        | Value::EntryRegister { .. }
        | Value::CallRegister { .. } => {
            return Err(Error::new(
                "invalid_high_ir",
                "cannot emit an unknown scalar value",
            ))
        }
        Value::Binary { op, left, right } => {
            let a = format!("v{left}");
            let b = format!("v{right}");
            let width = nodes[*left].width;
            match op {
                Binary::Add => format!("{a} + {b}"),
                Binary::Sub => format!("{a} - {b}"),
                Binary::Mul => format!("{a} * {b}"),
                Binary::UnsignedMultiplyHigh => format!("litho_umul_high({a},{b},{width})"),
                Binary::SignedMultiplyHigh => format!("litho_smul_high({a},{b},{width})"),
                Binary::SignedMultiplyOverflow => format!("litho_smul_overflow({a},{b},{width})"),
                Binary::And => format!("{a} & {b}"),
                Binary::Or => format!("{a} | {b}"),
                Binary::Xor => format!("{a} ^ {b}"),
                Binary::Eq => format!("{a} == {b}"),
                Binary::Ult => format!("{a} < {b}"),
                Binary::Slt => {
                    let sign = 1u64 << (width - 1);
                    format!("({a} ^ UINT64_C({sign:#x})) < ({b} ^ UINT64_C({sign:#x}))")
                }
                Binary::Shl => format!("litho_shl({a},{b},{width})"),
                Binary::Shr => format!("litho_shr({a},{b},{width})"),
                Binary::Sar => format!("litho_sar({a},{b},{width})"),
            }
        }
        Value::Unary { op, input } => {
            let a = format!("v{input}");
            match op {
                Unary::Not => format!("~{a}"),
                Unary::Parity => format!("litho_parity({a})"),
                Unary::PopulationCount => format!("litho_popcount({a},{})", node.width),
                Unary::LeadingZeros => format!("litho_clz({a},{})", node.width),
                Unary::TrailingZeros => format!("litho_ctz({a},{})", node.width),
                Unary::ByteSwap => format!("litho_bswap({a},{})", node.width),
                Unary::Truncate | Unary::ZeroExtend => a,
                Unary::SignExtend => {
                    let sign = 1u64 << (nodes[*input].width - 1);
                    format!("({a} ^ UINT64_C({sign:#x})) - UINT64_C({sign:#x})")
                }
            }
        }
        Value::Select {
            condition,
            when_true,
            when_false,
        } => format!("v{condition} ? v{when_true} : v{when_false}"),
    };
    Ok(format!(
        "({expression}) & UINT64_C({:#x})",
        mask(node.width)
    ))
}
pub fn emit(function: &Function) -> Result<String> {
    verify(function)?;
    let mut out = String::from(HELPERS);
    out.push_str(&signature(function));
    out.push_str(" {\n");
    for index in unused_arguments(&function.parameters, &function.nodes) {
        out.push_str(&format!("    (void)arg{index};\n"));
    }
    for n in &function.nodes {
        out.push_str(&format!(
            "    uint64_t v{} = {};\n",
            n.id,
            node_expression(&function.nodes, n.id)?
        ));
    }
    out.push_str(&format!(
        "    return (uint{}_t)v{};\n}}\n",
        function.return_width, function.return_value
    ));
    if out.len() > 2 * 1024 * 1024 {
        return Err(Error::new(
            "analysis_limit",
            "generated scalar output exceeds 2 MiB",
        ));
    }
    Ok(out)
}
/// ABI argument slots before a live later argument remain in the C signature.
/// Mark only syntactically unused slots; this does not infer source parameters.
pub(crate) fn unused_arguments(parameters: &[Parameter], nodes: &[Node]) -> Vec<usize> {
    parameters
        .iter()
        .filter_map(|parameter| {
            (!nodes.iter().any(
                |node| matches!(node.value, Value::Argument { index } if index == parameter.index),
            ))
            .then_some(parameter.index)
        })
        .collect()
}
pub fn verify(f: &Function) -> Result<()> {
    if !matches!(f.return_width, 32 | 64) || f.return_value >= f.nodes.len() {
        return Err(Error::new("invalid_high_ir", "invalid scalar return"));
    }
    for (id, node) in f.nodes.iter().enumerate() {
        if node.id != id || !(1..=64).contains(&node.width) {
            return Err(Error::new(
                "invalid_high_ir",
                "node identity or width is invalid",
            ));
        }
        let inputs = match &node.value {
            Value::Binary { left, right, .. } => vec![*left, *right],
            Value::Unary { input, .. } => vec![*input],
            Value::Select {
                condition,
                when_true,
                when_false,
            } => vec![*condition, *when_true, *when_false],
            _ => vec![],
        };
        if inputs.iter().any(|&input| input >= id) {
            return Err(Error::new(
                "invalid_high_ir",
                "node graph is not topologically ordered",
            ));
        }
        match &node.value {
            Value::Argument { index } if *index >= f.parameters.len() || node.width != 64 => {
                return Err(Error::new("invalid_high_ir", "invalid argument"))
            }
            Value::Binary { op, left, right } => {
                let w = f.nodes[*left].width;
                if f.nodes[*right].width != w
                    || node.width
                        != if matches!(
                            op,
                            Binary::Eq | Binary::Ult | Binary::Slt | Binary::SignedMultiplyOverflow
                        ) {
                            1
                        } else {
                            w
                        }
                {
                    return Err(Error::new("invalid_high_ir", "binary widths differ"));
                }
            }
            Value::Unary { op, input } => {
                let w = f.nodes[*input].width;
                let valid = match op {
                    Unary::Not
                    | Unary::PopulationCount
                    | Unary::LeadingZeros
                    | Unary::TrailingZeros => node.width == w,
                    Unary::ByteSwap => node.width == w && w.is_multiple_of(8),
                    Unary::Parity => node.width == 1,
                    Unary::Truncate => node.width <= w,
                    Unary::SignExtend | Unary::ZeroExtend => node.width >= w,
                };
                if !valid {
                    return Err(Error::new("invalid_high_ir", "unary width mismatch"));
                }
            }
            Value::Select {
                condition,
                when_true,
                when_false,
            } if f.nodes[*condition].width != 1
                || node.width != f.nodes[*when_true].width
                || node.width != f.nodes[*when_false].width =>
            {
                return Err(Error::new("invalid_high_ir", "select widths differ"))
            }
            Value::Unknown { .. }
            | Value::Phi { .. }
            | Value::Load { .. }
            | Value::Divide { .. }
            | Value::ContextRead { .. }
            | Value::Float { .. }
            | Value::FloatIntrinsic { .. }
            | Value::AtomicOld { .. }
            | Value::SystemRegister { .. }
            | Value::EntryRegister { .. }
            | Value::CallRegister { .. } => {
                return Err(Error::new(
                    "invalid_high_ir",
                    "unknown value in completed scalar graph",
                ))
            }
            _ => {}
        }
    }
    if f.nodes[f.return_value].width != f.return_width {
        return Err(Error::new("invalid_high_ir", "return width differs"));
    }
    Ok(())
}
pub fn pseudocode(f: &Function) -> String {
    // Render the same value graph compactly; C export above retains defined helpers.
    let mut lines = vec![format!("{} {{", signature(f))];
    for n in &f.nodes {
        if let Ok(expression) = node_expression(&f.nodes, n.id) {
            lines.push(format!("    u{} v{} = {};", n.width, n.id, expression));
        }
    }
    lines.push(format!("    return v{};", f.return_value));
    lines.push("}".into());
    lines.join("\n")
}
