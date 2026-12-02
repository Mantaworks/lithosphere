# Local iterator correction

Based on the published YARA-X1.22.1 crate (BSD3; LICENSE included). One change
in `src/scanner/mod.rs` computes `NonMatchingRules` iterator lengths from the
same bitmap its iterator visits. A condition constraint can skip a private
rule before its nonmatching callback runs, leaving the callback count short
and causing a subtraction overflow in a debug build.

Rule compilation, condition evaluation and pattern matching are unchanged.
The minimized positive/negative/private/saturated regression lives in
`crates/lithosphere-engine/tests/data_rules.rs`. Upstream source, original and
patched file hashes and registry checksum: `docs/p13-yara-patch.json`.
All other crate source files retain their published contents.
