//! Ciphertext as lower-case hex text: the v5 layer allows no blob outside `object_original.bytes` (ADR 0086 item 4).
//!
//! Pattern: Adapter (bytes to the one text form the typed table accepts and back). Only SEALED bytes pass here; a
//! plain value never becomes text in this crate.

/// The hex text of `bytes`.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for x in bytes {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// The bytes of hex text; `None` when it is not hex (a damaged row).
#[must_use]
pub fn decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
