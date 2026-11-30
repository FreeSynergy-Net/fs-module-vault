//! Values as lower-case hex text: the v5 layer allows no blob outside `object_original.bytes` (ADR 0086 item 4).
//!
//! Pattern: Adapter (bytes to the one text form the typed table accepts and back); both sides stay in `Secret`.

use fs_types::Secret;

/// The hex text of `bytes`, built in one allocation and wiped on drop.
#[must_use]
pub fn encode(bytes: &Secret<Vec<u8>>) -> Secret<String> {
    use std::fmt::Write as _;
    let b = bytes.expose_secret();
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    Secret::new(s)
}

/// The bytes of hex text; `None` when it is not hex (a damaged row).
#[must_use]
pub fn decode(text: &str) -> Option<Secret<Vec<u8>>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for i in (0..text.len()).step_by(2) {
        match u8::from_str_radix(&text[i..i + 2], 16) {
            Ok(b) => out.push(b),
            Err(_) => {
                drop(Secret::new(out));
                return None;
            }
        }
    }
    Some(Secret::new(out))
}
