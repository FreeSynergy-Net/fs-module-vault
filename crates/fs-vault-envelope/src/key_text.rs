//! `KeyFileText`: the five lines of `vault.key`, as text. No secret is readable in it: the way word is public, the two blobs are sealed.
//!
//! Pattern: Value Object + Parser – one strict reader: exactly five lines, a fixed first line, lower-case hex, nothing after the last line. Every
//! other shape is refused with ONE answer (a refusal that tells which line was wrong would be an oracle for a file writer).
//!
//! Lines: `fs-vault-key 2` · way word · hex of the identity sealed by the way · hex of the payload sealed to the identity ([`crate::KeyRecord`]) ·
//! the counter of security-relevant writes with its MAC ([`crate::RecordCounter`]). A file of the first shape (four lines) is refused, never migrated.

use crate::{RecordCounter, Refusal, Sealed, SealedIdentity};

const MAGIC: &str = "fs-vault-key 2";
/// The largest file this reader looks at: a bigger file is refused before it is parsed.
pub const FILE_MAX: usize = 16 * 1024;
/// The longest line (hex of a sealed blob) that is read: the identity and the payload are a few hundred bytes; the reader allows a wide margin, not a file.
pub const LINE_MAX: usize = 8 * 1024;

/// The parsed lines of `vault.key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileText {
    /// The plain way word; the SAME word is inside the sealed payload and the two are compared after opening.
    pub way: String,
    /// The vault identity, sealed by the way.
    pub identity: SealedIdentity,
    /// The record payload, sealed to the identity.
    pub payload: Sealed,
    /// The counter of security-relevant writes, beside the payload, under its own MAC.
    pub counter: RecordCounter,
}

impl KeyFileText {
    /// The text to write (ends with a newline).
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "{MAGIC}\n{}\n{}\n{}\n{}\n",
            self.way,
            hex(self.identity.as_bytes()),
            hex(self.payload.as_bytes()),
            self.counter.render()
        )
    }

    /// Read the text of a file.
    ///
    /// # Errors
    /// [`Refusal::Refused`], one answer, for any shape that is not exactly the four lines.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        if text.len() > FILE_MAX {
            return Err(Refusal::Refused);
        }
        let body = text.strip_suffix('\n').ok_or(Refusal::Refused)?;
        let mut lines = body.split('\n');
        let (Some(magic), Some(way), Some(identity), Some(payload), Some(counter), None) = (
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
        ) else {
            return Err(Refusal::Refused);
        };
        let word = !way.is_empty()
            && way
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let long = [way, identity, payload].iter().any(|l| l.len() > LINE_MAX);
        if magic != MAGIC || !word || long {
            return Err(Refusal::Refused);
        }
        Ok(Self {
            way: way.to_owned(),
            identity: SealedIdentity::from_bytes(unhex(identity)?),
            payload: Sealed::from_bytes(unhex(payload)?),
            counter: RecordCounter::parse(counter)?,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(text: &str) -> Result<Vec<u8>, Refusal> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return Err(Refusal::Refused);
    }
    text.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = nibble(p[0])?;
            let lo = nibble(p[1])?;
            Ok(hi << 4 | lo)
        })
        .collect()
}

const fn nibble(b: u8) -> Result<u8, Refusal> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Refusal::Refused),
    }
}
