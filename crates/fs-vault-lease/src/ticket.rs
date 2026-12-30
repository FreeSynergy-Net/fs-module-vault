//! Pattern: Value Object – [`Ticket`], the handle a network git run holds: 128 random bits written as 22 characters of the URL-safe
//! base64 alphabet (letters, digits, `_`, `-`; no padding), and [`TicketId`], the number the audit names it by.
//!
//! # Guarantees
//! 1. The bits come from the OS random source; a ticket is no GitHub secret, but it lets its holder ask for a token, so its
//!    `Debug` is redacted and the audit names only its [`TicketId`].
//! 2. The text is at most 256 bytes of letters, digits, `_` and `-` (22 here), the shape the git kind and its helper carry.

use std::fmt;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The handle of one ticket, as text.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Ticket(String);

/// The number of a ticket in the audit (counted from 1 per vault process; never the ticket text).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TicketId(pub u64);

/// The 22 characters of `bits` in the URL-safe base64 alphabet, without padding (RFC 4648 section 5): 21 characters of 6 bits, then
/// the last 2 bits followed by 4 zero bits.
fn encode(bits: [u8; 16]) -> String {
    let value = u128::from_be_bytes(bits);
    let char_of = |six: u128| char::from(ALPHABET[usize::try_from(six & 0x3f).unwrap_or(0)]);
    let mut text: String = (1..=21)
        .map(|index| char_of(value >> (128 - 6 * index)))
        .collect();
    text.push(char_of((value & 0b11) << 4));
    text
}

impl Ticket {
    /// A fresh ticket from the OS random source; `None` when the source fails.
    pub(crate) fn fresh() -> Option<Self> {
        let mut bits = [0_u8; 16];
        getrandom::fill(&mut bits).ok()?;
        Some(Self(encode(bits)))
    }

    /// The text the git run carries (for its helper).
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ticket(..)")
    }
}

impl fmt::Display for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ticket-{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_22_url_safe_characters_and_redacted() {
        let ticket = Ticket::fresh().expect("randomness");
        assert_eq!(ticket.as_text().len(), 22);
        assert!(
            ticket
                .as_text()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        );
        assert_ne!(ticket, Ticket::fresh().unwrap());
        assert_eq!(format!("{ticket:?}"), "Ticket(..)");
        assert_eq!(encode([0; 16]), "A".repeat(22));
        assert_eq!(encode([0xff; 16]), format!("{}w", "_".repeat(21)));
        // RFC 4648 test shape: the bytes 0xfb 0xff then zeros start with "-_".
        let mut bits = [0_u8; 16];
        bits[0] = 0xfb;
        bits[1] = 0xff;
        assert!(encode(bits).starts_with("-_8"));
    }
}
