//! Pattern: Builder – the OpenPGP cleartext signature framework (RFC 4880 §7, RFC 9580 §7): the text that is signed and the
//! clear-signed message around one armored signature, as `GnuPG` writes it (`gpg --clearsign`, the `InRelease` of apt).
//!
//! # Guarantees
//! 1. The signed text: the lines of the input (a line ends at LF; one CR before it is part of the line ending), each without its
//!    trailing spaces and tabs, joined by CR LF; the line ending of the last line is not signed (it belongs to the delimiter of
//!    the signature), so one final LF of the input is not part of the signed text.
//! 2. The message: the header line, one `Hash:` line, an empty line, every line of the input dash-escaped (a line that starts with
//!    `-` or with `From ` gets `- ` in front) and ended by LF, then the armored signature. Trailing whitespace stays in the
//!    message as it was (verifiers drop it, as the signed text does); a CR before LF does not.
//! 3. No crypto here: the signature is made by the vault word over the signed text, and only placed.

/// The header line of a clear-signed message.
const HEADER: &str = "-----BEGIN PGP SIGNED MESSAGE-----";

/// The lines of `text`: split at LF, one final LF ends the last line (it opens no new one), a CR before LF is dropped.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// The bytes the signature of the clear-signed message covers.
pub(crate) fn signed_text(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 32);
    for (number, line) in lines(text).enumerate() {
        if number > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line.trim_end_matches([' ', '\t']).as_bytes());
    }
    out
}

/// The clear-signed message of `text` with the armored signature `armored` made with the hash `hash` (its armor name, `SHA512`).
pub(crate) fn message(text: &str, hash: &str, armored: &str) -> String {
    let mut out = String::with_capacity(text.len() + armored.len() + 64);
    out.push_str(HEADER);
    out.push_str("\nHash: ");
    out.push_str(hash);
    out.push_str("\n\n");
    for line in lines(text) {
        if line.starts_with('-') || line.starts_with("From ") {
            out.push_str("- ");
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(armored);
    if !armored.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";

    #[test]
    fn the_final_line_feed_is_not_signed_but_inner_ones_are_cr_lf() {
        assert_eq!(signed_text("a\nb\n"), b"a\r\nb");
        assert_eq!(signed_text("a\nb"), b"a\r\nb");
        assert_eq!(signed_text("a\n\nb\n"), b"a\r\n\r\nb");
        assert_eq!(
            signed_text("a\n\n"),
            b"a\r\n",
            "an empty last line is a line"
        );
        assert_eq!(signed_text(""), b"");
        assert_eq!(signed_text("\n"), b"");
    }

    #[test]
    fn crlf_input_signs_the_same_text_as_lf_input() {
        assert_eq!(signed_text("a\r\nb\r\n"), signed_text("a\nb\n"));
        assert_eq!(signed_text("a\r\nb"), b"a\r\nb");
        assert_eq!(
            signed_text("a\rb\n"),
            b"a\rb",
            "a lone CR is not a line ending"
        );
    }

    #[test]
    fn trailing_spaces_and_tabs_are_not_signed_other_whitespace_and_leading_ones_are() {
        assert_eq!(signed_text("a \t \nb\t\n"), b"a\r\nb");
        assert_eq!(signed_text("  a\n\tb\n"), b"  a\r\n\tb");
        assert_eq!(
            signed_text("a\u{a0}\n"),
            "a\u{a0}".as_bytes(),
            "only space and tab"
        );
        assert_eq!(signed_text("a \r\n"), b"a", "the CR first, then the spaces");
    }

    #[test]
    fn lines_with_a_dash_or_from_are_escaped_and_nothing_else() {
        let text = "-----BEGIN PGP SIGNATURE-----\n- x\nFrom me\nFromage\n -x\nx-\n";
        let made = message(text, "SHA512", SIGNATURE);
        let body = made
            .strip_prefix("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n")
            .and_then(|rest| rest.strip_suffix(SIGNATURE))
            .unwrap();
        assert_eq!(
            body,
            "- -----BEGIN PGP SIGNATURE-----\n- - x\n- From me\nFromage\n -x\nx-\n"
        );
        let signed = signed_text(text);
        assert!(
            signed.starts_with(b"-----BEGIN"),
            "the signed text is not escaped"
        );
    }

    #[test]
    fn the_message_keeps_trailing_whitespace_drops_cr_and_ends_every_line() {
        let made = message("Suite: stable  \r\nSHA256:", "SHA256", SIGNATURE);
        assert_eq!(
            made,
            format!("{HEADER}\nHash: SHA256\n\nSuite: stable  \nSHA256:\n{SIGNATURE}")
        );
        let unterminated = message("a\n", "SHA512", SIGNATURE.trim_end());
        assert!(unterminated.ends_with("-----END PGP SIGNATURE-----\n"));
        assert!(unterminated.contains("\n\na\n-----BEGIN PGP SIGNATURE-----\n"));
    }
}
