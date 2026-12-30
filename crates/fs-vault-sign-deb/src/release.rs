//! Pattern: Value Object – [`ReleaseText`], the bytes of an apt Release file once they are known to be one (parse, don't validate).
//!
//! # Guarantees
//! 1. A [`ReleaseText`] is UTF-8 without NUL and without a carriage return, not empty, one paragraph (no empty line inside; one
//!    final LF is allowed), every line a field line (`Name:` with a name of letters, digits and inner `-`) or a continuation line
//!    (starting with a space or a tab), the first line a field line, with a `Suite:` or a `Codename:` field and a `SHA256:` field
//!    (field names compared without case, as deb822 does).
//! 2. So no line of a Release text starts with `-`: the end of the clear-signed text cannot be forged from inside it.

use crate::SignDebRefused;

/// The text of an apt Release file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReleaseText<'a>(&'a str);

/// The field name of a field line (`None` for a continuation line or a line that is neither).
fn field_name(line: &str) -> Option<&str> {
    let (name, _) = line.split_once(':')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    let inner = chars.all(|c| c.is_ascii_alphanumeric() || c == '-');
    (first.is_ascii_alphanumeric() && inner && !name.ends_with('-')).then_some(name)
}

fn continuation(line: &str) -> bool {
    line.starts_with([' ', '\t'])
}

impl<'a> ReleaseText<'a> {
    /// The Release text of `bytes`.
    ///
    /// # Errors
    /// [`SignDebRefused::LineEndings`] for a carriage return; [`SignDebRefused::NotARelease`] for anything else that breaks the
    /// shape above.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, SignDebRefused> {
        let text = std::str::from_utf8(bytes).map_err(|_| SignDebRefused::NotARelease)?;
        if text.contains('\r') {
            return Err(SignDebRefused::LineEndings);
        }
        if text.is_empty() || text.contains('\0') {
            return Err(SignDebRefused::NotARelease);
        }
        let lines: Vec<&str> = text
            .strip_suffix('\n')
            .unwrap_or(text)
            .split('\n')
            .collect();
        if lines.first().and_then(|line| field_name(line)).is_none() {
            return Err(SignDebRefused::NotARelease);
        }
        let mut names = Vec::with_capacity(lines.len());
        for line in &lines {
            if continuation(line) {
                continue;
            }
            names.push(field_name(line).ok_or(SignDebRefused::NotARelease)?);
        }
        let has = |wanted: &str| names.iter().any(|name| name.eq_ignore_ascii_case(wanted));
        if !(has("Suite") || has("Codename")) || !has("SHA256") {
            return Err(SignDebRefused::NotARelease);
        }
        Ok(Self(text))
    }

    /// The text.
    pub(crate) const fn as_str(&self) -> &'a str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str =
        "Origin: FreeSynergy\nSuite: stable\nSHA256:\n 0123 12 main/binary-amd64/Packages\n";

    #[test]
    fn a_release_text_is_accepted_with_or_without_the_final_line_feed() {
        assert!(ReleaseText::parse(GOOD.as_bytes()).is_ok());
        assert!(ReleaseText::parse(GOOD.trim_end().as_bytes()).is_ok());
        let codename = GOOD.replace("Suite:", "Codename:");
        assert!(ReleaseText::parse(codename.as_bytes()).is_ok());
        let lower = GOOD.replace("SHA256:", "sha256:");
        assert!(
            ReleaseText::parse(lower.as_bytes()).is_ok(),
            "field names without case"
        );
    }

    #[test]
    fn what_is_not_a_release_text_is_refused() {
        let refused = |text: &[u8]| ReleaseText::parse(text) == Err(SignDebRefused::NotARelease);
        assert!(refused(b""), "empty");
        assert!(refused(b"\n"), "one empty line");
        assert!(refused(&[0xff, 0xfe]), "not UTF-8");
        assert!(
            refused(GOOD.replace("Origin", "Ori\0gin").as_bytes()),
            "a NUL byte"
        );
        assert!(
            refused(GOOD.replace("Suite: stable", "Label: x").as_bytes()),
            "no Suite or Codename"
        );
        assert!(
            refused(GOOD.replace("SHA256:", "MD5Sum:").as_bytes()),
            "no SHA256"
        );
        assert!(
            refused(format!(" {GOOD}").as_bytes()),
            "a continuation first"
        );
        assert!(
            refused(format!("{GOOD}\n").as_bytes()),
            "an empty line at the end"
        );
        assert!(
            refused(GOOD.replace("Suite:", "\nSuite:").as_bytes()),
            "an empty line inside"
        );
        assert!(
            refused(format!("{GOOD}-----BEGIN PGP SIGNATURE-----\n").as_bytes()),
            "a dash line"
        );
        assert!(
            refused(format!("{GOOD}no field\n").as_bytes()),
            "a line without a colon"
        );
        assert!(
            refused(GOOD.replace("Origin:", "Ori gin:").as_bytes()),
            "a space in a name"
        );
        assert!(
            refused(GOOD.replace("Origin:", "Origin-:").as_bytes()),
            "a dash at the end of a name"
        );
        assert!(
            refused(GOOD.replace("Origin:", ":").as_bytes()),
            "an empty name"
        );
    }

    #[test]
    fn a_carriage_return_is_its_own_refusal() {
        let crlf = GOOD.replace('\n', "\r\n");
        assert_eq!(
            ReleaseText::parse(crlf.as_bytes()),
            Err(SignDebRefused::LineEndings)
        );
        let one = GOOD.replacen('\n', "\r\n", 1);
        assert_eq!(
            ReleaseText::parse(one.as_bytes()),
            Err(SignDebRefused::LineEndings)
        );
    }
}
