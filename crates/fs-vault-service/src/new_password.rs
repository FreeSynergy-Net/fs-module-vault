//! The shipped rule for a new vault password, read from data.
//!
//! Pattern: Value Object (parse, don't validate) over `NewPasswordRule`: the number is data (`data/new-password.toml`); the floor in code
//! (`fs_vault::MIN_CHARS_FLOOR`) holds whatever the data says.

use fs_vault::NewPasswordRule;

/// The shipped default (`data/new-password.toml`).
pub const RULE_SOURCE: &str = include_str!("../data/new-password.toml");

/// The rule a TOML text names, or `None` when the text is no TOML or `min-chars` is missing or not a whole number.
#[must_use]
pub fn parse_rule(text: &str) -> Option<NewPasswordRule> {
    let table: toml::Table = text.parse().ok()?;
    let asked = table.get("min-chars")?.as_integer()?;
    Some(NewPasswordRule::at_least(usize::try_from(asked).ok()?))
}

/// The shipped rule; a broken shipped file gives the floor (never "no rule").
#[must_use]
pub fn standard_rule() -> NewPasswordRule {
    parse_rule(RULE_SOURCE).unwrap_or_else(|| NewPasswordRule::at_least(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_rule_is_twelve_and_the_floor_holds() {
        assert_eq!(standard_rule().min(), 12);
        assert_eq!(
            parse_rule("min-chars = 3").map(NewPasswordRule::min),
            Some(fs_vault::MIN_CHARS_FLOOR)
        );
        assert!(parse_rule("min-chars = \"x\"").is_none());
        assert!(parse_rule("no toml =").is_none());
        assert!(parse_rule("min-chars = -4").is_none());
    }
}
