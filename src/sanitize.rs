//! Contextual encoders for untrusted text.
//!
//! Every string that originates from a network peer, certificate, artifact, or
//! imported evidence must pass through one of these encoders before it reaches
//! a report sink. The encoders never panic and never emit raw control bytes.

use core::fmt::Write as _;

/// Escapes a string for HTML text and quoted attribute contexts.
///
/// Escapes `&`, `<`, `>`, `"`, and `'`.
#[inline]
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(character),
        }
    }

    output
}

/// Escapes a string for a JSON string value.
///
/// Escapes quotes, backslashes, C0/C1 controls, DEL, and the U+2028/U+2029
/// line separators. The caller is responsible for the surrounding quotes.
#[inline]
#[must_use]
pub fn escape_json(input: &str) -> String {
    let mut output = String::with_capacity(input.len().saturating_add(2));
    for character in input.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}' => {
                if write!(output, "\\u{:04x}", u32::from(character)).is_err() {
                    return output;
                }
            }
            '\u{2028}' => output.push_str("\\u2028"),
            '\u{2029}' => output.push_str("\\u2029"),
            _ => output.push(character),
        }
    }

    output
}

/// Removes terminal control characters and bidirectional overrides.
///
/// Strips Unicode control characters (including C0, DEL, and C1), plus the
/// directional formatting characters that can spoof terminal output.
#[inline]
#[must_use]
pub fn strip_terminal_controls(input: &str) -> String {
    input
        .chars()
        .filter(|character| !is_terminal_forbidden(*character))
        .collect()
}

fn is_terminal_forbidden(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{escape_html, escape_json, strip_terminal_controls};

    #[test]
    fn html_escapes_all_five_entities() {
        assert_eq!(
            escape_html("<script>alert(\"x&y\")</script>"),
            "&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt;"
        );
        assert_eq!(escape_html("it's"), "it&#39;s");
    }

    #[test]
    fn json_escapes_quotes_backslashes_and_controls() {
        assert_eq!(escape_json("a\nb\0\""), "a\\nb\\u0000\\\"");
        assert_eq!(escape_json("\\"), "\\\\");
        assert_eq!(escape_json("\u{2028}\u{2029}"), "\\u2028\\u2029");
    }

    #[test]
    fn terminal_strips_control_sequences_and_bidi() {
        assert_eq!(
            strip_terminal_controls("\u{1b}[2Jhello\u{7f}\u{202e}"),
            "[2Jhello"
        );
        assert_eq!(
            strip_terminal_controls("\u{1b}]52;c;Zm9v\u{7}\u{1b}\\"),
            "]52;c;Zm9v\\"
        );
    }

    #[test]
    fn terminal_keeps_printable_unicode() {
        assert_eq!(strip_terminal_controls("héllo 世界"), "héllo 世界");
    }
}
