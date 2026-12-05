//! Minimal IMAP command tokenizer and argument helpers.
//!
//! The tokenizer understands atoms, quoted strings, parenthesized lists and
//! literals (`{n}` / `{n+}`). `BODY[...]` sections are kept as a single atom
//! even though they may contain spaces and parentheses.

/// One lexical token of an IMAP command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    LParen,
    RParen,
}

impl Token {
    /// Textual value for atoms, quoted strings and UTF-8 literals.
    pub fn text(&self) -> Option<String> {
        match self {
            Token::Atom(value) | Token::Quoted(value) => Some(value.clone()),
            Token::Literal(value) => String::from_utf8(value.clone()).ok(),
            Token::LParen | Token::RParen => None,
        }
    }

    /// Atom value uppercased (commands and keywords are case-insensitive).
    pub fn upper(&self) -> Option<String> {
        self.text().map(|value| value.to_ascii_uppercase())
    }
}

/// Result of tokenizing one physical line.
pub struct LineTokens {
    pub tokens: Vec<Token>,
    /// Byte length of a literal that follows this line.
    pub literal: Option<usize>,
}

/// Tokenizes one command line (without CRLF).
pub fn tokenize_line(line: &[u8]) -> LineTokens {
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < line.len() {
        match line[index] {
            b' ' | b'\t' => index += 1,
            b'(' => {
                tokens.push(Token::LParen);
                index += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                index += 1;
            }
            b'"' => {
                let (value, next) = quoted(line, index + 1);
                tokens.push(Token::Quoted(value));
                index = next;
            }
            _ => {
                let start = index;
                while index < line.len() {
                    match line[index] {
                        b' ' | b'\t' | b'(' | b')' => break,
                        b'[' => {
                            // BODY[...] may contain spaces and parentheses.
                            index += 1;
                            while index < line.len() && line[index] != b']' {
                                index += 1;
                            }
                            if index < line.len() {
                                index += 1;
                            }
                        }
                        _ => index += 1,
                    }
                }
                let atom = String::from_utf8_lossy(&line[start..index]).into_owned();
                if let Some(length) = literal_marker(&atom) {
                    return LineTokens {
                        tokens,
                        literal: Some(length),
                    };
                }
                tokens.push(Token::Atom(atom));
            }
        }
    }
    LineTokens {
        tokens,
        literal: None,
    }
}

fn quoted(line: &[u8], mut index: usize) -> (String, usize) {
    let mut value = Vec::new();
    while index < line.len() {
        match line[index] {
            b'"' => return (String::from_utf8_lossy(&value).into_owned(), index + 1),
            b'\\' if index + 1 < line.len() => {
                value.push(line[index + 1]);
                index += 2;
            }
            byte => {
                value.push(byte);
                index += 1;
            }
        }
    }
    (String::from_utf8_lossy(&value).into_owned(), index)
}

/// `{123}` or `{123+}` → `Some(123)`.
fn literal_marker(atom: &str) -> Option<usize> {
    let inner = atom.strip_prefix('{')?.strip_suffix('}')?;
    let inner = inner.strip_suffix('+').unwrap_or(inner);
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse().ok()
}

/// Expands an IMAP sequence set (`1,3:5,7:*`) to sorted unique numbers.
///
/// `max` is the highest existing sequence/UID (`*`), or `0` when empty.
pub fn parse_seq_set(spec: &str, max: u32) -> Option<Vec<u32>> {
    if max == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        match part.split_once(':') {
            None => out.push(parse_number(part, max)?),
            Some((start, end)) => {
                let start = parse_number(start, max)?;
                let end = parse_number(end, max)?;
                let (low, high) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                out.extend(low..=high);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn parse_number(value: &str, max: u32) -> Option<u32> {
    if value == "*" {
        return Some(max);
    }
    let number: u32 = value.parse().ok()?;
    (number > 0).then_some(number)
}

/// IMAP wildcard match: `*` matches everything, `%` everything but `/`.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut dp = vec![vec![false; name.len() + 1]; pattern.len() + 1];
    dp[0][0] = true;
    for i in 1..=pattern.len() {
        if matches!(pattern[i - 1], '*' | '%') {
            dp[i][0] = dp[i - 1][0];
        }
        for j in 1..=name.len() {
            dp[i][j] = match pattern[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '%' => dp[i - 1][j] || (dp[i][j - 1] && name[j - 1] != '/'),
                literal => dp[i - 1][j - 1] && literal == name[j - 1],
            };
        }
    }
    dp[pattern.len()][name.len()]
}

/// Quotes a string for an IMAP response (`NIL` is emitted by callers).
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        if character == '"' || character == '\\' {
            out.push('\\');
        }
        out.push(character);
    }
    out.push('"');
    out
}

/// IMAP `nstring`: `NIL` or a quoted string.
pub fn nstring(value: Option<&str>) -> String {
    value.map(quote).unwrap_or_else(|| "NIL".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_atoms_quotes_and_parens() {
        let line = tokenize_line(br#"a1 LOGIN "alice@example.com" secret"#);
        assert_eq!(
            line.tokens,
            vec![
                Token::Atom("a1".into()),
                Token::Atom("LOGIN".into()),
                Token::Quoted("alice@example.com".into()),
                Token::Atom("secret".into()),
            ]
        );
        assert!(line.literal.is_none());

        let line = tokenize_line(b"a2 STORE 1 +FLAGS (\\Seen \\Flagged)");
        assert_eq!(
            line.tokens,
            vec![
                Token::Atom("a2".into()),
                Token::Atom("STORE".into()),
                Token::Atom("1".into()),
                Token::Atom("+FLAGS".into()),
                Token::LParen,
                Token::Atom("\\Seen".into()),
                Token::Atom("\\Flagged".into()),
                Token::RParen,
            ]
        );
    }

    #[test]
    fn body_sections_stay_single_atoms() {
        let line = tokenize_line(b"a3 FETCH 1 (UID BODY.PEEK[HEADER.FIELDS (From To)])");
        assert!(line
            .tokens
            .contains(&Token::Atom("BODY.PEEK[HEADER.FIELDS (From To)]".into())));
    }

    #[test]
    fn detects_literals() {
        let line = tokenize_line(b"a4 APPEND INBOX (\\Seen) {12}");
        assert_eq!(line.literal, Some(12));
        assert!(line.tokens.contains(&Token::Atom("\\Seen".into())));
        assert_eq!(line.tokens.last(), Some(&Token::RParen));
        let line = tokenize_line(b"a5 LOGIN {5+}");
        assert_eq!(line.literal, Some(5));
    }

    #[test]
    fn parses_sequence_sets() {
        assert_eq!(
            parse_seq_set("1,3:5,7:*", 9),
            Some(vec![1, 3, 4, 5, 7, 8, 9])
        );
        assert_eq!(parse_seq_set("*", 4), Some(vec![4]));
        assert_eq!(parse_seq_set("5:2", 9), Some(vec![2, 3, 4, 5]));
        assert_eq!(parse_seq_set("0", 9), None);
        assert_eq!(parse_seq_set("x", 9), None);
        assert_eq!(parse_seq_set("*", 0), Some(vec![]));
    }

    #[test]
    fn wildcard_semantics() {
        assert!(wildcard_match("*", "INBOX"));
        assert!(wildcard_match("*", "Archive/2025"));
        assert!(wildcard_match("%", "INBOX"));
        assert!(!wildcard_match("%", "Archive/2025"));
        assert!(wildcard_match("Archive/%", "Archive/2025"));
        assert!(!wildcard_match("Archive/%", "Archive/2025/Jan"));
        assert!(wildcard_match("Arch*", "Archive"));
        assert!(!wildcard_match("arch*", "Archive"));
    }

    #[test]
    fn quoting_escapes_specials() {
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(nstring(None), "NIL");
        assert_eq!(nstring(Some("hi")), "\"hi\"");
    }
}
