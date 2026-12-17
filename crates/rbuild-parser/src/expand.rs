//! Build-time word processing: quote removal, escapes and variable expansion.
//!
//! Supported: `$VAR`, `${VAR}`, `${VAR:-w}`, `${VAR-w}`, `${VAR:+w}`, `${VAR+w}`,
//! `${VAR:?w}`, `${VAR?w}`. Pattern operators (`#`, `%`, `/`) are rejected.
//! The result of an expansion is never re-split into several words.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandError(pub String);

impl fmt::Display for ExpandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ExpandError {}

pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Process `raw` as one single word: whitespace is kept as is.
pub fn expand_word(raw: &str, escape: char, lookup: Lookup) -> Result<String, ExpandError> {
    let mut words = Scanner::new(raw, escape, lookup).scan(false)?;
    Ok(words.pop().unwrap_or_default())
}

/// Variable expansion only: quotes stay literal and the escape character only
/// escapes `$` and itself. Used for heredoc bodies.
pub fn expand_text(raw: &str, escape: char, lookup: Lookup) -> Result<String, ExpandError> {
    let mut scanner = Scanner::new(raw, escape, lookup);
    scanner.text = true;
    Ok(scanner.scan(false)?.pop().unwrap_or_default())
}

/// Process `raw` and split it into words on unquoted whitespace.
pub fn expand_words(raw: &str, escape: char, lookup: Lookup) -> Result<Vec<String>, ExpandError> {
    Scanner::new(raw, escape, lookup).scan(true)
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

struct Scanner<'a> {
    chars: Vec<char>,
    pos: usize,
    escape: char,
    lookup: Lookup<'a>,
    /// Text mode: quotes are literal, `\` only escapes `$` and itself.
    text: bool,
}

impl<'a> Scanner<'a> {
    fn new(raw: &str, escape: char, lookup: Lookup<'a>) -> Self {
        Self {
            chars: raw.chars().collect(),
            pos: 0,
            escape,
            lookup,
            text: false,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn scan(&mut self, split: bool) -> Result<Vec<String>, ExpandError> {
        let mut words = Vec::new();
        let mut cur = String::new();
        // True once the current word exists, even if empty (e.g. `""`).
        let mut has_word = false;

        while let Some(c) = self.next() {
            match c {
                '\'' if !self.text => {
                    has_word = true;
                    loop {
                        match self.next() {
                            None => return Err(ExpandError("unterminated single quote".into())),
                            Some('\'') => break,
                            Some(ch) => cur.push(ch),
                        }
                    }
                }
                '"' if !self.text => {
                    has_word = true;
                    self.scan_double(&mut cur)?;
                }
                c if c == self.escape => {
                    has_word = true;
                    if self.text {
                        match self.peek() {
                            Some(n) if n == '$' || n == self.escape => {
                                cur.push(n);
                                self.pos += 1;
                            }
                            _ => cur.push(c),
                        }
                    } else {
                        cur.push(self.next().unwrap_or(c));
                    }
                }
                '$' => {
                    let value = self.dollar()?;
                    has_word |= !value.is_empty();
                    cur.push_str(&value);
                }
                c if split && c.is_whitespace() => {
                    if has_word {
                        words.push(std::mem::take(&mut cur));
                        has_word = false;
                    }
                }
                c => {
                    has_word = true;
                    cur.push(c);
                }
            }
        }

        if !split || has_word {
            words.push(cur);
        }
        Ok(words)
    }

    fn scan_double(&mut self, cur: &mut String) -> Result<(), ExpandError> {
        loop {
            match self.next() {
                None => return Err(ExpandError("unterminated double quote".into())),
                Some('"') => return Ok(()),
                Some(c) if c == self.escape => match self.peek() {
                    Some(n) if n == '"' || n == '$' || n == self.escape => {
                        cur.push(n);
                        self.pos += 1;
                    }
                    _ => cur.push(c),
                },
                Some('$') => {
                    let value = self.dollar()?;
                    cur.push_str(&value);
                }
                Some(c) => cur.push(c),
            }
        }
    }

    /// Called right after a `$` was consumed.
    fn dollar(&mut self) -> Result<String, ExpandError> {
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let inner = self.braced()?;
                self.apply_braced(&inner)
            }
            Some(c) if is_name_char(c) => {
                let mut name = String::new();
                while let Some(c) = self.peek().filter(|c| is_name_char(*c)) {
                    name.push(c);
                    self.pos += 1;
                }
                Ok((self.lookup)(&name).unwrap_or_default())
            }
            _ => Ok("$".to_owned()),
        }
    }

    /// Read up to the matching `}` (nested `${` aware).
    fn braced(&mut self) -> Result<String, ExpandError> {
        let mut depth = 1;
        let mut out = String::new();
        while let Some(c) = self.next() {
            if c == self.escape {
                out.push(c);
                if let Some(n) = self.next() {
                    out.push(n);
                }
                continue;
            }
            if c == '$' && self.peek() == Some('{') {
                depth += 1;
                out.push_str("${");
                self.pos += 1;
                continue;
            }
            if c == '}' {
                depth -= 1;
                if depth == 0 {
                    return Ok(out);
                }
            }
            out.push(c);
        }
        Err(ExpandError(
            "missing closing brace in variable expansion".into(),
        ))
    }

    fn sub(&self, word: &str) -> Result<String, ExpandError> {
        expand_word(word, self.escape, self.lookup)
    }

    fn apply_braced(&self, inner: &str) -> Result<String, ExpandError> {
        let name_len = inner.chars().take_while(|c| is_name_char(*c)).count();
        let (name, op) = inner.split_at(name_len);
        if name.is_empty() {
            return Err(ExpandError(format!("bad substitution: ${{{inner}}}")));
        }
        let value = (self.lookup)(name);
        let non_empty = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());

        if op.is_empty() {
            Ok(value.unwrap_or_default())
        } else if let Some(w) = op.strip_prefix(":-") {
            if non_empty(&value) {
                Ok(value.unwrap_or_default())
            } else {
                self.sub(w)
            }
        } else if let Some(w) = op.strip_prefix('-') {
            match value {
                Some(v) => Ok(v),
                None => self.sub(w),
            }
        } else if let Some(w) = op.strip_prefix(":+") {
            if non_empty(&value) {
                self.sub(w)
            } else {
                Ok(String::new())
            }
        } else if let Some(w) = op.strip_prefix('+') {
            if value.is_some() {
                self.sub(w)
            } else {
                Ok(String::new())
            }
        } else if let Some(w) = op.strip_prefix(":?") {
            if non_empty(&value) {
                Ok(value.unwrap_or_default())
            } else {
                Err(self.unset(name, w)?)
            }
        } else if let Some(w) = op.strip_prefix('?') {
            match value {
                Some(v) => Ok(v),
                None => Err(self.unset(name, w)?),
            }
        } else if op.starts_with(['#', '%', '/']) {
            Err(ExpandError(format!(
                "unsupported substitution operator in ${{{inner}}}"
            )))
        } else {
            Err(ExpandError(format!("bad substitution: ${{{inner}}}")))
        }
    }

    fn unset(&self, name: &str, word: &str) -> Result<ExpandError, ExpandError> {
        let msg = self.sub(word)?;
        Ok(ExpandError(if msg.is_empty() {
            format!("{name}: parameter not set")
        } else {
            format!("{name}: {msg}")
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(name: &str) -> Option<String> {
        match name {
            "NAME" => Some("world".into()),
            "EMPTY" => Some(String::new()),
            "SPACED" => Some("a b".into()),
            _ => None,
        }
    }

    fn one(raw: &str) -> Result<String, ExpandError> {
        expand_word(raw, '\\', &lookup)
    }

    fn many(raw: &str) -> Result<Vec<String>, ExpandError> {
        expand_words(raw, '\\', &lookup)
    }

    #[test]
    fn plain_variables() {
        assert_eq!(one("hello $NAME").unwrap(), "hello world");
        assert_eq!(one("hello ${NAME}!").unwrap(), "hello world!");
        assert_eq!(one("$UNSET.").unwrap(), ".");
        assert_eq!(one("cost: $ 5").unwrap(), "cost: $ 5");
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(one("'$NAME'").unwrap(), "$NAME");
        assert_eq!(one("\"$NAME\"").unwrap(), "world");
        assert_eq!(one(r"\$NAME").unwrap(), "$NAME");
        assert_eq!(one(r#""a\"b""#).unwrap(), "a\"b");
        assert_eq!(one(r#""a\xb""#).unwrap(), r"a\xb");
        assert!(one("'oops").is_err());
        assert!(one("\"oops").is_err());
    }

    #[test]
    fn modifiers() {
        assert_eq!(one("${UNSET:-dflt}").unwrap(), "dflt");
        assert_eq!(one("${EMPTY:-dflt}").unwrap(), "dflt");
        assert_eq!(one("${EMPTY-dflt}").unwrap(), "");
        assert_eq!(one("${NAME:-dflt}").unwrap(), "world");
        assert_eq!(one("${NAME:+alt}").unwrap(), "alt");
        assert_eq!(one("${EMPTY:+alt}").unwrap(), "");
        assert_eq!(one("${EMPTY+alt}").unwrap(), "alt");
        assert_eq!(one("${UNSET+alt}").unwrap(), "");
    }

    #[test]
    fn nested_default() {
        assert_eq!(one("${UNSET:-${NAME}-x}").unwrap(), "world-x");
        assert_eq!(one("${UNSET:-'a b'}").unwrap(), "a b");
    }

    #[test]
    fn required_variables() {
        assert_eq!(one("${NAME:?missing}").unwrap(), "world");
        assert_eq!(one("${UNSET:?missing}").unwrap_err().0, "UNSET: missing");
        assert_eq!(one("${UNSET?}").unwrap_err().0, "UNSET: parameter not set");
    }

    #[test]
    fn rejected_forms() {
        assert!(one("${NAME#w}").is_err());
        assert!(one("${NAME%d}").is_err());
        assert!(one("${NAME/w/x}").is_err());
        assert!(one("${}").is_err());
        assert!(one("${NAME").is_err());
    }

    #[test]
    fn word_splitting() {
        assert_eq!(many("a  b\tc").unwrap(), vec!["a", "b", "c"]);
        assert_eq!(many("'a b' c").unwrap(), vec!["a b", "c"]);
        assert_eq!(many("$SPACED x").unwrap(), vec!["a b", "x"]);
        assert_eq!(many("\"\" x").unwrap(), vec!["", "x"]);
        assert_eq!(many("$UNSET x").unwrap(), vec!["x"]);
        assert!(many("   ").unwrap().is_empty());
    }

    #[test]
    fn text_mode_keeps_quotes() {
        let t = |raw: &str| expand_text(raw, '\\', &lookup).unwrap();
        assert_eq!(t("echo '$NAME' \"$NAME\""), "echo 'world' \"world\"");
        assert_eq!(t(r"cost \$5 and \\ and \x"), r"cost $5 and \ and \x");
        assert_eq!(t("${UNSET:-d}"), "d");
        assert_eq!(t("line1\nline2 $NAME\n"), "line1\nline2 world\n");
    }

    #[test]
    fn backtick_escape() {
        assert_eq!(expand_word("`$NAME", '`', &lookup).unwrap(), "$NAME");
        assert_eq!(expand_word(r"C:\dir", '`', &lookup).unwrap(), r"C:\dir");
    }
}
