//! Single-path-segment glob matching (`*`, `?`, `[a-z]`, `[^a]`, `\x`).

pub fn has_meta(segment: &str) -> bool {
    segment.chars().any(|c| matches!(c, '*' | '?' | '['))
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    matches_from(&p, &t)
}

struct Class {
    negate: bool,
    ranges: Vec<(char, char)>,
}

impl Class {
    fn matches(&self, c: char) -> bool {
        self.ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi) != self.negate
    }
}

/// Parse `[...]` at the start of `p`; returns the class and what follows it.
fn parse_class(p: &[char]) -> Option<(Class, &[char])> {
    let mut i = 1;
    let negate = matches!(p.get(i).copied(), Some('^' | '!'));
    if negate {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let c = *p.get(i)?;
        if c == ']' && !first {
            return Some((Class { negate, ranges }, &p[i + 1..]));
        }
        first = false;
        let lo = if c == '\\' {
            i += 1;
            *p.get(i)?
        } else {
            c
        };
        i += 1;
        if p.get(i) == Some(&'-') && p.get(i + 1).is_some_and(|c| *c != ']') {
            let mut hi = p[i + 1];
            i += 2;
            if hi == '\\' {
                hi = *p.get(i)?;
                i += 1;
            }
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
}

fn matches_from(p: &[char], t: &[char]) -> bool {
    match p.split_first() {
        None => t.is_empty(),
        Some((&'*', rest)) => (0..=t.len()).any(|i| matches_from(rest, &t[i..])),
        Some((&'?', rest)) => !t.is_empty() && matches_from(rest, &t[1..]),
        Some((&'[', _)) => match parse_class(p) {
            Some((class, rest)) => {
                t.first().is_some_and(|c| class.matches(*c)) && matches_from(rest, &t[1..])
            }
            None => false,
        },
        Some((&'\\', rest)) => match rest.split_first() {
            Some((c, rest)) => t.first() == Some(c) && matches_from(rest, &t[1..]),
            None => false,
        },
        Some((c, rest)) => t.first() == Some(c) && matches_from(rest, &t[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(glob_match("*.txt", "a.txt"));
        assert!(glob_match("*.txt", ".txt"));
        assert!(!glob_match("*.txt", "a.md"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn classes_and_escapes() {
        assert!(glob_match("[a-c]x", "bx"));
        assert!(!glob_match("[a-c]x", "dx"));
        assert!(glob_match("[^a-c]x", "dx"));
        assert!(glob_match("[!a-c]x", "dx"));
        assert!(glob_match(r"\*", "*"));
        assert!(!glob_match(r"\*", "a"));
        assert!(!glob_match("[a", "a"));
    }

    #[test]
    fn meta_detection() {
        assert!(has_meta("*.rs"));
        assert!(has_meta("a[0-9]"));
        assert!(!has_meta("plain.txt"));
    }
}
