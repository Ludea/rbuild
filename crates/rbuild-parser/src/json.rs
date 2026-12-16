/// Parse a JSON array of strings (`["a", "b"]`). `None` when `s` is not one,
/// in which case Dockerfile instructions fall back to the shell form.
pub fn parse_string_array(s: &str) -> Option<Vec<String>> {
    let s = s.trim();
    let inner = s.strip_prefix('[')?.strip_suffix(']')?;
    let mut chars = inner.chars().peekable();
    let mut out = Vec::new();

    skip_ws(&mut chars);
    if chars.peek().is_none() {
        return Some(out);
    }
    loop {
        skip_ws(&mut chars);
        if chars.next()? != '"' {
            return None;
        }
        out.push(read_string(&mut chars)?);
        skip_ws(&mut chars);
        match chars.next() {
            None => return Some(out),
            Some(',') => continue,
            Some(_) => return None,
        }
    }
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_ws(chars: &mut Chars) {
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
}

fn hex4(chars: &mut Chars) -> Option<u32> {
    let mut v = 0;
    for _ in 0..4 {
        v = v * 16 + chars.next()?.to_digit(16)?;
    }
    Some(v)
}

fn read_string(chars: &mut Chars) -> Option<String> {
    let mut s = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(s),
            '\\' => match chars.next()? {
                '"' => s.push('"'),
                '\\' => s.push('\\'),
                '/' => s.push('/'),
                'b' => s.push('\u{8}'),
                'f' => s.push('\u{c}'),
                'n' => s.push('\n'),
                'r' => s.push('\r'),
                't' => s.push('\t'),
                'u' => {
                    let hi = hex4(chars)?;
                    let cp = if (0xD800..0xDC00).contains(&hi) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let lo = hex4(chars)?;
                        if !(0xDC00..0xE000).contains(&lo) {
                            return None;
                        }
                        0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        hi
                    };
                    s.push(char::from_u32(cp)?);
                }
                _ => return None,
            },
            c => s.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_string_array as p;

    #[test]
    fn valid_arrays() {
        assert_eq!(p(r#"["a", "b c"]"#), Some(vec!["a".into(), "b c".into()]));
        assert_eq!(p("[]"), Some(vec![]));
        assert_eq!(p(r#"  [ "x" ]  "#), Some(vec!["x".into()]));
        assert_eq!(p(r#"["a\"b\\c\n"]"#), Some(vec!["a\"b\\c\n".into()]));
        assert_eq!(p(r#"["\u00e9\ud83d\ude00"]"#), Some(vec!["é😀".into()]));
    }

    #[test]
    fn invalid_arrays_fall_back_to_shell_form() {
        assert_eq!(p("echo hi"), None);
        assert_eq!(p(r#"["a", 1]"#), None);
        assert_eq!(p(r#"["a",]"#), None);
        assert_eq!(p(r#"["a" "b"]"#), None);
        assert_eq!(p(r#"['a']"#), None);
        assert_eq!(p(r#"["a"#), None);
    }
}
