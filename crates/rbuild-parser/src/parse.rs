use crate::{ast::*, error::ParseError, json};

struct Cursor<'a> {
    lines: Vec<&'a str>,
    /// Index of the next physical line to read.
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let line = self.lines.get(self.pos).copied();
        if line.is_some() {
            self.pos += 1;
        }
        line
    }
}

/// Parse a Dockerfile into its AST.
pub fn parse(input: &str) -> Result<Dockerfile, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut cursor = Cursor {
        lines: input.lines().collect(),
        pos: 0,
    };

    let directives = parse_directives(&mut cursor)?;
    let escape = directives.escape_char();

    let mut instructions = Vec::new();
    while let Some(raw) = cursor.next() {
        let line = cursor.pos; // 1-based number of `raw`
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let text = join_continuations(&mut cursor, raw, escape);
        instructions.push(parse_logical(&text, line, &mut cursor, escape)?);
    }

    Ok(Dockerfile {
        directives,
        instructions,
    })
}

fn parse_directives(cursor: &mut Cursor) -> Result<Directives, ParseError> {
    let mut d = Directives::default();
    while cursor.pos < cursor.lines.len() {
        let Some((name, value)) = directive(cursor.lines[cursor.pos]) else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "syntax" => d.syntax = Some(value.to_owned()),
            "check" => d.check = Some(value.to_owned()),
            "escape" => {
                let mut chars = value.chars();
                match (chars.next(), chars.next()) {
                    (Some(c @ ('\\' | '`')), None) => d.escape = Some(c),
                    _ => {
                        return Err(ParseError::new(
                            cursor.pos + 1,
                            format!("invalid escape token {value:?}: must be \\ or `"),
                        ))
                    }
                }
            }
            // Unknown directives end the directive block, like a plain comment.
            _ => break,
        }
        cursor.pos += 1;
    }
    Ok(d)
}

/// `# name=value` -> (name, value).
fn directive(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim().strip_prefix('#')?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(rest.len());
    let (name, after) = rest.split_at(end);
    if !name.chars().next()?.is_ascii_alphabetic() {
        return None;
    }
    let value = after.trim_start().strip_prefix('=')?.trim();
    (!value.is_empty()).then_some((name, value))
}

/// Join physical lines ending with the escape character. Comment and blank
/// lines inside a continuation are skipped, as Docker does.
fn join_continuations(cursor: &mut Cursor, first: &str, escape: char) -> String {
    let mut out = String::new();
    let mut current = first.to_owned();
    loop {
        let trimmed = current.trim_end_matches([' ', '\t']);
        let Some(head) = trimmed.strip_suffix(escape) else {
            out.push_str(trimmed);
            return out;
        };
        out.push_str(head);
        loop {
            let Some(next) = cursor.next() else {
                return out;
            };
            let t = next.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            current = next.to_owned();
            break;
        }
    }
}

fn parse_logical(
    text: &str,
    line: usize,
    cursor: &mut Cursor,
    escape: char,
) -> Result<Instruction, ParseError> {
    let (keyword, rest) = split_keyword(text.trim());
    parse_instruction(&keyword.to_ascii_uppercase(), rest, line, cursor, escape)
}

fn split_keyword(text: &str) -> (&str, &str) {
    match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim_start()),
        None => (text, ""),
    }
}

fn parse_instruction(
    keyword: &str,
    rest: &str,
    line: usize,
    cursor: &mut Cursor,
    escape: char,
) -> Result<Instruction, ParseError> {
    const KNOWN: [&str; 18] = [
        "FROM",
        "RUN",
        "CMD",
        "ENTRYPOINT",
        "COPY",
        "ADD",
        "ENV",
        "LABEL",
        "ARG",
        "WORKDIR",
        "USER",
        "STOPSIGNAL",
        "MAINTAINER",
        "EXPOSE",
        "VOLUME",
        "SHELL",
        "HEALTHCHECK",
        "ONBUILD",
    ];
    if !KNOWN.contains(&keyword) {
        return Err(ParseError::new(
            line,
            format!("unknown instruction: {keyword}"),
        ));
    }
    if rest.is_empty() {
        return Err(ParseError::new(
            line,
            format!("{keyword} requires at least one argument"),
        ));
    }

    let kind = match keyword {
        "FROM" => InstructionKind::From(parse_from(rest, line)?),
        "RUN" => {
            let (flags, rest) = take_flags(rest);
            if rest.is_empty() {
                return Err(ParseError::new(line, "RUN requires a command"));
            }
            let command = parse_command(rest);
            let heredocs = match command {
                Command::Shell(_) => read_heredocs(rest, cursor, line)?,
                Command::Exec(_) => Vec::new(),
            };
            InstructionKind::Run(RunArgs {
                flags,
                command,
                heredocs,
            })
        }
        "CMD" => InstructionKind::Cmd(parse_command(rest)),
        "ENTRYPOINT" => InstructionKind::Entrypoint(parse_command(rest)),
        "COPY" | "ADD" => {
            let args = parse_copy(keyword, rest, line, cursor)?;
            if keyword == "COPY" {
                InstructionKind::Copy(args)
            } else {
                InstructionKind::Add(args)
            }
        }
        "ENV" => InstructionKind::Env(parse_key_values(rest, keyword, line, escape)?),
        "LABEL" => InstructionKind::Label(parse_key_values(rest, keyword, line, escape)?),
        "ARG" => InstructionKind::Arg(parse_args(rest, line, escape)?),
        "WORKDIR" => InstructionKind::Workdir(rest.to_owned()),
        "USER" => InstructionKind::User(rest.to_owned()),
        "STOPSIGNAL" => InstructionKind::StopSignal(rest.to_owned()),
        "MAINTAINER" => InstructionKind::Maintainer(rest.to_owned()),
        "EXPOSE" => InstructionKind::Expose(rest.split_whitespace().map(String::from).collect()),
        "VOLUME" => InstructionKind::Volume(
            json::parse_string_array(rest)
                .unwrap_or_else(|| rest.split_whitespace().map(String::from).collect()),
        ),
        "SHELL" => InstructionKind::Shell(json::parse_string_array(rest).ok_or_else(|| {
            ParseError::new(line, "SHELL requires the arguments to be in JSON form")
        })?),
        "HEALTHCHECK" => InstructionKind::Healthcheck(parse_healthcheck(rest, line)?),
        "ONBUILD" => {
            let (inner_kw, inner_rest) = split_keyword(rest);
            let inner_kw = inner_kw.to_ascii_uppercase();
            if matches!(inner_kw.as_str(), "ONBUILD" | "FROM" | "MAINTAINER") {
                return Err(ParseError::new(
                    line,
                    format!("{inner_kw} isn't allowed as an ONBUILD trigger"),
                ));
            }
            let inner = parse_instruction(&inner_kw, inner_rest, line, cursor, escape)?;
            InstructionKind::Onbuild(Box::new(inner))
        }
        _ => unreachable!("keyword checked against KNOWN"),
    };

    Ok(Instruction {
        line,
        raw: format!("{keyword} {rest}"),
        kind,
    })
}

/// Leading `--name[=value]` tokens.
fn take_flags(rest: &str) -> (Vec<Flag>, &str) {
    let mut flags = Vec::new();
    let mut rest = rest.trim_start();
    while let Some(after) = rest.strip_prefix("--") {
        let end = flag_end(after);
        let token = &after[..end];
        if !token
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        {
            break;
        }
        let (name, value) = match token.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (token, None),
        };
        flags.push(Flag {
            name: name.to_ascii_lowercase(),
            value,
        });
        rest = after[end..].trim_start();
    }
    (flags, rest)
}

/// End of a flag token: the first whitespace outside quotes.
fn flag_end(s: &str) -> usize {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => return i,
            None => {}
        }
    }
    s.len()
}

fn parse_command(rest: &str) -> Command {
    match json::parse_string_array(rest) {
        Some(args) => Command::Exec(args),
        None => Command::Shell(rest.to_owned()),
    }
}

fn parse_from(rest: &str, line: usize) -> Result<FromArgs, ParseError> {
    let (flags, rest) = take_flags(rest);
    let mut platform = None;
    for flag in flags {
        match (flag.name.as_str(), flag.value) {
            ("platform", Some(v)) => platform = Some(v),
            (name, _) => {
                return Err(ParseError::new(
                    line,
                    format!("unknown or invalid FROM flag: --{name}"),
                ))
            }
        }
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [image] => Ok(FromArgs {
            platform,
            image: (*image).to_owned(),
            alias: None,
        }),
        [image, kw, alias] if kw.eq_ignore_ascii_case("as") => Ok(FromArgs {
            platform,
            image: (*image).to_owned(),
            alias: Some((*alias).to_owned()),
        }),
        _ => Err(ParseError::new(
            line,
            "FROM requires either one or three arguments",
        )),
    }
}

fn parse_copy(
    keyword: &str,
    rest: &str,
    line: usize,
    cursor: &mut Cursor,
) -> Result<CopyArgs, ParseError> {
    let (flags, rest) = take_flags(rest);
    let heredocs = if json::parse_string_array(rest).is_some() {
        Vec::new()
    } else {
        read_heredocs(rest, cursor, line)?
    };
    let mut paths = json::parse_string_array(rest)
        .unwrap_or_else(|| rest.split_whitespace().map(String::from).collect());
    if paths.len() < 2 {
        return Err(ParseError::new(
            line,
            format!("{keyword} requires at least two arguments (sources and destination)"),
        ));
    }
    let dest = paths.pop().expect("length checked above");
    Ok(CopyArgs {
        flags,
        sources: paths,
        dest,
        heredocs,
    })
}

/// Split on unquoted whitespace, keeping quotes and escapes untouched.
fn split_words(s: &str, escape: char) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        cur.push(c);
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == escape => cur.extend(chars.next()),
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == escape => cur.extend(chars.next()),
            None if c.is_whitespace() => {
                cur.pop();
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None => {}
        }
    }
    if let Some(q) = quote {
        return Err(format!("unterminated {q} quote"));
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    Ok(words)
}

/// ENV and LABEL: `key=value key2="v 2"` or the legacy `key value with spaces`.
fn parse_key_values(
    rest: &str,
    keyword: &str,
    line: usize,
    escape: char,
) -> Result<Vec<KeyValue>, ParseError> {
    let first_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let first = &rest[..first_end];

    if !first.contains('=') {
        let value = rest[first_end..].trim();
        if value.is_empty() {
            return Err(ParseError::new(
                line,
                format!("{keyword} must have two arguments"),
            ));
        }
        return Ok(vec![KeyValue {
            key: first.to_owned(),
            value: value.to_owned(),
        }]);
    }

    split_words(rest, escape)
        .map_err(|m| ParseError::new(line, m))?
        .into_iter()
        .map(|word| match word.split_once('=') {
            Some((key, value)) if !key.is_empty() => Ok(KeyValue {
                key: key.to_owned(),
                value: value.to_owned(),
            }),
            _ => Err(ParseError::new(
                line,
                format!("syntax error - can't find = in {word:?}. Must be of the form: name=value"),
            )),
        })
        .collect()
}

fn parse_args(rest: &str, line: usize, escape: char) -> Result<Vec<ArgDecl>, ParseError> {
    split_words(rest, escape)
        .map_err(|m| ParseError::new(line, m))?
        .into_iter()
        .map(|word| {
            if let Some((name, default)) = word.split_once('=') {
                if name.is_empty() {
                    return Err(ParseError::new(
                        line,
                        format!("ARG has an empty name in {word:?}"),
                    ));
                }
                return Ok(ArgDecl {
                    name: name.to_owned(),
                    default: Some(default.to_owned()),
                });
            }
            Ok(ArgDecl {
                name: word,
                default: None,
            })
        })
        .collect()
}

fn parse_healthcheck(rest: &str, line: usize) -> Result<Healthcheck, ParseError> {
    if rest.eq_ignore_ascii_case("none") {
        return Ok(Healthcheck::None);
    }
    let (flags, rest) = take_flags(rest);
    let (word, command) = split_keyword(rest);
    if !word.eq_ignore_ascii_case("cmd") {
        return Err(ParseError::new(
            line,
            "HEALTHCHECK requires NONE or CMD <command>",
        ));
    }
    if command.is_empty() {
        return Err(ParseError::new(line, "HEALTHCHECK CMD requires a command"));
    }
    Ok(Healthcheck::Cmd {
        flags,
        command: parse_command(command),
    })
}

struct Marker {
    delimiter: String,
    strip_tabs: bool,
    expand: bool,
}

/// Find `<<EOF`, `<<-EOF`, `<<"EOF"` and `<<'EOF'` markers. `<<<` (here-string)
/// and arithmetic shifts like `1<<2` are not heredocs.
fn heredoc_markers(s: &str) -> Vec<Marker> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'<' || b[i + 1] != b'<' {
            i += 1;
            continue;
        }
        if (i > 0 && b[i - 1] == b'<') || b.get(i + 2) == Some(&b'<') {
            i += 2;
            continue;
        }

        let mut j = i + 2;
        let strip_tabs = b.get(j) == Some(&b'-');
        if strip_tabs {
            j += 1;
        }
        let quote = match b.get(j) {
            Some(&q) if q == b'"' || q == b'\'' => {
                j += 1;
                Some(q)
            }
            _ => None,
        };
        let start = j;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
            j += 1;
        }
        if j == start || b[start].is_ascii_digit() {
            i += 2;
            continue;
        }
        if let Some(q) = quote {
            if b.get(j) != Some(&q) {
                i += 2;
                continue;
            }
            j += 1;
        }
        out.push(Marker {
            delimiter: s[start..start + (j - start) - usize::from(quote.is_some())].to_owned(),
            strip_tabs,
            expand: quote.is_none(),
        });
        i = j;
    }
    out
}

/// Read the heredoc bodies announced in `text` from the lines that follow.
fn read_heredocs(text: &str, cursor: &mut Cursor, line: usize) -> Result<Vec<Heredoc>, ParseError> {
    let mut heredocs = Vec::new();
    for marker in heredoc_markers(text) {
        let mut content = String::new();
        loop {
            let Some(physical) = cursor.next() else {
                return Err(ParseError::new(
                    line,
                    format!("unterminated heredoc, expected {:?}", marker.delimiter),
                ));
            };
            let physical = if marker.strip_tabs {
                physical.trim_start_matches('\t')
            } else {
                physical
            };
            if physical == marker.delimiter {
                break;
            }
            content.push_str(physical);
            content.push('\n');
        }
        heredocs.push(Heredoc {
            delimiter: marker.delimiter,
            content,
            expand: marker.expand,
            strip_tabs: marker.strip_tabs,
        });
    }
    Ok(heredocs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<InstructionKind> {
        parse(src)
            .unwrap()
            .instructions
            .into_iter()
            .map(|i| i.kind)
            .collect()
    }

    fn one(src: &str) -> InstructionKind {
        let mut k = kinds(src);
        assert_eq!(k.len(), 1, "{k:?}");
        k.remove(0)
    }

    fn kv(key: &str, value: &str) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: value.into(),
        }
    }

    #[test]
    fn from_forms() {
        assert_eq!(
            one("FROM alpine:3.20"),
            InstructionKind::From(FromArgs {
                platform: None,
                image: "alpine:3.20".into(),
                alias: None
            })
        );
        assert_eq!(
            one("from --platform=linux/arm64 rust:1 As build"),
            InstructionKind::From(FromArgs {
                platform: Some("linux/arm64".into()),
                image: "rust:1".into(),
                alias: Some("build".into()),
            })
        );
        assert!(parse("FROM").is_err());
        assert!(parse("FROM a b").is_err());
        assert!(parse("FROM --foo=bar a").is_err());
    }

    #[test]
    fn comments_blank_lines_and_line_numbers() {
        let df = parse("# comment\n\nFROM a\n  # indented comment\nRUN x\n").unwrap();
        assert_eq!(df.instructions.len(), 2);
        assert_eq!(df.instructions[0].line, 3);
        assert_eq!(df.instructions[1].line, 5);
    }

    #[test]
    fn continuations_skip_comments_and_blank_lines() {
        let src = "RUN apt-get update && \\\n    # a comment\n\n    apt-get install -y curl\n";
        assert_eq!(
            one(src),
            InstructionKind::Run(RunArgs {
                flags: vec![],
                command: Command::Shell("apt-get update &&     apt-get install -y curl".into()),
                heredocs: vec![],
            })
        );
    }

    #[test]
    fn escape_directive() {
        let df = parse("# escape=`\nRUN echo a `\n  b\n").unwrap();
        assert_eq!(df.directives.escape, Some('`'));
        assert_eq!(
            df.instructions[0].kind,
            InstructionKind::Run(RunArgs {
                flags: vec![],
                command: Command::Shell("echo a   b".into()),
                heredocs: vec![],
            })
        );
        assert!(parse("# escape=x\nFROM a").is_err());
    }

    #[test]
    fn syntax_directive_only_at_top() {
        let df = parse("# syntax=docker/dockerfile:1\nFROM a\n").unwrap();
        assert_eq!(df.directives.syntax.as_deref(), Some("docker/dockerfile:1"));
        let df = parse("# hello\n# syntax=docker/dockerfile:1\nFROM a\n").unwrap();
        assert_eq!(df.directives.syntax, None);
    }

    #[test]
    fn run_flags_and_exec_form() {
        match one(
            r#"RUN --mount=type=cache,target=/root/.cache --network=none ["sh", "-c", "make"]"#,
        ) {
            InstructionKind::Run(r) => {
                assert_eq!(r.flags.len(), 2);
                assert_eq!(r.flags[0].name, "mount");
                assert_eq!(
                    r.flags[0].value.as_deref(),
                    Some("type=cache,target=/root/.cache")
                );
                assert_eq!(
                    r.command,
                    Command::Exec(vec!["sh".into(), "-c".into(), "make".into()])
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn flag_values_may_be_quoted() {
        match one(r#"RUN --mount=type=bind,source="a b",target=/x echo hi"#) {
            InstructionKind::Run(r) => {
                assert_eq!(r.flags.len(), 1);
                assert_eq!(
                    r.flags[0].value.as_deref(),
                    Some(r#"type=bind,source="a b",target=/x"#)
                );
                assert_eq!(r.command, Command::Shell("echo hi".into()));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn invalid_json_falls_back_to_shell_form() {
        assert_eq!(
            one("CMD [not json"),
            InstructionKind::Cmd(Command::Shell("[not json".into()))
        );
        assert_eq!(
            one(r#"ENTRYPOINT ["a","b"]"#),
            InstructionKind::Entrypoint(Command::Exec(vec!["a".into(), "b".into()]))
        );
    }

    #[test]
    fn copy_and_add() {
        match one("COPY --from=build --chown=1:1 a b /dst/") {
            InstructionKind::Copy(c) => {
                assert_eq!(c.flags.len(), 2);
                assert_eq!(c.sources, vec!["a", "b"]);
                assert_eq!(c.dest, "/dst/");
            }
            other => panic!("{other:?}"),
        }
        match one(r#"ADD ["a b", "/dst"]"#) {
            InstructionKind::Add(c) => {
                assert_eq!(c.sources, vec!["a b"]);
                assert_eq!(c.dest, "/dst");
            }
            other => panic!("{other:?}"),
        }
        assert!(parse("COPY only-one").is_err());
    }

    #[test]
    fn env_both_forms() {
        assert_eq!(
            one(r#"ENV A=1 B="two words" C='x y'"#),
            InstructionKind::Env(vec![
                kv("A", "1"),
                kv("B", r#""two words""#),
                kv("C", "'x y'")
            ])
        );
        assert_eq!(
            one("ENV PATH /usr/bin:/bin and more"),
            InstructionKind::Env(vec![kv("PATH", "/usr/bin:/bin and more")])
        );
        assert!(parse("ENV A").is_err());
        assert!(parse("ENV A=1 B").is_err());
        assert!(parse("ENV A=\"1").is_err());
    }

    #[test]
    fn label_and_arg() {
        assert_eq!(
            one("LABEL a=b c=d"),
            InstructionKind::Label(vec![kv("a", "b"), kv("c", "d")])
        );
        assert_eq!(
            one("ARG A B=2 C=\"x y\""),
            InstructionKind::Arg(vec![
                ArgDecl {
                    name: "A".into(),
                    default: None
                },
                ArgDecl {
                    name: "B".into(),
                    default: Some("2".into())
                },
                ArgDecl {
                    name: "C".into(),
                    default: Some("\"x y\"".into())
                },
            ])
        );
    }

    #[test]
    fn simple_instructions() {
        assert_eq!(one("WORKDIR /app"), InstructionKind::Workdir("/app".into()));
        assert_eq!(
            one("USER 1000:1000"),
            InstructionKind::User("1000:1000".into())
        );
        assert_eq!(
            one("EXPOSE 80 443/tcp"),
            InstructionKind::Expose(vec!["80".into(), "443/tcp".into()])
        );
        assert_eq!(
            one(r#"VOLUME ["/a", "/b"]"#),
            InstructionKind::Volume(vec!["/a".into(), "/b".into()])
        );
        assert_eq!(
            one("VOLUME /a /b"),
            InstructionKind::Volume(vec!["/a".into(), "/b".into()])
        );
        assert_eq!(
            one("STOPSIGNAL SIGKILL"),
            InstructionKind::StopSignal("SIGKILL".into())
        );
        assert_eq!(
            one(r#"SHELL ["/bin/bash", "-c"]"#),
            InstructionKind::Shell(vec!["/bin/bash".into(), "-c".into()])
        );
        assert!(parse("SHELL /bin/bash").is_err());
    }

    #[test]
    fn healthcheck() {
        assert_eq!(
            one("HEALTHCHECK NONE"),
            InstructionKind::Healthcheck(Healthcheck::None)
        );
        match one("HEALTHCHECK --interval=5s --retries=3 CMD curl -f http://localhost/") {
            InstructionKind::Healthcheck(Healthcheck::Cmd { flags, command }) => {
                assert_eq!(flags.len(), 2);
                assert_eq!(command, Command::Shell("curl -f http://localhost/".into()));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse("HEALTHCHECK --interval=5s").is_err());
    }

    #[test]
    fn onbuild() {
        match one("ONBUILD RUN make") {
            InstructionKind::Onbuild(inner) => {
                assert!(matches!(inner.kind, InstructionKind::Run(_)));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse("ONBUILD ONBUILD RUN x").is_err());
        assert!(parse("ONBUILD FROM x").is_err());
    }

    #[test]
    fn unknown_instruction() {
        let err = parse("FROM a\nFOO bar\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("FOO"));
    }

    #[test]
    fn heredoc_in_run() {
        let src = "RUN <<EOF\nset -e\necho $HOME\nEOF\nCMD x\n";
        let df = parse(src).unwrap();
        assert_eq!(df.instructions.len(), 2);
        match &df.instructions[0].kind {
            InstructionKind::Run(r) => {
                assert_eq!(r.command, Command::Shell("<<EOF".into()));
                assert_eq!(
                    r.heredocs,
                    vec![Heredoc {
                        delimiter: "EOF".into(),
                        content: "set -e\necho $HOME\n".into(),
                        expand: true,
                        strip_tabs: false,
                    }]
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn heredoc_variants() {
        let src = "COPY <<-\"A\" <<B /dst\n\tone\nA\ntwo\nB\n";
        match one(src) {
            InstructionKind::Copy(c) => {
                assert_eq!(c.sources, vec!["<<-\"A\"", "<<B"]);
                assert_eq!(c.dest, "/dst");
                assert_eq!(c.heredocs.len(), 2);
                assert_eq!(c.heredocs[0].content, "one\n");
                assert!(!c.heredocs[0].expand && c.heredocs[0].strip_tabs);
                assert_eq!(c.heredocs[1].content, "two\n");
                assert!(c.heredocs[1].expand && !c.heredocs[1].strip_tabs);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn heredoc_false_positives() {
        assert!(heredoc_markers("echo $((1<<2))").is_empty());
        assert!(heredoc_markers("cat <<< word").is_empty());
        assert!(heredoc_markers("echo a << b").is_empty());
        assert_eq!(heredoc_markers("cat <<EOF > /f").len(), 1);
    }

    #[test]
    fn unterminated_heredoc() {
        let err = parse("RUN <<EOF\nabc\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("unterminated heredoc"));
    }

    #[test]
    fn crlf_and_bom() {
        let df = parse("\u{feff}FROM a\r\nRUN b \\\r\n  c\r\n").unwrap();
        assert_eq!(df.instructions.len(), 2);
        assert_eq!(
            df.instructions[1].kind,
            InstructionKind::Run(RunArgs {
                flags: vec![],
                command: Command::Shell("b   c".into()),
                heredocs: vec![],
            })
        );
    }
}
