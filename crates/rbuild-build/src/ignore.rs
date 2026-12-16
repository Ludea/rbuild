//! `.dockerignore` matching. Patterns are anchored at the context root;
//! `**` matches any number of directories; `!` re-includes; the last matching
//! rule wins; a rule matching a parent directory ignores everything below it.

use crate::glob::glob_match;

#[derive(Debug, Clone)]
struct Rule {
    segments: Vec<String>,
    negated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Ignore {
    rules: Vec<Rule>,
    has_negation: bool,
}

impl Ignore {
    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        let mut has_negation = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, pattern) = match line.strip_prefix('!') {
                Some(rest) => (true, rest.trim()),
                None => (false, line),
            };
            let segments = clean(pattern);
            if segments.is_empty() {
                continue;
            }
            has_negation |= negated;
            rules.push(Rule { segments, negated });
        }
        Self {
            rules,
            has_negation,
        }
    }

    /// Whether `!` rules exist (directories can then not be pruned while walking).
    pub fn has_negation(&self) -> bool {
        self.has_negation
    }

    /// `rel` is a `/`-separated path relative to the context root.
    pub fn is_ignored(&self, rel: &str) -> bool {
        let path: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        let mut ignored = false;
        for rule in &self.rules {
            let hit = (1..=path.len()).any(|k| match_segments(&rule.segments, &path[..k]));
            if hit {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// Drop empty and `.` segments, resolve `..`.
fn clean(pattern: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for seg in pattern.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s.to_owned()),
        }
    }
    out
}

fn match_segments(pattern: &[String], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((p, rest)) if p.as_str() == "**" => {
            rest.is_empty() || (0..=path.len()).any(|i| match_segments(rest, &path[i..]))
        }
        Some((p, rest)) => match path.split_first() {
            Some((segment, tail)) => glob_match(p, segment) && match_segments(rest, tail),
            None => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_patterns_are_anchored() {
        let ig = Ignore::parse("node_modules\n*.md\n# comment\n\n/build");
        assert!(ig.is_ignored("node_modules"));
        assert!(ig.is_ignored("node_modules/x/y.js"));
        assert!(ig.is_ignored("README.md"));
        assert!(!ig.is_ignored("docs/README.md"));
        assert!(ig.is_ignored("build/out.o"));
        assert!(!ig.is_ignored("src/main.rs"));
    }

    #[test]
    fn double_star() {
        let ig = Ignore::parse("**/*.md\n**/target");
        assert!(ig.is_ignored("a.md"));
        assert!(ig.is_ignored("docs/deep/a.md"));
        assert!(ig.is_ignored("x/target/debug/bin"));
        assert!(!ig.is_ignored("x/targets"));
    }

    #[test]
    fn exceptions_and_order() {
        let ig = Ignore::parse("*.md\n!README.md");
        assert!(ig.has_negation());
        assert!(ig.is_ignored("CHANGES.md"));
        assert!(!ig.is_ignored("README.md"));

        let ig = Ignore::parse("foo\n!foo/keep");
        assert!(!ig.is_ignored("foo/keep"));
        assert!(ig.is_ignored("foo/other"));

        // The last matching rule wins.
        let ig = Ignore::parse("!README.md\n*.md");
        assert!(ig.is_ignored("README.md"));
    }

    #[test]
    fn empty_ignores_nothing() {
        let ig = Ignore::parse("");
        assert!(!ig.is_ignored("anything"));
        assert!(!ig.has_negation());
    }
}
