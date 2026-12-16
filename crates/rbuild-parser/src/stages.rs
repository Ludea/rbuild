use crate::{ast::*, error::ParseError};

/// One build stage: a FROM and the instructions that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    pub index: usize,
    /// Lowercased `AS` name.
    pub name: Option<String>,
    /// Line of the FROM instruction.
    pub line: usize,
    pub from: FromArgs,
    /// Instructions after the FROM, FROM excluded.
    pub instructions: Vec<Instruction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stages {
    /// ARG declared before the first FROM (usable in FROM lines only).
    pub global_args: Vec<ArgDecl>,
    pub stages: Vec<Stage>,
}

impl Stages {
    /// Find a stage by name (case-insensitive) or by numeric index.
    pub fn find(&self, reference: &str) -> Option<&Stage> {
        let lower = reference.to_ascii_lowercase();
        self.stages
            .iter()
            .find(|s| s.name.as_deref() == Some(lower.as_str()))
            .or_else(|| {
                reference
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| self.stages.get(i))
            })
    }
}

impl Dockerfile {
    /// Group instructions into stages and validate their structure.
    pub fn stages(&self) -> Result<Stages, ParseError> {
        let mut global_args = Vec::new();
        let mut stages: Vec<Stage> = Vec::new();

        for inst in &self.instructions {
            match &inst.kind {
                InstructionKind::From(from) => {
                    let name = from
                        .alias
                        .as_deref()
                        .map(|a| stage_name(a, inst.line))
                        .transpose()?;
                    if let Some(n) = &name {
                        if stages.iter().any(|s| s.name.as_ref() == Some(n)) {
                            return Err(ParseError::new(
                                inst.line,
                                format!("duplicate stage name {n:?}"),
                            ));
                        }
                    }
                    stages.push(Stage {
                        index: stages.len(),
                        name,
                        line: inst.line,
                        from: from.clone(),
                        instructions: Vec::new(),
                    });
                }
                kind => match stages.last_mut() {
                    Some(stage) => stage.instructions.push(inst.clone()),
                    None => match kind {
                        InstructionKind::Arg(args) => global_args.extend(args.iter().cloned()),
                        _ => {
                            return Err(ParseError::new(
                                inst.line,
                                "only ARG may appear before the first FROM",
                            ))
                        }
                    },
                },
            }
        }

        if stages.is_empty() {
            return Err(ParseError::new(0, "no FROM instruction found"));
        }
        Ok(Stages {
            global_args,
            stages,
        })
    }
}

fn stage_name(alias: &str, line: usize) -> Result<String, ParseError> {
    let valid = alias
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(alias.to_ascii_lowercase())
    } else {
        Err(ParseError::new(
            line,
            format!("invalid stage name {alias:?}: must start with a letter and contain only letters, digits, '-', '_' or '.'"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::parse;

    #[test]
    fn groups_instructions_by_stage() {
        let df =
            parse("ARG V=1\nFROM a:${V} AS Build\nRUN x\nFROM b\nCOPY --from=build /x /y\nCMD z\n")
                .unwrap();
        let s = df.stages().unwrap();
        assert_eq!(s.global_args.len(), 1);
        assert_eq!(s.stages.len(), 2);
        assert_eq!(s.stages[0].name.as_deref(), Some("build"));
        assert_eq!(s.stages[0].instructions.len(), 1);
        assert_eq!(s.stages[1].index, 1);
        assert_eq!(s.stages[1].instructions.len(), 2);
        assert_eq!(s.find("BUILD").unwrap().index, 0);
        assert_eq!(s.find("1").unwrap().index, 1);
        assert!(s.find("nope").is_none());
    }

    #[test]
    fn structural_errors() {
        assert!(parse("RUN x\nFROM a").unwrap().stages().is_err());
        assert!(parse("ARG A\n").unwrap().stages().is_err());
        assert!(parse("").unwrap().stages().is_err());
        assert!(parse("FROM a AS x\nFROM b AS X\n")
            .unwrap()
            .stages()
            .is_err());
        assert!(parse("FROM a AS 1x\n").unwrap().stages().is_err());
    }
}
