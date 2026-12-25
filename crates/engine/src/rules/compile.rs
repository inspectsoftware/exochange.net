use super::PackError;
use serde::{Deserialize, Serialize};
use yara_x::errors::CompileError;
use yara_x::{Compiler, IgnoredRuleReason};

#[derive(Debug, Clone, Deserialize)]
pub struct RuleFile {
    pub namespace: String,
    pub path: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RejectedRule {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub error: String,
}

#[derive(Debug)]
pub struct Compiled {
    pub pack: Vec<u8>,
    pub rejected: Vec<RejectedRule>,
}

/// Compiles every rule it can and lists the ones it can't. Files of one
/// namespace see each other's rules, in the order given.
pub fn compile(files: &[RuleFile]) -> Result<Compiled, PackError> {
    let mut by_namespace: Vec<&RuleFile> = files.iter().collect();
    by_namespace.sort_by(|a, b| a.namespace.cmp(&b.namespace));

    let mut compiler = Compiler::new();
    compiler.relaxed_re_syntax(true).enable_includes(false);
    let mut rejected = Vec::new();
    for file in by_namespace {
        let errors_before = compiler.errors().len();
        let ignored_before = compiler.ignored_rules().len();
        compiler.new_namespace(&file.namespace);
        if compiler.add_source(file.text.as_str()).is_ok() {
            continue;
        }
        let ignored: Vec<(&str, &CompileError)> = compiler
            .ignored_rules()
            .skip(ignored_before)
            .filter_map(|(rule, reason)| match reason {
                IgnoredRuleReason::CompileError(error) => Some((rule, error)),
                _ => None,
            })
            .collect();
        for error in compiler.errors().iter().skip(errors_before) {
            let rule = ignored
                .iter()
                .find(|(_, reason)| std::ptr::eq(*reason, error))
                .map(|(rule, _)| (*rule).to_owned())
                .or_else(|| enclosing_rule(&file.text, error));
            rejected.push(RejectedRule {
                path: file.path.clone(),
                rule,
                error: summary(error),
            });
        }
    }
    Ok(Compiled {
        pack: compiler.build().serialize()?,
        rejected,
    })
}

fn summary(error: &CompileError) -> String {
    let details: Vec<String> = error
        .labels()
        .map(|label| label.text().to_owned())
        .filter(|text| !text.is_empty())
        .collect();
    if details.is_empty() {
        error.title().to_owned()
    } else {
        format!("{}: {}", error.title(), details.join("; "))
    }
}

fn enclosing_rule(source: &str, error: &CompileError) -> Option<String> {
    let start = error.labels().next()?.span().start();
    let words = source.get(..start)?.split_ascii_whitespace();
    let mut name = None;
    let mut previous = "";
    for word in words {
        if previous == "rule" {
            name = Some(word);
        }
        previous = word;
    }
    name.map(|name| {
        name.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .to_owned()
    })
}
