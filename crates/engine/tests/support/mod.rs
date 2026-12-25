#![allow(dead_code)]

pub mod der;
pub mod pe;

use engine::{Input, RuleFile, RulePack, analyze, compile, pack_id};
use report::{BehaviourId, Hashes, Report, SignalId};

pub fn scan(name: &str, bytes: &[u8]) -> Report {
    scan_with(name, bytes, None)
}

pub fn scan_with(name: &str, bytes: &[u8], rules: Option<&RulePack>) -> Report {
    let input = Input {
        name,
        bytes,
        hashes: Hashes::default(),
    };
    analyze(input, rules, &mut |_| {})
}

pub fn rule_file(namespace: &str, text: &str) -> RuleFile {
    RuleFile {
        namespace: namespace.to_owned(),
        path: format!("{namespace}.yar"),
        text: text.to_owned(),
    }
}

pub fn pack(files: &[RuleFile], graded: &[(&str, &str)]) -> RulePack {
    let compiled = compile(files).expect("rules compile");
    assert_eq!(compiled.rejected, []);
    let catalog = catalog(&pack_id(&compiled.pack), graded);
    RulePack::load(&compiled.pack, catalog.as_bytes()).expect("pack loads")
}

pub fn catalog(id: &str, graded: &[(&str, &str)]) -> String {
    let rules: Vec<String> = graded
        .iter()
        .map(|(key, grade)| {
            format!(
                r#""{key}":{{"author":"A. Uthor","licence":"MIT","url":"https://rules.example/{key}","grade":"{grade}"}}"#
            )
        })
        .collect();
    format!(r#"{{"id":"{id}","rules":{{{}}}}}"#, rules.join(","))
}

pub fn has_signal(report: &Report, id: SignalId) -> bool {
    report.signals.iter().any(|signal| signal.id == id)
}

pub fn has_behaviour(report: &Report, id: BehaviourId) -> bool {
    report.behaviours.iter().any(|behaviour| behaviour.id == id)
}
