mod catalog;
mod compile;
mod repetition;

pub use compile::{Compiled, RejectedRule, RuleFile, compile};

use crate::bytes::{head, hex, printable, u32_at};
use crate::pe::endless_imports::{self, Allowance};
use catalog::Catalog;
use repetition::Repetitions;
use report::{Finding, Grade, PatternMatch, Proof, RuleMatch, SignalId};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use thiserror::Error;
use yara_x::mods::{Dotnet, PE, invoke};
use yara_x::{Rule, Rules, Scanner};

const MOST_RULES_KEPT: usize = 1_000;
const MOST_MATCHES_KEPT: usize = 100;
const MOST_MATCHES_PER_PATTERN: usize = 100_000;
const MOST_BYTES_SHOWN: usize = 64;
const ID_LENGTH: usize = 12;
const PE_HEADER_POINTER: usize = 0x3c;
const PROGRAM_START: usize = 4_096;

#[derive(Debug, Error)]
pub enum PackError {
    #[error("the rule catalog can't be read: {0}")]
    Catalog(#[from] serde_json::Error),
    #[error("the rule pack can't be read: {0}")]
    Pack(#[from] yara_x::errors::SerializationError),
    #[error("the catalog was written for pack {expected}, but this is pack {actual}")]
    WrongPack { expected: String, actual: String },
    #[error("the rule {0} has no entry in the catalog")]
    Uncredited(String),
}

#[derive(Clone, Copy)]
pub(crate) struct Subject<'p> {
    pub bytes: &'p [u8],
    pub part: Option<&'p str>,
    pub is_code: bool,
    pub is_container: bool,
}

pub(crate) struct ScanOutcome {
    pub matches: Vec<RuleMatch>,
    pub is_complete: bool,
    pub leaves_out_imports: bool,
}

/// A compiled rule pack together with the credits and grades of its rules.
pub struct RulePack {
    rules: Rules,
    catalog: Catalog,
}

impl RulePack {
    /// Loads a pack made by [`compile`] and its catalog. Fails when the two
    /// don't belong together or when a rule has no credits.
    pub fn load(pack: &[u8], catalog: &[u8]) -> Result<Self, PackError> {
        let catalog: Catalog = serde_json::from_slice(catalog)?;
        let actual = pack_id(pack);
        if catalog.id != actual {
            return Err(PackError::WrongPack {
                expected: catalog.id,
                actual,
            });
        }
        let rules = Rules::deserialize(pack)?;
        for rule in rules.iter().filter(|rule| !rule.is_private()) {
            let key = key(&rule);
            if !catalog.rules.contains_key(&key) {
                return Err(PackError::Uncredited(key));
            }
        }
        Ok(Self { rules, catalog })
    }

    /// The first 12 hexadecimal digits of the pack's SHA-256.
    pub fn id(&self) -> &str {
        &self.catalog.id
    }

    pub(crate) fn scan<'p>(&self, subjects: impl Iterator<Item = Subject<'p>>) -> ScanOutcome {
        let mut scanner = Scanner::new(&self.rules);
        scanner.max_matches_per_pattern(MOST_MATCHES_PER_PATTERN);
        let mut outcome = ScanOutcome {
            matches: Vec::new(),
            is_complete: true,
            leaves_out_imports: false,
        };
        let mut allowance = Allowance::default();
        let mut repetitions = Repetitions::default();
        for subject in subjects {
            let readable = endless_imports::removed(subject.bytes, &mut allowance);
            outcome.leaves_out_imports |= matches!(readable, Cow::Owned(_));
            let mut bytes = repetitions.thin(Cow::Borrowed(&readable));
            if let Cow::Owned(thinned) = &mut bytes {
                keep_program(&readable, thinned, &mut scanner);
            }
            match scanner.scan(&bytes) {
                Ok(results) => outcome.matches.extend(
                    results
                        .matching_rules()
                        .filter_map(|rule| self.describe(&rule, subject)),
                ),
                Err(_) => outcome.is_complete = false,
            }
            if outcome.matches.len() > MOST_RULES_KEPT {
                keep_the_gravest(&mut outcome.matches);
            }
        }
        keep_the_gravest(&mut outcome.matches);
        outcome
    }

    fn describe(&self, rule: &Rule, subject: Subject) -> Option<RuleMatch> {
        let key = key(rule);
        let entry = self.catalog.rules.get(&key)?;
        let (total, matches) = matches(rule);
        Some(RuleMatch {
            name: rule.identifier().to_owned(),
            source: rule.namespace().to_owned(),
            author: entry.author.clone(),
            licence: entry.licence.clone(),
            url: entry.url.clone(),
            description: entry.description.clone(),
            reference: entry.reference.clone(),
            grade: match entry.grade.into() {
                Grade::Malicious if !subject.is_code => Grade::Suspicious,
                grade => grade,
            },
            family: entry.family.clone(),
            part: subject.part.map(str::to_owned),
            total,
            matches,
            key,
        })
    }
}

/// The id a catalog must carry for `pack`.
pub fn pack_id(pack: &[u8]) -> String {
    let mut id = hex(&Sha256::digest(pack));
    id.truncate(ID_LENGTH);
    id
}

fn keep_program(bytes: &[u8], thinned: &mut [u8], scanner: &mut Scanner) {
    let Some(program) = invoke::<PE>(bytes).filter(|program| program.is_pe()) else {
        return;
    };
    let header = u32_at(bytes, PE_HEADER_POINTER).unwrap_or_default();
    for start in [header, program.entry_point_raw()] {
        let Ok(start) = usize::try_from(start) else {
            continue;
        };
        let kept = start..start.saturating_add(PROGRAM_START).min(bytes.len());
        if let (Some(original), Some(thinned)) = (bytes.get(kept.clone()), thinned.get_mut(kept)) {
            thinned.copy_from_slice(original);
        }
    }
    let is_described = scanner.set_module_output(program).is_ok();
    if is_described && let Some(dotnet) = invoke::<Dotnet>(bytes) {
        let _ = scanner.set_module_output(dotnet);
    }
}

fn keep_the_gravest(matches: &mut Vec<RuleMatch>) {
    let rank = |grade: Grade| match grade {
        Grade::Malicious => 0,
        Grade::Suspicious => 1,
        Grade::Ungraded => 2,
    };
    matches.sort_by(|a, b| {
        (rank(a.grade), &a.name, &a.source, &a.part).cmp(&(
            rank(b.grade),
            &b.name,
            &b.source,
            &b.part,
        ))
    });
    matches.truncate(MOST_RULES_KEPT);
}

pub(crate) fn findings(matches: &[RuleMatch]) -> Vec<Finding> {
    [
        (Grade::Malicious, SignalId::RuleMalicious),
        (Grade::Suspicious, SignalId::RuleSuspicious),
    ]
    .into_iter()
    .map(|(grade, signal)| Finding {
        signal,
        proofs: matches
            .iter()
            .filter(|found| found.grade == grade)
            .map(|found| Proof::Rule {
                rule: found.key.clone(),
            })
            .collect(),
    })
    .collect()
}

fn key(rule: &Rule) -> String {
    format!("{}/{}", rule.namespace(), rule.identifier())
}

fn matches(rule: &Rule) -> (u32, Vec<PatternMatch>) {
    let matched = rule
        .patterns()
        .filter(|pattern| pattern.matches().next().is_some())
        .count();
    let share = (MOST_MATCHES_KEPT / matched.max(1)).max(1);
    let mut total = 0u32;
    let mut kept = Vec::new();
    for pattern in rule.patterns() {
        for (index, found) in pattern.matches().enumerate() {
            total = total.saturating_add(1);
            if index >= share || kept.len() >= MOST_MATCHES_KEPT {
                continue;
            }
            let range = found.range();
            let shown = head(found.data(), MOST_BYTES_SHOWN);
            kept.push(PatternMatch {
                pattern: pattern.identifier().to_owned(),
                offset: range.start as u64,
                length: range.len() as u64,
                hex: hex(shown),
                text: printable(shown),
            });
        }
    }
    (total, kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(source: &str, grades: &[(&str, &str)]) -> RulePack {
        let file = RuleFile {
            namespace: "s".to_owned(),
            path: "s.yar".to_owned(),
            text: source.to_owned(),
        };
        let compiled = compile(&[file]).expect("rules compile");
        let entries: serde_json::Map<String, serde_json::Value> = grades
            .iter()
            .map(|(rule, grade)| {
                let entry = serde_json::json!({
                    "author": "A", "licence": "MIT", "url": "https://rules.example", "grade": grade,
                });
                (format!("s/{rule}"), entry)
            })
            .collect();
        let catalog = serde_json::json!({ "id": pack_id(&compiled.pack), "rules": entries });
        RulePack::load(&compiled.pack, catalog.to_string().as_bytes()).expect("pack loads")
    }

    fn program<'p>(bytes: &'p [u8], part: Option<&'p str>) -> Subject<'p> {
        Subject {
            bytes,
            part,
            is_code: true,
            is_container: false,
        }
    }

    #[test]
    fn matches_name_the_part_they_were_found_in() {
        let pack = pack(
            r#"rule Marked { strings: $a = "marker" condition: $a }"#,
            &[("Marked", "suspicious")],
        );
        let subjects = [
            program(b"nothing here", None),
            program(b"a marker", Some("Module1")),
            program(b"another marker", Some("Module2")),
        ];
        let outcome = pack.scan(subjects.into_iter());
        assert!(outcome.is_complete);
        let parts: Vec<_> = outcome.matches.iter().map(|m| m.part.as_deref()).collect();
        assert_eq!(parts, [Some("Module1"), Some("Module2")]);
    }

    #[test]
    fn a_text_that_quotes_a_program_is_only_suspicious() {
        let pack = pack(
            r#"rule Grave { strings: $a = "grave" condition: $a }"#,
            &[("Grave", "malicious")],
        );
        let quoting = Subject {
            is_code: false,
            ..program(b"a report about a grave", None)
        };
        let grade = |subject| {
            let outcome = pack.scan(std::iter::once(subject));
            outcome.matches.first().map(|found| found.grade)
        };
        assert_eq!(grade(quoting), Some(Grade::Suspicious));
        assert_eq!(grade(program(b"grave", None)), Some(Grade::Malicious));
    }

    #[test]
    fn too_many_matching_parts_never_push_out_a_grave_match() {
        let pack = pack(
            r#"rule Common { condition: true } rule Grave { strings: $a = "grave" condition: $a }"#,
            &[("Common", "ungraded"), ("Grave", "malicious")],
        );
        let ordinary = std::iter::repeat_n(program(b"x", Some("part")), 2_500);
        let last = std::iter::once(program(b"grave", Some("last")));
        let outcome = pack.scan(ordinary.chain(last));
        assert_eq!(outcome.matches.len(), 1_000);
        let first = outcome.matches.first().map(|m| m.name.as_str());
        assert_eq!(first, Some("Grave"));
    }
}
