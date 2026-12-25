mod recipes;

use crate::bytes::{head, hex};
use crate::claims::fact;
use crate::strings::Found;
use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use recipes::{Meaning, Need, RECIPES, Term};
use report::{Encoding, Finding, Observation, PeImport, Proof};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const PROOF_BYTES: usize = 64;
const CONTEXT_BEFORE: usize = 40;
const CONTEXT_AFTER: usize = 120;

struct Vocabulary {
    functions: HashMap<&'static str, Term>,
    phrases: Vec<Term>,
    finder: Option<AhoCorasick>,
}

fn vocabulary() -> &'static Vocabulary {
    static VOCABULARY: OnceLock<Vocabulary> = OnceLock::new();
    VOCABULARY.get_or_init(|| {
        let mut functions = HashMap::new();
        let mut phrases = Vec::new();
        let mut texts = Vec::new();
        for term in RECIPES.iter().flat_map(|recipe| recipe.terms()) {
            match term {
                Term::Function(name) => {
                    functions.insert(name, term);
                }
                Term::Phrase(text) => {
                    if !phrases.contains(&term) {
                        phrases.push(term);
                        texts.push(text);
                    }
                }
            }
        }
        let finder = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(texts)
            .ok();
        Vocabulary {
            functions,
            phrases,
            finder,
        }
    })
}

#[derive(Default)]
pub struct Clues {
    seen: BTreeMap<Term, Proof>,
}

impl Clues {
    pub fn read_imports(&mut self, imports: &[PeImport]) {
        for import in imports {
            for function in &import.functions {
                if let Some(term) = known_function(function) {
                    self.seen.entry(term).or_insert_with(|| {
                        fact(
                            "Imported function",
                            format!("{function} from {}", import.library),
                        )
                    });
                }
            }
        }
    }

    pub fn read_string(&mut self, found: &Found, origin: Option<&str>) {
        if let Some(term) = known_function(found.text) {
            self.note(term, found, origin, 0..found.text.len());
        }
        let vocabulary = vocabulary();
        let Some(finder) = &vocabulary.finder else {
            return;
        };
        for hit in finder.find_overlapping_iter(found.text) {
            if let Some(&term) = vocabulary.phrases.get(hit.pattern().as_usize()) {
                self.note(term, found, origin, hit.range());
            }
        }
    }

    fn note(
        &mut self,
        term: Term,
        found: &Found,
        origin: Option<&str>,
        range: std::ops::Range<usize>,
    ) {
        self.seen.entry(term).or_insert_with(|| {
            let width = match found.encoding {
                Encoding::Ascii => 1,
                Encoding::Utf16 => 2,
            };
            let raw = found.raw.get(range.start * width..).unwrap_or_default();
            let length = (range.len() * width).min(PROOF_BYTES);
            Proof::Bytes {
                origin: origin.map(str::to_owned),
                offset: (found.offset + range.start * width) as u64,
                hex: hex(head(raw, length)),
                text: context(found.text, range),
            }
        });
    }

    pub fn conclude(&self) -> (Vec<Finding>, Vec<Observation>) {
        let mut findings = Vec::new();
        let mut observations = Vec::new();
        for recipe in RECIPES {
            let Some(proofs) = self.satisfy(recipe.needs) else {
                continue;
            };
            for &meaning in recipe.means {
                match meaning {
                    Meaning::Signal(signal) => findings.push(Finding {
                        signal,
                        proofs: proofs.clone(),
                    }),
                    Meaning::Behaviour(behaviour) => observations.push(Observation {
                        behaviour,
                        proofs: proofs.clone(),
                    }),
                }
            }
        }
        (findings, observations)
    }

    fn satisfy(&self, needs: &[Need]) -> Option<Vec<Proof>> {
        let mut proofs = Vec::new();
        for need in needs {
            let present = need
                .terms
                .iter()
                .filter_map(|term| self.seen.get(term))
                .cloned();
            let before = proofs.len();
            proofs.extend(present);
            if proofs.len() - before < need.at_least {
                return None;
            }
            if need.at_least == 1 {
                proofs.truncate(before + 1);
            }
        }
        Some(proofs)
    }
}

fn known_function(name: &str) -> Option<Term> {
    let functions = &vocabulary().functions;
    let known = |name: &str| functions.get(name).copied();
    known(name)
        .or_else(|| known(name.strip_suffix(['A', 'W'])?))
        .or_else(|| known(&format!("Nt{}", name.strip_prefix("Zw")?)))
}

fn context(text: &str, range: std::ops::Range<usize>) -> String {
    let start = (0..=range.start.saturating_sub(CONTEXT_BEFORE))
        .rev()
        .find(|&start| text.is_char_boundary(start))
        .unwrap_or_default();
    text.get(start..)
        .unwrap_or(text)
        .chars()
        .take(CONTEXT_BEFORE + range.len() + CONTEXT_AFTER)
        .collect()
}
