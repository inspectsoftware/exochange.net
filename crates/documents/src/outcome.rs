use crate::budget::Budget;
use crate::text::{capped, exceeds};
use report::{
    BehaviourId, ExtractedPart, FileKind, Finding, Format, Gap, Observation, Proof, SignalId,
};
use std::collections::BTreeMap;

const ORIGIN_CHARACTERS: usize = 1_200;
const PROOF_CHARACTERS: usize = 400;
const PROOFS_PER_CLAIM: usize = 20;
const SOURCE_CHARACTERS: usize = 200_000;
const ALL_SOURCE_CHARACTERS: usize = 4_000_000;

pub fn code(origin: &str, line: Option<u32>, text: &str) -> Proof {
    Proof::Code {
        origin: Some(capped(origin, ORIGIN_CHARACTERS)),
        line,
        text: capped(text.trim(), PROOF_CHARACTERS),
    }
}

pub fn fact(label: &str, value: &str) -> Proof {
    Proof::Fact {
        label: capped(label, PROOF_CHARACTERS),
        value: capped(value, PROOF_CHARACTERS),
    }
}

/// A script stored in the document. `part` is its position in the list of extracted parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedScript {
    pub part: usize,
    pub format: Format,
}

pub struct Outcome {
    findings: BTreeMap<SignalId, Vec<Proof>>,
    observations: BTreeMap<BehaviourId, Vec<Proof>>,
    parts: Vec<ExtractedPart>,
    scripts: Vec<EmbeddedScript>,
    gaps: Vec<Gap>,
    source_room: usize,
}

pub struct ShownSource {
    pub text: String,
    pub truncated: bool,
}

impl Default for Outcome {
    fn default() -> Self {
        Self {
            findings: BTreeMap::new(),
            observations: BTreeMap::new(),
            parts: Vec::new(),
            scripts: Vec::new(),
            gaps: Vec::new(),
            source_room: ALL_SOURCE_CHARACTERS,
        }
    }
}

pub struct Collected {
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub parts: Vec<ExtractedPart>,
    pub scripts: Vec<EmbeddedScript>,
    pub gaps: Vec<Gap>,
}

impl Outcome {
    pub fn find(&mut self, signal: SignalId, proof: Proof) {
        add_proof(self.findings.entry(signal).or_default(), proof);
    }

    pub fn observe(&mut self, behaviour: BehaviourId, proof: Proof) {
        add_proof(self.observations.entry(behaviour).or_default(), proof);
    }

    pub fn gap(&mut self, gap: Gap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    pub fn keep(&mut self, name: String, bytes: Vec<u8>) {
        self.keep_part(ExtractedPart {
            name,
            bytes,
            is_background: false,
        });
    }

    pub fn keep_background(&mut self, name: String, bytes: Vec<u8>) {
        self.keep_part(ExtractedPart {
            name,
            bytes,
            is_background: true,
        });
    }

    fn keep_part(&mut self, new: ExtractedPart) {
        if !new.bytes.is_empty() && !self.parts.iter().any(|part| part.bytes == new.bytes) {
            self.parts.push(new);
        }
    }

    pub fn keep_embedded(&mut self, name: String, bytes: Vec<u8>, format: Format) {
        let part = self.parts.len();
        self.keep(name, bytes);
        if format.kind() == FileKind::Script && self.parts.len() > part {
            self.scripts.push(EmbeddedScript { part, format });
        }
    }

    pub fn show_source(&mut self, source: &str) -> ShownSource {
        let room = self.source_room.min(SOURCE_CHARACTERS);
        let text = capped(source, room);
        self.source_room = self.source_room.saturating_sub(text.chars().count());
        ShownSource {
            text,
            truncated: exceeds(source, room),
        }
    }

    pub fn finish(mut self, budget: &Budget) -> Collected {
        if budget.stopped() {
            self.gap(Gap::UnpackingStopped);
        }
        Collected {
            findings: self
                .findings
                .into_iter()
                .map(|(signal, proofs)| Finding { signal, proofs })
                .collect(),
            observations: self
                .observations
                .into_iter()
                .map(|(behaviour, proofs)| Observation { behaviour, proofs })
                .collect(),
            parts: self.parts,
            scripts: self.scripts,
            gaps: self.gaps,
        }
    }
}

fn add_proof(proofs: &mut Vec<Proof>, proof: Proof) {
    if proofs.len() < PROOFS_PER_CLAIM && !proofs.contains(&proof) {
        proofs.push(proof);
    }
}
