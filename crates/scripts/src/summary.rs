use crate::budget::Budget;
use crate::flow::{Place, Run};
use crate::proof::Source;
use crate::read;
use crate::session::{Context, Layer, LayerContent, Session};
use report::{
    ExtractedPart, Finding, Format, Gap, Observation, Proof, ScriptDetails, ScriptLayer, SignalId,
};
use std::collections::BTreeSet;
use std::rc::Rc;

const MAX_LAYER_CHARACTERS: usize = 100_000;
const MAX_PREVIEW_BYTES: usize = 512;
const MAX_RUNS_SHOWN: usize = 3;
const MAX_OBSERVATION_PROOFS: usize = 3;

#[derive(Debug, Clone)]
pub struct ScriptAnalysis {
    pub details: ScriptDetails,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub parts: Vec<ExtractedPart>,
    pub gaps: Vec<Gap>,
}

pub fn analyze(format: Format, text: &str) -> ScriptAnalysis {
    analyze_within(format, text, &Rc::default())
}

/// Like [`analyze`], for scripts that belong together and share one allowance of work.
pub fn analyze_within(format: Format, text: &str, budget: &Rc<Budget>) -> ScriptAnalysis {
    let mut session = Session::new(budget);
    let mut context = Context {
        session: &mut session,
        layer: 0,
        pinned: None,
        depth: 0,
        nesting: 0,
        recursion: 0,
        function: None,
        excerpt_starts: Rc::default(),
    };
    read::script(&mut context, text, format);
    summarize(&session, text)
}

struct Proofs<'a> {
    sources: Vec<Option<Source<'a>>>,
}

impl<'a> Proofs<'a> {
    fn new(text: &'a str, layers: &'a [Layer]) -> Self {
        let original = Some(Source::new(text, None));
        let decoded = layers
            .iter()
            .enumerate()
            .map(|(index, layer)| match &layer.content {
                LayerContent::Text(text) => Some(Source::new(text, Some(layer_name(index, layer)))),
                LayerContent::Program(_) => None,
            });
        Self {
            sources: std::iter::once(original).chain(decoded).collect(),
        }
    }

    fn at(&self, place: Place) -> Option<Proof> {
        Some(self.sources.get(place.layer)?.as_ref()?.proof(place.at))
    }

    fn collect(&self, places: impl Iterator<Item = Place>, limit: usize) -> Vec<Proof> {
        let mut proofs = Vec::new();
        for proof in places.filter_map(|place| self.at(place)) {
            if proofs.len() < limit && !proofs.contains(&proof) {
                proofs.push(proof);
            }
        }
        proofs
    }
}

fn method(layer: &Layer) -> String {
    let labels: Vec<&str> = layer
        .techniques
        .iter()
        .map(|technique| technique.label())
        .collect();
    labels.join(", ")
}

fn layer_name(index: usize, layer: &Layer) -> String {
    format!("script layer {} ({})", index + 1, method(layer))
}

fn summarize(session: &Session, text: &str) -> ScriptAnalysis {
    let proofs = Proofs::new(text, &session.layers);
    let observations = session
        .observations
        .iter()
        .filter_map(|(behaviour, places)| {
            let proofs = proofs.collect(places.iter().copied(), MAX_OBSERVATION_PROOFS);
            (!proofs.is_empty()).then_some(Observation {
                behaviour: *behaviour,
                proofs,
            })
        })
        .collect();
    ScriptAnalysis {
        details: ScriptDetails {
            layers: session.layers.iter().map(describe).collect(),
            techniques: session
                .techniques
                .iter()
                .map(|technique| technique.label().to_owned())
                .collect(),
        },
        findings: dropper(session.flow.runs(), &proofs).into_iter().collect(),
        observations,
        parts: session
            .layers
            .iter()
            .enumerate()
            .map(|(index, layer)| ExtractedPart {
                name: layer_name(index, layer),
                bytes: match &layer.content {
                    LayerContent::Text(text) => text.as_bytes().to_vec(),
                    LayerContent::Program(bytes) => bytes.clone(),
                },
                is_background: false,
            })
            .collect(),
        gaps: session
            .budget
            .stopped()
            .then_some(Gap::UnpackingStopped)
            .into_iter()
            .collect(),
    }
}

fn describe(layer: &Layer) -> ScriptLayer {
    let (text, is_cut) = match &layer.content {
        LayerContent::Text(text) => {
            let shown: String = text.chars().take(MAX_LAYER_CHARACTERS).collect();
            let is_cut = shown.len() < text.len();
            (shown, is_cut)
        }
        LayerContent::Program(bytes) => {
            let shown = bytes.get(..MAX_PREVIEW_BYTES).unwrap_or(bytes);
            let preview = shown
                .iter()
                .map(|byte| {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        char::from(*byte)
                    } else {
                        '.'
                    }
                })
                .collect();
            (preview, shown.len() < bytes.len())
        }
    };
    ScriptLayer {
        method: method(layer),
        text,
        truncated: layer.truncated || is_cut,
    }
}

fn dropper<'r>(runs: impl Iterator<Item = &'r Run>, proofs: &Proofs) -> Option<Finding> {
    let mut shown = BTreeSet::new();
    let mut collected: Vec<Proof> = Vec::new();
    for run in runs {
        if shown.len() >= MAX_RUNS_SHOWN || !shown.insert(run.entry.place) {
            continue;
        }
        let found = proofs.collect([run.entry.place, run.place].into_iter(), 2);
        for proof in found {
            if !collected.contains(&proof) {
                collected.push(proof);
            }
        }
    }
    (!collected.is_empty()).then_some(Finding {
        signal: SignalId::ScriptDropper,
        proofs: collected,
    })
}
