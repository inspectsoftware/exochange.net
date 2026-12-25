use crate::detect;
use documents::{EmbeddedScript, Limits, OfficeAnalysis, PdfAnalysis, analyze_office, analyze_pdf};
use report::{
    ExtractedPart, Finding, Format, Gap, Observation, OfficeDetails, PdfDetails, Proof,
    ScriptDetails,
};
use scripts::ScriptAnalysis;
use std::rc::Rc;

#[derive(Default)]
pub struct Content {
    pub office: Option<OfficeDetails>,
    pub pdf: Option<PdfDetails>,
    pub script: Option<ScriptDetails>,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub parts: Vec<ExtractedPart>,
    pub gaps: Vec<Gap>,
}

pub fn read_office(format: Format, bytes: &[u8]) -> Content {
    analyze_office(bytes, format, &Limits::default(), &embedded_format).into()
}

pub fn read_pdf(bytes: &[u8]) -> Content {
    analyze_pdf(bytes, &Limits::default(), &embedded_format).into()
}

pub fn read_script(format: Format, text: &str) -> Content {
    scripts::analyze(format, text).into()
}

fn embedded_format(name: &str, bytes: &[u8]) -> Format {
    detect::identify(name, bytes).format
}

impl Content {
    fn read_embedded(mut self, scripts: &[EmbeddedScript]) -> Self {
        let budget = Rc::default();
        for script in scripts {
            let Some(part) = self.parts.get(script.part) else {
                continue;
            };
            let Some(text) = scripts::decode_text(&part.bytes) else {
                continue;
            };
            let container = part.name.clone();
            let found = scripts::analyze_within(script.format, &text, &budget);
            self.findings
                .extend(found.findings.into_iter().map(|mut finding| {
                    place_inside(&container, &mut finding.proofs);
                    finding
                }));
            self.observations
                .extend(found.observations.into_iter().map(|mut observation| {
                    place_inside(&container, &mut observation.proofs);
                    observation
                }));
            self.parts.extend(found.parts.into_iter().map(|mut part| {
                part.name = inside(&container, &part.name);
                part
            }));
            self.gaps.extend(found.gaps);
        }
        self
    }
}

fn inside(container: &str, name: &str) -> String {
    format!("{container}, {name}")
}

fn place_inside(container: &str, proofs: &mut [Proof]) {
    for proof in proofs {
        if let Proof::Code { origin, .. } | Proof::Bytes { origin, .. } = proof {
            *origin = Some(match origin {
                Some(origin) => inside(container, origin),
                None => container.to_owned(),
            });
        }
    }
}

impl From<OfficeAnalysis> for Content {
    fn from(analysis: OfficeAnalysis) -> Self {
        Self {
            office: Some(analysis.details),
            findings: analysis.findings,
            observations: analysis.observations,
            parts: analysis.parts,
            gaps: analysis.gaps,
            ..Self::default()
        }
        .read_embedded(&analysis.scripts)
    }
}

impl From<PdfAnalysis> for Content {
    fn from(analysis: PdfAnalysis) -> Self {
        Self {
            pdf: Some(analysis.details),
            findings: analysis.findings,
            observations: analysis.observations,
            parts: analysis.parts,
            gaps: analysis.gaps,
            ..Self::default()
        }
        .read_embedded(&analysis.scripts)
    }
}

impl From<ScriptAnalysis> for Content {
    fn from(analysis: ScriptAnalysis) -> Self {
        Self {
            script: Some(analysis.details),
            findings: analysis.findings,
            observations: analysis.observations,
            parts: analysis.parts,
            gaps: analysis.gaps,
            ..Self::default()
        }
    }
}
