pub mod compound;
pub mod excel;
pub mod package;
pub mod pdf;
pub mod samples;
pub mod slides;
pub mod vba;
pub mod word;

use documents::{Limits, OfficeAnalysis, PdfAnalysis, analyze_office, analyze_pdf, office_format};
use report::{BehaviourId, ExtractedPart, Finding, Format, Observation, Proof, SignalId};

pub fn joined(pieces: &[&str]) -> String {
    pieces.concat()
}

pub fn fake_program() -> Vec<u8> {
    let mut program = b"MZ".to_vec();
    program.extend_from_slice(b" harmless test content that only starts like a program");
    program
}

pub fn identify(_name: &str, bytes: &[u8]) -> Format {
    if let Some(format) = office_format(bytes) {
        format
    } else if bytes.starts_with(b"MZ") {
        Format::Exe
    } else if bytes.starts_with(b"%PDF-") {
        Format::Pdf
    } else if bytes.starts_with(b"PK") {
        Format::Zip
    } else if !bytes.is_empty() && bytes.is_ascii() && !bytes.contains(&0) {
        Format::Text
    } else {
        Format::Unknown
    }
}

pub fn office(bytes: &[u8]) -> OfficeAnalysis {
    let format = office_format(bytes).expect("an Office document");
    analyze_office(bytes, format, &Limits::default(), &identify)
}

pub fn pdf(bytes: &[u8]) -> PdfAnalysis {
    analyze_pdf(bytes, &Limits::default(), &identify)
}

pub fn signals(findings: &[Finding]) -> Vec<SignalId> {
    findings.iter().map(|finding| finding.signal).collect()
}

pub fn behaviours(observations: &[Observation]) -> Vec<BehaviourId> {
    observations
        .iter()
        .map(|observation| observation.behaviour)
        .collect()
}

pub fn proof_text(findings: &[Finding], signal: SignalId) -> String {
    findings
        .iter()
        .filter(|finding| finding.signal == signal)
        .flat_map(|finding| &finding.proofs)
        .map(|proof| match proof {
            Proof::Code { origin, line, text } => {
                format!(
                    "{}:{}: {text}\n",
                    origin.as_deref().unwrap_or("-"),
                    line.unwrap_or(0)
                )
            }
            Proof::Fact { label, value } => format!("{label}: {value}\n"),
            other => format!("{other:?}\n"),
        })
        .collect()
}

pub fn part<'p>(parts: &'p [ExtractedPart], name: &str) -> &'p [u8] {
    parts
        .iter()
        .find(|part| part.name.contains(name))
        .map(|part| part.bytes.as_slice())
        .unwrap_or_else(|| {
            let names: Vec<_> = parts.iter().map(|part| &part.name).collect();
            panic!("no part named {name} in {names:?}")
        })
}
