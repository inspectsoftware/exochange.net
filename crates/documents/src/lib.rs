#![deny(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used
)]

mod budget;
mod bytes;
mod macros;
mod nested;
mod office;
mod outcome;
mod pdf;
mod programs;
mod text;

pub use budget::Limits;
pub use outcome::EmbeddedScript;

use budget::Budget;
use nested::Context;
use report::{ExtractedPart, Finding, Format, Gap, Observation, OfficeDetails, PdfDetails};

/// Tells the format of an embedded file from its name and content.
pub type Identify<'a> = &'a dyn Fn(&str, &[u8]) -> Format;

pub struct OfficeAnalysis {
    pub details: OfficeDetails,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub parts: Vec<ExtractedPart>,
    pub scripts: Vec<EmbeddedScript>,
    pub gaps: Vec<Gap>,
}

pub struct PdfAnalysis {
    pub details: PdfDetails,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub parts: Vec<ExtractedPart>,
    pub scripts: Vec<EmbeddedScript>,
    pub gaps: Vec<Gap>,
}

pub fn office_format(bytes: &[u8]) -> Option<Format> {
    office::format_of(bytes)
}

pub fn analyze_office(
    bytes: &[u8],
    format: Format,
    limits: &Limits,
    identify: Identify,
) -> OfficeAnalysis {
    let budget = Budget::new(limits);
    let (details, outcome) = office::analyze(bytes, format, &Context::new(&budget, identify));
    let collected = outcome.finish(&budget);
    OfficeAnalysis {
        details,
        findings: collected.findings,
        observations: collected.observations,
        parts: collected.parts,
        scripts: collected.scripts,
        gaps: collected.gaps,
    }
}

pub fn analyze_pdf(bytes: &[u8], limits: &Limits, identify: Identify) -> PdfAnalysis {
    let budget = Budget::new(limits);
    let (details, outcome) = pdf::analyze(bytes, &Context::new(&budget, identify));
    let collected = outcome.finish(&budget);
    PdfAnalysis {
        details,
        findings: collected.findings,
        observations: collected.observations,
        parts: collected.parts,
        scripts: collected.scripts,
        gaps: collected.gaps,
    }
}
