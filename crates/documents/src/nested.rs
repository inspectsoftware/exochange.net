use crate::budget::Budget;
use crate::office::Collector;
use crate::outcome::{Outcome, fact};
use crate::text::capped;
use crate::{Identify, pdf, programs};
use report::{BehaviourId, EmbeddedFile, FileKind, Format, Gap, SignalId};

pub const NAME_CHARACTERS: usize = 260;

#[derive(Clone)]
pub struct Context<'a> {
    pub budget: &'a Budget,
    pub identify: Identify<'a>,
    depth_left: u8,
    origin: String,
}

impl<'a> Context<'a> {
    pub fn new(budget: &'a Budget, identify: Identify<'a>) -> Self {
        Self {
            budget,
            identify,
            depth_left: budget.depth(),
            origin: String::new(),
        }
    }

    pub fn origin(&self, name: &str) -> String {
        format!("{}{}", self.origin, capped(name, NAME_CHARACTERS))
    }

    pub fn inside(&self, name: &str) -> Option<Self> {
        let Some(depth_left) = self.depth_left.checked_sub(1) else {
            self.budget.stop();
            return None;
        };
        Some(Self {
            depth_left,
            origin: format!("{} > ", self.origin(name)),
            ..*self
        })
    }
}

fn holds_more(name: &str, format: Format) -> bool {
    match format {
        Format::Msi => false,
        Format::Html => true,
        Format::Unknown | Format::Text => programs::opens_other_files(name),
        _ => format.kind() == FileKind::Archive,
    }
}

pub fn embed(name: &str, bytes: Vec<u8>, context: &Context, outcome: &mut Outcome) -> EmbeddedFile {
    let format = (context.identify)(name, &bytes);
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if programs::carries_program(name, format) {
        let proof = fact("Embedded program", &format!("{name}, {size} bytes"));
        outcome.observe(BehaviourId::HidesCode, proof.clone());
        if programs::disguises_program(name) {
            outcome.find(SignalId::DisguisedName, proof);
        }
    }
    if matches!(format.kind(), FileKind::Office | FileKind::Pdf)
        && let Some(inner) = context.inside(name)
    {
        if format.kind() == FileKind::Pdf {
            pdf::inspect(&bytes, &inner, outcome);
        } else {
            Collector::new(&inner, outcome).inspect(&bytes, format);
        }
    }
    if holds_more(name, format) {
        outcome.gap(Gap::Unsupported);
    }
    outcome.keep_embedded(context.origin(name), bytes, format);
    EmbeddedFile {
        name: capped(name, NAME_CHARACTERS),
        size,
        format,
    }
}
