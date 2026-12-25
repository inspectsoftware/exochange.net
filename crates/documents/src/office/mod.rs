pub mod address;
mod biff;
mod compound;
mod fields;
mod legacy;
mod ole_object;
mod ooxml;
mod package;
mod relationships;
mod rtf;
mod slides;
mod word;
pub mod xml;

use crate::nested::{self, Context};
use crate::outcome::{Outcome, code, fact};
use crate::programs::carries_program;
use crate::text::capped;
use report::{
    BehaviourId, Format, Gap, OfficeApplication, OfficeCommand, OfficeDetails, OfficeLink,
    OfficeLinkKind, SignalId,
};

const LINKS_SHOWN: usize = 500;
const COMMANDS_SHOWN: usize = 200;
const ADDRESS_CHARACTERS: usize = 2_000;

pub struct Collector<'c> {
    pub context: &'c Context<'c>,
    pub outcome: &'c mut Outcome,
    pub details: OfficeDetails,
}

pub fn format_of(bytes: &[u8]) -> Option<Format> {
    if rtf::is_rtf(bytes) {
        Some(Format::Rtf)
    } else if ooxml::is_office_package(bytes) {
        Some(Format::Ooxml)
    } else if legacy::is_office_document(bytes) {
        Some(Format::Ole)
    } else {
        None
    }
}

pub fn analyze(bytes: &[u8], format: Format, context: &Context) -> (OfficeDetails, Outcome) {
    let mut outcome = Outcome::default();
    let details = Collector::new(context, &mut outcome).inspect(bytes, format);
    (details, outcome)
}

impl<'c> Collector<'c> {
    pub fn new(context: &'c Context<'c>, outcome: &'c mut Outcome) -> Self {
        Self {
            context,
            outcome,
            details: OfficeDetails {
                application: OfficeApplication::Unknown,
                encrypted: false,
                macros: Vec::new(),
                links: Vec::new(),
                dde: Vec::new(),
                embedded: Vec::new(),
            },
        }
    }

    pub fn inspect(mut self, bytes: &[u8], format: Format) -> OfficeDetails {
        match format {
            Format::Ooxml => ooxml::inspect(bytes, &mut self),
            Format::Rtf => rtf::inspect(bytes, &mut self),
            _ => legacy::inspect(bytes, &mut self),
        }
        self.details
    }

    pub fn encrypted(&mut self) {
        self.details.encrypted = true;
        self.outcome.gap(Gap::Encrypted);
    }

    pub fn embed(&mut self, name: &str, bytes: Vec<u8>) {
        if bytes.is_empty() || !self.context.budget.claim_item() {
            return;
        }
        let embedded = nested::embed(name, bytes, self.context, self.outcome);
        if carries_program(name, embedded.format) {
            let value = format!("{}, {} bytes", self.context.origin(name), embedded.size);
            self.outcome
                .find(SignalId::EmbeddedProgram, fact("Embedded program", &value));
        }
        self.details.embedded.push(embedded);
    }

    pub fn inspect_nested_compound(&mut self, name: &str, bytes: &[u8]) {
        let Some(context) = self.context.inside(name) else {
            return;
        };
        let mut nested = Collector::new(&context, self.outcome);
        compound::inspect("", bytes, &[], &mut nested);
        let details = nested.details;
        self.details.macros.extend(details.macros);
        self.details.links.extend(details.links);
        self.details.dde.extend(details.dde);
        self.details.embedded.extend(details.embedded);
    }

    pub fn fields(&mut self, origin: &str, instructions: Vec<String>) {
        for instruction in instructions {
            if fields::is_command(&instruction) {
                let starts_program = fields::field_starts_program(&instruction);
                self.command(origin, &instruction, starts_program);
            } else if let Some(address) = fields::linked_object(&instruction) {
                self.link(OfficeLinkKind::Object, origin, &address);
            }
        }
    }

    pub fn link(&mut self, kind: OfficeLinkKind, origin: &str, target: &str) {
        let loads_remote_content = kind != OfficeLinkKind::Other && address::is_remote(target);
        let origin = self.context.origin(origin);
        if loads_remote_content {
            let (label, behaviour) = match kind {
                OfficeLinkKind::Template => ("Remote template", BehaviourId::LoadsRemoteTemplate),
                _ => ("Remote object", BehaviourId::DownloadsFiles),
            };
            let proof = fact(label, &format!("{target} in {origin}"));
            self.outcome.find(SignalId::RemoteContent, proof.clone());
            self.outcome.observe(behaviour, proof);
        }
        if self.details.links.len() < LINKS_SHOWN {
            self.details.links.push(OfficeLink {
                kind,
                origin,
                target: capped(target, ADDRESS_CHARACTERS),
            });
        }
    }

    pub fn command(&mut self, origin: &str, command: &str, starts_program: bool) {
        let origin = self.context.origin(origin);
        let proof = code(&origin, None, command);
        self.outcome.observe(BehaviourId::UsesDde, proof.clone());
        if starts_program {
            self.outcome.find(SignalId::RemoteContent, proof);
        }
        if self.details.dde.len() < COMMANDS_SHOWN {
            self.details.dde.push(OfficeCommand {
                origin,
                command: capped(command.trim(), ADDRESS_CHARACTERS),
            });
        }
    }
}
