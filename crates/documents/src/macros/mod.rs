mod constants;
mod decompress;
mod formulas;
mod project;
mod review;
mod statements;

pub use decompress::find_sources;
pub use formulas::{Sheet, review_sheets};
pub use project::{Directory, Module, read_module, unpack, unpack_directory};

use crate::nested::NAME_CHARACTERS;
use crate::office::Collector;
use crate::outcome::{code, fact};
use crate::text::capped;
use report::{BehaviourId, Gap, MacroModule, Proof, SignalId};
use review::{Call, Effect, Place, Review, Spot, compiled_entries, review, review_compiled};

const LONGEST_REVIEWED_SOURCE: usize = 4 * 1024 * 1024;
const REVIEW_COST: usize = 8;

pub struct Project {
    pub origin: String,
    pub modules: Vec<Module>,
    pub compiled_names: Vec<u8>,
}

struct Reviewed {
    origin: String,
    entries: Vec<Spot>,
    calls: Vec<Call>,
}

pub fn review_project(project: Project, entry_points: &[String], collector: &mut Collector) {
    let origin = collector.context.origin(&project.origin);
    let mut reviewed: Vec<Reviewed> = Vec::new();
    let mut sources = String::new();
    let mut compiled = project.compiled_names.clone();
    let mut differs = false;
    let mut has_entry = false;
    for module in project.modules {
        if !module.whole {
            collector.outcome.gap(Gap::Damaged);
        }
        let Review {
            entries, mut calls, ..
        } = review_source(&module.source, entry_points, collector);
        let hidden = review_compiled(&module.compiled, &module.source);
        differs |= !hidden.is_empty();
        has_entry |= !entries.is_empty();
        calls.extend(hidden);
        let shown = collector.outcome.show_source(&module.source);
        collector.details.macros.push(MacroModule {
            name: capped(&module.name, NAME_CHARACTERS),
            auto_run: names(entries.iter()),
            calls: names(calls.iter().map(|call| &call.spot)),
            source: shown.text,
            truncated: shown.truncated,
        });
        sources.push_str(&module.source);
        sources.push('\n');
        compiled.extend_from_slice(&module.compiled);
        reviewed.push(Reviewed {
            origin: format!("{origin}/{}", module.name),
            entries,
            calls,
        });
    }
    if differs && !has_entry {
        reviewed.push(Reviewed {
            origin: format!("{origin}, compiled code"),
            entries: compiled_entries(&project.compiled_names),
            calls: Vec::new(),
        });
    }
    report_macros(&reviewed, collector);
    collector
        .outcome
        .keep(format!("{origin}, macro source"), sources.into_bytes());
    collector
        .outcome
        .keep(format!("{origin}, compiled macros"), compiled);
}

fn review_source(source: &str, entry_points: &[String], collector: &Collector) -> Review {
    if source.len() > LONGEST_REVIEWED_SOURCE {
        collector.context.budget.stop();
    }
    let end = source.floor_char_boundary(LONGEST_REVIEWED_SOURCE);
    if !collector.context.budget.spend(end * REVIEW_COST) {
        return Review::default();
    }
    let review = review(source.get(..end).unwrap_or_default(), entry_points);
    if review.is_incomplete {
        collector.context.budget.stop();
    }
    review
}

fn report_macros(reviewed: &[Reviewed], collector: &mut Collector) {
    let entries: Vec<_> = reviewed
        .iter()
        .flat_map(|module| module.entries.iter().map(|entry| proof(module, entry)))
        .collect();
    let calls: Vec<_> = reviewed
        .iter()
        .flat_map(|module| {
            module
                .calls
                .iter()
                .map(|call| (call.effect, proof(module, &call.spot)))
        })
        .collect();
    for entry in &entries {
        collector
            .outcome
            .observe(BehaviourId::RunsMacro, entry.clone());
    }
    for (effect, call) in &calls {
        let behaviour = match effect {
            Effect::StartsProgram => BehaviourId::RunsCommands,
            Effect::Downloads => BehaviourId::DownloadsFiles,
            Effect::WritesFile => continue,
        };
        collector.outcome.observe(behaviour, call.clone());
    }
    if entries.is_empty() || calls.is_empty() {
        return;
    }
    let first_entries = entries.into_iter().take(5);
    for shown in first_entries.chain(calls.into_iter().map(|(_, call)| call)) {
        collector.outcome.find(SignalId::MacroAutorun, shown);
    }
}

fn proof(module: &Reviewed, spot: &Spot) -> Proof {
    match spot.place {
        Place::Line(line) => code(&module.origin, Some(line), &spot.text),
        Place::Formula => code(&module.origin, None, &spot.text),
        Place::DefinedName => fact(
            "Name that starts a macro sheet",
            &format!("{} in {}", spot.text, module.origin),
        ),
        Place::CompiledCode => fact(
            "Only in the compiled macro code",
            &format!("{} in {}", spot.text, module.origin),
        ),
    }
}

fn names<'s>(spots: impl Iterator<Item = &'s Spot>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for spot in spots {
        let name = capped(&spot.name, 200);
        if names.len() < 100 && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}
