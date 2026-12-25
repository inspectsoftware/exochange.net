use super::constants::Constants;
use super::review::{Call, Effect, Place, SPOT_CHARACTERS, Spot};
use super::statements::{Statements, Token};
use super::{Reviewed, names, report_macros};
use crate::nested::NAME_CHARACTERS;
use crate::office::Collector;
use crate::text::capped;
use report::MacroModule;
use std::fmt::Write;

const MOST_ENTRY_POINTS: usize = 20;
const MOST_CALLS: usize = 1_000;
const FUNCTIONS: [(&str, Effect); 5] = [
    ("EXEC", Effect::StartsProgram),
    ("CALL", Effect::StartsProgram),
    ("REGISTER", Effect::StartsProgram),
    ("FWRITE", Effect::WritesFile),
    ("FWRITELN", Effect::WritesFile),
];

pub struct Sheet {
    pub name: String,
    pub origin: String,
    pub cells: Vec<(String, String)>,
}

pub fn review_sheets(sheets: Vec<Sheet>, entry_points: &[String], collector: &mut Collector) {
    let entry_points: Vec<String> = entry_points
        .iter()
        .take(MOST_ENTRY_POINTS)
        .map(|name| capped(name, SPOT_CHARACTERS))
        .collect();
    let mut reviewed = Vec::new();
    for sheet in sheets {
        let origin = collector.context.origin(&sheet.origin);
        let mut source = String::new();
        let mut calls = Vec::new();
        let mut constants = Constants::new();
        for (cell, formula) in &sheet.cells {
            if calls.len() < MOST_CALLS {
                calls.extend(review_formula(cell, formula, &mut constants));
            }
            if source.len() < super::LONGEST_REVIEWED_SOURCE {
                let _ = writeln!(source, "{cell} ={formula}");
            }
        }
        let shown = collector.outcome.show_source(&source);
        collector.details.macros.push(MacroModule {
            name: capped(&sheet.name, NAME_CHARACTERS),
            auto_run: entry_points.clone(),
            calls: names(calls.iter().map(|call| &call.spot)),
            source: shown.text,
            truncated: shown.truncated,
        });
        collector
            .outcome
            .keep(format!("{origin}, macro formulas"), source.into_bytes());
        reviewed.push(Reviewed {
            entries: entry_points
                .iter()
                .map(|name| Spot {
                    name: name.clone(),
                    place: Place::DefinedName,
                    text: name.clone(),
                })
                .collect(),
            origin,
            calls,
        });
    }
    report_macros(&reviewed, collector);
}

fn review_formula(cell: &str, formula: &str, constants: &mut Constants) -> Option<Call> {
    let without_sheet_quotes = formula.replace('\'', " ");
    Statements::of(&without_sheet_quotes).find_map(|statement| {
        let tokens = constants.resolve(&statement.tokens);
        let effect = tokens
            .windows(2)
            .find_map(|pair| called_function(pair))
            .or_else(|| tokens.iter().find_map(written_function))?;
        Some(Call {
            spot: Spot {
                name: effect.0.to_owned(),
                place: Place::Formula,
                text: capped(&format!("{cell} ={formula}"), SPOT_CHARACTERS),
            },
            effect: effect.1,
        })
    })
}

fn called_function(pair: &[Token]) -> Option<(&'static str, Effect)> {
    let [function, open] = pair else {
        return None;
    };
    FUNCTIONS
        .into_iter()
        .find(|(name, _)| function.is_word(name) && open.is_symbol('('))
}

fn written_function(token: &Token) -> Option<(&'static str, Effect)> {
    let Token::Text(text) = token else {
        return None;
    };
    let text = text.to_ascii_uppercase();
    FUNCTIONS
        .into_iter()
        .find(|(name, _)| text.contains(&format!("{name}(")))
}
