#![deny(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used
)]

mod behaviours;
mod budget;
mod commands;
mod flow;
mod fold;
mod identify;
mod keywords;
mod lexers;
mod memory;
mod names;
mod payload;
mod proof;
mod read;
mod session;
mod summary;
mod text;
mod token;

pub use budget::Budget;
pub use identify::identify;
pub use summary::{ScriptAnalysis, analyze, analyze_within};
pub use text::decode_text;
