#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::unwrap_used
    )
)]

mod bytes;
mod claims;
mod clues;
mod content;
mod detect;
mod disguise;
mod entropy;
mod indicators;
mod moment;
mod pe;
mod pipeline;
mod rules;
mod strings;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use pipeline::{Input, analyze};
pub use rules::{Compiled, PackError, RejectedRule, RuleFile, RulePack, compile, pack_id};

/// Version of this engine, as written into every report.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
