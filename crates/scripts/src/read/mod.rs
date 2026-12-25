mod batch;
mod excerpts;
mod expression;
mod methods;
mod packer;
mod powershell;
mod span;
mod stride;
mod view;
mod wsh;

use crate::identify::is_symbols_only;
use crate::lexers::{JavaScriptLexer, PowerShellLexer, VbScriptLexer};
use crate::memory::Technique;
use crate::session::Context;
use crate::token::Dialect;
use excerpts::Excerpts;
pub use excerpts::original_position;
use expression::Reader;
use report::Format;

const ROUNDS: usize = 2;

pub fn script(context: &mut Context, text: &str, format: Format) {
    let excerpts = Excerpts::of(text, format, &context.session.budget);
    let text = excerpts.text.as_ref();
    if context.pinned.is_none() {
        context.excerpt_starts = excerpts.starts.into();
    }
    if format == Format::Javascript && is_symbols_only(text) {
        context.run_hidden(Technique::SymbolsOnly, 0);
    }
    for round in 0..ROUNDS {
        let is_repeat = round > 0;
        let can_learn_more =
            context.session.flow.functions_matter() && context.session.flow.runs().next().is_none();
        if is_repeat && !can_learn_more {
            return;
        }
        if is_repeat && context.nesting == 0 {
            context.session.flow.forget_variables();
        }
        read_once(context, text, format, is_repeat);
    }
}

fn read_once(context: &mut Context, text: &str, format: Format, is_repeat: bool) {
    match format {
        Format::Powershell => Reader::new(context, Dialect::PowerShell, text, is_repeat)
            .read(PowerShellLexer::new(text)),
        Format::Javascript => Reader::new(context, Dialect::JavaScript, text, is_repeat)
            .read(JavaScriptLexer::new(text)),
        Format::Vbscript => {
            Reader::new(context, Dialect::VbScript, text, is_repeat).read(VbScriptLexer::new(text))
        }
        Format::Batch => batch::read(context, text, is_repeat),
        _ => {}
    }
}
