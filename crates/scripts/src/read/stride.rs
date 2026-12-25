use super::expression::Reader;
use super::span::Span;
use crate::flow::{Operand, Origin};
use crate::lexers::PowerShellLexer;
use crate::token::{Kind, Token};
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

const MAX_COUNTERS: usize = 10_000;

static STEP: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\$(\w{1,64})[ \t]*(?:\+=[ \t]*|=[ \t]*\$(\w{1,64})[ \t]*\+[ \t]*)(?:[2-9]|[1-9][0-9])\b",
    )
    .ok()
});

static LISTS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\[string\[\]\][ \t]*\$(\w{1,64})").ok());

static CHANGED_ARGUMENTS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\$(?:\w+:)?args[ \t]*[+]?=").ok());

pub fn counters(source: &str) -> HashSet<String> {
    let may_count = STEP.as_ref().is_some_and(|step| step.is_match(source));
    if !may_count {
        return HashSet::new();
    }
    let mut counters = HashSet::new();
    let mut recent: [Option<Token>; 5] = Default::default();
    for token in PowerShellLexer::new(source) {
        recent.rotate_left(1);
        if let Some(last) = recent.last_mut() {
            *last = Some(token);
        }
        if let Some(counter) = stepped(&recent)
            && counters.len() < MAX_COUNTERS
        {
            counters.insert(counter.text.to_ascii_lowercase());
        }
    }
    counters
}

fn stepped<'t, 'a>(recent: &'t [Option<Token<'a>>; 5]) -> Option<&'t Token<'a>> {
    let [target, assign, counter, operator, step] = recent.each_ref().map(Option::as_ref);
    let step = step.filter(|step| step.kind == Kind::Number)?;
    if !(2..100).contains(&step.text.parse::<u32>().ok()?) {
        return None;
    }
    let is_variable = |token: &&Token| token.kind == Kind::Variable;
    let counter = counter.filter(is_variable)?;
    if operator?.is_symbol("+=") {
        return Some(counter);
    }
    let target = target.filter(is_variable)?;
    let adds_to_itself = operator?.is_symbol("+")
        && assign?.is_symbol("=")
        && target.text.eq_ignore_ascii_case(&counter.text);
    adds_to_itself.then_some(counter)
}

pub fn lists(source: &str) -> HashSet<String> {
    let changes_arguments = CHANGED_ARGUMENTS
        .as_ref()
        .is_none_or(|change| change.is_match(source));
    LISTS
        .iter()
        .flat_map(|lists| lists.captures_iter(source))
        .filter_map(|list| Some(list.get(1)?.as_str().to_ascii_lowercase()))
        .take(MAX_COUNTERS)
        .chain((!changes_arguments).then(|| "args".to_owned()))
        .collect()
}

impl Reader<'_, '_> {
    pub(super) fn collects_scattered_letters(&self, value: Span) -> bool {
        (value.start..value.end).any(|index| {
            let is_counter = value.token(index).is_some_and(|token| {
                token.kind == Kind::Variable && self.memory.is_counter(&token.text)
            });
            is_counter && picks_one_letter(value, index) && !self.picks_from_a_list(value, index)
        })
    }

    fn picks_from_a_list(&self, value: Span, counter: usize) -> bool {
        counter
            .checked_sub(2)
            .and_then(|list| value.token(list))
            .is_some_and(|list| {
                list.kind == Kind::Variable && self.lists.contains(&list.text.to_ascii_lowercase())
            })
    }

    pub(super) fn scattered_letters(&mut self, at: usize) -> Operand {
        Operand::entering(self.enter(Origin::Decoded, at))
    }
}

fn picks_one_letter(value: Span, counter: usize) -> bool {
    let symbol_at = |index: Option<usize>| value.token(index?)?.symbol();
    let before = symbol_at(counter.checked_sub(1));
    let after = symbol_at(Some(counter + 1));
    let takes_one = || {
        value
            .token(counter + 2)
            .is_some_and(|length| length.kind == Kind::Number && length.text == "1")
    };
    let is_substring = || {
        counter
            .checked_sub(2)
            .and_then(|method| value.token(method))
            .is_some_and(|method| method.text.eq_ignore_ascii_case("substring"))
    };
    match (before, after) {
        (Some("["), Some("]")) => true,
        (Some("("), Some(",")) => takes_one() && is_substring(),
        _ => false,
    }
}
