use super::expression::Reader;
use super::span::Span;
use crate::fold::parse_number;
use crate::memory::{Decoded, MAX_TEXT, Technique};
use crate::token::Kind;
use report::Format;

const DIGITS_IN_LOWER_CASE: u32 = 36;
const LARGEST_BASE: u32 = 62;

fn index_of(word: &str, base: u32) -> Option<usize> {
    word.chars()
        .try_fold(0_u32, |index, letter| {
            let digit = match letter {
                '0'..='9' | 'a'..='z' => letter.to_digit(DIGITS_IN_LOWER_CASE)?,
                'A'..='Z' => u32::from(letter) - u32::from('A') + DIGITS_IN_LOWER_CASE,
                _ => return None,
            };
            (digit < base)
                .then(|| index.checked_mul(base)?.checked_add(digit))
                .flatten()
        })
        .and_then(|index| usize::try_from(index).ok())
}

fn unpack(packed: &str, base: u32, words: &[&str]) -> String {
    let is_letter = |letter: char| letter.is_ascii_alphanumeric() || letter == '_';
    let mut code = String::new();
    let mut rest = packed;
    while !rest.is_empty() && code.len() < MAX_TEXT {
        let word_end = rest.find(|letter| !is_letter(letter)).unwrap_or(rest.len());
        let (word, after) = rest.split_at_checked(word_end).unwrap_or((rest, ""));
        let original = index_of(word, base)
            .and_then(|index| words.get(index))
            .filter(|original| !word.is_empty() && !original.is_empty());
        code.push_str(original.unwrap_or(&word));
        let gap_end = after.find(is_letter).unwrap_or(after.len());
        let (gap, next) = after.split_at_checked(gap_end).unwrap_or((after, ""));
        code.push_str(gap);
        rest = next;
    }
    code
}

impl Reader<'_, '_> {
    pub(super) fn unpack(&mut self, span: Span) {
        let number_at = |index: usize| {
            span.token(index)
                .filter(|token| token.kind == Kind::Number)
                .and_then(|token| parse_number(&token.text))
                .and_then(|number| u32::try_from(number).ok())
        };
        let start = span.start;
        let starts_arguments = span.first().is_some_and(|first| first.is_symbol("("));
        let (Some(packed), Some(base), Some(count), Some(words)) = (
            span.token(start + 1)
                .filter(|token| token.kind == Kind::Text && starts_arguments),
            number_at(start + 3),
            number_at(start + 5),
            span.token(start + 7)
                .filter(|token| matches!(token.kind, Kind::Pieces | Kind::Text)),
        ) else {
            return;
        };
        let originals: Vec<&str> = words.pieces().collect();
        let is_complete = usize::try_from(count).is_ok_and(|count| count == originals.len());
        if !is_complete || !(2..=LARGEST_BASE).contains(&base) {
            return;
        }
        let code = unpack(&packed.text, base, &originals);
        let decoded = Decoded {
            technique: Technique::PackedJavaScript,
            bytes: code.into_bytes(),
            at: packed.at,
        };
        self.context.open_decoded(decoded, Some(Format::Javascript));
    }
}
