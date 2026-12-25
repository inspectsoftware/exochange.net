use crate::memory::{MAX_TEXT, Memory};
use crate::token::PIECE_SEPARATOR;
use regex::{Regex, RegexBuilder};

const MAX_PATTERN: usize = 256;
const MAX_REGEX_SIZE: usize = 100_000;
const PLAIN_PIECE_COST: usize = 32;
const MATCHED_PIECE_COST: usize = 256;

pub fn join_pieces<'t>(pieces: impl Iterator<Item = &'t str>, separator: &str) -> String {
    let mut joined = String::new();
    for (index, piece) in pieces.enumerate() {
        if joined.len() + piece.len() + separator.len() > MAX_TEXT {
            break;
        }
        if index > 0 {
            joined.push_str(separator);
        }
        joined.push_str(piece);
    }
    joined
}

pub fn into_pieces(pieces: impl Iterator<Item = String>) -> String {
    let mut joined = String::new();
    for (index, piece) in pieces.enumerate() {
        if joined.len() + piece.len() > MAX_TEXT {
            break;
        }
        if index > 0 {
            joined.push(PIECE_SEPARATOR);
        }
        joined.push_str(&piece);
    }
    joined
}

pub fn characters(text: &str) -> String {
    into_pieces(text.chars().map(String::from))
}

pub fn replace(text: &str, from: &str, to: &str, ignore_case: bool) -> Option<String> {
    if from.is_empty() || from.len() > MAX_PATTERN {
        return None;
    }
    let occurrences_fit = to.len() <= from.len()
        || text.len() / from.len() * (to.len() - from.len()) + text.len() <= MAX_TEXT;
    if !occurrences_fit {
        return None;
    }
    if !ignore_case {
        return Some(text.replace(from, to));
    }
    replace_pattern(text, &regex::escape(from), to)
}

pub fn replace_pattern(text: &str, pattern: &str, to: &str) -> Option<String> {
    let fits = to.len().saturating_mul(text.len()) <= MAX_TEXT || to.len() <= 1;
    if !fits {
        return None;
    }
    let pattern = compile(pattern)?;
    Some(pattern.replace_all(text, regex::NoExpand(to)).into_owned())
}

pub fn split_pattern(
    text: &str,
    pattern: &str,
    is_plain: bool,
    most: usize,
    memory: &Memory,
) -> Option<String> {
    if pattern.is_empty() {
        return Some(characters(text));
    }
    let escaped = regex::escape(pattern);
    let ignores_case = pattern.contains(char::is_alphabetic);
    if !ignores_case && (is_plain || escaped == pattern) {
        let pieces = text.splitn(most, pattern);
        let paid = pieces.take_while(|_| memory.charge(PLAIN_PIECE_COST));
        return Some(into_pieces(paid.map(str::to_owned)));
    }
    let pattern = compile(if is_plain { &escaped } else { pattern })?;
    if pattern.captures_len() == 1 {
        let pieces = pattern.splitn(text, most);
        let paid = pieces.take_while(|_| memory.charge(MATCHED_PIECE_COST));
        return Some(into_pieces(paid.map(str::to_owned)));
    }
    let mut pieces = String::new();
    let mut start = 0;
    for found in pattern.captures_iter(text).take(most - 1) {
        let mut groups = found.iter();
        let separator = groups.next()??;
        if !memory.charge(MATCHED_PIECE_COST) || !memory.fits(pieces.len()) {
            return None;
        }
        pieces.push_str(text.get(start..separator.start())?);
        for group in groups.flatten() {
            pieces.push(PIECE_SEPARATOR);
            pieces.push_str(group.as_str());
        }
        pieces.push(PIECE_SEPARATOR);
        start = separator.end();
    }
    pieces.push_str(text.get(start..)?);
    Some(pieces)
}

fn compile(pattern: &str) -> Option<Regex> {
    if pattern.len() > MAX_PATTERN {
        return None;
    }
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(MAX_REGEX_SIZE)
        .build()
        .ok()
}

pub fn substring(text: &str, start: usize, length: Option<usize>) -> String {
    let characters = text.chars().skip(start);
    match length {
        Some(length) => characters.take(length).collect(),
        None => characters.collect(),
    }
}

pub fn unescape_percent(text: &str) -> (String, usize) {
    let mut bytes = Vec::with_capacity(text.len());
    let mut hidden = 0;
    let mut rest = text;
    while let Some(position) = rest.find('%') {
        bytes.extend_from_slice(rest.get(..position).unwrap_or("").as_bytes());
        rest = rest.get(position..).unwrap_or("");
        let wide = rest
            .get(..2)
            .filter(|prefix| prefix.eq_ignore_ascii_case("%u"))
            .and_then(|_| hexadecimal(rest.get(2..6)?));
        let narrow = rest.get(1..3).and_then(hexadecimal);
        let (character, consumed) = match (wide, narrow) {
            (Some(code), _) => (char::from_u32(code), 6),
            (None, Some(code)) if code >= 0x80 => {
                bytes.push(u8::try_from(code).unwrap_or(b'?'));
                (None, 3)
            }
            (None, Some(code)) => (char::from_u32(code), 3),
            (None, None) => (Some('%'), 1),
        };
        if let Some(character) = character {
            hidden += usize::from(consumed > 1 && character.is_ascii_alphabetic());
            bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
        rest = rest.get(consumed..).unwrap_or("");
    }
    bytes.extend_from_slice(rest.as_bytes());
    (String::from_utf8_lossy(&bytes).into_owned(), hidden)
}

fn hexadecimal(digits: &str) -> Option<u32> {
    u32::from_str_radix(digits, 16).ok()
}

pub fn format(template: &str, values: &[&str]) -> Option<String> {
    let mut result = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find(['{', '}']) {
        result.push_str(rest.get(..open)?);
        rest = rest.get(open..)?;
        if rest.starts_with("{{") || rest.starts_with("}}") {
            result.push_str(rest.get(..1)?);
            rest = rest.get(2..)?;
            continue;
        }
        let close = rest.find('}')?;
        let index = rest.get(1..close)?.split([',', ':']).next()?;
        result.push_str(values.get(index.trim().parse::<usize>().ok()?)?);
        if result.len() > MAX_TEXT {
            return None;
        }
        rest = rest.get(close + 1..)?;
    }
    result.push_str(rest);
    Some(result)
}
