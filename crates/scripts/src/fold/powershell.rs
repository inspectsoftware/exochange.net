use super::strings::{
    characters, format, into_pieces, join_pieces, replace_pattern, split_pattern,
};
use super::{Folder, calls, hidden_letters, is_spelled_out, numbers};
use crate::memory::{Memory, Technique};
use crate::token::{Kind, PIECE_SEPARATOR, Token, count_letters};

const REGEX_COST: usize = 20_000;
const MAPPED_PIECE_COST: usize = 128;
pub(super) const LONGEST_MAPPING: usize = 40;

impl Folder<'_> {
    pub(super) fn cast(&mut self, memory: &mut Memory) {
        while let (Some(cast), Some(value)) = (self.back(2), self.back(1)) {
            if cast.kind != Kind::Word || !cast.text.starts_with('[') {
                return;
            }
            if self.back(3).is_some_and(|previous| previous.is_symbol("[")) {
                return;
            }
            let Some(converted) = convert(&cast.text, value, memory) else {
                return;
            };
            let start = self.tokens.len() - 2;
            self.replace_from(start, converted);
        }
    }

    pub(super) fn apply_operator(&mut self, memory: &mut Memory) {
        let (Some(operator), Some(right)) = (self.back(2), self.back(1)) else {
            return;
        };
        if operator.kind != Kind::Word || !operator.text.starts_with('-') {
            return;
        }
        if !memory.charge(right.text.len()) {
            return;
        }
        let operator_text = operator.text.to_ascii_lowercase();
        let left = self.back(3).filter(|left| left.is_literal());
        let (result, consumed) = match (operator_text.as_str(), left) {
            ("-join", Some(left)) => (join(left, &right.text, memory), 3),
            ("-join", None) if self.back(3).is_none_or(starts_operand) => {
                (join(right, "", memory), 2)
            }
            ("-f", Some(left)) => (format_text(left, right, memory), 3),
            ("-replace" | "-ireplace" | "-creplace", Some(left)) => {
                (replace_matches(left, right, memory), 3)
            }
            ("-split" | "-isplit" | "-csplit", Some(left)) => {
                (split_matches(left, right, memory), 3)
            }
            _ => return,
        };
        if let Some(result) = result {
            let start = self.tokens.len() - consumed;
            self.replace_from(start, result);
        }
    }
}

fn starts_operand(previous: &Token) -> bool {
    !previous.is_literal()
        && previous.kind != Kind::Variable
        && !matches!(previous.symbol(), Some(")" | "]"))
}

fn convert<'a>(cast: &str, value: &Token<'a>, memory: &mut Memory) -> Option<Token<'a>> {
    match cast {
        "[char]" if value.kind == Kind::Pieces => {
            let text = value.pieces().next()?;
            to_character(text).map(|text| rewrite(value, Kind::Text, text, 1))
        }
        "[char]" => to_character(&value.text).map(|text| rewrite(value, Kind::Text, text, 1)),
        "[char[]]" if value.kind == Kind::Text => {
            let text = characters(&value.text);
            Some(rewrite(value, Kind::Pieces, text, 0))
        }
        "[char[]]" => {
            let letters: Option<Vec<String>> = value.pieces().map(to_character).collect();
            let letters = letters?;
            memory.techniques.insert(Technique::CharacterCodes);
            let hidden = letters.len();
            Some(rewrite(
                value,
                Kind::Pieces,
                into_pieces(letters.into_iter()),
                hidden,
            ))
        }
        "[string]" if value.kind == Kind::Pieces => {
            let text = join_pieces(value.pieces(), " ");
            Some(rewrite(value, Kind::Text, text, 0))
        }
        "[string]" => Some(rewrite(value, Kind::Text, value.text.to_string(), 0)),
        "[int]" | "[int32]" | "[int64]" | "[uint32]" | "[convert]"
            if value.kind != Kind::Pieces =>
        {
            let number = numbers::parse(&value.text)?.to_string();
            Some(rewrite(value, Kind::Number, number, 0))
        }
        "[byte[]]" if value.kind == Kind::Pieces => Some(value.clone()),
        "[string[]]" => Some(rewrite(value, Kind::Pieces, value.text.to_string(), 0)),
        _ => None,
    }
}

fn to_character(text: &str) -> Option<String> {
    let mut letters = text.chars();
    if let (Some(only), None) = (letters.next(), letters.next())
        && !only.is_ascii_digit()
    {
        return Some(only.to_string());
    }
    numbers::character(numbers::parse(text)?).map(String::from)
}

fn rewrite<'a>(source: &Token, kind: Kind, text: String, hidden: usize) -> Token<'a> {
    Token::new(kind, text, source.at, source.spaced).hiding(source.hidden_letters + hidden)
}

fn join<'a>(pieces: &Token, separator: &str, memory: &mut Memory) -> Option<Token<'a>> {
    if !memory.charge(pieces.text.len()) {
        return None;
    }
    let text = join_pieces(pieces.pieces(), separator);
    let mut hidden = hidden_letters(&text, std::iter::once(pieces));
    if is_spelled_out(pieces) {
        hidden = hidden.max(count_letters(&text));
    }
    if hidden > pieces.hidden_letters {
        memory.techniques.insert(Technique::SplitWords);
    }
    Some(Token::new(Kind::Text, text, pieces.at, pieces.spaced).hiding(hidden))
}

fn format_text<'a>(template: &Token, values: &Token, memory: &mut Memory) -> Option<Token<'a>> {
    let pieces: Vec<&str> = values.pieces().collect();
    let text = format(&template.text, &pieces)?;
    if !memory.charge(text.len()) {
        return None;
    }
    let parts: Vec<Token> = pieces
        .iter()
        .map(|piece| Token::new(Kind::Text, *piece, values.at, false))
        .chain([template.clone()])
        .collect();
    let hidden = hidden_letters(&text, parts.iter());
    if hidden > 0 {
        memory.techniques.insert(Technique::ReorderedText);
    }
    Some(
        Token::new(Kind::Text, text, template.at, template.spaced)
            .hiding(hidden + values.hidden_letters),
    )
}

fn replace_matches<'a>(text: &Token, change: &Token, memory: &mut Memory) -> Option<Token<'a>> {
    if !memory.charge(text.text.len() + REGEX_COST) {
        return None;
    }
    let mut pieces = change.pieces();
    let pattern = pieces.next()?;
    let replacement = pieces.next().unwrap_or("");
    let result = replace_pattern(&text.text, pattern, replacement)?;
    Some(replaced(text, result, memory))
}

fn split_matches<'a>(text: &Token, change: &Token, memory: &mut Memory) -> Option<Token<'a>> {
    let mut settings = change.pieces();
    let pattern = settings.next()?;
    let most = settings
        .next()
        .and_then(numbers::parse)
        .and_then(|most| usize::try_from(most).ok())
        .filter(|&most| most > 0)
        .unwrap_or(usize::MAX);
    let is_plain = settings.any(|options| options.to_ascii_lowercase().contains("simplematch"));
    if !memory.charge(text.text.len() + REGEX_COST) {
        return None;
    }
    let pieces = split_pattern(&text.text, pattern, is_plain, most, memory)?;
    Some(rewrite(text, Kind::Pieces, pieces, 0))
}

pub(super) fn replaced<'a>(source: &Token, result: String, memory: &mut Memory) -> Token<'a> {
    let hidden = hidden_letters(&result, std::iter::once(source));
    if hidden > source.hidden_letters {
        memory.techniques.insert(Technique::ReplacedText);
    }
    Token::new(source.kind, result, source.at, source.spaced).hiding(hidden)
}

pub(super) fn map_characters<'a>(tokens: &[Token<'a>], memory: &Memory) -> Option<Token<'a>> {
    let (list, pipe, block) = match tokens {
        [list, pipe, block @ ..] => (list, pipe, block),
        _ => return None,
    };
    if !list.is_literal() || !pipe.is_symbol("|") || block.len() > LONGEST_MAPPING {
        return None;
    }
    let casts = block
        .iter()
        .any(|token| matches!(token.text.as_ref(), "[char]" | "[char[]]"));
    if !casts && !only_masks(block) {
        return None;
    }
    if !memory.charge(list.pieces().count() * MAPPED_PIECE_COST) {
        return None;
    }
    let radix = block
        .windows(2)
        .filter(|pair| pair.iter().any(|token| token.is_symbol(",")))
        .find_map(|pair| pair.iter().find(|token| token.kind == Kind::Number))
        .and_then(|radix| numbers::parse(&radix.text))
        .and_then(|radix| u32::try_from(radix).ok())
        .filter(|radix| matches!(radix, 2 | 8 | 10 | 16))
        .unwrap_or(10);
    let mask = mask(block).unwrap_or(0);
    let codes: Option<Vec<i64>> = list
        .pieces()
        .map(str::trim)
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            i64::from_str_radix(piece.trim_start_matches("0x"), radix)
                .ok()
                .or_else(|| numbers::parse(piece))
                .map(|code| code ^ mask)
        })
        .collect();
    let codes = codes?;
    if !casts {
        let codes = into_pieces(codes.iter().map(i64::to_string));
        return Some(rewrite(list, Kind::Pieces, codes, 0));
    }
    let letters: Option<Vec<String>> = codes
        .into_iter()
        .map(|code| numbers::character(code).map(String::from))
        .collect();
    let letters = letters?;
    let hidden = letters.len();
    let kind = if hidden == 1 {
        Kind::Text
    } else {
        Kind::Pieces
    };
    Some(Token::new(kind, into_pieces(letters.into_iter()), list.at, list.spaced).hiding(hidden))
}

pub(super) fn maps_each(command: &Token) -> bool {
    command.is_symbol("%") || command.is_one_of(&["%", "foreach", "foreach-object"])
}

fn mask(block: &[Token]) -> Option<i64> {
    let at = block.iter().position(|token| token.is_word("-bxor"))?;
    let beside = [at + 1, at.checked_sub(1)?];
    beside
        .into_iter()
        .filter_map(|index| block.get(index))
        .find_map(|operand| numbers::parse(&operand.text))
}

fn only_masks(block: &[Token]) -> bool {
    let [command, open, body @ .., close] = block else {
        return false;
    };
    let body = match body {
        [first, inner @ .., last] if first.is_symbol("(") && last.is_symbol(")") => inner,
        body => body,
    };
    let [left, operator, right] = body else {
        return false;
    };
    let is_input = |token: &Token| token.kind == Kind::Variable && token.text == "_";
    maps_each(command)
        && open.is_symbol("{")
        && close.is_symbol("}")
        && operator.is_word("-bxor")
        && (is_input(left) && right.kind == Kind::Number
            || left.kind == Kind::Number && is_input(right))
}

fn text_of_bytes<'a>(bytes: &Token<'a>, memory: &mut Memory) -> Token<'a> {
    let numbers: Option<Vec<u8>> = bytes
        .pieces()
        .map(|piece| u8::try_from(numbers::parse(piece)?).ok())
        .collect();
    let text = numbers
        .filter(|_| bytes.kind == Kind::Pieces)
        .and_then(|numbers| String::from_utf8(numbers).ok());
    let Some(text) = text else {
        return bytes.clone();
    };
    memory.techniques.insert(Technique::CharacterCodes);
    let hidden = count_letters(&text);
    rewrite(bytes, Kind::Text, text, hidden)
}

pub(super) fn evaluate_call<'a>(
    tokens: &[Token<'a>],
    open: usize,
    memory: &mut Memory,
) -> Option<(usize, Token<'a>)> {
    let method_at = open.checked_sub(1)?;
    let receiver_at = open.checked_sub(3)?;
    let method = tokens.get(method_at)?.text.to_ascii_lowercase();
    let receiver = tokens.get(receiver_at)?;
    if receiver.is_word("[array]") && method == "reverse" {
        let variable = tokens.get(open + 1)?;
        memory.reverse(&variable.text);
        return None;
    }
    let arguments = calls::arguments(tokens, open)?;
    let first = arguments.first().copied();
    if !memory.charge(receiver.text.len() + first.map_or(0, |first| first.text.len())) {
        return None;
    }
    let owner = receiver.text.to_ascii_lowercase();
    let is_encoding = receiver_at
        .checked_sub(2)
        .and_then(|index| tokens.get(index))
        .is_some_and(|owner| owner.text.ends_with("encoding]"));
    let result = match (owner.as_str(), method.as_str()) {
        ("[string]", "join") => {
            let separator = first?.text.clone();
            let pieces = arguments.get(1)?;
            join(pieces, &separator, memory)?
        }
        ("[string]", "concat") => {
            let text = join_pieces(arguments.iter().flat_map(|piece| piece.pieces()), "");
            let hidden = hidden_letters(&text, arguments.iter().copied());
            Token::new(Kind::Text, text, receiver.at, receiver.spaced).hiding(hidden)
        }
        ("[string]", "format") => {
            let values = arguments
                .get(1..)?
                .iter()
                .map(|value| value.text.as_ref())
                .collect::<Vec<_>>()
                .join(&PIECE_SEPARATOR.to_string());
            let values = Token::new(Kind::Pieces, values, receiver.at, false);
            format_text(first?, &values, memory)?
        }
        ("[regex]", "unescape") => calls::unescape_backslashes(first?, memory),
        ("[uri]", "unescapedatastring") => calls::unescape(first?, memory),
        ("[regex]", "replace") => {
            let (pattern, replacement) = (arguments.get(1)?, arguments.get(2)?);
            memory.charge(REGEX_COST).then_some(())?;
            let result = replace_pattern(&first?.text, &pattern.text, &replacement.text)?;
            replaced(first?, result, memory)
        }
        ("[convert]", "toint32" | "toint16" | "tobyte" | "toint64") => {
            let radix = arguments
                .get(1)
                .and_then(|radix| numbers::parse(&radix.text));
            let radix = u32::try_from(radix.unwrap_or(10)).ok()?;
            let digits = first?.text.trim_start_matches("0x").to_owned();
            let number = matches!(radix, 2 | 8 | 10 | 16)
                .then(|| i64::from_str_radix(&digits, radix).ok())
                .flatten()?;
            rewrite(first?, Kind::Number, number.to_string(), 0)
        }
        ("[convert]", "tochar") => {
            to_character(&first?.text).map(|text| rewrite(receiver, Kind::Text, text, 1))?
        }
        ("[convert]", "frombase64string" | "frombase64chararray") => {
            calls::decode_base64(first?, memory)?
        }
        (_, "getstring") if is_encoding => {
            let start = receiver_at.checked_sub(2)?;
            return Some((start, text_of_bytes(first?, memory)));
        }
        (_, "getstring") if owner.starts_with('[') => text_of_bytes(first?, memory),
        _ if receiver.is_literal() => calls::text_method(receiver, &method, &arguments, memory)?,
        _ => return None,
    };
    Some((receiver_at, result))
}
