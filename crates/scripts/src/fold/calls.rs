use super::powershell::replaced;
use super::strings::{
    characters, into_pieces, join_pieces, replace, replace_pattern, substring, unescape_percent,
};
use super::{hidden_letters, is_spelled_out, numbers};
use crate::lexers::JavaScriptLexer;
use crate::memory::{Decoded, Memory, Technique};
use crate::payload;
use crate::token::{Dialect, Kind, Token, count_letters};

const MAX_ARGUMENTS: usize = 64;
const REGEX_COST: usize = 20_000;

pub fn arguments<'t, 'a>(tokens: &'t [Token<'a>], open: usize) -> Option<Vec<&'t Token<'a>>> {
    let inside = tokens.get(open + 1..tokens.len().checked_sub(1)?)?;
    if inside.len() > MAX_ARGUMENTS * 2 {
        return None;
    }
    let is_argument =
        |token: &Token| token.is_literal() || (token.kind == Kind::Word && is_regex(&token.text));
    let mut arguments = Vec::new();
    for (index, token) in inside.iter().enumerate() {
        let expects_comma = index % 2 == 1;
        if expects_comma && token.is_symbol(",") {
            continue;
        }
        if expects_comma || !is_argument(token) {
            return None;
        }
        arguments.push(token);
    }
    Some(arguments)
}

fn is_regex(word: &str) -> bool {
    word.len() > 2 && word.starts_with('/')
}

fn text_token<'a>(source: &Token, text: String, hidden: usize) -> Token<'a> {
    Token::new(Kind::Text, text, source.at, source.spaced).hiding(hidden)
}

pub fn evaluate<'a>(
    dialect: Dialect,
    tokens: &[Token<'a>],
    open: usize,
    memory: &mut Memory,
) -> Option<(usize, Token<'a>)> {
    let function_at = open.checked_sub(1)?;
    let function = tokens.get(function_at)?;
    let receiver_at = open
        .checked_sub(3)
        .filter(|_| tokens.get(open - 2).is_some_and(Token::is_member_access));
    let receiver = receiver_at.and_then(|index| tokens.get(index));
    let name = function.text.to_ascii_lowercase();
    if let Some(receiver) = receiver
        && receiver.is_literal()
    {
        let arguments = arguments(tokens, open)?;
        let result = text_method(receiver, &name, &arguments, memory)?;
        return Some((receiver_at?, result));
    }
    let start = receiver_at
        .filter(|_| {
            receiver.is_some_and(|receiver| {
                receiver.is_one_of(&["string", "window", "globalthis", "self", "buffer", "global"])
            })
        })
        .or_else(|| receiver.is_none().then_some(function_at))?;
    let result = if matches!(
        name.as_str(),
        "chr" | "chrw" | "chrb" | "fromcharcode" | "fromcodepoint"
    ) {
        spell_characters(tokens, open, memory)
    } else {
        let arguments = arguments(tokens, open)?;
        let size: usize = arguments.iter().map(|argument| argument.text.len()).sum();
        if !memory.charge(size) {
            return None;
        }
        match dialect {
            Dialect::VbScript => call_vbscript(&name, &arguments, memory),
            _ => call_javascript(&name, receiver, &arguments, memory),
        }
    }?;
    Some((start, result))
}

fn spell_characters<'a>(
    tokens: &[Token<'a>],
    open: usize,
    memory: &mut Memory,
) -> Option<Token<'a>> {
    let inside = tokens.get(open + 1..tokens.len().checked_sub(1)?)?;
    let codes: Option<Vec<i64>> = match inside {
        [list] if list.is_literal() => list.pieces().map(numbers::parse).collect(),
        _ => inside
            .split(|token| token.is_symbol(","))
            .map(numbers::evaluate)
            .collect(),
    };
    let text: Option<String> = codes?.into_iter().map(numbers::character).collect();
    let text = text?;
    let letters = count_letters(&text);
    if letters >= 2 {
        memory.techniques.insert(Technique::CharacterCodes);
    }
    Some(text_token(tokens.get(open)?, text, letters))
}

fn call_javascript<'a>(
    name: &str,
    receiver: Option<&Token>,
    arguments: &[&Token<'a>],
    memory: &mut Memory,
) -> Option<Token<'a>> {
    let first = arguments.first().copied()?;
    match name {
        "unescape" | "decodeuricomponent" | "decodeuri" => Some(unescape(first, memory)),
        "atob" => decode_base64(first, memory),
        "from" | "buffer" if receiver.is_none_or(|receiver| receiver.is_word("buffer")) => {
            match arguments.get(1)?.text.as_ref() {
                "base64" | "base64url" => decode_base64(first, memory),
                "hex" => decode_hexadecimal(first, memory),
                _ => None,
            }
        }
        "parseint" => {
            let radix = arguments
                .get(1)
                .and_then(|radix| numbers::parse(&radix.text));
            let radix = u32::try_from(radix.unwrap_or(10)).ok()?;
            let value = (2..=36)
                .contains(&radix)
                .then(|| i64::from_str_radix(first.text.trim_start_matches("0x"), radix).ok())
                .flatten()?;
            Some(Token::new(
                Kind::Number,
                value.to_string(),
                first.at,
                first.spaced,
            ))
        }
        "string" => Some(text_token(
            first,
            first.text.to_string(),
            first.hidden_letters,
        )),
        _ => None,
    }
}

fn call_vbscript<'a>(
    name: &str,
    arguments: &[&Token<'a>],
    memory: &mut Memory,
) -> Option<Token<'a>> {
    let first = arguments.first().copied()?;
    let number = |index: usize| {
        arguments
            .get(index)
            .and_then(|argument| numbers::parse(&argument.text))
            .and_then(|value| usize::try_from(value).ok())
    };
    let text = |text: String| Some(text_token(first, text, first.hidden_letters));
    match name {
        "strreverse" => Some(reverse_text(first, memory)),
        "replace" => {
            let result = replace(
                &first.text,
                &arguments.get(1)?.text,
                &arguments.get(2)?.text,
                false,
            )?;
            Some(replaced(first, result, memory))
        }
        "mid" => text(substring(
            &first.text,
            number(1)?.saturating_sub(1),
            number(2),
        )),
        "left" => text(substring(&first.text, 0, number(1))),
        "right" => {
            let length = first.text.chars().count();
            text(substring(
                &first.text,
                length.saturating_sub(number(1)?),
                None,
            ))
        }
        "lcase" => text(first.text.to_ascii_lowercase()),
        "ucase" => text(first.text.to_ascii_uppercase()),
        "trim" | "ltrim" | "rtrim" => text(first.text.trim().to_owned()),
        "cstr" => text(first.text.to_string()),
        "unescape" => Some(unescape(first, memory)),
        "clng" | "cint" | "cbyte" | "int" | "cdbl" => {
            let value = numbers::parse(&first.text)?.to_string();
            Some(Token::new(Kind::Number, value, first.at, first.spaced))
        }
        "asc" | "ascw" => {
            let code = u32::from(first.text.chars().next()?).to_string();
            Some(Token::new(Kind::Number, code, first.at, first.spaced))
        }
        "join" => {
            let separator = arguments.get(1).map_or(" ", |separator| &separator.text);
            Some(join(first, separator, memory))
        }
        "split" => Some(split(first, &arguments.get(1)?.text)),
        "array" => {
            let mut list = first.clone();
            list.kind = Kind::Pieces;
            Some(list)
        }
        _ => None,
    }
}

pub fn text_method<'a>(
    receiver: &Token<'a>,
    method: &str,
    arguments: &[&Token<'a>],
    memory: &mut Memory,
) -> Option<Token<'a>> {
    if !memory.charge(receiver.text.len()) {
        return None;
    }
    let first = arguments.first().copied();
    let number = |index: usize| {
        arguments
            .get(index)
            .and_then(|argument| numbers::parse(&argument.text))
            .and_then(|value| usize::try_from(value).ok())
    };
    let text = |text: String| Some(text_token(receiver, text, receiver.hidden_letters));
    if receiver.kind == Kind::Pieces {
        return match method {
            "reverse" if arguments.is_empty() => Some(reverse_pieces(receiver, memory)),
            "join" => Some(join(
                receiver,
                first.map_or(",", |first| &first.text),
                memory,
            )),
            _ => None,
        };
    }
    match method {
        "replace" | "replaceall" => {
            let (from, to) = (first?, arguments.get(1)?);
            let result = if from.kind == Kind::Word {
                memory.charge(REGEX_COST).then_some(())?;
                let pattern = from.text.strip_prefix('/')?.rsplit_once('/')?.0;
                replace_pattern(&receiver.text, pattern, &to.text)?
            } else {
                replace(&receiver.text, &from.text, &to.text, false)?
            };
            Some(replaced(receiver, result, memory))
        }
        "split" => {
            let separator = first?;
            if memory.dialect == Dialect::PowerShell {
                Some(split_on_any(receiver, &separator.text))
            } else {
                Some(split(receiver, &separator.text))
            }
        }
        "tochararray" => Some(split(receiver, "")),
        "concat" => {
            let pieces = std::iter::once(receiver).chain(arguments.iter().copied());
            let joined = join_pieces(pieces.clone().map(|piece| piece.text.as_ref()), "");
            let hidden = hidden_letters(&joined, pieces);
            Some(text_token(receiver, joined, hidden))
        }
        "substring" if memory.dialect == Dialect::PowerShell => {
            text(substring(&receiver.text, number(0)?, number(1)))
        }
        "substr" => text(substring(&receiver.text, number(0)?, number(1))),
        "substring" | "slice" => {
            let start = number(0)?;
            let length = number(1).map(|end| end.saturating_sub(start));
            text(substring(&receiver.text, start, length))
        }
        "charat" => text(substring(&receiver.text, number(0)?, Some(1))),
        "charcodeat" => {
            let code = receiver.text.chars().nth(number(0).unwrap_or(0))?;
            let code = u32::from(code).to_string();
            Some(Token::new(Kind::Number, code, receiver.at, receiver.spaced))
        }
        "tostring" | "valueof" => text(receiver.text.to_string()),
        "tolower" | "tolowercase" | "tolowerinvariant" => text(receiver.text.to_ascii_lowercase()),
        "toupper" | "touppercase" | "toupperinvariant" => text(receiver.text.to_ascii_uppercase()),
        "trim" => text(receiver.text.trim().to_owned()),
        "remove" => {
            let start = number(0)?;
            let length = number(1).unwrap_or(usize::MAX);
            let kept = receiver
                .text
                .chars()
                .enumerate()
                .filter(|(index, _)| *index < start || *index - start >= length)
                .map(|(_, letter)| letter)
                .collect();
            Some(replaced(receiver, kept, memory))
        }
        "insert" => {
            let mut inserted = substring(&receiver.text, 0, Some(number(0)?));
            inserted.push_str(&arguments.get(1)?.text);
            inserted.push_str(&substring(&receiver.text, number(0)?, None));
            let hidden = hidden_letters(&inserted, [receiver, *arguments.get(1)?].into_iter());
            Some(text_token(receiver, inserted, hidden))
        }
        _ => None,
    }
}

fn reverse_text<'a>(source: &Token, memory: &mut Memory) -> Token<'a> {
    let reversed: String = source.text.chars().rev().collect();
    note_reversal(&reversed, memory, source.at);
    let letters = count_letters(&reversed);
    text_token(source, reversed, letters.max(source.hidden_letters))
}

fn reverse_pieces<'a>(source: &Token, memory: &mut Memory) -> Token<'a> {
    let reversed = into_pieces(source.pieces().rev().map(str::to_owned));
    let mut hidden = source.hidden_letters;
    if is_spelled_out(source) {
        let text: String = source.pieces().rev().collect();
        note_reversal(&text, memory, source.at);
        hidden = hidden.max(count_letters(&text));
    }
    Token::new(Kind::Pieces, reversed, source.at, source.spaced).hiding(hidden)
}

fn note_reversal(text: &str, memory: &mut Memory, at: usize) {
    if count_letters(text) < 4 {
        return;
    }
    memory.techniques.insert(Technique::ReversedText);
    memory.decoded.push(Decoded {
        technique: Technique::ReversedText,
        bytes: text.as_bytes().to_vec(),
        at,
    });
}

fn join<'a>(pieces: &Token, separator: &str, memory: &mut Memory) -> Token<'a> {
    let text = join_pieces(pieces.pieces(), separator);
    let mut hidden = hidden_letters(&text, std::iter::once(pieces));
    if separator.is_empty() && is_spelled_out(pieces) {
        hidden = hidden.max(count_letters(&text));
    }
    if hidden > pieces.hidden_letters && hidden >= 4 {
        memory.techniques.insert(Technique::SplitWords);
    }
    text_token(pieces, text, hidden)
}

pub fn split<'a>(source: &Token, separator: &str) -> Token<'a> {
    let pieces = if separator.is_empty() {
        characters(&source.text)
    } else {
        into_pieces(source.text.split(separator).map(str::to_owned))
    };
    Token::new(Kind::Pieces, pieces, source.at, source.spaced).hiding(source.hidden_letters)
}

fn split_on_any<'a>(source: &Token, separators: &str) -> Token<'a> {
    let pieces = into_pieces(
        source
            .text
            .split(|letter| separators.contains(letter))
            .map(str::to_owned),
    );
    Token::new(Kind::Pieces, pieces, source.at, source.spaced).hiding(source.hidden_letters)
}

pub fn unescape<'a>(source: &Token, memory: &mut Memory) -> Token<'a> {
    let (text, hidden) = unescape_percent(&source.text);
    note_escapes(source, text, hidden, memory)
}

pub fn unescape_backslashes<'a>(source: &Token, memory: &mut Memory) -> Token<'a> {
    let quoted = format!("\"{}\"", source.text.replace('"', "\\\""));
    let (text, hidden) = JavaScriptLexer::new(&quoted)
        .next()
        .map_or((String::new(), 0), |token| {
            (token.text.to_string(), token.hidden_letters)
        });
    note_escapes(source, text, hidden, memory)
}

fn note_escapes<'a>(source: &Token, text: String, hidden: usize, memory: &mut Memory) -> Token<'a> {
    if hidden >= 4 {
        memory.techniques.insert(Technique::EscapedCharacters);
        memory.decoded.push(Decoded {
            technique: Technique::EscapedCharacters,
            bytes: text.as_bytes().to_vec(),
            at: source.at,
        });
    }
    text_token(source, text, source.hidden_letters + hidden)
}

pub fn decode_base64<'a>(source: &Token, memory: &mut Memory) -> Option<Token<'a>> {
    let bytes = payload::base64(&source.text)?;
    decode(source, bytes, Technique::Base64, memory)
}

fn decode_hexadecimal<'a>(source: &Token, memory: &mut Memory) -> Option<Token<'a>> {
    let bytes = payload::hexadecimal(&source.text)?;
    decode(source, bytes, Technique::Hexadecimal, memory)
}

fn decode<'a>(
    source: &Token,
    bytes: Vec<u8>,
    technique: Technique,
    memory: &mut Memory,
) -> Option<Token<'a>> {
    let text = payload::readable_text(&bytes);
    memory.techniques.insert(technique);
    memory.decoded.push(Decoded {
        technique,
        bytes,
        at: source.at,
    });
    let text = text?;
    let letters = count_letters(&text);
    Some(text_token(source, text, letters.max(source.hidden_letters)))
}

pub fn pick<'a>(dialect: Dialect, target: &Token<'a>, index: &[Token]) -> Option<Token<'a>> {
    if !matches!(target.kind, Kind::Text | Kind::Pieces) {
        return None;
    }
    let at = |position: usize| -> Option<String> {
        if target.kind == Kind::Text {
            target.text.chars().nth(position).map(String::from)
        } else {
            target.pieces().nth(position).map(str::to_owned)
        }
    };
    if let [only] = index
        && only.kind == Kind::Number
    {
        let position = usize::try_from(numbers::parse(&only.text)?).ok()?;
        return Some(text_token(target, at(position)?, target.hidden_letters));
    }
    if dialect != Dialect::PowerShell {
        return None;
    }
    let units: Vec<String> = if target.kind == Kind::Text {
        target.text.chars().map(String::from).collect()
    } else {
        target.pieces().map(str::to_owned).collect()
    };
    let picked: Vec<String> = match index {
        [list] if list.kind == Kind::Pieces => list
            .pieces()
            .take(1_000)
            .map(|position| {
                let position = usize::try_from(numbers::parse(position)?).ok()?;
                units.get(position).cloned()
            })
            .collect::<Option<_>>()?,
        [minus, first, range, ..]
            if minus.is_symbol("-") && first.text == "1" && range.is_symbol("..") =>
        {
            units.into_iter().rev().collect()
        }
        [first, range, last] if range.is_symbol("..") => {
            let first = usize::try_from(numbers::parse(&first.text)?).ok()?;
            let last = usize::try_from(numbers::parse(&last.text)?).ok()?;
            if first <= last {
                units
                    .into_iter()
                    .skip(first)
                    .take(last - first + 1)
                    .collect()
            } else {
                let mut backwards: Vec<String> = units
                    .into_iter()
                    .skip(last)
                    .take(first - last + 1)
                    .collect();
                backwards.reverse();
                backwards
            }
        }
        _ => return None,
    };
    let joined: String = picked.concat();
    let hidden = hidden_letters(&joined, std::iter::once(target));
    Some(
        Token::new(
            Kind::Pieces,
            into_pieces(picked.into_iter()),
            target.at,
            target.spaced,
        )
        .hiding(hidden),
    )
}
