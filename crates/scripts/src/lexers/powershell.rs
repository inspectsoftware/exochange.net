use super::cursor::{Cursor, is_name_byte};
use crate::token::{Kind, Token};
use std::borrow::Cow;
use std::collections::VecDeque;

pub const TABLE_START: &str = "@{";
const MAX_NESTED_STRINGS: usize = 32;
const MIN_ENCODED_ARGUMENT: usize = 16;
const MAX_TYPE_NAME: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Code { open_parentheses: u32 },
    Quoted { here: bool, has_parts: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Previous {
    Nothing,
    Operand,
    TypeName,
    MemberAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentEnd {
    Closed,
    Interpolation,
}

pub struct PowerShellLexer<'a> {
    cursor: Cursor<'a>,
    modes: Vec<Mode>,
    ready: VecDeque<Token<'a>>,
    previous: Previous,
    spaced: bool,
}

impl<'a> PowerShellLexer<'a> {
    pub fn new(source: &'a str) -> Self {
        Self {
            cursor: Cursor::new(source),
            modes: Vec::new(),
            ready: VecDeque::new(),
            previous: Previous::Nothing,
            spaced: true,
        }
    }

    fn emit(&mut self, kind: Kind, text: impl Into<Cow<'a, str>>, at: usize) {
        self.emit_hiding(kind, text, at, 0);
    }

    fn emit_hiding(&mut self, kind: Kind, text: impl Into<Cow<'a, str>>, at: usize, hidden: usize) {
        let token = Token::new(kind, text, at, self.spaced).hiding(hidden);
        self.previous = match token.kind {
            Kind::Break => Previous::Nothing,
            Kind::Symbol => match token.text.as_ref() {
                "." | "::" => Previous::MemberAccess,
                ")" | "]" | "}" => Previous::Operand,
                _ => Previous::Nothing,
            },
            _ => Previous::Operand,
        };
        self.spaced = false;
        self.ready.push_back(token);
    }

    fn emit_symbol(&mut self, symbol: &'static str, length: usize) {
        let at = self.cursor.at;
        self.cursor.advance(length);
        self.emit(Kind::Symbol, symbol, at);
    }

    fn read_code(&mut self) {
        let start = self.cursor.at;
        if let Some(length) = self.encoded_argument_length() {
            self.cursor.advance(length);
            self.emit(Kind::Word, self.cursor.since(start), start);
            return;
        }
        match (self.cursor.peek(0), self.cursor.peek(1)) {
            (b' ' | b'\t' | b'\r' | 0x0b | 0x0c, _) => {
                self.cursor.advance(1);
                self.spaced = true;
            }
            (b'\n', _) => {
                self.cursor.advance(1);
                self.emit(Kind::Break, "\n", start);
                self.spaced = true;
            }
            (b'`', b'\n' | b'\r') => {
                self.cursor.advance(1);
                self.cursor
                    .advance_while(|byte| byte == b'\r' || byte == b'\n');
                self.spaced = true;
            }
            (b'#', _) => self.cursor.skip_line(),
            (b'<', b'#') => {
                self.cursor.advance_past("#>");
                self.spaced = true;
            }
            (b'\'', _) => self.read_single_quoted(1),
            (b'"', _) => self.open_quoted(1, false),
            (b'@', b'\'') => self.read_here_literal(),
            (b'@', b'"') => {
                self.cursor.advance(2);
                self.cursor.advance_while(|byte| byte != b'\n');
                self.open_quoted(1, true);
            }
            (b'@', b'{') => self.emit_symbol(TABLE_START, 2),
            (b'@', b'(') => self.cursor.advance(1),
            (b'@', next) if is_name_byte(next) => self.read_variable(),
            (b'$', b'(') => self.cursor.advance(1),
            (b'$', next) if starts_variable(next) => self.read_variable(),
            (b'0'..=b'9', _) => self.read_number(),
            (b'[', _) if self.reads_type_literal() => {}
            (b'.', next) => self.read_dot(next),
            (0xe2, 0x80) => self.read_typographic(),
            (b'-', next) if next.is_ascii_alphabetic() || next == b'-' || next == b'`' => {
                self.read_word();
            }
            (b'*', next) if self.spaced && next.is_ascii_alphabetic() => self.read_word(),
            (byte, _) if is_name_byte(byte) || matches!(byte, b'\\' | b'/' | b'~' | b'`') => {
                self.read_word();
            }
            _ => self.read_symbol(),
        }
    }

    fn encoded_argument_length(&self) -> Option<usize> {
        if !self.spaced || self.previous != Previous::Operand {
            return None;
        }
        let bytes = self.cursor.rest().as_bytes();
        let is_encoded = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/');
        let letters = bytes.iter().take_while(|byte| is_encoded(byte)).count();
        let padding = bytes
            .iter()
            .skip(letters)
            .take_while(|byte| **byte == b'=')
            .count();
        let length = letters + padding;
        let ends_here = bytes.get(length).is_none_or(|next| {
            next.is_ascii_whitespace() || matches!(next, b'"' | b'\'' | b';' | b')' | b'|')
        });
        (letters >= MIN_ENCODED_ARGUMENT && padding <= 2 && ends_here).then_some(length)
    }

    fn read_symbol(&mut self) {
        let pair = (self.cursor.peek(0), self.cursor.peek(1));
        match pair {
            (b':', b':') => self.emit_symbol("::", 2),
            (b'+', b'=') => self.emit_symbol("+=", 2),
            (b'-', b'=') => self.emit_symbol("-=", 2),
            (b'*' | b'%', b'=') => self.emit_symbol("*=", 2),
            (b'+', b'+') | (b'-', b'-') => self.emit_symbol("++", 2),
            (b'&', b'&') => self.emit_symbol("&&", 2),
            (b'|', b'|') => self.emit_symbol("||", 2),
            (b'>', b'&') => self.emit_symbol(">&", 3),
            (b'>', b'>') => self.emit_symbol(">", 2),
            (b'(', _) => {
                if let Some(Mode::Code { open_parentheses }) = self.modes.last_mut() {
                    *open_parentheses = open_parentheses.saturating_add(1);
                }
                self.emit_symbol("(", 1);
            }
            (b')', _) => self.close_parenthesis(),
            (byte, _) => match single_symbol(byte) {
                Some(symbol) => self.emit_symbol(symbol, 1),
                None => self.cursor.advance(1),
            },
        }
    }

    fn close_parenthesis(&mut self) {
        self.emit_symbol(")", 1);
        match self.modes.last_mut() {
            Some(Mode::Code {
                open_parentheses: 0,
            }) => {
                self.modes.pop();
            }
            Some(Mode::Code { open_parentheses }) => *open_parentheses -= 1,
            _ => {}
        }
    }

    fn follows_value(&self) -> bool {
        matches!(self.previous, Previous::Operand | Previous::TypeName) && !self.spaced
    }

    fn read_dot(&mut self, next: u8) {
        if next == b'.' && !matches!(self.cursor.peek(2), b'\\' | b'/') {
            self.emit_symbol("..", 2);
        } else if self.follows_value() {
            self.emit_symbol(".", 1);
        } else if matches!(next, b'\\' | b'/' | b'.') {
            self.read_word();
        } else {
            self.emit_symbol(".", 1);
            self.previous = Previous::Nothing;
        }
    }

    fn read_typographic(&mut self) {
        match self.cursor.peek(2) {
            0x98..=0x9b => self.read_single_quoted(3),
            0x9c..=0x9e => self.open_quoted(3, false),
            0x93..=0x95 => {
                let at = self.cursor.at;
                self.cursor.advance(3);
                let start = self.cursor.at;
                self.cursor.advance_while(is_word_byte);
                let name = self.cursor.since(start);
                self.emit(Kind::Word, format!("-{name}"), at);
            }
            _ => self.cursor.advance(3),
        }
    }

    fn read_number(&mut self) {
        let start = self.cursor.at;
        if self.cursor.peek(0) == b'0' && self.cursor.peek(1).eq_ignore_ascii_case(&b'x') {
            self.cursor.advance(2);
            self.cursor.advance_while(|byte| byte.is_ascii_hexdigit());
        } else {
            self.cursor.advance_while(|byte| byte.is_ascii_digit());
            if self.cursor.peek(0) == b'.' && self.cursor.peek(1).is_ascii_digit() {
                self.cursor.advance(1);
                self.cursor.advance_while(|byte| byte.is_ascii_digit());
            }
        }
        if is_name_byte(self.cursor.peek(0)) || self.cursor.peek(0) == b'\\' {
            self.cursor.at = start;
            self.read_word();
        } else {
            self.emit(Kind::Number, self.cursor.since(start), start);
        }
    }

    fn read_variable(&mut self) {
        let start = self.cursor.at;
        self.cursor.advance(1);
        let name = if self.cursor.peek(0) == b'{' {
            self.cursor.advance(1);
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| byte != b'}' && byte != b'\n');
            let name = self.cursor.since(from);
            self.cursor.advance(1);
            name
        } else {
            let from = self.cursor.at;
            self.cursor.advance_while(is_name_byte);
            if self.cursor.at == from {
                self.cursor.advance(1);
            }
            while self.cursor.peek(0) == b':' && is_name_byte(self.cursor.peek(1)) {
                self.cursor.advance(1);
                self.cursor.advance_while(is_name_byte);
            }
            self.cursor.since(from)
        };
        let name = name.replace('`', "").to_ascii_lowercase();
        let unscoped = [
            "script:",
            "global:",
            "local:",
            "private:",
            "using:",
            "variable:",
        ]
        .iter()
        .find_map(|scope| name.strip_prefix(scope))
        .unwrap_or(&name)
        .to_owned();
        self.emit(Kind::Variable, unscoped, start);
    }

    fn reads_type_literal(&mut self) -> bool {
        if self.previous == Previous::Operand && !self.spaced {
            return false;
        }
        let mut depth = 0_usize;
        let mut length = 0_usize;
        for byte in self.cursor.rest().bytes().take(MAX_TYPE_NAME) {
            length += 1;
            match byte {
                b'[' => depth += 1,
                b']' => depth = depth.saturating_sub(1),
                b'.' | b',' | b'`' | b'+' | b' ' => {}
                byte if is_name_byte(byte) => {}
                _ => return false,
            }
            if depth == 0 {
                break;
            }
        }
        let inner = self.cursor.rest().get(1..length.saturating_sub(1));
        let Some(inner) = inner.filter(|inner| {
            depth == 0
                && inner
                    .trim_start()
                    .starts_with(|first: char| first.is_ascii_alphabetic())
        }) else {
            return false;
        };
        let name = inner.replace(['`', ' '], "").to_ascii_lowercase();
        let name = name.strip_prefix("system.").unwrap_or(&name);
        let literal = format!("[{name}]");
        let at = self.cursor.at;
        self.cursor.advance(length);
        self.emit(Kind::Word, literal, at);
        self.previous = Previous::TypeName;
        true
    }

    fn read_word(&mut self) {
        let start = self.cursor.at;
        let is_member = self.previous == Previous::MemberAccess;
        let mut unescaped = String::new();
        let mut copied_until = start;
        let mut noise = 0_usize;
        loop {
            let byte = self.cursor.peek(0);
            let continues = if is_member {
                is_name_byte(byte)
            } else {
                is_word_byte(byte)
                    || (byte == b':' && self.cursor.peek(1) != b':')
                    || (matches!(byte, b'%' | b'?') && is_name_byte(self.cursor.peek(1)))
            };
            if byte == b'`' && !self.cursor.is_done() && !self.cursor.peek(1).is_ascii_whitespace()
            {
                unescaped.push_str(self.cursor.since(copied_until));
                self.cursor.advance(1);
                copied_until = self.cursor.at;
                noise += 1;
                self.cursor.advance(1);
            } else if continues {
                self.cursor.advance(1);
            } else {
                break;
            }
        }
        if self.cursor.at == start {
            self.cursor.advance(1);
            return;
        }
        if noise == 0 {
            let word = self.cursor.since(start);
            self.emit(Kind::Word, word.strip_suffix(':').unwrap_or(word), start);
        } else {
            unescaped.push_str(self.cursor.since(copied_until));
            self.emit_hiding(Kind::Word, unescaped, start, noise);
        }
    }

    fn read_single_quoted(&mut self, quote_length: usize) {
        let start = self.cursor.at;
        self.cursor.advance(quote_length);
        let mut text = Cow::Borrowed("");
        loop {
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| byte != b'\'' && byte != 0xe2);
            text = join(text, self.cursor.since(from));
            if self.cursor.is_done() {
                break;
            }
            let quote = self.single_quote_length();
            if quote == 0 {
                let from = self.cursor.at;
                self.cursor.advance(1);
                text = join(text, self.cursor.since(from));
                continue;
            }
            self.cursor.advance(quote);
            let doubled = self.single_quote_length();
            if doubled == 0 {
                break;
            }
            self.cursor.advance(doubled);
            text = join(text, "'");
        }
        self.emit(Kind::Text, text, start);
    }

    fn single_quote_length(&self) -> usize {
        match (
            self.cursor.peek(0),
            self.cursor.peek(1),
            self.cursor.peek(2),
        ) {
            (b'\'', _, _) => 1,
            (0xe2, 0x80, 0x98..=0x9b) => 3,
            _ => 0,
        }
    }

    fn double_quote_length(&self) -> usize {
        match (
            self.cursor.peek(0),
            self.cursor.peek(1),
            self.cursor.peek(2),
        ) {
            (b'"', _, _) => 1,
            (0xe2, 0x80, 0x9c..=0x9e) => 3,
            _ => 0,
        }
    }

    fn read_here_literal(&mut self) {
        let start = self.cursor.at;
        self.cursor.advance(2);
        self.cursor.advance_while(|byte| byte != b'\n');
        self.cursor.advance(1);
        let body = self.cursor.at;
        self.cursor.advance_past("\n'@");
        let text = self.cursor.since(body);
        self.emit(Kind::Text, text.strip_suffix("\n'@").unwrap_or(text), start);
    }

    fn open_quoted(&mut self, quote_length: usize, here: bool) {
        let start = self.cursor.at;
        self.cursor.advance(quote_length);
        let (text, end) = self.read_segment(here);
        if end == SegmentEnd::Closed || self.modes.len() >= MAX_NESTED_STRINGS {
            self.emit(Kind::Text, text, start);
            return;
        }
        self.emit(Kind::Symbol, "(", start);
        let has_parts = !text.is_empty();
        if has_parts {
            self.emit(Kind::Text, text, start);
        }
        self.modes.push(Mode::Quoted { here, has_parts });
        self.read_interpolation();
    }

    fn read_quoted(&mut self, here: bool) {
        let start = self.cursor.at;
        let (text, end) = self.read_segment(here);
        if !text.is_empty() {
            self.join_part();
            self.emit(Kind::Text, text, start);
        }
        match end {
            SegmentEnd::Closed => {
                self.modes.pop();
                self.emit(Kind::Symbol, ")", start);
            }
            SegmentEnd::Interpolation => self.read_interpolation(),
        }
    }

    fn read_interpolation(&mut self) {
        self.join_part();
        if self.cursor.peek(1) == b'(' {
            let at = self.cursor.at;
            self.cursor.advance(2);
            self.emit(Kind::Symbol, "(", at);
            self.modes.push(Mode::Code {
                open_parentheses: 0,
            });
        } else {
            self.read_variable();
        }
    }

    fn join_part(&mut self) {
        let at = self.cursor.at;
        if let Some(Mode::Quoted { has_parts, .. }) = self.modes.last_mut()
            && !std::mem::replace(has_parts, true)
        {
            return;
        }
        self.emit(Kind::Symbol, "+", at);
    }

    fn read_segment(&mut self, here: bool) -> (Cow<'a, str>, SegmentEnd) {
        let mut text = Cow::Borrowed("");
        loop {
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| !matches!(byte, b'"' | b'$' | b'`' | 0xe2));
            text = join(text, self.cursor.since(from));
            if self.cursor.is_done() {
                return (text, SegmentEnd::Closed);
            }
            let quote = self.double_quote_length();
            match self.cursor.peek(0) {
                b'$' if self.cursor.peek(1) == b'(' || starts_variable(self.cursor.peek(1)) => {
                    return (text, SegmentEnd::Interpolation);
                }
                b'`' => {
                    self.cursor.advance(1);
                    let escaped = self.cursor.character();
                    self.cursor.advance(1);
                    text.to_mut().extend(escaped.map(unescape));
                }
                _ if quote > 0 && here => {
                    let closes = text.ends_with('\n') && self.cursor.peek(1) == b'@';
                    let from = self.cursor.at;
                    self.cursor.advance(quote);
                    if closes {
                        self.cursor.advance(1);
                        return (text, SegmentEnd::Closed);
                    }
                    text = join(text, self.cursor.since(from));
                }
                _ if quote > 0 => {
                    self.cursor.advance(quote);
                    let doubled = self.double_quote_length();
                    if doubled == 0 {
                        return (text, SegmentEnd::Closed);
                    }
                    self.cursor.advance(doubled);
                    text = join(text, "\"");
                }
                _ => {
                    let from = self.cursor.at;
                    self.cursor.advance(1);
                    text = join(text, self.cursor.since(from));
                }
            }
        }
    }
}

impl<'a> Iterator for PowerShellLexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            if let Some(token) = self.ready.pop_front() {
                return Some(token);
            }
            if self.cursor.is_done() {
                return None;
            }
            match self.modes.last() {
                Some(Mode::Quoted { here, .. }) => self.read_quoted(*here),
                _ => self.read_code(),
            }
        }
    }
}

fn join<'a>(text: Cow<'a, str>, more: &'a str) -> Cow<'a, str> {
    if text.is_empty() {
        Cow::Borrowed(more)
    } else if more.is_empty() {
        text
    } else {
        let mut joined = text.into_owned();
        joined.push_str(more);
        Cow::Owned(joined)
    }
}

const fn unescape(escaped: char) -> char {
    match escaped {
        'n' | 'r' => '\n',
        't' => '\t',
        '0' => ' ',
        other => other,
    }
}

const fn starts_variable(byte: u8) -> bool {
    is_name_byte(byte) || matches!(byte, b'{' | b'?' | b'^' | b'$')
}

const fn is_word_byte(byte: u8) -> bool {
    is_name_byte(byte) || matches!(byte, b'-' | b'.' | b'\\' | b'/' | b'~' | b'*' | b'#' | b'@')
}

const fn single_symbol(byte: u8) -> Option<&'static str> {
    Some(match byte {
        b'[' => "[",
        b']' => "]",
        b'{' => "{",
        b'}' => "}",
        b';' => ";",
        b'|' => "|",
        b'&' => "&",
        b'=' => "=",
        b'+' => "+",
        b'-' => "-",
        b'*' => "*",
        b'/' => "/",
        b'%' => "%",
        b'?' => "?",
        b',' => ",",
        b'!' => "!",
        b'<' => "<",
        b'>' => ">",
        b':' => ":",
        b'^' => "^",
        _ => return None,
    })
}
