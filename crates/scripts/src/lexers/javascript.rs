use super::cursor::{Cursor, is_name_byte};
use crate::token::{Kind, Token};
use std::borrow::Cow;
use std::collections::VecDeque;

const MAX_BRACKETS: usize = 100_000;
const MAX_WASTED_REGEX_BYTES: usize = 4_000_000;

const WORDS_BEFORE_A_REGEX: &[&str] = &[
    "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "do", "else",
    "await", "yield",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bracket {
    Brace,
    Template,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Previous {
    Start,
    Operand,
    Operator,
}

pub struct JavaScriptLexer<'a> {
    cursor: Cursor<'a>,
    brackets: Vec<Bracket>,
    ready: VecDeque<Token<'a>>,
    previous: Previous,
    spaced: bool,
    line_ended: bool,
    wasted_regex_bytes: usize,
}

impl<'a> JavaScriptLexer<'a> {
    pub fn new(source: &'a str) -> Self {
        let mut cursor = Cursor::new(source);
        if source.starts_with("#!") {
            cursor.skip_line();
        }
        Self {
            cursor,
            brackets: Vec::new(),
            ready: VecDeque::new(),
            previous: Previous::Start,
            spaced: true,
            line_ended: false,
            wasted_regex_bytes: 0,
        }
    }

    fn emit(&mut self, kind: Kind, text: impl Into<Cow<'a, str>>, at: usize, hidden: usize) {
        let token = Token::new(kind, text, at, self.spaced).hiding(hidden);
        self.spaced = false;
        self.previous = match token.kind {
            Kind::Break => Previous::Start,
            Kind::Symbol if matches!(token.text.as_ref(), ")" | "]" | "++") => Previous::Operand,
            Kind::Symbol => Previous::Operator,
            Kind::Word if WORDS_BEFORE_A_REGEX.contains(&token.text.as_ref()) => Previous::Operator,
            _ => Previous::Operand,
        };
        self.ready.push_back(token);
    }

    fn emit_symbol(&mut self, symbol: &'static str) {
        let at = self.cursor.at;
        self.cursor.advance(symbol.len());
        self.emit(Kind::Symbol, symbol, at, 0);
    }

    fn skip_blanks(&mut self) {
        loop {
            match (self.cursor.peek(0), self.cursor.peek(1)) {
                (b'\n', _) => {
                    self.line_ended = true;
                    self.cursor.advance(1);
                }
                (b' ' | b'\t' | b'\r' | 0x0b | 0x0c, _) => self.cursor.advance(1),
                (b'/', b'/') => self.cursor.skip_line(),
                (b'/', b'*') => {
                    self.cursor.advance(2);
                    self.cursor.advance_past("*/");
                }
                (b'<', b'!') if self.cursor.rest().starts_with("<!--") => self.cursor.skip_line(),
                _ => return,
            }
            self.spaced = true;
        }
    }

    fn statement_ends_before(&self, next: u8) -> bool {
        self.line_ended
            && self.previous == Previous::Operand
            && matches!(self.brackets.last(), None | Some(Bracket::Brace))
            && (is_identifier_byte(next) || matches!(next, b'\'' | b'"'))
    }

    fn read_token(&mut self) {
        let next = self.cursor.peek(0);
        if self.statement_ends_before(next) {
            self.emit(Kind::Break, "\n", self.cursor.at, 0);
            self.spaced = true;
        }
        self.line_ended = false;
        match next {
            b'"' | b'\'' => self.read_string(next),
            b'`' => self.open_template(),
            b'0'..=b'9' => self.read_number(),
            b'/' if self.previous != Previous::Operand && self.reads_regex() => {}
            b'}' if self.brackets.last() == Some(&Bracket::Template) => self.resume_template(),
            byte if is_identifier_byte(byte) || byte == b'\\' => self.read_word(),
            _ => self.read_symbol(),
        }
    }

    fn read_symbol(&mut self) {
        let rest = self.cursor.rest();
        let Some(symbol) = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol)) else {
            self.cursor.advance(1);
            return;
        };
        match *symbol {
            "{" => self.open_bracket(Bracket::Brace),
            "(" | "[" => self.open_bracket(Bracket::Other),
            "}" | ")" | "]" => {
                self.brackets.pop();
            }
            _ => {}
        }
        self.emit_symbol(symbol);
    }

    fn open_bracket(&mut self, bracket: Bracket) {
        if self.brackets.len() < MAX_BRACKETS {
            self.brackets.push(bracket);
        }
    }

    fn read_word(&mut self) {
        let start = self.cursor.at;
        self.cursor.advance_while(is_identifier_byte);
        if self.cursor.peek(0) != b'\\' {
            self.emit(Kind::Word, self.cursor.since(start), start, 0);
            return;
        }
        let mut word = self.cursor.since(start).to_owned();
        let mut hidden = 0;
        while self.cursor.peek(0) == b'\\' {
            self.cursor.advance(1);
            word.extend(self.read_escape());
            hidden += 1;
            let from = self.cursor.at;
            self.cursor.advance_while(is_identifier_byte);
            word.push_str(self.cursor.since(from));
        }
        self.emit(Kind::Word, word, start, hidden);
    }

    fn read_number(&mut self) {
        let start = self.cursor.at;
        self.cursor
            .advance_while(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.');
        self.emit(Kind::Number, self.cursor.since(start), start, 0);
    }

    fn read_string(&mut self, quote: u8) {
        let start = self.cursor.at;
        self.cursor.advance(1);
        let mut text = Cow::Borrowed("");
        let mut hidden = 0;
        loop {
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| byte != quote && byte != b'\\' && byte != b'\n');
            append(&mut text, self.cursor.since(from));
            if self.cursor.peek(0) != b'\\' {
                if self.cursor.peek(0) == quote {
                    self.cursor.advance(1);
                }
                break;
            }
            hidden += self.append_escape(&mut text);
        }
        self.emit(Kind::Text, text, start, hidden);
    }

    fn append_escape(&mut self, text: &mut Cow<'a, str>) -> usize {
        self.cursor.advance(1);
        let is_spelled_out = matches!(self.cursor.peek(0), b'x' | b'u' | b'0'..=b'7');
        let escaped = self.read_escape();
        text.to_mut().extend(escaped);
        usize::from(is_spelled_out && escaped.is_some_and(|letter| letter.is_ascii_alphabetic()))
    }

    fn read_escape(&mut self) -> Option<char> {
        let escaped = self.cursor.character()?;
        self.cursor.advance(escaped.len_utf8());
        match escaped {
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'b' => Some('\u{8}'),
            'v' => Some('\u{b}'),
            'f' => Some('\u{c}'),
            '\r' => {
                if self.cursor.peek(0) == b'\n' {
                    self.cursor.advance(1);
                }
                None
            }
            '\n' => None,
            'x' => self.read_hexadecimal(2),
            'u' if self.cursor.peek(0) == b'{' => {
                self.cursor.advance(1);
                let from = self.cursor.at;
                self.cursor.advance_while(|byte| byte.is_ascii_hexdigit());
                let code = u32::from_str_radix(self.cursor.since(from), 16).ok();
                self.cursor.advance(1);
                code.and_then(char::from_u32)
            }
            'u' => self.read_hexadecimal(4),
            '0'..='7' => {
                let from = self.cursor.at.saturating_sub(1);
                for _ in 0..2 {
                    if matches!(self.cursor.peek(0), b'0'..=b'7') {
                        self.cursor.advance(1);
                    }
                }
                u32::from_str_radix(self.cursor.since(from), 8)
                    .ok()
                    .and_then(char::from_u32)
            }
            other => Some(other),
        }
    }

    fn read_hexadecimal(&mut self, digits: usize) -> Option<char> {
        let digits = self.cursor.rest().get(..digits)?;
        let code = u32::from_str_radix(digits, 16).ok()?;
        self.cursor.advance(digits.len());
        char::from_u32(code)
    }

    fn reads_regex(&mut self) -> bool {
        if self.wasted_regex_bytes > MAX_WASTED_REGEX_BYTES {
            return false;
        }
        let start = self.cursor;
        self.cursor.advance(1);
        let mut in_class = false;
        loop {
            match self.cursor.peek(0) {
                b'\n' | 0 => {
                    self.wasted_regex_bytes += self.cursor.at - start.at;
                    self.cursor = start;
                    return false;
                }
                b'\\' => self.cursor.advance(1),
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => break,
                _ => {}
            }
            self.cursor.advance(1);
        }
        self.cursor.advance(1);
        self.cursor.advance_while(|byte| byte.is_ascii_lowercase());
        self.emit(Kind::Word, self.cursor.since(start.at), start.at, 0);
        true
    }

    fn open_template(&mut self) {
        let start = self.cursor.at;
        self.cursor.advance(1);
        let (text, hidden, continues) = self.read_template_text();
        if !continues {
            self.emit(Kind::Text, text, start, hidden);
            return;
        }
        self.emit(Kind::Symbol, "(", start, 0);
        self.emit(Kind::Text, text, start, hidden);
        self.open_template_expression(start);
    }

    fn resume_template(&mut self) {
        let start = self.cursor.at;
        self.cursor.advance(1);
        self.brackets.pop();
        self.emit(Kind::Symbol, ")", start, 0);
        self.emit(Kind::Symbol, "+", start, 0);
        let (text, hidden, continues) = self.read_template_text();
        self.emit(Kind::Text, text, start, hidden);
        if continues {
            self.open_template_expression(start);
        } else {
            self.emit(Kind::Symbol, ")", start, 0);
        }
    }

    fn open_template_expression(&mut self, at: usize) {
        self.emit(Kind::Symbol, "+", at, 0);
        self.emit(Kind::Symbol, "(", at, 0);
        self.brackets.push(Bracket::Template);
    }

    fn read_template_text(&mut self) -> (Cow<'a, str>, usize, bool) {
        let mut text = Cow::Borrowed("");
        let mut hidden = 0;
        loop {
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| !matches!(byte, b'`' | b'\\' | b'$'));
            append(&mut text, self.cursor.since(from));
            if self.cursor.is_done() {
                return (text, hidden, false);
            }
            match (self.cursor.peek(0), self.cursor.peek(1)) {
                (b'\\', _) => hidden += self.append_escape(&mut text),
                (b'$', b'{') if self.brackets.len() < MAX_BRACKETS => {
                    self.cursor.advance(2);
                    return (text, hidden, true);
                }
                (b'$', _) => {
                    self.cursor.advance(1);
                    append(&mut text, "$");
                }
                _ => {
                    self.cursor.advance(1);
                    return (text, hidden, false);
                }
            }
        }
    }
}

impl<'a> Iterator for JavaScriptLexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            if let Some(token) = self.ready.pop_front() {
                return Some(token);
            }
            self.skip_blanks();
            if self.cursor.is_done() {
                return None;
            }
            self.read_token();
        }
    }
}

const SYMBOLS: &[&str] = &[
    "...", "===", "!==", "**=", "&&=", "||=", "??=", ">>>", "=>", "==", "!=", "<=", ">=", "&&",
    "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "(",
    ")", "[", "]", "{", "}", ";", ",", ".", "=", "+", "-", "*", "/", "%", "&", "|", "^", "!", "~",
    "?", ":", "<", ">",
];

fn append<'a>(text: &mut Cow<'a, str>, more: &'a str) {
    if text.is_empty() {
        *text = Cow::Borrowed(more);
    } else if !more.is_empty() {
        text.to_mut().push_str(more);
    }
}

const fn is_identifier_byte(byte: u8) -> bool {
    is_name_byte(byte) || byte == b'$'
}
