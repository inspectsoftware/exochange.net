use super::cursor::{Cursor, is_name_byte};
use crate::token::{Kind, Token};
use std::borrow::Cow;

pub struct VbScriptLexer<'a> {
    cursor: Cursor<'a>,
    spaced: bool,
    starts_statement: bool,
    breaks_next: bool,
}

impl<'a> VbScriptLexer<'a> {
    pub const fn new(source: &'a str) -> Self {
        Self {
            cursor: Cursor::new(source),
            spaced: true,
            starts_statement: true,
            breaks_next: false,
        }
    }

    fn token(&mut self, kind: Kind, text: impl Into<Cow<'a, str>>, at: usize) -> Token<'a> {
        let token = Token::new(kind, text, at, self.spaced);
        self.spaced = kind == Kind::Break;
        self.starts_statement = kind == Kind::Break;
        self.breaks_next = token.is_one_of(&["then", "else"]);
        token
    }

    fn skip_blanks(&mut self) {
        loop {
            match self.cursor.peek(0) {
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.cursor.advance(1),
                b'_' if self.continues_line() => {
                    self.cursor.advance_while(|byte| byte != b'\n');
                    self.cursor.advance(1);
                }
                b'\'' => self.cursor.skip_line(),
                b'r' | b'R' if self.starts_statement && self.starts_remark() => {
                    self.cursor.skip_line();
                }
                _ => return,
            }
            self.spaced = true;
        }
    }

    fn continues_line(&self) -> bool {
        self.cursor
            .rest()
            .bytes()
            .skip(1)
            .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r'))
            == Some(b'\n')
    }

    fn starts_remark(&self) -> bool {
        self.cursor.starts_with_ignoring_case("rem") && !is_name_byte(self.cursor.peek(3))
    }

    fn read_string(&mut self) -> Token<'a> {
        let start = self.cursor.at;
        self.cursor.advance(1);
        let mut text = Cow::Borrowed("");
        loop {
            let from = self.cursor.at;
            self.cursor
                .advance_while(|byte| byte != b'"' && byte != b'\n');
            let part = self.cursor.since(from);
            if text.is_empty() {
                text = Cow::Borrowed(part);
            } else {
                text.to_mut().push_str(part);
            }
            if self.cursor.peek(0) != b'"' {
                break;
            }
            self.cursor.advance(1);
            if self.cursor.peek(0) != b'"' {
                break;
            }
            self.cursor.advance(1);
            text.to_mut().push('"');
        }
        self.token(Kind::Text, text, start)
    }

    fn read_word(&mut self) -> Token<'a> {
        let start = self.cursor.at;
        self.cursor.advance_while(is_name_byte);
        self.token(Kind::Word, self.cursor.since(start), start)
    }

    fn read_number(&mut self) -> Token<'a> {
        let start = self.cursor.at;
        self.cursor
            .advance_while(|byte| byte.is_ascii_digit() || byte == b'.');
        self.token(Kind::Number, self.cursor.since(start), start)
    }

    fn read_prefixed_number(&mut self) -> Option<Token<'a>> {
        let radix = match self.cursor.peek(1) {
            b'h' | b'H' => 16,
            b'o' | b'O' => 8,
            _ => return None,
        };
        let start = self.cursor;
        self.cursor.advance(2);
        self.cursor.advance_while(|byte| byte.is_ascii_hexdigit());
        let digits = self.cursor.since(start.at + 2);
        let Ok(value) = i64::from_str_radix(digits, radix) else {
            self.cursor = start;
            return None;
        };
        if self.cursor.peek(0) == b'&' {
            self.cursor.advance(1);
        }
        Some(self.token(Kind::Number, value.to_string(), start.at))
    }

    fn read_bracketed_name(&mut self) -> Token<'a> {
        let start = self.cursor.at;
        self.cursor.advance(1);
        let from = self.cursor.at;
        self.cursor
            .advance_while(|byte| byte != b']' && byte != b'\n');
        let name = self.cursor.since(from);
        self.cursor
            .advance(usize::from(self.cursor.peek(0) == b']'));
        self.token(Kind::Word, name, start)
    }

    fn read_symbol(&mut self) -> Option<Token<'a>> {
        let rest = self.cursor.rest();
        let symbol = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol));
        let start = self.cursor.at;
        self.cursor.advance(symbol.map_or(1, |symbol| symbol.len()));
        symbol.map(|symbol| self.token(Kind::Symbol, *symbol, start))
    }
}

impl<'a> Iterator for VbScriptLexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        if self.breaks_next {
            return Some(self.token(Kind::Break, "\n", self.cursor.at));
        }
        loop {
            self.skip_blanks();
            if self.cursor.is_done() {
                return None;
            }
            let start = self.cursor.at;
            let token = match self.cursor.peek(0) {
                b'\n' | b':' => {
                    self.cursor.advance(1);
                    Some(self.token(Kind::Break, "\n", start))
                }
                b'"' => Some(self.read_string()),
                b'[' => Some(self.read_bracketed_name()),
                b'0'..=b'9' => Some(self.read_number()),
                b'&' => self.read_prefixed_number().or_else(|| self.read_symbol()),
                byte if is_name_byte(byte) => Some(self.read_word()),
                _ => self.read_symbol(),
            };
            if token.is_some() {
                return token;
            }
        }
    }
}

const SYMBOLS: &[&str] = &[
    "<>", "<=", ">=", "(", ")", ",", ".", "=", "+", "-", "*", "/", "\\", "^", "&", "<", ">", "{",
    "}", ";",
];
