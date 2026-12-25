use crate::bytes::from;

#[derive(Debug, Clone, PartialEq)]
pub enum Token<'a> {
    Word(&'a str),
    Text(String),
    Number(i64),
    Symbol(char),
}

impl Token<'_> {
    pub fn is_word(&self, expected: &str) -> bool {
        matches!(self, Self::Word(word) if word.eq_ignore_ascii_case(expected))
    }

    pub fn is_any_word(&self, expected: &[&str]) -> bool {
        expected.iter().any(|word| self.is_word(word))
    }

    pub fn is_symbol(&self, expected: char) -> bool {
        *self == Self::Symbol(expected)
    }
}

pub struct Statement<'a> {
    pub line: u32,
    pub text: &'a str,
    pub tokens: Vec<Token<'a>>,
}

pub struct Statements<'a> {
    source: &'a str,
    position: usize,
    line: u32,
}

impl<'a> Statements<'a> {
    pub fn of(source: &'a str) -> Self {
        Self {
            source,
            position: 0,
            line: 1,
        }
    }

    fn peek(&self, ahead: usize) -> Option<u8> {
        self.source.as_bytes().get(self.position + ahead).copied()
    }

    fn run_length(&self, accepts: impl Fn(u8) -> bool) -> usize {
        from(self.source.as_bytes(), self.position)
            .iter()
            .take_while(|&&byte| accepts(byte))
            .count()
    }

    fn take(&mut self, length: usize) -> &'a str {
        let start = self.position;
        self.position += length;
        self.source.get(start..self.position).unwrap_or_default()
    }

    fn end_line(&mut self) {
        self.position += 1;
        self.line = self.line.saturating_add(1);
    }

    fn skip_continuation(&mut self) -> bool {
        let blanks = from(self.source.as_bytes(), self.position + 1)
            .iter()
            .take_while(|&&byte| matches!(byte, b' ' | b'\t' | b'\r'))
            .count();
        if self.peek(1 + blanks) != Some(b'\n') {
            return false;
        }
        self.position += 1 + blanks;
        self.end_line();
        true
    }

    fn skip_comment(&mut self) {
        loop {
            let length = self.run_length(|byte| byte != b'\n');
            let comment = self.take(length).trim_end();
            let continued = comment.ends_with(" _") || comment.ends_with("\t_");
            if !continued || self.peek(0).is_none() {
                return;
            }
            self.end_line();
        }
    }

    fn string(&mut self) -> String {
        self.position += 1;
        let mut value = String::new();
        loop {
            let length = self.run_length(|byte| byte != b'"' && byte != b'\n');
            value.push_str(self.take(length));
            if self.peek(0) != Some(b'"') {
                return value;
            }
            self.position += 1;
            if self.peek(0) != Some(b'"') {
                return value;
            }
            value.push_str(self.take(1));
        }
    }

    fn radix_number(&mut self, radix: u32) -> i64 {
        self.position += 2;
        let length = self.run_length(|byte| char::from(byte).is_digit(radix));
        i64::from_str_radix(self.take(length), radix).unwrap_or(0)
    }

    fn number(&mut self) -> i64 {
        let whole = self.run_length(|byte| byte.is_ascii_digit());
        let value = self.take(whole).parse().unwrap_or(0);
        let fraction = self.run_length(|byte| byte.is_ascii_digit() || byte == b'.');
        self.position += fraction;
        value
    }

    fn word(&mut self) -> &'a str {
        let length = self.run_length(is_word_byte);
        let word = self.take(length);
        if matches!(self.peek(0), Some(b'$' | b'%' | b'!' | b'#' | b'@')) {
            self.position += 1;
        }
        word
    }

    fn bracketed_name(&mut self) -> Option<Token<'a>> {
        self.position += 1;
        let length = self.run_length(is_word_byte);
        if length == 0 || self.peek(length) != Some(b']') {
            return None;
        }
        let name = self.take(length);
        self.position += 1;
        Some(Token::Word(name))
    }

    fn token(&mut self, first: u8) -> Option<Token<'a>> {
        match (first, self.peek(1)) {
            (b'"', _) => Some(Token::Text(self.string())),
            (b'&', Some(b'h' | b'H')) => Some(Token::Number(self.radix_number(16))),
            (b'&', Some(b'o' | b'O')) => Some(Token::Number(self.radix_number(8))),
            (b'0'..=b'9', _) => Some(Token::Number(self.number())),
            (b'[', _) => Some(self.bracketed_name().unwrap_or(Token::Symbol('['))),
            _ if is_word_byte(first) => Some(Token::Word(self.word())),
            _ => {
                self.position += 1;
                (!first.is_ascii_whitespace()).then(|| Token::Symbol(char::from(first)))
            }
        }
    }
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}

impl<'a> Iterator for Statements<'a> {
    type Item = Statement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut tokens = Vec::new();
        let mut line = self.line;
        let mut start = self.position;
        while let Some(first) = self.peek(0) {
            let ends = match first {
                b'\n' => {
                    self.end_line();
                    true
                }
                b':' if self.peek(1) != Some(b'=') => {
                    self.position += 1;
                    true
                }
                b'\'' => {
                    self.skip_comment();
                    false
                }
                b'_' if self.skip_continuation() => false,
                _ => {
                    let token = self.token(first);
                    if tokens.is_empty() && token.as_ref().is_some_and(|token| token.is_word("Rem"))
                    {
                        self.skip_comment();
                    } else {
                        tokens.extend(token);
                    }
                    false
                }
            };
            if ends && !tokens.is_empty() {
                break;
            }
            if ends {
                line = self.line;
                start = self.position;
            }
        }
        (!tokens.is_empty()).then(|| Statement {
            line,
            text: self
                .source
                .get(start..self.position)
                .unwrap_or_default()
                .trim_matches([':', '\n', '\r', ' ', '\t']),
            tokens,
        })
    }
}
