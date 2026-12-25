use crate::session::Context;
use crate::token::{Kind, Token};
use report::Format;

const FLUSH_BYTES: usize = 256 * 1024;
const MAX_LITERAL: usize = 64 * 1024;

#[derive(Debug)]
pub struct View {
    format: Format,
    text: String,
    marks: Vec<(usize, usize)>,
}

impl View {
    pub const fn new(format: Format) -> Self {
        Self {
            format,
            text: String::new(),
            marks: Vec::new(),
        }
    }

    pub fn push_statement(&mut self, tokens: &[Token], terminator: Option<&Token>) {
        for token in tokens {
            if self.text.len() / FLUSH_BYTES > 0 && token.text.len() > MAX_LITERAL {
                continue;
            }
            self.marks.push((self.text.len(), token.at));
            if token.spaced {
                self.text.push(' ');
            }
            self.push_token(token);
        }
        match terminator.and_then(Token::symbol) {
            Some("{") => self.text.push_str(" {\n"),
            Some("}") => self.text.push_str("}\n"),
            _ => self.text.push('\n'),
        }
    }

    pub fn push_line(&mut self, line: &str, at: usize) {
        self.marks.push((self.text.len(), at));
        self.text.push_str(line);
        self.text.push('\n');
    }

    fn push_token(&mut self, token: &Token) {
        match token.kind {
            Kind::Text => {
                self.text.push('"');
                self.push_literal(&token.text);
                self.text.push('"');
            }
            Kind::Pieces => {
                for (index, piece) in token.pieces().take(MAX_LITERAL / 4).enumerate() {
                    if index > 0 {
                        self.text.push(',');
                    }
                    let is_number = piece.starts_with(|first: char| first.is_ascii_digit());
                    if is_number {
                        self.push_literal(piece);
                    } else {
                        self.text.push('"');
                        self.push_literal(piece);
                        self.text.push('"');
                    }
                }
            }
            Kind::Variable => {
                self.text.push('$');
                self.push_literal(&token.text);
            }
            Kind::Break => self.text.push('\n'),
            Kind::Word | Kind::Number | Kind::Symbol => self.push_literal(&token.text),
        }
    }

    fn push_literal(&mut self, literal: &str) {
        let mut end = literal.len().min(MAX_LITERAL);
        while !literal.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(literal.get(..end).unwrap_or(""));
    }

    pub fn is_full(&self) -> bool {
        self.text.len() >= FLUSH_BYTES
    }

    pub fn flush(&mut self, context: &mut Context) {
        context.inspect(&self.text, self.format, &self.marks);
        self.text.clear();
        self.marks.clear();
    }
}
