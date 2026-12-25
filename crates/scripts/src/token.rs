use std::borrow::Cow;

pub const PIECE_SEPARATOR: char = '\u{1f}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    PowerShell,
    JavaScript,
    VbScript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Word,
    Variable,
    Text,
    Pieces,
    Number,
    Symbol,
    Break,
}

#[derive(Debug, Clone)]
pub struct Token<'a> {
    pub kind: Kind,
    pub text: Cow<'a, str>,
    pub at: usize,
    pub spaced: bool,
    pub hidden_letters: usize,
}

const HIDDEN_LETTERS_THAT_COUNT: usize = 4;

impl<'a> Token<'a> {
    pub fn new(kind: Kind, text: impl Into<Cow<'a, str>>, at: usize, spaced: bool) -> Self {
        Self {
            kind,
            text: text.into(),
            at,
            spaced,
            hidden_letters: 0,
        }
    }

    pub fn hiding(mut self, letters: usize) -> Self {
        self.hidden_letters = letters;
        self
    }

    pub fn was_hidden(&self) -> bool {
        self.hidden_letters >= HIDDEN_LETTERS_THAT_COUNT
    }

    pub fn symbol(&self) -> Option<&str> {
        (self.kind == Kind::Symbol).then_some(self.text.as_ref())
    }

    pub fn is_symbol(&self, symbol: &str) -> bool {
        self.kind == Kind::Symbol && self.text == symbol
    }

    pub fn is_word(&self, word: &str) -> bool {
        self.kind == Kind::Word && self.text.eq_ignore_ascii_case(word)
    }

    pub fn is_one_of(&self, words: &[&str]) -> bool {
        self.kind == Kind::Word
            && words
                .iter()
                .any(|word| self.text.eq_ignore_ascii_case(word))
    }

    pub fn is_member_access(&self) -> bool {
        matches!(self.symbol(), Some("." | "::" | "?."))
    }

    pub fn is_literal(&self) -> bool {
        matches!(self.kind, Kind::Text | Kind::Number | Kind::Pieces)
    }

    pub fn pieces(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.text.split(PIECE_SEPARATOR)
    }
}

pub fn count_letters(text: &str) -> usize {
    text.bytes().filter(u8::is_ascii_alphabetic).count()
}
