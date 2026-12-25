use crate::token::{Kind, Token};

#[derive(Clone, Copy)]
pub struct Span<'t, 'a> {
    tokens: &'t [Token<'a>],
    partners: &'t [usize],
    pub start: usize,
    pub end: usize,
}

pub fn match_brackets(tokens: &[Token]) -> Vec<usize> {
    let mut partners: Vec<usize> = (0..tokens.len()).collect();
    let mut opens: Vec<(usize, &str)> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        match token.symbol() {
            Some("(") => opens.push((index, ")")),
            Some("[") => opens.push((index, "]")),
            Some("{") => opens.push((index, "}")),
            Some(close @ (")" | "]" | "}")) => {
                if let Some((open, _)) = opens.pop_if(|(_, expected)| *expected == close)
                    && let Some(partner) = partners.get_mut(open)
                {
                    *partner = index;
                }
            }
            _ => {}
        }
    }
    for (open, _) in opens {
        if let Some(partner) = partners.get_mut(open) {
            *partner = tokens.len();
        }
    }
    partners
}

impl<'t, 'a> Span<'t, 'a> {
    pub const fn new(tokens: &'t [Token<'a>], partners: &'t [usize]) -> Self {
        Self {
            tokens,
            partners,
            start: 0,
            end: tokens.len(),
        }
    }

    pub const fn between(self, start: usize, end: usize) -> Self {
        Self {
            start,
            end: if end < self.end { end } else { self.end },
            ..self
        }
    }

    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn token(self, index: usize) -> Option<&'t Token<'a>> {
        (index >= self.start && index < self.end)
            .then(|| self.tokens.get(index))
            .flatten()
    }

    pub fn first(self) -> Option<&'t Token<'a>> {
        self.token(self.start)
    }

    pub fn only(self) -> Option<&'t Token<'a>> {
        (self.end == self.start + 1).then(|| self.first()).flatten()
    }

    pub fn group(self, index: usize) -> Option<Self> {
        let is_open = self
            .token(index)
            .is_some_and(|token| matches!(token.symbol(), Some("(" | "[" | "{")));
        let partner = *self.partners.get(index)?;
        (is_open && partner > index).then(|| self.between(index + 1, partner))
    }

    pub fn after(self, index: usize) -> usize {
        self.group(index)
            .map_or(index + 1, |group| (group.end + 1).max(index + 1))
    }

    pub fn split(self, separates: impl Fn(&Token) -> bool) -> Vec<Self> {
        let mut parts = Vec::new();
        let mut from = self.start;
        let mut index = self.start;
        while let Some(token) = self.token(index) {
            if separates(token) {
                parts.push(self.between(from, index));
                from = index + 1;
            }
            index = self.after(index);
        }
        parts.push(self.between(from, self.end));
        parts
    }

    pub fn find(self, matches: impl Fn(&Token) -> bool) -> Option<usize> {
        let mut index = self.start;
        while let Some(token) = self.token(index) {
            if matches(token) {
                return Some(index);
            }
            index = self.after(index);
        }
        None
    }

    pub fn commas(self) -> Vec<Self> {
        if self.is_empty() {
            return Vec::new();
        }
        self.split(|token| token.is_symbol(","))
    }

    pub fn statements(self) -> Vec<Self> {
        self.split(|token| token.kind == Kind::Break || token.is_symbol(";"))
    }
}
