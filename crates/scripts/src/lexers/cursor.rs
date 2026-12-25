#[derive(Debug, Clone, Copy)]
pub struct Cursor<'a> {
    source: &'a str,
    pub at: usize,
}

impl<'a> Cursor<'a> {
    pub const fn new(source: &'a str) -> Self {
        Self { source, at: 0 }
    }

    pub fn peek(&self, ahead: usize) -> u8 {
        self.source
            .as_bytes()
            .get(self.at.saturating_add(ahead))
            .copied()
            .unwrap_or(0)
    }

    pub const fn is_done(&self) -> bool {
        self.at >= self.source.len()
    }

    pub fn rest(&self) -> &'a str {
        self.source.get(self.at..).unwrap_or("")
    }

    pub fn since(&self, start: usize) -> &'a str {
        self.source.get(start..self.at).unwrap_or("")
    }

    pub fn character(&self) -> Option<char> {
        self.rest().chars().next()
    }

    pub fn advance(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes).min(self.source.len());
        while !self.source.is_char_boundary(self.at) {
            self.at += 1;
        }
    }

    pub fn advance_while(&mut self, accepts: impl Fn(u8) -> bool) {
        let accepted = self
            .source
            .as_bytes()
            .get(self.at..)
            .unwrap_or_default()
            .iter()
            .position(|byte| !accepts(*byte));
        self.at = accepted.map_or(self.source.len(), |count| self.at + count);
        self.advance(0);
    }

    pub fn advance_past(&mut self, needle: &str) {
        match self.rest().find(needle) {
            Some(found) => self.advance(found + needle.len()),
            None => self.at = self.source.len(),
        }
    }

    pub fn skip_line(&mut self) {
        self.advance_while(|byte| byte != b'\n' && byte != b'\r');
    }

    pub fn starts_with_ignoring_case(&self, prefix: &str) -> bool {
        self.source
            .as_bytes()
            .get(self.at..self.at.saturating_add(prefix.len()))
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
    }
}

pub const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}
