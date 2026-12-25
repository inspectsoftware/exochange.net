use crate::bytes::from;
use lopdf::{Dictionary, Object, StringFormat};

const DEEPEST_NESTING: usize = 64;
const MOST_NODES: usize = 500_000;
const WORK_PER_NODE: usize = 16;

pub struct Parser<'d> {
    data: &'d [u8],
    pub position: usize,
    pub hidden_names: u64,
    nodes_left: usize,
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | 0)
}

fn is_regular(byte: u8) -> bool {
    !is_space(byte) && !b"()<>[]{}/%".contains(&byte)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

impl<'d> Parser<'d> {
    pub fn at(data: &'d [u8], position: usize) -> Self {
        Self {
            data,
            position,
            hidden_names: 0,
            nodes_left: MOST_NODES,
        }
    }

    pub fn value(&mut self) -> Option<Object> {
        self.nested_value(0)
    }

    pub fn starts_with(&self, expected: &[u8]) -> bool {
        from(self.data, self.position).starts_with(expected)
    }

    pub fn skip_space(&mut self) {
        while let Some(byte) = self.peek() {
            if byte == b'%' {
                self.position += self.count(|byte| !matches!(byte, b'\r' | b'\n'));
            } else if is_space(byte) {
                self.position += 1;
            } else {
                return;
            }
        }
    }

    pub fn unsigned(&mut self) -> Option<u32> {
        let length = self.count(|byte| byte.is_ascii_digit());
        let digits = self.take(length);
        if digits.is_empty() {
            return None;
        }
        digits.iter().try_fold(0_u32, |value, digit| {
            value
                .checked_mul(10)?
                .checked_add(u32::from(digit.wrapping_sub(b'0')))
        })
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.position).copied()
    }

    fn count(&self, accepts: impl Fn(u8) -> bool) -> usize {
        from(self.data, self.position)
            .iter()
            .take_while(|&&byte| accepts(byte))
            .count()
    }

    fn take(&mut self, length: usize) -> &'d [u8] {
        let start = self.position;
        self.position += length;
        self.data.get(start..self.position).unwrap_or_default()
    }

    fn nested_value(&mut self, depth: usize) -> Option<Object> {
        self.skip_space();
        let byte = self.peek()?;
        if depth > DEEPEST_NESTING || self.nodes_left == 0 {
            return None;
        }
        self.nodes_left -= 1;
        match byte {
            b'/' => Some(Object::Name(self.name())),
            b'(' => Some(Object::String(self.literal(), StringFormat::Literal)),
            b'<' if self.starts_with(b"<<") => Some(Object::Dictionary(self.dictionary(depth))),
            b'<' => Some(Object::String(
                self.hexadecimal(),
                StringFormat::Hexadecimal,
            )),
            b'[' => Some(Object::Array(self.array(depth))),
            b'0'..=b'9' | b'+' | b'-' | b'.' => Some(self.number_or_reference()),
            _ => self.keyword(),
        }
    }

    fn keyword(&mut self) -> Option<Object> {
        [
            (&b"true"[..], Object::Boolean(true)),
            (b"false", Object::Boolean(false)),
            (b"null", Object::Null),
        ]
        .into_iter()
        .find(|(keyword, _)| self.starts_with(keyword))
        .map(|(keyword, value)| {
            self.position += keyword.len();
            value
        })
    }

    pub fn work(&self) -> usize {
        self.position + (MOST_NODES - self.nodes_left) * WORK_PER_NODE
    }

    pub fn is_exhausted(&self) -> bool {
        self.nodes_left == 0
    }

    fn at_object_end(&self) -> bool {
        self.is_exhausted()
            || match self.peek() {
                None => true,
                Some(b'e') => self.starts_with(b"endobj") || self.starts_with(b"endstream"),
                Some(b's') => self.starts_with(b"stream"),
                Some(b't') => self.starts_with(b"trailer"),
                Some(b'x') => self.starts_with(b"xref"),
                Some(_) => false,
            }
    }

    fn name(&mut self) -> Vec<u8> {
        self.position += 1;
        let mut name = Vec::new();
        let mut hides_letter = false;
        while let Some(byte) = self.peek().filter(|&byte| is_regular(byte)) {
            self.position += 1;
            let digits = (
                self.peek().and_then(hex_digit),
                self.data
                    .get(self.position + 1)
                    .copied()
                    .and_then(hex_digit),
            );
            if let (b'#', (Some(high), Some(low))) = (byte, digits) {
                self.position += 2;
                let decoded = high << 4 | low;
                hides_letter |= decoded.is_ascii_alphabetic();
                name.push(decoded);
            } else {
                name.push(byte);
            }
        }
        self.hidden_names += u64::from(hides_letter);
        name
    }

    fn literal(&mut self) -> Vec<u8> {
        self.position += 1;
        let mut text = Vec::new();
        let mut depth = 0_usize;
        while let Some(byte) = self.peek() {
            self.position += 1;
            match byte {
                b'(' => depth += 1,
                b')' if depth == 0 => break,
                b')' => depth -= 1,
                b'\\' => {
                    text.extend(self.escape());
                    continue;
                }
                _ => {}
            }
            text.push(byte);
        }
        text
    }

    fn escape(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        if (b'0'..=b'7').contains(&byte) {
            let length = self.count(|byte| (b'0'..=b'7').contains(&byte)).min(3);
            return Some(
                self.take(length)
                    .iter()
                    .fold(0_u8, |value, digit| value.wrapping_mul(8) | (digit - b'0')),
            );
        }
        self.position += 1;
        match byte {
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'b' => Some(8),
            b'f' => Some(12),
            b'\r' => {
                self.position += usize::from(self.peek() == Some(b'\n'));
                None
            }
            b'\n' => None,
            _ => Some(byte),
        }
    }

    fn hexadecimal(&mut self) -> Vec<u8> {
        self.position += 1;
        let mut text = Vec::new();
        let mut high = None;
        while let Some(byte) = self.peek() {
            self.position += 1;
            if byte == b'>' {
                break;
            }
            let Some(digit) = hex_digit(byte) else {
                continue;
            };
            match high.take() {
                Some(high) => text.push(high << 4 | digit),
                None => high = Some(digit),
            }
        }
        text.extend(high.map(|high| high << 4));
        text
    }

    fn array(&mut self, depth: usize) -> Vec<Object> {
        self.position += 1;
        let mut values = Vec::new();
        loop {
            self.skip_space();
            if self.peek() == Some(b']') {
                self.position += 1;
                return values;
            }
            if self.at_object_end() {
                return values;
            }
            match self.nested_value(depth + 1) {
                Some(value) => values.push(value),
                None => self.position += 1,
            }
        }
    }

    fn dictionary(&mut self, depth: usize) -> Dictionary {
        self.position += 2;
        let mut entries = Dictionary::new();
        loop {
            self.skip_space();
            if self.starts_with(b">>") {
                self.position += 2;
                return entries;
            }
            if self.at_object_end() {
                return entries;
            }
            if self.peek() != Some(b'/') {
                self.position += 1;
                continue;
            }
            let key = self.name();
            if let Some(value) = self.nested_value(depth + 1) {
                entries.set(key, value);
            }
        }
    }

    fn number_or_reference(&mut self) -> Object {
        let start = self.position;
        if let Some(reference) = self.reference() {
            return reference;
        }
        self.position = start;
        let length = self.count(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.'));
        let digits = std::str::from_utf8(self.take(length)).unwrap_or_default();
        match digits.parse() {
            Ok(integer) => Object::Integer(integer),
            Err(_) => Object::Real(digits.parse().unwrap_or(0.0)),
        }
    }

    fn reference(&mut self) -> Option<Object> {
        let number = self.unsigned()?;
        self.skip_space();
        let generation = u16::try_from(self.unsigned()?).ok()?;
        self.skip_space();
        let is_reference = self.peek() == Some(b'R')
            && !self
                .data
                .get(self.position + 1)
                .is_some_and(|&byte| is_regular(byte));
        if !is_reference {
            return None;
        }
        self.position += 1;
        Some(Object::Reference((number, generation)))
    }
}
