use crate::token::{Kind, Token};

const MAX_ARITHMETIC_TOKENS: usize = 32;

pub fn parse(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Some(digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return i64::from_str_radix(digits, 16).ok();
    }
    if let Some(digits) = text.strip_prefix("&h").or_else(|| text.strip_prefix("&H")) {
        return i64::from_str_radix(digits.trim_end_matches('&'), 16).ok();
    }
    text.strip_suffix(".0").unwrap_or(text).parse().ok()
}

pub fn character(code: i64) -> Option<char> {
    char::from_u32(u32::try_from(code).ok()?)
}

pub fn evaluate(tokens: &[Token]) -> Option<i64> {
    if tokens.is_empty() || tokens.len() > MAX_ARITHMETIC_TOKENS {
        return None;
    }
    let mut parser = Arithmetic { tokens, at: 0 };
    let value = parser.sum()?;
    (parser.at == tokens.len()).then_some(value)
}

struct Arithmetic<'t, 'a> {
    tokens: &'t [Token<'a>],
    at: usize,
}

impl Arithmetic<'_, '_> {
    fn take_operator(&mut self, operators: &[&str]) -> Option<String> {
        let token = self.tokens.get(self.at)?;
        let operator = operators
            .iter()
            .find(|operator| token.text.eq_ignore_ascii_case(operator))?;
        self.at += 1;
        Some((*operator).to_owned())
    }

    fn sum(&mut self) -> Option<i64> {
        let mut value = self.product()?;
        while let Some(operator) = self.take_operator(&["+", "-", "^", "xor", "-bxor"]) {
            let right = self.product()?;
            value = match operator.as_str() {
                "+" => value.checked_add(right)?,
                "-" => value.checked_sub(right)?,
                _ => value ^ right,
            };
        }
        Some(value)
    }

    fn product(&mut self) -> Option<i64> {
        let mut value = self.unit()?;
        while let Some(operator) = self.take_operator(&["*", "/", "\\", "%", "mod"]) {
            let right = self.unit()?;
            value = match operator.as_str() {
                "*" => value.checked_mul(right)?,
                "/" | "\\" => value.checked_div(right)?,
                _ => value.checked_rem(right)?,
            };
        }
        Some(value)
    }

    fn unit(&mut self) -> Option<i64> {
        if self.take_operator(&["-"]).is_some() {
            return self.literal()?.checked_neg();
        }
        self.take_operator(&["+"]);
        self.literal()
    }

    fn literal(&mut self) -> Option<i64> {
        let token = self
            .tokens
            .get(self.at)
            .filter(|token| token.kind == Kind::Number)?;
        self.at += 1;
        parse(&token.text)
    }
}
