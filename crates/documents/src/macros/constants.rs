use super::statements::Token;
use std::collections::HashMap;

const LONGEST_CONSTANT: usize = 8 * 1024;
const COPY_LIMIT: usize = 16 * 1024 * 1024;
const LONGEST_GROUP: usize = 32;
const MODIFIERS: [&str; 7] = [
    "Const", "Public", "Private", "Global", "Let", "Static", "Dim",
];
const CHARACTER_FUNCTIONS: [&str; 4] = ["Chr", "ChrW", "ChrB", "CHAR"];

pub struct Constants {
    known: HashMap<String, String>,
    copied: usize,
}

impl Constants {
    pub fn new() -> Self {
        Self {
            known: HashMap::from([("vbnullstring".to_owned(), String::new())]),
            copied: 0,
        }
    }

    pub fn resolve<'a>(&mut self, tokens: &[Token<'a>]) -> Vec<Token<'a>> {
        let target = assignment_target(tokens);
        let mut resolved = Resolved::default();
        let mut index = 0;
        while let Some(token) = tokens.get(index) {
            let is_target = target.is_some_and(|(at, _)| at == index);
            let is_member = index
                .checked_sub(1)
                .and_then(|before| tokens.get(before))
                .is_some_and(|before| before.is_symbol('.'));
            let length = match tokens.get(index + 1..).unwrap_or_default() {
                [open, close, ..] if open.is_symbol('(') && close.is_symbol(')') => 3,
                [next, ..] if ['(', '.', '='].iter().any(|&mark| next.is_symbol(mark)) => 0,
                _ => 1,
            };
            let constant = match token {
                Token::Word(word) if !is_target && !is_member && length > 0 => self.lookup(word),
                _ => None,
            };
            match constant {
                Some(text) => {
                    resolved.push(Token::Text(text));
                    index += length;
                }
                None => {
                    resolved.push(token.clone());
                    index += 1;
                }
            }
        }
        if let Some((_, name)) = target {
            self.remember(name, &resolved.0);
        }
        resolved.0
    }

    fn lookup(&mut self, name: &str) -> Option<String> {
        let value = self.known.get(&name.to_ascii_lowercase())?;
        self.copied = self.copied.saturating_add(value.len());
        (!self.is_exhausted()).then(|| value.clone())
    }

    pub fn is_exhausted(&self) -> bool {
        self.copied > COPY_LIMIT
    }

    fn remember(&mut self, name: &str, statement: &[Token]) {
        let name = name.to_ascii_lowercase();
        match statement {
            [.., before, Token::Text(value)]
                if before.is_symbol('=') && value.len() <= LONGEST_CONSTANT =>
            {
                self.known.insert(name, value.clone());
            }
            _ => {
                self.known.remove(&name);
            }
        }
    }
}

fn assignment_target<'a>(tokens: &[Token<'a>]) -> Option<(usize, &'a str)> {
    let equals = tokens
        .iter()
        .position(|token| !matches!(token, Token::Word(_)))?;
    if !tokens.get(equals)?.is_symbol('=') {
        return None;
    }
    tokens
        .iter()
        .enumerate()
        .take(equals)
        .find_map(|(index, token)| match token {
            Token::Word(word) if !token.is_any_word(&MODIFIERS) => Some((index, *word)),
            _ => None,
        })
}

#[derive(Default)]
struct Resolved<'a>(Vec<Token<'a>>);

impl<'a> Resolved<'a> {
    fn push(&mut self, token: Token<'a>) {
        match token {
            Token::Text(text) => self.push_text(text),
            Token::Symbol(')') => self.close_group(),
            _ => self.0.push(token),
        }
    }

    fn push_text(&mut self, text: String) {
        if let [.., Token::Text(earlier), Token::Symbol('&' | '+')] = self.0.as_mut_slice()
            && earlier.len() + text.len() <= LONGEST_CONSTANT
        {
            earlier.push_str(&text);
            self.0.pop();
        } else {
            self.0.push(Token::Text(text));
        }
    }

    fn close_group(&mut self) {
        match self.evaluate_group() {
            Some((start, Token::Text(text))) => {
                self.0.truncate(start);
                self.drop_library_prefix();
                self.push_text(text);
            }
            Some((start, value)) => {
                self.0.truncate(start);
                self.0.push(value);
            }
            None => self.0.push(Token::Symbol(')')),
        }
    }

    fn evaluate_group(&self) -> Option<(usize, Token<'a>)> {
        let length = self
            .0
            .iter()
            .rev()
            .take(LONGEST_GROUP)
            .position(|token| token.is_symbol('('))?;
        let open = self.0.len() - length - 1;
        let content = self.0.get(open + 1..)?;
        let before = open.checked_sub(1).and_then(|index| self.0.get(index));
        match (before, content) {
            (Some(Token::Word(_)), [Token::Text(text)]) => {
                let function = before?;
                let start = open - 1;
                if function.is_word("StrReverse") {
                    return Some((start, Token::Text(text.chars().rev().collect())));
                }
                function
                    .is_any_word(&["CStr", "Trim", "LCase", "UCase"])
                    .then(|| (start, Token::Text(text.clone())))
            }
            (Some(function @ Token::Word(_)), numbers) => {
                if !function.is_any_word(&CHARACTER_FUNCTIONS) {
                    return None;
                }
                let character = char::from_u32(u32::try_from(evaluate(numbers)?).ok()?)?;
                Some((open - 1, Token::Text(character.to_string())))
            }
            (_, [Token::Text(text)]) => Some((open, Token::Text(text.clone()))),
            (_, numbers) => Some((open, Token::Number(evaluate(numbers)?))),
        }
    }

    fn drop_library_prefix(&mut self) {
        if let [.., library, dot] = self.0.as_slice()
            && dot.is_symbol('.')
            && library.is_any_word(&["VBA", "Strings"])
        {
            self.0.truncate(self.0.len() - 2);
        }
    }
}

fn evaluate(tokens: &[Token]) -> Option<i64> {
    let mut total = 0_i64;
    let mut term: Option<i64> = None;
    let mut operator = '+';
    for token in tokens {
        match (token, term) {
            (Token::Number(number), None) => {
                term = Some(if operator == '-' {
                    number.checked_neg()?
                } else {
                    *number
                });
            }
            (Token::Number(number), Some(left)) if operator == '*' => {
                term = Some(left.checked_mul(*number)?);
                operator = '+';
            }
            (Token::Symbol('*'), Some(_)) => operator = '*',
            (Token::Symbol(sign @ ('+' | '-')), _) if operator != '*' => {
                total = total.checked_add(term.take().unwrap_or(0))?;
                operator = *sign;
            }
            _ => return None,
        }
    }
    total.checked_add(term?)
}
