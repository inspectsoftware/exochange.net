mod calls;
mod numbers;
mod powershell;
mod strings;

pub use numbers::parse as parse_number;
pub use strings::unescape_percent;

use crate::keywords;
use crate::lexers::TABLE_START;
use crate::memory::{Memory, Technique};
use crate::token::{Dialect, Kind, PIECE_SEPARATOR, Token, count_letters};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Group,
    List,
    Arguments,
    Index,
    Block,
}

#[derive(Debug, Clone, Copy)]
struct Open {
    index: usize,
    role: Role,
}

#[derive(Debug)]
pub struct Folder<'a> {
    dialect: Dialect,
    tokens: Vec<Token<'a>>,
    opens: Vec<Open>,
}

const MAX_STATEMENT_TOKENS: usize = 20_000;
const MIN_REVEALED_LETTERS: usize = 4;

const JAVASCRIPT_KEYWORDS: &[&str] = &[
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "delete",
    "void",
    "throw",
    "new",
    "do",
    "else",
    "await",
    "yield",
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "var",
    "let",
    "const",
    "function",
    "instanceof",
];

const VBSCRIPT_KEYWORDS: &[&str] = &[
    "if",
    "then",
    "elseif",
    "while",
    "until",
    "to",
    "case",
    "and",
    "or",
    "not",
    "is",
    "mod",
    "set",
    "call",
    "in",
    "step",
    "xor",
    "execute",
    "executeglobal",
];

const LIST_CALLS: &[&str] = &["array", "fromcharcode", "fromcodepoint"];

impl<'a> Folder<'a> {
    pub const fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            tokens: Vec::new(),
            opens: Vec::new(),
        }
    }

    pub fn tokens(&self) -> &[Token<'a>] {
        &self.tokens
    }

    pub fn clear(&mut self) {
        self.tokens.clear();
        self.opens.clear();
    }

    pub fn ends_statement(&self, token: &Token) -> bool {
        let is_boundary =
            token.kind == Kind::Break || matches!(token.symbol(), Some(";" | "{" | "}"));
        if self.tokens.len() >= MAX_STATEMENT_TOKENS {
            return true;
        }
        if self.dialect != Dialect::PowerShell {
            return is_boundary;
        }
        let continues_pipeline = token.kind == Kind::Break
            && self.tokens.last().is_some_and(|last| {
                matches!(
                    last.symbol(),
                    Some("|" | "," | "+" | "=" | "&&" | "||" | ".")
                )
            });
        is_boundary
            && self.opens.is_empty()
            && !continues_pipeline
            && !(token.is_symbol("{") && self.pipes_a_list())
    }

    fn pipes_a_list(&self) -> bool {
        let (Some(list), Some(pipe), Some(command)) = (self.back(3), self.back(2), self.back(1))
        else {
            return false;
        };
        list.kind == Kind::Pieces && pipe.is_symbol("|") && powershell::maps_each(command)
    }

    pub fn push(&mut self, mut token: Token<'a>, memory: &mut Memory) {
        if token.is_symbol(TABLE_START) {
            token.text = Cow::Borrowed("{");
        }
        self.settle(Some(&token), memory);
        if token.kind == Kind::Break || matches!(token.symbol(), Some(";" | "}")) {
            self.map_pipeline(memory);
        }
        if token.kind == Kind::Break {
            let in_block = self
                .opens
                .last()
                .is_some_and(|open| open.role == Role::Block);
            if in_block {
                self.tokens.push(token);
            }
            return;
        }
        let role = match token.symbol() {
            Some("(") => Some(self.role_of_parenthesis(&token)),
            Some("[") => Some(self.role_of_bracket(&token)),
            Some("{") => Some(Role::Block),
            _ => None,
        };
        let closes = matches!(token.symbol(), Some(")" | "]" | "}"));
        if let Some(role) = role {
            self.opens.push(Open {
                index: self.tokens.len(),
                role,
            });
        }
        self.tokens.push(token);
        if closes && let Some(open) = self.opens.pop() {
            self.close(open, memory);
        }
    }

    pub fn finish(&mut self, memory: &mut Memory) {
        self.settle(None, memory);
        self.map_pipeline(memory);
    }

    fn map_pipeline(&mut self, memory: &Memory) {
        let ends_in_a_block = self.tokens.last().is_some_and(|last| last.is_symbol("}"));
        if self.dialect != Dialect::PowerShell || !ends_in_a_block {
            return;
        }
        let Some(start) = self.start_of_pipeline() else {
            return;
        };
        let pipeline = self.tokens.get(start..).unwrap_or_default();
        let assigns = pipeline
            .iter()
            .any(|token| matches!(token.symbol(), Some("=" | "+=")));
        if !assigns && let Some(mapped) = powershell::map_characters(pipeline, memory) {
            self.replace_from(start, mapped);
        }
    }

    fn start_of_pipeline(&self) -> Option<usize> {
        let mut open_blocks = 0_usize;
        for distance in 1..=powershell::LONGEST_MAPPING + 3 {
            let Some(token) = self.back(distance) else {
                return Some(0);
            };
            let starts_before = token.kind == Kind::Break
                || token.is_word("return")
                || matches!(token.symbol(), Some("=" | ";" | "{" | "("));
            match token.symbol() {
                Some("}") => open_blocks += 1,
                Some("{") if open_blocks > 0 => open_blocks -= 1,
                _ if open_blocks == 0 && starts_before => {
                    return Some(self.tokens.len() + 1 - distance);
                }
                _ => {}
            }
        }
        None
    }

    fn role_of_parenthesis(&self, parenthesis: &Token) -> Role {
        let Some(previous) = self.tokens.last() else {
            return Role::Group;
        };
        if previous.is_one_of(LIST_CALLS) {
            return Role::List;
        }
        let is_call = match self.dialect {
            Dialect::PowerShell => {
                !parenthesis.spaced
                    && (previous.kind == Kind::Word || previous.is_literal())
                    && self.back(2).is_some_and(Token::is_member_access)
            }
            Dialect::JavaScript => {
                (previous.kind == Kind::Word
                    && !JAVASCRIPT_KEYWORDS.contains(&previous.text.as_ref()))
                    || matches!(previous.symbol(), Some(")" | "]"))
            }
            Dialect::VbScript => {
                previous.kind == Kind::Word && !previous.is_one_of(VBSCRIPT_KEYWORDS)
            }
        };
        if is_call {
            Role::Arguments
        } else {
            Role::Group
        }
    }

    fn role_of_bracket(&self, bracket: &Token) -> Role {
        let follows_operand = self
            .tokens
            .last()
            .is_some_and(|previous| match self.dialect {
                Dialect::PowerShell => {
                    let is_member = || self.back(2).is_some_and(Token::is_member_access);
                    !bracket.spaced
                        && (previous.kind == Kind::Variable
                            || (previous.kind == Kind::Word && is_member())
                            || previous.is_literal()
                            || matches!(previous.symbol(), Some(")" | "]")))
                }
                _ => {
                    (previous.kind == Kind::Word
                        && !JAVASCRIPT_KEYWORDS.contains(&previous.text.as_ref()))
                        || matches!(previous.kind, Kind::Text | Kind::Pieces)
                        || matches!(previous.symbol(), Some(")" | "]"))
                }
            });
        if follows_operand {
            Role::Index
        } else {
            Role::List
        }
    }

    fn back(&self, distance: usize) -> Option<&Token<'a>> {
        self.tokens
            .len()
            .checked_sub(distance)
            .and_then(|index| self.tokens.get(index))
    }

    fn merges_lists(&self) -> bool {
        match self.opens.last() {
            Some(open) => {
                open.role == Role::List
                    || (self.dialect == Dialect::PowerShell && open.role != Role::Arguments)
            }
            None => self.dialect == Dialect::PowerShell,
        }
    }

    fn settle(&mut self, next: Option<&Token>, memory: &mut Memory) {
        self.substitute(next, memory);
        let binds_tighter = next.is_some_and(|next| {
            next.is_member_access() || (!next.spaced && matches!(next.symbol(), Some("[" | "(")))
        });
        if binds_tighter || !self.tokens.last().is_some_and(Token::is_literal) {
            return;
        }
        let is_powershell = self.dialect == Dialect::PowerShell;
        if is_powershell {
            self.cast(memory);
        }
        let next_is_comma = next.is_some_and(|next| next.is_symbol(","));
        let formats_next = next.is_some_and(|next| next.is_word("-f"));
        if !(is_powershell && (next_is_comma || formats_next)) {
            self.concatenate(memory);
        }
        if self.merges_lists() {
            self.enumerate(memory);
        }
        if is_powershell && !next_is_comma {
            self.apply_operator(memory);
        }
    }

    fn substitute(&mut self, next: Option<&Token>, memory: &mut Memory) {
        let Some(last) = self.tokens.last() else {
            return;
        };
        let is_name = match self.dialect {
            Dialect::PowerShell => last.kind == Kind::Variable,
            _ => last.kind == Kind::Word,
        };
        if !is_name
            || self.back(2).is_some_and(Token::is_member_access)
            || !self.is_read_before(next)
        {
            return;
        }
        let Some(constant) = memory.constant(&last.text) else {
            return;
        };
        let (kind, size) = (constant.kind, constant.text.len());
        if !memory.charge(size) {
            return;
        }
        let Some(constant) = memory.constant(&last.text) else {
            return;
        };
        let (text, hidden) = (constant.text.clone(), constant.hidden_letters);
        if let Some(last) = self.tokens.last_mut() {
            last.kind = kind;
            last.text = Cow::Owned(text);
            last.hidden_letters = hidden;
        }
    }

    fn is_read_before(&self, next: Option<&Token>) -> bool {
        let is_assigned = next.is_some_and(|next| {
            matches!(next.symbol(), Some("+=" | "++" | "-=" | "*="))
                || (next.is_symbol("=")
                    && (self.dialect != Dialect::VbScript || self.starts_assignment()))
        });
        let is_appended_to = next.is_some_and(|next| matches!(next.symbol(), Some("+" | "&")));
        let appends_to_itself = match (self.back(3), self.back(2), self.back(1)) {
            (Some(target), Some(equals), Some(value)) => {
                is_appended_to
                    && equals.is_symbol("=")
                    && target.kind == value.kind
                    && target.text.eq_ignore_ascii_case(&value.text)
            }
            _ => false,
        };
        let is_label_or_call = self.dialect != Dialect::PowerShell
            && next.is_some_and(|next| matches!(next.symbol(), Some("(" | ":" | "=>")));
        let is_reversed_in_place = self.dialect == Dialect::PowerShell
            && self.back(3).is_some_and(|name| name.is_word("reverse"))
            && self.back(4).is_some_and(|access| access.is_symbol("::"));
        let is_declared = self
            .back(2)
            .is_some_and(|previous| previous.is_one_of(&["function", "var", "let", "dim", "sub"]))
            || (self.dialect == Dialect::JavaScript
                && self.tokens.len() == 1
                && next.is_some_and(|next| next.is_symbol(",")));
        !(is_assigned || appends_to_itself || is_label_or_call || is_reversed_in_place)
            && !is_declared
    }

    fn starts_assignment(&self) -> bool {
        self.tokens.len() == 1
            || (self.tokens.len() == 2
                && self
                    .tokens
                    .first()
                    .is_some_and(|first| first.is_word("set")))
    }

    fn concatenate(&mut self, memory: &mut Memory) {
        let (Some(left), Some(operator), Some(right)) = (self.back(3), self.back(2), self.back(1))
        else {
            return;
        };
        let joins = operator.is_symbol("+")
            || (self.dialect == Dialect::VbScript && operator.is_symbol("&"));
        let has_text = left.kind == Kind::Text || right.kind == Kind::Text;
        let are_simple = |token: &Token| matches!(token.kind, Kind::Text | Kind::Number);
        let is_member = self.back(4).is_some_and(Token::is_member_access);
        if !joins || is_member {
            return;
        }
        if self.dialect == Dialect::PowerShell && left.kind == Kind::Pieces && right.is_literal() {
            self.add_piece(memory);
            return;
        }
        if !has_text || !are_simple(left) || !are_simple(right) {
            return;
        }
        let fits = memory.fits(left.text.len() + right.text.len());
        let split = fits
            .then(|| keywords::split_across(&left.text, &right.text))
            .flatten();
        if split.is_some() {
            memory.techniques.insert(Technique::SplitWords);
        }
        let Some(right) = self.tokens.pop() else {
            return;
        };
        self.tokens.pop();
        let Some(left) = self.tokens.last_mut() else {
            return;
        };
        left.kind = Kind::Text;
        left.hidden_letters += right.hidden_letters + split.unwrap_or(0);
        if fits {
            left.text.to_mut().push_str(&right.text);
        }
    }

    fn enumerate(&mut self, memory: &Memory) {
        let (Some(left), Some(comma), Some(right)) = (self.back(3), self.back(2), self.back(1))
        else {
            return;
        };
        let is_list = comma.is_symbol(",") && left.is_literal() && right.is_literal();
        if is_list && right.kind != Kind::Pieces {
            self.add_piece(memory);
        }
    }

    fn add_piece(&mut self, memory: &Memory) {
        let (Some(left), Some(right)) = (self.back(3), self.back(1)) else {
            return;
        };
        let fits = memory.fits(left.text.len() + right.text.len());
        let Some(right) = self.tokens.pop() else {
            return;
        };
        self.tokens.pop();
        let Some(left) = self.tokens.last_mut() else {
            return;
        };
        left.kind = Kind::Pieces;
        left.hidden_letters += right.hidden_letters;
        if fits {
            let text = left.text.to_mut();
            text.push(PIECE_SEPARATOR);
            text.push_str(&right.text);
        }
    }

    fn close(&mut self, open: Open, memory: &mut Memory) {
        match open.role {
            Role::Group => self.close_group(open.index, memory),
            Role::List
                if self
                    .tokens
                    .get(open.index)
                    .is_some_and(|open| open.is_symbol("[")) =>
            {
                self.close_list(open.index);
            }
            Role::List | Role::Arguments => self.close_call(open.index, memory),
            Role::Index => self.close_index(open.index, memory),
            Role::Block => {}
        }
    }

    fn inside(&self, open: usize) -> &[Token<'a>] {
        self.tokens
            .get(open + 1..self.tokens.len().saturating_sub(1))
            .unwrap_or_default()
    }

    fn close_group(&mut self, open: usize, memory: &Memory) {
        if self.dialect == Dialect::PowerShell
            && let Some(mapped) = powershell::map_characters(self.inside(open), memory)
        {
            self.replace_from(open, mapped);
            return;
        }
        if let [only] = self.inside(open)
            && only.is_literal()
        {
            let only = only.clone();
            self.replace_from(open, only);
        }
    }

    fn close_list(&mut self, open: usize) {
        if let [only] = self.inside(open)
            && only.is_literal()
        {
            let mut list = only.clone();
            list.kind = Kind::Pieces;
            self.replace_from(open, list);
        }
    }

    fn close_call(&mut self, open: usize, memory: &mut Memory) {
        let folded = match self.dialect {
            Dialect::PowerShell => powershell::evaluate_call(&self.tokens, open, memory),
            Dialect::JavaScript | Dialect::VbScript => {
                calls::evaluate(self.dialect, &self.tokens, open, memory)
            }
        };
        if let Some((start, token)) = folded {
            self.replace_from(start, token);
        }
    }

    fn close_index(&mut self, open: usize, memory: &mut Memory) {
        if self.dialect == Dialect::JavaScript
            && let [only] = self.inside(open)
            && only.kind == Kind::Text
            && !only.text.is_empty()
            && only
                .text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$')
            && !only.text.starts_with(|first: char| first.is_ascii_digit())
        {
            let mut member = only.clone();
            member.kind = Kind::Word;
            member.spaced = false;
            let access = Token::new(Kind::Symbol, ".", member.at, false);
            self.tokens.truncate(open);
            self.tokens.push(access);
            self.tokens.push(member);
            return;
        }
        let Some(target) = open.checked_sub(1).and_then(|index| self.tokens.get(index)) else {
            return;
        };
        if !memory.charge(target.text.len()) {
            return;
        }
        if let Some(picked) = calls::pick(self.dialect, target, self.inside(open)) {
            if picked.was_hidden() && !target.was_hidden() {
                memory.techniques.insert(Technique::ReorderedText);
            }
            self.replace_from(open - 1, picked);
        }
    }

    fn replace_from(&mut self, start: usize, mut token: Token<'a>) {
        if let Some(first) = self.tokens.get(start) {
            token.at = first.at;
            token.spaced = first.spaced;
        }
        self.tokens.truncate(start);
        self.tokens.push(token);
    }
}

fn hidden_letters<'t>(result: &str, sources: impl Iterator<Item = &'t Token<'t>> + Clone) -> usize {
    let inherited: usize = sources.clone().map(|source| source.hidden_letters).sum();
    if keywords::reveals(result, sources.map(|source| source.text.as_ref())) {
        count_letters(result)
            .max(inherited)
            .max(MIN_REVEALED_LETTERS)
    } else {
        inherited
    }
}

fn is_spelled_out(pieces: &Token) -> bool {
    let count = pieces.pieces().count();
    count >= 4 && pieces.text.len() < count * 3
}
