use crate::budget::Budget;
use crate::keywords;
use crate::names::{ByScope, Scopes};
use crate::token::{Dialect, Kind, PIECE_SEPARATOR, Token};
use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

pub const MAX_TEXT: usize = 8_000_000;
const MIN_ASSEMBLED_TEXT: usize = 48;
const FILTER_WORDS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Technique {
    CharacterCodes,
    EscapedCharacters,
    ReversedText,
    ReplacedText,
    ReorderedText,
    SplitWords,
    NoiseInsideWords,
    VariableSlices,
    Base64,
    Hexadecimal,
    Compressed,
    Xor,
    PackedJavaScript,
    SymbolsOnly,
    EncodedCommand,
    AssembledText,
}

impl Technique {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CharacterCodes => "Text written as character codes",
            Self::EscapedCharacters => "Letters written as escape codes",
            Self::ReversedText => "Text stored backwards",
            Self::ReplacedText => "Text hidden behind find and replace",
            Self::ReorderedText => "Text stored in pieces out of order",
            Self::SplitWords => "Words split into pieces",
            Self::NoiseInsideWords => "Extra characters inside words",
            Self::VariableSlices => "Words built from slices of variables",
            Self::Base64 => "Base64",
            Self::Hexadecimal => "Hexadecimal",
            Self::Compressed => "Compressed data",
            Self::Xor => "XOR encryption",
            Self::PackedJavaScript => "Packed JavaScript",
            Self::SymbolsOnly => "JavaScript written only with symbols",
            Self::EncodedCommand => "Encoded PowerShell command",
            Self::AssembledText => "Code put together while running",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Constant {
    pub kind: Kind,
    pub text: String,
    pub hidden_letters: usize,
    pub at: usize,
    pub appended: usize,
}

#[derive(Debug, Clone)]
pub struct Decoded {
    pub technique: Technique,
    pub bytes: Vec<u8>,
    pub at: usize,
}

pub struct Memory {
    pub dialect: Dialect,
    pub scopes: Scopes,
    pub techniques: BTreeSet<Technique>,
    pub decoded: Vec<Decoded>,
    constants: ByScope<Constant>,
    assembled: Vec<Constant>,
    maybe_known: Vec<u64>,
    counters: HashSet<String>,
    budget: Rc<Budget>,
}

const POWERSHELL_CONSTANTS: &[(&str, &str)] = &[
    ("env:comspec", r"C:\Windows\system32\cmd.exe"),
    ("env:windir", r"C:\Windows"),
    ("env:systemroot", r"C:\Windows"),
    ("env:public", r"C:\Users\Public"),
    ("pshome", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
    ("shellid", "Microsoft.PowerShell"),
    ("verbosepreference", "SilentlyContinue"),
];

impl Memory {
    pub fn new(dialect: Dialect, budget: Rc<Budget>) -> Self {
        let mut memory = Self {
            dialect,
            scopes: Scopes::new(dialect),
            techniques: BTreeSet::new(),
            decoded: Vec::new(),
            constants: ByScope::default(),
            assembled: Vec::new(),
            maybe_known: vec![0; FILTER_WORDS],
            counters: HashSet::new(),
            budget,
        };
        if dialect == Dialect::PowerShell {
            for (name, value) in POWERSHELL_CONSTANTS {
                memory.remember(0, name, &Token::new(Kind::Text, *value, 0, false));
            }
        }
        memory
    }

    pub fn charge(&self, work: usize) -> bool {
        self.budget.charge(work)
    }

    pub fn fits(&self, size: usize) -> bool {
        if size > MAX_TEXT {
            self.budget.stop();
        }
        size <= MAX_TEXT
    }

    fn fingerprint(name: &str) -> usize {
        name.bytes().fold(0x811c_9dc5_usize, |hash, byte| {
            (hash ^ usize::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0193)
        })
    }

    fn may_know(&self, name: &str) -> bool {
        let hash = Self::fingerprint(name);
        self.maybe_known
            .get((hash / 64) % FILTER_WORDS)
            .is_some_and(|bits| bits & (1 << (hash % 64)) != 0)
    }

    pub fn constant(&self, word: &str) -> Option<&Constant> {
        if self.constants.is_empty() || !self.may_know(word) {
            return None;
        }
        let scope = self.scopes.scope_of(word);
        if self.dialect == Dialect::VbScript {
            self.constants.get(scope, &word.to_ascii_lowercase())
        } else {
            self.constants.get(scope, word)
        }
    }

    pub fn leave_unresolved(&mut self, counters: HashSet<String>) {
        self.counters = counters;
    }

    pub fn is_counter(&self, name: &str) -> bool {
        self.counters.contains(name) || self.counters.contains(&name.to_ascii_lowercase())
    }

    pub fn remember(&mut self, scope: u32, name: &str, value: &Token) {
        if value.kind == Kind::Number && self.is_counter(name) {
            self.constants.remove(scope, name);
            return;
        }
        if !self.fits(value.text.len()) || !self.charge(value.text.len()) {
            self.constants.remove(scope, name);
            return;
        }
        let hash = Self::fingerprint(name);
        if let Some(bits) = self.maybe_known.get_mut((hash / 64) % FILTER_WORDS) {
            *bits |= 1 << (hash % 64);
        }
        self.constants.insert(
            scope,
            name,
            Constant {
                kind: value.kind,
                text: value.text.to_string(),
                hidden_letters: value.hidden_letters,
                at: value.at,
                appended: 0,
            },
        );
    }

    pub fn append(&mut self, scope: u32, name: &str, value: &Token) {
        let size = self
            .constants
            .get(scope, name)
            .map_or(0, |constant| constant.text.len() + value.text.len());
        if !self.charge(value.text.len()) || !self.fits(size) {
            self.constants.remove(scope, name);
            return;
        }
        let Some(constant) = self.constants.get_mut(scope, name) else {
            return;
        };
        if constant.kind == Kind::Pieces {
            constant.text.push(PIECE_SEPARATOR);
        } else if let Some(letters) = keywords::split_across(&constant.text, &value.text) {
            constant.hidden_letters += letters;
            self.techniques.insert(Technique::SplitWords);
        }
        constant.text.push_str(&value.text);
        constant.hidden_letters += value.hidden_letters;
        constant.appended += 1;
    }

    pub fn reverse(&mut self, name: &str) {
        let scope = self.scopes.scope_of(name);
        if let Some(constant) = self.constants.get_mut(scope, name)
            && constant.kind == Kind::Pieces
        {
            let reversed: Vec<&str> = constant.text.rsplit(PIECE_SEPARATOR).collect();
            constant.text = reversed.join(&PIECE_SEPARATOR.to_string());
        }
    }

    pub fn forget(&mut self, scope: u32, name: &str) {
        self.constants.remove(scope, name);
    }

    pub fn close_scope(&mut self) -> Option<u32> {
        let scope = self.scopes.close()?;
        let forgotten = self.constants.forget_scope(scope);
        self.assembled
            .extend(forgotten.into_iter().filter(Constant::is_assembled));
        Some(scope)
    }

    pub fn take_assembled(&mut self) -> Vec<Constant> {
        let mut assembled = std::mem::take(&mut self.assembled);
        assembled.extend(
            self.constants
                .values()
                .filter(|constant| constant.is_assembled())
                .cloned(),
        );
        assembled.sort_by_key(|constant| constant.at);
        assembled
    }
}

impl Constant {
    const fn is_assembled(&self) -> bool {
        self.appended > 0 && self.text.len() >= MIN_ASSEMBLED_TEXT
    }
}
