use crate::token::Dialect;
use std::collections::{HashMap, HashSet};

const MAX_FRAMES: usize = 4_000;
const MAX_FRAMES_SEARCHED: usize = 48;
const MAX_FILE_NAME: usize = 260;

pub const OPEN_MARK: char = '\u{e000}';
pub const CLOSE_MARK: char = '\u{e001}';

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Name {
    Variable { scope: u32, name: String },
    File(String),
}

impl Name {
    pub fn global(name: &str) -> Self {
        Self::Variable {
            scope: 0,
            name: name.to_ascii_lowercase(),
        }
    }

    pub fn file(path: &str) -> Option<Self> {
        let path = path.trim_matches(['"', '\'', ' ', '\t', ')', '(']);
        let path = path.split(['?', '#']).next().unwrap_or(path);
        let file = path.rsplit(['\\', '/', ':']).next().unwrap_or(path);
        if file.is_empty() || file.len() > MAX_FILE_NAME || file.contains(['\n', OPEN_MARK, '*']) {
            return None;
        }
        let file = file.to_ascii_lowercase();
        let stem = [".exe", ".com", ".bat", ".cmd"]
            .iter()
            .find_map(|extension| file.strip_suffix(extension))
            .filter(|stem| !stem.is_empty())
            .unwrap_or(&file);
        Some(Self::File(stem.to_owned()))
    }

    pub fn write_mark(&self, line: &mut String) {
        if let Self::Variable { scope, name } = self {
            line.push(OPEN_MARK);
            let digits = scope.checked_ilog10().unwrap_or(0);
            for power in (0..=digits).rev() {
                let digit = (scope / 10_u32.pow(power)) % 10;
                line.extend(char::from_digit(digit, 10));
            }
            line.push(':');
            line.push_str(name);
            line.push(CLOSE_MARK);
        }
    }

    pub fn from_mark(mark: &str) -> Option<Self> {
        let (scope, name) = mark.split_once(':')?;
        Some(Self::Variable {
            scope: scope.parse().ok()?,
            name: name.to_owned(),
        })
    }
}

#[derive(Debug)]
pub struct BoundedStack<T> {
    items: Vec<T>,
    skipped: usize,
}

impl<T> BoundedStack<T> {
    pub const fn new() -> Self {
        Self {
            items: Vec::new(),
            skipped: 0,
        }
    }

    pub fn push(&mut self, item: T) {
        if self.items.len() < MAX_FRAMES {
            self.items.push(item);
        } else {
            self.skipped += 1;
        }
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.skipped > 0 {
            self.skipped -= 1;
            return None;
        }
        self.items.pop()
    }

    fn newest(&self) -> impl Iterator<Item = &T> {
        self.items.iter().rev().take(MAX_FRAMES_SEARCHED)
    }

    fn newest_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.items.iter_mut().rev().take(MAX_FRAMES_SEARCHED)
    }
}

#[derive(Debug, Default)]
struct Frame {
    id: u32,
    declared: HashSet<String>,
    function: Option<String>,
    is_function: bool,
}

#[derive(Debug)]
pub struct Scopes {
    dialect: Dialect,
    frames: BoundedStack<Frame>,
    last_id: u32,
}

impl Scopes {
    pub const fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            frames: BoundedStack::new(),
            last_id: 0,
        }
    }

    pub const fn start_after(&mut self, id: u32) {
        self.last_id = id;
    }

    pub fn open_block(&mut self) {
        self.frames.push(Frame::default());
    }

    pub fn open_function(&mut self, function: Option<String>, parameters: &[String]) {
        self.last_id = self.last_id.saturating_add(1);
        self.frames.push(Frame {
            id: self.last_id,
            declared: parameters.iter().cloned().collect(),
            function,
            is_function: true,
        });
    }

    pub fn close(&mut self) -> Option<u32> {
        self.frames
            .pop()
            .filter(|frame| frame.is_function && self.dialect == Dialect::JavaScript)
            .map(|frame| frame.id)
    }

    pub fn declare(&mut self, name: &str) {
        if self.dialect == Dialect::JavaScript
            && let Some(frame) = self.innermost_function()
        {
            frame.declared.insert(name.to_owned());
        }
    }

    fn innermost_function(&mut self) -> Option<&mut Frame> {
        self.frames.newest_mut().find(|frame| frame.is_function)
    }

    pub fn current_function(&self) -> Option<&str> {
        self.frames
            .newest()
            .find(|frame| frame.is_function)
            .and_then(|frame| frame.function.as_deref())
    }

    pub fn scope_of(&self, name: &str) -> u32 {
        if self.dialect != Dialect::JavaScript {
            return 0;
        }
        self.frames
            .newest()
            .find(|frame| frame.is_function && frame.declared.contains(name))
            .map_or(0, |frame| frame.id)
    }

    pub fn resolve(&self, name: &str) -> Name {
        let scope = self.scope_of(name);
        let name = if self.dialect == Dialect::JavaScript {
            name.to_owned()
        } else {
            name.to_ascii_lowercase()
        };
        Name::Variable { scope, name }
    }
}

#[derive(Debug)]
pub struct ByScope<T> {
    scopes: HashMap<u32, HashMap<String, T>>,
    count: usize,
}

impl<T> Default for ByScope<T> {
    fn default() -> Self {
        Self {
            scopes: HashMap::new(),
            count: 0,
        }
    }
}

const MAX_NAMES: usize = 200_000;

impl<T> ByScope<T> {
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn get(&self, scope: u32, name: &str) -> Option<&T> {
        self.scopes.get(&scope)?.get(name)
    }

    pub fn get_mut(&mut self, scope: u32, name: &str) -> Option<&mut T> {
        self.scopes.get_mut(&scope)?.get_mut(name)
    }

    pub fn insert(&mut self, scope: u32, name: &str, value: T) {
        if self.count >= MAX_NAMES {
            return;
        }
        let names = self.scopes.entry(scope).or_default();
        if names.insert(name.to_owned(), value).is_none() {
            self.count += 1;
        }
    }

    pub fn remove(&mut self, scope: u32, name: &str) {
        if let Some(names) = self.scopes.get_mut(&scope)
            && names.remove(name).is_some()
        {
            self.count -= 1;
        }
    }

    pub fn forget_scope(&mut self, scope: u32) -> Vec<T> {
        let Some(names) = self.scopes.remove(&scope) else {
            return Vec::new();
        };
        self.count = self.count.saturating_sub(names.len());
        names.into_values().collect()
    }

    pub fn clear(&mut self) {
        self.scopes.clear();
        self.count = 0;
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.scopes.values().flat_map(HashMap::values)
    }
}
