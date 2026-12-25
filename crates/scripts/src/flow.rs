use crate::budget::Budget;
use crate::names::{ByScope, CLOSE_MARK, Name, OPEN_MARK};
use std::collections::HashMap;
use std::rc::Rc;

const MAX_LINE: usize = 512 * 1024;
const MAX_OBJECT_NAME: usize = 4_096;
const MAX_NAMES_READ: usize = 64;
const MAX_ALIASES: usize = 4;
const MAX_RUNS: usize = 16;
const LARGE_PROGRAM_FUNCTIONS: usize = 300;
const MAX_DISTANCE_IN_LARGE_PROGRAMS: usize = 50_000;
const MAX_FUNCTIONS: usize = 50_000;
const MAX_FILES: usize = 10_000;
const MAX_FILE_TEXT: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Downloaded,
    Decoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub layer: usize,
    pub at: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub origin: Origin,
    pub place: Place,
    pub is_passed_on: bool,
}

impl Entry {
    const fn passed_on(self) -> Self {
        Self {
            is_passed_on: true,
            ..self
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    Content,
    File,
    Folder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Taint {
    entry: Entry,
    holds: Holds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Shell,
    Application,
    Http,
    Stream,
    FileSystem,
    ChildProcess,
    Process,
    ScriptControl,
    VirtualMachine,
    Unnamed,
}

impl ObjectKind {
    pub fn named_in(line: &str) -> Option<Self> {
        const NAMES: &[(&str, ObjectKind)] = &[
            ("wscript.shell", ObjectKind::Shell),
            ("shell.application", ObjectKind::Application),
            ("xmlhttp", ObjectKind::Http),
            ("winhttprequest", ObjectKind::Http),
            ("adodb.stream", ObjectKind::Stream),
            ("filesystemobject", ObjectKind::FileSystem),
            ("child_process", ObjectKind::ChildProcess),
            ("win32_process", ObjectKind::Process),
            ("scriptcontrol", ObjectKind::ScriptControl),
        ];
        let may_name_an_object = line.len() <= MAX_OBJECT_NAME && line.contains(['.', '_']);
        if !may_name_an_object {
            return None;
        }
        let line = line.to_ascii_lowercase();
        NAMES
            .iter()
            .find(|(name, _)| line.contains(name))
            .map(|(_, kind)| *kind)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Operand {
    pub line: String,
    pub entry: Option<Entry>,
    pub kind: Option<ObjectKind>,
}

impl Operand {
    pub fn text(line: impl Into<String>) -> Self {
        Self {
            line: line.into(),
            entry: None,
            kind: None,
        }
    }

    pub fn entering(entry: Entry) -> Self {
        Self {
            entry: Some(entry),
            ..Self::default()
        }
    }

    pub fn or_entering(mut self, entry: Option<Entry>) -> Self {
        self.entry = self.entry.or(entry);
        self
    }

    pub fn push(&mut self, text: &str) {
        if self.line.len() + text.len() <= MAX_LINE {
            self.line.push_str(text);
        }
    }

    pub fn push_name(&mut self, name: &Name) {
        if self.line.len() <= MAX_LINE {
            name.write_mark(&mut self.line);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.push(&other.line);
        self.entry = self.entry.or(other.entry);
        self.kind = self.kind.or(other.kind);
    }

    pub fn is_given(&self) -> bool {
        self.entry.is_some() || !self.line.is_empty()
    }

    pub fn is_constant(&self) -> bool {
        !self.line.is_empty() && !self.line.contains(OPEN_MARK)
    }

    pub fn names(&self) -> impl Iterator<Item = Name> {
        self.line
            .split(OPEN_MARK)
            .skip(1)
            .take(MAX_NAMES_READ)
            .filter_map(|part| part.split(CLOSE_MARK).next())
            .filter_map(Name::from_mark)
    }

    pub fn only_name(&self) -> Option<Name> {
        let mark = self
            .line
            .strip_prefix(OPEN_MARK)?
            .strip_suffix(CLOSE_MARK)?;
        (!mark.contains(OPEN_MARK))
            .then(|| Name::from_mark(mark))
            .flatten()
    }

    fn is_path(&self) -> bool {
        self.line.contains(['\\', '/']) && !self.line.contains("://")
    }

    pub fn path_identity(&self) -> Option<Name> {
        let line = self.line.trim_matches(['"', '\'', ' ', '\t', '(', ')']);
        let tail = line.rsplit(['\\', '/']).next().unwrap_or(line);
        let last_mark = tail.rfind(OPEN_MARK).and_then(|start| {
            let mark = tail.get(start + OPEN_MARK.len_utf8()..)?;
            let (mark, rest) = mark.split_once(CLOSE_MARK)?;
            let is_name = rest.is_empty() || rest.starts_with(['.', '"', '\'']);
            Some((Name::from_mark(mark)?, is_name))
        });
        match last_mark {
            Some((name, true)) => Some(name),
            Some((_, false)) => {
                let after = tail.rsplit(CLOSE_MARK).next()?;
                Name::file(after)
            }
            None => Name::file(tail),
        }
    }
}

#[derive(Debug, Default)]
struct Function {
    parameters: Vec<Name>,
    arguments: HashMap<usize, Taint>,
    returns: Option<Entry>,
    saves: HashMap<usize, Entry>,
    runs: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
pub struct Run {
    pub entry: Entry,
    pub place: Place,
}

#[derive(Debug)]
pub struct Flow {
    budget: Rc<Budget>,
    taints: ByScope<Taint>,
    aliases: ByScope<Name>,
    objects: ByScope<ObjectKind>,
    files: HashMap<String, Taint>,
    texts: HashMap<String, String>,
    functions: HashMap<String, Function>,
    runs: Vec<Run>,
}

impl Flow {
    pub fn new(budget: Rc<Budget>) -> Self {
        Self {
            budget,
            taints: ByScope::default(),
            aliases: ByScope::default(),
            objects: ByScope::default(),
            files: HashMap::new(),
            texts: HashMap::new(),
            functions: HashMap::new(),
            runs: Vec::new(),
        }
    }

    pub fn runs(&self) -> impl Iterator<Item = &Run> {
        self.runs
            .iter()
            .filter(|run| self.are_related(run.entry, run.place))
    }

    pub fn forget_variables(&mut self) {
        self.taints.clear();
        self.aliases.clear();
        self.objects.clear();
    }

    pub fn close_scope(&mut self, scope: u32) {
        self.taints.forget_scope(scope);
        self.aliases.forget_scope(scope);
        self.objects.forget_scope(scope);
    }

    pub fn functions_matter(&self) -> bool {
        self.functions.values().any(|function| {
            function.returns.is_some()
                || !function.saves.is_empty()
                || !function.runs.is_empty()
                || !function.arguments.is_empty()
        })
    }

    pub fn define(&mut self, function: &str, parameters: Vec<Name>) {
        if self.functions.len() >= MAX_FUNCTIONS && !self.functions.contains_key(function) {
            self.budget.stop();
            return;
        }
        let known = self.functions.entry(function.to_owned()).or_default();
        known.parameters = parameters;
        let arrivals: Vec<(Name, Taint)> = known
            .arguments
            .iter()
            .filter_map(|(index, taint)| Some((known.parameters.get(*index)?.clone(), *taint)))
            .collect();
        for (parameter, taint) in arrivals {
            self.taint(&parameter, taint);
        }
    }

    pub fn is_defined(&self, function: &str) -> bool {
        self.functions.contains_key(function)
    }

    pub fn parameter_position(&self, function: &str, parameter: &str) -> Option<usize> {
        self.functions
            .get(function)?
            .parameters
            .iter()
            .position(|name| matches!(name, Name::Variable { name, .. } if name == parameter))
    }

    pub fn call(
        &mut self,
        function: &str,
        arguments: &[(usize, Operand)],
        place: Place,
    ) -> Option<Entry> {
        let taints: Vec<Option<Taint>> = arguments
            .iter()
            .map(|(_, argument)| self.taint_of(argument))
            .collect();
        let known = self.functions.get_mut(function)?;
        let mut saved = Vec::new();
        let mut ran = Vec::new();
        for ((index, argument), taint) in arguments.iter().zip(&taints) {
            if let Some(entry) = known.saves.get(index) {
                saved.push((argument, *entry));
            }
            if let Some(taint) = taint {
                let arrives = Taint {
                    entry: taint.entry.passed_on(),
                    ..*taint
                };
                known.arguments.insert(*index, arrives);
                if known.runs.contains(index) {
                    ran.push(taint.entry.passed_on());
                }
            }
        }
        let returns = known.returns.map(Entry::passed_on);
        for (argument, entry) in saved {
            self.store(argument, entry.passed_on());
        }
        for entry in ran {
            self.record(entry, place);
        }
        returns
    }

    pub fn return_value(&mut self, function: Option<&str>, value: &Operand) {
        if let Some(taint) = self.taint_of(value)
            && let Some(function) = function.and_then(|name| self.functions.get_mut(name))
        {
            function.returns.get_or_insert(taint.entry);
        }
    }

    fn taint(&mut self, name: &Name, taint: Taint) {
        match name {
            Name::Variable { scope, name } => self.taints.insert(*scope, name, taint),
            Name::File(file) => {
                if self.files.len() < MAX_FILES {
                    self.files.insert(file.clone(), taint);
                } else {
                    self.budget.stop();
                }
            }
        }
    }

    pub fn taint_content(&mut self, name: &Name, entry: Entry) {
        let holds = Holds::Content;
        self.taint(name, Taint { entry, holds });
    }

    fn alias(&self, name: &Name) -> Option<&Name> {
        match name {
            Name::Variable { scope, name } => self.aliases.get(*scope, name),
            Name::File(_) => None,
        }
    }

    fn known_as(&self, name: &Name) -> Vec<Name> {
        let mut names = vec![name.clone()];
        while names.len() <= MAX_ALIASES
            && let Some(alias) = names.last().and_then(|last| self.alias(last))
        {
            names.push(alias.clone());
        }
        names
    }

    fn taint_of_name(&self, name: &Name) -> Option<Taint> {
        self.known_as(name).iter().find_map(|name| match name {
            Name::Variable { scope, name } => self.taints.get(*scope, name).copied(),
            Name::File(file) => self.files.get(file).copied(),
        })
    }

    fn taint_of(&self, operand: &Operand) -> Option<Taint> {
        if let Some(entry) = operand.entry {
            let holds = Holds::Content;
            return Some(Taint { entry, holds });
        }
        if self.taints.is_empty() && self.files.is_empty() {
            return None;
        }
        let is_path = operand.is_path();
        let of_file = || {
            operand
                .path_identity()
                .and_then(|name| self.taint_of_name(&name))
        };
        operand
            .names()
            .filter_map(|name| self.taint_of_name(&name))
            .find(|taint| !(is_path && taint.holds == Holds::Content))
            .or_else(of_file)
    }

    pub fn entry_of(&self, operand: &Operand) -> Option<Entry> {
        self.taint_of(operand).map(|taint| taint.entry)
    }

    pub fn content_of(&self, operand: &Operand) -> Option<Entry> {
        self.taint_of(operand)
            .filter(|taint| taint.holds == Holds::Content)
            .map(|taint| taint.entry)
    }

    pub fn assign(&mut self, target: &Name, value: &Operand) {
        let Name::Variable { scope, name } = target else {
            return;
        };
        match value.kind.or_else(|| self.kind_of(value)) {
            Some(kind) => self.objects.insert(*scope, name, kind),
            None => self.objects.remove(*scope, name),
        }
        let taint = self.taint_of(value);
        self.aliases.remove(*scope, name);
        match taint {
            Some(taint) => self.taints.insert(*scope, name, taint),
            None => {
                self.taints.remove(*scope, name);
                if let Some(identity) = value.path_identity().filter(|identity| identity != target)
                {
                    self.aliases.insert(*scope, name, identity);
                }
            }
        }
    }

    pub fn absorb(&mut self, target: &Name, value: &Operand) {
        if let Some(taint) = self.taint_of(value) {
            for name in self.known_as(target) {
                self.taint(&name, taint);
            }
        }
    }

    pub fn kind_of(&self, operand: &Operand) -> Option<ObjectKind> {
        operand.kind.or_else(|| match operand.names().next()? {
            Name::Variable { scope, name } => self.objects.get(scope, &name).copied(),
            Name::File(_) => None,
        })
    }

    pub fn store(&mut self, file: &Operand, entry: Entry) {
        self.put(file, entry, Holds::File);
    }

    pub fn unpack(&mut self, folder: &Operand, archive: &Operand) {
        if let Some(taint) = self.taint_of(archive) {
            self.put(folder, taint.entry, Holds::Folder);
        }
    }

    fn put(&mut self, target: &Operand, entry: Entry, holds: Holds) {
        if let Some(identity) = target.path_identity() {
            for name in self.known_as(&identity) {
                self.taint(&name, Taint { entry, holds });
            }
        }
    }

    pub fn note_save(&mut self, function: Option<&str>, file: &Operand, entry: Entry) {
        let position = file
            .path_identity()
            .and_then(|identity| self.parameter_of(function, &identity));
        if let Some(position) = position
            && let Some(function) = function.and_then(|name| self.functions.get_mut(name))
        {
            function.saves.insert(position, entry);
        }
    }

    fn parameter_of(&self, function: Option<&str>, name: &Name) -> Option<usize> {
        let parameters = &self.functions.get(function?)?.parameters;
        self.known_as(name)
            .iter()
            .find_map(|name| parameters.iter().position(|parameter| parameter == name))
    }

    pub fn write_text(&mut self, file: &Operand, text: &str, appends: bool) {
        let Some(identity) = file.path_identity() else {
            return;
        };
        let Some(Name::File(file)) = self
            .known_as(&identity)
            .into_iter()
            .find(|name| matches!(name, Name::File(_)))
        else {
            return;
        };
        if self.texts.len() >= MAX_FILES && !self.texts.contains_key(&file) {
            self.budget.stop();
            return;
        }
        let written = self.texts.entry(file).or_default();
        if !appends {
            written.clear();
        }
        if written.len() + text.len() < MAX_FILE_TEXT {
            written.push_str(text);
            written.push('\n');
        } else {
            self.budget.stop();
        }
    }

    pub fn take_text(&mut self, file: &Operand) -> Option<(String, String)> {
        let identity = file.path_identity()?;
        self.known_as(&identity).into_iter().find_map(|name| {
            let Name::File(file) = name else {
                return None;
            };
            let text = self.texts.remove(&file)?;
            Some((file, text))
        })
    }

    pub fn run_program(&mut self, function: Option<&str>, program: &Operand, place: Place) {
        let identity = program.path_identity();
        let is_file = |taint: &Taint| taint.holds != Holds::Folder;
        let taint = program
            .entry
            .or_else(|| {
                let taint = self.taint_of_name(identity.as_ref()?)?;
                is_file(&taint).then_some(taint.entry)
            })
            .or_else(|| self.unpacked_folder_of(program));
        self.finish_run(function, identity.as_ref(), taint, place);
    }

    pub fn only_passes_data(&self, program: &Operand) -> bool {
        let Some((command, arguments)) = program.line.split_once([' ', '\t']) else {
            return false;
        };
        let is_named = !command.is_empty()
            && !command.contains([OPEN_MARK, '"', '\''])
            && (command.ends_with(".exe") || !command.contains(['\\', '/']));
        let is_explained_by_names = || {
            Operand::text(arguments)
                .names()
                .any(|name| self.taint_of_name(&name).is_some())
        };
        is_named && (program.entry.is_none() || is_explained_by_names())
    }

    fn unpacked_folder_of(&self, program: &Operand) -> Option<Entry> {
        if self.taints.is_empty() && self.files.is_empty() {
            return None;
        }
        let (folders, _) = program.line.rsplit_once(['\\', '/'])?;
        folders
            .split(['\\', '/'])
            .take(MAX_NAMES_READ)
            .filter_map(|folder| Operand::text(folder).path_identity())
            .filter_map(|folder| self.taint_of_name(&folder))
            .find(|taint| taint.holds == Holds::Folder)
            .map(|taint| taint.entry)
    }

    pub fn run_code(&mut self, function: Option<&str>, code: &Operand, place: Place) {
        let entry = self.entry_of(code);
        let name = code.names().next().or_else(|| code.path_identity());
        self.finish_run(function, name.as_ref(), entry, place);
    }

    fn finish_run(
        &mut self,
        function: Option<&str>,
        name: Option<&Name>,
        entry: Option<Entry>,
        place: Place,
    ) {
        if let Some(entry) = entry {
            self.record(entry, place);
            return;
        }
        let position = name.and_then(|name| self.parameter_of(function, name));
        if let Some(position) = position
            && let Some(function) = function.and_then(|name| self.functions.get_mut(name))
            && !function.runs.contains(&position)
        {
            function.runs.push(position);
        }
    }

    pub fn record(&mut self, entry: Entry, place: Place) {
        let is_known = self.runs.iter().any(|run| run.place == place);
        if !is_known && self.runs.len() < MAX_RUNS && self.are_related(entry, place) {
            self.runs.push(Run { entry, place });
        }
    }

    fn are_related(&self, entry: Entry, run: Place) -> bool {
        !entry.is_passed_on
            || self.functions.len() < LARGE_PROGRAM_FUNCTIONS
            || entry.place.layer != run.layer
            || entry.place.at.abs_diff(run.at) <= MAX_DISTANCE_IN_LARGE_PROGRAMS
    }
}
