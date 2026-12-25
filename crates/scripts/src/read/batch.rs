use super::view::View;
use crate::commands::{self, Command, interpret, program_name, visible};
use crate::flow::Operand;
use crate::keywords;
use crate::memory::Technique;
use crate::names::{CLOSE_MARK, Name, OPEN_MARK};
use crate::session::Context;
use report::Format;
use std::collections::{HashMap, HashSet};

const MAX_LINE: usize = 32_768;
const MAX_VALUE: usize = 8_192;
const MAX_VARIABLES: usize = 100_000;
const EXPANSION_COST: usize = 8;
const COMMAND_COST: usize = 2_048;
const MAX_BLOCK_DEPTH: usize = 16;
const MAX_LABEL: usize = 128;
const LABEL_LEADS: [char; 5] = [' ', '\t', ',', ';', '='];
const END_OF_FILE: &str = "eof";
const MAX_LABEL_ARGUMENTS: usize = 9;
const MAX_BLOCK_TEXT: usize = 256 * 1024;
const MIN_SLICES_IN_COMMAND: usize = 3;
const MOST_ROUNDS_UNROLLED: usize = 1_000;
const LIST_SEPARATORS: [char; 5] = [' ', '\t', ',', ';', '='];

const KNOWN_VARIABLES: &[(&str, &str)] = &[
    ("comspec", r"C:\Windows\System32\cmd.exe"),
    ("windir", r"C:\Windows"),
    ("systemroot", r"C:\Windows"),
    ("systemdrive", "C:"),
    ("homedrive", "C:"),
    ("public", r"C:\Users\Public"),
    ("programdata", r"C:\ProgramData"),
    ("allusersprofile", r"C:\ProgramData"),
    ("programfiles", r"C:\Program Files"),
    ("programfiles(x86)", r"C:\Program Files (x86)"),
    ("commonprogramfiles", r"C:\Program Files\Common Files"),
    ("os", "Windows_NT"),
    (
        "pathext",
        ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    ),
];

const ENVIRONMENT: &[&str] = &[
    "temp",
    "tmp",
    "appdata",
    "localappdata",
    "userprofile",
    "username",
    "userdomain",
    "computername",
    "path",
    "cd",
    "date",
    "time",
    "random",
    "errorlevel",
    "homepath",
    "processor_architecture",
    "number_of_processors",
    "cmdcmdline",
    "sessionname",
    "logonserver",
];

struct Line<'l> {
    raw: &'l str,
    originals: Option<String>,
    text: String,
    values: Vec<String>,
    slices: usize,
    noise: usize,
}

struct Part {
    text: String,
    is_piped: bool,
    is_conditional: bool,
    output: Option<(String, bool)>,
}

struct Loop<'t> {
    head: &'t str,
    mark: Option<&'t str>,
    list: &'t str,
    body: &'t str,
}

impl<'t> Loop<'t> {
    fn parse(rest: &'t str) -> Option<Self> {
        let lowered = rest.to_ascii_lowercase();
        let list_at = lowered.find(" in ")?;
        let (list_end, separator) = [") do", ")do"].iter().find_map(|end| {
            let found = lowered.get(list_at..)?.find(end)?;
            Some((list_at + found, end.len()))
        })?;
        let head = rest.get(..list_at)?;
        let list = rest.get(list_at + 4..list_end).unwrap_or("").trim();
        Some(Self {
            head,
            mark: last_mark(head),
            list: list.strip_prefix('(').unwrap_or(list).trim(),
            body: rest.get(list_end + separator..).unwrap_or(""),
        })
    }

    fn variable(&self) -> Option<Name> {
        let mark = self.mark?.strip_prefix(OPEN_MARK)?;
        Name::from_mark(mark.strip_suffix(CLOSE_MARK)?)
    }

    fn has_flag(&self, flag: &str) -> bool {
        self.head.to_ascii_lowercase().contains(flag)
    }

    fn rounds(&self) -> Option<Vec<String>> {
        let mut in_quotes = false;
        let words: Vec<String> = self
            .list
            .split(|letter| {
                in_quotes ^= letter == '"';
                !in_quotes && LIST_SEPARATORS.contains(&letter)
            })
            .map(|word| word.replace('"', ""))
            .filter(|word| !word.is_empty())
            .take(MOST_ROUNDS_UNROLLED + 1)
            .collect();
        if words.len() > MOST_ROUNDS_UNROLLED {
            return None;
        }
        if self.has_flag("/l") {
            return count_rounds(&words);
        }
        let is_plain = !self.head.contains('/') && !self.list.contains(['*', '?']);
        is_plain.then_some(words)
    }
}

fn last_mark(text: &str) -> Option<&str> {
    let start = text.rfind(OPEN_MARK)?;
    let end = text.rfind(CLOSE_MARK)? + CLOSE_MARK.len_utf8();
    text.get(start..end)
}

fn count_rounds(bounds: &[String]) -> Option<Vec<String>> {
    let [start, step, end] = bounds else {
        return None;
    };
    let (start, step, end): (i64, i64, i64) =
        (start.parse().ok()?, step.parse().ok()?, end.parse().ok()?);
    let rounds: Vec<String> = std::iter::successors(Some(start), |now| now.checked_add(step))
        .take_while(|now| if step < 0 { *now >= end } else { *now <= end })
        .take(MOST_ROUNDS_UNROLLED + 1)
        .map(|now| now.to_string())
        .collect();
    (rounds.len() <= MOST_ROUNDS_UNROLLED).then_some(rounds)
}

pub struct BatchReader<'c, 's> {
    context: &'c mut Context<'s>,
    variables: HashMap<String, String>,
    built_in_loops: HashSet<String>,
    assigned: HashSet<String>,
    open_blocks: usize,
    labels: HashSet<String>,
    skips_to_label: bool,
    echoed: Option<String>,
    is_repeat: bool,
}

pub fn read(context: &mut Context, text: &str, is_repeat: bool) {
    let outer_function = context.function.clone();
    let mut reader = BatchReader {
        context,
        variables: KNOWN_VARIABLES
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        built_in_loops: HashSet::new(),
        assigned: HashSet::new(),
        open_blocks: 0,
        labels: text.split('\n').filter_map(label_of).collect(),
        skips_to_label: false,
        echoed: None,
        is_repeat,
    };
    reader.read(text);
    context.function = outer_function;
}

impl BatchReader<'_, '_> {
    fn read(&mut self, text: &str) {
        let mut view = View::new(Format::Batch);
        let mut at = 0;
        let mut continued: Option<(usize, String)> = None;
        for raw in text.split_inclusive('\n') {
            let line_at = at;
            at += raw.len();
            let line = raw.trim_end_matches(['\r', '\n']);
            if let Some(label) = label_of(line) {
                self.enter_label(&label);
                self.skips_to_label = false;
            }
            if line.len() > MAX_LINE || is_comment(line) {
                continue;
            }
            if self.skips_to_label {
                self.show(line, line_at, &mut view);
                continue;
            }
            let (from, mut joined) = continued.take().unwrap_or((line_at, String::new()));
            joined.push_str(line);
            let carets = joined
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'^')
                .count();
            if carets % 2 == 1 && joined.len() < MAX_LINE {
                joined.pop();
                continued = Some((from, joined));
                continue;
            }
            self.read_line(&joined, from, &mut view);
        }
        if let Some((from, joined)) = continued.filter(|_| !self.skips_to_label) {
            self.read_line(&joined, from, &mut view);
        }
        view.flush(self.context);
    }

    fn show(&mut self, text: &str, at: usize, view: &mut View) {
        if !self.is_repeat {
            view.push_line(text, at);
        }
        if view.is_full() {
            view.flush(self.context);
        }
    }

    fn read_line(&mut self, raw: &str, at: usize, view: &mut View) {
        let mut line = self.expand(raw);
        let parts = split_commands(&line.text, &mut line.noise);
        self.skips_to_label = self.open_blocks == 0
            && jump_target(&parts)
                .is_some_and(|label| label == END_OF_FILE || self.labels.contains(&label));
        self.open_blocks = (self.open_blocks + count_unquoted(&line.text, '('))
            .saturating_sub(count_unquoted(without_remark(&line.text), ')'));
        let mut output = None;
        for part in parts {
            let input = if part.is_piped { output.take() } else { None };
            let is_unrolled = self.unroll(&part.text);
            let text = self.expand_delayed(&part.text);
            self.show(&visible(&text), at, view);
            let written = if is_unrolled {
                Operand::default()
            } else {
                self.run(&text, input, at, &mut line, 0)
            };
            let written = self.collect_block(&text, written, part.output.is_some());
            if let Some((file, appends)) = &part.output {
                self.redirect(file, *appends, &written);
            }
            output = Some(written);
        }
    }

    fn collect_block(&mut self, text: &str, written: Operand, is_redirected: bool) -> Operand {
        let text = text.trim();
        if text.starts_with('(') {
            self.echoed = Some(String::new());
        }
        let Some(echoed) = &mut self.echoed else {
            return written;
        };
        let closes = text.ends_with(')');
        let line = written.line.trim_end_matches([' ', ')']);
        let line = if closes { line } else { &written.line };
        let adds_line = !line.is_empty() && (closes || !is_redirected);
        if adds_line && echoed.len() + line.len() < MAX_BLOCK_TEXT {
            echoed.push_str(line);
            echoed.push('\n');
        } else if adds_line {
            self.context.session.budget.stop();
        }
        if !(closes && is_redirected) {
            return written;
        }
        let mut block = Operand::text(std::mem::take(echoed));
        block.entry = written.entry;
        self.echoed = None;
        block
    }

    fn enter_label(&mut self, label: &str) {
        let function = format!(":{label}");
        let parameters = (1..=MAX_LABEL_ARGUMENTS)
            .map(|index| Name::global(&argument_name(Some(&function), index)))
            .collect();
        self.context.session.flow.define(&function, parameters);
        self.context.function = Some(function);
    }

    fn call_label(&mut self, rest: &str, at: usize) -> Operand {
        let words = commands::split_words(rest);
        let Some((label, arguments)) = words.split_first() else {
            return Operand::default();
        };
        let arguments: Vec<(usize, Operand)> = arguments
            .iter()
            .take(MAX_LABEL_ARGUMENTS)
            .map(|word| Operand::text(word.text.as_str()))
            .enumerate()
            .collect();
        let place = self.context.place(at);
        let label = format!(":{}", label_name(&label.text));
        let returned = self.context.session.flow.call(&label, &arguments, place);
        Operand::default().or_entering(returned)
    }

    fn redirect(&mut self, file: &str, appends: bool, output: &Operand) {
        let file = Operand::text(self.expand_delayed(file));
        self.context.store(&file, output);
        if output.entry.is_none() && !output.line.is_empty() {
            let text = visible(&output.line);
            self.context.session.flow.write_text(&file, &text, appends);
        }
    }

    fn run(
        &mut self,
        text: &str,
        input: Option<Operand>,
        at: usize,
        line: &mut Line,
        depth: usize,
    ) -> Operand {
        let text = text
            .trim_start_matches([' ', '\t', '(', ')', '@', ',', ';', '='])
            .trim_end_matches([' ', '\t', '(']);
        let end = text
            .find([' ', '\t', '(', ',', ';', '=', '/', '.'])
            .unwrap_or(text.len());
        let word = text.get(..end).unwrap_or("").to_ascii_lowercase();
        let rest = text.get(end..).unwrap_or("");
        if depth > MAX_BLOCK_DEPTH {
            self.context.session.budget.stop();
            return Operand::default();
        }
        if !self.context.session.budget.charge(COMMAND_COST) {
            return Operand::default();
        }
        match word.as_str() {
            "" if !text.starts_with('.') => Operand::default(),
            "rem" | "goto" | "setlocal" | "endlocal" | "exit" | "shift" | "pause" | "title"
            | "color" | "cls" | "cd" | "chdir" | "pushd" | "popd" | "mode" | "timeout" | "ver"
            | "md" | "mkdir" | "del" | "erase" | "rd" | "rmdir" => Operand::default(),
            "echo" => Operand::text(rest.strip_prefix([' ', '.', '(', ':']).unwrap_or(rest)),
            "set" => {
                self.set(rest);
                Operand::default()
            }
            "else" | "do" => self.run(rest, input, at, line, depth + 1),
            "if" => {
                let rest = after_condition(rest).to_owned();
                self.run(&rest, input, at, line, depth + 1)
            }
            "for" => self.run_loop(rest, at, line, depth),
            "call" if rest.trim_start().starts_with(':') => self.call_label(rest, at),
            _ => {
                self.check_hidden_command(text, at, line);
                interpret(
                    self.context,
                    &Command {
                        line: &separate_glued_flag(text),
                        at,
                        input,
                    },
                )
            }
        }
    }

    fn run_loop(&mut self, rest: &str, at: usize, line: &mut Line, depth: usize) -> Operand {
        let Some(parsed) = Loop::parse(rest) else {
            return Operand::default();
        };
        let is_command = parsed.has_flag("/f") && parsed.list.starts_with(['\'', '`']);
        let source = if is_command {
            let command = parsed.list.trim_matches(['\'', '`', ' ']);
            self.run(command, None, at, line, depth + 1)
        } else {
            Operand::text(parsed.list)
        };
        if let Some(variable) = parsed.variable() {
            self.context.session.flow.assign(&variable, &source);
        }
        self.run(parsed.body, None, at, line, depth + 1)
    }

    fn unroll(&mut self, text: &str) -> bool {
        let Some(rest) = after_word(text, "for") else {
            return false;
        };
        let Some(parsed) = Loop::parse(rest) else {
            return false;
        };
        let assignment = after_word(parsed.body, "set").filter(|rest| !rest.starts_with('/'));
        let (Some(mark), Some(assignment)) = (parsed.mark, assignment) else {
            return false;
        };
        let target = assignment.trim_start_matches('"').split('=').next();
        let Some(target) = target.map(|name| name.trim_start().to_ascii_lowercase()) else {
            return false;
        };
        let Some(rounds) = parsed.rounds().filter(|rounds| !rounds.is_empty()) else {
            return false;
        };
        if !self.assigned.contains(&target) {
            self.variables.entry(target.clone()).or_default();
        }
        let assignment = assignment.trim_end_matches([' ', ')']);
        for word in &rounds {
            let budget = &self.context.session.budget;
            if !budget.charge(COMMAND_COST + assignment.len()) {
                return true;
            }
            let step = self.expand_delayed(&assignment.replace(mark, word));
            self.set(&step);
        }
        if let Some(value) = self.variables.get(&target) {
            let name = program_name(value);
            if !rounds.iter().any(|word| program_name(word) == name) {
                self.built_in_loops.insert(name);
            }
        }
        true
    }

    fn check_hidden_command(&mut self, text: &str, at: usize, line: &mut Line) {
        let end = text.find([' ', '\t', '/', ',', ';']).unwrap_or(text.len());
        let command = text.get(..end).unwrap_or("");
        let name = program_name(&command.replace('"', ""));
        let was_built = self.built_in_loops.contains(&name);
        let has_noise = was_built
            || line.slices + line.noise > 0
            || line.values.len() > 1
            || command.contains('"');
        if !has_noise || !keywords::contains(&name) {
            return;
        }
        let (raw, values) = (line.raw, &line.values);
        let originals = line.originals.get_or_insert_with(|| {
            let mut originals = raw.to_ascii_lowercase();
            for value in values {
                originals.push('\n');
                originals.push_str(&value.to_ascii_lowercase());
            }
            originals
        });
        let is_paid = self.context.session.budget.charge(originals.len());
        let is_written_out = if was_built {
            raw.to_ascii_lowercase().contains(&name)
        } else {
            originals.contains(&name)
        };
        if !is_paid || is_written_out {
            return;
        }
        let technique = if line.slices >= MIN_SLICES_IN_COMMAND {
            Technique::VariableSlices
        } else if line.noise > 0 {
            Technique::NoiseInsideWords
        } else {
            Technique::SplitWords
        };
        self.context.observe(report::BehaviourId::HidesCode, at);
        self.context.run_hidden(technique, at);
    }

    fn set(&mut self, rest: &str) {
        let rest = rest.trim_start();
        let lowered = rest.get(..2).unwrap_or("").to_ascii_lowercase();
        let is_computed = lowered == "/a" || lowered == "/p";
        let assignment = if is_computed {
            rest.get(2..).unwrap_or("").trim_start()
        } else {
            rest
        };
        let assignment = match assignment.strip_prefix('"') {
            Some(quoted) => quoted.rsplit_once('"').map_or(quoted, |(inside, _)| inside),
            None => assignment,
        };
        let Some((name, value)) = assignment.split_once('=') else {
            return;
        };
        let name = name.trim_start().to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        if self.variables.len() >= MAX_VARIABLES {
            self.context.session.budget.stop();
            return;
        }
        if is_computed || value.len() > MAX_VALUE {
            self.variables.remove(&name);
        } else {
            self.variables.insert(name.clone(), value.to_owned());
        }
        self.assigned.insert(name);
    }

    fn expand<'l>(&mut self, raw: &'l str) -> Line<'l> {
        let mut line = Line {
            raw,
            originals: None,
            text: String::with_capacity(raw.len()),
            values: Vec::new(),
            slices: 0,
            noise: 0,
        };
        let mut rest = raw;
        while let Some(position) = rest.find('%') {
            line.text.push_str(rest.get(..position).unwrap_or(""));
            let after = rest.get(position + 1..).unwrap_or("");
            rest = self.expand_reference(after, &mut line);
            if line.text.len() > MAX_LINE {
                break;
            }
        }
        line.text.push_str(rest);
        line
    }

    fn expand_reference<'l>(&mut self, after: &'l str, line: &mut Line) -> &'l str {
        if let Some(loop_variable) = after.strip_prefix('%') {
            return expand_loop_variable(loop_variable, line);
        }
        if let Some(length) = argument_length(after) {
            let name = after.get(..length).unwrap_or("");
            let is_folder = name.contains(['p', 'P']) && !name.contains(['n', 'N']);
            let index = name
                .chars()
                .next_back()
                .and_then(|digit| digit.to_digit(10))
                .and_then(|digit| usize::try_from(digit).ok())
                .filter(|index| *index > 0 && !is_folder);
            let name = match index {
                Some(index) => argument_name(self.context.function.as_deref(), index),
                None => format!("%{name}"),
            };
            Name::global(&name).write_mark(&mut line.text);
            return after.get(length..).unwrap_or("");
        }
        let Some((reference, rest)) = after.split_once('%') else {
            return after;
        };
        let (name, modifier) = match reference.split_once(':') {
            Some((name, modifier)) => (name, Some(modifier)),
            None => (reference, None),
        };
        let name = name.to_ascii_lowercase();
        let Some(value) = self.variables.get(&name) else {
            let touches_letters =
                |letter: Option<char>| letter.is_some_and(|letter| letter.is_ascii_alphabetic());
            let is_noise = !self.assigned.contains(&name)
                && !ENVIRONMENT.contains(&name.as_str())
                && touches_letters(line.text.chars().next_back())
                && (touches_letters(rest.chars().next()) || rest.starts_with('%'));
            if is_noise {
                line.noise += 1;
            } else {
                Name::global(&name).write_mark(&mut line.text);
            }
            return rest;
        };
        let expanded = match modifier {
            Some(modifier) => modify(value, modifier),
            None => value.clone(),
        };
        if !self.pays_for(expanded.len()) {
            return rest;
        }
        line.text.push_str(&expanded);
        if modifier.is_some() && expanded.len() <= 3 {
            line.slices += 1;
        } else if line.values.len() < 64 {
            line.values.push(expanded);
        }
        rest
    }

    fn pays_for(&self, expansion: usize) -> bool {
        let budget = &self.context.session.budget;
        budget.charge(expansion.saturating_mul(EXPANSION_COST))
    }

    fn expand_delayed(&self, text: &str) -> String {
        let mut expanded = String::with_capacity(text.len());
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('!') {
            expanded.push_str(before);
            let reference = after.split_once('!').filter(|(reference, _)| {
                !reference.is_empty() && !reference.contains([' ', '\t', '"'])
            });
            let Some((reference, remaining)) = reference else {
                expanded.push('!');
                rest = after;
                continue;
            };
            let (name, modifier) = match reference.split_once(':') {
                Some((name, modifier)) => (name, Some(modifier)),
                None => (reference, None),
            };
            match self.variables.get(&name.to_ascii_lowercase()) {
                Some(value) if expanded.len() < MAX_LINE && self.pays_for(value.len()) => {
                    match modifier {
                        Some(modifier) => expanded.push_str(&modify(value, modifier)),
                        None => expanded.push_str(value),
                    }
                }
                _ => Name::global(name).write_mark(&mut expanded),
            }
            rest = remaining;
        }
        expanded.push_str(rest);
        expanded
    }
}

fn argument_name(label: Option<&str>, index: usize) -> String {
    format!("%{index}{}", label.unwrap_or(""))
}

fn label_of(line: &str) -> Option<String> {
    let label = line.trim_start_matches(LABEL_LEADS).strip_prefix(':')?;
    Some(label_name(label)).filter(|label| !label.is_empty())
}

fn label_name(text: &str) -> String {
    let text = text.trim_start_matches(LABEL_LEADS);
    text.strip_prefix(':')
        .unwrap_or(text)
        .trim_start_matches(LABEL_LEADS)
        .chars()
        .take_while(|letter| {
            !letter.is_whitespace() && !matches!(letter, ':' | '+' | ',' | ';' | '=')
        })
        .take(MAX_LABEL)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_comment(line: &str) -> bool {
    let line = line.trim_start_matches([' ', '\t', '@']);
    line.starts_with(':')
        || (line
            .get(..3)
            .is_some_and(|word| word.eq_ignore_ascii_case("rem"))
            && line
                .get(3..4)
                .is_none_or(|next| next == " " || next == "\t"))
}

fn expand_loop_variable<'l>(after: &'l str, line: &mut Line) -> &'l str {
    let flags = after.strip_prefix('~').map_or(0, |flags| {
        1 + flags
            .bytes()
            .take_while(|byte| b"fdpnxsatz".contains(&byte.to_ascii_lowercase()))
            .count()
    });
    let is_variable = |letter: &char| letter.is_ascii_alphabetic();
    let letter = after.get(flags..).and_then(|rest| rest.chars().next());
    let (letter, length) = match letter.filter(is_variable) {
        Some(letter) => (Some(letter), flags + 1),
        None if flags > 1 => (
            after
                .get(flags - 1..)
                .and_then(|rest| rest.chars().next())
                .filter(is_variable),
            flags,
        ),
        None => (None, 0),
    };
    let Some(letter) = letter else {
        line.text.push('%');
        return after;
    };
    Name::global(&format!("%{letter}")).write_mark(&mut line.text);
    after.get(length..).unwrap_or("")
}

fn argument_length(after: &str) -> Option<usize> {
    let flags = after.strip_prefix('~').map_or(0, |flags| {
        1 + flags
            .bytes()
            .take_while(|byte| b"fdpnxsatz".contains(&byte.to_ascii_lowercase()))
            .count()
    });
    after
        .as_bytes()
        .get(flags)
        .filter(|byte| byte.is_ascii_digit() || (**byte == b'*' && flags == 0))
        .map(|_| flags + 1)
}

fn modify(value: &str, modifier: &str) -> String {
    if let Some(range) = modifier.strip_prefix('~') {
        return slice(value, range);
    }
    let Some((from, to)) = modifier.split_once('=') else {
        return value.to_owned();
    };
    if from.is_empty() {
        return value.to_owned();
    }
    let lowered = value.to_ascii_lowercase();
    let from = from.to_ascii_lowercase();
    if let Some(suffix) = from.strip_prefix('*') {
        return match lowered.find(suffix) {
            Some(found) if !suffix.is_empty() => {
                let kept = value.get(found + suffix.len()..).unwrap_or("");
                format!("{to}{kept}")
            }
            _ => value.to_owned(),
        };
    }
    let mut result = String::new();
    let mut copied = 0;
    for (found, _) in lowered.match_indices(&from) {
        result.push_str(value.get(copied..found).unwrap_or(""));
        result.push_str(to);
        copied = found + from.len();
        if result.len() > MAX_LINE {
            return result;
        }
    }
    result.push_str(value.get(copied..).unwrap_or(""));
    result
}

fn slice(value: &str, range: &str) -> String {
    let length = value.chars().count();
    let resolve = |position: &str| -> Option<usize> {
        let position = position.trim();
        match position.strip_prefix('-') {
            Some(back) => Some(length.saturating_sub(back.parse().ok()?)),
            None => Some(position.parse::<usize>().ok()?.min(length)),
        }
    };
    let (start, count) = match range.split_once(',') {
        Some((start, count)) => (start, Some(count)),
        None => (range, None),
    };
    let Some(start) = resolve(start) else {
        return String::new();
    };
    let end = match count.map(str::trim) {
        Some(count) if count.starts_with('-') => resolve(count).unwrap_or(length),
        Some(count) => start.saturating_add(count.parse().unwrap_or(0)),
        None => length,
    };
    value
        .chars()
        .skip(start)
        .take(end.saturating_sub(start))
        .collect()
}

fn split_commands(line: &str, noise: &mut usize) -> Vec<Part> {
    let mut splitter = Splitter::default();
    let mut letters = line.chars().peekable();
    let mut previous = ' ';
    while let Some(letter) = letters.next() {
        match letter {
            '"' => {
                splitter.in_quotes = !splitter.in_quotes;
                splitter.push(letter);
            }
            '^' if !splitter.in_quotes => {
                if let Some(escaped) = letters.next() {
                    if escaped.is_ascii_alphanumeric()
                        && (previous.is_ascii_alphanumeric() || previous == '^')
                    {
                        *noise += 1;
                    }
                    splitter.push(escaped);
                }
            }
            '&' | '|' if !splitter.in_quotes => {
                let is_doubled = letters.next_if_eq(&letter).is_some();
                splitter.finish(match (letter, is_doubled) {
                    (_, true) => Joint::Condition,
                    ('|', false) => Joint::Pipe,
                    _ => Joint::Sequence,
                });
            }
            '>' if !splitter.in_quotes => {
                if letters.next_if_eq(&'&').is_some() {
                    letters.next();
                } else {
                    let appends = letters.next_if_eq(&'>').is_some();
                    splitter.redirect(appends);
                }
            }
            _ => splitter.push(letter),
        }
        previous = letter;
    }
    splitter.finish(Joint::Sequence);
    splitter.parts
}

fn jump_target(parts: &[Part]) -> Option<String> {
    parts
        .iter()
        .map(|part| {
            let command = part
                .text
                .trim_start_matches([' ', '\t', '@', ',', ';', '=']);
            let end = command
                .find([' ', '\t', ':', ',', ';', '=', '(', '/', '.', '"'])
                .unwrap_or(command.len());
            let (word, rest) = command.split_at_checked(end).unwrap_or((command, ""));
            (part, word.to_ascii_lowercase(), rest)
        })
        .take_while(|(_, word, _)| !matches!(word.as_str(), "" | "if" | "for" | "else" | "rem"))
        .find(|(part, word, _)| word == "goto" && !part.is_conditional && !part.is_piped)
        .map(|(_, _, rest)| label_name(rest))
}

fn count_unquoted(line: &str, wanted: char) -> usize {
    let mut in_quotes = false;
    let mut count = 0;
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '"' => in_quotes = !in_quotes,
            '^' if !in_quotes => {
                letters.next();
            }
            _ => count += usize::from(letter == wanted && !in_quotes),
        }
    }
    count
}

fn without_remark(line: &str) -> &str {
    let lowered = line.to_ascii_lowercase();
    let end = lowered
        .match_indices("rem")
        .map(|(start, _)| start)
        .find(|start| {
            lowered
                .get(..*start)
                .is_some_and(|before| before.ends_with([' ', '\t', '&', '|', '(', '@']))
        });
    end.and_then(|end| line.get(..end)).unwrap_or(line)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Joint {
    #[default]
    Sequence,
    Condition,
    Pipe,
}

#[derive(Default)]
struct Splitter {
    parts: Vec<Part>,
    text: String,
    target: Option<(String, bool)>,
    in_quotes: bool,
    joint: Joint,
    reads_target: bool,
}

impl Splitter {
    fn push(&mut self, letter: char) {
        if self.reads_target
            && let Some((target, _)) = &mut self.target
        {
            let ends = letter.is_whitespace() && !self.in_quotes && !target.is_empty();
            if !ends {
                if !letter.is_whitespace() || self.in_quotes {
                    target.push(letter);
                }
                return;
            }
            self.reads_target = false;
        }
        self.text.push(letter);
    }

    fn redirect(&mut self, appends: bool) {
        if self.text.ends_with(" 1") || self.text.ends_with(" 2") {
            self.text.pop();
        }
        self.target = Some((String::new(), appends));
        self.reads_target = true;
    }

    fn finish(&mut self, next: Joint) {
        let text = std::mem::take(&mut self.text);
        let output = self.target.take();
        self.reads_target = false;
        let is_piped = self.joint == Joint::Pipe;
        if !text.trim().is_empty() || is_piped {
            self.parts.push(Part {
                text,
                is_piped,
                is_conditional: self.joint == Joint::Condition,
                output,
            });
        }
        self.joint = next;
    }
}

fn after_condition(rest: &str) -> &str {
    let mut rest = rest.trim_start();
    loop {
        let word_end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let word = rest.get(..word_end).unwrap_or("");
        if !["not", "/i"]
            .iter()
            .any(|flag| word.eq_ignore_ascii_case(flag))
        {
            break;
        }
        rest = rest.get(word_end..).unwrap_or("").trim_start();
    }
    let word_end = rest.find([' ', '\t']).unwrap_or(rest.len());
    let word = rest.get(..word_end).unwrap_or("");
    let is_test = ["exist", "defined", "errorlevel", "cmdextversion"]
        .iter()
        .any(|test| word.eq_ignore_ascii_case(test));
    if is_test {
        return skip_words(rest, 2);
    }
    match rest.find("==") {
        Some(equals) => skip_words(rest.get(equals + 2..).unwrap_or("").trim_start(), 1),
        None => skip_words(rest, 3),
    }
}

fn after_word<'t>(text: &'t str, word: &str) -> Option<&'t str> {
    let text = text.trim_start_matches([' ', '\t', '(', '@']);
    let (start, rest) = text.split_at_checked(word.len())?;
    let is_word = start.eq_ignore_ascii_case(word) && rest.starts_with([' ', '\t']);
    is_word.then(|| rest.trim_start())
}

fn skip_words(text: &str, count: usize) -> &str {
    commands::split_words(text)
        .get(count)
        .and_then(|word| text.get(word.start..))
        .unwrap_or("")
}

fn separate_glued_flag(text: &str) -> String {
    let lowered = text.get(..12).unwrap_or(text).to_ascii_lowercase();
    ["cmd.exe/", "cmd/", "start/"]
        .iter()
        .find(|glued| lowered.starts_with(**glued))
        .map_or_else(
            || text.to_owned(),
            |glued| {
                let (command, rest) = text.split_at_checked(glued.len() - 1).unwrap_or((text, ""));
                format!("{command} {rest}")
            },
        )
}
