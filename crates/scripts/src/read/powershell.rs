use super::expression::{Definition, Launcher, Reader, Target};
use super::methods::joined_path;
use super::span::Span;
use crate::commands::{is_url, program_name};
use crate::flow::{ObjectKind, Operand, Origin};
use crate::names::Name;
use crate::token::{Kind, Token};
use report::BehaviourId;

const SWITCHES: &[&str] = &[
    "usebasicparsing",
    "force",
    "wait",
    "passthru",
    "nonewwindow",
    "verbose",
    "recurse",
    "asjob",
    "append",
    "noclobber",
    "nonewline",
    "raw",
    "asplaintext",
    "asbytestream",
    "useb",
    "whatif",
];

const MAX_ALIASES: usize = 100_000;
const MAX_TABLES: usize = 100_000;
const SPLAT_COST: usize = 256;

const EXPRESSION_KEYWORDS: &[&str] = &["return", "throw", "exit", "break", "continue"];

#[derive(Default)]
struct Arguments {
    named: Vec<(String, Operand)>,
    positional: Vec<Operand>,
    line: String,
}

impl Arguments {
    fn named(&self, names: &[&str]) -> Option<&Operand> {
        self.named
            .iter()
            .find(|(given, _)| {
                names.iter().any(|name| {
                    given == name || (given.len() >= 3 && name.starts_with(given.as_str()))
                })
            })
            .map(|(_, value)| value)
    }

    fn get(&self, names: &[&str], position: usize) -> Option<&Operand> {
        self.named(names).or_else(|| self.positional.get(position))
    }

    fn all(&self) -> impl Iterator<Item = &Operand> {
        self.named
            .iter()
            .map(|(_, value)| value)
            .chain(&self.positional)
    }
}

struct CommandCall<'e> {
    name: &'e str,
    arguments: &'e Arguments,
    input: Option<&'e Operand>,
    at: usize,
}

impl Reader<'_, '_> {
    pub(super) fn powershell_statement(&mut self, span: Span, opens_block: bool) {
        self.definition = None;
        let Some(first) = span.first() else {
            return;
        };
        if first.is_one_of(&["function", "filter", "workflow"]) {
            self.powershell_function(span);
            if !opens_block {
                self.definition = None;
            }
            return;
        }
        if first.is_word("param") {
            if let Some(group) = span.group(span.start + 1) {
                self.powershell_parameters(group);
            }
            return;
        }
        if first.is_word("foreach")
            && let Some(group) = span.group(span.start + 1)
        {
            self.powershell_loop(group);
            return;
        }
        if first.is_word("for")
            && let Some(group) = span.group(span.start + 1)
        {
            self.powershell_counted_loop(group);
            return;
        }
        let is_condition = first.is_one_of(&["if", "elseif", "while", "until", "switch"]);
        if is_condition && let Some(group) = span.group(span.start + 1) {
            self.pipeline(group);
            return;
        }
        if first.is_one_of(&[
            "else", "try", "catch", "finally", "do", "begin", "process", "end",
        ]) {
            return;
        }
        let assigns = span
            .find(|token| matches!(token.symbol(), Some("=" | "+=" | "|")))
            .and_then(|index| span.token(index))
            .is_some_and(|token| !token.is_symbol("|"));
        let value = self.pipeline(span);
        if !assigns {
            let function = self.function();
            self.context
                .session
                .flow
                .return_value(function.as_deref(), &value);
        }
    }

    fn powershell_function(&mut self, span: Span) {
        let Some(name) = span.token(span.start + 1) else {
            return;
        };
        let parameters = span
            .group(span.start + 2)
            .map(powershell_parameter_names)
            .unwrap_or_default();
        self.definition = Some(Definition {
            name: Some(name.text.to_ascii_lowercase()),
            parameters,
            entry: None,
        });
    }

    fn powershell_parameters(&mut self, group: Span) {
        let Some(name) = self.function() else {
            return;
        };
        self.define(&Definition {
            name: Some(name),
            parameters: powershell_parameter_names(group),
            entry: None,
        });
    }

    fn powershell_counted_loop(&mut self, group: Span) {
        for part in group.statements() {
            self.pipeline(part);
            if let Some(counter) = part.first().filter(|first| first.kind == Kind::Variable)
                && let Name::Variable { scope, name } = self.memory.scopes.resolve(&counter.text)
            {
                self.memory.forget(scope, &name);
            }
        }
    }

    fn powershell_loop(&mut self, group: Span) {
        let Some(list_at) = group.find(|token| token.is_word("in")) else {
            self.pipeline(group);
            return;
        };
        let list = self.pipeline(group.between(list_at + 1, group.end));
        if let Some(variable) = group.first().filter(|token| token.kind == Kind::Variable) {
            let name = self.memory.scopes.resolve(&variable.text);
            self.context.session.flow.assign(&name, &list);
        }
    }

    pub(super) fn block(&mut self, span: Span) -> Operand {
        self.evaluate(span, |reader, span| {
            let mut last = Operand::default();
            for statement in span.statements() {
                let value = reader.pipeline(statement);
                if value.is_given() {
                    last = value;
                }
            }
            last
        })
    }

    pub(super) fn pipeline(&mut self, span: Span) -> Operand {
        self.evaluate(span, Self::read_pipeline)
    }

    fn read_pipeline(&mut self, span: Span) -> Operand {
        if let Some(value) = self.assignment_statement(span) {
            return value;
        }
        let mut carried: Option<Operand> = None;
        for segment in span.split(|token| matches!(token.symbol(), Some("|" | "&&" | "||"))) {
            if let Some(input) = &carried {
                self.context.session.flow.assign(&Name::global("_"), input);
            }
            carried = Some(self.segment(segment, carried.as_ref()));
        }
        carried.unwrap_or_default()
    }

    fn assignment_statement(&mut self, span: Span) -> Option<Operand> {
        let operator_at = span.find(|token| matches!(token.symbol(), Some("=" | "+=" | "|")))?;
        let operator = span.token(operator_at)?;
        if operator.is_symbol("|") {
            return None;
        }
        let left = span.between(span.start, operator_at);
        let right = span.between(operator_at + 1, span.end);
        let table = self.table(right);
        let value = match &table {
            Some(rows) => rows
                .iter()
                .rev()
                .map(|(_, value)| value)
                .find(|value| value.is_given())
                .cloned()
                .unwrap_or_default(),
            None => self.pipeline(right),
        };
        let target_at = left.find(|token| token.kind == Kind::Variable);
        if let Some(target_at) = target_at
            && let Some(target) = left.token(target_at)
        {
            let target = Target {
                word: target.text.to_string(),
                is_property: target_at + 1 < operator_at,
            };
            self.assign(&target, right, &value, operator.is_symbol("+="));
            if let Some(rows) = table {
                self.tables.insert(target.word, rows);
            }
        }
        Some(value)
    }

    fn table(&mut self, span: Span) -> Option<Vec<(String, Operand)>> {
        let is_table = span.first()?.is_symbol("{") && span.after(span.start) == span.end;
        if !is_table {
            return None;
        }
        if self.tables.len() >= MAX_TABLES {
            self.context.session.budget.stop();
            return None;
        }
        let mut rows = span.group(span.start)?.statements();
        rows.retain(|row| !row.is_empty());
        let has_keys = rows.iter().all(|row| {
            row.token(row.start + 1)
                .is_some_and(|token| token.is_symbol("="))
        });
        if !has_keys {
            return None;
        }
        rows.into_iter()
            .map(|row| {
                let key = row.first()?.text.to_ascii_lowercase();
                let value = self.pipeline(row.between(row.start + 2, row.end));
                Some((key, value))
            })
            .collect()
    }

    fn segment(&mut self, span: Span, input: Option<&Operand>) -> Operand {
        let mut span = span;
        while span
            .first()
            .is_some_and(|first| first.is_one_of(EXPRESSION_KEYWORDS) || first.kind == Kind::Break)
        {
            span = span.between(span.start + 1, span.end);
        }
        let Some(first) = span.first() else {
            return input.cloned().unwrap_or_default();
        };
        if matches!(first.symbol(), Some("&" | ".")) {
            return self.call_operator(span, input);
        }
        let is_command = (first.kind == Kind::Word
            && !first.text.starts_with(['[', '-'])
            && !span
                .token(span.start + 1)
                .is_some_and(|next| next.is_member_access() && !next.spaced))
            || matches!(first.symbol(), Some("%" | "?"));
        if !is_command {
            return self.expression(span);
        }
        let name = first.text.to_ascii_lowercase();
        if first.was_hidden_command() {
            self.context
                .run_hidden(crate::memory::Technique::NoiseInsideWords, first.at);
        }
        let rest = span.between(span.start + 1, span.end);
        self.command(&name, rest, input, first.at)
    }

    fn call_operator(&mut self, span: Span, input: Option<&Operand>) -> Operand {
        let rest = span.between(span.start + 1, span.end);
        let Some(first) = rest.first() else {
            return Operand::default();
        };
        if first.is_symbol("{")
            && let Some(block) = rest.group(rest.start)
        {
            return self.block(block);
        }
        let end = argument_end(rest, rest.start);
        let name = rest.between(rest.start, end);
        let program = self.expression(name);
        let arguments = rest.between(end, rest.end);
        if is_assembled(name) {
            return self.assembled_command(&program, arguments, input, first.at);
        }
        if program.is_constant() {
            if program.entry.is_some() {
                self.context.run_code(&program, first.at);
            }
            let name = program.line.trim().to_ascii_lowercase();
            return self.command(&name, arguments, input, first.at);
        }
        self.context.run_program(&program, first.at);
        let arguments = self.read_arguments(arguments);
        let mut result = Operand::default();
        for argument in arguments.all() {
            result.entry = result.entry.or(argument.entry);
        }
        result
    }

    fn assembled_command(
        &mut self,
        program: &Operand,
        arguments: Span,
        input: Option<&Operand>,
        at: usize,
    ) -> Operand {
        let arguments = self.read_arguments(arguments);
        let flow = &self.context.session.flow;
        let codes: Vec<Operand> = arguments
            .all()
            .chain(input)
            .filter(|argument| flow.content_of(argument).is_some())
            .cloned()
            .collect();
        if codes.is_empty() {
            self.context.run_program(program, at);
        }
        for code in &codes {
            self.context.observe(BehaviourId::HidesCode, at);
            self.run_code(code, at);
        }
        let entry = arguments.all().find_map(|argument| argument.entry);
        Operand::default().or_entering(entry)
    }

    fn read_arguments(&mut self, span: Span) -> Arguments {
        let mut arguments = Arguments::default();
        let mut waiting: Option<String> = None;
        let mut index = span.start;
        while let Some(token) = span.token(index) {
            let is_parameter = token.kind == Kind::Word
                && token.text.starts_with('-')
                && token.text.get(1..2).is_some_and(|letter| {
                    letter.starts_with(|first: char| first.is_ascii_alphabetic())
                });
            if is_parameter {
                self.append(&mut arguments.line, &token.text);
                if let Some(name) = waiting.take() {
                    arguments.named.push((name, Operand::default()));
                }
                let name = token.text.trim_start_matches('-').to_ascii_lowercase();
                if SWITCHES.contains(&name.as_str()) {
                    arguments.named.push((name, Operand::default()));
                } else {
                    waiting = Some(name);
                }
                index += 1;
                continue;
            }
            let end = argument_end(span, index);
            let argument = span.between(index, end);
            let table = argument
                .only()
                .filter(|only| only.kind == Kind::Variable)
                .and_then(|only| self.tables.get(only.text.as_ref()));
            if let Some(table) = table
                && self.memory.charge(table.len() * SPLAT_COST)
            {
                arguments.named.extend(table.iter().cloned());
            }
            let value = self.expression(argument);
            match argument.only().filter(|only| only.kind == Kind::Word) {
                Some(word) => self.append(&mut arguments.line, &word.text),
                None => self.append(&mut arguments.line, &value.line),
            }
            match waiting.take() {
                Some(name) => arguments.named.push((name, value)),
                None => arguments.positional.push(value),
            }
            index = end.max(index + 1);
        }
        if let Some(name) = waiting {
            arguments.named.push((name, Operand::default()));
        }
        arguments
    }

    fn append(&self, line: &mut String, argument: &str) {
        if self.memory.charge(argument.len()) && self.memory.fits(line.len() + argument.len()) {
            line.push(' ');
            line.push_str(&quoted(argument));
        }
    }

    fn command(&mut self, name: &str, rest: Span, input: Option<&Operand>, at: usize) -> Operand {
        let arguments = self.read_arguments(rest);
        let original = self.aliases.get(name).cloned();
        let name = original.as_deref().unwrap_or(name);
        let call = CommandCall {
            name,
            arguments: &arguments,
            input,
            at,
        };
        if let Some(value) = self.cmdlet(&call) {
            return value;
        }
        if self.context.session.flow.is_defined(name) {
            return self.call_powershell_function(&call);
        }
        let is_native = is_native_program(name);
        let is_path = name.contains(['\\', '/']) || name.ends_with(".ps1");
        if is_native || is_path {
            return self.native(&call);
        }
        passed_on(&call)
    }

    fn call_powershell_function(&mut self, call: &CommandCall) -> Operand {
        let flow = &mut self.context.session.flow;
        let mut positions: Vec<(usize, Operand)> = Vec::new();
        for (parameter, value) in &call.arguments.named {
            if let Some(position) = flow.parameter_position(call.name, parameter) {
                positions.push((position, value.clone()));
            }
        }
        let mut free = 0..;
        for value in &call.arguments.positional {
            let taken = |position: &usize| positions.iter().any(|(used, _)| used == position);
            if let Some(position) = free.by_ref().find(|position| !taken(position)) {
                positions.push((position, value.clone()));
            }
        }
        let place = self.context.place(call.at);
        let returned = self.context.session.flow.call(call.name, &positions, place);
        passed_on(call).or_entering(returned)
    }

    fn native(&mut self, call: &CommandCall) -> Operand {
        let line = format!("{}{}", quoted(call.name), call.arguments.line);
        if let Some(input) = call.input
            && matches!(
                program_name(call.name).as_str(),
                "powershell" | "pwsh" | "cmd" | "python" | "node" | "bash" | "sh"
            )
            && call
                .arguments
                .all()
                .next()
                .is_none_or(|first| first.line == "-")
        {
            self.context.run_code(input, call.at);
        }
        let command = crate::commands::Command {
            line: &line,
            at: call.at,
            input: None,
        };
        crate::commands::interpret(self.context, &command)
    }

    fn cmdlet(&mut self, call: &CommandCall) -> Option<Operand> {
        let arguments = call.arguments;
        match call.name {
            "iex" | "invoke-expression" => {
                for code in arguments.all().chain(call.input) {
                    self.run_code(code, call.at);
                }
                return Some(passed_on(call));
            }
            "iwr" | "invoke-webrequest" | "irm" | "invoke-restmethod" | "curl" | "wget" => {
                return Some(self.web_request(call));
            }
            "start-bitstransfer" => {
                let entry = self.context.download(call.at);
                if let Some(file) = arguments.get(&["destination", "dest", "d"], 1) {
                    self.store(file, &Operand::entering(entry));
                }
            }
            "set-alias" | "new-alias" | "sal" | "nal" => {
                let alias = arguments.get(&["name"], 0);
                let command = arguments.get(&["value"], 1);
                if let (Some(alias), Some(command)) = (alias, command)
                    && command.is_constant()
                {
                    if self.aliases.len() >= MAX_ALIASES {
                        self.context.session.budget.stop();
                        return None;
                    }
                    self.aliases.insert(
                        alias.line.to_ascii_lowercase(),
                        command.line.to_ascii_lowercase(),
                    );
                }
            }
            "join-path" => {
                let parts = [
                    arguments.get(&["path"], 0),
                    arguments.get(&["childpath"], 1),
                ];
                return Some(joined_path(parts.into_iter().flatten()));
            }
            "start" if self.context.session.flow.is_defined("start") => return None,
            "start-process" | "saps" | "start" => {
                let parts: Vec<Operand> = [
                    arguments.get(&["filepath", "f", "path"], 0),
                    arguments.get(&["argumentlist", "args", "a"], 1),
                ]
                .into_iter()
                .flatten()
                .cloned()
                .collect();
                self.launch(&parts, Launcher::Directly, call.at);
            }
            "invoke-item" | "ii" => {
                if let Some(program) = arguments.get(&["path", "literalpath"], 0) {
                    self.context.run_program(program, call.at);
                }
            }
            "set-content" | "sc" | "add-content" | "ac" | "out-file" | "tee-object" | "tee" => {
                let file = arguments.get(&["path", "filepath", "literalpath"], 0);
                let content = arguments
                    .named(&["value", "inputobject"])
                    .or(call.input)
                    .or_else(|| arguments.positional.last());
                if let (Some(file), Some(content)) = (file, content) {
                    self.save_text(file, content, call.name.starts_with('a'));
                }
            }
            "copy-item" | "cpi" | "cp" | "copy" | "move-item" | "mi" | "mv" | "move"
            | "rename-item" | "rni" | "ren" => {
                let source = arguments.get(&["path", "literalpath"], 0).or(call.input);
                let target = arguments
                    .named(&["destination", "newname"])
                    .or_else(|| arguments.positional.last());
                if let (Some(source), Some(target)) = (source, target) {
                    self.context.copy_file(source, target, call.at);
                }
            }
            "expand-archive" => {
                let archive = arguments.get(&["path", "literalpath"], 0);
                let folder = arguments.get(&["destinationpath", "destination"], 1);
                if let (Some(archive), Some(folder)) = (archive, folder) {
                    self.context.session.flow.unpack(folder, archive);
                }
            }
            "convertto-securestring" => {
                if arguments.named(&["key", "securekey"]).is_some() {
                    let entry = self.enter(Origin::Decoded, call.at);
                    return Some(Operand::entering(entry));
                }
            }
            "add-type" => self.add_type(call),
            "invoke-wmimethod" | "invoke-cimmethod" | "iwmi" | "icim" => {
                let names_process = arguments
                    .all()
                    .any(|value| ObjectKind::named_in(&value.line) == Some(ObjectKind::Process));
                let command = arguments.named(&["argumentlist", "arguments"]);
                if let Some(command) = command.filter(|_| names_process) {
                    self.launch(std::slice::from_ref(command), Launcher::Directly, call.at);
                }
            }
            "new-scheduledtaskaction" => {
                let parts: Vec<Operand> = [
                    arguments.get(&["execute"], 0),
                    arguments.get(&["argument"], 1),
                ]
                .into_iter()
                .flatten()
                .cloned()
                .collect();
                self.launch(&parts, Launcher::Directly, call.at);
            }
            "gcm" | "get-command" | "gal" | "get-alias" => {
                if arguments
                    .all()
                    .any(|pattern| finds_invoke_expression(&pattern.line))
                {
                    let entry = self.context.entry(Origin::Decoded, call.at);
                    return Some(Operand::text("iex").or_entering(Some(entry)));
                }
            }
            "resolve-dnsname" => {
                let entry = self.context.download(call.at);
                return Some(Operand::entering(entry));
            }
            "install-chocolateypackage" => {
                let has_url = self.context.session.mentions_url
                    || arguments.all().any(|value| is_url(&value.line));
                if has_url {
                    self.context.download_and_run(call.at);
                }
            }
            "write-host" | "write-verbose" | "write-warning" | "write-error" | "write-debug"
            | "write-information" | "test-path" | "get-filehash" | "out-null" => {
                return Some(Operand::default());
            }
            _ => return None,
        }
        Some(passed_on(call))
    }

    fn web_request(&mut self, call: &CommandCall) -> Operand {
        let entry = self.context.download(call.at);
        let output = call
            .arguments
            .named
            .iter()
            .find(|(name, _)| {
                name == "o" || (name.len() > 1 && "outfile".starts_with(name.as_str()))
            })
            .map(|(_, value)| value);
        match output {
            Some(file) => {
                self.store(file, &Operand::entering(entry));
                Operand::default()
            }
            None => Operand::entering(entry),
        }
    }

    fn add_type(&mut self, call: &CommandCall) {
        let source = call
            .arguments
            .get(&["typedefinition", "memberdefinition"], 0)
            .filter(|source| self.context.session.flow.entry_of(source).is_some())
            .cloned();
        if let Some(source) = source {
            self.context.run_code(&source, call.at);
        }
        if let Some(library) = call.arguments.named(&["path", "literalpath"]) {
            self.context.start_program(library, call.at);
        }
    }
}

fn is_native_program(name: &str) -> bool {
    const NATIVE: &[&str] = &[
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "rundll32",
        "regsvr32",
        "msiexec",
        "wscript",
        "cscript",
        "certutil",
        "bitsadmin",
        "schtasks",
        "wmic",
        "forfiles",
        "python",
        "python3",
        "pythonw",
        "py",
        "node",
        "java",
        "bash",
        "sh",
        "tar",
        "7z",
        "7za",
        "nslookup",
        "installutil",
        "regasm",
        "regsvcs",
        "msbuild",
        "explorer",
        "xcopy",
        "robocopy",
        "expand",
        "hh",
        "wsl",
    ];
    let has_extension = [".exe", ".com", ".bat", ".cmd"]
        .iter()
        .any(|extension| name.ends_with(extension));
    has_extension || NATIVE.contains(&name)
}

fn is_assembled(name: Span) -> bool {
    let picks_letters = |index: usize| {
        name.token(index).is_some_and(|token| token.is_symbol("["))
            && name
                .group(index)
                .and_then(Span::only)
                .is_some_and(|picked| picked.kind == Kind::Pieces)
    };
    let builds_text =
        |token: &Token| token.is_one_of(&["-join", "-f", "-replace", "-creplace", "-split"]);
    let is_path = |token: &Token| token.kind == Kind::Text && token.text.contains(['\\', '/']);
    (name.start..name.end).any(picks_letters)
        || name.find(builds_text).is_some() && name.find(is_path).is_none()
}

fn passed_on(call: &CommandCall) -> Operand {
    let mut result = call.input.cloned().unwrap_or_default();
    for argument in call.arguments.all() {
        if !result.line.is_empty() {
            result.push(" ");
        }
        result.merge(argument);
    }
    result.kind = result.kind.or_else(|| ObjectKind::named_in(&result.line));
    result
}

fn argument_end(span: Span, start: usize) -> usize {
    let mut index = span.after(start);
    let mut continues = span.token(start).is_some_and(|token| token.is_symbol(","));
    while let Some(token) = span.token(index) {
        let is_comma = token.is_symbol(",");
        if token.spaced && !is_comma && !continues {
            break;
        }
        continues = is_comma;
        index = span.after(index);
    }
    index
}

fn quoted(text: &str) -> String {
    if text.contains([' ', '\t']) && !text.contains('"') {
        format!("\"{text}\"")
    } else {
        text.to_owned()
    }
}

fn powershell_parameter_names(group: Span) -> Vec<String> {
    group
        .commas()
        .iter()
        .filter_map(|parameter| {
            let index = parameter.find(|token| token.kind == Kind::Variable)?;
            parameter.token(index)
        })
        .map(|token| token.text.to_string())
        .collect()
}

fn finds_invoke_expression(pattern: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    pattern.contains('*')
        && ["invoke-expression", "iex"]
            .iter()
            .any(|command| matches_wildcard(&pattern, command))
}

fn matches_wildcard(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = text.strip_prefix(parts.next().unwrap_or("")) else {
        return false;
    };
    let mut last = "";
    for part in parts {
        let Some(found) = rest.find(part) else {
            return false;
        };
        rest = rest.get(found + part.len()..).unwrap_or("");
        last = part;
    }
    last.is_empty() || text.ends_with(last)
}

impl Token<'_> {
    fn was_hidden_command(&self) -> bool {
        self.hidden_letters > 0 && crate::keywords::contains(&self.text)
    }
}
