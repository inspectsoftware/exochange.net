use super::expression::{Definition, Launcher, Reader};
use super::span::Span;
use crate::flow::{ObjectKind, Operand, Origin};
use crate::names::Name;
use crate::token::{Dialect, Kind, Token};

const MAX_SUBJECTS: usize = 64;
const MAX_LEADING_KEYWORDS: usize = 16;

impl Reader<'_, '_> {
    pub(super) fn javascript_statement(&mut self, span: Span, opens_block: bool) {
        self.definition = None;
        if opens_block && let Some(definition) = self.method_definition(span) {
            self.definition = Some(definition);
            return;
        }
        self.unpack(span);
        if span.first().is_some_and(|first| first.is_word("import")) {
            self.import(span);
            return;
        }
        let is_continuation = span
            .first()
            .is_some_and(|first| matches!(first.symbol(), Some(")" | "]" | "," | "." | "(")));
        if !is_continuation {
            self.resumed = None;
        }
        let mut rest = span;
        let mut returns = false;
        for _ in 0..MAX_LEADING_KEYWORDS {
            let Some(first) = rest.first() else {
                break;
            };
            if first.is_one_of(&["if", "while", "for", "switch", "catch", "with"])
                && let Some(condition) = rest.group(rest.start + 1)
            {
                self.expression(condition);
                rest = rest.between(rest.after(rest.start + 1), rest.end);
            } else if first.is_one_of(&["else", "do", "try", "finally"]) {
                rest = rest.between(rest.start + 1, rest.end);
            } else {
                returns = first.is_word("return");
                break;
            }
        }
        let value = self.expression(rest);
        if returns {
            let function = self.function();
            self.context
                .session
                .flow
                .return_value(function.as_deref(), &value);
        }
        if opens_block {
            let entry = self.context.session.flow.entry_of(&value);
            self.carried.push(entry);
            if !rest_ends_with_function(span) {
                self.definition = None;
            }
        } else {
            self.definition = None;
        }
    }

    fn import(&mut self, span: Span) {
        let Some(from) = span.find(|token| token.is_word("from")) else {
            return;
        };
        let (Some(name), Some(module)) = (span.token(from - 1), span.token(from + 1)) else {
            return;
        };
        if name.kind == Kind::Word && module.kind == Kind::Text {
            let mut value = Operand::text(module.text.as_ref());
            value.kind = module_kind(&module.text);
            let name = self.memory.scopes.resolve(&name.text);
            self.context.session.flow.assign(&name, &value);
        }
    }

    fn method_definition(&mut self, span: Span) -> Option<Definition> {
        let group_at = span.find(|token| token.is_symbol("("))?;
        let name = span.token(group_at.checked_sub(1)?)?;
        let is_method = span.after(group_at) == span.end
            && name.kind == Kind::Word
            && !name.is_one_of(&["if", "while", "for", "switch", "catch", "with", "function"])
            && span
                .between(span.start, group_at - 1)
                .find(|token| {
                    !token.is_one_of(&["async", "static", "get", "set"]) && !token.is_symbol("*")
                })
                .is_none();
        if !is_method {
            return None;
        }
        self.carried.push(None);
        Some(Definition {
            name: Some(self.function_key(&name.text)),
            parameters: parameter_names(span.group(group_at)?),
            entry: None,
        })
    }

    pub(super) fn vbscript_statement(&mut self, span: Span) {
        let mut rest = span;
        while let Some(first) = rest.first() {
            if first.is_one_of(&["function", "sub"]) {
                self.vbscript_procedure(rest);
                return;
            }
            if first.is_word("end") {
                let ends_procedure = rest
                    .token(rest.start + 1)
                    .is_some_and(|what| what.is_one_of(&["function", "sub"]));
                if ends_procedure {
                    self.close_block();
                }
                if rest
                    .token(rest.start + 1)
                    .is_some_and(|what| what.is_word("with"))
                {
                    self.subjects.pop();
                }
                return;
            }
            if first.is_word("with") {
                self.open_subject(rest.between(rest.start + 1, rest.end));
                return;
            }
            if first.is_word("for")
                && let Some(list_at) = rest.find(|token| token.is_word("in"))
                && let Some(variable) = rest.token(list_at - 1)
            {
                let value = self.expression(rest.between(list_at + 1, rest.end));
                let name = self.memory.scopes.resolve(&variable.text);
                self.context.session.flow.assign(&name, &value);
                return;
            }
            if first.is_one_of(&[
                "private", "public", "default", "if", "elseif", "while", "do", "until", "loop",
                "select", "case", "set", "call", "const", "else", "for",
            ]) {
                rest = rest.between(rest.start + 1, rest.end);
                continue;
            }
            break;
        }
        self.expression(rest);
    }

    fn open_subject(&mut self, span: Span) {
        let value = self.expression(span);
        let subject = value.only_name().unwrap_or_else(|| {
            let name = Name::global(&format!("with {}", self.subjects.len()));
            self.context.session.flow.assign(&name, &value);
            name
        });
        if self.subjects.len() < MAX_SUBJECTS {
            self.subjects.push(subject);
        }
    }

    fn vbscript_procedure(&mut self, span: Span) {
        let Some(name) = span.token(span.start + 1) else {
            return;
        };
        let parameters = span
            .group(span.start + 2)
            .map(|group| {
                group
                    .commas()
                    .iter()
                    .filter_map(|parameter| parameter.token(parameter.end.checked_sub(1)?))
                    .map(|token| token.text.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        self.definition = Some(Definition {
            name: Some(name.text.to_ascii_lowercase()),
            parameters,
            entry: None,
        });
        self.open_block();
    }

    pub(super) fn function_source(&self, name: &str) -> Option<Origin> {
        match name.to_ascii_lowercase().as_str() {
            "atob" => Some(Origin::Decoded),
            "fetch" if self.context.session.uses_child_process => Some(Origin::Downloaded),
            "chr" | "chrw" | "chrb" | "strreverse" if self.dialect == Dialect::VbScript => {
                Some(Origin::Decoded)
            }
            _ => {
                let mut callee = Operand::default();
                callee.push_name(&self.memory.scopes.resolve(name));
                (self.dialect == Dialect::JavaScript
                    && self.kind_of(&callee) == Some(ObjectKind::Http))
                .then_some(Origin::Downloaded)
            }
        }
    }

    pub(super) fn global_function(
        &mut self,
        name: &str,
        arguments: &[Operand],
        at: usize,
    ) -> Operand {
        let first = arguments.first();
        let lowered = name.to_ascii_lowercase();
        match lowered.as_str() {
            "eval" | "execscript" | "execute" | "executeglobal" => {
                if let Some(code) = first {
                    self.run_code(code, at);
                }
                return Operand::default();
            }
            "function" => {
                if let Some(code) = arguments.last() {
                    self.run_code(code, at);
                }
                return Operand::default();
            }
            "settimeout" | "setinterval" => {
                if let Some(code) = first.filter(|code| code.entry.is_some()) {
                    self.run_code(code, at);
                }
                return Operand::default();
            }
            "activexobject" | "createobject" | "getobject" => return self.object(first, at),
            "require" => {
                let mut module = first.cloned().unwrap_or_default();
                module.kind = module_kind(&module.line);
                return module;
            }
            _ => {}
        }
        let mut callee = Operand::default();
        callee.push_name(&self.memory.scopes.resolve(name));
        let starts_programs = self.context.session.uses_child_process
            || self.kind_of(&callee) == Some(ObjectKind::ChildProcess);
        let launcher = match name {
            "exec" | "execSync" => Some((1, Launcher::CommandPrompt)),
            "spawn" | "spawnSync" | "execFile" | "execFileSync" => Some((2, Launcher::Directly)),
            _ => None,
        };
        if let Some((count, launcher)) = launcher.filter(|_| starts_programs) {
            self.launch(arguments.get(..count).unwrap_or(arguments), launcher, at);
        }
        let positions: Vec<(usize, Operand)> = arguments.iter().cloned().enumerate().collect();
        let place = self.context.place(at);
        let key = self.function_key(name);
        let returned = self.context.session.flow.call(&key, &positions, place);
        let mut result = Operand::default().or_entering(returned);
        for argument in arguments {
            result.push(" ");
            result.merge(argument);
        }
        let names_hidden_object = arguments
            .first()
            .filter(|first| first.is_constant() && first.entry.is_some());
        result.kind = names_hidden_object.and_then(|first| ObjectKind::named_in(&first.line));
        result
    }
}

fn parameter_names(group: Span) -> Vec<String> {
    group
        .commas()
        .iter()
        .filter_map(|parameter| parameter.first())
        .filter(|token| token.kind == Kind::Word)
        .map(|token| token.text.to_string())
        .collect()
}

fn rest_ends_with_function(span: Span) -> bool {
    let last = span.end.checked_sub(1).and_then(|last| span.token(last));
    last.is_some_and(|last: &Token| last.is_symbol("=>") || last.is_symbol(")"))
}

fn module_kind(module: &str) -> Option<ObjectKind> {
    match module.strip_prefix("node:").unwrap_or(module) {
        "http" | "https" | "http2" | "axios" | "node-fetch" | "got" | "request" | "needle"
        | "superagent" | "undici" => Some(ObjectKind::Http),
        "child_process" => Some(ObjectKind::ChildProcess),
        "fs" => Some(ObjectKind::FileSystem),
        "vm" => Some(ObjectKind::VirtualMachine),
        _ => None,
    }
}
