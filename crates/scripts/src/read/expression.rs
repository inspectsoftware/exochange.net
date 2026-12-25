use super::span::{Span, match_brackets};
use super::stride;
use super::view::View;
use crate::commands::{self, Command, is_url};
use crate::flow::{Entry, ObjectKind, Operand, Origin};
use crate::fold::{Folder, parse_number};
use crate::keywords;
use crate::lexers::JavaScriptLexer;
use crate::memory::{Decoded, Memory, Technique};
use crate::names::{BoundedStack, Name};
use crate::payload;
use crate::session::Context;
use crate::token::{Dialect, Kind, Token};
use report::{BehaviourId, Format};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

const MAX_RECURSION: usize = 160;
const TOKEN_COST: usize = 8;
const MIN_LITERAL_WITH_PAYLOAD: usize = 40;
const SCOPES_PER_DEPTH: u32 = 1 << 24;

#[derive(Debug, Clone, Default)]
pub(super) struct Definition {
    pub name: Option<String>,
    pub parameters: Vec<String>,
    pub entry: Option<Entry>,
}

pub struct Reader<'c, 's> {
    pub(super) context: &'c mut Context<'s>,
    pub(super) memory: Memory,
    pub(super) dialect: Dialect,
    pub(super) is_desktop: bool,
    pub(super) definition: Option<Definition>,
    pub(super) carried: BoundedStack<Option<Entry>>,
    pub(super) resumed: Option<Entry>,
    pub(super) aliases: HashMap<String, String>,
    pub(super) tables: HashMap<String, Vec<(String, Operand)>>,
    pub(super) lists: HashSet<String>,
    pub(super) subjects: Vec<Name>,
    outer_function: Option<String>,
    feeding: Option<Entry>,
    view: View,
    is_repeat: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Launcher {
    Directly,
    CommandPrompt,
}

pub(super) struct Target {
    pub word: String,
    pub is_property: bool,
}

#[derive(Default)]
struct Chain {
    total: Operand,
    current: Operand,
    owner: String,
    target: Option<Target>,
    is_declaring: bool,
}

impl Chain {
    fn commit(&mut self, separator: &str) {
        let current = std::mem::take(&mut self.current);
        self.total.merge(&current);
        self.total.push(separator);
        self.owner.clear();
        self.target = None;
    }

    fn is_at_start(&self) -> bool {
        self.total.line.is_empty() && self.current.line.is_empty()
    }
}

const fn format_of(dialect: Dialect) -> Format {
    match dialect {
        Dialect::PowerShell => Format::Powershell,
        Dialect::JavaScript => Format::Javascript,
        Dialect::VbScript => Format::Vbscript,
    }
}

const BROWSER_OBJECTS: &[&str] = &["document", "window", "navigator", "location"];

const DESKTOP_WORDS: &[&str] = &[
    "WScript",
    "wscript.shell",
    "Scripting.FileSystemObject",
    "Shell.Application",
    "ADODB.Stream",
    "WinHttp",
    "ServerXMLHTTP",
];

impl<'c, 's> Reader<'c, 's> {
    pub fn new(
        context: &'c mut Context<'s>,
        dialect: Dialect,
        source: &str,
        is_repeat: bool,
    ) -> Self {
        let is_desktop = dialect != Dialect::JavaScript || is_for_windows_script_host(source);
        let lists = match dialect {
            Dialect::PowerShell => stride::lists(source),
            _ => HashSet::new(),
        };
        let outer_function = context.function.clone();
        let mut memory = Memory::new(dialect, Rc::clone(&context.session.budget));
        let depth = u32::try_from(context.nesting).unwrap_or(0);
        memory.scopes.start_after(depth * SCOPES_PER_DEPTH);
        if dialect == Dialect::PowerShell {
            memory.leave_unresolved(stride::counters(source));
        }
        Self {
            context,
            memory,
            dialect,
            is_desktop,
            definition: None,
            carried: BoundedStack::new(),
            resumed: None,
            aliases: HashMap::new(),
            tables: HashMap::new(),
            lists,
            subjects: Vec::new(),
            outer_function,
            feeding: None,
            view: View::new(format_of(dialect)),
            is_repeat,
        }
    }

    pub fn read<'a>(&mut self, lexer: impl Iterator<Item = Token<'a>>) {
        let mut folder = Folder::new(self.dialect);
        for token in lexer {
            if !folder.ends_statement(&token) {
                folder.push(token, &mut self.memory);
                continue;
            }
            folder.finish(&mut self.memory);
            let is_boundary =
                token.kind == Kind::Break || matches!(token.symbol(), Some(";" | "{" | "}"));
            self.statement(folder.tokens(), is_boundary.then_some(&token));
            folder.clear();
            if !is_boundary {
                folder.push(token, &mut self.memory);
            }
        }
        folder.finish(&mut self.memory);
        self.statement(folder.tokens(), None);
        self.finish();
    }

    fn finish(&mut self) {
        if !self.is_repeat {
            for constant in self.memory.take_assembled() {
                if let Some((technique, bytes)) = payload::hidden_bytes(&constant.text) {
                    let at = constant.at;
                    self.context.open_suspected(Decoded {
                        technique,
                        bytes,
                        at,
                    });
                }
            }
        }
        self.open_decoded();
        self.view.flush(self.context);
        self.context
            .session
            .techniques
            .extend(&self.memory.techniques);
    }

    fn open_decoded(&mut self) {
        for decoded in std::mem::take(&mut self.memory.decoded) {
            self.context.open_decoded(decoded, None);
        }
    }

    fn statement(&mut self, tokens: &[Token], terminator: Option<&Token>) {
        if !self.is_repeat {
            self.view.push_statement(tokens, terminator);
            self.inspect_literals(tokens);
            if self.view.is_full() {
                self.view.flush(self.context);
            }
        }
        self.open_decoded();
        let partners = match_brackets(tokens);
        let span = Span::new(tokens, &partners);
        let opens_block = terminator.is_some_and(|token| token.is_symbol("{"));
        match self.dialect {
            Dialect::PowerShell => self.powershell_statement(span, opens_block),
            Dialect::JavaScript => self.javascript_statement(span, opens_block),
            Dialect::VbScript => self.vbscript_statement(span),
        }
        match terminator.and_then(Token::symbol) {
            Some("{") => self.open_block(),
            Some("}") => self.close_block(),
            _ => {}
        }
    }

    fn inspect_literals(&mut self, tokens: &[Token]) {
        let mut previous: Option<&Token> = None;
        for token in tokens {
            let mixes = previous.is_some_and(|operator| {
                operator.is_symbol("^") || operator.is_one_of(&["-bxor", "xor"])
            });
            if mixes
                && token.kind == Kind::Number
                && let Some(key) = parse_number(&token.text).and_then(|key| u8::try_from(key).ok())
            {
                self.context.session.note_xor_key(key);
            }
            previous = Some(token);
            if !matches!(token.kind, Kind::Text | Kind::Pieces) {
                continue;
            }
            if token.was_hidden() && keywords::contains(&token.text) {
                self.context.observe(BehaviourId::HidesCode, token.at);
            }
            if token.kind == Kind::Text {
                self.context.session.mentions_url |= is_url(&token.text);
                self.context.session.uses_child_process |=
                    matches!(token.text.as_ref(), "child_process" | "node:child_process");
            }
            if token.text.len() >= MIN_LITERAL_WITH_PAYLOAD
                && self.memory.charge(token.text.len())
                && let Some((technique, bytes)) = hidden_bytes(token)
            {
                self.context.open_suspected(Decoded {
                    technique,
                    bytes,
                    at: token.at,
                });
            }
        }
    }

    pub(super) fn open_block(&mut self) {
        let Some(definition) = self.definition.take() else {
            self.memory.scopes.open_block();
            return;
        };
        self.memory
            .scopes
            .open_function(definition.name.clone(), &definition.parameters);
        self.define(&definition);
        self.enter_function();
    }

    fn enter_function(&mut self) {
        let current = self.memory.scopes.current_function();
        let current = current.or(self.outer_function.as_deref());
        if self.context.function.as_deref() != current {
            self.context.function = current.map(str::to_owned);
        }
    }

    pub(super) fn define(&mut self, definition: &Definition) {
        let parameters: Vec<Name> = definition
            .parameters
            .iter()
            .map(|parameter| self.memory.scopes.resolve(parameter))
            .collect();
        if let Some(entry) = definition.entry {
            for parameter in &parameters {
                self.context.session.flow.taint_content(parameter, entry);
            }
        }
        if let Some(name) = &definition.name {
            self.context.session.flow.define(name, parameters);
        }
    }

    pub(super) fn close_block(&mut self) {
        self.resumed = self.carried.pop().flatten();
        if let Some(scope) = self.memory.close_scope() {
            self.context.session.flow.close_scope(scope);
        }
        self.enter_function();
    }

    pub(super) fn function(&self) -> Option<String> {
        self.memory.scopes.current_function().map(str::to_owned)
    }

    pub(super) fn function_key(&self, name: &str) -> String {
        if self.dialect == Dialect::JavaScript {
            format!("{}:{name}", self.memory.scopes.scope_of(name))
        } else {
            name.to_ascii_lowercase()
        }
    }

    pub(super) fn evaluate(
        &mut self,
        span: Span,
        read: impl FnOnce(&mut Self, Span) -> Operand,
    ) -> Operand {
        if self.context.recursion >= MAX_RECURSION {
            self.context.session.budget.stop();
            return Operand::default();
        }
        if !self.memory.charge(span.len() * TOKEN_COST) {
            return Operand::default();
        }
        self.context.recursion += 1;
        let value = read(self, span);
        self.context.recursion -= 1;
        value
    }

    pub(super) fn expression(&mut self, span: Span) -> Operand {
        self.evaluate(span, Self::read_expression)
    }

    fn read_expression(&mut self, span: Span) -> Operand {
        let mut chain = Chain::default();
        chain.current.entry = self.resumed.take();
        let mut index = span.start;
        while let Some(token) = span.token(index) {
            index = match token.kind {
                Kind::Text | Kind::Pieces | Kind::Number => {
                    let literal = self.literal(token);
                    chain.current.merge(&literal);
                    chain.target = None;
                    index + 1
                }
                Kind::Variable => {
                    chain
                        .current
                        .push_name(&self.memory.scopes.resolve(&token.text));
                    chain.owner = token.text.to_string();
                    chain.target = Some(Target {
                        word: token.text.to_string(),
                        is_property: false,
                    });
                    index + 1
                }
                Kind::Word => self.word(&mut chain, span, index, token),
                Kind::Symbol => self.symbol(&mut chain, span, index, token),
                Kind::Break => index + 1,
            };
        }
        let mut total = chain.total;
        total.merge(&chain.current);
        total
    }

    pub(super) fn literal(&self, token: &Token) -> Operand {
        let line = if token.kind == Kind::Pieces {
            token.pieces().collect::<Vec<_>>().join(" ")
        } else {
            token.text.to_string()
        };
        let entry = token
            .was_hidden()
            .then(|| self.context.entry(Origin::Decoded, token.at));
        Operand::text(line).or_entering(entry)
    }

    fn symbol(&mut self, chain: &mut Chain, span: Span, index: usize, token: &Token) -> usize {
        match token.text.as_ref() {
            "." | "::" | "?." => self.member(chain, span, index),
            "(" => {
                let after = span.after(index);
                let inside = span.group(index).unwrap_or(span.between(index, index));
                if span.token(after).is_some_and(|next| next.is_symbol("=>")) {
                    self.arrow(inside);
                    return after + 1;
                }
                let value = if self.dialect == Dialect::PowerShell {
                    self.pipeline(inside)
                } else {
                    self.expression(inside)
                };
                chain.current.merge(&value);
                chain.target = None;
                after
            }
            "[" => {
                if let Some(inside) = span.group(index) {
                    let is_called = span
                        .token(span.after(index))
                        .is_some_and(|next| next.is_symbol("("));
                    let is_unnamed = self.kind_of(&chain.current) == Some(ObjectKind::Unnamed);
                    if is_called && is_unnamed && is_looked_up(inside) {
                        self.context.observe(BehaviourId::HidesCode, token.at);
                        self.context.run_hidden(Technique::AssembledText, token.at);
                    }
                    let value = self.expression(inside);
                    if chain.current.line.is_empty() {
                        chain.current.merge(&value);
                    }
                    chain.current.entry = chain.current.entry.or(value.entry);
                }
                span.after(index)
            }
            "{" => {
                if let Some(inside) = span.group(index) {
                    let value = self.block(inside);
                    let is_table = inside
                        .token(inside.start + 1)
                        .is_some_and(|token| token.is_symbol("="));
                    if is_table && chain.current.line.is_empty() {
                        chain.current.merge(&value);
                    }
                    chain.current.entry = chain.current.entry.or(value.entry);
                }
                span.after(index)
            }
            ")" | "]" | "}" => index + 1,
            "=" if self.assigns(chain) => self.assignment(chain, span, index, false),
            "+=" => self.assignment(chain, span, index, true),
            "," => {
                chain.commit(" ");
                index + 1
            }
            "^" if self.dialect == Dialect::JavaScript => {
                chain.commit("");
                index + 1
            }
            "+" | "&" => {
                chain.commit("");
                index + 1
            }
            _ => {
                chain.commit(" ");
                index + 1
            }
        }
    }

    fn assigns(&self, chain: &Chain) -> bool {
        chain.target.is_some() && (self.dialect != Dialect::VbScript || chain.total.line.is_empty())
    }

    fn assignment(&mut self, chain: &mut Chain, span: Span, index: usize, appends: bool) -> usize {
        let rest = span.between(index + 1, span.end);
        let end = if self.dialect == Dialect::JavaScript {
            rest.find(|token| token.is_symbol(",")).unwrap_or(span.end)
        } else {
            span.end
        };
        let right = span.between(index + 1, end);
        let value = if self.dialect == Dialect::PowerShell {
            self.pipeline(right)
        } else {
            self.expression(right)
        };
        if let Some(target) = chain.target.take() {
            self.assign(&target, right, &value, appends);
        }
        chain.current = value;
        end
    }

    pub(super) fn assign(&mut self, target: &Target, right: Span, value: &Operand, appends: bool) {
        let name = self.memory.scopes.resolve(&target.word);
        if target.is_property {
            self.context.session.flow.absorb(&name, value);
            return;
        }
        if let Some(definition) = &mut self.definition {
            definition.name.get_or_insert(match self.dialect {
                Dialect::JavaScript => {
                    format!(
                        "{}:{}",
                        self.memory.scopes.scope_of(&target.word),
                        target.word
                    )
                }
                _ => target.word.to_ascii_lowercase(),
            });
        }
        let Name::Variable { scope, name: key } = &name else {
            return;
        };
        let repeats_target = |token: &Token| {
            matches!(token.kind, Kind::Word | Kind::Variable)
                && token.text.eq_ignore_ascii_case(&target.word)
        };
        let appended = match (
            right.token(right.start),
            right.token(right.start + 1),
            right.token(right.start + 2),
        ) {
            (Some(first), Some(operator), Some(added))
                if right.end == right.start + 3
                    && repeats_target(first)
                    && matches!(operator.symbol(), Some("+" | "&"))
                    && added.is_literal() =>
            {
                Some(added)
            }
            (Some(added), None, None) if appends && added.is_literal() => Some(added),
            _ => None,
        };
        match (appended, right.only()) {
            (Some(added), _) => self.memory.append(*scope, key, added),
            (None, Some(only)) if only.is_literal() && !appends => {
                self.memory.remember(*scope, key, only);
            }
            _ => self.memory.forget(*scope, key),
        }
        let function = self.function();
        if function.as_deref() == Some(key) && self.dialect == Dialect::VbScript {
            self.context
                .session
                .flow
                .return_value(function.as_deref(), value);
        }
        let extends_itself = appends
            || (right.token(right.start).is_some_and(repeats_target)
                && right
                    .token(right.start + 1)
                    .is_some_and(|operator| operator.is_symbol("+")));
        if extends_itself && self.collects_scattered_letters(right) {
            let at = right.first().map_or(0, |first| first.at);
            let letters = self.scattered_letters(at);
            self.context.session.flow.absorb(&name, &letters);
        } else if appends || appended.is_some() {
            self.context.session.flow.absorb(&name, value);
        } else {
            self.context.session.flow.assign(&name, value);
        }
    }

    fn arrow(&mut self, parameters: Span) {
        let names: Vec<String> = parameters
            .commas()
            .iter()
            .filter_map(|parameter| parameter.first())
            .filter(|token| token.kind == Kind::Word)
            .map(|token| token.text.to_string())
            .collect();
        self.arrow_with(names);
    }

    fn arrow_with(&mut self, parameters: Vec<String>) {
        for parameter in &parameters {
            self.memory.scopes.declare(parameter);
            if let Some(entry) = self.feeding {
                let name = self.memory.scopes.resolve(parameter);
                self.context.session.flow.taint_content(&name, entry);
            }
        }
        self.definition = Some(Definition {
            name: None,
            parameters,
            entry: self.feeding,
        });
    }

    fn word(&mut self, chain: &mut Chain, span: Span, index: usize, token: &Token) -> usize {
        let word = token.text.as_ref();
        match self.dialect {
            Dialect::PowerShell => {
                if word.starts_with('[') {
                    chain.owner = word.to_owned();
                    if matches!(word, "[char]" | "[char[]]") {
                        let entry = self.context.entry(Origin::Decoded, token.at);
                        chain.current.entry.get_or_insert(entry);
                    }
                } else if word.starts_with('-') {
                    chain.commit(" ");
                    if word.eq_ignore_ascii_case("-bxor") {
                        let entry = self.context.entry(Origin::Decoded, token.at);
                        chain.total.entry.get_or_insert(entry);
                    }
                } else {
                    chain.current.push(word);
                    chain.owner = word.to_ascii_lowercase();
                }
                return index + 1;
            }
            Dialect::JavaScript => match word {
                "var" | "let" | "const" => {
                    chain.is_declaring = true;
                    return index + 1;
                }
                "function" => return self.function_literal(span, index),
                "return" | "typeof" | "void" | "delete" | "await" | "yield" | "instanceof"
                | "throw" | "case" | "else" | "do" | "async" | "new" | "export" | "default" => {
                    return index + 1;
                }
                "of" | "in" => {
                    let rest = span.between(index + 1, span.end);
                    let value = self.expression(rest);
                    if let Some(target) = chain.target.take() {
                        let name = self.memory.scopes.resolve(&target.word);
                        self.context.session.flow.assign(&name, &value);
                    }
                    return span.end;
                }
                _ if word.starts_with('/') => {
                    chain.target = None;
                    return index + 1;
                }
                _ => {}
            },
            Dialect::VbScript => {
                if token.is_one_of(&[
                    "new", "not", "and", "or", "is", "mod", "xor", "set", "call", "dim", "const",
                    "private", "public", "to", "step", "each", "nothing", "true", "false", "empty",
                    "null",
                ]) {
                    chain.commit(" ");
                    return index + 1;
                }
            }
        }
        let next = span.token(index + 1);
        if next.is_some_and(|next| next.is_symbol("=>")) {
            self.arrow_with(vec![word.to_owned()]);
            return index + 2;
        }
        if next.is_some_and(|next| next.is_symbol("(")) {
            let inside = span.group(index + 1).unwrap_or(span.between(index, index));
            let value = self.call_function(word, inside.commas(), token.at);
            chain.current.merge(&value);
            chain.owner = word.to_ascii_lowercase();
            chain.target = Some(Target {
                word: word.to_owned(),
                is_property: true,
            });
            return span.after(index + 1);
        }
        if chain.is_at_start() && self.takes_bare_arguments(next) {
            let rest = span.between(index + 1, span.end);
            let value = self.call_function(word, rest.commas(), token.at);
            chain.current.merge(&value);
            return span.end;
        }
        if chain.is_declaring && chain.current.line.is_empty() {
            self.memory.scopes.declare(word);
        }
        chain.current.push_name(&self.memory.scopes.resolve(word));
        chain.owner = word.to_ascii_lowercase();
        chain.target = Some(Target {
            word: word.to_owned(),
            is_property: false,
        });
        index + 1
    }

    fn takes_bare_arguments(&self, next: Option<&Token>) -> bool {
        const OPERATORS: &[&str] = &["and", "or", "is", "mod", "xor", "then", "to", "in", "step"];
        self.dialect == Dialect::VbScript
            && next.is_some_and(|next| {
                next.is_literal()
                    || (next.spaced && next.kind == Kind::Word && !next.is_one_of(OPERATORS))
            })
    }

    fn function_literal(&mut self, span: Span, index: usize) -> usize {
        let mut at = index + 1;
        if span.token(at).is_some_and(|token| token.is_symbol("*")) {
            at += 1;
        }
        let name = span
            .token(at)
            .filter(|token| token.kind == Kind::Word)
            .map(|token| token.text.to_string());
        if let Some(name) = &name {
            at += 1;
            self.memory.scopes.declare(name);
        }
        let parameters = span
            .group(at)
            .map(|group| {
                group
                    .commas()
                    .iter()
                    .filter_map(|parameter| parameter.first())
                    .map(|token| token.text.to_string())
                    .collect()
            })
            .unwrap_or_default();
        self.definition = Some(Definition {
            name: name.map(|name| self.function_key(&name)),
            parameters,
            entry: self.feeding,
        });
        span.after(at)
    }

    fn call_function(&mut self, name: &str, arguments: Vec<Span>, at: usize) -> Operand {
        let feeding = self
            .function_source(name)
            .map(|origin| self.enter(origin, at));
        let runs_later = arguments
            .first()
            .is_some_and(|first| self.dialect == Dialect::JavaScript && holds_function(*first));
        let arguments = self.arguments(arguments, feeding);
        if runs_later && matches!(name, "setTimeout" | "setInterval") {
            return Operand::default();
        }
        self.global_function(name, &arguments, at)
            .or_entering(feeding)
    }

    pub(super) fn enter(&mut self, origin: Origin, at: usize) -> Entry {
        match origin {
            Origin::Downloaded => self.context.download(at),
            Origin::Decoded => self.context.entry(origin, at),
        }
    }

    fn arguments(&mut self, arguments: Vec<Span>, feeding: Option<Entry>) -> Vec<Operand> {
        let outer = std::mem::replace(&mut self.feeding, feeding);
        let values = arguments
            .into_iter()
            .map(|argument| {
                let receives_code = argument
                    .only()
                    .filter(|only| only.is_one_of(&["eval", "Function"]));
                if let (Some(receiver), Some(entry)) = (receives_code, feeding) {
                    self.run_code(&Operand::entering(entry), receiver.at);
                }
                self.expression(argument)
            })
            .collect();
        self.feeding = outer;
        values
    }

    fn member(&mut self, chain: &mut Chain, span: Span, index: usize) -> usize {
        let Some(member) = span.token(index + 1) else {
            return index + 1;
        };
        if !matches!(member.kind, Kind::Word | Kind::Text) {
            return index + 1;
        }
        let name = member.text.to_ascii_lowercase();
        let next = span.token(index + 2);
        let is_static = span.token(index).is_some_and(|token| token.is_symbol("::"));
        if self.dialect == Dialect::VbScript
            && chain.current.line.is_empty()
            && let Some(subject) = self.subjects.last()
        {
            chain.current.push_name(subject);
        }
        let owner = std::mem::take(&mut chain.owner);
        let is_call = next.is_some_and(|next| {
            next.is_symbol("(") && (self.dialect != Dialect::PowerShell || !next.spaced)
        });
        let takes_rest = !is_call && chain.total.line.is_empty() && self.takes_bare_arguments(next);
        if is_call || takes_rest {
            let (arguments, after) = if is_call {
                let inside = span.group(index + 2).unwrap_or(span.between(index, index));
                (inside.commas(), span.after(index + 2))
            } else {
                (span.between(index + 2, span.end).commas(), span.end)
            };
            let receiver = std::mem::take(&mut chain.current);
            let source = self.member_source(&owner, &name, &receiver, is_static);
            let entry = source.map(|origin| self.enter(origin, member.at));
            let feeding = entry.or_else(|| self.context.session.flow.entry_of(&receiver));
            let arguments = self.arguments(arguments, feeding);
            let runs_at_once = span.token(after).is_some_and(|next| next.is_symbol("("));
            let call = super::methods::Call {
                runs_at_once,
                receiver: &receiver,
                owner: &owner,
                name: &name,
                arguments: &arguments,
                at: member.at,
            };
            chain.current = self.method(&call).or_entering(entry);
            chain.owner = name;
            chain.target = chain.target.take().map(|target| Target {
                is_property: true,
                ..target
            });
            return after;
        }
        if matches!(
            owner.as_str(),
            "this" | "window" | "self" | "globalthis" | "module" | "exports"
        ) {
            chain.current = Operand::default();
            chain.current.push_name(&Name::Variable {
                scope: 0,
                name: member.text.to_string(),
            });
            chain.target = Some(Target {
                word: member.text.to_string(),
                is_property: false,
            });
        } else {
            let source = self.property_source(&name);
            let entry = source.map(|origin| self.enter(origin, member.at));
            chain.current.entry = chain.current.entry.or(entry);
            if matches!(name.as_str(), "length" | "count" | "status" | "statuscode") {
                chain.current = Operand::default();
            }
            chain.target = chain.target.take().map(|target| Target {
                is_property: true,
                ..target
            });
        }
        chain.owner = name;
        index + 2
    }

    pub(super) fn kind_of(&self, operand: &Operand) -> Option<ObjectKind> {
        self.context.session.flow.kind_of(operand)
    }

    pub(super) fn run_code(&mut self, code: &Operand, at: usize) {
        let format = format_of(self.dialect);
        self.context.run_code(code, at);
        if self.dialect == Dialect::PowerShell {
            self.context.observe(BehaviourId::RunsCommands, at);
        }
        if !code.is_constant() {
            return;
        }
        if code.entry.is_some() {
            let decoded = Decoded {
                technique: Technique::AssembledText,
                bytes: code.line.as_bytes().to_vec(),
                at,
            };
            self.context.open_decoded(decoded, Some(format));
        } else {
            self.context.read_inner(&code.line, format, at);
        }
    }

    pub(super) fn launch(&mut self, parts: &[Operand], through: Launcher, at: usize) {
        let Some(program) = parts.first() else {
            return;
        };
        if self.context.session.flow.only_passes_data(program) {
            self.context.observe(BehaviourId::RunsCommands, at);
        } else {
            self.context.run_program(program, at);
        }
        let line = parts
            .iter()
            .map(|part| part.line.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        if through == Launcher::CommandPrompt {
            self.context.read_inner(&line, Format::Batch, at);
        } else {
            let line = line.as_str();
            let input = None;
            commands::interpret(self.context, &Command { line, at, input });
        }
    }

    pub(super) fn store(&mut self, file: &Operand, content: &Operand) {
        self.context.store(file, content);
    }
}

fn is_for_windows_script_host(source: &str) -> bool {
    let mentions = |words: &[&str]| words.iter().any(|word| source.contains(word));
    mentions(DESKTOP_WORDS) || (source.contains("ActiveXObject") && !uses_a_browser(source))
}

fn uses_a_browser(source: &str) -> bool {
    let mut follows_member_access = false;
    let mut follows_browser_object = false;
    JavaScriptLexer::new(source).any(|token| {
        let is_object = token.kind == Kind::Word && BROWSER_OBJECTS.contains(&token.text.as_ref());
        let is_request = token.kind == Kind::Word && token.text == "XMLHttpRequest";
        let is_member_access = token.is_member_access();
        let is_use = is_request
            || (is_object && follows_member_access)
            || (is_member_access && follows_browser_object);
        follows_member_access = is_member_access;
        follows_browser_object = is_object;
        is_use
    })
}

fn is_looked_up(name: Span) -> bool {
    name.find(|token| matches!(token.symbol(), Some("(" | "[")))
        .is_some()
}

fn hidden_bytes(token: &Token) -> Option<(Technique, Vec<u8>)> {
    if token.kind == Kind::Text {
        return payload::hidden_bytes(&token.text);
    }
    payload::numbers(token.pieces())
        .map(|bytes| (Technique::CharacterCodes, bytes))
        .or_else(|| payload::hidden_bytes(&token.pieces().collect::<String>()))
}

fn holds_function(argument: Span) -> bool {
    (argument.start..argument.end)
        .filter_map(|index| argument.token(index))
        .any(|token| token.is_symbol("=>") || token.is_one_of(&["function"]))
}
