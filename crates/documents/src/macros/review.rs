use super::constants::Constants;
use super::statements::{Statement, Statements, Token};
use crate::office::address::is_remote;
use crate::programs::names_program;
use crate::text::capped;

const MOST_SPOTS: usize = 1_000;
const LONGEST_CALL: usize = 1_000;
const MOST_ARGUMENTS_READ: usize = 200_000;
pub const SPOT_CHARACTERS: usize = 400;

const ENTRY_POINTS: [&str; 35] = [
    "Auto_Activate",
    "Auto_Close",
    "Auto_Deactivate",
    "Auto_Exec",
    "Auto_Exit",
    "Auto_New",
    "Auto_Open",
    "AutoClose",
    "AutoExec",
    "AutoExit",
    "AutoNew",
    "AutoOpen",
    "Document_BeforeClose",
    "Document_Close",
    "Document_New",
    "Document_Open",
    "DocumentBeforeClose",
    "DocumentChange",
    "DocumentOpen",
    "NewDocument",
    "OnSlideShowPageChange",
    "SlideShowBegin",
    "Workbook_Activate",
    "Workbook_AddinInstall",
    "Workbook_BeforeClose",
    "Workbook_Close",
    "Workbook_Deactivate",
    "Workbook_Open",
    "Workbook_SheetActivate",
    "Workbook_SheetCalculate",
    "Workbook_WindowActivate",
    "WorkbookOpen",
    "Worksheet_Activate",
    "Worksheet_Calculate",
    "App_DocumentOpen",
];

const CONTROL_EVENTS: [&str; 24] = [
    "BeforeNavigate2",
    "BeforeScriptExecute",
    "DocumentComplete",
    "DownloadBegin",
    "DownloadComplete",
    "FileDownload",
    "GotFocus",
    "Layout",
    "LostFocus",
    "MouseEnter",
    "MouseHover",
    "MouseLeave",
    "MouseMove",
    "NavigateComplete2",
    "NavigateError",
    "OnConnecting",
    "OnDisconnected",
    "Painted",
    "Painting",
    "ProgressChange",
    "PropertyChange",
    "Resize",
    "StatusTextChange",
    "TitleChange",
];

const PROGRAM_CLASSES: [&str; 11] = [
    "wscript.shell",
    "wshshell",
    "shell.application",
    "shell32.shell",
    "scriptcontrol",
    "schedule.service",
    "schedule.schedule",
    "taskscheduler.taskscheduler",
    "mmc20.application",
    "shellbrowserwindow",
    "new:",
];

const DOWNLOAD_CLASSES: [&str; 4] = [
    "xmlhttp",
    "winhttprequest",
    "internetexplorer.application",
    "inetctls.inet",
];

const PROGRAM_IMPORTS: [&str; 16] = [
    "createprocess",
    "createremotethread",
    "createthread",
    "heapcreate",
    "ntallocatevirtualmemory",
    "ntcreatethreadex",
    "ntwritevirtualmemory",
    "queueuserapc",
    "resumethread",
    "rtlcreateuserthread",
    "setthreadcontext",
    "shellexecute",
    "virtualalloc",
    "virtualprotect",
    "winexec",
    "writeprocessmemory",
];

const DOWNLOAD_IMPORTS: [&str; 6] = [
    "urldownloadto",
    "internetopenurl",
    "internetreadfile",
    "httpsendrequest",
    "httpopenrequest",
    "winhttpopen",
];

const COMPILED_NAMES: [(&str, Effect); 7] = [
    ("wscript.shell", Effect::StartsProgram),
    ("shell.application", Effect::StartsProgram),
    ("powershell", Effect::StartsProgram),
    ("cmd.exe", Effect::StartsProgram),
    ("mshta", Effect::StartsProgram),
    ("xmlhttp", Effect::Downloads),
    ("urldownloadtofile", Effect::Downloads),
];

const OPERATORS: [&str; 12] = [
    "And", "As", "Eqv", "Imp", "In", "Is", "Like", "Mod", "Or", "Then", "To", "Xor",
];

const NOT_BEFORE_A_CALL: [&str; 19] = [
    "As",
    "ByRef",
    "ByVal",
    "Class",
    "Const",
    "Dim",
    "End",
    "Function",
    "Get",
    "Let",
    "New",
    "Optional",
    "ParamArray",
    "Private",
    "Property",
    "Public",
    "ReDim",
    "Set",
    "Sub",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    StartsProgram,
    Downloads,
    WritesFile,
}

#[derive(Clone, Copy)]
pub enum Place {
    Line(u32),
    Formula,
    DefinedName,
    CompiledCode,
}

pub struct Spot {
    pub name: String,
    pub place: Place,
    pub text: String,
}

pub struct Call {
    pub spot: Spot,
    pub effect: Effect,
}

#[derive(Default)]
pub struct Review {
    pub entries: Vec<Spot>,
    pub calls: Vec<Call>,
    pub is_incomplete: bool,
    arguments_read: usize,
    computed_class: Option<Call>,
    uses_computed_class: bool,
}

pub fn review(source: &str, extra_entry_points: &[String]) -> Review {
    let mut constants = Constants::new();
    for statement in Statements::of(source) {
        constants.resolve(&statement.tokens);
    }
    let mut review = Review::default();
    for statement in Statements::of(source) {
        if is_boilerplate(&statement.tokens) {
            continue;
        }
        let tokens = constants.resolve(&statement.tokens);
        review.add_entry(&statement, &tokens, extra_entry_points);
        review.add_calls(&statement, &tokens);
    }
    if review.uses_computed_class {
        review.calls.extend(review.computed_class.take());
    }
    review.is_incomplete |= constants.is_exhausted();
    review
}

pub fn review_compiled(compiled: &[u8], source: &str) -> Vec<Call> {
    let compiled = String::from_utf8_lossy(compiled).to_ascii_lowercase();
    let source = source.to_ascii_lowercase();
    COMPILED_NAMES
        .iter()
        .filter(|(name, _)| compiled.contains(name) && !source.contains(name))
        .map(|&(name, effect)| Call {
            spot: Spot {
                name: name.to_owned(),
                place: Place::CompiledCode,
                text: name.to_owned(),
            },
            effect,
        })
        .collect()
}

pub fn compiled_entries(names: &[u8]) -> Vec<Spot> {
    let names = String::from_utf8_lossy(names);
    names
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|word| {
            ENTRY_POINTS
                .iter()
                .any(|entry| word.eq_ignore_ascii_case(entry))
        })
        .take(1)
        .map(|word| Spot {
            name: word.to_owned(),
            place: Place::CompiledCode,
            text: word.to_owned(),
        })
        .collect()
}

fn is_boilerplate(tokens: &[Token]) -> bool {
    tokens
        .first()
        .is_some_and(|first| first.is_any_word(&["Attribute", "Option"]))
}

fn runs_by_itself(procedure: &str, extra_entry_points: &[String]) -> bool {
    let is = |known: &&str| procedure.eq_ignore_ascii_case(known);
    let handles_control_event = procedure.rsplit_once('_').is_some_and(|(control, event)| {
        !control.eq_ignore_ascii_case("UserForm")
            && CONTROL_EVENTS
                .iter()
                .any(|known| event.eq_ignore_ascii_case(known))
    });
    ENTRY_POINTS.iter().any(is)
        || handles_control_event
        || extra_entry_points
            .iter()
            .any(|known| procedure.eq_ignore_ascii_case(known))
}

impl Review {
    fn add_entry(
        &mut self,
        statement: &Statement,
        tokens: &[Token],
        extra_entry_points: &[String],
    ) {
        let declaration = tokens
            .iter()
            .position(|token| token.is_any_word(&["Sub", "Function"]));
        let Some(position) = declaration.filter(|&position| position < 4) else {
            return;
        };
        let modifiers = tokens.get(..position).unwrap_or_default();
        let ends_or_imports = modifiers
            .iter()
            .any(|token| token.is_any_word(&["End", "Exit", "Declare"]));
        if let Some(Token::Word(name)) = tokens.get(position + 1)
            && !ends_or_imports
            && runs_by_itself(name, extra_entry_points)
        {
            self.entries.push(spot(name, statement));
            self.entries.truncate(MOST_SPOTS);
        }
    }

    fn add_calls(&mut self, statement: &Statement, tokens: &[Token]) {
        if let Some((name, effect)) = import(tokens) {
            self.add_call(name, effect, statement);
            return;
        }
        for index in 0..tokens.len() {
            let before = index.checked_sub(1).and_then(|before| tokens.get(before));
            let Some((Token::Word(word), after)) =
                tokens.get(index..).and_then(<[Token]>::split_first)
            else {
                continue;
            };
            if let Some((name, effect)) = call(before, word, after) {
                self.add_call(name, effect, statement);
            } else if before.is_some_and(|before| before.is_symbol('.'))
                && word.eq_ignore_ascii_case("OpenTextFile")
                && self.asks_to_write(after)
            {
                self.add_call(format!(".{word}"), Effect::WritesFile, statement);
            }
            self.note_computed_class(before, word, after, statement);
        }
        if let Some(name) = writes_file(tokens) {
            self.add_call(name, Effect::WritesFile, statement);
        }
    }

    fn asks_to_write(&mut self, after: &[Token]) -> bool {
        let mut open_brackets = 0_usize;
        let has_brackets = after.first().is_some_and(|first| first.is_symbol('('));
        let mut writes = false;
        for (read, token) in after.iter().enumerate() {
            if read == LONGEST_CALL || self.arguments_read >= MOST_ARGUMENTS_READ {
                self.is_incomplete = true;
                break;
            }
            self.arguments_read += 1;
            if token.is_symbol('(') {
                open_brackets += 1;
            } else if token.is_symbol(')') {
                open_brackets = open_brackets.saturating_sub(1);
            }
            writes = token.is_any_word(&["ForWriting", "ForAppending"])
                || matches!(token, Token::Number(2 | 8));
            if writes || (has_brackets && open_brackets == 0) {
                break;
            }
        }
        writes
    }

    fn add_call(&mut self, name: String, effect: Effect, statement: &Statement) {
        if self.calls.len() < MOST_SPOTS {
            self.calls.push(Call {
                spot: spot(&name, statement),
                effect,
            });
        }
    }

    fn note_computed_class(
        &mut self,
        before: Option<&Token>,
        word: &str,
        after: &[Token],
        statement: &Statement,
    ) {
        let is = |names: &[&str]| names.iter().any(|name| word.eq_ignore_ascii_case(name));
        let is_member = before.is_some_and(|before| before.is_symbol('.'));
        if is_member && is(&["Run", "Exec", "ShellExecute", "SaveToFile"]) {
            self.uses_computed_class = true;
        }
        let argument = match after {
            [open, argument, ..] if open.is_symbol('(') => Some(argument),
            [argument, ..] => Some(argument),
            [] => None,
        };
        if is(&["CreateObject", "GetObject"])
            && matches!(argument, Some(Token::Word(_)))
            && self.computed_class.is_none()
        {
            self.computed_class = Some(Call {
                spot: spot(&format!("{word} with a computed name"), statement),
                effect: Effect::StartsProgram,
            });
        }
    }
}

fn spot(name: &str, statement: &Statement) -> Spot {
    Spot {
        name: name.to_owned(),
        place: Place::Line(statement.line),
        text: capped(statement.text, SPOT_CHARACTERS),
    }
}

fn first_text<'a>(tokens: &'a [Token]) -> Option<&'a str> {
    match tokens {
        [Token::Text(text), ..] => Some(text),
        [open, Token::Text(text), ..] if open.is_symbol('(') => Some(text),
        _ => None,
    }
}

fn names_process_class(class: &str) -> bool {
    class
        .split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_')
        .any(|name| matches!(name, "win32_process" | "win32_processstartup"))
}

fn class_effect(class: &str) -> Option<Effect> {
    let class = class.to_ascii_lowercase();
    if PROGRAM_CLASSES.iter().any(|known| class.contains(known))
        || class.contains("winmgmts:") && names_process_class(&class)
    {
        return Some(Effect::StartsProgram);
    }
    DOWNLOAD_CLASSES
        .iter()
        .any(|known| class.contains(known))
        .then_some(Effect::Downloads)
}

fn import(tokens: &[Token]) -> Option<(String, Effect)> {
    let is_import = tokens.iter().take(2).any(|token| token.is_word("Declare"));
    if !is_import {
        return None;
    }
    tokens.iter().find_map(|token| {
        let name = match token {
            Token::Word(word) => word,
            Token::Text(text) => text.as_str(),
            _ => return None,
        };
        let lower = name.to_ascii_lowercase();
        let known = |names: &[&str]| names.iter().any(|known| lower.starts_with(known));
        if known(&PROGRAM_IMPORTS) {
            Some((name.to_owned(), Effect::StartsProgram))
        } else if known(&DOWNLOAD_IMPORTS) {
            Some((name.to_owned(), Effect::Downloads))
        } else {
            None
        }
    })
}

fn call(before: Option<&Token>, word: &str, after: &[Token]) -> Option<(String, Effect)> {
    let is = |name: &str| word.eq_ignore_ascii_case(name);
    let is_member = before.is_some_and(|before| before.is_symbol('.'));
    if is_member {
        return member_call(word, after);
    }
    if is("Shell") && calls_shell(before, after) {
        return Some((word.to_owned(), Effect::StartsProgram));
    }
    if is("CreateObject") || is("GetObject") {
        let class = first_text(after)?;
        return Some((format!("{word}({class})"), class_effect(class)?));
    }
    if is("New") {
        let class = dotted_name(after);
        return Some((format!("{word} {class}"), class_effect(&class)?));
    }
    if is("ExecuteExcel4Macro") {
        let formula = first_text(after)?.to_ascii_uppercase();
        return ["EXEC(", "CALL(", "REGISTER("]
            .iter()
            .any(|function| formula.contains(function))
            .then(|| (word.to_owned(), Effect::StartsProgram));
    }
    if is("DDEInitiate") {
        return names_program(first_text(after)?).then(|| (word.to_owned(), Effect::StartsProgram));
    }
    let runs_script = is("MacScript") || is("AppleScriptTask");
    (runs_script && !after.is_empty()).then(|| (word.to_owned(), Effect::StartsProgram))
}

fn member_call(word: &str, after: &[Token]) -> Option<(String, Effect)> {
    let is = |name: &str| word.eq_ignore_ascii_case(name);
    let called = || format!(".{word}");
    if is("Shell") && calls_shell(None, after) || is("ShellExecute") {
        return Some((called(), Effect::StartsProgram));
    }
    if is("CreateObject") {
        let class = first_text(after)?;
        return Some((format!("{word}({class})"), class_effect(class)?));
    }
    if is("Get") || is("ExecMethod") {
        let class = first_text(after)?.to_ascii_lowercase();
        return names_process_class(&class)
            .then(|| (format!("{word}({class})"), Effect::StartsProgram));
    }
    if is("SaveToFile") || is("CreateTextFile") {
        return Some((called(), Effect::WritesFile));
    }
    if is("Open") || is("OpenText") {
        let address = first_text(after).filter(|address| is_remote(address))?;
        return Some((format!(".{word}({address})"), Effect::Downloads));
    }
    None
}

fn calls_shell(before: Option<&Token>, after: &[Token]) -> bool {
    let follows_name = before.is_some_and(|before| before.is_any_word(&NOT_BEFORE_A_CALL));
    let has_argument = match after.first() {
        Some(Token::Text(_)) => true,
        Some(Token::Symbol('(')) => !after.get(1).is_some_and(|next| next.is_symbol(')')),
        Some(word @ Token::Word(_)) => !word.is_any_word(&OPERATORS),
        _ => false,
    };
    !follows_name && has_argument
}

fn dotted_name(tokens: &[Token]) -> String {
    tokens
        .iter()
        .take(5)
        .map_while(|token| match token {
            Token::Word(word) => Some(*word),
            Token::Symbol('.') => Some("."),
            _ => None,
        })
        .collect()
}

fn writes_file(tokens: &[Token]) -> Option<String> {
    let start = tokens
        .iter()
        .position(|token| token.is_any_word(&["Then", "Else"]))
        .map_or(0, |position| position + 1);
    let (first, rest) = tokens.get(start..)?.split_first()?;
    if first.is_word("FileCopy") {
        return Some("FileCopy".to_owned());
    }
    if first.is_word("Put") && rest.iter().any(|token| token.is_symbol(',')) {
        return Some("Put".to_owned());
    }
    if !first.is_word("Open") {
        return None;
    }
    let mode = rest
        .iter()
        .skip_while(|token| !token.is_word("For"))
        .nth(1)?;
    mode.is_any_word(&["Output", "Append"])
        .then(|| "Open for writing".to_owned())
}
