use crate::flow::{Operand, Origin};
use crate::fold::unescape_percent;
use crate::memory::{Decoded, Technique};
use crate::names::{CLOSE_MARK, Name, OPEN_MARK};
use crate::payload;
use crate::session::Context;
use report::Format;

const MAX_WORDS: usize = 16_384;
const MIN_ENCODED_LETTERS: usize = 8;
const MAX_INTERPRETER_FILES: usize = 6;

#[derive(Debug, Clone)]
pub struct Word {
    pub text: String,
    pub start: usize,
}

impl Word {
    fn operand(&self) -> Operand {
        Operand::text(self.text.as_str())
    }

    fn is_flag(&self, names: &[&str]) -> bool {
        let Some(flag) = self.text.strip_prefix(['-', '/', '\u{2013}', '\u{2014}']) else {
            return false;
        };
        names.iter().any(|name| flag.eq_ignore_ascii_case(name))
    }

    fn looks_like_flag(&self) -> bool {
        self.text.starts_with(['-', '/'])
    }
}

pub fn split_words(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut current: Option<Word> = None;
    let mut in_quotes = false;
    let mut previous = ' ';
    for (at, letter) in line.char_indices() {
        let separates = letter.is_whitespace() && !in_quotes;
        if separates {
            words.extend(current.take());
            if words.len() >= MAX_WORDS {
                return words;
            }
        } else {
            let word = current.get_or_insert_with(|| Word {
                text: String::new(),
                start: at,
            });
            if letter == '"' {
                if previous == '\\' {
                    word.text.pop();
                    word.text.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            } else {
                word.text.push(letter);
            }
        }
        previous = letter;
    }
    words.extend(current);
    words
}

pub fn program_name(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let file = file.to_ascii_lowercase();
    [".exe", ".com", ".cmd", ".bat"]
        .iter()
        .find_map(|extension| file.strip_suffix(extension))
        .unwrap_or(&file)
        .to_owned()
}

pub fn is_url(text: &str) -> bool {
    let text = text.trim_start_matches(['"', '\'', ' ']);
    ["http://", "https://", "ftp://"].iter().any(|scheme| {
        text.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })
}

fn is_web_folder(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    lowered.starts_with(r"\\")
        && (lowered.contains("@ssl") || lowered.contains("davwwwroot") || lowered.contains("@80"))
}

fn is_remote(text: &str) -> bool {
    is_url(text) || is_web_folder(text)
}

fn names_in(text: &str, dialect_prefix: &str, suffix: &str) -> String {
    let mut visible = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(OPEN_MARK) {
        visible.push_str(before);
        let (mark, remaining) = after.split_once(CLOSE_MARK).unwrap_or((after, ""));
        if let Some(Name::Variable { name, .. }) = Name::from_mark(mark) {
            visible.push_str(dialect_prefix);
            visible.push_str(&name);
            visible.push_str(suffix);
        }
        rest = remaining;
    }
    visible.push_str(rest);
    visible
}

pub fn visible(line: &str) -> String {
    names_in(line, "%", "%")
}

fn visible_to_powershell(line: &str) -> String {
    names_in(line, "$", "")
}

pub struct Command<'l> {
    pub line: &'l str,
    pub at: usize,
    pub input: Option<Operand>,
}

pub fn interpret(context: &mut Context, command: &Command) -> Operand {
    let words = split_words(command.line);
    if words.len() >= MAX_WORDS {
        context.session.budget.stop();
    }
    let Some((first, rest)) = words.split_first() else {
        return Operand::default();
    };
    Interpreter {
        context,
        command,
        first,
        rest,
    }
    .run()
}

struct Interpreter<'i, 'c, 's> {
    context: &'c mut Context<'s>,
    command: &'i Command<'i>,
    first: &'i Word,
    rest: &'i [Word],
}

impl Interpreter<'_, '_, '_> {
    fn run(&mut self) -> Operand {
        let name = program_name(&self.first.text);
        match name.as_str() {
            "cmd" => self.command_prompt(),
            "powershell" | "pwsh" | "powershell_ise" => self.powershell(),
            "start" => self.start(),
            "call" | "explorer" | "conhost" | "nohup" => self.launch_from(0),
            "forfiles" => self.launch_after(&["c"]),
            "pcalua" => self.launch_after(&["a"]),
            "schtasks" => self.launch_after(&["tr"]),
            "wmic" => self.wmic(),
            "mshta" => self.mshta(),
            "rundll32" => self.rundll32(),
            "regsvr32" => self.regsvr32(),
            "msiexec" => self.msiexec(),
            "wscript" | "cscript" => self.script_host(),
            "python" | "python3" | "pythonw" | "py" | "node" | "java" | "javaw" | "ruby"
            | "perl" | "bash" | "sh" | "php" | "msbuild" | "installutil" | "regasm" | "regsvcs"
            | "hh" | "autoit3" | "wsl" => self.other_interpreter(),
            "certutil" => self.certutil(),
            "bitsadmin" => self.bitsadmin(),
            "curl" => return self.curl(),
            "wget" | "aria2c" => return self.wget(),
            "copy" | "xcopy" | "move" | "ren" | "rename" | "robocopy" => self.copy(),
            "tar" | "7z" | "7za" | "7zr" | "unzip" | "expand" | "extrac32" | "unrar" => {
                self.unpack();
            }
            "type" | "more" => return self.show_file(),
            "nslookup" => {
                let entry = self.context.download(self.command.at);
                return Operand::entering(entry);
            }
            _ => self.own_program(),
        }
        Operand::default()
    }

    fn text_from(&self, index: usize) -> &str {
        self.rest
            .get(index)
            .and_then(|word| self.command.line.get(word.start..))
            .unwrap_or("")
            .trim()
    }

    fn arguments(&self) -> impl Iterator<Item = &Word> {
        self.rest.iter().filter(|word| !word.looks_like_flag())
    }

    fn value_of(&self, flags: &[&str]) -> Option<&Word> {
        let position = self.rest.iter().position(|word| word.is_flag(flags))?;
        self.rest.get(position + 1)
    }

    fn run_word(&mut self, word: &Word) {
        if is_web_folder(&word.text) {
            self.context.download_and_run(self.command.at);
        }
        self.context.run_program(&word.operand(), self.command.at);
    }

    fn run_input(&mut self) {
        if let Some(input) = &self.command.input {
            self.context.run_code(input, self.command.at);
        }
    }

    fn own_program(&mut self) {
        let code = self
            .rest
            .iter()
            .position(|word| matches!(powershell_flag(&word.text), PowerShellFlag::Encoded))
            .and_then(|position| self.rest.get(position + 1))
            .filter(|code| is_encoded_command(&code.text));
        if let Some(code) = code.cloned() {
            self.encoded_command(&code);
            return;
        }
        if is_web_folder(&self.first.text) {
            self.context.download_and_run(self.command.at);
        }
        self.context
            .start_program(&self.first.operand(), self.command.at);
    }

    fn launch(&mut self, line: &str) {
        let line = line.trim();
        let unquoted = line
            .strip_prefix('"')
            .and_then(|line| line.strip_suffix('"'))
            .filter(|inner| line.starts_with("\"\"") || !inner.contains('"'))
            .unwrap_or(line);
        if !unquoted.is_empty() && unquoted.len() < self.command.line.len() {
            self.context
                .read_inner(unquoted, Format::Batch, self.command.at);
        }
    }

    fn launch_from(&mut self, index: usize) {
        let line = self.text_from(index).to_owned();
        self.launch(&line);
    }

    fn launch_after(&mut self, flags: &[&str]) {
        if let Some(line) = self.value_of(flags).map(|word| word.text.clone()) {
            self.launch(&line);
        }
    }

    fn command_prompt(&mut self) {
        self.context
            .observe(report::BehaviourId::RunsCommands, self.command.at);
        let position = self.rest.iter().position(|word| {
            let flag = word.text.to_ascii_lowercase();
            flag.starts_with('/')
                && (flag.contains("/c") || flag.contains("/k") || flag.contains("/r"))
        });
        let Some(position) = position else {
            self.run_input();
            return;
        };
        let glued = self.rest.get(position).and_then(|word| {
            let lowered = word.text.to_ascii_lowercase();
            let flag = ["/c", "/k", "/r"]
                .iter()
                .filter_map(|flag| lowered.find(flag))
                .min()?;
            word.text.get(flag + 2..).filter(|rest| !rest.is_empty())
        });
        match glued.map(str::to_owned) {
            Some(glued) => {
                let line = format!("{glued} {}", self.text_from(position + 1));
                self.launch(&line);
            }
            None => self.launch_from(position + 1),
        }
        let rest = Operand::text(self.text_from(position + 1));
        self.run_tainted_text(&rest);
    }

    fn run_tainted_text(&mut self, text: &Operand) {
        if let Some(name) = text.only_name() {
            let mut code = Operand::default();
            code.push_name(&name);
            self.context.run_code(&code, self.command.at);
        }
    }

    fn start(&mut self) {
        let mut index = 0;
        let has_title = self.rest.first().is_some_and(|word| {
            self.command
                .line
                .get(word.start..)
                .unwrap_or("")
                .starts_with('"')
        });
        if has_title && self.rest.len() > 1 {
            index = 1;
        }
        while let Some(word) = self.rest.get(index) {
            if word.is_flag(&["d", "node", "affinity"]) {
                index += 2;
            } else if word.text.starts_with('/') {
                index += 1;
            } else {
                break;
            }
        }
        if let Some(program) = self.rest.get(index).cloned() {
            self.run_word(&program);
            self.launch_from(index);
        }
    }

    fn wmic(&mut self) {
        let creates = self
            .rest
            .iter()
            .position(|word| word.text.eq_ignore_ascii_case("create"));
        if let Some(position) = creates {
            self.launch_from(position + 1);
        }
        let loads_stylesheet = self.rest.iter().any(|word| {
            let lowered = word.text.to_ascii_lowercase();
            lowered
                .strip_prefix("/format:")
                .is_some_and(|sheet| is_remote(sheet.trim_matches(['"', '\''])))
        });
        if loads_stylesheet {
            self.context.download_and_run(self.command.at);
        }
    }

    fn mshta(&mut self) {
        let target = self.text_from(0).trim_matches('"').to_owned();
        let lowered = target.to_ascii_lowercase();
        if is_remote(&target) {
            self.context.download_and_run(self.command.at);
        } else if lowered.starts_with("vbscript:") {
            let code = target.get("vbscript:".len()..).unwrap_or("").to_owned();
            self.read_code(&code, Format::Vbscript);
        } else if lowered.starts_with("javascript:") {
            let code = target.get("javascript:".len()..).unwrap_or("").to_owned();
            self.read_code(&code, Format::Javascript);
        } else if let Some(file) = self.rest.first().cloned() {
            self.run_word(&file);
        }
    }

    fn read_code(&mut self, code: &str, format: Format) {
        self.context
            .observe(report::BehaviourId::RunsCommands, self.command.at);
        let (code, _) = unescape_percent(code);
        self.context.read_inner(&code, format, self.command.at);
    }

    fn rundll32(&mut self) {
        let line = self.text_from(0).to_owned();
        let lowered = line.to_ascii_lowercase();
        if let Some(position) = lowered.find("javascript:") {
            let code = line.get(position + "javascript:".len()..).unwrap_or("");
            self.read_code(code, Format::Javascript);
            return;
        }
        let Some(library) = self.rest.first() else {
            return;
        };
        let path = library.text.split(',').next().unwrap_or("").to_owned();
        if is_remote(&path) {
            self.context.download_and_run(self.command.at);
        } else {
            self.context
                .run_program(&Operand::text(path), self.command.at);
        }
    }

    fn regsvr32(&mut self) {
        let is_remote_scriptlet = self.rest.iter().any(|word| {
            let lowered = word.text.to_ascii_lowercase();
            lowered
                .strip_prefix("/i:")
                .or_else(|| lowered.strip_prefix("-i:"))
                .is_some_and(is_remote)
                || is_remote(&word.text)
        });
        if is_remote_scriptlet {
            self.context.download_and_run(self.command.at);
        } else if let Some(library) = self.arguments().last().cloned() {
            self.run_word(&library);
        }
    }

    fn msiexec(&mut self) {
        let arguments: Vec<Word> = self.arguments().cloned().collect();
        if arguments.iter().any(|word| is_remote(&word.text)) {
            self.context.download_and_run(self.command.at);
            return;
        }
        if let Some(package) = self
            .value_of(&["i", "package", "a", "update", "p"])
            .cloned()
        {
            self.run_word(&package);
        }
    }

    fn script_host(&mut self) {
        let script = self
            .rest
            .iter()
            .find(|word| !word.text.starts_with("//"))
            .cloned();
        if let Some(script) = script {
            if is_remote(&script.text) {
                self.context.download_and_run(self.command.at);
            } else {
                self.run_word(&script);
            }
        }
    }

    fn other_interpreter(&mut self) {
        let files: Vec<Operand> = self
            .arguments()
            .take(MAX_INTERPRETER_FILES)
            .map(Word::operand)
            .collect();
        for file in files {
            self.context.start_program(&file, self.command.at);
        }
        self.run_input();
    }

    fn certutil(&mut self) {
        let has = |names: &[&str]| self.rest.iter().any(|word| word.is_flag(names));
        let decodes = has(&["decode", "decodehex"]);
        let downloads = has(&["urlcache", "verifyctl", "url"])
            && self
                .arguments()
                .any(|word| is_url(&word.text) || word.text.contains(OPEN_MARK));
        let Some(target) = self.arguments().last().cloned() else {
            return;
        };
        if decodes {
            let entry = self.context.entry(Origin::Decoded, self.command.at);
            self.context.session.techniques.insert(Technique::Base64);
            self.context
                .observe(report::BehaviourId::HidesCode, self.command.at);
            self.context.save(&target.operand(), entry);
        } else if downloads {
            let entry = self.context.download(self.command.at);
            self.context.save(&target.operand(), entry);
        }
    }

    fn bitsadmin(&mut self) {
        let transfers = self
            .rest
            .iter()
            .any(|word| word.is_flag(&["transfer", "addfile"]));
        let target = self.arguments().last().cloned();
        if let Some(target) = target.filter(|_| transfers) {
            let entry = self.context.download(self.command.at);
            self.context.save(&target.operand(), entry);
        }
    }

    fn save_download(&mut self, output: Option<&Word>, url: Option<&Word>) {
        let entry = self.context.download(self.command.at);
        if let Some(target) = output.or(url) {
            self.context.save(&target.operand(), entry);
        }
    }

    fn curl(&mut self) -> Operand {
        let mut output = None;
        let mut url = None;
        let mut uses_remote_name = false;
        let mut words = self.rest.iter();
        while let Some(word) = words.next() {
            let short = word
                .text
                .strip_prefix('-')
                .filter(|flags| !flags.starts_with('-'));
            if let Some(flags) = short {
                uses_remote_name |= flags.contains('O');
                if flags.ends_with('o') {
                    output = words.next();
                } else if flags.len() == 1
                    && flags.contains(['H', 'd', 'X', 'A', 'e', 'u', 'x', 'm'])
                {
                    words.next();
                }
            } else if word.text == "--output" {
                output = words.next();
            } else if word.text == "--remote-name" {
                uses_remote_name = true;
            } else if url.is_none() && !word.text.starts_with("--") {
                url = Some(word);
            }
        }
        let (output, url) = (output.cloned(), url.cloned());
        if output.is_none() && !uses_remote_name {
            let entry = self.context.download(self.command.at);
            return Operand::entering(entry);
        }
        self.save_download(output.as_ref(), url.as_ref());
        Operand::default()
    }

    fn wget(&mut self) -> Operand {
        let output = self
            .value_of(&["O", "output-document", "-output-document", "-out", "o"])
            .cloned();
        if output.as_ref().is_some_and(|output| output.text == "-") {
            let entry = self.context.download(self.command.at);
            return Operand::entering(entry);
        }
        let url = self.arguments().find(|word| is_url(&word.text)).cloned();
        self.save_download(output.as_ref(), url.as_ref());
        Operand::default()
    }

    fn copy(&mut self) {
        let paths: Vec<Word> = self.arguments().cloned().collect();
        let Some((target, sources)) = paths.split_last() else {
            return;
        };
        for source in sources.iter().flat_map(|source| source.text.split('+')) {
            self.context
                .copy_file(&Operand::text(source), &target.operand(), self.command.at);
        }
    }

    fn unpack(&mut self) {
        let glued = self
            .rest
            .iter()
            .find_map(|word| word.text.strip_prefix("-o").filter(|path| !path.is_empty()))
            .map(Operand::text);
        let folder = self
            .value_of(&["C", "d"])
            .map(Word::operand)
            .or(glued)
            .or_else(|| self.arguments().last().map(Word::operand));
        let archives: Vec<Operand> = self
            .arguments()
            .take(MAX_INTERPRETER_FILES)
            .map(Word::operand)
            .collect();
        if let Some(folder) = folder {
            for archive in archives {
                self.context.session.flow.unpack(&folder, &archive);
            }
        }
    }

    fn show_file(&mut self) -> Operand {
        let entry = self
            .rest
            .first()
            .and_then(|file| self.context.session.flow.entry_of(&file.operand()));
        Operand::default().or_entering(entry)
    }

    fn powershell(&mut self) {
        self.context
            .observe(report::BehaviourId::RunsCommands, self.command.at);
        let mut index = 0;
        while let Some(word) = self.rest.get(index) {
            match powershell_flag(&word.text) {
                PowerShellFlag::Encoded => {
                    if let Some(code) = self.rest.get(index + 1).cloned() {
                        self.encoded_command(&code);
                    }
                    return;
                }
                PowerShellFlag::File => {
                    if let Some(file) = self.rest.get(index + 1).cloned() {
                        self.run_word(&file);
                    }
                    return;
                }
                PowerShellFlag::Command => {
                    self.powershell_code(index + 1);
                    return;
                }
                PowerShellFlag::Input => break,
                PowerShellFlag::Switch => index += 1,
                PowerShellFlag::Setting => index += 2,
                PowerShellFlag::None => {
                    self.powershell_code(index);
                    return;
                }
            }
        }
        self.run_input();
    }

    fn powershell_code(&mut self, index: usize) {
        let raw = self.text_from(index);
        if raw == "-" {
            self.run_input();
            return;
        }
        let unquoted = raw
            .strip_prefix('"')
            .map_or(raw, |inner| inner.strip_suffix('"').unwrap_or(inner));
        let code = Operand::text(unquoted);
        let script = visible_to_powershell(&unquoted.replace("\\\"", "\""));
        self.run_tainted_text(&code);
        self.context
            .read_inner(&script, Format::Powershell, self.command.at);
    }

    fn encoded_command(&mut self, code: &Word) {
        let at = self.command.at;
        self.context.run_code(&code.operand(), at);
        let Some(bytes) = payload::base64(&code.text) else {
            return;
        };
        if payload::readable_text(&bytes).is_none() {
            return;
        }
        self.context.run_hidden(Technique::EncodedCommand, at);
        let decoded = Decoded {
            technique: Technique::EncodedCommand,
            bytes,
            at,
        };
        self.context.open_decoded(decoded, Some(Format::Powershell));
    }
}

fn is_encoded_command(code: &str) -> bool {
    let Some(bytes) = payload::base64(code) else {
        return false;
    };
    let is_wide_ascii =
        |pair: &&[u8]| matches!(pair, [letter, 0] if letter.is_ascii() && *letter != 0);
    let wide = bytes.chunks(2).filter(is_wide_ascii).count();
    wide >= MIN_ENCODED_LETTERS && wide * 10 >= bytes.len() / 2 * 9
}

pub fn is_disguised_copy(source: &str, target: &str) -> bool {
    const HOSTS: &[&str] = &["powershell", "pwsh", "cmd", "mshta", "wscript", "cscript"];
    let unquoted = |path: &str| path.trim_matches(['"', '\'', ' ']).to_ascii_lowercase();
    let source = program_name(&unquoted(source));
    let target = unquoted(target);
    let is_program = [".exe", ".com", ".scr", ".pif"]
        .iter()
        .any(|extension| target.ends_with(extension));
    HOSTS.contains(&source.as_str()) && is_program && program_name(&target) != source
}

enum PowerShellFlag {
    Encoded,
    File,
    Command,
    Input,
    Switch,
    Setting,
    None,
}

fn powershell_flag(word: &str) -> PowerShellFlag {
    if word == "-" {
        return PowerShellFlag::Input;
    }
    let Some(flag) = word.strip_prefix(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']) else {
        return PowerShellFlag::None;
    };
    let flag = flag.to_ascii_lowercase();
    let abbreviates =
        |names: &[&str]| !flag.is_empty() && names.iter().any(|name| name.starts_with(&flag));
    if flag == "ec" || abbreviates(&["encodedcommand"]) {
        PowerShellFlag::Encoded
    } else if abbreviates(&["file"]) {
        PowerShellFlag::File
    } else if abbreviates(&["command", "commandwithargs"]) || flag == "cwa" {
        PowerShellFlag::Command
    } else if abbreviates(&[
        "noprofile",
        "noninteractive",
        "nologo",
        "noexit",
        "sta",
        "mta",
        "nop",
    ]) || matches!(flag.as_str(), "noni" | "login" | "l")
    {
        PowerShellFlag::Switch
    } else if flag.bytes().all(|byte| byte.is_ascii_alphabetic()) && !flag.is_empty() {
        PowerShellFlag::Setting
    } else {
        PowerShellFlag::None
    }
}
