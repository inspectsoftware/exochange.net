use super::expression::{Launcher, Reader};
use crate::commands::is_url;
use crate::flow::{ObjectKind, Operand, Origin};
use crate::names::Name;
use crate::token::Dialect;

pub(super) struct Call<'e> {
    pub receiver: &'e Operand,
    pub owner: &'e str,
    pub name: &'e str,
    pub arguments: &'e [Operand],
    pub runs_at_once: bool,
    pub at: usize,
}

const MAX_KIND_TEXT: usize = 4_096;

impl Reader<'_, '_> {
    pub(super) fn property_source(&self, name: &str) -> Option<Origin> {
        match name {
            "responsetext" | "responsebody" | "responsestream" if self.is_desktop => {
                Some(Origin::Downloaded)
            }
            "nodetypedvalue" if self.is_desktop => Some(Origin::Decoded),
            "downloadstring" | "downloaddata" => Some(Origin::Downloaded),
            "frombase64string" => Some(Origin::Decoded),
            _ => None,
        }
    }

    pub(super) fn member_source(
        &self,
        owner: &str,
        name: &str,
        receiver: &Operand,
        is_static: bool,
    ) -> Option<Origin> {
        match name {
            "downloadstring"
            | "downloaddata"
            | "downloadstringtaskasync"
            | "downloaddatataskasync"
            | "getstringasync"
            | "getbytearrayasync"
            | "getstreamasync"
            | "getresponse"
            | "getresponsestream"
            | "getresponseasync"
            | "openreadtaskasync" => Some(Origin::Downloaded),
            "openread" if !is_static && self.dialect == Dialect::PowerShell => {
                Some(Origin::Downloaded)
            }
            "frombase64string"
            | "frombase64chararray"
            | "transformfinalblock"
            | "createdecryptor"
            | "createdecipheriv"
            | "createdecipher" => Some(Origin::Decoded),
            "get" | "request" | "post" | "stream"
                if self.dialect == Dialect::JavaScript
                    && self.kind_of(receiver) == Some(ObjectKind::Http) =>
            {
                Some(Origin::Downloaded)
            }
            "atob" => Some(Origin::Decoded),
            "fromcharcode" | "fromcodepoint" if self.is_desktop && owner == "string" => {
                Some(Origin::Decoded)
            }
            _ => None,
        }
    }

    pub(super) fn method(&mut self, call: &Call) -> Operand {
        let first = call.arguments.first();
        let second = call.arguments.get(1);
        let kind = self.kind_of(call.receiver);
        match call.name {
            "run" if kind == Some(ObjectKind::Shell) || self.runs_on_windows_script_host() => {
                self.launch_with(call, 1, Launcher::Directly);
            }
            "exec" if kind == Some(ObjectKind::Shell) => {
                self.launch_with(call, 1, Launcher::Directly);
            }
            "exec" | "execsync" if kind == Some(ObjectKind::ChildProcess) => {
                self.launch_with(call, 1, Launcher::CommandPrompt);
            }
            "spawn" | "spawnsync" | "execfile" | "execfilesync" | "fork"
                if kind == Some(ObjectKind::ChildProcess) =>
            {
                self.launch_with(call, 2, Launcher::Directly);
            }
            "shellexecute" => self.launch_with(call, 2, Launcher::Directly),
            "create" if kind == Some(ObjectKind::Process) => {
                self.launch_with(call, 1, Launcher::Directly);
            }
            "start" if call.owner == "[diagnostics.process]" => {
                self.launch_with(call, 2, Launcher::Directly);
            }
            "invokescript"
            | "newscriptblock"
            | "addscript"
            | "runinthiscontext"
            | "runinnewcontext"
            | "runincontext"
            | "_compile"
            | "compilefunction"
            | "execscript"
            | "getdelegateforfunctionpointer" => {
                self.run_argument(first, call.at);
            }
            "eval" if self.dialect != Dialect::PowerShell => self.run_argument(first, call.at),
            "create" if call.owner == "[scriptblock]" => {
                self.run_argument(first, call.at);
                return first.cloned().unwrap_or_default();
            }
            "constructor" if self.makes_functions(call) => {
                self.run_argument(call.arguments.last(), call.at)
            }
            "addcode" | "executestatement" if kind == Some(ObjectKind::ScriptControl) => {
                self.run_argument(first, call.at);
            }
            "load" if call.owner.ends_with("assembly]") || call.owner == "currentdomain" => {
                self.run_argument(first, call.at);
            }
            "loadfile" | "loadfrom" | "unsafeloadfrom" if call.owner.ends_with("assembly]") => {
                if let Some(library) = first {
                    self.context.run_program(library, call.at);
                }
            }
            "downloadfile" | "downloadfileasync" | "downloadfiletaskasync" => {
                if let Some(file) = second {
                    let entry = self.enter(Origin::Downloaded, call.at);
                    self.store(file, &Operand::entering(entry));
                }
            }
            "savetofile" => {
                if let Some(file) = first {
                    self.store(file, call.receiver);
                }
            }
            "writealltext" | "writeallbytes" | "writealllines" | "appendalltext" | "writefile"
            | "writefilesync" | "appendfile" | "appendfilesync" => {
                if let (Some(file), Some(content)) = (first, second) {
                    self.save_text(file, content, call.name.starts_with("append"));
                }
            }
            "write" | "writeline" | "writetext" | "append" | "push" => self.fill(call),
            "createtextfile" | "opentextfile" | "createwritestream" | "openwrite" => {
                return first.cloned().unwrap_or_default();
            }
            "create" | "open" | "new" if call.owner.starts_with("[io.file") => {
                return first.cloned().unwrap_or_default();
            }
            "pipe" | "copyto" | "copytoasync" | "pipeto" => {
                if let Some(target) = first {
                    self.store(target, call.receiver);
                    self.absorb_into(target, call.receiver);
                }
            }
            "read" | "readasync" => {
                if let Some(buffer) = first {
                    self.absorb_into(buffer, call.receiver);
                }
            }
            "copy" if call.owner.ends_with("marshal]") => {
                if let Some(target) = call.arguments.get(2) {
                    self.fill_memory(target, first, call.at);
                }
            }
            "writebyte" | "memset" if self.dialect == Dialect::PowerShell => {
                if let Some(target) = first {
                    self.fill_memory(target, second, call.at);
                }
            }
            "createthread"
            | "ntcreatethreadex"
            | "rtlcreateuserthread"
            | "createremotethread"
            | "queueuserapc"
            | "callwindowproc"
            | "callwindowproca"
            | "callwindowprocw"
                if self.dialect == Dialect::PowerShell =>
            {
                let filled = call
                    .arguments
                    .iter()
                    .find(|argument| self.context.session.flow.entry_of(argument).is_some());
                self.run_argument(filled, call.at);
            }
            "extracttodirectory" => {
                if let (Some(archive), Some(folder)) = (first, second) {
                    self.context.session.flow.unpack(folder, archive);
                }
            }
            "copyhere" | "movehere" => {
                if let Some(archive) = first {
                    self.context.session.flow.unpack(call.receiver, archive);
                }
            }
            "copyfile" | "movefile" | "copyfilesync" | "renamesync" | "rename" | "copy"
            | "move" => {
                if let (Some(source), Some(target)) = (first, second) {
                    self.store(target, source);
                }
            }
            "getstream" if self.dialect == Dialect::PowerShell => {
                return Operand::entering(self.context.entry(Origin::Downloaded, call.at));
            }
            "toint32" | "toint16" | "tobyte" | "tochar" if call.owner == "[convert]" => {
                if second.is_some_and(|base| matches!(base.line.as_str(), "2" | "8" | "16")) {
                    return Operand::entering(self.enter(Origin::Decoded, call.at));
                }
            }
            "join" | "resolve" if call.owner == "path" => return joined_path(call.arguments),
            "combine" if call.owner == "[io.path]" => return joined_path(call.arguments),
            "buildpath" => return joined_path(call.arguments),
            "createobject" => return self.object(first, call.at),
            "from" if call.owner == "buffer" => {
                let decodes = second.is_some_and(|encoding| {
                    matches!(encoding.line.as_str(), "base64" | "base64url" | "hex")
                });
                if decodes {
                    return Operand::entering(self.enter(Origin::Decoded, call.at));
                }
            }
            _ => {}
        }
        self.combined(call)
    }

    fn combined(&self, call: &Call) -> Operand {
        let mut result = call.receiver.clone();
        for argument in call.arguments {
            result.push(" ");
            result.merge(argument);
        }
        result.kind = call
            .arguments
            .iter()
            .filter(|argument| argument.is_constant() && argument.line.len() < MAX_KIND_TEXT)
            .find_map(|argument| ObjectKind::named_in(&argument.line));
        result
    }

    fn makes_functions(&self, call: &Call) -> bool {
        let is_function = |receiver: Name| match receiver {
            Name::Variable { scope, name } => self
                .context
                .session
                .flow
                .is_defined(&format!("{scope}:{name}")),
            Name::File(_) => false,
        };
        matches!(call.owner, "constructor" | "function")
            || call.runs_at_once
            || call.owner != "this" && call.receiver.only_name().is_none_or(is_function)
    }

    fn runs_on_windows_script_host(&self) -> bool {
        self.is_desktop && self.dialect != Dialect::PowerShell
    }

    fn launch_with(&mut self, call: &Call, count: usize, through: Launcher) {
        if let Some(entry) = self.context.session.flow.entry_of(call.receiver)
            && entry.origin == Origin::Decoded
        {
            let place = self.context.place(call.at);
            self.context.session.flow.record(entry, place);
        }
        let parts = call.arguments.get(..count).unwrap_or(call.arguments);
        self.launch(parts, through, call.at);
    }

    fn run_argument(&mut self, code: Option<&Operand>, at: usize) {
        if let Some(code) = code {
            self.run_code(code, at);
        }
    }

    pub(super) fn save_text(&mut self, file: &Operand, content: &Operand, appends: bool) {
        self.store(file, content);
        if content.is_constant() && content.entry.is_none() {
            self.context
                .session
                .flow
                .write_text(file, &content.line, appends);
        }
    }

    fn fill(&mut self, call: &Call) {
        for content in call.arguments {
            self.absorb_into(call.receiver, content);
        }
        if let Some(content) = call.arguments.first()
            && content.is_constant()
            && content.entry.is_none()
        {
            self.context
                .session
                .flow
                .write_text(call.receiver, &content.line, true);
        }
    }

    fn fill_memory(&mut self, target: &Operand, content: Option<&Operand>, at: usize) {
        let known = content.and_then(|content| self.context.session.flow.entry_of(content));
        let entry = known.unwrap_or_else(|| self.context.entry(Origin::Decoded, at));
        if let Some(name) = target.names().next() {
            self.context.session.flow.taint_content(&name, entry);
        }
    }

    fn absorb_into(&mut self, target: &Operand, content: &Operand) {
        if let Some(name) = target.only_name() {
            self.context.session.flow.absorb(&name, content);
        }
    }

    pub(super) fn object(&mut self, name: Option<&Operand>, at: usize) -> Operand {
        let Some(name) = name else {
            return Operand::default();
        };
        let moniker = name.line.trim_start();
        let is_script = moniker
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("script:"));
        if is_script && moniker.get(7..).is_some_and(is_url) {
            self.context.download_and_run(at);
        }
        let mut object = name.clone();
        let is_named = name.is_constant() && name.line.contains('.');
        let is_unnamed = !is_named && self.is_desktop && self.dialect == Dialect::JavaScript;
        object.kind =
            ObjectKind::named_in(&name.line).or_else(|| is_unnamed.then_some(ObjectKind::Unnamed));
        if matches!(
            object.kind,
            Some(
                ObjectKind::Shell
                    | ObjectKind::Application
                    | ObjectKind::FileSystem
                    | ObjectKind::Stream
            )
        ) {
            self.is_desktop = true;
        }
        object
    }
}

pub(super) fn joined_path<'o>(parts: impl IntoIterator<Item = &'o Operand>) -> Operand {
    let mut path = Operand::default();
    for part in parts {
        if !path.line.is_empty() {
            path.push("\\");
        }
        path.merge(part);
    }
    path
}
