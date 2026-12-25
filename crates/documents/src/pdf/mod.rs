mod document;
mod filters;
mod parse;
mod triggers;
mod xfa;

use crate::budget::Completeness;
use crate::bytes::{from, head};
use crate::nested::{self, Context};
use crate::outcome::{Outcome, code, fact};
use crate::programs::{carries_program, names_program};
use crate::text::{capped, marked, single_byte};
use document::{Document, Encryption, Item};
use lopdf::{Dictionary, Object, ObjectId};
use memchr::memmem;
use report::{BehaviourId, Gap, PdfAction, PdfDetails, PdfScript, SignalId};
use std::collections::{BTreeMap, HashMap, HashSet};
use triggers::Trigger;

const HEADER: &[u8] = b"%PDF-";
const HEADER_REGION: usize = 1024;
const OUTSIDE: ObjectId = (0, 0);
const PREVIEW_CHARACTERS: usize = 400;
const TARGET_CHARACTERS: usize = 2_000;
const ACTIONS_SHOWN: usize = 500;
const SCRIPTS_SHOWN: usize = 500;

const ACTIONS: [&[u8]; 10] = [
    b"GoToE",
    b"GoToR",
    b"ImportData",
    b"JavaScript",
    b"Launch",
    b"Rendition",
    b"RichMediaExecute",
    b"SubmitForm",
    b"Thread",
    b"URI",
];

pub fn analyze(bytes: &[u8], context: &Context) -> (PdfDetails, Outcome) {
    let mut outcome = Outcome::default();
    let details = inspect(bytes, context, &mut outcome);
    (details, outcome)
}

pub fn inspect(bytes: &[u8], context: &Context, outcome: &mut Outcome) -> PdfDetails {
    let document = Document::read(bytes, context.budget);
    let mut reader = Reader {
        document: &document,
        context,
        outcome: &mut *outcome,
        hidden_names: document.loose_hidden_names,
        actions: BTreeMap::new(),
        scripts: BTreeMap::new(),
        embedded: Vec::new(),
        followed: HashSet::new(),
        read_scripts: HashMap::new(),
        read_streams: HashSet::new(),
        known_sources: HashSet::new(),
        all_sources: String::new(),
    };
    if document.damaged || document.object_count() == 0 || !document.ends_properly() {
        reader.outcome.gap(Gap::Damaged);
    }
    if document.encryption == Encryption::Locked {
        reader.outcome.gap(Gap::Encrypted);
        reader.count_hidden_names();
    } else {
        reader.sweep();
    }
    let details = reader.finish(version(bytes));
    outcome.keep(
        context.origin("PDF object streams"),
        document.take_containers(),
    );
    details
}

fn version(bytes: &[u8]) -> String {
    let region = head(bytes, HEADER_REGION);
    let after = memmem::find(region, HEADER)
        .map_or(&[][..], |position| from(region, position + HEADER.len()));
    let length = after
        .iter()
        .take(8)
        .take_while(|byte| byte.is_ascii_digit() || **byte == b'.')
        .count();
    single_byte(head(after, length))
}

fn label(id: ObjectId) -> String {
    if id == OUTSIDE {
        "outside an object".to_owned()
    } else {
        format!("object {} {}", id.0, id.1)
    }
}

struct Reader<'r> {
    document: &'r Document<'r>,
    context: &'r Context<'r>,
    outcome: &'r mut Outcome,
    hidden_names: u64,
    actions: BTreeMap<Trigger, Vec<PdfAction>>,
    scripts: BTreeMap<Trigger, Vec<PdfScript>>,
    embedded: Vec<report::EmbeddedFile>,
    followed: HashSet<(ObjectId, Trigger)>,
    read_scripts: HashMap<ObjectId, Vec<String>>,
    read_streams: HashSet<ObjectId>,
    known_sources: HashSet<String>,
    all_sources: String,
}

impl Reader<'_> {
    fn count_hidden_names(&mut self) {
        self.hidden_names += self
            .document
            .all()
            .map(|item| item.hidden_names)
            .sum::<u64>();
    }

    fn sweep(&mut self) {
        let document = self.document;
        let mut unreferenced_actions = Vec::new();
        let mut embedded_streams = Vec::new();
        for value in document.outside_objects() {
            self.visit(&value, OUTSIDE);
        }
        for item in document.all() {
            self.hidden_names += item.hidden_names;
            if let Object::Dictionary(dictionary) = &item.value {
                if self.action_name(dictionary).is_some() {
                    unreferenced_actions.push(item.id);
                }
                if item.is_stream() && dictionary.has_type(b"EmbeddedFile") {
                    embedded_streams.push(item.id);
                }
            }
            self.visit(&item.value, item.id);
        }
        let reached: HashSet<ObjectId> = self.followed.iter().map(|(id, _)| *id).collect();
        for id in unreferenced_actions {
            if !reached.contains(&id) {
                self.follow(Trigger::Unknown, &Object::Reference(id), id);
            }
        }
        for id in embedded_streams {
            self.embed(&format!("Embedded file in {}", label(id)), id);
        }
        self.keep_background();
    }

    fn keep_background(&mut self) {
        let mut background = Vec::new();
        for item in self.document.all() {
            let is_read =
                self.read_streams.contains(&item.id) || self.read_scripts.contains_key(&item.id);
            if is_read || is_part_of_structure(&item.value) {
                continue;
            }
            if let Some(content) = self.document.packed_background(&item) {
                background.extend_from_slice(&content.bytes);
                background.push(b'\n');
                if content.completeness == Completeness::Stopped {
                    break;
                }
            }
        }
        self.outcome
            .keep_background(self.context.origin("PDF page content"), background);
    }

    fn visit(&mut self, value: &Object, holder: ObjectId) {
        match value {
            Object::Array(values) => {
                for value in values {
                    self.visit(value, holder);
                }
            }
            Object::Dictionary(dictionary) => self.visit_dictionary(dictionary, holder),
            _ => {}
        }
    }

    fn visit_dictionary(&mut self, dictionary: &Dictionary, holder: ObjectId) {
        for (key, value) in dictionary {
            match key.as_slice() {
                b"OpenAction" => self.follow(Trigger::DocumentOpens, value, holder),
                b"A" => self.follow(Trigger::Click, value, holder),
                b"AA" => self.follow_events(value, holder),
                b"JavaScript" => self.follow_name_tree(value, holder),
                b"EF" => self.embed_listed(dictionary, value),
                b"XFA" => self.read_form(value, holder),
                b"Subtype" if value.as_name().is_ok_and(|name| name == b"RichMedia") => {
                    self.note_action(Trigger::Unknown, "RichMedia", String::new(), holder);
                }
                _ => {}
            }
            self.visit(value, holder);
        }
    }

    fn follow_events(&mut self, events: &Object, holder: ObjectId) {
        let document = self.document;
        document.each_dictionary(events, holder, |dictionary, holder| {
            for (trigger, action) in triggers::events(dictionary) {
                self.follow(trigger, action, holder);
            }
        });
    }

    fn follow_name_tree(&mut self, root: &Object, holder: ObjectId) {
        let document = self.document;
        let mut visited = HashSet::new();
        let mut waiting = Vec::new();
        let mut visit = |node: &Dictionary, holder: ObjectId, waiting: &mut Vec<ObjectId>| {
            if let Ok(names) = node.get(b"Names") {
                document.each_value(names, holder, &mut |names, holder| {
                    for action in listed(names).iter().skip(1).step_by(2) {
                        self.follow(Trigger::DocumentOpens, action, holder);
                    }
                });
            }
            if let Ok(kids) = node.get(b"Kids") {
                document.each_value(kids, holder, &mut |kids, _| {
                    waiting.extend(references(kids))
                });
            }
        };
        document.each_dictionary(root, holder, |node, holder| {
            visit(node, holder, &mut waiting);
        });
        while let Some(id) = waiting.pop() {
            if visited.insert(id) {
                document.each_dictionary(&Object::Reference(id), id, |node, holder| {
                    visit(node, holder, &mut waiting);
                });
            }
        }
    }

    fn follow(&mut self, trigger: Trigger, action: &Object, holder: ObjectId) {
        let document = self.document;
        let mut waiting = Vec::new();
        self.act(trigger, action, holder, &mut waiting);
        while let Some(id) = waiting.pop() {
            if self.followed.insert((id, trigger)) {
                for item in document.versions(id) {
                    self.act(trigger, &item.value, id, &mut waiting);
                }
            }
        }
    }

    fn act(
        &mut self,
        trigger: Trigger,
        action: &Object,
        holder: ObjectId,
        waiting: &mut Vec<ObjectId>,
    ) {
        match action {
            Object::Reference(id) => waiting.push(*id),
            Object::Array(actions) => {
                for action in actions {
                    self.act(trigger, action, holder, waiting);
                }
            }
            Object::Dictionary(dictionary) => {
                if let Some(name) = self.action_name(dictionary) {
                    self.perform(trigger, &name, dictionary, holder);
                }
                if let Ok(next) = dictionary.get(b"Next") {
                    self.act(trigger, next, holder, waiting);
                }
            }
            _ => {}
        }
    }

    fn action_name(&self, dictionary: &Dictionary) -> Option<Vec<u8>> {
        match self.document.direct(dictionary.get(b"S").ok()?)? {
            Object::Name(name) => ACTIONS.contains(&name.as_slice()).then_some(name),
            _ => None,
        }
    }

    fn perform(&mut self, trigger: Trigger, name: &[u8], action: &Dictionary, holder: ObjectId) {
        let target = self.target(name, action);
        if name == b"Launch" && names_program(&target) {
            let origin = self.context.origin(&label(holder));
            let proof = code(&origin, None, &format!("/Launch {target}"));
            self.outcome
                .observe(BehaviourId::RunsCommands, proof.clone());
            self.outcome.find(SignalId::PdfActive, proof);
        }
        self.note_action(trigger, &single_byte(name), target, holder);
        if let Ok(script) = action.get(b"JS") {
            self.read_script(trigger, script, holder);
        }
    }

    fn note_action(&mut self, trigger: Trigger, name: &str, target: String, holder: ObjectId) {
        let actions = self.actions.entry(trigger).or_default();
        if actions.len() < ACTIONS_SHOWN {
            actions.push(PdfAction {
                object: label(holder),
                trigger: trigger.label().to_owned(),
                action: name.to_owned(),
                target,
            });
        }
    }

    fn target(&self, name: &[u8], action: &Dictionary) -> String {
        let text = |dictionary: &Dictionary, key: &[u8]| {
            dictionary
                .get(key)
                .ok()
                .and_then(|value| self.document.direct(value))
                .map_or_else(String::new, |value| self.file_name(&value))
        };
        let target = match name {
            b"URI" => text(action, b"URI"),
            b"Launch" => {
                let systems = [&b"Win"[..], b"Mac", b"Unix"]
                    .into_iter()
                    .filter_map(|system| self.document.direct(action.get(system).ok()?))
                    .filter_map(|options| match options {
                        Object::Dictionary(options) => {
                            Some(format!("{} {}", text(&options, b"F"), text(&options, b"P")))
                        }
                        _ => None,
                    });
                std::iter::once(text(action, b"F"))
                    .chain(systems)
                    .map(|command| command.trim().to_owned())
                    .filter(|command| !command.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            }
            _ => text(action, b"F"),
        };
        capped(&target, TARGET_CHARACTERS)
    }

    fn file_name(&self, specification: &Object) -> String {
        match specification {
            Object::String(name, _) => pdf_text(name),
            Object::Dictionary(dictionary) => self.specified_name(dictionary),
            _ => String::new(),
        }
    }

    fn specified_name(&self, specification: &Dictionary) -> String {
        [&b"UF"[..], b"F", b"Unix", b"DOS", b"Mac"]
            .into_iter()
            .filter_map(|key| self.document.direct(specification.get(key).ok()?))
            .find_map(|name| match name {
                Object::String(name, _) => Some(pdf_text(&name)),
                _ => None,
            })
            .unwrap_or_default()
    }

    fn read_script(&mut self, trigger: Trigger, script: &Object, holder: ObjectId) {
        let sources = match script {
            Object::String(source, _) => vec![pdf_text(source)],
            Object::Reference(id) => {
                if let Some(previews) = self.read_scripts.get(id).cloned() {
                    for preview in previews {
                        self.judge_script(trigger, &preview, holder);
                    }
                    return;
                }
                let sources = self.referenced_sources(*id);
                let previews = sources
                    .iter()
                    .map(|source| capped(source, PREVIEW_CHARACTERS))
                    .collect();
                self.read_scripts.insert(*id, previews);
                sources
            }
            _ => return,
        };
        for source in sources {
            self.keep_script(trigger, source, holder);
        }
    }

    fn referenced_sources(&mut self, id: ObjectId) -> Vec<String> {
        let document = self.document;
        document
            .versions(id)
            .filter_map(|item| match &item.value {
                Object::String(source, _) => Some(pdf_text(source)),
                _ => Some(pdf_text(&self.stream(&item)?)),
            })
            .collect()
    }

    fn keep_script(&mut self, trigger: Trigger, source: String, holder: ObjectId) {
        if source.trim().is_empty() {
            return;
        }
        self.judge_script(trigger, &source, holder);
        if source.len() > self.context.budget.allowance() {
            self.context.budget.stop();
            return;
        }
        if self.known_sources.contains(&source) {
            return;
        }
        self.context.budget.charge(source.len());
        self.all_sources.push_str(&source);
        self.all_sources.push('\n');
        let scripts = self.scripts.entry(trigger).or_default();
        if scripts.len() < SCRIPTS_SHOWN {
            let shown = self.outcome.show_source(&source);
            scripts.push(PdfScript {
                object: label(holder),
                source: shown.text,
                truncated: shown.truncated,
            });
        }
        self.known_sources.insert(source);
    }

    fn judge_script(&mut self, trigger: Trigger, source: &str, holder: ObjectId) {
        if trigger.is_automatic() && !source.trim().is_empty() {
            let origin = self.context.origin(&label(holder));
            let proof = code(&origin, None, source);
            self.outcome
                .observe(BehaviourId::RunsPdfScript, proof.clone());
            self.outcome.find(SignalId::PdfActive, proof);
        }
    }

    fn stream(&mut self, item: &Item) -> Option<Vec<u8>> {
        if !item.is_stream() || !self.context.budget.claim_item() {
            return None;
        }
        let content = self.document.content(item);
        if content.completeness == Completeness::Damaged {
            self.outcome.gap(Gap::Damaged);
        }
        Some(content.bytes)
    }

    fn embed_listed(&mut self, specification: &Dictionary, files: &Object) {
        let document = self.document;
        let name = capped(&self.specified_name(specification), TARGET_CHARACTERS);
        let mut streams = Vec::new();
        document.each_dictionary(files, OUTSIDE, |files, _| {
            streams.extend(
                files
                    .iter()
                    .filter_map(|(_, file)| file.as_reference().ok()),
            );
        });
        for id in streams {
            if name.is_empty() {
                self.embed(&format!("Embedded file in {}", label(id)), id);
            } else {
                self.embed(&name, id);
            }
        }
    }

    fn embed(&mut self, name: &str, id: ObjectId) {
        if !self.read_streams.insert(id) {
            return;
        }
        for item in self.document.versions(id) {
            let Some(content) = self.stream(&item).filter(|content| !content.is_empty()) else {
                continue;
            };
            let file = nested::embed(name, content, self.context, self.outcome);
            if carries_program(name, file.format) {
                let value = format!("{}, {} bytes", file.name, file.size);
                self.outcome
                    .find(SignalId::PdfActive, fact("Embedded program", &value));
            }
            self.embedded.push(file);
        }
    }

    fn read_form(&mut self, form: &Object, holder: ObjectId) {
        let mut packets = Vec::new();
        self.document.each_value(form, holder, &mut |form, _| {
            packets.extend(references(form));
        });
        if packets.is_empty() {
            packets.extend(form.as_reference().ok());
        }
        let mut content = Vec::new();
        for id in packets {
            if self.read_streams.insert(id) {
                for item in self.document.versions(id) {
                    content.extend(self.stream(&item).unwrap_or_default());
                }
            }
        }
        for script in xfa::scripts(&content) {
            let trigger = if script.runs_on_opening {
                Trigger::DocumentOpens
            } else {
                Trigger::FormField
            };
            self.keep_script(trigger, script.source, holder);
        }
        self.outcome.keep(self.context.origin("XFA form"), content);
    }

    fn finish(self, version: String) -> PdfDetails {
        let document = self.document;
        self.outcome.keep(
            self.context.origin("PDF JavaScript"),
            self.all_sources.into_bytes(),
        );
        PdfDetails {
            version,
            encrypted: document.encryption != Encryption::None,
            objects: u64::try_from(document.object_count()).unwrap_or(u64::MAX),
            hidden_names: self.hidden_names,
            actions: self
                .actions
                .into_values()
                .flatten()
                .take(ACTIONS_SHOWN)
                .collect(),
            scripts: self
                .scripts
                .into_values()
                .flatten()
                .take(SCRIPTS_SHOWN)
                .collect(),
            embedded: self.embedded,
        }
    }
}

fn is_part_of_structure(value: &Object) -> bool {
    value.as_dict().is_ok_and(|dictionary| {
        dictionary.has_type(b"ObjStm")
            || dictionary.has_type(b"XRef")
            || dictionary.has(b"First") && dictionary.has(b"N")
    })
}

fn listed(value: &Object) -> &[Object] {
    match value {
        Object::Array(values) => values,
        _ => &[],
    }
}

fn references(value: &Object) -> impl Iterator<Item = ObjectId> {
    listed(value)
        .iter()
        .filter_map(|value| value.as_reference().ok())
}

fn pdf_text(bytes: &[u8]) -> String {
    marked(bytes).unwrap_or_else(|| single_byte(bytes))
}
