use crate::behaviours;
use crate::budget::Budget;
use crate::commands;
use crate::flow::{Entry, Flow, Operand, Origin, Place};
use crate::identify::identify;
use crate::memory::{Decoded, Technique};
use crate::payload::{self, Content};
use crate::read;
use report::{BehaviourId, Format};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

const MAX_DEPTH: usize = 5;
const MAX_NESTING: usize = 10;
const MAX_LAYERS: usize = 48;
const MAX_LAYER_BYTES: usize = 8_000_000;
const NESTED_READ_COST: usize = 20_000;
const NESTED_BYTE_COST: usize = 8;
const MAX_NESTED_BYTES: usize = 16_000_000;
const MAX_PLACES: usize = 8;
const MAX_XOR_KEYS: usize = 8;

#[derive(Debug, Clone)]
pub enum LayerContent {
    Text(Rc<str>),
    Program(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Layer {
    pub techniques: Vec<Technique>,
    pub content: LayerContent,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct Session {
    pub flow: Flow,
    pub layers: Vec<Layer>,
    pub techniques: BTreeSet<Technique>,
    pub observations: BTreeMap<BehaviourId, Vec<Place>>,
    pub mentions_url: bool,
    pub uses_child_process: bool,
    pub xor_keys: Vec<u8>,
    pub budget: Rc<Budget>,
    opened: HashSet<Vec<u8>>,
    layer_bytes_left: usize,
    nested_bytes_left: usize,
}

impl Session {
    pub fn new(budget: &Rc<Budget>) -> Self {
        Self {
            flow: Flow::new(Rc::clone(budget)),
            layers: Vec::new(),
            techniques: BTreeSet::new(),
            observations: BTreeMap::new(),
            mentions_url: false,
            uses_child_process: false,
            xor_keys: Vec::new(),
            budget: Rc::clone(budget),
            opened: HashSet::new(),
            layer_bytes_left: MAX_LAYER_BYTES,
            nested_bytes_left: MAX_NESTED_BYTES,
        }
    }

    pub fn observe(&mut self, behaviour: BehaviourId, place: Place) {
        let places = self.observations.entry(behaviour).or_default();
        if places.len() < MAX_PLACES && !places.contains(&place) {
            places.push(place);
        }
    }

    pub fn has_seen_enough(&self, behaviour: BehaviourId) -> bool {
        self.observations
            .get(&behaviour)
            .is_some_and(|places| places.len() >= MAX_PLACES)
    }

    pub fn note_xor_key(&mut self, key: u8) {
        if key != 0 && self.xor_keys.len() < MAX_XOR_KEYS && !self.xor_keys.contains(&key) {
            self.xor_keys.push(key);
        }
    }

    fn add_layer(&mut self, layer: Layer) -> Option<usize> {
        let size = match &layer.content {
            LayerContent::Text(text) => text.len(),
            LayerContent::Program(bytes) => bytes.len(),
        };
        if self.layers.len() >= MAX_LAYERS || size > self.layer_bytes_left {
            self.budget.stop();
            if let Some(last) = self.layers.last_mut() {
                last.truncated = true;
            }
            return None;
        }
        self.layer_bytes_left -= size;
        self.techniques.extend(&layer.techniques);
        self.layers.push(layer);
        Some(self.layers.len())
    }
}

pub struct Context<'s> {
    pub session: &'s mut Session,
    pub layer: usize,
    pub pinned: Option<usize>,
    pub depth: usize,
    pub nesting: usize,
    pub recursion: usize,
    pub function: Option<String>,
    pub excerpt_starts: Rc<[(usize, usize)]>,
}

impl Context<'_> {
    pub fn place(&self, at: usize) -> Place {
        Place {
            layer: self.layer,
            at: read::original_position(&self.excerpt_starts, self.pinned.unwrap_or(at)),
        }
    }

    pub fn entry(&self, origin: Origin, at: usize) -> Entry {
        Entry {
            origin,
            place: self.place(at),
            is_passed_on: false,
        }
    }

    pub fn observe(&mut self, behaviour: BehaviourId, at: usize) {
        let place = self.place(at);
        self.session.observe(behaviour, place);
    }

    pub fn download(&mut self, at: usize) -> Entry {
        self.observe(BehaviourId::DownloadsFiles, at);
        self.entry(Origin::Downloaded, at)
    }

    pub fn download_and_run(&mut self, at: usize) {
        let entry = self.download(at);
        self.observe(BehaviourId::RunsCommands, at);
        self.session.flow.record(entry, entry.place);
    }

    pub fn run_hidden(&mut self, technique: Technique, at: usize) {
        self.session.techniques.insert(technique);
        let entry = self.entry(Origin::Decoded, at);
        self.session.flow.record(entry, entry.place);
    }

    pub fn store(&mut self, file: &Operand, content: &Operand) {
        if let Some(entry) = self.session.flow.entry_of(content) {
            self.save(file, entry);
        }
    }

    pub fn copy_file(&mut self, source: &Operand, target: &Operand, at: usize) {
        if commands::is_disguised_copy(&source.line, &target.line) {
            self.observe(BehaviourId::HidesCode, at);
            let entry = self.entry(Origin::Decoded, at);
            self.save(target, entry);
        } else {
            self.store(target, source);
        }
    }

    pub fn save(&mut self, file: &Operand, entry: Entry) {
        self.session.flow.store(file, entry);
        self.session
            .flow
            .note_save(self.function.as_deref(), file, entry);
    }

    pub fn run_program(&mut self, program: &Operand, at: usize) {
        self.observe(BehaviourId::RunsCommands, at);
        self.start_program(program, at);
    }

    pub fn start_program(&mut self, program: &Operand, at: usize) {
        let place = self.place(at);
        self.session
            .flow
            .run_program(self.function.as_deref(), program, place);
        if let Some((name, text)) = self.session.flow.take_text(program)
            && let Some(format) = identify(&name, &text)
        {
            self.read_inner(&text, format, at);
        }
    }

    pub fn run_code(&mut self, code: &Operand, at: usize) {
        let place = self.place(at);
        self.session
            .flow
            .run_code(self.function.as_deref(), code, place);
    }

    pub fn read_inner(&mut self, text: &str, format: Format, at: usize) {
        if self.nesting >= MAX_NESTING
            || text.len() > self.session.nested_bytes_left
            || !self
                .session
                .budget
                .charge(NESTED_READ_COST + text.len() * NESTED_BYTE_COST)
        {
            self.session.budget.stop();
            return;
        }
        self.session.nested_bytes_left -= text.len();
        let mut inner = Context {
            pinned: Some(self.pinned.unwrap_or(at)),
            layer: self.layer,
            depth: self.depth,
            nesting: self.nesting + 1,
            recursion: self.recursion,
            function: self.function.clone(),
            excerpt_starts: Rc::clone(&self.excerpt_starts),
            session: self.session,
        };
        read::script(&mut inner, text, format);
    }

    pub fn open_decoded(&mut self, decoded: Decoded, format: Option<Format>) {
        self.open_payload(decoded, format, true);
    }

    pub fn open_suspected(&mut self, decoded: Decoded) {
        self.open_payload(decoded, None, false);
    }

    fn open_payload(&mut self, decoded: Decoded, format: Option<Format>, is_certain: bool) {
        if self.session.opened.contains(&decoded.bytes) {
            return;
        }
        let Some(opened) = payload::open(decoded.bytes.clone(), &self.session.xor_keys) else {
            return;
        };
        let found = match &opened.content {
            Content::Program(_) => None,
            Content::Text(text) => {
                if self.session.opened.contains(text.as_bytes()) {
                    return;
                }
                let found = identify("", text);
                if !is_certain && found.is_none() {
                    return;
                }
                found
            }
        };
        if self.depth >= MAX_DEPTH || self.nesting >= MAX_NESTING {
            self.session.budget.stop();
            return;
        }
        let mut techniques = vec![decoded.technique];
        techniques.extend(opened.techniques);
        let (content, inner) = match opened.content {
            Content::Program(bytes) => (LayerContent::Program(bytes), None),
            Content::Text(text) => {
                self.session.opened.insert(text.as_bytes().to_vec());
                let text: Rc<str> = text.into();
                let inner = found.or(format).map(|format| (Rc::clone(&text), format));
                (LayerContent::Text(text), inner)
            }
        };
        self.session.opened.insert(decoded.bytes);
        let layer = self.session.add_layer(Layer {
            techniques,
            content,
            truncated: opened.truncated,
        });
        self.observe(BehaviourId::HidesCode, decoded.at);
        if let (Some(layer), Some((text, format))) = (layer, inner) {
            let mut inside = Context {
                session: self.session,
                layer,
                pinned: None,
                depth: self.depth + 1,
                nesting: self.nesting + 1,
                recursion: self.recursion,
                function: None,
                excerpt_starts: Rc::default(),
            };
            read::script(&mut inside, &text, format);
        }
    }

    pub fn inspect(&mut self, view: &str, format: Format, marks: &[(usize, usize)]) {
        for (behaviour, offset) in behaviours::find(self.session, format, view) {
            let nearest = marks.partition_point(|(start, _)| *start <= offset);
            let at = nearest
                .checked_sub(1)
                .and_then(|index| marks.get(index))
                .map_or(0, |(_, at)| *at);
            self.observe(behaviour, at);
        }
    }
}
