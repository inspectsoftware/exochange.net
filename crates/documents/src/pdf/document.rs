use super::filters::{self, Filter};
use super::parse::Parser;
use crate::budget::{Budget, Completeness, Unpacked};
use crate::bytes::{between, from, head};
use lopdf::encryption::decrypt_object;
use lopdf::{Dictionary, EncryptionState, Object, ObjectId, Stream};
use memchr::memmem;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::Range;

const MOST_OBJECTS: usize = 1_000_000;
const MOST_VERSIONS: usize = 1_000;
const MOST_LOOSE: usize = 100_000;
const LONGEST_REFERENCE_CHAIN: u8 = 4;
const BASE_WORK: usize = 64 * 1024 * 1024;
const WORK_PER_BYTE: usize = 4;
const NOT_NUMBERED: ObjectId = (0, 0);
const ENCRYPTION_ID: ObjectId = (u32::MAX, 0);
const END_MARK: &[u8] = b"%%EOF";

/// lopdf's own loader copies the content of every listed stream, so overlapping streams make a
/// small file use memory that grows with the square of its size. Only its object types, filters
/// and decryption are used here.
pub struct Document<'d> {
    data: &'d [u8],
    budget: &'d Budget,
    places: BTreeMap<ObjectId, Vec<Place>>,
    loose: Vec<usize>,
    trailer: Dictionary,
    containers: Vec<Vec<u8>>,
    indexed: usize,
    last_object: usize,
    stream_ends: Vec<usize>,
    key: Option<EncryptionState>,
    pub encryption: Encryption,
    pub damaged: bool,
    pub loose_hidden_names: u64,
    work_left: Cell<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    None,
    Opened,
    Locked,
}

#[derive(Clone, Copy)]
pub enum Place {
    File(usize),
    Packed { container: usize, offset: usize },
}

pub struct Item {
    pub id: ObjectId,
    pub value: Object,
    pub hidden_names: u64,
    content: Option<Range<usize>>,
    end: usize,
}

impl Item {
    pub fn is_stream(&self) -> bool {
        self.content.is_some()
    }
}

impl<'d> Document<'d> {
    pub fn read(data: &'d [u8], budget: &'d Budget) -> Self {
        let mut document = Self {
            data,
            budget,
            places: BTreeMap::new(),
            loose: Vec::new(),
            trailer: Dictionary::new(),
            containers: Vec::new(),
            indexed: 0,
            last_object: 0,
            stream_ends: memmem::find_iter(data, b"endstream").collect(),
            key: None,
            encryption: Encryption::None,
            damaged: false,
            loose_hidden_names: 0,
            work_left: Cell::new(
                BASE_WORK.saturating_add(data.len().saturating_mul(WORK_PER_BYTE)),
            ),
        };
        let containers = document.index();
        document.unlock();
        for (id, place) in containers {
            document.expand(id, place);
        }
        document
    }

    pub fn object_count(&self) -> usize {
        self.places.len()
    }

    pub fn all(&self) -> impl Iterator<Item = Item> {
        self.places.iter().flat_map(move |(&id, places)| {
            places.iter().filter_map(move |&place| self.load(id, place))
        })
    }

    /// Every version of an object, because a file may hold several with the same number and the
    /// reader picks one by a table that can point anywhere.
    pub fn versions(&self, id: ObjectId) -> impl Iterator<Item = Item> {
        self.places
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(move |&place| self.load(id, place))
    }

    pub fn outside_objects(&self) -> impl Iterator<Item = Object> {
        self.loose
            .iter()
            .filter_map(|&position| Parser::at(self.data, position).value())
    }

    pub fn direct(&self, value: &Object) -> Option<Object> {
        let mut value = value.clone();
        for _ in 0..LONGEST_REFERENCE_CHAIN {
            let Object::Reference(id) = value else {
                return Some(value);
            };
            let newest_first = self.places.get(&id)?.iter().rev();
            value = newest_first
                .filter_map(|&place| self.load(id, place))
                .map(|item| item.value)
                .next()?;
        }
        if matches!(value, Object::Reference(_)) {
            self.budget.stop();
            return None;
        }
        Some(value)
    }

    pub fn each_value(
        &self,
        value: &Object,
        holder: ObjectId,
        visit: &mut dyn FnMut(&Object, ObjectId),
    ) {
        self.each_value_within(LONGEST_REFERENCE_CHAIN, value, holder, visit);
    }

    fn each_value_within(
        &self,
        references_left: u8,
        value: &Object,
        holder: ObjectId,
        visit: &mut dyn FnMut(&Object, ObjectId),
    ) {
        let Object::Reference(id) = value else {
            visit(value, holder);
            return;
        };
        let Some(references_left) = references_left.checked_sub(1) else {
            self.budget.stop();
            return;
        };
        for item in self.versions(*id) {
            self.each_value_within(references_left, &item.value, *id, visit);
        }
    }

    pub fn each_dictionary(
        &self,
        value: &Object,
        holder: ObjectId,
        mut visit: impl FnMut(&Dictionary, ObjectId),
    ) {
        self.each_value(value, holder, &mut |value, holder| {
            if let Object::Dictionary(dictionary) = value {
                visit(dictionary, holder);
            }
        });
    }

    pub fn ends_properly(&self) -> bool {
        memmem::rfind(self.data, END_MARK).is_some_and(|end| end >= self.last_object)
    }

    fn index(&mut self) -> Vec<(ObjectId, Place)> {
        let mut containers = Vec::new();
        let mut covered = 0;
        for marker in markers(self.data) {
            if marker.start > covered {
                self.read_loose(covered, marker.start);
            }
            let place = Place::File(marker.body);
            self.last_object = marker.start;
            if !self.add(marker.id, place) {
                continue;
            }
            let Some(item) = self.load(marker.id, place) else {
                continue;
            };
            covered = covered.max(item.end);
            if let Object::Dictionary(dictionary) = &item.value
                && item.is_stream()
            {
                if dictionary.has(b"First") && dictionary.has(b"N") {
                    containers.push((marker.id, place));
                } else if dictionary.has(b"Root") || dictionary.has(b"Encrypt") {
                    self.note_trailer(dictionary);
                }
            }
        }
        self.read_loose(covered, self.data.len());
        containers
    }

    fn add(&mut self, id: ObjectId, place: Place) -> bool {
        let versions = self.places.entry(id).or_default();
        if self.indexed == MOST_OBJECTS || versions.len() == MOST_VERSIONS {
            self.budget.stop();
            return false;
        }
        self.indexed += 1;
        versions.push(place);
        true
    }

    fn note_trailer(&mut self, dictionary: &Dictionary) {
        for key in [&b"Encrypt"[..], b"ID"] {
            if let Ok(value) = dictionary.get(key) {
                self.trailer.set(key, value.clone());
            }
        }
    }

    fn read_loose(&mut self, start: usize, end: usize) {
        let region = head(self.data, end);
        let mut position = start;
        while let Some(found) = memmem::find(from(region, position), b"<<") {
            let mut parser = Parser::at(region, position + found);
            let value = parser.value();
            self.spend(parser.work() - position);
            self.loose_hidden_names += parser.hidden_names;
            if self.loose.len() == MOST_LOOSE {
                self.budget.stop();
            }
            if self.work_left.get() == 0 || self.loose.len() == MOST_LOOSE {
                return;
            }
            self.loose.push(position + found);
            position = parser.position.max(position + found + 2);
            if let Some(Object::Dictionary(dictionary)) = value {
                self.note_trailer(&dictionary);
            }
        }
    }

    fn spend(&self, bytes: usize) {
        let left = self.work_left.get().saturating_sub(bytes);
        self.work_left.set(left);
        if left == 0 {
            self.budget.stop();
        }
    }

    fn load(&self, id: ObjectId, place: Place) -> Option<Item> {
        if self.work_left.get() == 0 {
            return None;
        }
        let (data, position) = match place {
            Place::File(position) => (self.data, position),
            Place::Packed { container, offset } => {
                (self.containers.get(container)?.as_slice(), offset)
            }
        };
        let mut parser = Parser::at(data, position);
        let value = parser.value();
        parser.skip_space();
        self.spend(parser.work() - position);
        if parser.is_exhausted() {
            self.budget.stop();
        }
        let mut value = value?;
        let is_in_file = matches!(place, Place::File(_));
        let content = match &value {
            Object::Dictionary(dictionary) if is_in_file && parser.starts_with(b"stream") => {
                Some(self.content_range(dictionary, parser.position + b"stream".len()))
            }
            _ => None,
        };
        if let Some(key) = self.key.as_ref().filter(|_| is_in_file) {
            let _ = decrypt_object(key, id, &mut value);
        }
        Some(Item {
            id,
            value,
            hidden_names: parser.hidden_names,
            end: content
                .as_ref()
                .map_or(parser.position, |content| content.end),
            content,
        })
    }

    fn content_range(&self, dictionary: &Dictionary, after_keyword: usize) -> Range<usize> {
        let line_end = match from(self.data, after_keyword) {
            [b'\r', b'\n', ..] => 2,
            [b'\r' | b'\n', ..] => 1,
            _ => 0,
        };
        let start = after_keyword + line_end;
        let stated = dictionary
            .get(b"Length")
            .ok()
            .and_then(|length| self.length(length))
            .and_then(|length| start.checked_add(length))
            .filter(|&end| self.stream_closes_at(end));
        let end = stated.unwrap_or_else(|| {
            let next = self.stream_ends.partition_point(|&end| end < start);
            self.stream_ends
                .get(next)
                .copied()
                .unwrap_or(self.data.len())
        });
        start..end.max(start)
    }

    fn length(&self, length: &Object) -> Option<usize> {
        let number = match length {
            Object::Reference(id) => {
                let Some(Place::File(position)) = self.places.get(id)?.last() else {
                    return None;
                };
                let mut parser = Parser::at(self.data, *position);
                parser.skip_space();
                let number = parser.unsigned().map(i64::from);
                self.spend(parser.position - position);
                number
            }
            _ => length.as_i64().ok(),
        };
        usize::try_from(number?).ok()
    }

    fn stream_closes_at(&self, end: usize) -> bool {
        let mut parser = Parser::at(self.data, end);
        parser.skip_space();
        self.spend(parser.position - end);
        end <= self.data.len() && parser.starts_with(b"endstream")
    }

    pub fn content(&self, item: &Item) -> Unpacked {
        let raw = self.raw_content(item);
        let Object::Dictionary(dictionary) = &item.value else {
            return self.budget.unpack(raw);
        };
        let copied = self.budget.unpack(raw);
        if copied.completeness != Completeness::Whole {
            return copied;
        }
        self.decode(item, dictionary, copied.bytes)
    }

    pub fn packed_background(&self, item: &Item) -> Option<Unpacked> {
        let Object::Dictionary(dictionary) = &item.value else {
            return None;
        };
        let is_picture = dictionary
            .get(b"Subtype")
            .and_then(Object::as_name)
            .is_ok_and(|name| name == b"Image");
        let filters = self.filters(dictionary);
        let is_readable = filters.is_empty() && self.key.is_none();
        let holds_picture = filters
            .iter()
            .any(|filter| filters::is_picture(&filter.name));
        if !item.is_stream() || is_picture || is_readable || holds_picture {
            return None;
        }
        let raw = self.raw_content(item);
        self.spend(raw.len());
        if self.work_left.get() == 0 {
            return None;
        }
        Some(self.decode(item, dictionary, raw.to_vec()))
    }

    fn raw_content(&self, item: &Item) -> &'d [u8] {
        item.content.clone().map_or(&[][..], |content| {
            between(self.data, content.start, content.end)
        })
    }

    fn decode(&self, item: &Item, dictionary: &Dictionary, raw: Vec<u8>) -> Unpacked {
        let filters = self.filters(dictionary);
        let mut stream = Object::Stream(Stream::new(dictionary.clone(), raw));
        if let Some(key) = &self.key
            && decrypt_object(key, item.id, &mut stream).is_err()
        {
            return Unpacked {
                bytes: Vec::new(),
                completeness: Completeness::Damaged,
            };
        }
        let content = match stream {
            Object::Stream(stream) => stream.content,
            _ => Vec::new(),
        };
        filters::decode(content, &filters, self.budget)
    }

    fn filters(&self, dictionary: &Dictionary) -> Vec<Filter> {
        let direct = |value: &Object| self.direct(value);
        let listed = |keys: [&[u8]; 2]| {
            let value = keys.iter().find_map(|key| dictionary.get(key).ok());
            match value.and_then(direct) {
                Some(Object::Array(values)) => values.iter().map(direct).collect(),
                other => vec![other],
            }
        };
        let mut parameters = listed([b"DecodeParms", b"DP"]).into_iter();
        listed([b"Filter", b"F"])
            .into_iter()
            .filter_map(|name| match name {
                Some(Object::Name(name)) => Some(Filter {
                    name,
                    parameters: match parameters.next().flatten() {
                        Some(Object::Dictionary(parameters)) => Some(parameters),
                        _ => None,
                    },
                }),
                _ => None,
            })
            .collect()
    }

    fn expand(&mut self, id: ObjectId, place: Place) {
        if self.encryption == Encryption::Locked {
            return;
        }
        let Some(item) = self.load(id, place) else {
            return;
        };
        let unpacked = self.content(&item);
        self.damaged |= unpacked.completeness == Completeness::Damaged;
        let number = |key: &[u8]| {
            let value = item.value.as_dict().and_then(|entries| entries.get(key));
            self.length(value.ok()?)
        };
        let (Some(first), Some(count)) = (number(b"First"), number(b"N")) else {
            self.damaged = true;
            return;
        };
        let container = self.containers.len();
        let mut parser = Parser::at(&unpacked.bytes, 0);
        let mut listed = Vec::new();
        for _ in 0..count {
            parser.skip_space();
            let number = parser.unsigned();
            parser.skip_space();
            let (Some(number), Some(offset)) = (number, parser.unsigned()) else {
                break;
            };
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            listed.push(((number, 0), first.saturating_add(offset)));
        }
        for (id, offset) in listed {
            if !self.add(id, Place::Packed { container, offset }) {
                break;
            }
        }
        self.containers.push(unpacked.bytes);
    }

    pub fn take_containers(self) -> Vec<u8> {
        self.containers.into_iter().flatten().collect()
    }

    fn unlock(&mut self) {
        let Ok(reference) = self.trailer.get(b"Encrypt") else {
            return;
        };
        let identifier = match self.trailer.get(b"ID") {
            Ok(identifier) => identifier.clone(),
            Err(_) => Object::Array(vec![Object::string_literal("")]),
        };
        let mut key = None;
        self.each_dictionary(reference, NOT_NUMBERED, |encryption, _| {
            key = self.key_for(encryption, &identifier).or(key.take());
        });
        self.encryption = if key.is_some() {
            Encryption::Opened
        } else {
            Encryption::Locked
        };
        self.key = key;
    }

    fn key_for(&self, encryption: &Dictionary, identifier: &Object) -> Option<EncryptionState> {
        let encryption: Dictionary = encryption
            .iter()
            .filter_map(|(key, value)| Some((key.clone(), self.direct(value)?)))
            .collect();
        let mut holder = lopdf::Document::new();
        holder
            .objects
            .insert(ENCRYPTION_ID, Object::Dictionary(encryption));
        holder
            .trailer
            .set("Encrypt", Object::Reference(ENCRYPTION_ID));
        holder.trailer.set("ID", identifier.clone());
        EncryptionState::decode(&holder, b"").ok()
    }
}

struct Marker {
    id: ObjectId,
    start: usize,
    body: usize,
}

fn markers(data: &[u8]) -> impl Iterator<Item = Marker> {
    memmem::find_iter(data, b"obj").filter_map(|keyword| {
        let (generation, before) = number_ending_at(data, keyword)?;
        let (number, start) = number_ending_at(data, before)?;
        Some(Marker {
            id: (number, u16::try_from(generation).ok()?),
            start,
            body: keyword + b"obj".len(),
        })
    })
}

fn number_ending_at(data: &[u8], end: usize) -> Option<(u32, usize)> {
    const LONGEST_NUMBER: usize = 10;
    const LONGEST_GAP: usize = 64;
    let before = head(data, end);
    let spaces = before
        .iter()
        .rev()
        .take(LONGEST_GAP)
        .take_while(|byte| byte.is_ascii_whitespace() || **byte == 0)
        .count();
    let digits_end = end - spaces;
    let length = head(data, digits_end)
        .iter()
        .rev()
        .take(LONGEST_NUMBER)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let start = digits_end - length;
    let digits = std::str::from_utf8(data.get(start..digits_end)?).ok()?;
    Some((digits.parse().ok()?, start))
}
