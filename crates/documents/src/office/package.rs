use super::xml::{self, Node};
use crate::budget::{Budget, Completeness, Unpacked};
use crate::bytes::{from, slice_at, u16_at, u32_at};
use crate::text;
use flate2::read::DeflateDecoder;
use memchr::memmem;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use zip::ZipArchive;

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const LOCAL_HEADER_LENGTH: usize = 30;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;
const CONTENT_TYPES: &str = "[content_types].xml";
const MOST_ENTRIES: usize = 100_000;
const START: u64 = 16;

pub struct Package<'b> {
    bytes: &'b [u8],
    archive: Option<ZipArchive<Cursor<&'b [u8]>>>,
    pub entries: Vec<Entry>,
}

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    locator: Locator,
}

#[derive(Clone, Copy)]
enum Locator {
    Index(usize),
    Offset(usize),
}

impl<'b> Package<'b> {
    pub fn open(bytes: &'b [u8]) -> Option<Self> {
        if !bytes.starts_with(b"PK") {
            return None;
        }
        let archive = ZipArchive::new(Cursor::new(bytes)).ok();
        let entries = match &archive {
            Some(archive) => archive
                .file_names_raw()
                .take(MOST_ENTRIES)
                .enumerate()
                .map(|(index, name)| Entry {
                    name: normalized(name),
                    locator: Locator::Index(index),
                })
                .collect(),
            None => scattered_entries(bytes),
        };
        Some(Self {
            bytes,
            archive,
            entries,
        })
    }

    pub fn is_damaged(&self) -> bool {
        self.archive.is_none()
    }

    pub fn read(&mut self, entry: &Entry, budget: &Budget) -> Unpacked {
        let damaged = Unpacked {
            bytes: Vec::new(),
            completeness: Completeness::Damaged,
        };
        match (entry.locator, &mut self.archive) {
            (Locator::Index(index), Some(archive)) => archive
                .by_index(index)
                .map_or(damaged, |file| budget.unpack(file)),
            (Locator::Offset(offset), _) => {
                read_scattered(self.bytes, offset, budget).unwrap_or(damaged)
            }
            _ => damaged,
        }
    }

    pub fn start(&mut self, entry: &Entry) -> Vec<u8> {
        match (entry.locator, &mut self.archive) {
            (Locator::Index(index), Some(archive)) => {
                archive.by_index(index).map(start_of).unwrap_or_default()
            }
            (Locator::Offset(offset), _) => start_of_scattered(self.bytes, offset),
            _ => Vec::new(),
        }
    }

    pub fn content_types(&mut self, budget: &Budget) -> ContentTypes {
        let listing = self
            .entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(CONTENT_TYPES))
            .cloned();
        match listing {
            Some(entry) => ContentTypes::parse(&self.read(&entry, budget).bytes),
            None => ContentTypes::default(),
        }
    }
}

fn normalized(name: &[u8]) -> String {
    text::unmarked(name)
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_owned()
}

fn scattered_entries(bytes: &[u8]) -> Vec<Entry> {
    memmem::find_iter(bytes, LOCAL_HEADER)
        .take(MOST_ENTRIES)
        .filter_map(|offset| {
            let length = usize::from(u16_at(bytes, offset + 26)?);
            let name = slice_at(bytes, offset + LOCAL_HEADER_LENGTH, length)?;
            Some(Entry {
                name: normalized(name),
                locator: Locator::Offset(offset),
            })
        })
        .collect()
}

fn read_scattered(bytes: &[u8], offset: usize, budget: &Budget) -> Option<Unpacked> {
    let (method, data) = scattered(bytes, offset)?;
    match method {
        STORED => Some(budget.unpack(data)),
        DEFLATED => Some(budget.unpack(DeflateDecoder::new(data))),
        _ => None,
    }
}

fn start_of_scattered(bytes: &[u8], offset: usize) -> Vec<u8> {
    match scattered(bytes, offset) {
        Some((STORED, data)) => start_of(data),
        Some((DEFLATED, data)) => start_of(DeflateDecoder::new(data)),
        _ => Vec::new(),
    }
}

fn scattered(bytes: &[u8], offset: usize) -> Option<(u16, &[u8])> {
    let method = u16_at(bytes, offset + 8)?;
    let packed_size = usize::try_from(u32_at(bytes, offset + 18)?).ok()?;
    let name = usize::from(u16_at(bytes, offset + 26)?);
    let extra = usize::from(u16_at(bytes, offset + 28)?);
    let data = from(bytes, offset + LOCAL_HEADER_LENGTH + name + extra);
    let is_stored = method == STORED;
    let stored = data.get(..packed_size).filter(|_| is_stored);
    Some((method, stored.unwrap_or(data)))
}

fn start_of(content: impl Read) -> Vec<u8> {
    let mut start = Vec::new();
    let read = content.take(START).read_to_end(&mut start);
    read.map_or_else(|_| Vec::new(), |_| start)
}

#[derive(Default)]
pub struct ContentTypes {
    by_extension: HashMap<String, String>,
    by_name: HashMap<String, String>,
}

impl ContentTypes {
    pub fn parse(part: &[u8]) -> Self {
        let mut types = Self::default();
        xml::walk(part, |node| {
            let Node::Open(element) = node else {
                return;
            };
            let Some(content_type) = element.attribute("ContentType") else {
                return;
            };
            let content_type = content_type.to_ascii_lowercase();
            if let Some(extension) = element.attribute("Extension") {
                types
                    .by_extension
                    .insert(extension.to_ascii_lowercase(), content_type);
            } else if let Some(name) = element.attribute("PartName") {
                types.by_name.insert(
                    name.trim_start_matches('/').to_ascii_lowercase(),
                    content_type,
                );
            }
        });
        types
    }

    pub fn of(&self, name: &str) -> &str {
        let name = name.to_ascii_lowercase();
        let by_extension = || {
            let (_, extension) = name.rsplit_once('.')?;
            self.by_extension.get(extension)
        };
        self.by_name
            .get(&name)
            .or_else(by_extension)
            .map_or("", String::as_str)
    }

    pub fn main_document(&self) -> Option<&str> {
        self.by_name
            .values()
            .chain(self.by_extension.values())
            .map(String::as_str)
            .find(|content_type| {
                content_type.ends_with(".main+xml") || content_type.ends_with(".main")
            })
    }
}
