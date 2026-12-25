use super::decompress::{Decompressed, decompress, find_source};
use crate::budget::Budget;
use crate::bytes::{from, head, length_at, slice_at, u16_at};
use crate::text;

const CODE_PAGE: u16 = 0x0003;
const VERSION: u16 = 0x0009;
const MODULE_NAME: u16 = 0x0019;
const MODULE_NAME_UNICODE: u16 = 0x0047;
const MODULE_STREAM: u16 = 0x001a;
const MODULE_STREAM_UNICODE: u16 = 0x0032;
const MODULE_OFFSET: u16 = 0x0031;
const RECORD_HEADER: usize = 6;
const VERSION_RECORD: usize = 12;
const DEFAULT_CODE_PAGE: u16 = 1252;

pub struct Directory {
    pub code_page: u16,
    pub modules: Vec<Listing>,
}

#[derive(Default)]
pub struct Listing {
    pub name: String,
    pub stream: String,
    pub offset: usize,
}

pub struct Module {
    pub name: String,
    pub source: String,
    pub compiled: Vec<u8>,
    pub whole: bool,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            code_page: DEFAULT_CODE_PAGE,
            modules: Vec::new(),
        }
    }
}

impl Directory {
    /// MS-OVBA 2.3.4.2.
    pub fn parse(stream: &[u8]) -> Self {
        let mut directory = Self::default();
        let mut position = 0;
        while let (Some(id), Some(size)) =
            (u16_at(stream, position), length_at(stream, position + 2))
        {
            if id == VERSION {
                position += VERSION_RECORD;
                continue;
            }
            let Some(data) = slice_at(stream, position + RECORD_HEADER, size) else {
                break;
            };
            directory.apply(id, data);
            position += RECORD_HEADER + size;
        }
        directory
    }

    fn apply(&mut self, id: u16, data: &[u8]) {
        if id == CODE_PAGE {
            self.code_page = u16_at(data, 0).unwrap_or(self.code_page);
        }
        if id == MODULE_NAME {
            self.modules.push(Listing {
                name: text::code_page(data, self.code_page),
                ..Listing::default()
            });
        }
        let code_page = self.code_page;
        let Some(module) = self.modules.last_mut() else {
            return;
        };
        match id {
            MODULE_NAME_UNICODE => module.name = text::utf16le(data),
            MODULE_STREAM => module.stream = text::code_page(data, code_page),
            MODULE_STREAM_UNICODE => module.stream = text::utf16le(data),
            MODULE_OFFSET => module.offset = length_at(data, 0).unwrap_or(0),
            _ => {}
        }
    }

    pub fn listing(&self, stream: &str) -> Option<&Listing> {
        self.modules
            .iter()
            .find(|module| module.stream.eq_ignore_ascii_case(stream))
    }
}

pub fn unpack_directory(stream: &[u8], budget: &Budget) -> Option<Directory> {
    Some(Directory::parse(&unpack(stream, budget)?.bytes))
}

pub fn unpack(container: &[u8], budget: &Budget) -> Option<Decompressed> {
    let allowance = budget.allowance();
    let unpacked = decompress(container, allowance)?;
    if !unpacked.whole && unpacked.bytes.len() == allowance {
        budget.stop();
    }
    budget.charge(unpacked.bytes.len());
    Some(unpacked)
}

pub fn read_module(
    stream_name: &str,
    stream: Vec<u8>,
    directory: &Directory,
    budget: &Budget,
) -> Option<Module> {
    let listing = directory.listing(stream_name);
    let listed = listing.and_then(|listing| {
        Some((
            listing.offset,
            unpack(from(&stream, listing.offset), budget)?,
        ))
    });
    let found = listed.or_else(|| {
        let offset = find_source(&stream)?;
        Some((offset, unpack(from(&stream, offset), budget)?))
    });
    if listing.is_none() && found.is_none() {
        return None;
    }
    let (offset, bytes, whole) = match found {
        Some((offset, unpacked)) => (offset, unpacked.bytes, unpacked.whole),
        None => (stream.len(), Vec::new(), false),
    };
    Some(Module {
        name: listing
            .map_or(stream_name, |listing| &listing.name)
            .to_owned(),
        source: text::code_page(&bytes, directory.code_page),
        compiled: head(&stream, offset).to_vec(),
        whole,
    })
}
