use super::layout::Directories;
use crate::bytes::{has_at, u16_at, u32_at};
use std::borrow::Cow;

const IMPORTS: usize = 1;
const DELAYED_IMPORTS: usize = 13;
const MOST_ENTRIES: usize = 16_384;
const MOST_WORK: usize = 32_000_000;
const ENTRY_COST: usize = 160;
const LONGEST_FUNCTION_NAME: usize = 1_024;
const HINT: usize = 2;
const MOST_SECTIONS: usize = 96;
const SECTION_ENTRY: usize = 40;
const FILE_HEADER: usize = 24;
const LARGEST_FILE_ALIGNMENT: u32 = 0x200;
const PAGE: u32 = 0x1000;

/// The work that YARA-X may still spend on imports. It walks every import entry, also those that
/// lead nowhere, so a small file whose libraries share one long list keeps it busy for a minute.
pub struct Allowance {
    work_left: usize,
}

impl Default for Allowance {
    fn default() -> Self {
        Self {
            work_left: MOST_WORK,
        }
    }
}

impl Allowance {
    fn spend(&mut self, work: usize) -> Option<()> {
        let left = self.work_left.checked_sub(work);
        self.work_left = left.unwrap_or_default();
        left.map(|_| ())
    }
}

pub fn removed<'b>(bytes: &'b [u8], allowance: &mut Allowance) -> Cow<'b, [u8]> {
    let Some(image) = Image::read(bytes) else {
        return Cow::Borrowed(bytes);
    };
    let is_walkable = [IMPORTS, DELAYED_IMPORTS]
        .into_iter()
        .all(|kind| image.walk(kind, allowance).is_some());
    if is_walkable {
        return Cow::Borrowed(bytes);
    }
    let mut copy = bytes.to_vec();
    for kind in [IMPORTS, DELAYED_IMPORTS] {
        if let Some(entry) = image
            .directories
            .entry(kind)
            .and_then(|entry| copy.get_mut(entry..entry.checked_add(4)?))
        {
            entry.fill(0);
        }
    }
    Cow::Owned(copy)
}

struct Section {
    address: u32,
    size: u32,
    raw_size: u32,
    raw_offset: u32,
}

struct Image<'b> {
    bytes: &'b [u8],
    directories: Directories,
    sections: Vec<Section>,
}

struct Library {
    names: u32,
    addresses: u32,
    base: u64,
}

impl<'b> Image<'b> {
    fn read(bytes: &'b [u8]) -> Option<Self> {
        let directories = Directories::find(bytes)?;
        let header = directories.header;
        if !has_at(bytes, header, b"PE\0\0") {
            return None;
        }
        let count = usize::from(u16_at(bytes, header.checked_add(6)?)?).min(MOST_SECTIONS);
        let optional_size = usize::from(u16_at(bytes, header.checked_add(20)?)?);
        let table = header
            .checked_add(FILE_HEADER)?
            .checked_add(optional_size)?;
        let sections = (0..count)
            .map_while(|index| {
                let field = |offset: usize| u32_at(bytes, table + index * SECTION_ENTRY + offset);
                let raw_size = field(16)?;
                Some(Section {
                    size: field(8)?.max(raw_size),
                    address: field(12)?,
                    raw_size,
                    raw_offset: field(20)?,
                })
            })
            .collect();
        Some(Self {
            bytes,
            directories,
            sections,
        })
    }

    fn walk(&self, kind: usize, allowance: &mut Allowance) -> Option<()> {
        let Some(table) = self
            .directories
            .entry(kind)
            .and_then(|entry| u32_at(self.bytes, entry))
            .filter(|&address| address != 0)
            .and_then(|address| self.offset(address))
        else {
            return Some(());
        };
        for index in 0..MOST_ENTRIES {
            let Some(library) = self.library(kind, table, index) else {
                break;
            };
            allowance.spend(ENTRY_COST)?;
            self.walk_entries(&library, allowance)?;
        }
        Some(())
    }

    fn library(&self, kind: usize, table: usize, index: usize) -> Option<Library> {
        const ENTRY: usize = 20;
        const DELAYED_ENTRY: usize = 32;
        let is_delayed = kind == DELAYED_IMPORTS;
        let size = if is_delayed { DELAYED_ENTRY } else { ENTRY };
        let start = table.checked_add(index * size)?;
        let field = |offset: usize| u32_at(self.bytes, start + offset);
        let (name, names, addresses) = if is_delayed {
            (field(4)?, field(16)?, field(12)?)
        } else {
            (field(12)?, field(0)?, field(16)?)
        };
        let uses_absolute_addresses = is_delayed && field(0)? & 1 == 0;
        (name != 0 && (names != 0 || addresses != 0)).then_some(Library {
            names,
            addresses,
            base: if uses_absolute_addresses {
                self.directories.image_base
            } else {
                0
            },
        })
    }

    fn walk_entries(&self, library: &Library, allowance: &mut Allowance) -> Option<()> {
        let Ok(base) = u32::try_from(library.base) else {
            return Some(());
        };
        let start = |address: u32| {
            let address = address.saturating_sub(base);
            self.offset(address)
                .filter(|_| address > 0)
                .and_then(|offset| self.bytes.get(offset..))
        };
        let Some(list) = start(library.names).or_else(|| start(library.addresses)) else {
            return Some(());
        };
        let size = if self.directories.is_64_bit { 8 } else { 4 };
        for entry in list.chunks_exact(size).take(MOST_ENTRIES) {
            let value = entry
                .iter()
                .rev()
                .fold(0, |value, &byte| (value << 8) | u64::from(byte));
            if value == 0 {
                break;
            }
            allowance.spend(ENTRY_COST + self.name_length(value.saturating_sub(library.base)))?;
        }
        Some(())
    }

    fn name_length(&self, address: u64) -> usize {
        u32::try_from(address)
            .ok()
            .and_then(|address| self.offset(address))
            .and_then(|offset| self.bytes.get(offset.checked_add(HINT)?..))
            .map_or(0, |name| {
                name.iter()
                    .take(LONGEST_FUNCTION_NAME)
                    .take_while(|&&byte| byte != 0)
                    .count()
            })
    }

    fn offset(&self, address: u32) -> Option<usize> {
        let lowest = self.sections.iter().map(|section| section.address).min();
        if lowest.is_some_and(|lowest| address < lowest) {
            return usize::try_from(address).ok();
        }
        let section = self
            .sections
            .iter()
            .filter(|section| {
                (section.address..section.address.saturating_add(section.size)).contains(&address)
            })
            .max_by_key(|section| section.address)?;
        let inside = address - section.address;
        if inside >= section.raw_size {
            return None;
        }
        let start = self.aligned(section.raw_offset);
        usize::try_from(start.saturating_add(inside)).ok()
    }

    fn aligned(&self, raw_offset: u32) -> u32 {
        let alignment = self.directories.file_alignment.min(LARGEST_FILE_ALIGNMENT);
        let start = raw_offset - raw_offset.checked_rem(alignment).unwrap_or_default();
        if self.directories.section_alignment >= PAGE {
            start - start % LARGEST_FILE_ALIGNMENT
        } else {
            start
        }
    }
}
