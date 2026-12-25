use crate::bytes::{u16_at, u32_at};
use yara_x::mods::pe::PE;

const PE_HEADER_POINTER: usize = 0x3c;
const OPTIONAL_HEADER: usize = 24;
const CHECKSUM: usize = OPTIONAL_HEADER + 64;
const SIZE_64: u16 = 0x20b;
const DIRECTORIES_32: usize = OPTIONAL_HEADER + 96;
const DIRECTORIES_64: usize = OPTIONAL_HEADER + 112;
const DIRECTORY_COUNT_BEFORE: usize = 4;
const DIRECTORY_ENTRY: usize = 8;
const EXPORTS: usize = 0;
const SECURITY: usize = 4;
const DEBUG: usize = 6;
const DEBUG_ENTRY: u32 = 28;
const DEBUG_KIND: usize = 12;
const MOST_DEBUG_ENTRIES: u32 = 32;
const REPRODUCIBLE: u32 = 16;

pub struct Directories {
    pub header: usize,
    pub is_64_bit: bool,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    start: usize,
}

impl Directories {
    pub fn find(bytes: &[u8]) -> Option<Self> {
        const IMAGE_BASE_32: usize = OPTIONAL_HEADER + 28;
        const IMAGE_BASE_64: usize = OPTIONAL_HEADER + 24;
        const SECTION_ALIGNMENT: usize = OPTIONAL_HEADER + 32;
        const FILE_ALIGNMENT: usize = OPTIONAL_HEADER + 36;
        let header = usize::try_from(u32_at(bytes, PE_HEADER_POINTER)?).ok()?;
        let magic = u16_at(bytes, header.checked_add(OPTIONAL_HEADER)?)?;
        let is_64_bit = magic == SIZE_64;
        let field = |offset: usize| u32_at(bytes, header.checked_add(offset)?);
        Some(Self {
            header,
            is_64_bit,
            image_base: if is_64_bit {
                u64::from(field(IMAGE_BASE_64)?) | u64::from(field(IMAGE_BASE_64 + 4)?) << 32
            } else {
                field(IMAGE_BASE_32)?.into()
            },
            section_alignment: field(SECTION_ALIGNMENT)?,
            file_alignment: field(FILE_ALIGNMENT)?,
            start: header.checked_add(if is_64_bit {
                DIRECTORIES_64
            } else {
                DIRECTORIES_32
            })?,
        })
    }

    pub fn entry(&self, kind: usize) -> Option<usize> {
        self.start.checked_add(kind * DIRECTORY_ENTRY)
    }
}

pub struct Layout {
    pub checksum: usize,
    pub security_entry: usize,
    pub certificates: Option<(usize, usize)>,
}

impl Layout {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let directories = Directories::find(bytes)?;
        let security_entry = directories.entry(SECURITY)?;
        let has_security = u32_at(bytes, directories.start - DIRECTORY_COUNT_BEFORE)
            .is_some_and(|count| count > SECURITY as u32);
        Some(Self {
            checksum: directories.header.checked_add(CHECKSUM)?,
            security_entry,
            certificates: has_security
                .then(|| certificate_table(bytes, security_entry))
                .flatten(),
        })
    }

    pub fn signature<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        const HEADER: usize = 8;
        let (start, size) = self.certificates?;
        bytes.get(start.checked_add(HEADER)?..start.checked_add(size)?)
    }

    pub fn after_signature<'a>(&self, bytes: &'a [u8]) -> Option<(u64, &'a [u8])> {
        let (start, size) = self.certificates?;
        let end = start.checked_add(size)?.checked_next_multiple_of(8)?;
        let extra = bytes.get(end..)?;
        holds_data(extra).then_some((end as u64, extra))
    }

    pub fn overlay<'a>(&self, pe: &PE, bytes: &'a [u8]) -> Option<(u64, &'a [u8])> {
        self.before_signature(pe, bytes)
            .or_else(|| self.after_signature(bytes))
    }

    fn before_signature<'a>(&self, pe: &PE, bytes: &'a [u8]) -> Option<(u64, &'a [u8])> {
        let start = usize::try_from(pe.overlay.offset()).ok()?;
        if start == 0 {
            return None;
        }
        let end = match self.certificates {
            Some((table, _)) if table >= start => table,
            _ => bytes.len(),
        };
        let extra = bytes.get(start..end.min(bytes.len()))?;
        holds_data(extra).then_some((start as u64, extra))
    }

    pub fn export_slots(&self, pe: &PE, bytes: &[u8]) -> u32 {
        const SLOTS: usize = 20;
        pe.data_directories
            .get(EXPORTS)
            .and_then(|directory| file_offset(pe, directory.virtual_address()))
            .and_then(|start| u32_at(bytes, start.checked_add(SLOTS)?))
            .unwrap_or_default()
    }

    pub fn is_reproducible_build(&self, pe: &PE, bytes: &[u8]) -> bool {
        let Some(directory) = pe.data_directories.get(DEBUG) else {
            return false;
        };
        let Some(start) = file_offset(pe, directory.virtual_address()) else {
            return false;
        };
        (0..(directory.size() / DEBUG_ENTRY).min(MOST_DEBUG_ENTRIES)).any(|index| {
            start
                .checked_add((index * DEBUG_ENTRY) as usize + DEBUG_KIND)
                .and_then(|kind| u32_at(bytes, kind))
                == Some(REPRODUCIBLE)
        })
    }
}

fn holds_data(extra: &[u8]) -> bool {
    extra.iter().any(|&byte| byte != 0)
}

fn certificate_table(bytes: &[u8], entry: usize) -> Option<(usize, usize)> {
    let start = usize::try_from(u32_at(bytes, entry)?).ok()?;
    let size = usize::try_from(u32_at(bytes, entry.checked_add(4)?)?).ok()?;
    (start > 0 && size > 0).then_some((start, size))
}

fn file_offset(pe: &PE, address: u32) -> Option<usize> {
    if address == 0 {
        return None;
    }
    pe.sections.iter().find_map(|section| {
        let inside = address.checked_sub(section.virtual_address())?;
        if inside >= section.raw_data_size() {
            return None;
        }
        usize::try_from(section.raw_data_offset().checked_add(inside)?).ok()
    })
}
