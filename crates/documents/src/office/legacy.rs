use super::Collector;
use super::compound::{self, Compound};
use crate::budget::{Budget, Limits};
use crate::bytes::{contains, length_at, u16_at};

const DOCUMENT_STREAMS: [&str; 5] = [
    "WordDocument",
    "Workbook",
    "Book",
    "PowerPoint Document",
    "EncryptedPackage",
];

pub fn is_office_document(bytes: &[u8]) -> bool {
    if !compound::is_compound(bytes) {
        return false;
    }
    match Compound::open(bytes, &Budget::new(&Limits::default())) {
        Some(compound) => compound.has_root_stream(&DOCUMENT_STREAMS),
        None => {
            is_cut_before_its_directory(bytes)
                || DOCUMENT_STREAMS
                    .iter()
                    .any(|name| contains(bytes, &directory_name(name)))
        }
    }
}

fn is_cut_before_its_directory(bytes: &[u8]) -> bool {
    const SECTOR_SHIFT: usize = 0x1e;
    const FIRST_DIRECTORY_SECTOR: usize = 0x30;
    const DIRECTORY_ENTRY: usize = 128;
    let end_of_first_entry = || {
        let sector_size = 1_usize.checked_shl(u32::from(u16_at(bytes, SECTOR_SHIFT)?))?;
        length_at(bytes, FIRST_DIRECTORY_SECTOR)?
            .checked_add(1)?
            .checked_mul(sector_size)?
            .checked_add(DIRECTORY_ENTRY)
    };
    end_of_first_entry().is_none_or(|end| end > bytes.len())
}

fn directory_name(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn inspect(bytes: &[u8], collector: &mut Collector) {
    compound::inspect("", bytes, &[], collector);
}
