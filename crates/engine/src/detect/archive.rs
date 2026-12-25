use crate::bytes::{has_at, u16_at, u32_at};
use report::Format;

const CD_SECTOR: usize = 0x800;
const FIRST_VOLUME_SECTORS: std::ops::Range<usize> = 16..20;
const DISC_MARKS: [&[u8]; 3] = [b"CD001", b"BEA01", b"NSR0"];
const TAR_MARK: usize = 257;

const LOCAL_FILE: &[u8] = b"PK\x03\x04";
const DIRECTORY_ENTRY: &[u8] = b"PK\x01\x02";
const DIRECTORY_END: &[u8] = b"PK\x05\x06";
const SPLIT_ARCHIVE: &[u8] = b"PK\x07\x08";
const DIRECTORY_END_SIZE: usize = 22;
const LONGEST_COMMENT: usize = 0xffff;
const MOST_ENTRIES: usize = 20_000;
const IS_ENCRYPTED: u16 = 1;

pub fn format(bytes: &[u8]) -> Option<Format> {
    if is_zip(bytes) {
        return Some(Format::Zip);
    }
    if bytes.starts_with(b"Rar!\x1a\x07") {
        return Some(Format::Rar);
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(Format::SevenZip);
    }
    if bytes.starts_with(b"MSCF\0\0\0\0") {
        return Some(Format::Cab);
    }
    if bytes.starts_with(b"\x1f\x8b\x08") {
        return Some(Format::Gzip);
    }
    if has_at(bytes, TAR_MARK, b"ustar") {
        return Some(Format::Tar);
    }
    is_disc(bytes).then_some(Format::Iso)
}

fn is_disc(bytes: &[u8]) -> bool {
    FIRST_VOLUME_SECTORS.into_iter().any(|sector| {
        DISC_MARKS
            .iter()
            .any(|mark| has_at(bytes, sector * CD_SECTOR + 1, mark))
    })
}

fn is_zip(bytes: &[u8]) -> bool {
    [LOCAL_FILE, DIRECTORY_END, SPLIT_ARCHIVE]
        .iter()
        .any(|magic| bytes.starts_with(magic))
}

pub fn has_locked_entry(bytes: &[u8]) -> bool {
    if !is_zip(bytes) {
        return false;
    }
    let listed = directory_start(bytes)
        .map(|start| entries(bytes, start, directory_entry))
        .filter(|entries| !entries.is_empty())
        .unwrap_or_else(|| entries(bytes, 0, local_file));
    listed.iter().any(|entry| entry.flags & IS_ENCRYPTED != 0)
}

struct Entry {
    flags: u16,
    next: usize,
}

type ReadEntry = fn(&[u8], usize) -> Option<Entry>;

fn entries(bytes: &[u8], start: usize, read: ReadEntry) -> Vec<Entry> {
    std::iter::successors(read(bytes, start), |entry| read(bytes, entry.next))
        .take(MOST_ENTRIES)
        .collect()
}

fn directory_start(bytes: &[u8]) -> Option<usize> {
    let last = bytes.len().checked_sub(DIRECTORY_END_SIZE)?;
    let end = (last.saturating_sub(LONGEST_COMMENT)..=last)
        .rev()
        .find(|&offset| has_at(bytes, offset, DIRECTORY_END))?;
    usize::try_from(u32_at(bytes, end + 16)?).ok()
}

fn directory_entry(bytes: &[u8], offset: usize) -> Option<Entry> {
    if !has_at(bytes, offset, DIRECTORY_ENTRY) {
        return None;
    }
    let name_length = usize::from(u16_at(bytes, offset + 28)?);
    let extra_length = usize::from(u16_at(bytes, offset + 30)?);
    let comment_length = usize::from(u16_at(bytes, offset + 32)?);
    Some(Entry {
        flags: u16_at(bytes, offset + 8)?,
        next: offset + 46 + name_length + extra_length + comment_length,
    })
}

fn local_file(bytes: &[u8], offset: usize) -> Option<Entry> {
    if !has_at(bytes, offset, LOCAL_FILE) {
        return None;
    }
    let packed_size = usize::try_from(u32_at(bytes, offset + 18)?).ok()?;
    let name_length = usize::from(u16_at(bytes, offset + 26)?);
    let extra_length = usize::from(u16_at(bytes, offset + 28)?);
    Some(Entry {
        flags: u16_at(bytes, offset + 6)?,
        next: (offset + 30 + name_length + extra_length).checked_add(packed_size)?,
    })
}
