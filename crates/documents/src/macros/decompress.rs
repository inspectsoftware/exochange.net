use crate::bytes::{between, from, head, slice_at, u16_at};
use memchr::memmem;

const CONTAINER_SIGNATURE: u8 = 1;
const CHUNK_OUTPUT: usize = 4096;
const SOURCE_START: &[u8] = b"\0Attribut";
const BYTES_BEFORE_SOURCE_START: usize = 3;

pub struct Decompressed {
    pub bytes: Vec<u8>,
    pub whole: bool,
}

/// MS-OVBA 2.4.1.
pub fn decompress(container: &[u8], limit: usize) -> Option<Decompressed> {
    if container.first() != Some(&CONTAINER_SIGNATURE) {
        return None;
    }
    let mut bytes = Vec::new();
    let mut position = 1;
    while position < container.len() {
        let Some(header) = u16_at(container, position).filter(|header| (header >> 12) & 7 == 3)
        else {
            return Some(Decompressed {
                bytes,
                whole: false,
            });
        };
        let start = position + 2;
        let end = start + usize::from(header & 0x0fff) + 1;
        let chunk = between(container, start, end);
        let intact = if header & 0x8000 == 0 {
            bytes.extend_from_slice(head(chunk, CHUNK_OUTPUT));
            true
        } else {
            expand_chunk(chunk, &mut bytes)
        };
        if !intact || end > container.len() || bytes.len() > limit {
            bytes.truncate(limit);
            return Some(Decompressed {
                bytes,
                whole: false,
            });
        }
        position = end;
    }
    Some(Decompressed { bytes, whole: true })
}

fn expand_chunk(chunk: &[u8], output: &mut Vec<u8>) -> bool {
    let chunk_start = output.len();
    let mut position = 0;
    while let Some(&flags) = chunk.get(position) {
        position += 1;
        for bit in 0..8 {
            if position >= chunk.len() {
                return true;
            }
            if flags & (1 << bit) == 0 {
                output.extend(chunk.get(position));
                position += 1;
                continue;
            }
            let Some(token) = u16_at(chunk, position) else {
                return false;
            };
            position += 2;
            if !copy_earlier(token, chunk_start, output) {
                return false;
            }
        }
    }
    true
}

fn copy_earlier(token: u16, chunk_start: usize, output: &mut Vec<u8>) -> bool {
    let produced = output.len() - chunk_start;
    let offset_bits = (4..12)
        .find(|bits| 1_usize << bits >= produced)
        .unwrap_or(12);
    let length = usize::from(token & (0xffff >> offset_bits)) + 3;
    let distance = usize::from(token >> (16 - offset_bits)) + 1;
    if distance > produced || produced + length > CHUNK_OUTPUT {
        return false;
    }
    for _ in 0..length {
        let Some(&byte) = output.get(output.len() - distance) else {
            return false;
        };
        output.push(byte);
    }
    true
}

/// The first line of a macro source always starts with `Attribute`.
pub fn find_source(bytes: &[u8]) -> Option<usize> {
    memmem::find_iter(bytes, SOURCE_START)
        .filter_map(|position| position.checked_sub(BYTES_BEFORE_SOURCE_START))
        .find(|&start| is_source_start(bytes, start))
}

pub fn find_sources(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    memmem::find_iter(bytes, SOURCE_START)
        .filter_map(|position| position.checked_sub(BYTES_BEFORE_SOURCE_START))
        .filter(|&start| is_source_start(bytes, start))
        .map(|start| from(bytes, start))
}

fn is_source_start(bytes: &[u8], start: usize) -> bool {
    slice_at(bytes, start, 1) == Some(&[CONTAINER_SIGNATURE])
        && u16_at(bytes, start + 1).is_some_and(|header| header >> 12 == 0xb)
}
