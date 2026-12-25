use crate::bytes::{from, head, length_at, slice_at, until_nul};
use crate::text::{single_byte, utf16le};
use memchr::memmem;

const URL_MONIKER: [u8; 16] = [
    0xe0, 0xc9, 0xea, 0x79, 0xf9, 0xba, 0xce, 0x11, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b,
];
const FILE_MONIKER: [u8; 16] = [
    0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const LONGEST_ADDRESS: usize = 4 * 1024;
const MOST_ADDRESSES: usize = 16;

pub struct Native<'b> {
    pub name: String,
    pub data: &'b [u8],
}

pub fn unwrap_native(stream: &[u8]) -> Native<'_> {
    packaged(stream).unwrap_or_else(|| Native {
        name: "Embedded object".to_owned(),
        data: from(stream, 4),
    })
}

fn packaged(stream: &[u8]) -> Option<Native<'_>> {
    let label = until_nul(stream.get(6..)?);
    let source_start = 6 + label.len() + 1;
    let source = until_nul(stream.get(source_start..)?);
    let temporary_length_at = source_start + source.len() + 1 + 4;
    let temporary_length = length_at(stream, temporary_length_at)?;
    let size_at = temporary_length_at
        .checked_add(4)?
        .checked_add(temporary_length)?;
    let size = length_at(stream, size_at)?;
    let data = from(stream, size_at.checked_add(4)?);
    if label.is_empty() || data.is_empty() {
        return None;
    }
    Some(Native {
        name: file_name(&single_byte(label)),
        data: head(data, size),
    })
}

fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned()
}

pub fn linked_addresses(stream: &[u8]) -> Vec<String> {
    let web = memmem::find_iter(stream, &URL_MONIKER).filter_map(|position| {
        let start = position + URL_MONIKER.len();
        let length = length_at(stream, start)?.min(LONGEST_ADDRESS);
        let address = head(from(stream, start + 4), length);
        utf16le(address).split('\0').next().map(str::to_owned)
    });
    let file = memmem::find_iter(stream, &FILE_MONIKER).filter_map(|position| {
        let start = position + FILE_MONIKER.len() + 2;
        let length = length_at(stream, start)?.min(LONGEST_ADDRESS);
        Some(single_byte(until_nul(slice_at(stream, start + 4, length)?)))
    });
    web.chain(file)
        .filter(|address| !address.is_empty())
        .take(MOST_ADDRESSES)
        .collect()
}
