use super::Collector;
use super::ole_object::unwrap_native;
use crate::bytes::{from, length_at, slice_at};
use memchr::memmem;
use report::Gap;

const OBJECT_DATA: &[u8] = b"\\objdata";

/// Word only checks the first four characters.
pub fn is_rtf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"{\\rt")
}

pub fn inspect(bytes: &[u8], collector: &mut Collector) {
    collector.outcome.gap(Gap::Unsupported);
    let mut position = 0;
    let mut count = 0;
    while let Some(found) = memmem::find(from(bytes, position), OBJECT_DATA) {
        let start = position + found + OBJECT_DATA.len();
        let (blob, length) = decode_hex(from(bytes, start));
        position = start + length;
        if blob.is_empty() {
            continue;
        }
        if !collector.context.budget.claim_item() {
            return;
        }
        count += 1;
        collector.context.budget.charge(blob.len());
        if let Some(package) = package_data(&blob) {
            let object = unwrap_native(package);
            collector.embed(&object.name, object.data.to_vec());
        }
        let name = collector.context.origin(&format!("Object data {count}"));
        collector.outcome.keep(name, blob);
    }
}

/// Word steps over nested groups and control words between the digits.
fn decode_hex(text: &[u8]) -> (Vec<u8>, usize) {
    let mut blob = Vec::new();
    let mut high = None;
    let mut depth = 0_usize;
    let mut position = 0;
    while let Some(&byte) = text.get(position) {
        position += 1;
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => break,
            b'}' => depth -= 1,
            b'\\' => {
                position += from(text, position)
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric())
                    .count();
            }
            _ if depth > 0 => {}
            _ => {
                let Some(digit) = char::from(byte)
                    .to_digit(16)
                    .and_then(|digit| u8::try_from(digit).ok())
                else {
                    continue;
                };
                match high.take() {
                    Some(high) => blob.push(high << 4 | digit),
                    None => high = Some(digit),
                }
            }
        }
    }
    (blob, position)
}

/// MS-OLEDS 2.2.5.
fn package_data(blob: &[u8]) -> Option<&[u8]> {
    let mut position = 8;
    let class_length = length_at(blob, position)?;
    let class = slice_at(blob, position + 4, class_length)?;
    if !class.to_ascii_lowercase().starts_with(b"package") {
        return None;
    }
    for _ in 0..3 {
        position = position
            .checked_add(4)?
            .checked_add(length_at(blob, position)?)?;
    }
    blob.get(position..)
}
