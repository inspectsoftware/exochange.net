use super::{Collector, compound};
use crate::bytes::{from, slice_at, u16_at, u32_at};
use flate2::read::ZlibDecoder;

const HEADER: usize = 8;
const CONTAINER: u16 = 0x000f;
const STORED_OBJECT: u16 = 0x1011;
const USER_TOKEN: usize = 12;
const ENCRYPTED_TOKEN: u32 = 0xf3d1_c4df;

pub fn is_encrypted(current_user: &[u8]) -> bool {
    u32_at(current_user, USER_TOKEN) == Some(ENCRYPTED_TOKEN)
}

/// MS-PPT 2.10.34.
pub fn inspect(origin: &str, document: &[u8], collector: &mut Collector) {
    let budget = collector.context.budget;
    let mut position = 0;
    while let (Some(version), Some(kind), Some(length)) = (
        u16_at(document, position),
        u16_at(document, position + 2),
        u32_at(document, position + 4).and_then(|length| usize::try_from(length).ok()),
    ) {
        let body = position + HEADER;
        if version & CONTAINER == CONTAINER {
            position = body;
            continue;
        }
        if kind == STORED_OBJECT {
            if !budget.claim_item() {
                return;
            }
            let content = slice_at(document, body, length).unwrap_or(from(document, body));
            let object = if version >> 4 == 0 {
                budget.unpack(content)
            } else {
                budget.unpack(ZlibDecoder::new(from(content, 4)))
            };
            let name = format!("{origin}, object at {position}");
            if compound::is_compound(&object.bytes) {
                collector.inspect_nested_compound(&name, &object.bytes);
            } else {
                collector.embed(&name, object.bytes);
            }
        }
        let Some(next) = body.checked_add(length) else {
            return;
        };
        position = next;
    }
}
