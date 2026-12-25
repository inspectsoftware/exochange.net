use super::{Collector, fields};
use crate::bytes::{from, length_at, slice_at, u16_at};
use crate::text::utf16le;
use report::OfficeLinkKind;

const FLAGS: usize = 0x0a;
const ENCRYPTED: u16 = 0x0100;
const USES_FIRST_TABLE: u16 = 0x0200;
const ASSOCIATED_STRINGS_OFFSET: usize = 0x19a;
const ASSOCIATED_STRINGS_LENGTH: usize = 0x19e;
const WIDE_STRINGS: u16 = 0xffff;
const TEMPLATE_INDEX: usize = 1;

pub fn table_name(document: &[u8]) -> Option<&'static str> {
    let flags = u16_at(document, FLAGS)?;
    Some(if flags & USES_FIRST_TABLE == 0 {
        "0Table"
    } else {
        "1Table"
    })
}

pub fn inspect(origin: &str, document: &[u8], table: &[u8], collector: &mut Collector) {
    if u16_at(document, FLAGS).is_some_and(|flags| flags & ENCRYPTED != 0) {
        collector.encrypted();
        return;
    }
    if let Some(template) = attached_template(document, table).filter(|name| !name.is_empty()) {
        collector.link(OfficeLinkKind::Template, origin, &template);
    }
    collector.fields(
        origin,
        fields::read_binary(document, collector.context.budget),
    );
}

/// The string table SttbfAssoc of MS-DOC 2.9.271 holds the template's address second.
fn attached_template(document: &[u8], table: &[u8]) -> Option<String> {
    let offset = length_at(document, ASSOCIATED_STRINGS_OFFSET)?;
    let length = length_at(document, ASSOCIATED_STRINGS_LENGTH)?;
    let strings = slice_at(table, offset, length)?;
    if u16_at(strings, 0)? != WIDE_STRINGS {
        return None;
    }
    let extra = usize::from(u16_at(strings, 4)?);
    let mut rest = from(strings, 6);
    for _ in 0..TEMPLATE_INDEX {
        let size = 2 + usize::from(u16_at(rest, 0)?) * 2 + extra;
        rest = from(rest, size);
    }
    let size = usize::from(u16_at(rest, 0)?) * 2;
    Some(utf16le(slice_at(rest, 2, size)?))
}
