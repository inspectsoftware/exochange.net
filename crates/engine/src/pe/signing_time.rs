use super::der::{
    Element, FIRST, JOINED_OCTETS, LONG_TIME, OBJECT, OCTETS, SECOND, SEQUENCE, SET, SHORT_TIME,
    elements,
};
use crate::moment;

const COUNTERSIGNATURE: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const SIGNING_TIME: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05";
const TIME_STAMP_TOKEN: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01";

/// The time in the time stamp of a file's first signature. Reads both kinds: the older signature
/// over the signature, and the time stamp token, whose own time YARA-X doesn't return.
pub fn read(signature: &[u8]) -> Option<String> {
    let signer = first_signer(elements(signature).next()?)?;
    let stamps = signer.child(SECOND)?;
    stamps.children().find_map(|attribute| {
        let kind = attribute.child(OBJECT)?.content;
        let value = attribute.child(SET)?.children().next()?;
        match kind {
            COUNTERSIGNATURE => signed_time(value),
            TIME_STAMP_TOKEN => token_time(value).or_else(|| signed_time(first_signer(value)?)),
            _ => None,
        }
    })
}

fn signed_data(message: Element) -> Option<Element> {
    message.child(FIRST)?.child(SEQUENCE)
}

fn first_signer(message: Element) -> Option<Element> {
    let signers = signed_data(message)?
        .children()
        .filter(|part| part.tag == SET)
        .last()?;
    signers.child(SEQUENCE)
}

fn signed_time(signer: Element) -> Option<String> {
    signer.child(FIRST)?.children().find_map(|attribute| {
        (attribute.child(OBJECT)?.content == SIGNING_TIME)
            .then(|| time(attribute.child(SET)?.children().next()?))
            .flatten()
    })
}

fn token_time(token: Element) -> Option<String> {
    let content = signed_data(token)?
        .child(SEQUENCE)?
        .child(FIRST)?
        .children()
        .next()?;
    let content = match content.tag {
        JOINED_OCTETS => content.child(OCTETS)?.content,
        OCTETS => content.content,
        _ => return None,
    };
    time(elements(content).next()?.child(LONG_TIME)?)
}

fn time(element: Element) -> Option<String> {
    let text = std::str::from_utf8(element.content).ok()?;
    let text = text.strip_suffix('Z')?;
    let digits = text.split('.').next()?;
    let year_digits = match element.tag {
        SHORT_TIME => 2,
        LONG_TIME => 4,
        _ => return None,
    };
    let (year, rest) = digits.split_at_checked(year_digits)?;
    let year: i64 = year.parse().ok()?;
    let year = match element.tag {
        SHORT_TIME if year < 50 => 2000 + year,
        SHORT_TIME => 1900 + year,
        _ => year,
    };
    let mut fields = rest
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|field| std::str::from_utf8(field).ok()?.parse::<i64>().ok());
    let mut field = || fields.next().flatten();
    let (month, day, hour, minute) = (field()?, field()?, field()?, field()?);
    let second = field().unwrap_or_default();
    moment::iso_8601(moment::unix_seconds(
        [year, month, day],
        [hour, minute, second],
    )?)
}
