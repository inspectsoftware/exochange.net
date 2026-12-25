use encoding_rs::{
    BIG5, EUC_KR, Encoding, GBK, SHIFT_JIS, UTF_16BE, UTF_16LE, WINDOWS_1251, WINDOWS_1252,
};

use std::borrow::Cow;

const SAMPLE: usize = 64 * 1024;
const MIN_BYTES_FOR_UTF16: usize = 4;

pub fn decode_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if let Some(rest) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        return plain(rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        return decode_marked(rest, UTF_16LE);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return decode_marked(rest, UTF_16BE);
    }
    match unmarked_utf16(bytes) {
        Some(encoding) => readable(encoding.decode_without_bom_handling(bytes).0),
        None => plain(bytes),
    }
}

fn decode_marked(bytes: &[u8], encoding: &'static Encoding) -> Option<String> {
    let sample = sample(bytes);
    let is_single_byte_text = !sample.is_empty()
        && !sample.contains(&0)
        && sample.iter().filter(|byte| is_plain(**byte)).count() * 100 >= sample.len() * 95;
    if is_single_byte_text {
        plain(bytes)
    } else {
        readable(encoding.decode_without_bom_handling(bytes).0)
    }
}

fn sample(bytes: &[u8]) -> &[u8] {
    bytes.get(..SAMPLE).unwrap_or(bytes)
}

const fn is_plain(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n')
}

fn unmarked_utf16(bytes: &[u8]) -> Option<&'static Encoding> {
    let sample = sample(bytes);
    if sample.len() < MIN_BYTES_FOR_UTF16 {
        return None;
    }
    let units = sample.len() / 2;
    let count_plain = |low: usize| {
        sample
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|unit| {
                unit.get(low).copied().is_some_and(is_plain) && unit.get(1 - low) == Some(&0)
            })
            .count()
    };
    let mostly = |count: usize| count * 10 >= units * 6;
    if mostly(count_plain(0)) {
        Some(UTF_16LE)
    } else if mostly(count_plain(1)) {
        Some(UTF_16BE)
    } else {
        None
    }
}

fn plain(bytes: &[u8]) -> Option<String> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return readable(Cow::Borrowed(text));
    }
    if !is_text(sample(bytes).iter().map(|byte| char::from(*byte))) {
        return None;
    }
    let sample = sample(bytes);
    let whole_characters = sample
        .iter()
        .rposition(u8::is_ascii)
        .and_then(|last| sample.get(..=last))
        .unwrap_or(sample);
    let encoding = legacy_encoding(whole_characters);
    Some(encoding.decode_without_bom_handling(bytes).0.into_owned())
}

fn readable(text: Cow<str>) -> Option<String> {
    is_text(text.chars().take(SAMPLE)).then(|| text.into_owned())
}

fn is_text(letters: impl Iterator<Item = char>) -> bool {
    let (mut total, mut unexpected) = (0_usize, 0_usize);
    for letter in letters {
        total += 1;
        let is_expected = !matches!(
            letter,
            '\0'..='\u{8}' | '\u{e}'..='\u{19}' | '\u{1c}'..='\u{1f}' | '\u{7f}' | '\u{fffd}'
        );
        unexpected += usize::from(!is_expected);
    }
    total > 0 && unexpected * 200 <= total
}

fn legacy_encoding(sample: &[u8]) -> &'static Encoding {
    let is_cyrillic = {
        let high = sample.iter().filter(|byte| **byte >= 0x80).count();
        let letters = sample.iter().filter(|byte| **byte >= 0xe0).count();
        let paired = sample
            .windows(3)
            .filter(|window| window.iter().all(|byte| *byte >= 0xc0))
            .count();
        letters * 10 >= high * 6 && paired * 2 >= high
    };
    if is_cyrillic {
        return WINDOWS_1251;
    }
    [
        (SHIFT_JIS, '\u{3040}'..='\u{30ff}', 3),
        (EUC_KR, '\u{ac00}'..='\u{d7a3}', 8),
        (GBK, '\u{4e00}'..='\u{9fa5}', 7),
        (BIG5, '\u{4e00}'..='\u{9fa5}', 7),
    ]
    .into_iter()
    .find(|(encoding, script, tenths)| {
        let (text, broken) = encoding.decode_without_bom_handling(sample);
        let foreign = text.chars().filter(|letter| !letter.is_ascii()).count();
        let expected = text
            .chars()
            .filter(|letter| script.contains(letter))
            .count();
        !broken && expected >= 4 && expected * 10 >= foreign * tenths
    })
    .map_or(WINDOWS_1252, |(encoding, _, _)| encoding)
}
