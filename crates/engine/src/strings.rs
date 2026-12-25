use crate::bytes::clip;
use report::{Encoding, ExtractedString, Strings};

const SHORTEST: usize = 6;
const LONGEST_SHOWN: usize = 1_000;
const LONGEST_WIDE_READ: usize = 1 << 20;
const MOST_KEPT: usize = 20_000;
const MOST_JSON_BYTES: usize = 4_000_000;
const JSON_BYTES_AROUND: usize = 60;

pub struct Found<'a> {
    pub offset: usize,
    pub raw: &'a [u8],
    pub encoding: Encoding,
    pub text: &'a str,
}

pub fn each(bytes: &[u8], visit: &mut dyn FnMut(&Found)) {
    each_narrow(bytes, visit);
    each_wide(bytes, visit);
}

fn is_printable(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t')
}

fn each_narrow(bytes: &[u8], visit: &mut dyn FnMut(&Found)) {
    let mut offset = 0;
    for run in bytes.split(|&byte| !is_printable(byte)) {
        if run.len() >= SHORTEST
            && let Ok(text) = str::from_utf8(run)
        {
            visit(&Found {
                offset,
                raw: run,
                encoding: Encoding::Ascii,
                text,
            });
        }
        offset += run.len() + 1;
    }
}

fn each_wide(bytes: &[u8], visit: &mut dyn FnMut(&Found)) {
    let mut text = String::new();
    let mut offset = 0;
    while let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty()) {
        let length = rest
            .as_chunks::<2>()
            .0
            .iter()
            .take_while(|[low, high]| *high == 0 && is_printable(*low))
            .count();
        if length > 0 && ends_a_narrow_run(bytes, offset) {
            offset += 2;
            continue;
        }
        if length >= SHORTEST {
            let raw = rest.get(..length * 2).unwrap_or_default();
            text.clear();
            text.extend(
                raw.iter()
                    .step_by(2)
                    .take(LONGEST_WIDE_READ)
                    .map(|&low| char::from(low)),
            );
            visit(&Found {
                offset,
                raw,
                encoding: Encoding::Utf16,
                text: &text,
            });
        }
        offset += (length * 2).max(1);
    }
}

fn ends_a_narrow_run(bytes: &[u8], offset: usize) -> bool {
    offset
        .checked_sub(2)
        .and_then(|start| bytes.get(start..offset))
        .is_some_and(|before| before.iter().all(|&byte| is_printable(byte)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Usefulness {
    Location,
    Words,
    Noise,
}

#[derive(Default)]
pub struct Shelf {
    total: u64,
    locations: Vec<Placed>,
    words: Vec<Placed>,
    noise: Vec<Placed>,
}

struct Placed {
    source: usize,
    string: ExtractedString,
}

impl Shelf {
    pub fn place(&mut self, found: &Found, source: usize, origin: Option<&str>) {
        self.total += 1;
        let row = match usefulness(found.text) {
            Usefulness::Location => &mut self.locations,
            Usefulness::Words => &mut self.words,
            Usefulness::Noise => &mut self.noise,
        };
        if row.len() < MOST_KEPT {
            row.push(Placed {
                source,
                string: ExtractedString {
                    origin: origin.map(str::to_owned),
                    offset: found.offset as u64,
                    encoding: found.encoding,
                    text: clip(found.text, LONGEST_SHOWN).to_owned(),
                },
            });
        }
    }

    pub fn into_strings(self) -> Strings {
        let mut kept = self.locations;
        kept.extend(self.words);
        kept.extend(self.noise);
        kept.truncate(MOST_KEPT);
        let mut room = MOST_JSON_BYTES;
        let fitting = kept
            .iter()
            .take_while(|placed| take(&mut room, json_size(&placed.string)))
            .count();
        kept.truncate(fitting);
        kept.sort_by_key(|placed| (placed.source, placed.string.offset));
        Strings {
            total: self.total,
            kept: kept.into_iter().map(|placed| placed.string).collect(),
        }
    }
}

fn take(room: &mut usize, size: usize) -> bool {
    let left = room.checked_sub(size);
    *room = left.unwrap_or_default();
    left.is_some()
}

fn json_size(string: &ExtractedString) -> usize {
    let origin = string.origin.as_deref().map_or(0, escaped_size);
    JSON_BYTES_AROUND + origin + escaped_size(&string.text)
}

pub fn escaped_size(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\t' | b'\n' | b'\r' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

const LOCATION_MARKS: [&str; 10] = [
    "://",
    ":\\",
    "\\\\",
    "hkey_",
    "hklm",
    "hkcu",
    "software\\",
    "cmd.exe",
    "powershell",
    ".exe",
];
const LONGEST_JUDGED: usize = 200;

fn usefulness(text: &str) -> Usefulness {
    let sample = clip(text, LONGEST_JUDGED).to_ascii_lowercase();
    if LOCATION_MARKS.iter().any(|mark| sample.contains(mark)) {
        return Usefulness::Location;
    }
    let letters = sample.bytes().filter(u8::is_ascii_lowercase).count();
    let vowels = sample
        .bytes()
        .filter(|byte| matches!(byte, b'a' | b'e' | b'i' | b'o' | b'u'))
        .count();
    let reads_like_words = letters * 4 >= sample.len() * 3 && vowels * 6 >= letters;
    if reads_like_words {
        Usefulness::Words
    } else {
        Usefulness::Noise
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(bytes: &[u8]) -> Strings {
        let mut shelf = Shelf::default();
        each(bytes, &mut |found| shelf.place(found, 0, None));
        shelf.into_strings()
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn finds_both_encodings_at_any_alignment() {
        let mut bytes = b"\x01\x02short\x00narrow text\x00".to_vec();
        bytes.extend(wide("wide text"));
        bytes.extend([0, 0, 7]);
        bytes.extend(wide("odd offset"));
        let found = all(&bytes);
        let texts: Vec<_> = found
            .kept
            .iter()
            .map(|s| (s.offset, s.encoding, s.text.as_str()))
            .collect();
        assert_eq!(
            texts,
            [
                (8, Encoding::Ascii, "narrow text"),
                (20, Encoding::Utf16, "wide text"),
                (41, Encoding::Utf16, "odd offset"),
            ]
        );
        assert_eq!(found.total, 3);
    }

    #[test]
    fn a_length_byte_before_a_wide_string_is_not_part_of_it() {
        let bytes = [&[0, b'!'][..], &wide("user string"), &[1]].concat();
        let found = all(&bytes);
        let texts: Vec<_> = found.kept.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts, ["user string"]);
    }

    #[test]
    fn cuts_long_strings_and_counts_them_once() {
        let found = all(&[b'A'; 5_000]);
        assert_eq!(found.total, 1);
        assert_eq!(found.kept.first().map(|s| s.text.len()), Some(1_000));
    }

    #[test]
    fn the_list_stays_small_enough_to_send() {
        let mut bytes = Vec::new();
        for _ in 0..15_000 {
            bytes.extend([b'\\'; 1_000]);
            bytes.push(0);
        }
        bytes.extend(b"https://example.org/path\0");
        let found = all(&bytes);
        let size = serde_json::to_string(&found).expect("JSON").len();
        assert!((2_000_000..=4_000_000).contains(&size), "{size}");
        assert_eq!(found.total, 15_001);
    }

    #[test]
    fn keeps_the_useful_ones_when_there_are_too_many() {
        let mut bytes = Vec::new();
        for index in 0..30_000 {
            bytes.extend(format!("#{index:05}%$\0").bytes());
        }
        bytes.extend(b"https://example.org/path\0");
        bytes.extend(b"an ordinary sentence\0");
        let found = all(&bytes);
        assert_eq!(found.total, 30_002);
        assert_eq!(found.kept.len(), 20_000);
        assert!(found.kept.iter().any(|s| s.text.contains("example.org")));
        assert!(found.kept.iter().any(|s| s.text == "an ordinary sentence"));
        assert!(found.kept.is_sorted_by_key(|s| s.offset));
    }
}
