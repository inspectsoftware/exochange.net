use crate::bytes::{head, utf16_text};
use report::Format;

const MARKUP_REACH: usize = 4096;
const UTF8_MARK: &[u8] = b"\xef\xbb\xbf";
const UTF16_LITTLE_MARK: &[u8] = b"\xff\xfe";
const UTF16_BIG_MARK: &[u8] = b"\xfe\xff";
const PAGE_STARTS: [&str; 7] = [
    "<!doctype html",
    "<html",
    "<head",
    "<body",
    "<script",
    "<title",
    "<hta:application",
];
const DRAWING_STARTS: [&str; 2] = ["<svg", "<!doctype svg"];

pub fn skip_blank(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_prefix(UTF8_MARK)
        .unwrap_or(bytes)
        .trim_ascii_start()
}

pub fn markup(bytes: &[u8]) -> Option<Format> {
    let text = opening(bytes);
    let mut rest = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    loop {
        if PAGE_STARTS.iter().any(|start| rest.starts_with(start)) {
            return Some(Format::Html);
        }
        if DRAWING_STARTS.iter().any(|start| rest.starts_with(start)) {
            return Some(Format::Image);
        }
        let end = match rest {
            _ if rest.starts_with("<!--") => "-->",
            _ if rest.starts_with("<?xml") => "?>",
            _ => return None,
        };
        rest = rest.split_once(end)?.1.trim_start();
    }
}

fn opening(bytes: &[u8]) -> String {
    let start = head(bytes, MARKUP_REACH);
    let text = match start.strip_prefix(UTF16_LITTLE_MARK) {
        Some(wide) => utf16_text(wide),
        None => String::from_utf8_lossy(start).into_owned(),
    };
    text.to_ascii_lowercase()
}

pub fn is_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.starts_with(UTF16_LITTLE_MARK) || bytes.starts_with(UTF16_BIG_MARK) {
        return bytes.len().is_multiple_of(2);
    }
    bytes
        .iter()
        .all(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b) || *byte >= b' ')
}
