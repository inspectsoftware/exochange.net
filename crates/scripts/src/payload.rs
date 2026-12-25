use crate::fold::parse_number;
use crate::memory::Technique;
use crate::text;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use std::io::Read;

const MAX_DECODED: usize = 8_000_000;
const MIN_HIDDEN_LITERAL: usize = 40;
const MIN_NUMBERS: usize = 16;
const MIN_READABLE: usize = 4;
const MIN_INFLATED: usize = 16;
const MAX_WRAPPINGS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Text(String),
    Program(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Opened {
    pub techniques: Vec<Technique>,
    pub content: Content,
    pub truncated: bool,
}

pub fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity((text.len() / 4 * 3).min(MAX_DECODED));
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    for symbol in text.trim_end_matches(['=', ' ', '\r', '\n', '\t']).bytes() {
        let value = match symbol {
            b'A'..=b'Z' => symbol - b'A',
            b'a'..=b'z' => symbol - b'a' + 26,
            b'0'..=b'9' => symbol - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        if bytes.len() >= MAX_DECODED {
            break;
        }
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(low_byte(buffer >> bits));
        }
    }
    (!bytes.is_empty()).then_some(bytes)
}

pub fn hexadecimal(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity((text.len() / 2).min(MAX_DECODED));
    let mut half: Option<u32> = None;
    for symbol in text.bytes() {
        if symbol.is_ascii_whitespace() {
            continue;
        }
        let digit = char::from(symbol).to_digit(16)?;
        if bytes.len() >= MAX_DECODED {
            break;
        }
        half = match half {
            None => Some(digit),
            Some(high) => {
                bytes.push(low_byte(high << 4 | digit));
                None
            }
        };
    }
    (half.is_none() && !bytes.is_empty()).then_some(bytes)
}

fn low_byte(value: u32) -> u8 {
    value.to_le_bytes().first().copied().unwrap_or(0)
}

pub fn numbers<'t>(pieces: impl Iterator<Item = &'t str>) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for piece in pieces.filter(|piece| !piece.trim().is_empty()) {
        bytes.push(u8::try_from(parse_number(piece)?).ok()?);
        if bytes.len() >= MAX_DECODED {
            break;
        }
    }
    (bytes.len() >= MIN_NUMBERS).then_some(bytes)
}

pub fn hidden_bytes(literal: &str) -> Option<(Technique, Vec<u8>)> {
    if literal.len() < MIN_HIDDEN_LITERAL {
        return None;
    }
    if let Some(bytes) = hexadecimal(literal) {
        return Some((Technique::Hexadecimal, bytes));
    }
    if let Some(bytes) = base64(literal) {
        return Some((Technique::Base64, bytes));
    }
    let pieces = literal.split(|symbol: char| !symbol.is_ascii_alphanumeric());
    numbers(pieces).map(|bytes| (Technique::CharacterCodes, bytes))
}

pub fn readable_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < MIN_READABLE {
        return None;
    }
    let decoded = text::decode_text(bytes)?;
    let sampled = decoded.chars().take(4_096);
    let (mut total, mut plain) = (0_usize, 0_usize);
    for letter in sampled {
        total += 1;
        plain += usize::from(matches!(letter, ' '..='~' | '\t' | '\r' | '\n'));
    }
    (plain * 10 >= total * 8).then_some(decoded)
}

pub fn open(bytes: Vec<u8>, xor_keys: &[u8]) -> Option<Opened> {
    if let Some(opened) = unwrap(bytes.clone()) {
        return Some(opened);
    }
    xor_keys.iter().find_map(|key| {
        let decrypted: Vec<u8> = bytes.iter().map(|byte| byte ^ key).collect();
        let mut opened = unwrap(decrypted)?;
        opened.techniques.insert(0, Technique::Xor);
        Some(opened)
    })
}

fn unwrap(mut bytes: Vec<u8>) -> Option<Opened> {
    let mut techniques = Vec::new();
    let mut truncated = false;
    for _ in 0..MAX_WRAPPINGS {
        if is_program(&bytes) {
            return Some(Opened {
                techniques,
                content: Content::Program(bytes),
                truncated,
            });
        }
        if let Some(text) = readable_text(&bytes) {
            return Some(Opened {
                techniques,
                content: Content::Text(text),
                truncated,
            });
        }
        let inflated = inflate(&bytes)?;
        truncated |= inflated.len() >= MAX_DECODED;
        techniques.push(Technique::Compressed);
        bytes = inflated;
    }
    None
}

fn is_program(bytes: &[u8]) -> bool {
    const SHELLCODE_STARTS: &[&[u8]] = &[
        &[0xfc, 0xe8],
        &[0xfc, 0x48, 0x83, 0xe4],
        &[0xfc, 0x48, 0x81, 0xe4],
    ];
    let has_header = bytes.starts_with(b"MZ") && bytes.len() >= 256;
    let is_shellcode = bytes.len() >= 64
        && SHELLCODE_STARTS
            .iter()
            .any(|start| bytes.starts_with(start));
    has_header || is_shellcode
}

fn inflate(bytes: &[u8]) -> Option<Vec<u8>> {
    let is_zlib = matches!(bytes, [0x78, 0x01 | 0x5e | 0x9c | 0xda, ..]);
    let inflated = if bytes.starts_with(&[0x1f, 0x8b]) {
        read_bounded(GzDecoder::new(bytes))
    } else if is_zlib {
        read_bounded(ZlibDecoder::new(bytes))
    } else {
        read_bounded(DeflateDecoder::new(bytes))
    };
    (inflated.len() >= MIN_INFLATED).then_some(inflated)
}

fn read_bounded(decoder: impl Read) -> Vec<u8> {
    let mut inflated = Vec::new();
    let mut limited = decoder.take(MAX_DECODED as u64);
    let mut chunk = [0_u8; 16 * 1024];
    while let Ok(count) = limited.read(&mut chunk) {
        if count == 0 {
            break;
        }
        inflated.extend_from_slice(chunk.get(..count).unwrap_or_default());
    }
    inflated
}
