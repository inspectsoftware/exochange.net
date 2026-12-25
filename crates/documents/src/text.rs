use encoding_rs::{
    BIG5, EUC_KR, Encoding, GBK, MACINTOSH, SHIFT_JIS, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1252,
};

pub fn capped(text: &str, characters: usize) -> String {
    text.chars().take(characters).collect()
}

pub fn exceeds(text: &str, characters: usize) -> bool {
    text.chars().nth(characters).is_some()
}

pub fn utf16le(bytes: &[u8]) -> String {
    UTF_16LE
        .decode_without_bom_handling(bytes)
        .0
        .trim_end_matches('\0')
        .to_owned()
}

pub fn code_page(bytes: &[u8], code_page: u16) -> String {
    encoding_of(code_page)
        .decode_without_bom_handling(bytes)
        .0
        .into_owned()
}

pub fn single_byte(bytes: &[u8]) -> String {
    code_page(bytes, 1252)
}

fn encoding_of(code_page: u16) -> &'static Encoding {
    match code_page {
        932 => SHIFT_JIS,
        936 => GBK,
        949 => EUC_KR,
        950 => BIG5,
        10_000 => MACINTOSH,
        65_001 => UTF_8,
        _ => Encoding::for_label(format!("windows-{code_page}").as_bytes()).unwrap_or(WINDOWS_1252),
    }
}

pub fn marked(bytes: &[u8]) -> Option<String> {
    let (encoding, mark) = Encoding::for_bom(bytes)?;
    let body = bytes.get(mark..)?;
    [UTF_8, UTF_16BE, UTF_16LE]
        .contains(&encoding)
        .then(|| encoding.decode_without_bom_handling(body).0.into_owned())
}

pub fn unmarked(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => single_byte(bytes),
    }
}
