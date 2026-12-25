use scripts::decode_text;

const SAMPLE: &str = "@echo off\r\necho Grüße, 日本語 ✓\r\n";
const ASCII: &str = "Write-Host 'hello from a plain script'\r\nGet-Date\r\n";

fn utf16(text: &str, to_bytes: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(to_bytes).collect()
}

#[test]
fn marked_text_is_decoded_without_its_mark() {
    let marked = |mark: &[u8], body: Vec<u8>| [mark, &body].concat();
    let cases = [
        marked(&[0xef, 0xbb, 0xbf], SAMPLE.as_bytes().to_vec()),
        marked(&[0xff, 0xfe], utf16(SAMPLE, u16::to_le_bytes)),
        marked(&[0xfe, 0xff], utf16(SAMPLE, u16::to_be_bytes)),
        SAMPLE.as_bytes().to_vec(),
    ];
    for bytes in cases {
        assert_eq!(decode_text(&bytes).as_deref(), Some(SAMPLE));
    }
}

#[test]
fn utf16_without_a_mark_is_decoded() {
    for bytes in [
        utf16(ASCII, u16::to_le_bytes),
        utf16(ASCII, u16::to_be_bytes),
    ] {
        assert_eq!(decode_text(&bytes).as_deref(), Some(ASCII));
    }
}

#[test]
fn a_false_utf16_mark_does_not_hide_a_batch_file() {
    let bytes = [
        &[0xff, 0xfe][..],
        b"&cls\r\n@echo off\r\nstart calc.exe\r\nexit /b 0\r\n",
    ]
    .concat();
    let text = decode_text(&bytes).expect("text");
    assert!(text.contains("start calc.exe"), "{text}");
}

#[test]
fn old_code_pages_are_decoded() {
    let western = b"echo Gr\xfc\xdfe aus K\xf6ln und eine ganz normale Zeile\r\n";
    assert_eq!(
        decode_text(western).as_deref(),
        Some("echo Grüße aus Köln und eine ganz normale Zeile\r\n")
    );
    let cyrillic = b"echo \xcf\xf0\xe8\xe2\xe5\xf2, \xfd\xf2\xee \xef\xf0\xee\xe2\xe5\xf0\xea\xe0 \xf2\xe5\xea\xf1\xf2\xe0\r\n";
    assert_eq!(
        decode_text(cyrillic).as_deref(),
        Some("echo Привет, это проверка текста\r\n")
    );
}

#[test]
fn binary_data_is_not_text() {
    let mut program = b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0".to_vec();
    program.extend((0..4_096_u32).map(|step| (step.wrapping_mul(2_654_435_761) >> 24) as u8));
    assert_eq!(decode_text(&program), None);
    assert_eq!(
        decode_text(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0"),
        None
    );
    assert_eq!(decode_text(&[0; 64]), None);
}

#[test]
fn an_empty_file_does_not_panic() {
    assert!(decode_text(b"").unwrap_or_default().is_empty());
    assert!(decode_text(&[0xff, 0xfe]).unwrap_or_default().is_empty());
    assert!(decode_text(&[0xff]).is_none_or(|text| text.chars().count() <= 1));
}
