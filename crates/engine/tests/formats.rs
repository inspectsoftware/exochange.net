mod support;

use report::{FileKind, Format, Gap, StageState};
use std::io::{Cursor, Write};
use support::scan;
use zip::write::SimpleFileOptions;

fn archive(names: &[&str]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for name in names {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .expect("start entry");
        writer
            .write_all(b"content of the entry")
            .expect("write entry");
    }
    writer.finish().expect("finish archive").into_inner()
}

fn padded(prefix: &[u8], offset: usize, mark: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.resize(offset, 0);
    bytes.extend(mark);
    bytes.resize(offset + mark.len() + 512, 0);
    bytes
}

fn compound(root_class: &[u8]) -> Vec<u8> {
    let mut bytes = padded(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0x1e, &[9, 0]);
    bytes[0x30] = 1;
    bytes.resize(1024 + 0x50, 0);
    bytes.extend(root_class);
    bytes.resize(2048, 0);
    bytes
}

fn directory_name(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn wide(text: &str) -> Vec<u8> {
    [vec![0xff, 0xfe], directory_name(text)].concat()
}

#[test]
fn content_decides_the_format() {
    let installer = [
        &[0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0][..],
        &[0; 6],
        &[0x46],
    ]
    .concat();
    let cases: Vec<(&str, Vec<u8>, Format)> = vec![
        ("zip", archive(&["a.txt"]), Format::Zip),
        ("empty zip", archive(&[]), Format::Zip),
        ("jar", archive(&["META-INF/MANIFEST.MF"]), Format::Zip),
        (
            "word",
            archive(&["[Content_Types].xml", "word/document.xml"]),
            Format::Ooxml,
        ),
        (
            "excel",
            archive(&["xl/workbook.xml", "[Content_Types].xml"]),
            Format::Ooxml,
        ),
        (
            "package",
            archive(&["[Content_Types].xml", "a.dll"]),
            Format::Zip,
        ),
        ("compound", compound(&[0; 16]), Format::Unknown),
        (
            "old word",
            [compound(&[0; 16]), directory_name("WordDocument")].concat(),
            Format::Ole,
        ),
        ("installer", compound(&installer), Format::Msi),
        ("rar", b"Rar!\x1a\x07\x01\0rest".to_vec(), Format::Rar),
        ("7z", b"7z\xbc\xaf\x27\x1c\0\x04".to_vec(), Format::SevenZip),
        ("cab", b"MSCF\0\0\0\0rest".to_vec(), Format::Cab),
        ("gzip", b"\x1f\x8b\x08\0rest".to_vec(), Format::Gzip),
        ("tar", padded(b"name", 257, b"ustar\0"), Format::Tar),
        ("iso", padded(b"", 0x8001, b"CD001"), Format::Iso),
        ("elf", b"\x7fELF\x02\x01\x01".to_vec(), Format::Elf),
        (
            "mach-o",
            b"\xcf\xfa\xed\xfe\x07\0\0\x01".to_vec(),
            Format::MachO,
        ),
        (
            "java class",
            b"\xca\xfe\xba\xbe\0\0\0\x41\x01".to_vec(),
            Format::Unknown,
        ),
        (
            "universal",
            b"\xca\xfe\xba\xbe\0\0\0\x02\x01".to_vec(),
            Format::MachO,
        ),
        (
            "shortcut",
            b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0".to_vec(),
            Format::Shortcut,
        ),
        ("pdf", b"%PDF-1.7\n1 0 obj".to_vec(), Format::Pdf),
        (
            "late pdf",
            padded(&[1; 900], 1_000, b"%PDF-1.4"),
            Format::Pdf,
        ),
        (
            "too late",
            padded(&[1; 900], 1_100, b"%PDF-1.4"),
            Format::Unknown,
        ),
        ("rtf", b"{\\rtf1 text}".to_vec(), Format::Rtf),
        (
            "png",
            b"\x89PNG\r\n\x1a\n\0\0\0\x0d".to_vec(),
            Format::Image,
        ),
        (
            "jpeg",
            b"\xff\xd8\xff\xe0\0\x10JFIF".to_vec(),
            Format::Image,
        ),
        ("webp", b"RIFF\x10\0\0\0WEBPVP8 ".to_vec(), Format::Image),
        (
            "svg",
            b"<?xml version='1.0'?><svg/>".to_vec(),
            Format::Image,
        ),
        (
            "html",
            b"\xef\xbb\xbf <!-- note -->\n<!DOCTYPE HTML><p>".to_vec(),
            Format::Html,
        ),
        ("wide html", wide("<html><body>"), Format::Html),
        (
            "text",
            "Grüße aus Köln\r\n".as_bytes().to_vec(),
            Format::Text,
        ),
        ("wide text", wide("just a note"), Format::Text),
        ("dos program", padded(b"MZ", 0x100, b"old"), Format::Unknown),
        ("noise", vec![0, 1, 2, 3, 200, 255], Format::Unknown),
        ("empty", Vec::new(), Format::Unknown),
    ];
    for (label, bytes, expected) in cases {
        let report = scan("file.bin", &bytes);
        assert_eq!(report.file.format, expected, "{label}");
        assert_eq!(report.file.kind, expected.kind(), "{label}");
    }
}

#[test]
fn unsupported_and_locked_files_say_so() {
    let plain = scan("a.zip", &archive(&["a.txt"]));
    assert_eq!(plain.gaps, [Gap::Unsupported]);
    assert_eq!(plain.stages.structure, StageState::Skipped);

    let mut locked = archive(&["a.txt"]);
    let directory = locked
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .expect("central directory");
    locked[6] |= 1;
    locked[directory + 8] |= 1;
    assert_eq!(scan("a.zip", &locked).gaps, [Gap::Encrypted]);
    assert_eq!(scan("a.zip", &locked[..directory]).gaps, [Gap::Encrypted]);

    assert_eq!(scan("a.rtf", b"{\\rtf1 text}").gaps, [Gap::Unsupported]);
}

#[test]
fn cut_or_scrambled_containers_never_crash_the_engine() {
    let office = archive(&["[Content_Types].xml", "word/document.xml"]);
    for file in [office, compound(&[0; 16])] {
        for end in 0..file.len().min(600) {
            scan("a.bin", &file[..end]);
        }
        for index in 0..file.len() {
            let mut broken = file.clone();
            broken[index] = !broken[index];
            scan("a.bin", &broken);
        }
    }
}

#[test]
fn an_empty_file_finishes_without_claims() {
    let report = scan("empty.exe", b"");
    assert_eq!(report.file.size, 0);
    assert_eq!(report.file.kind, FileKind::Other);
    assert_eq!(report.gaps, [Gap::Unsupported]);
    assert_eq!(report.hashes.ssdeep, None);
    assert!(report.signals.is_empty());
    assert_eq!(report.stages.strings, StageState::Done);
}

#[test]
fn fuzzy_hashes_match_the_reference_tools() {
    let published = scan(
        "a.txt",
        b"Also called fuzzy hashes, Ctph can match inputs that have homologies.",
    );
    assert_eq!(
        published.hashes.ssdeep.as_deref(),
        Some("3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C")
    );

    let varied: Vec<u8> = (0..4_096u32).map(|i| ((i * i) >> 3) as u8).collect();
    let tlsh = scan("a.bin", &varied).hashes.tlsh.expect("tlsh");
    assert!(tlsh.starts_with("T1"));
    assert_eq!(tlsh.len(), 72);
    assert_eq!(scan("a.bin", b"too short").hashes.tlsh, None);
}
