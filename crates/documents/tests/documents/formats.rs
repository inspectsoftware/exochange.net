use crate::fixtures::compound::compound;
use crate::fixtures::package::{Package, archive};
use documents::office_format;
use report::Format;

#[test]
fn office_packages_are_told_from_plain_archives() {
    assert_eq!(
        office_format(&Package::word("").build()),
        Some(Format::Ooxml)
    );
    assert_eq!(
        office_format(&Package::excel("").build()),
        Some(Format::Ooxml)
    );
    assert_eq!(
        office_format(&Package::powerpoint().build()),
        Some(Format::Ooxml)
    );
    let plain = archive(&[("word/readme.txt".to_owned(), b"notes".to_vec())]);
    assert_eq!(office_format(&plain), None);
    let nuget = archive(&[
        ("[Content_Types].xml".to_owned(), b"<Types/>".to_vec()),
        ("lib/tool.dll".to_owned(), b"library".to_vec()),
    ]);
    assert_eq!(office_format(&nuget), None);
}

#[test]
fn office_documents_are_told_from_other_compound_files() {
    for stream in [
        "/WordDocument",
        "/Workbook",
        "/Book",
        "/PowerPoint Document",
        "/EncryptedPackage",
    ] {
        assert_eq!(
            office_format(&compound(&[(stream, b"content")])),
            Some(Format::Ole),
            "{stream}"
        );
    }
    let installer = compound(&[
        ("/\u{5}SummaryInformation", b"content"),
        ("/Table", b"rows"),
    ]);
    assert_eq!(office_format(&installer), None);
}

#[test]
fn rich_text_is_recognised_by_the_characters_word_checks() {
    assert_eq!(office_format(b"{\\rt1 text}"), Some(Format::Rtf));
    assert_eq!(office_format(b"{\\rtf1\\ansi text}"), Some(Format::Rtf));
    assert_eq!(office_format(b"plain text"), None);
    assert_eq!(office_format(b""), None);
}
