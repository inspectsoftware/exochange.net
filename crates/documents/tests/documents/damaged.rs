use crate::fixtures::compound::compound;
use crate::fixtures::package::Package;
use crate::fixtures::pdf::Pdf;
use crate::fixtures::vba::{module, project, project_streams};
use crate::fixtures::{identify, joined, office, pdf, signals};
use documents::{Limits, analyze_office};
use report::{Format, Gap, SignalId};

fn risky_module() -> String {
    joined(&[
        "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n  Sh",
        "ell \"ca",
        "lc.exe\"\r\nEnd Sub\r\n",
    ])
}

#[test]
fn a_package_without_its_table_of_contents_is_still_read() {
    let whole = Package::macro_word("")
        .part(
            "word/vbaProject.bin",
            "application/vnd.ms-office.vbaProject",
            project(&[module("Module1", risky_module())]),
        )
        .file("docProps/custom.xml", "x".repeat(5_000))
        .build();
    let cut = &whole[..whole.len() - 200];
    let analysis = office(cut);
    assert!(analysis.gaps.contains(&Gap::Damaged));
    assert_eq!(signals(&analysis.findings), [SignalId::MacroAutorun]);
}

#[test]
fn macros_of_a_cut_off_binary_document_are_recovered() {
    let mut streams = project_streams("/Macros", &[module("Module1", risky_module())]);
    streams.push(("/WordDocument".to_owned(), vec![0; 40_000]));
    let streams: Vec<_> = streams
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_slice()))
        .collect();
    let whole = compound(&streams);
    assert!(office(&whole).gaps.is_empty());

    const DIRECTORY_START: std::ops::Range<usize> = 48..52;
    let mut without_directory = whole.clone();
    without_directory[DIRECTORY_START].copy_from_slice(&0x00ff_ffff_u32.to_le_bytes());
    let cut_off = whole[..whole.len() - 12_000].to_vec();
    for broken in [without_directory, cut_off] {
        let analysis = analyze_office(&broken, Format::Ole, &Limits::default(), &identify);
        assert_eq!(analysis.gaps, [Gap::Damaged]);
        assert_eq!(signals(&analysis.findings), [SignalId::MacroAutorun]);
        assert!(analysis.details.macros[0].source.contains("AutoOpen"));
    }
}

#[test]
fn a_binary_document_cut_before_its_directory_is_damaged() {
    const HEADER: usize = 512;
    const DIRECTORY_START: std::ops::Range<usize> = 48..52;
    let mut cut = compound(&[("/WordDocument", &vec![1; 60_000])]);
    let after_the_end = u32::try_from(cut.len() / HEADER).unwrap();
    cut[DIRECTORY_START].copy_from_slice(&after_the_end.to_le_bytes());
    cut[HEADER..HEADER + 10_000].fill(1);
    assert_eq!(documents::office_format(&cut), Some(Format::Ole));
    assert_eq!(office(&cut).gaps, [Gap::Damaged]);

    let other = compound(&[("/Catalog", &vec![1; 60_000])]);
    assert_eq!(documents::office_format(&other), None);
}

#[test]
fn a_cut_off_pdf_shows_what_was_read() {
    let action = joined(&["<</S/JavaScript/JS(app.al", "ert(1))>>"]);
    let whole = Pdf::with_catalog("/OpenAction 4 0 R")
        .page("")
        .object(4, action)
        .packed_stream(5, "", &[7; 9_000])
        .build();
    let end = whole
        .windows(6)
        .rposition(|window| window == b"stream")
        .unwrap();
    let analysis = pdf(&whole[..end]);
    assert_eq!(analysis.gaps, [Gap::Damaged]);
    assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
    assert_eq!(analysis.details.objects, 5);
    assert_eq!(analysis.details.version, "1.7");
}

#[test]
fn a_pdf_script_with_broken_compression_marks_the_file_damaged() {
    let file = Pdf::with_catalog("/OpenAction<</S/JavaScript/JS 4 0 R>>")
        .page("")
        .stream(4, "/Filter/FlateDecode", b"not compressed at all")
        .build();
    assert_eq!(pdf(&file).gaps, [Gap::Damaged]);
}

#[test]
fn a_wrong_stream_length_does_not_hide_the_next_object() {
    let action = joined(&["<</S/JavaScript/JS(app.al", "ert(1))>>"]);
    let file = Pdf::with_catalog("/OpenAction 5 0 R")
        .page("")
        .object(4, "<</Length 999999>>\nstream\nshort\nendstream")
        .object(5, action)
        .build();
    assert_eq!(signals(&pdf(&file).findings), [SignalId::PdfActive]);
}

#[test]
fn files_with_nothing_readable_are_damaged() {
    for (bytes, format) in [
        (&b"PK\x03\x04"[..], Format::Ooxml),
        (
            &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1][..],
            Format::Ole,
        ),
        (&b""[..], Format::Ooxml),
        (&b""[..], Format::Ole),
    ] {
        let analysis = analyze_office(bytes, format, &Limits::default(), &identify);
        assert_eq!(analysis.gaps, [Gap::Damaged], "{format:?}");
    }
    assert_eq!(pdf(b"%PDF-1.4").gaps, [Gap::Damaged]);
    assert_eq!(pdf(b"").gaps, [Gap::Damaged]);
}
