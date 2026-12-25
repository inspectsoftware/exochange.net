use crate::fixtures::compound::{compound, packager_object};
use crate::fixtures::package::Package;
use crate::fixtures::pdf::Pdf;
use crate::fixtures::vba::{module, project};
use crate::fixtures::{fake_program, joined, office, pdf, signals};
use documents::OfficeAnalysis;
use report::{Gap, SignalId};

const WORKBOOK: &str = "application/vnd.ms-excel.sheet.macroenabled.12";

fn autorun(body: &str) -> Vec<u8> {
    let source = format!("Sub Auto_Open()\r\n{body}\r\nEnd Sub\r\n");
    project(&[module("Module1", source)])
}

fn starts_a_program() -> String {
    joined(&["Sh", "ell \"ca", "lc.exe\", 1"])
}

fn packaged(name: &str, content: &[u8]) -> OfficeAnalysis {
    let object = compound(&[("/\u{1}Ole10Native", &packager_object(name, content))]);
    office(
        &Package::word("")
            .file("word/embeddings/oleObject1.bin", object)
            .build(),
    )
}

#[test]
fn a_workbook_inside_a_letter_is_opened() {
    let workbook = Package::excel("")
        .part(
            "xl/vbaProject.bin",
            "application/vnd.ms-office.vbaProject",
            autorun(&starts_a_program()),
        )
        .build();
    let analysis = office(
        &Package::word("")
            .part("word/embeddings/sheet1.xlsm", WORKBOOK, workbook)
            .build(),
    );
    assert_eq!(signals(&analysis.findings), [SignalId::MacroAutorun]);
}

#[test]
fn a_program_is_found_under_every_part_name() {
    let object = compound(&[(
        "/\u{1}Ole10Native",
        &packager_object("a.exe", &fake_program()),
    )]);
    for (name, content_type) in [
        ("word/media/image1.png", "image/png"),
        ("word/media/image1.emf", "image/x-emf"),
        ("word/embeddings/object1.xml", "application/xml"),
        (
            "word/printerSettings/settings1.bin",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.printersettings",
        ),
    ] {
        for content in [fake_program(), object.clone()] {
            let analysis = office(&Package::word("").part(name, content_type, content).build());
            assert!(
                signals(&analysis.findings).contains(&SignalId::EmbeddedProgram),
                "{name}"
            );
        }
    }
    let picture = office(
        &Package::word("")
            .part(
                "word/media/image1.png",
                "image/png",
                b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec(),
            )
            .build(),
    );
    assert!(picture.details.embedded.is_empty());
    assert!(picture.gaps.is_empty());
}

#[test]
fn a_file_nobody_can_look_into_leaves_a_gap() {
    for (name, content) in [
        ("papers.zip", &b"PK\x05\x06\0\0\0\0"[..]),
        ("help.chm", b"ITSF\x03\0\0\0"),
        (
            "link.url",
            b"[InternetShortcut]\r\nURL=file://example.test/a\r\n",
        ),
        ("disk.vhd", b"conectix\0\0\0\x02"),
    ] {
        let analysis = packaged(name, content);
        assert_eq!(analysis.gaps, [Gap::Unsupported], "{name}");
    }
    let file = Pdf::with_catalog("/Names<</EmbeddedFiles<</Names[(papers.zip) 5 0 R]>>>>")
        .page("")
        .object(5, "<</F(papers.zip)/EF<</F 6 0 R>>>>")
        .packed_stream(6, "", b"PK\x05\x06\0\0\0\0")
        .build();
    assert_eq!(pdf(&file).gaps, [Gap::Unsupported]);
    for (name, content) in [
        ("prices.csv", &b"item,price\nlamp,20\n"[..]),
        ("logo.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
        ("data.dat", b"\x01\x02\x03\0\0"),
    ] {
        assert!(packaged(name, content).gaps.is_empty(), "{name}");
    }
}

fn macro_letter(body: &str) -> OfficeAnalysis {
    office(
        &Package::macro_word("")
            .part(
                "word/vbaProject.bin",
                "application/vnd.ms-office.vbaProject",
                autorun(body),
            )
            .build(),
    )
}

#[test]
fn reading_the_processor_is_not_starting_a_program() {
    let get = |class: &str| {
        joined(&[
            "Set a = GetObj",
            "ect(\"winmgmts:\\\\.\\root\\cimv2:",
            class,
            "\")",
        ])
    };
    let member = |class: &str| joined(&["Set a = service.G", "et(\"", class, "\")"]);
    for class in ["Win32_Processor", "Win32_Processor.DeviceID='CPU0'"] {
        assert!(macro_letter(&get(class)).findings.is_empty(), "{class}");
        assert!(macro_letter(&member(class)).findings.is_empty(), "{class}");
    }
    let started = joined(&["Win32_Pro", "cess"]);
    for class in [started.clone(), format!("{started}Startup")] {
        for body in [get(&class), member(&class)] {
            assert_eq!(
                signals(&macro_letter(&body).findings),
                [SignalId::MacroAutorun],
                "{body}"
            );
        }
    }
}

#[test]
fn calls_that_open_a_file_are_read_up_to_a_limit() {
    let separate = macro_letter(&"a.OpenTextFile:".repeat(2_000));
    assert!(separate.findings.is_empty());
    assert!(separate.gaps.is_empty());
    let nested = macro_letter(&"a.OpenTextFile a+".repeat(2_000));
    assert_eq!(nested.gaps, [Gap::UnpackingStopped]);
    let writes = joined(&[
        "fso.OpenText",
        "File(Path(\"a\", 1), ForWriting).Write \"a\"",
    ]);
    assert_eq!(
        signals(&macro_letter(&writes).findings),
        [SignalId::MacroAutorun]
    );
    let reads = joined(&["x = fso.OpenText", "File(\"a\", 1).Read(2)"]);
    assert!(macro_letter(&reads).findings.is_empty());
}
