use crate::fixtures::compound::{compound, length, packager_object};
use crate::fixtures::package::Package;
use crate::fixtures::pdf::Pdf;
use crate::fixtures::vba::{Source, module, project, project_streams};
use crate::fixtures::{fake_program, joined, office, part, pdf, proof_text, signals};
use report::{Format, Gap, OfficeApplication, SignalId};

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[test]
fn rich_text_is_unsupported_and_its_objects_become_parts() {
    let native = packager_object("invoice.exe", &fake_program());
    let mut object = 0x0501_u32.to_le_bytes().to_vec();
    object.extend_from_slice(&2_u32.to_le_bytes());
    for name in [&b"Package\0"[..], b"\0", b"\0"] {
        object.extend_from_slice(&length(name));
        object.extend_from_slice(name);
    }
    object.extend_from_slice(&native);
    let digits: String = object
        .iter()
        .map(|byte| format!("{byte:02x}\r\n"))
        .collect();
    let file = format!("{{\\rtf1{{\\object\\objemb{{\\*\\objdata {{\\*\\x 41}}{digits}}}}}}}");
    let analysis = office(file.as_bytes());
    assert_eq!(analysis.gaps, [Gap::Unsupported]);
    assert_eq!(signals(&analysis.findings), [SignalId::EmbeddedProgram]);
    assert_eq!(part(&analysis.parts, "Object data 1"), object);
    assert_eq!(part(&analysis.parts, "invoice.exe"), fake_program());
    assert_eq!(analysis.details.embedded[0].format, Format::Exe);

    let plain = office(b"{\\rtf1 Hello}");
    assert_eq!(plain.gaps, [Gap::Unsupported]);
    assert!(plain.parts.is_empty());
}

#[test]
fn compiled_macro_code_is_returned_when_the_source_was_replaced() {
    let class = joined(&["WScr", "ipt.Sh", "ell"]);
    let mut hidden = module("ThisDocument", "Attribute VB_Name = \"ThisDocument\"\n");
    hidden.compiled = [&[1, 22, 3, 0][..], &wide(&class), class.as_bytes()].concat();
    let mut streams = project_streams("/Macros", &[hidden]);
    for (path, content) in &mut streams {
        if path.ends_with("_VBA_PROJECT") {
            content.extend(b"Document_Open");
        }
    }
    streams.push(("/WordDocument".to_owned(), vec![0; 64]));
    let streams: Vec<_> = streams
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_slice()))
        .collect();
    let analysis = office(&compound(&streams));
    let compiled = part(&analysis.parts, "compiled macros");
    assert!(
        compiled
            .windows(class.len())
            .any(|window| window == class.as_bytes())
    );
    let proof = proof_text(&analysis.findings, SignalId::MacroAutorun);
    assert!(proof.contains("Only in the compiled macro code"), "{proof}");
}

#[test]
fn compiled_code_that_matches_its_source_adds_nothing() {
    let class = joined(&["WScr", "ipt.Sh", "ell"]);
    let honest = Source {
        name: "Module1",
        text: format!("Sub Tool()\nSet s = CreateObject(\"{class}\")\nEnd Sub"),
        compiled: [&[1, 22, 3, 0][..], class.as_bytes()].concat(),
    };
    let file = Package::macro_word("")
        .file("word/vbaProject.bin", project(&[honest]))
        .build();
    assert!(office(&file).findings.is_empty());
}

#[test]
fn encoded_names_are_decoded_and_counted() {
    let action = joined(&["/Open#41ction<</S/J#61va#53cript/J#53(app.al", "ert(1))>>"]);
    let analysis = pdf(&Pdf::with_catalog(&action).page("").build());
    assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
    assert_eq!(analysis.details.hidden_names, 3);

    let ordinary = Pdf::with_catalog("")
        .page("/Resources<</Font<</Arial#20Bold null/A#23B null>>>>")
        .build();
    assert_eq!(pdf(&ordinary).details.hidden_names, 0);
}

#[test]
fn objects_inside_object_streams_are_checked() {
    let action = joined(&["<</S/JavaScript/JS(app.al", "ert(1))>>"]);
    let file = Pdf::default()
        .object(2, "<</Type/Pages/Kids[3 0 R]/Count 1>>")
        .page("")
        .object_stream(
            9,
            &[
                (1, "<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>"),
                (4, &action),
            ],
        );
    let analysis = pdf(&file.build());
    let proof = proof_text(&analysis.findings, SignalId::PdfActive);
    assert!(proof.contains("object 4 0"), "{proof}");
    let unpacked = part(&analysis.parts, "PDF object streams");
    assert!(
        unpacked
            .windows(action.len())
            .any(|window| window == action.as_bytes())
    );
    assert_eq!(analysis.details.objects, 5);
}

#[test]
fn an_object_hidden_behind_a_newer_version_is_checked() {
    let action = joined(&["<</S/JavaScript/JS(app.al", "ert(1))>>"]);
    let file = Pdf::with_catalog("/OpenAction 4 0 R")
        .page("")
        .object(4, action)
        .object(4, "null");
    assert_eq!(signals(&pdf(&file.build()).findings), [SignalId::PdfActive]);
}

#[test]
fn binary_workbooks_say_which_sheets_could_not_be_read() {
    let binary_type = "application/vnd.ms-excel.sheet.binary.macroEnabled.main";
    let workbook = || {
        Package::empty()
            .part("xl/workbook.bin", binary_type, [1, 2, 3])
            .part(
                "xl/worksheets/sheet1.bin",
                "application/vnd.ms-excel.worksheet",
                [4, 5, 6],
            )
    };
    let plain = office(&workbook().build());
    assert!(plain.gaps.is_empty());
    assert!(plain.details.embedded.is_empty());
    assert_eq!(plain.details.application, OfficeApplication::Excel);

    let with_macro_sheet = workbook().part(
        "xl/macrosheets/sheet2.bin",
        "application/vnd.ms-excel.macrosheet",
        [7, 8, 9],
    );
    let analysis = office(&with_macro_sheet.build());
    assert_eq!(analysis.gaps, [Gap::Unsupported]);
    assert_eq!(part(&analysis.parts, "sheet2.bin"), [7, 8, 9]);
}
