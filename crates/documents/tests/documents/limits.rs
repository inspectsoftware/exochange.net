use crate::fixtures::package::{Package, archive};
use crate::fixtures::pdf::{Pdf, deflated};
use crate::fixtures::{identify, joined, pdf, signals};
use documents::{Limits, OfficeAnalysis, PdfAnalysis, analyze_office, analyze_pdf};
use report::{ExtractedPart, Format, Gap, SignalId};
use std::time::{Duration, Instant};

const MEGABYTE: usize = 1024 * 1024;

fn small() -> Limits {
    Limits {
        total: 4 * 1024 * 1024,
        item: 1024 * 1024,
        items: 20,
        depth: 3,
    }
}

fn office_within(limits: &Limits, bytes: &[u8]) -> OfficeAnalysis {
    analyze_office(bytes, Format::Ooxml, limits, &identify)
}

fn pdf_within(limits: &Limits, bytes: &[u8]) -> PdfAnalysis {
    analyze_pdf(bytes, limits, &identify)
}

fn kept(parts: &[ExtractedPart]) -> usize {
    parts.iter().map(|part| part.bytes.len()).sum()
}

#[test]
fn the_default_limits_are_the_agreed_ones() {
    let limits = Limits::default();
    assert_eq!(limits.total, 256 * 1024 * 1024);
    assert_eq!(limits.item, 64 * 1024 * 1024);
    assert_eq!(limits.items, 1_000);
    assert_eq!(limits.depth, 3);
}

#[test]
fn one_huge_item_in_a_package_is_cut_at_the_item_limit() {
    let bomb = Package::word("")
        .external(
            "word/_rels/settings.xml.rels",
            "attachedTemplate",
            "https://example.com/start.dotm",
        )
        .file("word/embeddings/object.bin", vec![b'a'; 8 * MEGABYTE])
        .build();
    assert!(bomb.len() < MEGABYTE / 4);
    let analysis = office_within(&small(), &bomb);
    assert_eq!(analysis.gaps, [Gap::UnpackingStopped]);
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);
    assert_eq!(kept(&analysis.parts), MEGABYTE);
}

#[test]
fn many_items_are_cut_at_the_total_limit_and_at_the_item_count() {
    let with_objects = |count: usize, size: usize| {
        (0..count)
            .fold(Package::word(""), |package, index| {
                let mut content = vec![b'a'; size];
                content.extend(index.to_string().bytes());
                package.file(&format!("word/embeddings/object{index}.bin"), content)
            })
            .build()
    };
    let by_size = office_within(&small(), &with_objects(8, MEGABYTE - 16));
    assert_eq!(by_size.gaps, [Gap::UnpackingStopped]);
    assert!(kept(&by_size.parts) <= 4 * MEGABYTE);
    assert!(by_size.parts.len() >= 4);

    let by_count = office_within(&small(), &with_objects(50, 10));
    assert_eq!(by_count.gaps, [Gap::UnpackingStopped]);
    assert!(by_count.parts.len() <= 20);
}

#[test]
fn documents_nested_too_deep_stop_the_unpacking() {
    let nested = |levels: usize| {
        (0..levels).fold(Package::word("").build(), |inner, _| {
            Package::word("")
                .file("word/embeddings/inner.docx", inner)
                .build()
        })
    };
    assert!(office_within(&small(), &nested(3)).gaps.is_empty());
    let analysis = office_within(&small(), &nested(5));
    assert_eq!(analysis.gaps, [Gap::UnpackingStopped]);
    assert_eq!(analysis.parts.len(), 4);
}

#[test]
fn a_macro_that_unpacks_to_a_huge_source_is_cut() {
    let mut container = vec![1];
    for _ in 0..4_000 {
        container.extend_from_slice(&[0x03, 0xb0]);
        container.extend_from_slice(&[0x02, b'a', 0xfc, 0x0f]);
    }
    let project = crate::fixtures::compound::compound(&[
        ("/VBA/dir", &container),
        ("/VBA/Module1", &container),
        ("/VBA/_VBA_PROJECT", &[0; 8]),
    ]);
    let file = Package::macro_word("")
        .file("word/vbaProject.bin", project)
        .build();
    let analysis = office_within(&small(), &file);
    assert!(analysis.gaps.contains(&Gap::UnpackingStopped));
    assert!(kept(&analysis.parts) <= 4 * MEGABYTE);
}

fn with_script(filter: &str, content: &[u8]) -> Vec<u8> {
    Pdf::with_catalog("/OpenAction<</S/JavaScript/JS 4 0 R>>")
        .page("")
        .stream(4, filter, content)
        .build()
}

#[test]
fn packed_pdf_streams_are_cut_at_the_item_limit() {
    let plain = vec![b'a'; 8 * MEGABYTE];
    let once = deflated(&plain);
    let twice = deflated(&once);
    for (filter, content) in [
        ("/Filter/FlateDecode", &once),
        ("/Filter[/FlateDecode/FlateDecode]", &twice),
    ] {
        let analysis = pdf_within(&small(), &with_script(filter, content));
        assert_eq!(analysis.gaps, [Gap::UnpackingStopped], "{filter}");
        assert!(kept(&analysis.parts) <= MEGABYTE + 1, "{filter}");
        assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
        assert!(analysis.details.scripts[0].truncated);
    }
}

#[test]
fn filters_of_other_kinds_are_limited_too() {
    let run_length: Vec<u8> = [129, b'a'].repeat(MEGABYTE / 16);
    let analysis = pdf_within(
        &small(),
        &with_script("/Filter/RunLengthDecode", &run_length),
    );
    assert_eq!(analysis.gaps, [Gap::UnpackingStopped]);

    let hexadecimal = with_script("/Filter/ASCIIHexDecode", b"613d31>");
    let analysis = pdf(&hexadecimal);
    assert_eq!(analysis.details.scripts[0].source, "a=1");
}

#[test]
fn many_filters_and_absurd_predictors_are_refused() {
    let chain = format!("/Filter[{}]", "/FlateDecode".repeat(5_000));
    let analysis = pdf_within(&small(), &with_script(&chain, &deflated(b"text")));
    assert!(!analysis.gaps.is_empty());

    for columns in ["2147483647", "9223372036854775807", "0", "-5"] {
        let filter = format!(
            "/Filter/FlateDecode/DecodeParms<</Predictor 12/Columns {columns}/Colors 32/BitsPerComponent 16>>"
        );
        let analysis = pdf_within(&small(), &with_script(&filter, &deflated(b"a=1")));
        assert_eq!(analysis.details.scripts[0].source, "a=1", "{columns}");
    }
}

#[test]
fn predicted_streams_are_restored() {
    let rows = [&[2, b'a', b'b', b'c', b'd'][..], &[2, 0, 0, 0, 1]].concat();
    let filter = "/Filter/FlateDecode/DecodeParms<</Predictor 12/Columns 4>>";
    let analysis = pdf(&with_script(filter, &deflated(&rows)));
    assert_eq!(analysis.details.scripts[0].source, "abcdabce");
}

#[test]
fn page_content_and_unused_streams_are_unpacked_and_counted() {
    let text = b"BT (hidden page words) Tj ET";
    let with_page = |content: &[u8]| {
        Pdf::with_catalog("")
            .page("/Contents 4 0 R")
            .packed_stream(4, "", content)
            .packed_stream(5, "", b"a stream nobody refers to")
            .packed_stream(6, "/Subtype/Image", &vec![7; 3 * MEGABYTE])
            .build()
    };
    let analysis = pdf_within(&small(), &with_page(text));
    assert!(analysis.gaps.is_empty(), "{:?}", analysis.gaps);
    let content = crate::fixtures::part(&analysis.parts, "PDF page content");
    let content = String::from_utf8_lossy(content);
    assert!(content.contains("hidden page words"));
    assert!(content.contains("a stream nobody refers to"));

    let bomb = with_page(&vec![b' '; 8 * MEGABYTE]);
    assert!(bomb.len() < MEGABYTE / 4);
    let analysis = pdf_within(&small(), &bomb);
    assert_eq!(analysis.gaps, [Gap::UnpackingStopped]);
    assert!(kept(&analysis.parts) <= 4 * MEGABYTE);
}

#[test]
fn an_action_behind_too_many_references_is_reported_as_a_gap() {
    let behind = |references: u32| {
        let action = joined(&["<</S 10 0 R/JS(app.al", "ert(1))>>"]);
        let chain = (0..references).fold(
            Pdf::with_catalog("/OpenAction 4 0 R")
                .page("")
                .object(4, action),
            |file, step| file.object(10 + step, format!("{} 0 R", 11 + step)),
        );
        pdf(&chain.object(10 + references, "/JavaScript").build())
    };
    for references in 0..=3 {
        let analysis = behind(references);
        assert_eq!(
            signals(&analysis.findings),
            [SignalId::PdfActive],
            "{references}"
        );
        assert!(analysis.gaps.is_empty(), "{references}");
    }
    assert_eq!(behind(4).gaps, [Gap::UnpackingStopped]);
}

#[test]
fn a_harmful_link_behind_a_thousand_harmless_ones_leaves_a_gap() {
    use crate::fixtures::compound::compound;
    use crate::fixtures::excel::{dde_link, workbook};

    let with_links = |count: usize| {
        let mut links = vec![dde_link("Excel", "Prices"); count];
        links.push(dde_link("cmd", &joined(&["/c ca", "lc.exe"])));
        let file = compound(&[("/Workbook", &workbook(&links))]);
        analyze_office(&file, Format::Ole, &Limits::default(), &identify)
    };
    let few = with_links(10);
    assert_eq!(signals(&few.findings), [SignalId::RemoteContent]);
    assert!(few.gaps.is_empty());
    assert_eq!(with_links(1_000).gaps, [Gap::UnpackingStopped]);
}

#[test]
fn long_cell_names_do_not_fill_the_memory() {
    let name = "A".repeat(16 * 1024);
    let formulas = "<f>1</f>".repeat(2_000);
    let sheet = format!("<macrosheet><c r=\"{name}\">{formulas}</c></macrosheet>");
    let file = Package::excel("")
        .file("xl/macrosheets/sheet1.xml", sheet)
        .build();
    let analysis = office_within(&Limits::default(), &file);
    assert!(kept(&analysis.parts) < MEGABYTE);
    let shown: usize = analysis
        .details
        .macros
        .iter()
        .map(|shown| shown.source.len())
        .sum();
    assert!(shown < MEGABYTE);
}

fn quickly(analyze: impl FnOnce()) {
    let started = Instant::now();
    analyze();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

#[test]
fn hostile_pdf_structures_end_quickly() {
    let deep = Pdf::with_catalog(&format!("/OpenAction {}", "[".repeat(300_000)));
    let deep_dictionaries = Pdf::with_catalog(&"/A<<".repeat(200_000));
    let overlapping = (4..5_000).fold(Pdf::with_catalog("").page(""), |file, number| {
        file.object(number, "<</Type/EmbeddedFile/Length 99999999>>stream\n")
    });
    let endless_listing = Pdf::with_catalog("").page("").packed_stream(
        4,
        "/Type/ObjStm/N 99999999999/First 0",
        &b"7 0 ".repeat(100_000),
    );
    let own_length = Pdf::with_catalog("/OpenAction 4 0 R").page("").object(
        4,
        "<</S/JavaScript/JS 4 0 R/Next 4 0 R/Length 4 0 R>>stream\nx\nendstream",
    );
    let long_length = (5..3_000).fold(
        Pdf::with_catalog("").object(4, " ".repeat(500_000)),
        |file, number| file.object(number, "<</Length 4 0 R>>stream\nx\nendstream"),
    );
    let name_loop = Pdf::with_catalog("/Names<</JavaScript 4 0 R>>")
        .object(4, "<</Kids[4 0 R 5 0 R]/Names[(a) 4 0 R]>>")
        .object(5, "<</Kids[4 0 R]>>");
    let junk = Pdf::with_catalog(&format!("/OpenAction[{}]", "x".repeat(2_000_000)));
    let wide_versions = (0..20).fold(
        Pdf::with_catalog("/OpenAction 4 0 R/AA 4 0 R/Names<</JavaScript 4 0 R>>"),
        |file, _| file.object(4, format!("[{}]", "1 ".repeat(20_000))),
    );
    let outside = Pdf::with_catalog("").object(4, format!("null endobj {}", "<<".repeat(500_000)));
    for (name, file) in [
        ("junk", junk),
        ("wide versions", wide_versions),
        ("outside", outside),
        ("deep", deep),
        ("deep dictionaries", deep_dictionaries),
        ("overlapping", overlapping),
        ("endless listing", endless_listing),
        ("own length", own_length),
        ("long length", long_length),
        ("name loop", name_loop),
    ] {
        let file = file.build();
        println!("{name}: {} bytes", file.len());
        quickly(|| {
            let analysis = pdf(&file);
            assert!(kept(&analysis.parts) <= 256 * MEGABYTE);
        });
    }
}

#[test]
fn hostile_markup_ends_quickly() {
    let fields = r#"<w:fldChar w:fldCharType="begin"/>"#.repeat(100_000);
    let elements = "<w:p>".repeat(200_000);
    let nested_quotes = [
        r#"<w:fldChar w:fldCharType="begin"/><w:instrText>QUOTE </w:instrText>"#.repeat(1_300),
        format!("<w:instrText>{}</w:instrText>", "65 ".repeat(60_000)),
        r#"<w:fldChar w:fldCharType="end"/>"#.repeat(1_300),
    ]
    .concat();
    let long_instruction = format!(
        r#"<w:fldChar w:fldCharType="begin"/>{}"#,
        "<w:instrText>DDEAUTO </w:instrText>".repeat(100_000)
    );
    for body in [fields, elements, nested_quotes, long_instruction] {
        let file = Package::word(&body).build();
        quickly(|| {
            office_within(&Limits::default(), &file);
        });
    }
    let entries: Vec<_> = (0..20_000)
        .map(|index| (format!("word/{index}.xml"), Vec::new()))
        .chain([("[Content_Types].xml".to_owned(), b"<Types/>".to_vec())])
        .collect();
    let file = archive(&entries);
    quickly(|| {
        let analysis = office_within(&Limits::default(), &file);
        assert_eq!(analysis.gaps, [Gap::UnpackingStopped]);
    });
}

#[test]
fn hostile_macro_text_ends_quickly() {
    let doubling = joined(&["a = \"xxxxxxxx\"\n", &"a = a & a\n".repeat(50_000)]);
    let chained = format!("a = {}\"x\"\n", "\"x\" & ".repeat(200_000));
    let nested = format!("a = {}1{}\n", "Chr(".repeat(100_000), ")".repeat(100_000));
    let continued = "x = 1 _\n".repeat(200_000);
    let shells = joined(&["Sh", "ell("]).repeat(300_000);
    let members = format!("a = {}", ".OpenTextFile".repeat(60_000));
    for body in [doubling, chained, nested, continued, shells, members] {
        let project = crate::fixtures::vba::project(&[crate::fixtures::vba::module(
            "Module1",
            format!("Sub AutoOpen()\n{body}End Sub\n"),
        )]);
        let file = Package::macro_word("")
            .file("word/vbaProject.bin", project)
            .build();
        quickly(|| {
            office_within(&Limits::default(), &file);
        });
    }
}

#[test]
fn hostile_workbooks_end_quickly() {
    use crate::fixtures::compound::compound;
    use crate::fixtures::excel::{Cell, built_in_name, call_token, macro_workbook, text_token};

    let nested_calls = [text_token("x"), call_token(0x6f, 1).repeat(16_000)].concat();
    let joins = [
        text_token("x"),
        [text_token("y"), vec![0x08]].concat().repeat(12_000),
    ]
    .concat();
    let cells: Vec<_> = (0..300)
        .flat_map(|row| {
            [&nested_calls, &joins].map(|tokens| Cell {
                row,
                column: 0,
                tokens: tokens[..65_000.min(tokens.len())].to_vec(),
            })
        })
        .collect();
    let file = compound(&[("/Workbook", &macro_workbook(Some(built_in_name(1)), &cells))]);
    quickly(|| {
        analyze_office(&file, Format::Ole, &Limits::default(), &identify);
    });

    let extreme = [0x1f_u8]
        .into_iter()
        .chain(f64::MIN_POSITIVE.to_le_bytes())
        .collect::<Vec<_>>();
    let cells: Vec<_> = (0..300)
        .map(|row| Cell {
            row,
            column: 0,
            tokens: extreme.repeat(7_000),
        })
        .collect();
    let file = compound(&[("/Workbook", &macro_workbook(Some(built_in_name(1)), &cells))]);
    quickly(|| {
        analyze_office(&file, Format::Ole, &Limits::default(), &identify);
    });
    let marks = compound(&[("/WordDocument", &vec![0x13; 8 * MEGABYTE])]);
    quickly(|| {
        analyze_office(&marks, Format::Ole, &Limits::default(), &identify);
    });

    let names = r#"<definedName name="auto_open">x</definedName>"#.repeat(200_000);
    let sheets = (0..500).fold(Package::excel(&names), |package, index| {
        package.file(
            &format!("xl/macrosheets/sheet{index}.xml"),
            "<macrosheet><c r=\"A1\"><f>HALT()</f></c></macrosheet>",
        )
    });
    let file = sheets.build();
    quickly(|| {
        office_within(&Limits::default(), &file);
    });
}
