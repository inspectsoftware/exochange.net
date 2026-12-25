use crate::fixtures::compound::{compound, packager_object, web_link};
use crate::fixtures::excel::{dde_link, workbook};
use crate::fixtures::package::Package;
use crate::fixtures::word::{Document, associated_strings, field};
use crate::fixtures::{behaviours, fake_program, joined, office, part, proof_text, signals};
use report::{BehaviourId, Format, OfficeLinkKind, SignalId};

const SETTINGS: &str = "word/_rels/settings.xml.rels";
const DOCUMENT: &str = "word/_rels/document.xml.rels";
const WEB: &str = "https://example.com/start.dotm";

#[test]
fn remote_templates_and_objects_fire() {
    let shares = joined(&["\\\\", "example.com", "\\share\\start.dotm"]);
    let file_share = joined(&["file:", "///\\\\", "example.com", "\\share\\start.dotm"]);
    let help = joined(&["mhtml:", "https://example.com/page.html", "!x-usc:next"]);
    for (owner, kind, target) in [
        (SETTINGS, "attachedTemplate", WEB),
        (SETTINGS, "attachedTemplate", shares.as_str()),
        (SETTINGS, "attachedTemplate", file_share.as_str()),
        (DOCUMENT, "oleObject", WEB),
        (DOCUMENT, "oleObject", help.as_str()),
        (DOCUMENT, "frame", "http://example.com/frame.html"),
        ("word/_rels/webSettings.xml.rels", "frame", WEB),
    ] {
        let analysis = office(&Package::word("").external(owner, kind, target).build());
        assert_eq!(
            signals(&analysis.findings),
            [SignalId::RemoteContent],
            "{kind} {target}"
        );
        let proof = proof_text(&analysis.findings, SignalId::RemoteContent);
        assert!(proof.contains(target) && proof.contains(owner), "{proof}");
        assert_eq!(analysis.details.links[0].target, target);
    }
}

#[test]
fn ordinary_links_and_local_templates_stay_quiet() {
    for (kind, target) in [
        ("hyperlink", "https://example.com/"),
        ("image", "https://example.com/logo.png"),
        ("externalLinkPath", "https://example.com/prices.xlsx"),
        ("attachedTemplate", "file:///C:\\Templates\\Letter.dotx"),
        ("attachedTemplate", "Normal.dotm"),
        ("oleObject", "file:///C:\\Reports\\Totals.xlsx"),
    ] {
        let analysis = office(&Package::word("").external(DOCUMENT, kind, target).build());
        assert!(analysis.findings.is_empty(), "{kind} {target}");
        assert_eq!(analysis.details.links.len(), 1);
    }
}

#[test]
fn a_command_split_over_many_runs_is_joined() {
    let pieces = [
        " D",
        "D",
        "EAU",
        "TO ",
        "c:\\\\Windows\\\\System32\\\\c",
        "md.e",
        "xe \"/k ca",
        "lc.exe\" ",
    ];
    let analysis = office(&Package::word(&field(&pieces)).build());
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);
    assert!(behaviours(&analysis.observations).contains(&BehaviourId::UsesDde));
    let expected = joined(&pieces);
    assert_eq!(analysis.details.dde[0].command, expected.trim());
    assert_eq!(analysis.details.dde[0].origin, "word/document.xml");
}

#[test]
fn commands_in_simple_and_quoted_fields_are_found() {
    let command = joined(&["DD", "E c", "md \"/c calc\""]).replace('"', "&quot;");
    let simple = format!(r#"<w:p><w:fldSimple w:instr="{command}"/></w:p>"#);
    let analysis = office(&Package::word(&simple).build());
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);

    let codes = "DDEAUTO"
        .bytes()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let nested = field(&[&format!("QUOTE {codes}")]);
    let quoted = format!(
        r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>{nested}<w:r><w:instrText> cmd "/c calc"</w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#
    );
    let analysis = office(&Package::word(&quoted).build());
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);
}

#[test]
fn ordinary_fields_and_text_about_commands_stay_quiet() {
    let written = joined(&["The DD", "EAUTO field runs cmd.exe"]);
    let bodies = [
        field(&[" PAGE "]),
        field(&[" HYPERLINK ", "\"https://example.com/\" "]),
        field(&[" TOC \\o \"1-3\" "]),
        format!("<w:p><w:r><w:t>{written}</w:t></w:r></w:p>"),
        field(&[" DDE Excel \"C:\\\\Reports\\\\Totals.xlsx\" \"Sheet1!R1C1\" "]),
    ];
    for body in bodies {
        let analysis = office(&Package::word(&body).build());
        assert!(analysis.findings.is_empty(), "{body}");
    }
}

fn linked_workbook(service: &str, topic: &str) -> Vec<u8> {
    Package::excel("")
        .part(
            "xl/externalLinks/externalLink1.xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml",
            format!(
                "<externalLink><ddeLink ddeService=\"{service}\" ddeTopic=\"{topic}\"/></externalLink>"
            ),
        )
        .build()
}

#[test]
fn spreadsheet_commands_fire_in_both_formats() {
    let topic = joined(&["/c ca", "lc.exe"]);
    let modern = office(&linked_workbook("cmd", &topic));
    assert_eq!(signals(&modern.findings), [SignalId::RemoteContent]);
    assert_eq!(modern.details.dde[0].command, format!("cmd|{topic}"));

    let old = office(&compound(&[(
        "/Workbook",
        &workbook(&[dde_link("cmd", &topic)]),
    )]));
    assert_eq!(signals(&old.findings), [SignalId::RemoteContent]);
    assert_eq!(old.details.dde[0].command, format!("cmd|{topic}"));

    let harmless = office(&linked_workbook("Excel", "[Prices.xlsx]Sheet1"));
    assert!(harmless.findings.is_empty());
    assert_eq!(harmless.details.dde.len(), 1);
}

#[test]
fn old_word_documents_show_their_template_and_commands() {
    let command = joined(&["DD", "EAUTO cmd \"/c calc\""]);
    let mut document = Document::plain("");
    document.body = [&[0x13][..], command.as_bytes(), &[0x14], b"shown", &[0x15]].concat();
    document.flags = 0x0200;
    let table = associated_strings(WEB);
    let analysis = office(&compound(&[
        ("/WordDocument", &document.stream(&table)),
        ("/1Table", &table),
    ]));
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);
    assert_eq!(analysis.details.dde[0].command, command);
    assert_eq!(analysis.details.links[0].kind, OfficeLinkKind::Template);
    assert_eq!(analysis.details.links[0].target, WEB);

    let local = associated_strings("C:\\Templates\\Letter.dot");
    let quiet = office(&compound(&[
        ("/WordDocument", &Document::plain("text").stream(&local)),
        ("/0Table", &local),
    ]));
    assert!(quiet.findings.is_empty());
    assert_eq!(quiet.details.links.len(), 1);
}

#[test]
fn a_linked_object_shows_the_address_it_loads() {
    let object = compound(&[("/\u{1}Ole", &web_link("https://example.com/next.hta"))]);
    let analysis = office(
        &Package::word("")
            .file("word/embeddings/oleObject1.bin", object)
            .build(),
    );
    assert_eq!(signals(&analysis.findings), [SignalId::RemoteContent]);
    let proof = proof_text(&analysis.findings, SignalId::RemoteContent);
    assert!(proof.contains("https://example.com/next.hta"), "{proof}");
}

#[test]
fn packaged_files_are_taken_out_and_named() {
    let native = packager_object("invoice.exe", &fake_program());
    let object = compound(&[("/\u{1}Ole10Native", &native)]);
    let analysis = office(
        &Package::word("")
            .file("word/embeddings/oleObject1.bin", object)
            .build(),
    );
    let embedded = &analysis.details.embedded[0];
    assert_eq!(embedded.name, "invoice.exe");
    assert_eq!(embedded.format, Format::Exe);
    assert_eq!(part(&analysis.parts, "invoice.exe"), fake_program());
    assert!(behaviours(&analysis.observations).contains(&BehaviourId::HidesCode));
    assert_eq!(signals(&analysis.findings), [SignalId::EmbeddedProgram]);
    let proof = proof_text(&analysis.findings, SignalId::EmbeddedProgram);
    assert!(proof.contains("invoice.exe"), "{proof}");

    let disguised = packager_object("invoice.pdf.exe", &fake_program());
    let object = compound(&[("/\u{1}Ole10Native", &disguised)]);
    let analysis = office(
        &Package::word("")
            .file("word/embeddings/oleObject1.bin", object)
            .build(),
    );
    assert_eq!(
        signals(&analysis.findings),
        [SignalId::DisguisedName, SignalId::EmbeddedProgram]
    );
}

#[test]
fn packaged_files_that_are_no_programs_stay_quiet() {
    for (name, content) in [
        (
            "prices.csv",
            &b"item,price
lamp,20
"[..],
        ),
        ("notes.txt", b"Call the shop at nine."),
        ("logo.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
    ] {
        let object = compound(&[("/\u{1}Ole10Native", &packager_object(name, content))]);
        let analysis = office(
            &Package::word("")
                .file("word/embeddings/oleObject1.bin", object)
                .build(),
        );
        assert_eq!(analysis.details.embedded[0].name, name);
        assert!(analysis.findings.is_empty(), "{name}");
    }
}

#[test]
fn a_document_inside_a_document_is_read_as_well() {
    let inner = Package::word("")
        .external(SETTINGS, "attachedTemplate", WEB)
        .build();
    let outer = Package::word("")
        .file("word/embeddings/Microsoft_Word_Document.docx", inner)
        .build();
    let analysis = office(&outer);
    let proof = proof_text(&analysis.findings, SignalId::RemoteContent);
    assert!(
        proof.contains("Microsoft_Word_Document.docx > word/_rels/settings.xml.rels"),
        "{proof}"
    );
}
