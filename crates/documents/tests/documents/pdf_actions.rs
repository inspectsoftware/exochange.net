use crate::fixtures::package::Package;
use crate::fixtures::pdf::Pdf;
use crate::fixtures::{behaviours, fake_program, joined, part, pdf, proof_text, signals};
use report::{BehaviourId, Format, SignalId};

fn script() -> String {
    joined(&["app.al", "ert('opened');"])
}

fn script_action() -> String {
    format!("<</S/JavaScript/JS({})>>", script())
}

fn launch_action() -> String {
    joined(&[
        "<</S/Lau",
        "nch/Win<</F(c",
        "md.exe)/P(/c ca",
        "lc.exe)>>>>",
    ])
}

fn attachment(name: &str, content: &[u8]) -> Vec<u8> {
    Pdf::with_catalog(&format!(
        "/Names<</EmbeddedFiles<</Names[({name}) 4 0 R]>>>>"
    ))
    .page("")
    .object(
        4,
        format!("<</Type/Filespec/F({name})/UF({name})/EF<</F 5 0 R/UF 5 0 R>>>>"),
    )
    .packed_stream(5, "/Type/EmbeddedFile", content)
    .build()
}

#[test]
fn a_script_that_runs_on_opening_fires() {
    let direct = Pdf::with_catalog(&format!("/OpenAction {}", script_action())).page("");
    let referenced = Pdf::with_catalog("/OpenAction 4 0 R")
        .page("")
        .object(4, "<</S/JavaScript/JS 5 0 R>>")
        .packed_stream(5, "", script().as_bytes());
    let named = Pdf::with_catalog("/Names<</JavaScript 4 0 R>>")
        .page("")
        .object(4, "<</Kids[5 0 R]>>")
        .object(5, "<</Names[(start) 6 0 R]>>")
        .object(6, script_action());
    let on_page = Pdf::with_catalog("").page(&format!("/AA<</O {}>>", script_action()));
    let chained = Pdf::with_catalog("/OpenAction<</S/GoTo/D[3 0 R/Fit]/Next 4 0 R>>")
        .page("")
        .object(
            4,
            format!("<</S/Named/N/FirstPage/Next[{}]>>", script_action()),
        );
    let scattered = Pdf::with_catalog("/Names 4 0 R")
        .page("")
        .object(4, "<</JavaScript 5 0 R>>")
        .object(5, "<</Names 6 0 R>>")
        .object(6, "[(start) 7 0 R]")
        .object(7, "8 0 R")
        .object(8, "<</S 9 0 R/JS 10 0 R>>")
        .object(9, "/JavaScript")
        .object(10, format!("({})", script()));
    for (name, file) in [
        ("scattered", scattered),
        ("direct", direct),
        ("referenced", referenced),
        ("named", named),
        ("on page", on_page),
        ("chained", chained),
    ] {
        let analysis = pdf(&file.build());
        assert_eq!(signals(&analysis.findings), [SignalId::PdfActive], "{name}");
        let proof = proof_text(&analysis.findings, SignalId::PdfActive);
        assert!(proof.contains(&script()), "{name}: {proof}");
        assert!(proof.contains("object "), "{name}: {proof}");
        assert!(behaviours(&analysis.observations).contains(&BehaviourId::RunsPdfScript));
        assert_eq!(analysis.details.scripts.len(), 1, "{name}");
        assert_eq!(analysis.details.scripts[0].source, script());
        assert!(
            part(&analysis.parts, "PDF JavaScript").starts_with(script().as_bytes()),
            "{name}"
        );
        assert!(analysis.gaps.is_empty(), "{name}: {:?}", analysis.gaps);
    }
}

#[test]
fn starting_a_program_fires_even_on_a_click() {
    for file in [
        Pdf::with_catalog(&format!("/OpenAction {}", launch_action())).page(""),
        Pdf::with_catalog("")
            .page("/Annots[4 0 R]")
            .object(4, format!("<</Subtype/Link/A {}>>", launch_action())),
        Pdf::with_catalog("").page("").object(4, launch_action()),
    ] {
        let analysis = pdf(&file.build());
        assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
        let proof = proof_text(&analysis.findings, SignalId::PdfActive);
        assert!(
            proof.contains(&joined(&["cmd.exe /c ca", "lc.exe"])),
            "{proof}"
        );
        assert!(behaviours(&analysis.observations).contains(&BehaviourId::RunsCommands));
        assert_eq!(analysis.details.actions[0].action, "Launch");
    }
}

#[test]
fn an_embedded_program_fires_and_is_kept() {
    let analysis = pdf(&attachment("invoice.exe", &fake_program()));
    assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
    assert_eq!(analysis.details.embedded.len(), 1);
    assert_eq!(analysis.details.embedded[0].name, "invoice.exe");
    assert_eq!(analysis.details.embedded[0].format, Format::Exe);
    assert_eq!(part(&analysis.parts, "invoice.exe"), fake_program());

    let script = pdf(&attachment("setup.vbs", b"MsgBox 1"));
    assert_eq!(signals(&script.findings), [SignalId::PdfActive]);

    let unlisted =
        Pdf::with_catalog("")
            .page("")
            .packed_stream(4, "/Type/EmbeddedFile", &fake_program());
    let analysis = pdf(&unlisted.build());
    assert_eq!(signals(&analysis.findings), [SignalId::PdfActive]);
}

#[test]
fn harmless_documents_stay_quiet() {
    let form_field = Pdf::with_catalog("/AcroForm<</Fields[4 0 R]>>")
        .page("/Annots[4 0 R]")
        .object(
            4,
            format!(
                "<</Subtype/Widget/FT/Tx/AA<</K {0}/F {0}/V {0}/C {0}>>>>",
                script_action()
            ),
        );
    let link = Pdf::with_catalog("")
        .page("/Annots[<</Subtype/Link/A<</S/URI/URI(https://example.com/setup.exe)>>>>]");
    let image = Pdf::with_catalog("")
        .page("/Resources<</XObject<</Im1 4 0 R>>>>")
        .stream(
            4,
            "/Subtype/Image/Filter/DCTDecode",
            &[0xff, 0xd8, 0xff, 0xe0],
        );
    let destination = Pdf::with_catalog("/OpenAction[3 0 R/Fit]").page("");
    let document = Pdf::with_catalog("/OpenAction<</S/Launch/F(annex.docx)>>").page("");
    for (name, file) in [
        ("form field", form_field),
        ("link", link),
        ("image", image),
        ("destination", destination),
        ("other document", document),
    ] {
        let analysis = pdf(&file.build());
        assert!(analysis.findings.is_empty(), "{name}");
        assert!(analysis.gaps.is_empty(), "{name}: {:?}", analysis.gaps);
        assert_eq!(analysis.details.version, "1.7");
        assert_eq!(analysis.details.hidden_names, 0);
    }
    let invoice = pdf(&attachment("invoice.xml", b"<invoice/>"));
    assert!(invoice.findings.is_empty());
    assert_eq!(invoice.details.embedded.len(), 1);
}

#[test]
fn form_scripts_are_shown_without_a_finding() {
    let file = Pdf::with_catalog("").page("/Annots[4 0 R]").object(
        4,
        format!("<</Subtype/Widget/FT/Tx/AA<</K {}>>>>", script_action()),
    );
    let analysis = pdf(&file.build());
    assert_eq!(analysis.details.scripts[0].source, script());
    assert_eq!(
        analysis.details.actions[0].trigger,
        "When a form field changes"
    );
}

#[test]
fn addresses_of_remote_actions_are_listed() {
    let file = Pdf::with_catalog("").page(
        "/Annots[<</A<</S/URI/URI(https://example.com/a)>>>><</A<</S/SubmitForm/F<</FS/URL/F(https://example.com/b)>>>>>><</A<</S/GoToR/F(other.pdf)>>>><</Subtype/RichMedia>>]",
    );
    let analysis = pdf(&file.build());
    let shown: Vec<_> = analysis
        .details
        .actions
        .iter()
        .map(|action| (action.action.as_str(), action.target.as_str()))
        .collect();
    for expected in [
        ("URI", "https://example.com/a"),
        ("SubmitForm", "https://example.com/b"),
        ("GoToR", "other.pdf"),
        ("RichMedia", ""),
    ] {
        assert!(shown.contains(&expected), "{expected:?} in {shown:?}");
    }
    assert!(analysis.findings.is_empty());
}

fn dynamic_form(activity: &str, language: &str) -> Vec<u8> {
    dynamic_form_listed("/XFA[(preamble) 4 0 R(template) 5 0 R]", activity, language)
}

fn dynamic_form_listed(listing: &str, activity: &str, language: &str) -> Vec<u8> {
    let form = format!(
        "<xdp><template><subform><event activity=\"{activity}\"><script contentType=\"{language}\">{}</script></event></subform></template></xdp>",
        script()
    );
    let (start, end) = form.split_at(20);
    Pdf::with_catalog(&format!("/AcroForm<<{listing}>>"))
        .page("")
        .object(6, "[(preamble) 4 0 R(template) 5 0 R]")
        .packed_stream(4, "", start.as_bytes())
        .packed_stream(5, "", end.as_bytes())
        .build()
}

#[test]
fn scripts_of_dynamic_forms_are_read() {
    let javascript = "application/x-javascript";
    let opening = pdf(&dynamic_form("docReady", javascript));
    assert_eq!(signals(&opening.findings), [SignalId::PdfActive]);
    assert!(part(&opening.parts, "XFA form").starts_with(b"<xdp>"));

    let indirect = pdf(&dynamic_form_listed("/XFA 6 0 R", "initialize", javascript));
    assert_eq!(signals(&indirect.findings), [SignalId::PdfActive]);

    let click = pdf(&dynamic_form("click", javascript));
    assert!(click.findings.is_empty());
    assert_eq!(click.details.scripts.len(), 1);

    let formula = pdf(&dynamic_form("docReady", "application/x-formcalc"));
    assert!(formula.findings.is_empty());
}

#[test]
fn an_office_file_inside_a_pdf_is_read_as_well() {
    let inner = Package::word("")
        .external(
            "word/_rels/settings.xml.rels",
            "attachedTemplate",
            "https://example.com/start.dotm",
        )
        .build();
    let analysis = pdf(&attachment("report.docx", &inner));
    let proof = proof_text(&analysis.findings, SignalId::RemoteContent);
    assert!(proof.contains("report.docx > "), "{proof}");
}
