use crate::fixtures::compound::compound;
use crate::fixtures::excel::{self, Cell, built_in_name, call_token, text_token};
use crate::fixtures::package::Package;
use crate::fixtures::slides::{self, stored_object};
use crate::fixtures::vba::{Source, module, project, project_streams};
use crate::fixtures::{behaviours, joined, office, part, proof_text, signals};
use documents::OfficeAnalysis;
use report::{BehaviourId, OfficeApplication, SignalId};

const EXEC: u16 = 0x006e;

fn macro_document(modules: &[Source]) -> Vec<u8> {
    Package::macro_word("")
        .part(
            "word/vbaProject.bin",
            "application/vnd.ms-office.vbaProject",
            project(modules),
        )
        .build()
}

fn analyze_macro(text: &str) -> OfficeAnalysis {
    office(&macro_document(&[module("Module1", text)]))
}

fn fires(text: &str) -> bool {
    signals(&analyze_macro(text).findings).contains(&SignalId::MacroAutorun)
}

fn start_program() -> String {
    joined(&["Sh", "ell \"ca", "lc.exe\", 1"])
}

#[test]
fn a_macro_that_starts_a_program_on_opening_fires_with_its_lines() {
    let command = start_program();
    let analysis = analyze_macro(&format!(
        "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    {command}\r\nEnd Sub\r\n"
    ));
    let proof = proof_text(&analysis.findings, SignalId::MacroAutorun);
    assert!(
        proof.contains("vbaProject.bin/Module1:2: Sub AutoOpen()"),
        "{proof}"
    );
    assert!(proof.contains(&format!("Module1:3: {command}")), "{proof}");
    assert_eq!(analysis.details.application, OfficeApplication::Word);
    let shown = &analysis.details.macros[0];
    assert_eq!(shown.name, "Module1");
    assert_eq!(shown.auto_run, ["AutoOpen"]);
    assert_eq!(shown.calls, ["Shell"]);
    assert!(shown.source.contains(&command));
    assert!(!shown.truncated);
    let seen = behaviours(&analysis.observations);
    assert!(seen.contains(&BehaviourId::RunsMacro));
    assert!(seen.contains(&BehaviourId::RunsCommands));
    assert!(analysis.gaps.is_empty(), "{:?}", analysis.gaps);
}

#[test]
fn every_kind_of_risky_macro_fires() {
    let shell_class = joined(&["WScr", "ipt.Sh", "ell"]);
    let stream_class = joined(&["ADO", "DB.Str", "eam"]);
    let request_class = joined(&["MSXML2.XML", "HTTP"]);
    let download = joined(&["URLDown", "loadToFile"]);
    let process = joined(&["Create", "ProcessA"]);
    let bodies = [
        format!("Sub Document_Open()\nSet s = CreateObject(\"{shell_class}\")\nEnd Sub"),
        format!(
            "Sub Workbook_Open()\nSet s = CreateObject(\"{stream_class}\")\ns.SaveToFile \"a.bin\"\nEnd Sub"
        ),
        format!("Sub Auto_Open()\nSet s = CreateObject(\"{request_class}\")\nEnd Sub"),
        format!("Sub Document_Close()\nSet s = GetObject(\"new:{shell_class}\")\nEnd Sub"),
        format!(
            "Private Declare PtrSafe Function {download} Lib \"urlmon\" (ByVal a As Long) As Long\nSub AutoExec()\n{download} 0\nEnd Sub"
        ),
        format!(
            "Private Declare Function Quiet Lib \"kernel32\" Alias \"{process}\" (ByVal a As Long) As Long\nSub AutoOpen()\nQuiet 0\nEnd Sub"
        ),
        format!("Sub Image1_MouseMove()\n{}\nEnd Sub", start_program()),
    ];
    for body in bodies {
        assert!(fires(&body), "{body}");
    }
}

#[test]
fn splitting_the_words_does_not_hide_the_call() {
    let bodies = [
        joined(&["Set s = CreateObject(\"WScr\" & \"ipt.\" & \"Sh\" & \"ell\")"]),
        joined(&["Set s = CreateObject(\"WScr\" + \"ipt.\" + Chr(83) & Chr(&H68) & \"ell\")"]),
        joined(&["Set s = CreateObject(StrReverse(\"lle\" & \"hS.tpi\" & \"rcSW\"))"]),
        joined(&[
            "Set s = Create",
            "Object _\n   (\"WScr\" & _\n   \"ipt.Sh\" & _\n   \"ell\")",
        ]),
        joined(&["a = \"WScr\"\nb = a & \"ipt.Sh\"\nSet s = CreateObject(b & \"ell\")"]),
        joined(&["x = 1: Sh", "ell \"notepad\""]),
        joined(&["VBA.Sh", "ell \"notepad\""]),
        joined(&[
            "CallByName s, \"R\" & \"un\", 1\nSet s = CreateObject(LCase(\"WSCR\" & \"IPT.SH\" & \"ELL\"))",
        ]),
    ];
    for body in bodies {
        let text = format!("Sub AutoOpen()\n{body}\nEnd Sub");
        assert!(fires(&text), "{text}");
    }
}

#[test]
fn programs_started_through_windows_management_or_bracketed_names_fire() {
    let class = joined(&["Win32_", "Process"]);
    let service = joined(&["winmgmts", ":\\\\.\\root\\cimv2"]);
    let bodies = [
        format!(
            "Set w = GetObject(\"{service}\")\nSet p = w.Get(\"{class}\")\np.Create \"a.exe\", Null, Null, i"
        ),
        format!(
            "Set l = CreateObject(\"WbemScripting.SWbemLocator\")\nSet w = l.ConnectServer(\".\", \"root\\cimv2\")\nw.Get(\"{class}\").Create \"a.exe\", Null, Null, i"
        ),
        joined(&["[Sh", "ell] \"notepad\""]),
        joined(&["VBA.[Sh", "ell]! \"notepad\""]).replace('!', ""),
    ];
    for body in bodies {
        let text = format!("Sub AutoOpen()\n{body}\nEnd Sub");
        assert!(fires(&text), "{text}");
    }
    for harmless in [
        format!(
            "Set w = GetObject(\"{service}\")\nFor Each p In w.ExecQuery(\"Select * from {class}\")\nMsgBox p.Name\nNext"
        ),
        "x = [A1] + [Total]\n[A1:B2].Font.Bold = True".to_owned(),
    ] {
        let text = format!("Sub AutoOpen()\n{harmless}\nEnd Sub");
        assert!(!fires(&text), "{text}");
    }
}

#[test]
fn harmless_macros_stay_quiet() {
    let risky = start_program();
    let bodies = [
        "Private Sub Workbook_Open()\r\n  Worksheets(1).Range(\"A1:C9\").Font.Bold = True\r\n  Columns(\"A\").AutoFit\r\nEnd Sub".to_owned(),
        "Sub AutoOpen()\nMsgBox \"Welcome to the shell collection\"\nEnd Sub".to_owned(),
        format!("Sub RunReport()\n{risky}\nEnd Sub"),
        format!("Sub AutoOpen()\n' {risky}\nRem {risky}\nMsgBox \"Hello\"\nEnd Sub"),
        format!(
            "Sub AutoOpen()\nMsgBox \"{}\"\nEnd Sub",
            risky.replace('"', "\"\"")
        ),
        "Sub Document_Open()\nSet d = CreateObject(\"Scripting.Dictionary\")\nd.Add 1, 2\nEnd Sub".to_owned(),
        "Sub Workbook_Open()\nDim ShellCount As Long\nShellCount = 4\nRange(\"A1\").Value = ShellCount\nEnd Sub".to_owned(),
        "Sub Workbook_Open()\nActiveWorkbook.Save\nApplication.StatusBar = \"Ready\"\nEnd Sub".to_owned(),
    ];
    for body in bodies {
        let analysis = analyze_macro(&body);
        assert!(
            analysis.findings.is_empty(),
            "{body}\n{}",
            proof_text(&analysis.findings, SignalId::MacroAutorun)
        );
        assert_eq!(analysis.details.macros.len(), 1);
    }
}

#[test]
fn an_entry_point_and_a_call_in_different_modules_fire_together() {
    let analysis = office(&macro_document(&[
        module("ThisDocument", "Sub Document_Open()\nHelper\nEnd Sub"),
        module(
            "Module1",
            format!("Sub Helper()\n{}\nEnd Sub", start_program()),
        ),
    ]));
    let proof = proof_text(&analysis.findings, SignalId::MacroAutorun);
    assert!(proof.contains("ThisDocument:1:"), "{proof}");
    assert!(proof.contains("Module1:2:"), "{proof}");
}

#[test]
fn a_ribbon_callback_counts_as_an_entry_point() {
    let ribbon = |callback: &str| {
        Package::macro_word("")
            .file(
                "customUI/customUI.xml",
                format!("<customUI xmlns=\"urn:ui\" {callback}/>"),
            )
            .part(
                "word/vbaProject.bin",
                "application/vnd.ms-office.vbaProject",
                project(&[module(
                    "Module1",
                    format!("Sub Prepare(ribbon)\n{}\nEnd Sub", start_program()),
                )]),
            )
            .build()
    };
    let fired = office(&ribbon("onLoad=\"Prepare\""));
    assert_eq!(signals(&fired.findings), [SignalId::MacroAutorun]);
    assert!(office(&ribbon("")).findings.is_empty());
}

#[test]
fn old_binary_formats_are_read_too() {
    let modules = [module(
        "ThisDocument",
        format!("Sub Document_Open()\n{}\nEnd Sub", start_program()),
    )];
    for (storage, stream, application) in [
        ("/Macros", "/WordDocument", OfficeApplication::Word),
        ("/_VBA_PROJECT_CUR", "/Workbook", OfficeApplication::Excel),
    ] {
        let mut streams = project_streams(storage, &modules);
        streams.push((stream.to_owned(), vec![0; 64]));
        let streams: Vec<_> = streams
            .iter()
            .map(|(path, content)| (path.as_str(), content.as_slice()))
            .collect();
        let analysis = office(&compound(&streams));
        assert_eq!(analysis.details.application, application);
        assert_eq!(signals(&analysis.findings), [SignalId::MacroAutorun]);
    }

    let slides = compound(&[
        ("/PowerPoint Document", &stored_object(&project(&modules))),
        ("/Current User", &slides::current_user(false)),
    ]);
    let analysis = office(&slides);
    assert_eq!(analysis.details.application, OfficeApplication::Powerpoint);
    assert_eq!(signals(&analysis.findings), [SignalId::MacroAutorun]);
}

#[test]
fn macro_source_is_returned_whole_as_a_part_and_shortened_in_the_details() {
    let long = format!("Sub Tidy()\n{}End Sub\n", "x = x + 1\n".repeat(25_000));
    let analysis = analyze_macro(&long);
    let shown = &analysis.details.macros[0];
    assert_eq!(shown.source.chars().count(), 200_000);
    assert!(shown.truncated);
    let kept = part(&analysis.parts, "macro source");
    assert!(kept.len() >= long.len());
}

fn macro_sheet(name: &str, formula: &str) -> Vec<u8> {
    Package::excel(&format!(
        "<definedNames><definedName name=\"{name}\">Macro1!$A$1</definedName></definedNames>"
    ))
    .part(
        "xl/macrosheets/sheet1.xml",
        "application/vnd.ms-excel.macrosheet+xml",
        format!(
            "<xm:macrosheet xmlns:xm=\"urn:xm\"><sheetData><row r=\"1\"><c r=\"A1\"><f>{}</f></c></row></sheetData></xm:macrosheet>",
            formula.replace('&', "&amp;").replace('"', "&quot;")
        ),
    )
    .build()
}

#[test]
fn excel_4_macro_sheets_fire_when_they_start_by_themselves_and_run_a_program() {
    let formula = joined(&["EX", "EC(\"ca\"&CHAR(108)&\"c.exe\")"]);
    let analysis = office(&macro_sheet("_xlnm.Auto_Open", &formula));
    let proof = proof_text(&analysis.findings, SignalId::MacroAutorun);
    assert!(proof.contains(&formula), "{proof}");
    assert_eq!(analysis.details.macros.len(), 1);

    assert!(office(&macro_sheet("Totals", &formula)).findings.is_empty());
    assert!(
        office(&macro_sheet("_xlnm.Auto_Open", "ALERT(\"Hello\")"))
            .findings
            .is_empty()
    );
}

#[test]
fn excel_4_macro_sheets_in_the_binary_format_are_read() {
    let cell = |function| Cell {
        row: 0,
        column: 0,
        tokens: [text_token("calc.exe"), call_token(function, 1)].concat(),
    };
    let book = |name, function| {
        compound(&[("/Workbook", &excel::macro_workbook(name, &[cell(function)]))])
    };
    let fired = office(&book(Some(built_in_name(1)), EXEC));
    let proof = proof_text(&fired.findings, SignalId::MacroAutorun);
    assert!(proof.contains("(\"calc.exe\")"), "{proof}");
    assert!(proof.contains("Macro1"), "{proof}");

    assert!(office(&book(None, EXEC)).findings.is_empty());
    assert!(
        office(&book(Some(built_in_name(1)), 0x0076))
            .findings
            .is_empty()
    );
}

#[test]
fn sources_match_an_independent_reader() {
    let varied: String = (0..1_500)
        .map(|index| format!("Value{index} = Value{} * {}\r\n", index / 3, index * 7_919))
        .collect();
    let modules = [
        module("ThisDocument", "Sub Tidy()\r\nEnd Sub\r\n"),
        module("Module1", varied.clone()),
        module("Module2", "x = x + 1\r\n".repeat(3_000)),
    ];
    let raw = project(&modules);
    let reference = ovba::open_project(raw).unwrap();
    let analysis = office(&macro_document(&modules));
    assert_eq!(analysis.details.macros.len(), 3);
    for shown in &analysis.details.macros {
        let expected = reference.module_source(&shown.name).unwrap();
        assert!(shown.source == expected, "{}", shown.name);
    }
    assert!(
        analysis
            .details
            .macros
            .iter()
            .any(|shown| shown.source == varied)
    );
}
