#[allow(dead_code)]
#[path = "../../documents/tests/documents/fixtures/package.rs"]
mod package;
#[allow(dead_code)]
#[path = "../../documents/tests/documents/fixtures/pdf.rs"]
mod pdf;
mod support;

use engine::RulePack;
use package::Package;
use pdf::Pdf;
use report::{Gap, Report, SignalId};
use support::pe::{Builder, DATA};
use support::{has_signal, pack, rule_file, scan, scan_with};

const MEGABYTE: usize = 1 << 20;
const PAGE: usize = 0x1000;
const HEADER: usize = 0x80;
const OPTIONAL: usize = HEADER + 24;
const TABLE: usize = 0x2000;
const LIST: usize = 0x400;
const LONG_LIST: usize = 16_000;

fn one_rule(text: &str) -> RulePack {
    pack(&[rule_file("s", text)], &[("s/Found", "suspicious")])
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn program_with_delayed_imports(libraries: usize, base: u64) -> Vec<u8> {
    let list = LIST;
    let entries = LONG_LIST;
    let name = list + entries * 8 + 16;
    let start = name + 0x40;
    let mut table = vec![0; start + (libraries + 1) * 32];
    let absolute = |offset: usize| u32::try_from(base).unwrap_or(0) + (TABLE + offset) as u32;
    for entry in 0..entries {
        table[list + entry * 8..list + entry * 8 + 8]
            .copy_from_slice(&0x7fff_fff0_u64.to_le_bytes());
    }
    table[name..name + 11].copy_from_slice(b"library.dll");
    for library in 0..libraries {
        let at = start + library * 32;
        put(&mut table, at + 4, absolute(name));
        put(&mut table, at + 12, absolute(list) + library as u32 * 8);
        put(&mut table, at + 16, absolute(list) + library as u32 * 8);
    }
    let size = table.len() as u32;
    let mut program = Builder::default().section(".didat", table, DATA).build();
    let delayed = OPTIONAL + 112 + 13 * 8;
    put(&mut program, delayed, (TABLE + start) as u32);
    put(&mut program, delayed + 4, size);
    program[OPTIONAL + 24..OPTIONAL + 32].copy_from_slice(&base.to_le_bytes());
    program
}

fn program_with_long_names(entries: usize) -> Vec<u8> {
    let name = LIST + entries * 8 + 16;
    let mut table = vec![0; name + 1_100];
    for entry in 0..entries {
        let address = (TABLE + name + 2) as u64;
        table[LIST + entry * 8..LIST + entry * 8 + 8].copy_from_slice(&address.to_le_bytes());
    }
    table[name + 4..name + 1_004].fill(b'a');
    for library in 0..8 {
        let at = library * 20;
        put(&mut table, at, (TABLE + LIST) as u32);
        put(&mut table, at + 12, (TABLE + name + 4) as u32);
        put(&mut table, at + 16, (TABLE + LIST) as u32);
    }
    let size = table.len() as u32;
    let mut program = Builder::default().section(".idata", table, DATA).build();
    put(&mut program, OPTIONAL + 112 + 8, TABLE as u32);
    put(&mut program, OPTIONAL + 112 + 12, size);
    program
}

#[test]
fn delayed_imports_with_absolute_addresses_are_counted() {
    let report = scan("a.exe", &program_with_delayed_imports(2_000, 0x40_0000));
    assert_eq!(report.gaps, [Gap::Damaged]);
    let few = scan("a.exe", &program_with_delayed_imports(3, 0x40_0000));
    assert_eq!(few.gaps, []);
}

#[test]
fn long_import_names_in_many_embedded_programs_share_one_allowance() {
    let rules = one_rule("import \"pe\" rule Found { condition: pe.number_of_imports > 100000 }");
    let program = program_with_long_names(4_000);
    let letter = (0..20).fold(Package::word(""), |file, index| {
        let mut program = program.clone();
        program.push(index);
        file.file(&format!("word/embeddings/{index}.bin"), program)
    });
    let report = scan_with("letter.docx", &letter.build(), Some(&rules));
    assert_eq!(report.gaps, [Gap::UnpackingStopped]);
}

fn size(report: &Report) -> usize {
    serde_json::to_string(report).expect("a report").len()
}

#[test]
fn shared_names_do_not_blow_up_the_report() {
    let long: &'static str = "\u{1}".repeat(1_000).leak();
    let exporting = Builder {
        export_slots: vec![Some(long); 8_000],
        ..Builder::default()
    };
    let report = scan("a.dll", &exporting.build());
    assert!(size(&report) < 12 * MEGABYTE, "{}", size(&report));
    assert!(report.pe.expect("a program").exports_truncated);

    let report = scan("a.exe", &program_with_long_names(4_000));
    assert!(size(&report) < 12 * MEGABYTE, "{}", size(&report));
    assert_eq!(report.gaps, [Gap::Damaged]);
}

fn pages(count: usize) -> Vec<u8> {
    let page: Vec<u8> = (0..PAGE)
        .scan(7_u32, |state, _| {
            *state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            Some((*state >> 16) as u8 | 1)
        })
        .collect();
    page.repeat(count)
}

#[test]
fn repeated_pages_do_not_hide_what_a_program_exports() {
    let program = Builder {
        export_slots: vec![Some("GrabEverything")],
        ..Builder::default()
    };
    let mut table_only = program.build();
    let rules = one_rule("import \"pe\" rule Found { condition: pe.exports(\"GrabEverything\") }");
    let found = |bytes: &[u8]| {
        has_signal(
            &scan_with("a.dll", bytes, Some(&rules)),
            SignalId::RuleSuspicious,
        )
    };
    assert!(found(&table_only));

    let section = OPTIONAL + 240 + 40;
    let raw = u32::from_le_bytes(table_only[section + 20..section + 24].try_into().unwrap());
    let table = table_only.split_off(raw as usize);
    let mut page = pages(1);
    page[..table.len()].copy_from_slice(&table);
    table_only.extend(page.repeat(512));
    put(&mut table_only, section + 8, (512 * PAGE) as u32);
    put(&mut table_only, section + 16, (512 * PAGE) as u32);
    put(&mut table_only, OPTIONAL + 112, (TABLE + 200 * PAGE) as u32);
    assert!(found(&table_only));
}

#[test]
fn repeated_data_does_not_hide_the_start_of_a_program() {
    let rules = one_rule(
        "rule Found { condition: uint32(uint32(0x3c)) == 0x4550 and uint16(uint32(0x3c) + 4) == 0x8664 }",
    );
    let small = Builder::default().build();
    let mut page = pages(1);
    page[..0x380].copy_from_slice(&small[HEADER..HEADER + 0x380]);
    let mut moved = page.repeat(512);
    moved[..HEADER].copy_from_slice(&small[..HEADER]);
    put(&mut moved, 0x3c, MEGABYTE as u32);
    let report = scan_with("a.exe", &moved, Some(&rules));
    assert!(has_signal(&report, SignalId::RuleSuspicious));
}

#[test]
fn many_parts_full_of_one_word_are_read_whole() {
    let rules = one_rule("rule Found { strings: $a = \"get_\" condition: #a > 3 }");
    let letter = (0..40).fold(Package::word(""), |file, index| {
        file.file(
            &format!("word/embeddings/{index}.bin"),
            [&b"get_".repeat(200_000)[..], &[index]].concat(),
        )
    });
    let report = scan_with("letter.docx", &letter.build(), Some(&rules));
    assert!(has_signal(&report, SignalId::RuleSuspicious));
    assert_eq!(report.gaps, []);
}

#[test]
fn a_letter_with_three_hundred_charts_is_read_whole() {
    let rules = one_rule("rule Found { strings: $a = \"marker\" condition: $a }");
    let letter = (0..300).fold(Package::word(""), |file, index| {
        let workbook = Package::excel("")
            .file("xl/worksheets/sheet1.xml", format!("<c>{index}</c>"))
            .build();
        file.part(
            &format!("word/embeddings/sheet{index}.xlsx"),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            workbook,
        )
    });
    assert_eq!(
        scan_with("letter.docx", &letter.build(), Some(&rules)).gaps,
        []
    );
}

#[test]
fn page_content_reaches_the_rules_but_not_the_strings() {
    let rules = one_rule("rule Found { strings: $a = \"hidden page words\" condition: $a }");
    let file = Pdf::with_catalog("")
        .page("/Contents 4 0 R")
        .packed_stream(4, "", b"BT (hidden page words) Tj ET")
        .build();
    let report = scan_with("a.pdf", &file, Some(&rules));
    assert!(has_signal(&report, SignalId::RuleSuspicious));
    let shows = report
        .strings
        .kept
        .iter()
        .any(|kept| kept.text.contains("hidden page words"));
    assert!(!shows);
}
