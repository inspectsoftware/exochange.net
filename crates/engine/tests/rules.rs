mod support;

use engine::{PackError, RuleFile, RulePack, compile, pack_id};
use report::{Format, Grade, Proof, SignalId, StageState};
use support::pe::{Builder, DATA};
use support::{catalog, has_signal, pack, rule_file, scan_with};

const TWO_RULES: &str = r#"
rule Marker_One { strings: $a = "first marker" condition: $a }
rule Marker_Two { strings: $a = "second marker" $b = { 01 02 ?? 04 } condition: any of them }
"#;

#[test]
fn matches_carry_grade_credit_and_bytes() {
    let rules = pack(
        &[rule_file("test-source", TWO_RULES)],
        &[
            ("test-source/Marker_One", "suspicious"),
            ("test-source/Marker_Two", "malicious"),
        ],
    );
    let marks = b"..first marker..second marker\x01\x02\x03\x04";
    let program = Builder::default()
        .section(".rdata", marks.to_vec(), DATA)
        .build();
    let start = program
        .windows(marks.len())
        .position(|window| window == marks)
        .expect("the marks") as u64;
    let report = scan_with("a.exe", &program, Some(&rules));

    assert_eq!(report.engine.rulepack, rules.id());
    assert_eq!(report.stages.rules, StageState::Done);
    let keys: Vec<_> = report.rules.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(keys, ["test-source/Marker_Two", "test-source/Marker_One"]);
    let worst = &report.rules[0];
    assert_eq!(worst.grade, Grade::Malicious);
    assert_eq!(worst.name, "Marker_Two");
    assert_eq!(worst.source, "test-source");
    assert_eq!(
        (worst.author.as_str(), worst.licence.as_str()),
        ("A. Uthor", "MIT")
    );
    assert_eq!(worst.total, 2);
    let binary = &worst.matches[1];
    assert_eq!(
        (binary.pattern.as_str(), binary.offset, binary.length),
        ("$b", start + 29, 4)
    );
    assert_eq!(
        (binary.hex.as_str(), binary.text.as_str()),
        ("01020304", "....")
    );

    assert!(has_signal(&report, SignalId::RuleMalicious));
    assert!(has_signal(&report, SignalId::RuleSuspicious));
    assert!(report.evidence.iter().any(|e| e.proof
        == Proof::Rule {
            rule: "test-source/Marker_Two".into()
        }));
}

#[test]
fn ungraded_rules_are_listed_without_a_signal() {
    let rules = pack(
        &[rule_file("s", "rule Any { condition: filesize > 0 }")],
        &[("s/Any", "ungraded")],
    );
    let report = scan_with("a.bin", b"content", Some(&rules));
    assert_eq!(report.rules.len(), 1);
    assert_eq!(report.rules[0].total, 0);
    assert!(report.signals.is_empty());
}

#[test]
fn kept_matches_are_capped_and_the_total_is_not() {
    let source = r#"rule Many { strings: $a = "ab" $b = "xyz" condition: any of them }"#;
    let rules = pack(&[rule_file("s", source)], &[("s/Many", "ungraded")]);
    let bytes = ["ab".repeat(500), "xyz".to_owned()].concat();
    let report = scan_with("a.bin", bytes.as_bytes(), Some(&rules));
    let found = &report.rules[0];
    assert_eq!(found.total, 501);
    assert!(found.matches.len() <= 100);
    assert!(found.matches.iter().any(|m| m.pattern == "$b"));
}

#[test]
fn long_matches_show_at_most_64_bytes() {
    let source = r#"rule Long { strings: $a = /q{100,200}/ condition: $a }"#;
    let rules = pack(&[rule_file("s", source)], &[("s/Long", "ungraded")]);
    let report = scan_with("a.bin", "q".repeat(150).as_bytes(), Some(&rules));
    let found = &report.rules[0].matches[0];
    assert!(found.length >= 100);
    assert_eq!((found.hex.len(), found.text.len()), (128, 64));
}

#[test]
fn a_broken_rule_does_not_take_its_file_down() {
    let source = r#"
import "pe"
rule Good_Before { condition: true }
rule Unknown_Name { condition: no_such_thing }
rule Broken_Syntax { strings: $a = "x" condition: $a and and }
rule Unused_Pattern { strings: $a = "x" condition: true }
rule Good_After { condition: pe.is_pe or true }
"#;
    let files = [
        rule_file("s", source),
        RuleFile {
            namespace: "other".into(),
            path: "other/module.yar".into(),
            text: "import \"no_such_module\"\nrule Alone { condition: true }".into(),
        },
    ];
    let compiled = compile(&files).expect("pack");
    let names: Vec<_> = compiled
        .rejected
        .iter()
        .map(|r| (r.path.as_str(), r.rule.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("other/module.yar", None),
            ("s.yar", Some("Unknown_Name")),
            ("s.yar", Some("Unused_Pattern")),
            ("s.yar", Some("Broken_Syntax")),
        ]
    );
    assert!(compiled.rejected[1].error.contains("no_such_thing"));

    let credits = [
        ("s/Good_Before", "ungraded"),
        ("s/Good_After", "ungraded"),
        ("other/Alone", "ungraded"),
    ];
    let credits = catalog(&pack_id(&compiled.pack), &credits);
    let rules = RulePack::load(&compiled.pack, credits.as_bytes()).expect("pack loads");
    assert_eq!(scan_with("a", b"x", Some(&rules)).rules.len(), 3);
}

#[test]
fn a_pack_and_its_catalog_must_belong_together() {
    let compiled = compile(&[rule_file("s", "rule A { condition: true }")]).expect("pack");
    let id = pack_id(&compiled.pack);
    assert!(matches!(
        RulePack::load(&compiled.pack, catalog("0123456789ab", &[]).as_bytes()),
        Err(PackError::WrongPack { .. })
    ));
    assert!(matches!(
        RulePack::load(&compiled.pack, catalog(&id, &[]).as_bytes()),
        Err(PackError::Uncredited(rule)) if rule == "s/A"
    ));
    assert!(matches!(
        RulePack::load(&compiled.pack, b"{"),
        Err(PackError::Catalog(_))
    ));
    let cut = &compiled.pack[..compiled.pack.len() / 2];
    assert!(matches!(
        RulePack::load(cut, catalog(&pack_id(cut), &[]).as_bytes()),
        Err(PackError::Pack(_))
    ));
}

#[test]
fn each_stage_reports_what_is_known_so_far() {
    use StageState::{Done, Skipped, Waiting};
    let rules = pack(
        &[rule_file("s", "rule A { condition: true }")],
        &[("s/A", "ungraded")],
    );
    let mut seen = Vec::new();
    let mut formats = Vec::new();
    let input = engine::Input {
        name: "a.txt",
        bytes: b"plain text",
        hashes: report::Hashes {
            sha256: "abc".into(),
            ..report::Hashes::default()
        },
    };
    let last = engine::analyze(input, Some(&rules), &mut |report| {
        let s = &report.stages;
        seen.push([s.kind, s.structure, s.rules, s.strings]);
        formats.push((report.file.format, report.hashes.sha256.clone()));
    });
    assert_eq!(
        seen,
        [
            [Done, Waiting, Waiting, Waiting],
            [Done, Skipped, Waiting, Waiting],
            [Done, Skipped, Done, Waiting],
            [Done, Skipped, Done, Done],
        ]
    );
    assert!(
        formats
            .iter()
            .all(|f| *f == (Format::Text, "abc".to_owned()))
    );
    assert_eq!(last.rules.len(), 1);

    let without = scan_with("a.txt", b"plain text", None);
    assert_eq!(without.stages.rules, Skipped);
    assert_eq!(without.engine.rulepack, "");
}
