use engine::{RuleFile, compile, pack_id};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Workplace(PathBuf);

impl Workplace {
    fn new(name: &str) -> Self {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(folder.join("rules")).expect("a folder for the test");
        let rules = RuleFile {
            namespace: "s".into(),
            path: "s.yar".into(),
            text: "rule Marked { strings: $a = \"marker\" condition: $a }
                   rule Everything { condition: true }"
                .into(),
        };
        let pack = compile(&[rules]).expect("rules compile").pack;
        let entry = |grade: &str| json!({ "author": "A", "licence": "MIT", "url": "https://rules.example", "grade": grade });
        let catalog = json!({
            "id": pack_id(&pack),
            "rules": { "s/Marked": entry("suspicious"), "s/Everything": entry("ungraded") },
        });
        fs::write(folder.join("rules/rules.bin"), pack).expect("write the pack");
        fs::write(folder.join("rules/catalog.json"), catalog.to_string()).expect("write catalog");
        Self(folder)
    }

    fn file(&self, name: &str, content: &str) -> &Self {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create folder");
        fs::write(path, content).expect("write file");
        self
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_exoscan"))
            .args(["--rules", &self.path("rules")])
            .args(arguments)
            .output()
            .expect("exoscan starts")
    }

    fn lines(&self, arguments: &[&str]) -> Vec<Value> {
        let output = self.run(arguments);
        assert!(output.status.success(), "{output:?}");
        read_lines(&output.stdout)
    }
}

fn read_lines(text: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(text)
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect()
}

fn names(summaries: &[Value]) -> Vec<String> {
    let mut names: Vec<String> = summaries
        .iter()
        .filter_map(|summary| Path::new(summary["path"].as_str()?).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn one_file_gives_its_whole_report() {
    let place = Workplace::new("one-file");
    place.file("a.txt", "a marker");
    let reports = place.lines(&[&place.path("a.txt")]);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["schema"], 1);
    assert_eq!(reports[0]["file"]["name"], "a.txt");
    assert_eq!(
        reports[0]["hashes"]["sha1"],
        "1d138ee70c40a571f53900806384a5c9f9d176ea"
    );
    assert_eq!(reports[0]["stages"]["strings"], "done");
}

#[test]
fn a_folder_gives_a_short_line_per_file() {
    let place = Workplace::new("folder");
    place
        .file("files/a.txt", "a marker")
        .file("files/deep/er/b.txt", "nothing")
        .file("files/large.txt", &"x".repeat(2_000));
    let summaries = place.lines(&[
        "--jsonl",
        "--max-bytes",
        "1000",
        "--reports",
        &place.path("reports.jsonl"),
        "--folder",
        &place.path("files"),
    ]);
    assert_eq!(names(&summaries), ["a.txt", "b.txt"]);
    let marked = summaries
        .iter()
        .find(|summary| summary["graded"] == json!(["s/Marked"]))
        .expect("the marked file");
    assert_eq!(marked["size"], 8);
    assert_eq!(marked["format"], "text");
    assert_eq!(marked["signals"], json!(["rule-suspicious"]));
    assert_eq!(marked["ungraded"], json!(["s/Everything"]));
    assert_eq!(marked["gaps"], json!(["unsupported"]));
    assert_eq!(marked["stages"]["rules"], "done");
    assert!(marked["milliseconds"].is_u64());

    let reports = fs::read(place.path("reports.jsonl")).expect("the reports");
    let reports = read_lines(&reports);
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|report| report["schema"] == 1));
}

#[test]
fn a_limit_is_shared_by_the_folders() {
    let place = Workplace::new("limit");
    for index in 0..5 {
        place
            .file(&format!("one/a{index}.txt"), "text")
            .file(&format!("two/b{index}.txt"), "text");
    }
    let summaries = place.lines(&[
        "--jsonl",
        "--limit",
        "4",
        "--folder",
        &place.path("one"),
        "--folder",
        &place.path("two"),
    ]);
    assert_eq!(names(&summaries), ["a0.txt", "a1.txt", "b0.txt", "b1.txt"]);
}

#[test]
fn a_file_that_takes_too_long_does_not_end_the_scan() {
    let place = Workplace::new("slow");
    let text = "a marker and more text\n".repeat(200_000);
    place
        .file("files/a.txt", &text)
        .file("files/b.txt", &text)
        .file("files/c.txt", &text);
    let output = place.run(&["--seconds", "0", "--folder", &place.path("files")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let messages = String::from_utf8_lossy(&output.stderr);
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert!(messages.contains(name), "{messages}");
    }
    assert!(messages.contains("0 scanned"), "{messages}");
    assert!(messages.contains("3 out of time"), "{messages}");
}

#[cfg(windows)]
#[test]
fn links_and_locked_files_are_skipped() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let place = Workplace::new("skipped");
    place
        .file("files/open.txt", "text")
        .file("files/locked.txt", "text")
        .file("elsewhere/linked.txt", "text");
    let linked = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args(["files/link", "elsewhere"].map(|name| place.path(name).replace('/', "\\")))
        .output()
        .expect("make a link");
    assert!(linked.status.success(), "{linked:?}");
    let locked = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(place.path("files/locked.txt"))
        .expect("lock a file");

    let summaries = place.lines(&["--jsonl", "--folder", &place.path("files")]);
    drop(locked);
    assert_eq!(names(&summaries), ["open.txt"]);
}

#[test]
fn a_missing_file_or_pack_is_an_error() {
    let place = Workplace::new("missing");
    assert_eq!(place.run(&[&place.path("none.txt")]).status.code(), Some(1));
    assert_eq!(place.run(&["--folder"]).status.code(), Some(2));
    assert_eq!(place.run(&[]).status.code(), Some(2));
    fs::remove_file(place.path("rules/rules.bin")).expect("remove the pack");
    place.file("a.txt", "text");
    assert_eq!(place.run(&[&place.path("a.txt")]).status.code(), Some(1));
}
