use crate::fixtures::fires;
use scripts::{analyze, decode_text, identify};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const EXTENSIONS: &[&str] = &["ps1", "psm1", "js", "mjs", "cjs", "vbs", "bat", "cmd"];
const MAX_FILE_BYTES: u64 = 30_000_000;
const DEFAULT_ROOTS: &str = "C:/Windows;C:/Program Files";
const DEFAULT_SECONDS: u64 = 60;

#[derive(Default)]
struct Totals {
    files: usize,
    bytes: u64,
    unreadable: usize,
    binary: usize,
    unidentified: Vec<PathBuf>,
    formats: BTreeMap<String, (usize, PathBuf)>,
    slowest: (Duration, PathBuf),
}

#[test]
#[ignore = "reads the script files of this machine; set SCRIPT_ROOTS and SCRIPT_SECONDS to choose"]
fn scripts_of_this_machine() {
    let roots = std::env::var("SCRIPT_ROOTS").unwrap_or_else(|_| DEFAULT_ROOTS.to_owned());
    let seconds = std::env::var("SCRIPT_SECONDS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or(DEFAULT_SECONDS);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut waiting: Vec<PathBuf> = roots.split(';').map(PathBuf::from).collect();
    let mut totals = Totals::default();
    while let Some(folder) = waiting.pop() {
        if Instant::now() > deadline {
            println!(
                "stopped by the time limit with {} folders left",
                waiting.len() + 1
            );
            break;
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                waiting.push(entry.path());
            } else if kind.is_file() {
                inspect(entry.path(), &mut totals);
            }
        }
    }
    println!(
        "{} files, {} bytes, {} unreadable, {} binary",
        totals.files, totals.bytes, totals.unreadable, totals.binary
    );
    for (label, (count, example)) in &totals.formats {
        println!("{count} {label}, for example {}", example.display());
    }
    println!("slowest: {:?}", totals.slowest);
    println!("{} not identified:", totals.unidentified.len());
    for path in totals.unidentified.iter().take(40) {
        println!("  {}", path.display());
    }
}

fn inspect(path: PathBuf, totals: &mut Totals) {
    let is_script = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()));
    let size = path.metadata().map_or(0, |metadata| metadata.len());
    if !is_script || size > MAX_FILE_BYTES {
        return;
    }
    let Ok(bytes) = std::fs::read(&path) else {
        totals.unreadable += 1;
        return;
    };
    totals.files += 1;
    totals.bytes += size;
    let start = Instant::now();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let Some(text) = decode_text(&bytes) else {
        totals.binary += 1;
        return;
    };
    let Some(format) = identify(name, &text) else {
        totals.unidentified.push(path);
        return;
    };
    let extension = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let guess = identify("", &text);
    for label in [
        Some(format!("{extension} as {format:?}")),
        (guess != Some(format)).then(|| format!("{extension} without a name as {guess:?}")),
    ]
    .into_iter()
    .flatten()
    {
        let counted = totals.formats.entry(label);
        counted.or_insert_with(|| (0, path.clone())).0 += 1;
    }
    let analysis = analyze(format, &text);
    if !analysis.gaps.is_empty() {
        println!("STOPS {format:?} {size} bytes {}", path.display());
    }
    if fires(&analysis) {
        println!("FIRES {format:?} {}", path.display());
        for proof in analysis.findings.iter().flat_map(|finding| &finding.proofs) {
            println!("    {proof:?}");
        }
    }
    if start.elapsed() > totals.slowest.0 {
        totals.slowest = (start.elapsed(), path);
    }
}
