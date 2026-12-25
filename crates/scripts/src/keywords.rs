use regex::bytes::{Regex, RegexBuilder};
use std::sync::LazyLock;

const INSPECTED_BYTES: usize = 64 * 1024;
const MAX_KEYWORDS: usize = 32;
const MIN_SPLIT_KEYWORD: usize = 6;
const LONGEST_KEYWORD: usize = 24;

static KEYWORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"powershell|pwsh|invoke-?\w*expression|\biex\b|downloadstring|downloadfile|downloaddata|webclient|webrequest|frombase64|wscript|cscript|shell\.application|createobject|activexobject|xmlhttp|adodb|scriptblock|reflection|\bassembly\b|start-process|\bcmd\b|http|\beval\b|\bexecute\b|executeglobal|mshta|msiexec|\bcurl\b|rundll32|regsvr32|certutil|bitsadmin|schtasks|virtualalloc|amsi|filesystemobject|child_process|savetofile|\.exe\b|comspec|memorystream|gzipstream|deflatestream",
    )
    .case_insensitive(true)
    .unicode(false)
    .build()
    .ok()
});

fn beginning(text: &str) -> &str {
    let mut end = text.len().min(INSPECTED_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

pub fn contains(text: &str) -> bool {
    KEYWORDS
        .as_ref()
        .is_some_and(|keywords| keywords.is_match(beginning(text).as_bytes()))
}

pub fn reveals<'t>(result: &str, sources: impl Iterator<Item = &'t str> + Clone) -> bool {
    let Some(keywords) = KEYWORDS.as_ref() else {
        return false;
    };
    let mut found = keywords
        .find_iter(beginning(result).as_bytes())
        .take(MAX_KEYWORDS);
    let mut lowered_sources: Option<Vec<String>> = None;
    found.any(|keyword| {
        let lowered = lowered_sources.get_or_insert_with(|| {
            sources
                .clone()
                .map(|source| beginning(source).to_ascii_lowercase())
                .collect()
        });
        let keyword = String::from_utf8_lossy(keyword.as_bytes()).to_ascii_lowercase();
        !lowered.iter().any(|source| source.contains(&keyword))
    })
}

pub fn split_across(left: &str, right: &str) -> Option<usize> {
    let joins_letters = left.ends_with(|last: char| last.is_ascii_alphabetic())
        && right.starts_with(|first: char| first.is_ascii_alphabetic() || first == '-');
    if !joins_letters {
        return None;
    }
    let tail = left
        .char_indices()
        .rev()
        .take(LONGEST_KEYWORD)
        .last()
        .and_then(|(start, _)| left.get(start..))?;
    let head: String = right.chars().take(LONGEST_KEYWORD).collect();
    let seam = format!("{tail}{head}");
    let is_whole_word = left.len() + right.len() <= MIN_SPLIT_KEYWORD;
    KEYWORDS
        .as_ref()?
        .find_iter(seam.as_bytes())
        .find(|keyword| {
            keyword.start() < tail.len()
                && keyword.end() > tail.len()
                && (keyword.len() >= MIN_SPLIT_KEYWORD || is_whole_word)
        })
        .map(|keyword| keyword.len().max(MIN_SPLIT_KEYWORD))
}
