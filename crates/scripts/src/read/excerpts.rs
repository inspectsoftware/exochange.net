use crate::budget::Budget;
use regex::bytes::{Regex, RegexBuilder};
use report::Format;
use std::borrow::Cow;
use std::sync::LazyLock;

const MAX_BYTES_READ: usize = 16_000_000;
const HEAD: usize = 512 * 1024;
const TAIL: usize = 512 * 1024;
const BEFORE_KEYWORD: usize = 1_024;
const AFTER_KEYWORD: usize = 3_072;
const LONG_RUN: usize = 512;
const MAX_LONG_RUN: usize = 1_000_000;

static KEYWORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"powershell|pwsh|invoke-|\biex\b|download|webclient|webrequest|frombase64|wscript|cscript|createobject|activexobject|xmlhttp|adodb|scriptblock|\.load\(|start-process|\bcmd\b|\beval\b|\bexecute|mshta|msiexec|\bcurl\b|\biwr\b|\birm\b|\bwget\b|rundll32|regsvr32|certutil|bitsadmin|schtasks|scheduledtask|virtualalloc|createremotethread|amsi|child_process|savetofile|gzipstream|deflatestream|unescape|fromcharcode|\batob\b|set-alias|mppreference|vssadmin|shadowcopy|bcdedit|currentversion.{1,2}run|new-service|wallet\.dat|login data|getasynckeystate|copyfromscreen",
    )
    .case_insensitive(true)
    .unicode(false)
    .build()
    .ok()
});

pub struct Excerpts<'t> {
    pub text: Cow<'t, str>,
    pub starts: Vec<(usize, usize)>,
}

impl<'t> Excerpts<'t> {
    pub fn of(text: &'t str, format: Format, budget: &Budget) -> Self {
        if text.len() <= MAX_BYTES_READ {
            return Self {
                text: Cow::Borrowed(text),
                starts: Vec::new(),
            };
        }
        let mut excerpt = String::with_capacity(MAX_BYTES_READ);
        let mut starts = Vec::new();
        let mut previous = (0, 0);
        for (start, end) in regions(text, budget) {
            let last_line = text
                .get(previous.0..previous.1)
                .and_then(|read| read.rfind('\n'))
                .map_or(previous.0, |line| previous.0 + line);
            let skipped = text.get(last_line..start).unwrap_or("");
            if start > previous.1 && !is_remarks_only(skipped, format) {
                budget.stop();
            }
            previous = (start, end);
            starts.push((excerpt.len(), start));
            excerpt.push_str(text.get(start..end).unwrap_or(""));
            excerpt.push('\n');
        }
        Self {
            text: Cow::Owned(excerpt),
            starts,
        }
    }
}

fn is_remarks_only(skipped: &str, format: Format) -> bool {
    let (mark, end_of_block) = match format {
        Format::Powershell => ("#", "#>"),
        Format::Javascript => ("//", "*/"),
        Format::Vbscript => ("'", "\u{2028}"),
        Format::Batch => ("::", "\u{2028}"),
        _ => return false,
    };
    skipped.split(['\n', '\r']).all(|line| {
        let line = line.trim_start();
        line.is_empty()
            || (line.starts_with(mark)
                && !line.contains(end_of_block)
                && !line.contains(['\u{2028}', '\u{2029}']))
    })
}

pub fn original_position(starts: &[(usize, usize)], at: usize) -> usize {
    starts
        .partition_point(|(excerpt, _)| *excerpt <= at)
        .checked_sub(1)
        .and_then(|index| starts.get(index))
        .map_or(at, |(excerpt, original)| original + (at - excerpt))
}

fn long_runs(bytes: &[u8]) -> Vec<(usize, usize)> {
    let is_encoded = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=');
    let mut runs = Vec::new();
    let mut at = LONG_RUN - 1;
    let mut searched_until = 0;
    while let Some(byte) = bytes.get(at) {
        if !is_encoded(byte) {
            searched_until = at + 1;
            at += LONG_RUN;
            continue;
        }
        let before = bytes.get(searched_until..at).unwrap_or_default();
        let letters_before = before
            .iter()
            .rev()
            .take_while(|byte| is_encoded(byte))
            .count();
        let after = bytes.get(at..).unwrap_or_default();
        let letters_after = after.iter().take_while(|byte| is_encoded(byte)).count();
        let (start, end) = (at - letters_before, at + letters_after);
        if end - start >= LONG_RUN {
            runs.push((start, end.min(start + MAX_LONG_RUN)));
        }
        searched_until = end;
        at = end + LONG_RUN;
    }
    runs
}

fn regions(text: &str, budget: &Budget) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let tail_start = bytes.len().saturating_sub(TAIL);
    let mut room = MAX_BYTES_READ - HEAD - TAIL;
    let mut wanted = vec![(0, HEAD), (tail_start, bytes.len())];
    let keywords = KEYWORDS.iter().flat_map(|keywords| {
        keywords
            .find_iter(bytes)
            .map(|found| (found.start(), found.end()))
    });
    let mut covered_until = HEAD;
    let mut want = |start: usize, end: usize, covered_until: usize| {
        let start = start.saturating_sub(BEFORE_KEYWORD).max(covered_until);
        let end = (end + AFTER_KEYWORD).min(tail_start);
        let size = end.saturating_sub(start);
        if size > room {
            budget.stop();
        }
        if size == 0 || size > room {
            return covered_until;
        }
        room -= size;
        wanted.push((start, end));
        end
    };
    for (start, end) in keywords {
        covered_until = want(start, end, covered_until);
    }
    for (start, end) in long_runs(bytes) {
        want(start, end, HEAD);
    }
    merge(text, wanted)
}

fn merge(text: &str, mut wanted: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    wanted.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in wanted {
        let start = ceil_char_boundary(text, start);
        let end = ceil_char_boundary(text, end);
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => *last_end = end.max(*last_end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn ceil_char_boundary(text: &str, mut at: usize) -> usize {
    while at < text.len() && !text.is_char_boundary(at) {
        at += 1;
    }
    at.min(text.len())
}
