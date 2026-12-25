use crate::bytes::clip;
use regex::Regex;
use report::IndicatorKind;
use std::sync::LazyLock;

const SHORTEST_PATH: usize = 6;
const LONGEST_PATH: usize = 400;

static REGISTRY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC):?|SOFTWARE|SYSTEM\\{1,2}(?:CurrentControlSet|ControlSet\d{3}))\\[^\x00-\x1f"'<>|*?]+"#,
    )
    .ok()
});
static PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:\b[a-z]:\\{1,2}|%[a-z_()0-9]{2,40}%\\{1,2}|\\\\(?:[.?]|[a-z0-9][a-z0-9._-]{2,63})\\)[^\x00-\x1f"'<>|*?:]+"#,
    )
    .ok()
});
static PROGRAM_END: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|com|scr|msi|txt|dat|tmp|log|lnk)[\s,;)]")
        .ok()
});

pub fn find(text: &str, keep: &mut dyn FnMut(IndicatorKind, String)) {
    if !text.contains('\\') {
        return;
    }
    for (kind, pattern) in [
        (IndicatorKind::RegistryKey, &REGISTRY),
        (IndicatorKind::FilePath, &PATH),
    ] {
        let hits = pattern
            .as_ref()
            .into_iter()
            .flat_map(|pattern| pattern.find_iter(text));
        for hit in hits {
            let value = tidy(clip(hit.as_str(), LONGEST_PATH));
            if value.len() >= SHORTEST_PATH && !continues_a_path(text, hit.start()) {
                keep(kind, value);
            }
        }
    }
}

fn continues_a_path(text: &str, start: usize) -> bool {
    let is_share = text.get(start..).is_some_and(|path| path.starts_with('\\'));
    text.get(..start)
        .and_then(|before| before.chars().next_back())
        .is_some_and(|c| matches!(c, '\\' | '/') || (is_share && !is_separator(c)))
}

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '=' | ',' | ';' | '(' | '[' | '<' | '>' | '|'
        )
}

fn tidy(found: &str) -> String {
    let end = PROGRAM_END
        .as_ref()
        .and_then(|pattern| pattern.find(found))
        .map_or(found.len(), |end| end.end() - 1);
    let found = found.get(..end).unwrap_or(found);
    let is_share = found.starts_with("\\\\");
    let single = found.replace("\\\\", "\\");
    let trimmed = single.trim_end_matches([' ', ',', ';', ')', '.', '\t']);
    let trimmed = if trimmed.contains('[') {
        trimmed
    } else {
        trimmed.trim_end_matches(']')
    };
    if is_share {
        format!("\\{trimmed}")
    } else {
        trimmed.to_owned()
    }
}
