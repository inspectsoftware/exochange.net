use crate::claims::fact;
use report::{Finding, Format, SignalId};
use std::fmt::Write;

const LONGEST_NAME_SHOWN: usize = 300;
const SUSPICIOUS_BLANK_RUN: usize = 8;

const OPENED_WITH_A_CLICK: [&str; 20] = [
    "exe", "scr", "com", "pif", "cpl", "msi", "msp", "bat", "cmd", "ps1", "js", "jse", "vbs",
    "vbe", "wsf", "wsh", "hta", "lnk", "jar", "reg",
];
const DOCUMENT_EXTENSIONS: [&str; 66] = [
    "pdf", "doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt",
    "xltx", "xltm", "ppt", "pptx", "pptm", "pps", "ppsx", "ppsm", "pot", "potx", "potm", "pub",
    "one", "rtf", "odt", "ods", "odp", "epub", "mobi", "djvu", "eml", "msg", "ics", "jpg", "jpeg",
    "jpe", "jfif", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "psd", "mp3", "wav", "flac",
    "m4a", "aac", "ogg", "wma", "mp4", "m4v", "avi", "mkv", "mov", "wmv", "mpg", "mpeg", "webm",
    "3gp", "flv", "avif",
];
const READING_EXTENSIONS: [&str; 2] = ["txt", "csv"];
const DATA_EXTENSIONS: [&str; 9] = [
    "log", "md", "svg", "xml", "htm", "html", "ico", "zip", "rar",
];
const PAGE_AND_ARCHIVE_EXTENSIONS: [&str; 5] = ["htm", "html", "ico", "zip", "rar"];
const MODULE_EXTENSIONS: [&str; 2] = ["js", "jar"];
const MODULE_NAMES: [&str; 12] = [
    "htm", "html", "ico", "zip", "rar", "one", "msg", "pub", "pot", "ics", "eml", "ogg",
];

pub fn inspect(name: &str, format: Format) -> Option<Finding> {
    let content = runnable_kind(format);
    let name = file_name(name);
    let visible: String = name.chars().filter(|c| !is_hidden(*c)).collect();
    let mut extensions = visible
        .trim_end_matches(|c| c == '.' || is_blank(c))
        .rsplit('.')
        .map(|part| part.trim_matches(is_blank).to_lowercase());
    let last = extensions.next();
    let before_last = extensions.next();
    let has_stem = extensions.next().is_some();
    let last = last.filter(|_| before_last.is_some());
    let before_last = before_last.filter(|_| has_stem);

    let is_one_of = |extension: &Option<String>, known: &[&str]| {
        extension
            .as_deref()
            .is_some_and(|extension| known.contains(&extension))
    };
    let runs_with_a_click = is_one_of(&last, &OPENED_WITH_A_CLICK);
    if content.is_none() && !runs_with_a_click {
        return None;
    }
    let poses_as_document = |extension: &Option<String>| {
        is_one_of(extension, &DOCUMENT_EXTENSIONS)
            || (is_program(format) && is_one_of(extension, &READING_EXTENSIONS))
    };
    let poses_as_data = is_program(format) && is_one_of(&last, &DATA_EXTENSIONS);

    let mut tricks = Vec::new();
    let names_a_module =
        is_one_of(&before_last, &MODULE_NAMES) && is_one_of(&last, &MODULE_EXTENSIONS);
    let hides_its_type =
        poses_as_document(&before_last) || is_one_of(&before_last, &PAGE_AND_ARCHIVE_EXTENSIONS);
    if poses_as_document(&last) || poses_as_data {
        tricks.push(fact(
            "The name claims another type",
            format!(".{}", last.as_deref().unwrap_or_default()),
        ));
    }
    if runs_with_a_click && hides_its_type && !names_a_module {
        tricks.push(fact(
            "Two extensions",
            format!(
                ".{}.{}",
                before_last.as_deref().unwrap_or_default(),
                last.as_deref().unwrap_or_default()
            ),
        ));
    }
    if let Some(hidden) = first_misplaced(name) {
        tricks.push(fact("Hidden character in the name", code_point(hidden)));
    }
    if longest_blank_run(&visible) >= SUSPICIOUS_BLANK_RUN {
        tricks.push(fact(
            "Long gap in the name",
            format!("{} spaces in a row", longest_blank_run(&visible)),
        ));
    }
    if tricks.is_empty() {
        return None;
    }
    let mut proofs = vec![fact("File name", reveal(name))];
    proofs.extend(content.map(|content| fact("What the content is", content)));
    proofs.append(&mut tricks);
    Some(Finding {
        signal: SignalId::DisguisedName,
        proofs,
    })
}

fn runnable_kind(format: Format) -> Option<&'static str> {
    match format {
        Format::Exe => Some("Windows program"),
        Format::Dll => Some("Windows library"),
        Format::Driver => Some("Windows driver"),
        Format::Powershell => Some("PowerShell script"),
        Format::Javascript => Some("JavaScript"),
        Format::Vbscript => Some("VBScript"),
        Format::Batch => Some("Windows batch script"),
        Format::Shortcut => Some("Windows shortcut"),
        Format::Msi => Some("Windows installer"),
        _ => None,
    }
}

fn is_program(format: Format) -> bool {
    matches!(format, Format::Exe | Format::Dll | Format::Driver)
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{e0000}'..='\u{e007f}'
    ) || c.is_control()
}

fn is_part_of_some_scripts(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200c}'..='\u{200f}')
}

fn first_misplaced(name: &str) -> Option<char> {
    let mut previous = ' ';
    for c in name.chars() {
        if is_hidden(c) && (previous.is_ascii() || !is_part_of_some_scripts(c)) {
            return Some(c);
        }
        previous = c;
    }
    None
}

fn is_blank(c: char) -> bool {
    c.is_whitespace()
}

fn longest_blank_run(name: &str) -> usize {
    name.split(|c| !is_blank(c))
        .map(|run| run.chars().count())
        .max()
        .unwrap_or_default()
}

fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

fn reveal(name: &str) -> String {
    name.chars()
        .take(LONGEST_NAME_SHOWN)
        .fold(String::new(), |mut shown, c| {
            if is_hidden(c) {
                let _ = write!(shown, "[{}]", code_point(c));
            } else {
                shown.push(c);
            }
            shown
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use report::Proof;

    fn is_disguised(name: &str, format: Format) -> bool {
        inspect(name, format).is_some()
    }

    #[test]
    fn program_posing_as_something_harmless() {
        for name in [
            "invoice.pdf",
            "holiday.JPG",
            "notes.txt",
            "settings.xml",
            "invoice.pdf.exe",
            "photo.png.scr",
            "invoice.pdf .exe",
            "invoice.pdf            .exe",
            "report\u{202e}fdp.exe",
            "re\u{200b}port.exe",
            "photo.jfif",
            "video.wmv",
            "archive.zip",
            "page.html",
            "photo.jfif.exe",
            "page.html.exe",
            "file.zip.exe",
            "mail.eml.exe",
            "message.msg.scr",
            "invoice.pdf.exe.",
            "invoice.pdf.exe ",
            "invoice\u{3000}\u{3000}\u{3000}\u{3000}\u{3000}\u{3000}\u{3000}\u{3000}.exe",
        ] {
            assert!(is_disguised(name, Format::Exe), "{name:?}");
        }
    }

    #[test]
    fn scripts_and_shortcuts_count_as_runnable() {
        assert!(is_disguised("invoice.pdf.js", Format::Javascript));
        assert!(is_disguised("invoice.docx", Format::Powershell));
        assert!(is_disguised("invoice.pdf.lnk", Format::Shortcut));
        assert!(is_disguised("photos.zip.vbs", Format::Vbscript));
    }

    #[test]
    fn a_name_that_runs_with_a_click_is_judged_whatever_the_content() {
        for name in [
            "invoice.pdf.hta",
            "invoice.pdf.wsf",
            "invoice.pdf.jse",
            "invoice.pdf.exe",
            "photo.jpg.jar",
            "report\u{202e}fdp.scr",
            "invoice            .hta",
        ] {
            assert!(is_disguised(name, Format::Unknown), "{name:?}");
        }
        for name in [
            "tool.hta",
            "viewer.html.js",
            "document.one.js",
            "send.msg.js",
            "messages.pot.js",
            "calendar.ics.js",
            "decoder.ogg.js",
            "gulp.pub.js",
            "parse.eml.jar",
            "Iterator.zip.js",
            "library.html.jar",
            "report\u{202e}exe.pdf",
            "invoice.pdf.txt",
            "hta",
        ] {
            assert!(!is_disguised(name, Format::Unknown), "{name:?}");
        }
    }

    #[test]
    fn honest_names_stay_quiet() {
        for name in [
            "report viewer.exe",
            "pdf.exe",
            "pdf viewer 2.1.exe",
            "PortableGit-2.52.0-64-bit.7z.exe",
            "setup",
            "my.company.tool.exe",
            "image.dll",
            "System.Runtime.Serialization.Xml.dll",
            "Convert.Xml.exe",
            "a       b.exe",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}.exe",
            "\u{1f468}\u{200d}\u{1f469}.exe",
            "",
            ".",
        ] {
            assert!(!is_disguised(name, Format::Exe), "{name:?}");
        }
        assert!(!is_disguised("notes.txt", Format::Powershell));
        assert!(!is_disguised("pdf.js", Format::Javascript));
        assert!(!is_disguised("data.csv.js", Format::Javascript));
    }

    #[test]
    fn other_content_is_never_disguised() {
        assert!(!is_disguised("photo.pdf", Format::Image));
        assert!(!is_disguised("\u{202e}name.pdf", Format::Pdf));
    }

    #[test]
    fn proof_shows_hidden_characters() {
        let finding = inspect("report\u{202e}fdp.exe", Format::Exe).expect("disguised");
        assert!(finding.proofs.contains(&Proof::Fact {
            label: "File name".into(),
            value: "report[U+202E]fdp.exe".into(),
        }));
    }
}
