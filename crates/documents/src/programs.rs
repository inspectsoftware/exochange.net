use report::{FileKind, Format};

const PROGRAM_EXTENSIONS: [&str; 28] = [
    "app",
    "application",
    "bat",
    "bash",
    "cmd",
    "com",
    "command",
    "cpl",
    "dll",
    "exe",
    "hta",
    "jar",
    "js",
    "jse",
    "lnk",
    "msi",
    "pif",
    "ps1",
    "reg",
    "scr",
    "sct",
    "sh",
    "vb",
    "vbe",
    "vbs",
    "wsc",
    "wsf",
    "wsh",
];

const DOCUMENT_EXTENSIONS: [&str; 25] = [
    "bmp", "csv", "doc", "docm", "docx", "gif", "htm", "html", "jpeg", "jpg", "mp3", "mp4", "odt",
    "pdf", "png", "ppt", "pptx", "rtf", "svg", "tif", "tiff", "txt", "xls", "xlsm", "xlsx",
];

const PLAIN_TEXT_EXTENSIONS: [&str; 12] = [
    "cfg", "conf", "csv", "ini", "json", "log", "md", "rst", "text", "txt", "xml", "yml",
];

const CARRIER_EXTENSIONS: [&str; 30] = [
    "7z",
    "ace",
    "appinstaller",
    "appx",
    "arj",
    "bz2",
    "cab",
    "chm",
    "gz",
    "hlp",
    "htm",
    "html",
    "img",
    "iso",
    "library-ms",
    "lzh",
    "mht",
    "mhtml",
    "msix",
    "one",
    "rar",
    "search-ms",
    "settingcontent-ms",
    "tar",
    "url",
    "vhd",
    "vhdx",
    "wim",
    "xll",
    "zip",
];

const SYSTEM_PROGRAMS: [&str; 17] = [
    "bash",
    "bitsadmin",
    "certutil",
    "cmd",
    "cscript",
    "curl",
    "forfiles",
    "msbuild",
    "mshta",
    "msiexec",
    "powershell",
    "pwsh",
    "regsvr32",
    "rundll32",
    "sh",
    "wmic",
    "wscript",
];

pub fn is_program(format: Format) -> bool {
    matches!(
        format,
        Format::Exe
            | Format::Dll
            | Format::Driver
            | Format::Powershell
            | Format::Javascript
            | Format::Vbscript
            | Format::Batch
            | Format::Msi
            | Format::Elf
            | Format::MachO
            | Format::Shortcut
    )
}

pub fn opens_other_files(name: &str) -> bool {
    has_extension(name, &CARRIER_EXTENSIONS)
}

pub fn carries_program(name: &str, format: Format) -> bool {
    let only_reads_like_a_script =
        format.kind() == FileKind::Script && has_extension(name, &PLAIN_TEXT_EXTENSIONS);
    is_program(format) && !only_reads_like_a_script
        || matches!(format, Format::Text | Format::Html | Format::Unknown)
            && has_extension(name, &PROGRAM_EXTENSIONS)
}

pub fn disguises_program(name: &str) -> bool {
    let without_last = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    has_extension(name, &DOCUMENT_EXTENSIONS)
        || has_extension(without_last.trim_end(), &DOCUMENT_EXTENSIONS)
        || name.contains(['\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}'])
}

pub fn names_program(command: &str) -> bool {
    command
        .split(|character: char| character.is_whitespace() || "\"'|<>;,()".contains(character))
        .filter(|word| !word.is_empty() && !is_web_address(word))
        .any(|word| {
            let file = word.rsplit(['/', '\\']).next().unwrap_or(word);
            has_extension(file, &PROGRAM_EXTENSIONS)
                || SYSTEM_PROGRAMS
                    .iter()
                    .any(|program| file.eq_ignore_ascii_case(program))
        })
}

fn is_web_address(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    (word.contains("://") || word.starts_with("www.")) && !word.ends_with(".exe")
}

fn has_extension(name: &str, extensions: &[&str]) -> bool {
    name.trim_end()
        .rsplit_once('.')
        .is_some_and(|(_, extension)| {
            extensions
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
}
