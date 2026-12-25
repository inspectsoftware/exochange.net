use super::package::{ContentTypes, Entry, Package};
use super::xml::{self, Node};
use super::{Collector, compound, fields, relationships};
use crate::budget::{Budget, Completeness, Limits};
use crate::macros::{Sheet, review_sheets};
use crate::text::capped;
use report::{Gap, OfficeApplication};

const APPLICATIONS: [(OfficeApplication, [&str; 2], &str); 3] = [
    (
        OfficeApplication::Word,
        ["wordprocessingml", "ms-word"],
        "word/",
    ),
    (
        OfficeApplication::Excel,
        ["spreadsheetml", "ms-excel"],
        "xl/",
    ),
    (
        OfficeApplication::Powerpoint,
        ["presentationml", "ms-powerpoint"],
        "ppt/",
    ),
];
const MOST_ENTRY_POINTS: usize = 100;
const LONGEST_CELL_REFERENCE: usize = 32;
const CELL_COST: usize = 128;
const START_COST: usize = 1_024;
const LARGEST_LISTING: u64 = 1024 * 1024;
const FILE_MARKS: [&[u8]; 11] = [
    b"MZ",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\xd0\xcf\x11\xe0",
    b"{\\rt",
    b"%PDF",
    b"Rar!",
    b"7z\xbc\xaf",
    b"MSCF",
    b"ITSF",
    b"\x4c\0\0\0\x01\x14\x02\0",
];
const BINARY_WORKBOOK_PARTS: &str = "application/vnd.ms-excel.";
const SKIPPED_EXTENSIONS: [&str; 26] = [
    "bmp", "emf", "fntdata", "gif", "jpeg", "jpg", "jfif", "m4a", "m4v", "mov", "mp3", "mp4",
    "odttf", "png", "svg", "thmx", "tif", "tiff", "ttf", "vml", "wav", "wdp", "wma", "wmf", "wmv",
    "xml",
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    MacroProject,
    Ribbon,
    Workbook,
    MacroSheet,
    UnreadableSheet,
    Relationships,
    ExternalLink,
    Text,
    Object,
}

impl Role {
    const fn describes_the_document(self) -> bool {
        !matches!(
            self,
            Self::MacroProject | Self::UnreadableSheet | Self::Object
        )
    }
}

pub fn is_office_package(bytes: &[u8]) -> bool {
    let Some(mut package) = Package::open(bytes) else {
        return false;
    };
    let types = package.content_types(&Budget::new(&Limits {
        item: LARGEST_LISTING,
        ..Limits::default()
    }));
    let has_listing = package
        .entries
        .iter()
        .any(|entry| entry.name.eq_ignore_ascii_case("[Content_Types].xml"));
    has_listing && application(&types, &package.entries) != OfficeApplication::Unknown
}

pub fn inspect(bytes: &[u8], collector: &mut Collector) {
    let budget = collector.context.budget;
    let Some(mut package) = Package::open(bytes) else {
        collector.outcome.gap(Gap::Damaged);
        return;
    };
    if package.is_damaged() {
        collector.outcome.gap(Gap::Damaged);
    }
    let types = package.content_types(budget);
    collector.details.application = application(&types, &package.entries);
    let mut wanted: Vec<(Role, Entry)> = Vec::new();
    for entry in package.entries.clone() {
        if let Some(role) = role(&entry, &types) {
            wanted.push((role, entry));
        } else if is_theme(&entry.name) || !budget.spend(START_COST) {
            continue;
        } else if starts_like_a_file(&package.start(&entry)) {
            wanted.push((Role::Object, entry));
        }
    }
    wanted.sort_by_key(|(role, _)| *role);

    let mut entry_points = EntryPoints::default();
    let mut macro_sheets = Vec::new();
    let mut projects = Vec::new();
    for (role, entry) in wanted {
        if role != Role::Relationships && !budget.claim_item() {
            break;
        }
        let unpacked = package.read(&entry, budget);
        let mut whole = unpacked.completeness != Completeness::Damaged;
        let part = unpacked.bytes;
        let name = entry.name.as_str();
        let is_misnamed = role.describes_the_document() && starts_like_a_file(&part);
        match if is_misnamed { Role::Object } else { role } {
            Role::MacroProject => projects.push((entry.name, part)),
            Role::Ribbon => whole &= entry_points.read_ribbon(&part, budget),
            Role::Workbook => whole &= entry_points.read_workbook(&part),
            Role::MacroSheet => {
                let (sheet, is_whole) = read_macro_sheet(name, &part, budget);
                whole &= is_whole;
                macro_sheets.push(sheet);
            }
            Role::UnreadableSheet => {
                collector.outcome.gap(Gap::Unsupported);
                collector.outcome.keep(collector.context.origin(name), part);
            }
            Role::Relationships => {
                let read = relationships::read(&part);
                whole &= read.whole;
                for relationship in read.external {
                    collector.link(relationship.kind, name, &relationship.target);
                }
            }
            Role::ExternalLink => whole &= read_external_link(name, &part, collector),
            Role::Text => {
                let read = fields::read(&part, budget);
                whole &= read.whole;
                collector.fields(name, read.instructions);
            }
            Role::Object => {
                if compound::is_compound(&part) {
                    collector.inspect_nested_compound(name, &part);
                } else {
                    collector.embed(file_name(name), part);
                }
            }
        }
        if !whole {
            collector.outcome.gap(Gap::Damaged);
        }
    }
    for (name, project) in projects {
        compound::inspect(&name, &project, &entry_points.ribbon, collector);
    }
    review_sheets(macro_sheets, &entry_points.sheets, collector);
}

fn is_theme(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".thmx")
}

fn starts_like_a_file(start: &[u8]) -> bool {
    FILE_MARKS.iter().any(|mark| start.starts_with(mark))
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn application(types: &ContentTypes, entries: &[Entry]) -> OfficeApplication {
    let main = types.main_document().unwrap_or_default();
    let by_type = APPLICATIONS
        .iter()
        .find(|(_, families, _)| families.iter().any(|family| main.contains(family)));
    let by_folder = || {
        APPLICATIONS.iter().find(|(_, _, folder)| {
            entries
                .iter()
                .any(|entry| entry.name.to_ascii_lowercase().starts_with(folder))
        })
    };
    by_type
        .or_else(by_folder)
        .map_or(OfficeApplication::Unknown, |(application, _, _)| {
            *application
        })
}

fn role(entry: &Entry, types: &ContentTypes) -> Option<Role> {
    let name = entry.name.to_ascii_lowercase();
    let content_type = types.of(&name);
    let (_, extension) = name.rsplit_once('.').unwrap_or_default();
    let is = |family: &str| content_type.contains(family);
    let is_xml = extension == "xml" || content_type.ends_with("xml");
    if name.ends_with('/') || name.starts_with("[content_types]") {
        None
    } else if extension == "rels" {
        Some(Role::Relationships)
    } else if is("vbaproject") || name.ends_with("vbaproject.bin") {
        Some(Role::MacroProject)
    } else if is("macrosheet") || name.contains("/macrosheets/") {
        Some(if is_xml {
            Role::MacroSheet
        } else {
            Role::UnreadableSheet
        })
    } else if name.starts_with("customui/") || is("ms-office.ui") {
        is_xml.then_some(Role::Ribbon)
    } else if is("externallink") || name.contains("/externallinks/") {
        Some(if is_xml {
            Role::ExternalLink
        } else {
            Role::UnreadableSheet
        })
    } else if is_xml && is(".main") && (is("spreadsheetml") || is("ms-excel")) {
        Some(Role::Workbook)
    } else if is_xml && holds_text(&name, content_type) {
        Some(Role::Text)
    } else if is_xml && !is("activex")
        || content_type.starts_with(BINARY_WORKBOOK_PARTS)
        || is("printersettings")
        || is("vbadata")
    {
        None
    } else {
        (!SKIPPED_EXTENSIONS.contains(&extension)).then_some(Role::Object)
    }
}

fn holds_text(name: &str, content_type: &str) -> bool {
    const PLAIN_PARTS: [&str; 6] = [
        "fonttable",
        "numbering",
        "people",
        "settings",
        "styles",
        "theme",
    ];
    let has_word_type =
        content_type.contains("wordprocessingml") || content_type.contains("ms-word");
    let describes_itself_by = if has_word_type { content_type } else { name };
    (has_word_type || name.starts_with("word/"))
        && !PLAIN_PARTS
            .iter()
            .any(|part| describes_itself_by.contains(part))
}

#[derive(Default)]
struct EntryPoints {
    ribbon: Vec<String>,
    sheets: Vec<String>,
}

impl EntryPoints {
    fn read_ribbon(&mut self, part: &[u8], budget: &Budget) -> bool {
        xml::walk(part, |node| {
            if let Node::Open(element) = node
                && element.name == "customUI"
                && let Some(callback) = element.attribute("onLoad")
            {
                if self.ribbon.len() == MOST_ENTRY_POINTS {
                    budget.stop();
                    return;
                }
                let procedure = callback.rsplit(['.', '!']).next().unwrap_or_default();
                self.ribbon.push(procedure.to_owned());
            }
        })
    }

    fn read_workbook(&mut self, part: &[u8]) -> bool {
        xml::walk(part, |node| {
            if let Node::Open(element) = node
                && element.name == "definedName"
                && let Some(name) = element.attribute("name")
                && is_automatic_name(&name)
                && self.sheets.len() < MOST_ENTRY_POINTS
            {
                self.sheets.push(name);
            }
        })
    }
}

pub fn is_automatic_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let name = name.strip_prefix("_xlnm.").unwrap_or(&name);
    [
        "auto_open",
        "auto_close",
        "auto_activate",
        "auto_deactivate",
    ]
    .iter()
    .any(|reserved| name.starts_with(reserved))
}

fn read_macro_sheet(name: &str, part: &[u8], budget: &Budget) -> (Sheet, bool) {
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut formula = None;
    let whole = xml::walk(part, |node| match node {
        Node::Open(element) if element.name == "c" => {
            let reference = element.attribute("r").unwrap_or_default();
            cell = capped(&reference, LONGEST_CELL_REFERENCE);
        }
        Node::Open(element) if element.name == "f" => formula = Some(String::new()),
        Node::Text(text) => {
            if let Some(formula) = &mut formula {
                formula.push_str(text);
            }
        }
        Node::Close("f") => {
            if let Some(formula) = formula.take()
                && budget.spend(CELL_COST + formula.len())
            {
                cells.push((cell.clone(), formula));
            }
        }
        _ => {}
    });
    let sheet = Sheet {
        name: file_name(name).to_owned(),
        origin: name.to_owned(),
        cells,
    };
    (sheet, whole)
}

fn read_external_link(name: &str, part: &[u8], collector: &mut Collector) -> bool {
    xml::walk(part, |node| {
        if let Node::Open(element) = node
            && element.name == "ddeLink"
        {
            let service = element.attribute("ddeService").unwrap_or_default();
            let topic = element.attribute("ddeTopic").unwrap_or_default();
            collector.command(
                name,
                &format!("{service}|{topic}"),
                fields::starts_program(&service, &topic),
            );
        }
    })
}
