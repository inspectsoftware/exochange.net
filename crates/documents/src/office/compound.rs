use super::{Collector, biff, fields, ole_object, slides, word};
use crate::budget::{Budget, Completeness, Unpacked};
use crate::macros::{
    Directory, Module, Project, find_sources, read_module, review_project, unpack, unpack_directory,
};
use cfb::CompoundFile;
use report::{Format, Gap, OfficeApplication, OfficeLinkKind};
use std::io::Cursor;
use std::path::PathBuf;

const SIGNATURE: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const MOST_ENTRIES: usize = 10_000;
const LONGEST_PATHS: usize = 16 * 1024 * 1024;

pub struct Compound<'b> {
    file: CompoundFile<Cursor<&'b [u8]>>,
    pub streams: Vec<Stream>,
}

#[derive(Clone)]
pub struct Stream {
    pub storage: String,
    pub name: String,
    path: PathBuf,
}

pub fn is_compound(bytes: &[u8]) -> bool {
    bytes.starts_with(SIGNATURE)
}

impl<'b> Compound<'b> {
    pub fn open(bytes: &'b [u8], budget: &Budget) -> Option<Self> {
        let file = CompoundFile::open(Cursor::new(bytes)).ok()?;
        let mut streams = Vec::new();
        let mut path_bytes = 0;
        for (index, entry) in file.walk().enumerate() {
            if index == MOST_ENTRIES || path_bytes > LONGEST_PATHS {
                budget.stop();
                break;
            }
            path_bytes += entry.path().as_os_str().len();
            if entry.is_stream() {
                streams.push(Stream {
                    storage: storage_of(entry.path()),
                    name: entry.name().to_owned(),
                    path: entry.path().to_owned(),
                });
            }
        }
        Some(Self { file, streams })
    }

    pub fn has_root_stream(&self, names: &[&str]) -> bool {
        self.streams
            .iter()
            .any(|stream| stream.storage.is_empty() && is_named(&stream.name, names))
    }

    fn read(&mut self, stream: &Stream, budget: &Budget) -> Option<Unpacked> {
        if !budget.claim_item() {
            return None;
        }
        Some(match self.file.open_stream(&stream.path) {
            Ok(reader) => budget.unpack(reader),
            Err(_) => Unpacked {
                bytes: Vec::new(),
                completeness: Completeness::Damaged,
            },
        })
    }

    fn sibling(&mut self, stream: &Stream, name: &str, budget: &Budget) -> Option<Vec<u8>> {
        let sibling = self
            .streams
            .iter()
            .find(|other| other.storage == stream.storage && is_named(&other.name, &[name]))?
            .clone();
        Some(self.read(&sibling, budget)?.bytes)
    }
}

fn storage_of(path: &std::path::Path) -> String {
    let names: Vec<_> = path
        .parent()
        .into_iter()
        .flat_map(std::path::Path::components)
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    names.join("/")
}

fn is_named(name: &str, expected: &[&str]) -> bool {
    expected
        .iter()
        .any(|expected| name.eq_ignore_ascii_case(expected))
}

pub fn inspect(origin: &str, bytes: &[u8], entry_points: &[String], collector: &mut Collector) {
    let budget = collector.context.budget;
    let Some(mut compound) = Compound::open(bytes, budget) else {
        collector.outcome.gap(Gap::Damaged);
        salvage(origin, bytes, entry_points, collector);
        return;
    };
    if collector.details.application == OfficeApplication::Unknown {
        collector.details.application = application(&compound);
    }
    for stream in compound.streams.clone() {
        let place = joined(&[
            origin,
            &stream.storage,
            stream.name.trim_start_matches('\u{1}'),
        ]);
        let name = stream.name.to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "encryptedpackage"
                | "worddocument"
                | "workbook"
                | "book"
                | "current user"
                | "powerpoint document"
                | "\u{1}ole10native"
                | "\u{1}ole"
                | "package"
                | "contents"
        ) {
            continue;
        }
        if name == "encryptedpackage" {
            collector.encrypted();
            continue;
        }
        let Some(unpacked) = compound.read(&stream, budget) else {
            break;
        };
        if unpacked.completeness == Completeness::Damaged {
            collector.outcome.gap(Gap::Damaged);
        }
        let content = unpacked.bytes;
        match name.as_str() {
            "worddocument" => {
                let table = word::table_name(&content)
                    .and_then(|table| compound.sibling(&stream, table, budget))
                    .unwrap_or_default();
                word::inspect(&place, &content, &table, collector);
            }
            "workbook" | "book" => biff::inspect(&place, &content, collector),
            "current user" => {
                if slides::is_encrypted(&content) {
                    collector.encrypted();
                }
            }
            "powerpoint document" => slides::inspect(&place, &content, collector),
            "\u{1}ole10native" => {
                let object = ole_object::unwrap_native(&content);
                collector.embed(&object.name, object.data.to_vec());
            }
            "\u{1}ole" => {
                for address in ole_object::linked_addresses(&content) {
                    collector.link(OfficeLinkKind::Object, &place, &address);
                }
            }
            "package" => collector.embed(&place, content),
            _ => {
                if (collector.context.identify)(&place, &content) != Format::Unknown {
                    collector.embed(&place, content);
                }
            }
        }
    }
    for project in macro_projects(origin, &mut compound, collector) {
        review_project(project, entry_points, collector);
    }
}

fn application(compound: &Compound) -> OfficeApplication {
    if compound.has_root_stream(&["WordDocument"]) {
        OfficeApplication::Word
    } else if compound.has_root_stream(&["Workbook", "Book"]) {
        OfficeApplication::Excel
    } else if compound.has_root_stream(&["PowerPoint Document"]) {
        OfficeApplication::Powerpoint
    } else {
        OfficeApplication::Unknown
    }
}

fn joined(names: &[&str]) -> String {
    let names: Vec<_> = names
        .iter()
        .filter(|name| !name.is_empty())
        .copied()
        .collect();
    names.join("/")
}

fn macro_projects(
    origin: &str,
    compound: &mut Compound,
    collector: &mut Collector,
) -> Vec<Project> {
    let mut storages: Vec<String> = compound
        .streams
        .iter()
        .map(|stream| stream.storage.clone())
        .filter(|storage| {
            let name = storage.rsplit('/').next().unwrap_or(storage);
            name.eq_ignore_ascii_case("VBA")
        })
        .collect();
    storages.dedup();
    storages
        .into_iter()
        .map(|storage| read_project(origin, &storage, compound, collector))
        .collect()
}

fn read_project(
    origin: &str,
    storage: &str,
    compound: &mut Compound,
    collector: &mut Collector,
) -> Project {
    let budget = collector.context.budget;
    let streams: Vec<Stream> = compound
        .streams
        .iter()
        .filter(|stream| stream.storage == storage)
        .cloned()
        .collect();
    let mut directory = None;
    let mut compiled_names = Vec::new();
    let mut module_streams = Vec::new();
    for stream in streams {
        let Some(Unpacked { bytes: content, .. }) = compound.read(&stream, budget) else {
            break;
        };
        if is_named(&stream.name, &["dir"]) {
            directory = unpack_directory(&content, budget);
        } else if is_named(&stream.name, &["_VBA_PROJECT"]) {
            compiled_names = content;
        } else if !stream.name.to_ascii_uppercase().starts_with("__SRP_") {
            module_streams.push((stream.name, content));
        }
    }
    let directory = directory.unwrap_or_else(|| {
        collector.outcome.gap(Gap::Damaged);
        Directory::default()
    });
    let modules: Vec<Module> = module_streams
        .into_iter()
        .filter_map(|(name, content)| read_module(&name, content, &directory, budget))
        .collect();
    let parent = storage.rsplit_once('/').map_or("", |(parent, _)| parent);
    let origin = joined(&[origin, parent]);
    Project {
        origin: if origin.is_empty() {
            "VBA".to_owned()
        } else {
            origin
        },
        modules,
        compiled_names,
    }
}

fn salvage(origin: &str, bytes: &[u8], entry_points: &[String], collector: &mut Collector) {
    let budget = collector.context.budget;
    let modules: Vec<Module> = find_sources(bytes)
        .take_while(|_| budget.claim_item())
        .filter_map(|container| unpack(container, budget))
        .enumerate()
        .map(|(index, unpacked)| Module {
            name: format!("Recovered module {}", index + 1),
            source: crate::text::single_byte(&unpacked.bytes),
            compiled: Vec::new(),
            whole: false,
        })
        .collect();
    if !modules.is_empty() {
        let project = Project {
            origin: joined(&[origin, "Recovered macros"]),
            modules,
            compiled_names: Vec::new(),
        };
        review_project(project, entry_points, collector);
    }
    collector.fields(
        &joined(&[origin, "Recovered text"]),
        fields::read_binary(bytes, budget),
    );
}
