mod authentihash;
mod der;
pub mod endless_imports;
mod imphash;
mod labels;
mod layout;
mod names;
mod ordinals;
mod packers;
mod signature;
mod signing_time;

use crate::bytes::{clip, head, utf16_text};
use crate::claims::fact;
use crate::{entropy, moment};
use endless_imports::Allowance;
use layout::Layout;
use names::Names;
use ordinals::function_name;
use report::{
    BehaviourId, Finding, Format, NamedValue, Observation, PeDetails, PeImport, PeOverlay,
    PeResource, PeSection, RichEntry, SignalId, SignatureStatus,
};
use std::borrow::Cow;
use yara_x::mods::pe::{Import, PE, Resource, Section};
use yara_x::mods::{Dotnet, invoke};

const RUNS: u32 = 0x2000_0000;
const WRITES: u32 = 0x8000_0000;
const MOST_RESOURCES: usize = 10_000;
const MOST_EXPORTS: u32 = 16_384;
const MOST_VERSION_FIELDS: usize = 200;
const IS_LIBRARY: u32 = 0x2000;
const LONGEST_VALUE: usize = 1_000;
const KERNEL_LIBRARIES: [&str; 3] = ["ntoskrnl.exe", "hal.dll", "ntkrnlpa.exe"];
const USER_MODE_BASE: &str = "ntdll.dll";

pub struct Program {
    pub details: PeDetails,
    pub imphash: Option<String>,
    pub authentihash: Option<String>,
    pub damaged: bool,
    pub is_library: bool,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
}

pub fn inspect(bytes: &[u8]) -> Option<Program> {
    let readable = endless_imports::removed(bytes, &mut Allowance::default());
    let pe = invoke::<PE>(&readable)?;
    let layout = Layout::read(bytes)?;
    if !pe.is_pe() || pe.sections.is_empty() {
        return None;
    }
    let signature = signature::inspect(&pe, bytes, &layout);
    let sections: Vec<PeSection> = pe.sections.iter().map(|s| section(s, bytes)).collect();
    let packers = packers::named_by(&sections);

    let packed = packers::proofs(&packers, &sections);

    let mut findings = Vec::new();
    findings.extend(signature.finding);
    if !packed.is_empty() {
        findings.push(Finding {
            signal: SignalId::Packed,
            proofs: packed.clone(),
        });
    }

    let mut names = Names::default();
    let imports = imports(&pe, &mut names);
    let resources = resources(&pe, &mut names);
    let hides_names = names.is_cut;
    let exports: Vec<String> = pe
        .export_details
        .iter()
        .filter(|export| export.rva() != 0)
        .map_while(|export| names.keep(&export_name(export)))
        .collect();

    let details = PeDetails {
        machine: labels::machine(pe.machine.map(|m| m.value())),
        subsystem: labels::subsystem(pe.subsystem.map(|s| s.value())),
        built_at: (!layout.is_reproducible_build(&pe, bytes))
            .then(|| moment::iso_8601(pe.timestamp().into()))
            .flatten()
            .filter(|_| pe.timestamp() > 0),
        image_base: pe.image_base().cast_unsigned(),
        entry_point: pe.entry_point_raw().into(),
        dotnet: invoke::<Dotnet>(&readable).is_some_and(|dotnet| dotnet.is_dotnet()),
        imports,
        exports,
        exports_truncated: names.is_cut || layout.export_slots(&pe, bytes) > MOST_EXPORTS,
        resources,
        version_info: version_info(&pe),
        version_info_truncated: pe.version_info_list.len() > MOST_VERSION_FIELDS,
        pdb_path: pe
            .pdb_path
            .as_deref()
            .map(|path| String::from_utf8_lossy(path).into_owned())
            .filter(|path| !path.is_empty()),
        overlay: layout.overlay(&pe, bytes).map(|(offset, extra)| PeOverlay {
            offset,
            size: extra.len() as u64,
            entropy: entropy::of(extra),
        }),
        rich_header: rich_header(&pe),
        signature: signature.details,
        packers,
        sections,
    };
    if details.signature.status == SignatureStatus::None {
        findings.push(unsigned());
    }
    Some(Program {
        imphash: imphash::of(&pe),
        authentihash: authentihash::sha256(bytes, &layout),
        damaged: hides_names
            || is_cut_short(&details, bytes.len())
            || matches!(readable, Cow::Owned(_)),
        is_library: pe
            .characteristics
            .is_some_and(|characteristics| characteristics & IS_LIBRARY != 0),
        findings,
        observations: vec![Observation {
            behaviour: BehaviourId::HidesCode,
            proofs: packed,
        }],
        details,
    })
}

pub fn refine(format: Format, program: &Program) -> Format {
    let imports = |library: &str| {
        program
            .details
            .imports
            .iter()
            .any(|import| import.library.eq_ignore_ascii_case(library))
    };
    let is_for_the_kernel = KERNEL_LIBRARIES.iter().any(|name| imports(name));
    match format {
        Format::Driver if is_for_the_kernel => Format::Driver,
        Format::Driver if program.is_library => Format::Dll,
        Format::Driver if imports(USER_MODE_BASE) => Format::Exe,
        _ => format,
    }
}

fn unsigned() -> Finding {
    Finding {
        signal: SignalId::Unsigned,
        proofs: vec![fact("Signature inside the file", "none")],
    }
}

fn is_cut_short(details: &PeDetails, size: usize) -> bool {
    details
        .sections
        .iter()
        .any(|s| s.raw_size > 0 && s.raw_offset + s.raw_size > size as u64)
}

fn section(section: &Section, bytes: &[u8]) -> PeSection {
    let start = section.raw_data_offset() as usize;
    let end = start.saturating_add(section.raw_data_size() as usize);
    let content = bytes.get(start..end.min(bytes.len())).unwrap_or_default();
    let characteristics = section.characteristics();
    PeSection {
        name: String::from_utf8_lossy(section.full_name()).into_owned(),
        virtual_address: section.virtual_address().into(),
        virtual_size: section.virtual_size().into(),
        raw_offset: section.raw_data_offset().into(),
        raw_size: section.raw_data_size().into(),
        entropy: entropy::of(content),
        executable: characteristics & RUNS != 0,
        writable: characteristics & WRITES != 0,
    }
}

fn imports(pe: &PE, names: &mut Names) -> Vec<PeImport> {
    let mut list = |imports: &[Import], delayed: bool| -> Vec<PeImport> {
        imports
            .iter()
            .map_while(|import| {
                Some(PeImport {
                    library: names.keep(import.library_name())?,
                    delayed,
                    functions: import
                        .functions
                        .iter()
                        .map_while(|function| {
                            names.keep(&function_name(import.library_name(), function))
                        })
                        .collect(),
                })
            })
            .collect()
    };
    let mut all = list(&pe.import_details, false);
    all.extend(list(&pe.delayed_import_details, true));
    all
}

fn export_name(export: &yara_x::mods::pe::Export) -> String {
    match export.name.as_deref() {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => format!("#{}", export.ordinal()),
    }
}

fn resources(pe: &PE, names: &mut Names) -> Vec<PeResource> {
    pe.resources
        .iter()
        .take(MOST_RESOURCES)
        .map(describe_resource)
        .map_while(|resource| {
            Some(PeResource {
                kind: names.keep(&resource.kind)?,
                name: names.keep(&resource.name)?,
                ..resource
            })
        })
        .collect()
}

fn describe_resource(resource: &Resource) -> PeResource {
    let kind = match resource.type_string.as_deref() {
        Some(name) => resource_name(name),
        None => labels::resource_kind(resource.type_.map(|kind| kind.value())),
    };
    let name = match resource.name_string.as_deref() {
        Some(name) => resource_name(name),
        None => format!("#{}", resource.id()),
    };
    PeResource {
        kind,
        name,
        language: resource.language(),
        offset: resource.offset().into(),
        only_in_memory: resource.offset() == 0,
        size: resource.length().into(),
    }
}

fn resource_name(raw: &[u8]) -> String {
    utf16_text(head(raw, LONGEST_VALUE * size_of::<u16>()))
}

fn version_info(pe: &PE) -> Vec<NamedValue> {
    pe.version_info_list
        .iter()
        .take(MOST_VERSION_FIELDS)
        .map(|field| NamedValue {
            name: clip(field.key(), LONGEST_VALUE).to_owned(),
            value: clip(field.value(), LONGEST_VALUE).to_owned(),
        })
        .collect()
}

fn rich_header(pe: &PE) -> Vec<RichEntry> {
    pe.rich_signature
        .tools
        .iter()
        .map(|tool| RichEntry {
            tool: tool.toolid(),
            version: tool.version(),
            count: tool.times(),
        })
        .collect()
}
