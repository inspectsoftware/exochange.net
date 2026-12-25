use crate::bytes::{clip, hex};
use crate::clues::Clues;
use crate::content::Content;
use crate::indicators::Collector;
use crate::rules::{RulePack, Subject};
use crate::strings::{self, Shelf};
use crate::{VERSION, claims, content, detect, disguise, pe, rules};
use report::{
    EngineInfo, ExtractedPart, FileInfo, FileKind, Format, Gap, Hashes, Part, Report, SCHEMA,
    StageState, Stages, Strings,
};
use sha2::{Digest, Sha256};

const LONGEST_NAME: usize = 1_000;
const MOST_PARTS_MATCHED: usize = 250;

/// One file to analyse. The caller has already filled in MD5, SHA-1 and SHA-256.
pub struct Input<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
    pub hashes: Hashes,
}

/// Runs every stage and returns the finished report. `on_stage` sees the
/// report after each stage; stages that haven't run yet are `Waiting`.
pub fn analyze(
    input: Input,
    rules: Option<&RulePack>,
    on_stage: &mut dyn FnMut(&Report),
) -> Report {
    let mut scan = Scan::begin(input, rules);
    scan.identify();
    on_stage(&scan.report);
    scan.look_inside();
    on_stage(&scan.report);
    scan.match_rules(rules);
    on_stage(&scan.report);
    scan.read_strings();
    on_stage(&scan.report);
    scan.report
}

struct Scan<'a> {
    bytes: &'a [u8],
    script: Option<String>,
    report: Report,
    parts: Vec<ExtractedPart>,
    clues: Clues,
}

impl<'a> Scan<'a> {
    fn begin(input: Input<'a>, rules: Option<&RulePack>) -> Self {
        let format = Format::Unknown;
        Self {
            bytes: input.bytes,
            script: None,
            report: Report {
                schema: SCHEMA,
                engine: EngineInfo {
                    version: VERSION.to_owned(),
                    rulepack: rules.map(RulePack::id).unwrap_or_default().to_owned(),
                },
                file: FileInfo {
                    name: clip(input.name, LONGEST_NAME).to_owned(),
                    size: input.bytes.len() as u64,
                    kind: format.kind(),
                    format,
                },
                hashes: input.hashes,
                stages: Stages::default(),
                gaps: Vec::new(),
                parts: Vec::new(),
                evidence: Vec::new(),
                signals: Vec::new(),
                behaviours: Vec::new(),
                rules: Vec::new(),
                pe: None,
                office: None,
                pdf: None,
                script: None,
                strings: Strings::default(),
                indicators: Vec::new(),
            },
            parts: Vec::new(),
            clues: Clues::default(),
        }
    }

    fn identify(&mut self) {
        let identity = detect::identify(&self.report.file.name, self.bytes);
        self.set_format(identity.format);
        self.script = identity.script;
        if identity.locked {
            self.add_gap(Gap::Encrypted);
        } else if !is_supported(identity.format.kind()) {
            self.add_gap(Gap::Unsupported);
        }
        self.report.stages.kind = StageState::Done;
    }

    fn look_inside(&mut self) {
        let format = self.report.file.format;
        self.report.stages.structure = match (format.kind(), self.script.take()) {
            (FileKind::Pe, _) => self.read_program(),
            (FileKind::Office, _) => self.take_content(content::read_office(format, self.bytes)),
            (FileKind::Pdf, _) => self.take_content(content::read_pdf(self.bytes)),
            (_, Some(text)) => self.take_content(content::read_script(format, &text)),
            (_, None) => StageState::Skipped,
        };
        let disguise = disguise::inspect(&self.report.file.name, self.report.file.format);
        claims::add_findings(&mut self.report, disguise.into_iter().collect());
        if !self.bytes.is_empty() {
            self.report.hashes.ssdeep = ssdeep::hash_buf(self.bytes)
                .ok()
                .map(|hash| hash.to_string());
            self.report.hashes.tlsh = tlsh::hash_buf(self.bytes).ok().map(|hash| hash.to_string());
        }
    }

    fn read_program(&mut self) -> StageState {
        let Some(program) = pe::inspect(self.bytes) else {
            self.add_gap(Gap::Damaged);
            return StageState::Failed;
        };
        if program.damaged {
            self.add_gap(Gap::Damaged);
        }
        self.set_format(pe::refine(self.report.file.format, &program));
        self.report.hashes.imphash = program.imphash;
        self.report.hashes.authentihash = program.authentihash;
        claims::add_findings(&mut self.report, program.findings);
        claims::add_observations(&mut self.report, program.observations);
        self.clues.read_imports(&program.details.imports);
        self.conclude();
        self.report.pe = Some(program.details);
        StageState::Done
    }

    fn take_content(&mut self, content: Content) -> StageState {
        for gap in content.gaps {
            self.add_gap(gap);
        }
        claims::add_findings(&mut self.report, content.findings);
        claims::add_observations(&mut self.report, content.observations);
        self.report.office = content.office;
        self.report.pdf = content.pdf;
        self.report.script = content.script;
        self.report.parts = content.parts.iter().map(describe_part).collect();
        self.parts = content.parts;
        StageState::Done
    }

    fn match_rules(&mut self, rules: Option<&RulePack>) {
        let Some(pack) = rules else {
            self.report.stages.rules = StageState::Skipped;
            return;
        };
        let mut parts = self.parts_to_match();
        let skips_some = parts
            .iter()
            .skip(MOST_PARTS_MATCHED)
            .any(|part| !part.is_container);
        parts.truncate(MOST_PARTS_MATCHED);
        let file = Subject {
            bytes: self.bytes,
            part: None,
            is_code: is_code(self.report.file.format),
            is_container: false,
        };
        let outcome = pack.scan(std::iter::once(file).chain(parts));
        if skips_some || outcome.leaves_out_imports {
            self.add_gap(Gap::UnpackingStopped);
        }
        claims::add_findings(&mut self.report, rules::findings(&outcome.matches));
        self.report.rules = outcome.matches;
        self.report.stages.rules = if outcome.is_complete {
            StageState::Done
        } else {
            StageState::Failed
        };
    }

    fn parts_to_match(&self) -> Vec<Subject<'_>> {
        let comes_from_a_script = self.report.file.kind == FileKind::Script;
        let mut subjects: Vec<_> = self
            .parts
            .iter()
            .zip(&self.report.parts)
            .map(|(part, described)| Subject {
                bytes: &part.bytes,
                part: Some(&part.name),
                is_code: comes_from_a_script || is_code(described.format),
                is_container: described.format == Format::Ooxml,
            })
            .collect();
        subjects.sort_by_key(|subject| (subject.is_container, !subject.is_code));
        subjects
    }

    fn read_strings(&mut self) {
        let holds_code = matches!(self.report.file.kind, FileKind::Pe | FileKind::Script);
        let mut indicators = Collector::ignoring(self.version_numbers().into_iter());
        let mut shelf = Shelf::default();
        for (source, (bytes, origin)) in
            file_and_parts_with_strings(self.bytes, &self.parts).enumerate()
        {
            strings::each(bytes, &mut |found| {
                shelf.place(found, source, origin);
                indicators.read(found.text, origin);
                if holds_code {
                    self.clues.read_string(found, origin);
                }
            });
        }
        self.read_addresses(&mut indicators);
        self.conclude();
        self.report.strings = shelf.into_strings();
        self.report.indicators = indicators.into_indicators();
        self.report.stages.strings = StageState::Done;
    }

    fn read_addresses(&self, indicators: &mut Collector) {
        if let Some(office) = &self.report.office {
            for link in &office.links {
                indicators.read(&link.target, Some(&link.origin));
            }
            for command in &office.dde {
                indicators.read(&command.command, Some(&command.origin));
            }
        }
        if let Some(pdf) = &self.report.pdf {
            for action in &pdf.actions {
                indicators.read(&action.target, Some(&action.object));
            }
        }
    }

    fn version_numbers(&self) -> Vec<String> {
        self.report
            .pe
            .iter()
            .flat_map(|pe| &pe.version_info)
            .map(|field| field.value.replace(", ", ".").trim().to_owned())
            .collect()
    }

    fn conclude(&mut self) {
        let (findings, observations) = self.clues.conclude();
        claims::add_findings(&mut self.report, findings);
        claims::add_observations(&mut self.report, observations);
    }

    fn set_format(&mut self, format: Format) {
        self.report.file.format = format;
        self.report.file.kind = format.kind();
    }

    fn add_gap(&mut self, gap: Gap) {
        if !self.report.gaps.contains(&gap) {
            self.report.gaps.push(gap);
        }
    }
}

fn file_and_parts_with_strings<'a>(
    file: &'a [u8],
    parts: &'a [ExtractedPart],
) -> impl Iterator<Item = (&'a [u8], Option<&'a str>)> {
    let parts = parts
        .iter()
        .filter(|part| !part.is_background)
        .map(|part| (part.bytes.as_slice(), Some(part.name.as_str())));
    std::iter::once((file, None)).chain(parts)
}

const fn is_code(format: Format) -> bool {
    matches!(format.kind(), FileKind::Pe | FileKind::Script)
}

const fn is_supported(kind: FileKind) -> bool {
    match kind {
        FileKind::Pe | FileKind::Script | FileKind::Office | FileKind::Pdf => true,
        FileKind::Archive | FileKind::Other => false,
    }
}

fn describe_part(part: &ExtractedPart) -> Part {
    Part {
        name: part.name.clone(),
        format: detect::identify(&part.name, &part.bytes).format,
        size: part.bytes.len() as u64,
        sha256: hex(&Sha256::digest(&part.bytes)),
    }
}
