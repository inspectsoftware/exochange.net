mod details;
mod findings;

pub use details::*;
pub use findings::*;

use serde::Serialize;

pub const SCHEMA: u8 = 1;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema: u8,
    pub engine: EngineInfo,
    pub file: FileInfo,
    pub hashes: Hashes,
    pub stages: Stages,
    pub gaps: Vec<Gap>,
    pub parts: Vec<Part>,
    pub evidence: Vec<Evidence>,
    pub signals: Vec<Signal>,
    pub behaviours: Vec<Behaviour>,
    pub rules: Vec<RuleMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub office: Option<OfficeDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf: Option<PdfDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptDetails>,
    pub strings: Strings,
    pub indicators: Vec<Indicator>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineInfo {
    pub version: String,
    pub rulepack: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub kind: FileKind,
    pub format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    Pe,
    Script,
    Office,
    Pdf,
    Archive,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Exe,
    Dll,
    Driver,
    Powershell,
    Javascript,
    Vbscript,
    Batch,
    Ooxml,
    Ole,
    Rtf,
    Pdf,
    Zip,
    Rar,
    SevenZip,
    Cab,
    Iso,
    Msi,
    Gzip,
    Tar,
    Elf,
    MachO,
    Shortcut,
    Image,
    Html,
    Text,
    Unknown,
}

impl Format {
    pub const fn kind(self) -> FileKind {
        match self {
            Self::Exe | Self::Dll | Self::Driver => FileKind::Pe,
            Self::Powershell | Self::Javascript | Self::Vbscript | Self::Batch => FileKind::Script,
            Self::Ooxml | Self::Ole | Self::Rtf => FileKind::Office,
            Self::Pdf => FileKind::Pdf,
            Self::Zip
            | Self::Rar
            | Self::SevenZip
            | Self::Cab
            | Self::Iso
            | Self::Msi
            | Self::Gzip
            | Self::Tar => FileKind::Archive,
            Self::Elf
            | Self::MachO
            | Self::Shortcut
            | Self::Image
            | Self::Html
            | Self::Text
            | Self::Unknown => FileKind::Other,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imphash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentihash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssdeep: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tlsh: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StageState {
    Waiting,
    Done,
    Skipped,
    Failed,
    TimedOut,
}

#[derive(Debug, Clone, Serialize)]
pub struct Stages {
    #[serde(rename = "type")]
    pub kind: StageState,
    pub structure: StageState,
    pub rules: StageState,
    pub strings: StageState,
}

impl Default for Stages {
    fn default() -> Self {
        Self {
            kind: StageState::Waiting,
            structure: StageState::Waiting,
            rules: StageState::Waiting,
            strings: StageState::Waiting,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gap {
    Unsupported,
    Encrypted,
    Damaged,
    UnpackingStopped,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    pub name: String,
    pub format: Format,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatch {
    pub key: String,
    pub name: String,
    pub source: String,
    pub author: String,
    pub licence: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub grade: Grade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
    pub total: u32,
    pub matches: Vec<PatternMatch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Grade {
    Malicious,
    Suspicious,
    Ungraded,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatternMatch {
    pub pattern: String,
    pub offset: u64,
    pub length: u64,
    pub hex: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strings {
    pub total: u64,
    pub kept: Vec<ExtractedString>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedString {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub offset: u64,
    pub encoding: Encoding,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Encoding {
    Ascii,
    Utf16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndicatorKind {
    Url,
    Domain,
    Ipv4,
    Ipv6,
    Email,
    FilePath,
    RegistryKey,
    Wallet,
}
