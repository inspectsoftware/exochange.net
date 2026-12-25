use crate::Format;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeDetails {
    pub machine: String,
    pub subsystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub built_at: Option<String>,
    pub image_base: u64,
    pub entry_point: u64,
    pub dotnet: bool,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exports_truncated: bool,
    pub resources: Vec<PeResource>,
    pub version_info: Vec<NamedValue>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub version_info_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdb_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay: Option<PeOverlay>,
    pub rich_header: Vec<RichEntry>,
    pub signature: PeSignature,
    pub packers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NamedValue {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeImport {
    pub library: String,
    pub delayed: bool,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeResource {
    pub kind: String,
    pub name: String,
    pub language: u32,
    pub offset: u64,
    /// Set when a packer hides the content: the file has no bytes for it, and `offset` is 0.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub only_in_memory: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeOverlay {
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichEntry {
    pub tool: u32,
    pub version: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSignature {
    pub status: SignatureStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub countersigned_at: Option<String>,
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureStatus {
    None,
    Matches,
    Mismatch,
    Unreadable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub thumbprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficeDetails {
    pub application: OfficeApplication,
    pub encrypted: bool,
    pub macros: Vec<MacroModule>,
    pub links: Vec<OfficeLink>,
    pub dde: Vec<OfficeCommand>,
    pub embedded: Vec<EmbeddedFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OfficeApplication {
    Word,
    Excel,
    Powerpoint,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MacroModule {
    pub name: String,
    pub auto_run: Vec<String>,
    pub calls: Vec<String>,
    pub source: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OfficeLink {
    pub kind: OfficeLinkKind,
    pub origin: String,
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OfficeLinkKind {
    Template,
    Object,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct OfficeCommand {
    pub origin: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedFile {
    pub name: String,
    pub size: u64,
    pub format: Format,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfDetails {
    pub version: String,
    pub encrypted: bool,
    pub objects: u64,
    pub hidden_names: u64,
    pub actions: Vec<PdfAction>,
    pub scripts: Vec<PdfScript>,
    pub embedded: Vec<EmbeddedFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PdfAction {
    pub object: String,
    pub trigger: String,
    pub action: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PdfScript {
    pub object: String,
    pub source: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptDetails {
    pub layers: Vec<ScriptLayer>,
    pub techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptLayer {
    pub method: String,
    pub text: String,
    pub truncated: bool,
}
