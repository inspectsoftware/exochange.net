use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub id: String,
    #[serde(flatten)]
    pub proof: Proof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Proof {
    Rule {
        rule: String,
    },
    Bytes {
        #[serde(skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        offset: u64,
        hex: String,
        text: String,
    },
    Code {
        #[serde(skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        line: Option<u32>,
        text: String,
    },
    Fact {
        label: String,
        value: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalId {
    RuleMalicious,
    RuleSuspicious,
    DisguisedName,
    MacroAutorun,
    RemoteContent,
    PdfActive,
    ScriptDropper,
    SignatureMismatch,
    EmbeddedProgram,
    Packed,
    Unsigned,
    CodeInjection,
    StoredSecrets,
    AnalysisEvasion,
}

#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub id: SignalId,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviourId {
    InjectsCode,
    LogsKeystrokes,
    CapturesScreen,
    ReadsClipboard,
    ReadsBrowserPasswords,
    ReadsWallets,
    DetectsDebugger,
    DetectsVirtualMachine,
    StartsWithWindows,
    CreatesTask,
    CreatesService,
    DownloadsFiles,
    TalksOverHttp,
    RunsCommands,
    DeletesBackups,
    DisablesSecurity,
    ChangesPrivileges,
    HidesCode,
    RunsMacro,
    LoadsRemoteTemplate,
    UsesDde,
    RunsPdfScript,
}

#[derive(Debug, Clone, Serialize)]
pub struct Behaviour {
    pub id: BehaviourId,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub signal: SignalId,
    pub proofs: Vec<Proof>,
}

#[derive(Debug, Clone)]
pub struct Observation {
    pub behaviour: BehaviourId,
    pub proofs: Vec<Proof>,
}

#[derive(Debug, Clone)]
pub struct ExtractedPart {
    pub name: String,
    pub bytes: Vec<u8>,
    pub is_background: bool,
}
