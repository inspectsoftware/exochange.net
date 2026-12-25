use crate::session::Session;
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use report::{BehaviourId, Format};
use std::sync::LazyLock;

const MAX_MATCHES: usize = 4;
const AUTOMATON_BYTES: usize = 32 * 1024 * 1024;

const POWERSHELL: u8 = 1;
const JAVASCRIPT: u8 = 2;
const VBSCRIPT: u8 = 4;
const BATCH: u8 = 8;
const EVERY: u8 = POWERSHELL | JAVASCRIPT | VBSCRIPT | BATCH;
const HOSTED: u8 = POWERSHELL | VBSCRIPT | BATCH;

struct Pattern {
    behaviour: BehaviourId,
    formats: u8,
    pattern: &'static str,
}

const fn pattern(behaviour: BehaviourId, formats: u8, pattern: &'static str) -> Pattern {
    Pattern {
        behaviour,
        formats,
        pattern,
    }
}

const PATTERNS: &[Pattern] = &[
    pattern(
        BehaviourId::InjectsCode,
        EVERY,
        r"\b(?:WriteProcessMemory|CreateRemoteThread|VirtualAllocEx|QueueUserAPC|NtMapViewOfSection|RtlCreateUserThread|SetThreadContext|NtUnmapViewOfSection)",
    ),
    pattern(
        BehaviourId::InjectsCode,
        POWERSHELL,
        r"\b(?:GetDelegateForFunctionPointer|VirtualAlloc|EnumSystemLocales[AW]?|CallWindowProc)\b",
    ),
    pattern(
        BehaviourId::LogsKeystrokes,
        EVERY,
        r"\b(?:GetAsyncKeyState|GetKeyboardState|SetWindowsHookEx|WH_KEYBOARD_LL)",
    ),
    pattern(
        BehaviourId::CapturesScreen,
        EVERY,
        r"\.CopyFromScreen\b|\bBitBlt\b|\bPrintWindow\b|desktopCapturer|\bscreencapture\b",
    ),
    pattern(
        BehaviourId::ReadsClipboard,
        EVERY,
        r"\bGet-Clipboard\b|Clipboard\]?::Get(?:Text|DataObject|Data|Image)|\bGetClipboardData\b|clipboard\.readText|parentWindow\.clipboardData",
    ),
    pattern(
        BehaviourId::ReadsBrowserPasswords,
        EVERY,
        r"\\+Login Data\b|\blogins\.json|\bkey[34]\.db\b|\\User Data\\+[^\n]{0,60}(?:Cookies|Web Data|Local State)|\\User Data\\+(?:Default|Local State)|\bIntelliForms\b|\bCryptUnprotectData\b|Mozilla\\+Firefox\\+Profiles",
    ),
    pattern(
        BehaviourId::ReadsWallets,
        EVERY,
        r"\bwallet\.dat\b|\\(?:Exodus|Electrum|Ethereum|atomic|Coinomi|Guarda|Armory|Bytecoin|Zcash|Jaxx Liberty)\\|nkbihfbeogaeaoehlefnkodbefgpgknn|\bfhbohimaelbohpjbbldcngcnapndodjp\b",
    ),
    pattern(
        BehaviourId::DetectsDebugger,
        EVERY,
        r"\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)\b|Debugger\]::IsAttached",
    ),
    pattern(
        BehaviourId::DetectsVirtualMachine,
        EVERY,
        r"\b(?:vmtoolsd|VBoxService|VBoxTray|VBoxGuest|SbieDll|wireshark|procmon|vmsrvc|vmusrvc|joeboxserver|qemu-ga)\b|(?:Manufacturer|Model|Caption|SerialNumber)\b[^\n]{0,60}(?:VMware|VirtualBox|QEMU|Virtual Machine|innotek|Xen)",
    ),
    pattern(
        BehaviourId::StartsWithWindows,
        EVERY,
        r#"\\CurrentVersion\\+(?:Policies\\+Explorer\\+)?Run(?:Once|Services)?(?:\\|\b)|\\Start Menu\\+Programs\\+Startup\b|shell:startup|GetFolderPath\([^\n)]{0,40}Startup|SpecialFolders\W{1,4}(?:AllUsers)?Startup|\\Winlogon\b[^\n]{0,60}\b(?:Shell|Userinit)\b|__EventFilter\b|CommandLineEventConsumer"#,
    ),
    pattern(
        BehaviourId::CreatesTask,
        EVERY,
        r#"\bschtasks(?:\.exe)?\b"?[^\n]{0,40}[/-]create\b|\b(?:Register|New)-ScheduledTask(?:Action|Trigger)?\b|\bRegister-ScheduledJob\b|\bRegisterTaskDefinition\b|\bSchedule\.Service\b"#,
    ),
    pattern(
        BehaviourId::CreatesService,
        EVERY,
        r#"\bsc\.exe\b"?\s+(?:\\\\\S+\s+)?create\b|\bNew-Service\b|\bCreateService[AW]?\s*\("#,
    ),
    pattern(
        BehaviourId::CreatesService,
        JAVASCRIPT | VBSCRIPT | BATCH,
        r"\bsc\s+(?:\\\\\S+\s+)?create\s",
    ),
    pattern(
        BehaviourId::DownloadsFiles,
        EVERY,
        r"\bURLDownloadToFile[AW]?\b",
    ),
    pattern(
        BehaviourId::TalksOverHttp,
        HOSTED,
        r"\b(?:Net\.WebClient|Net\.(?:Http)?WebRequest|Net\.Http\.HttpClient|Invoke-RestMethod|Invoke-WebRequest|XMLHTTP|WinHttpRequest)\b",
    ),
    pattern(
        BehaviourId::TalksOverHttp,
        JAVASCRIPT,
        r#"ActiveXObject\W{1,3}[\w.]{0,20}(?:XMLHTTP|WinHttp)|\brequire\(["'](?:node:)?https?["']\)"#,
    ),
    pattern(
        BehaviourId::DeletesBackups,
        EVERY,
        r#"\bvssadmin(?:\.exe)?\b"?[^\n]{0,20}\bdelete\s+shadows|\bvssadmin(?:\.exe)?\b"?[^\n]{0,20}\bresize\s+shadowstorage|\bshadowcopy\b[^\n]{0,20}\bdelete\b|\bWin32_ShadowCopy\b[^\n]{0,80}(?:Delete|Remove-)|\bwbadmin(?:\.exe)?\b"?\s+delete\b|\bbcdedit(?:\.exe)?\b"?[^\n]{0,60}(?:recoveryenabled\s+no|ignoreallfailures)"#,
    ),
    pattern(
        BehaviourId::DisablesSecurity,
        EVERY,
        r#"\bSet-MpPreference\b[^\n]{0,200}-(?:Disable\w+|MAPSReporting|SubmitSamplesConsent)|\bAdd-MpPreference\b[^\n]{0,200}-Exclusion|\b(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableAntiVirus|DisableBehaviorMonitoring|TamperProtection)\b|\bamsi(?:InitFailed|ScanBuffer|Utils|Context|Session)\b|\bEtwEventWrite\b|\badvfirewall\b[^\n]{0,60}\bstate\s+off\b|\bfirewall\s+set\s+opmode\b[^\n]{0,40}disable|\bSet-NetFirewallProfile\b[^\n]{0,120}-Enabled\s+\W?False|\b(?:sc(?:\.exe)?\s+(?:stop|delete|config)|net(?:\.exe)?\s+stop|Stop-Service)\b[^\n]{0,40}\b(?:WinDefend|MsMpSvc|SecurityHealthService|wscsvc|mpssvc|Sense|WdNisSvc)\b|\btaskkill\b[^\n]{0,60}\b(?:MsMpEng|avp|avgnt|ekrn|mbam\w*)\b"#,
    ),
    pattern(
        BehaviourId::DisablesSecurity,
        EVERY,
        r"\bEnableLUA\b[^\n]{0,60}\b0\b|\bConsentPromptBehaviorAdmin\b[^\n]{0,60}\b0\b",
    ),
    pattern(
        BehaviourId::ChangesPrivileges,
        EVERY,
        r#"-Verb\s+["']?RunAs\b|["']runas["']|\bSeDebugPrivilege\b|\bAdjustTokenPrivileges\b|\blocalgroup\s+"?administrators"?\b[^\n]{0,60}/add|\bAdd-LocalGroupMember\b[^\n]{0,80}Administrators|\bms-settings\\+shell\\+open\\+command\b|\bfodhelper\b|\bcomputerdefaults\.exe\b"#,
    ),
];

struct Matcher {
    set: RegexSet,
    members: Vec<(BehaviourId, Regex)>,
}

impl Matcher {
    fn new(format: u8) -> Option<Self> {
        let chosen: Vec<&Pattern> = PATTERNS
            .iter()
            .filter(|pattern| pattern.formats & format != 0)
            .collect();
        let set = RegexSetBuilder::new(chosen.iter().map(|pattern| pattern.pattern))
            .case_insensitive(true)
            .unicode(false)
            .size_limit(AUTOMATON_BYTES)
            .dfa_size_limit(AUTOMATON_BYTES)
            .build()
            .ok()?;
        let members = chosen
            .iter()
            .map(|pattern| {
                RegexBuilder::new(pattern.pattern)
                    .case_insensitive(true)
                    .unicode(false)
                    .build()
                    .ok()
                    .map(|regex| (pattern.behaviour, regex))
            })
            .collect::<Option<_>>()?;
        Some(Self { set, members })
    }
}

static POWERSHELL_MATCHER: LazyLock<Option<Matcher>> = LazyLock::new(|| Matcher::new(POWERSHELL));
static JAVASCRIPT_MATCHER: LazyLock<Option<Matcher>> = LazyLock::new(|| Matcher::new(JAVASCRIPT));
static VBSCRIPT_MATCHER: LazyLock<Option<Matcher>> = LazyLock::new(|| Matcher::new(VBSCRIPT));
static BATCH_MATCHER: LazyLock<Option<Matcher>> = LazyLock::new(|| Matcher::new(BATCH));

pub fn find(session: &Session, format: Format, view: &str) -> Vec<(BehaviourId, usize)> {
    let matcher = match format {
        Format::Powershell => POWERSHELL_MATCHER.as_ref(),
        Format::Javascript => JAVASCRIPT_MATCHER.as_ref(),
        Format::Vbscript => VBSCRIPT_MATCHER.as_ref(),
        _ => BATCH_MATCHER.as_ref(),
    };
    let Some(matcher) = matcher.filter(|_| !view.is_empty()) else {
        return Vec::new();
    };
    matcher
        .set
        .matches(view.as_bytes())
        .into_iter()
        .filter_map(|index| matcher.members.get(index))
        .filter(|(behaviour, _)| !session.has_seen_enough(*behaviour))
        .flat_map(|(behaviour, regex)| {
            regex
                .find_iter(view.as_bytes())
                .take(MAX_MATCHES)
                .map(|found| (*behaviour, found.start()))
        })
        .collect()
}
