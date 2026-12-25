use regex::bytes::{RegexSet, RegexSetBuilder};
use report::Format;
use std::sync::LazyLock;

const SAMPLE: usize = 64 * 1024;
const SCORE_WITH_EXTENSION: u32 = 2;
const SCORE_WITHOUT_EXTENSION: u32 = 4;
const EXTENSION_BONUS: u32 = 3;
const SCORE_CONFIRMING_EXTENSION: u32 = 7;
const MIN_SYMBOLS_ONLY: usize = 200;

type Features = &'static [(u32, &'static str)];

const POWERSHELL: Features = &[
    (
        3,
        r"\b(?:function|filter)\s+(?:global:|script:)?\w+-\w+\s*(?:[{(#]|$)",
    ),
    (
        3,
        r"\[CmdletBinding\b|\[Parameter\s*\(|^\s*param\s*\(\s*(?:\[|\$|$)",
    ),
    (2, r"(?:^|[^\w,$.])\$[\w:]+\s*=[^=]"),
    (
        3,
        r"(?:^|[^\w-])(?:Get|Set|New|Add|Remove|Write|Import|Export|Invoke|Start|Stop|Test|Out|ConvertTo|ConvertFrom|Select|Where|ForEach|Register|Install|Update|Enable|Disable|Copy|Move|Join|Split|Expand|Compress|Clear|Format|Measure|Sort|Rename|Restart|Uninstall|Find|Save|Wait|Read)-[A-Z]\w{2,}(?:[ \t]+(?:[-$'(@{\\/]|\w)|[ \t]*[|;)\r\n]|$)",
    ),
    (
        1,
        r"\s-(?:eq|ne|gt|lt|like|notlike|match|and|or|not|join|split|replace|contains|bxor)\s",
    ),
    (
        2,
        r"\$(?:true|false|null|PSScriptRoot|PSVersionTable|env:\w+|ErrorActionPreference|MyInvocation)\b",
    ),
    (3, r"\[[\w.]+(?:\[\])?\]::\w+"),
    (
        2,
        r"\[(?:string|int|switch|char|byte|bool|array|hashtable|xml|void|datetime)(?:\[\])?\]\s*[$'(\d]",
    ),
    (
        2,
        r"\|\s*(?:iex|%\s*\{|\?\s*\{|select|where|foreach|out-\w+|ForEach-Object|Where-Object|Select-Object)\b",
    ),
    (
        3,
        r"\b(?:iex|iwr|irm)\b\s*[($'\x22h&]|[&.]\s*\(\s*['\x22$(]|\bIEX\b",
    ),
    (3, r"^#!.*\bpwsh\b|^#Requires\b"),
    (3, r"\bfunction\s+[\w:-]+\s*\(\s*(?:\[[\w.\[\]]+\]\s*)?\$\w"),
    (2, r"^\s*function\s+[\w:-]+\s*(?:\{\s*(?:param\b|$)|$)"),
    (2, r"\$_\.\w+|\$\(\s*\$?\w"),
    (2, r"^\s*(?:[&.]\s+)?\.\\[\w.\\-]+\.(?:ps1|exe)\b"),
];

const JAVASCRIPT: Features = &[
    (3, r"\bvar\s+[\w$]+\s*(?:=[^=]|;|,\s*[\w$]|in\s)"),
    (
        2,
        r"\b(?:let|const)\s+(?:[\w$]+|\{[^}\n]*\}|\[[^\]\n]*\])\s*=",
    ),
    (2, r"\bfunction\s*\*?\s*[\w$]*\s*\([\w$,\s{}=]*\)\s*\{"),
    (2, r"(?:\)|\b[\w$]+)\s*=>\s*[\{(\[\w$!'\x22`]"),
    (2, r"[^=!]==="),
    (
        3,
        r"\bmodule\.exports\b|\bexports\.[\w$]+\s*=|\brequire\(\s*['\x22][^'\x22\n]+['\x22]\s*\)\s*[;,.(\r\n]",
    ),
    (
        2,
        r"\b(?:document|window|console|navigator|JSON|Object|process|Math|globalThis)\.[a-zA-Z]+\s*[(.;=\[]",
    ),
    (
        4,
        r"^\s*(?:import\s+(?:[\w*{}\s,$]+\s+from\s+)?['\x22][^'\x22\n]+['\x22]|export(?:\s+(?:default|const|let|async|function|class)\b|\s*[{*]))",
    ),
    (4, r"\bnew\s+ActiveXObject\b"),
    (3, r"\bWScript\.\w+[^\n]*;\s*$"),
    (2, r"\btypeof\s+[\w$]"),
    (
        2,
        r"\b(?:eval|unescape|atob|parseInt|setTimeout|setInterval|String\.fromCharCode|decodeURIComponent|alert|Function)\s*\(",
    ),
    (3, r"['\x22]use strict['\x22]"),
    (4, r"^#!.*\bnode\b"),
    (
        2,
        r"\bclass\s+[\w$]+\s+extends\s+[\w$.]+\s*(?:\{|$)|=\s*class\b",
    ),
    (3, r"^\s*constructor\s*\([\w$,\s{}=]*\)\s*(?:\{|$)"),
    (2, r"\}\s*\)\s*\(|\)\s*\(\s*\)\s*;?\s*$"),
    (1, r"^\s*[\w$.]+\s*\([^\n]*\)\s*;\s*$"),
    (1, r"\bthis\.[\w$]+\s*[=(]"),
    (2, r"\bvar\s+[\w$]+=[^=\s]"),
];

const VBSCRIPT: Features = &[
    (
        3,
        r"^\s*(?:Dim|ReDim(?:\s+Preserve)?)\s+\w+(?:\([^)\n]*\))?(?:\s*,\s*\w+(?:\([^)\n]*\))?)*\s*(?:$|:|')",
    ),
    (3, r"^[^\n;]*\bCreateObject\s*\([^\n;]*$"),
    (
        3,
        r"\bSet\s+\w+\s*=\s*(?:\w*CreateObject|GetObject|Nothing|New\s|\w+\.)",
    ),
    (
        2,
        r"^\s*(?:End\s+(?:If|Sub|Function|With|Select)|Wend)\s*(?:$|'|:)",
    ),
    (4, r"^\s*On\s+Error\s+(?:Resume\s+Next|GoTo\s+0)"),
    (
        3,
        r"^[^\n;]*\bWScript\.(?:Echo|Quit|Sleep|Arguments|CreateObject|ScriptFullName|ScriptName|StdOut)\b[^\n;]*$",
    ),
    (1, r"\bChrW?\s*\(\s*(?:&H)?\w+\s*\)"),
    (3, r"\bStrReverse\s*\(|\bExecuteGlobal\b"),
    (2, r"^\s*(?:Execute|Eval)\s*[( ]\s*\w"),
    (2, r"\bMsgBox\s*[(\x22 ]"),
    (
        2,
        r"\bvb(?:CrLf|NewLine|Lf|Tab|Critical|YesNo|TextCompare|Information|Exclamation)\b",
    ),
    (4, r"^\s*Option\s+Explicit\s*$"),
    (
        2,
        r"^\s*(?:Private\s+|Public\s+)?(?:Sub|Function)\s+\w+\s*(?:\([^)\n]*\))?\s*(?:$|')",
    ),
    (2, r"^\s*(?:If|ElseIf)\s[^\n]*\sThen\b"),
];

const BATCH: Features = &[
    (5, r"^\s*@?echo\s+off\b"),
    (4, r"^\s*@?(?:setlocal|endlocal)\b"),
    (3, r"%~[dpnxfsatz]*\d|%\*|\s\x22?%[1-9]\x22?(?:\s|$)"),
    (3, r"^\s*@?set\s+(?:/[ap]\s+)?\x22?[\w.() -]+=[^=\n]*$"),
    (2, r"^\s*:[A-Za-z_][\w-]*\s*$"),
    (3, r"\bgoto\s+:?\w+\s*\)?\s*$"),
    (2, r"^\s*(?:@?rem\s|::)"),
    (
        4,
        r"\bif\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+[\x22%\w.\\]|defined\s+\w|errorlevel\s+\d|\x22?%\w+%\x22?\s*==)",
    ),
    (1, r"%[A-Za-z_]\w*%"),
    (
        3,
        r"^\s*@?(?:net\s+(?:stop|start|user|use|localgroup)|sc\s+(?:create|config|delete|stop|start)|reg(?:\.exe)?\s+(?:add|delete|query|import)|taskkill\s|schtasks\s|powershell(?:\.exe)?\s|cmd(?:\.exe)?\s*/|certutil(?:\.exe)?\s|bitsadmin\s|curl(?:\.exe)?\s+[-\x22h]|mshta(?:\.exe)?\s|rundll32(?:\.exe)?\s|regsvr32(?:\.exe)?\s|wscript(?:\.exe)?\s|cscript(?:\.exe)?\s|msiexec(?:\.exe)?\s|vssadmin\s|wmic\s|attrib\s+[+-]|icacls\s|netsh\s|xcopy\s|robocopy\s|bcdedit\s|wbadmin\s)",
    ),
    (
        3,
        r"^\s*@?(?:start|copy|move|del|call|cd|pushd|md|mkdir|rd|rmdir|type|title|ren)\s+(?:/\w|\x22|%|\S*\\|[\w-]+\.(?:exe|bat|cmd|com|txt|dll|zip|msi)\b)",
    ),
    (3, r">\s*nul\b"),
    (3, r"\bfor\s+(?:/[fdrl]\s+)?[^\n]*%%?~?\w\s+in\s*\("),
    (2, r"\w\^\w|\^\s*$"),
    (
        3,
        r"^\s*@?\x22?[^\s\x22^]*(?:\\|\b)[\w.-]+\.(?:exe|bat|cmd|com)\x22?(?:\s+\S|\s*$)",
    ),
    (
        2,
        r"^\s*@?(?:java|javaw|python|pythonw|py|node|npm|npx|perl|ruby|dotnet|msbuild|git|docker|mvn|gradle)\s+[\w./\\%\x22-]*[-./\\%]",
    ),
    (
        2,
        r"^\s*@?(?:pause|cls|exit(?:\s+/b(?:\s+\S+)?)?|echo\.|ver|echo\s+\S[^\n]*)\s*$",
    ),
    (4, r"![A-Za-z_]\w*!|%\w+:~-?\d+"),
];

const OTHERS: Features = &[
    (
        6,
        r"^\s*#\s*(?:include\s*[<\x22]|ifdef\b|ifndef\b|pragma\b|endif\b)",
    ),
    (5, r"^\s*using\s+(?:static\s+)?[\w.]+\s*;"),
    (4, r"^\s*namespace\s+[\w.]+\s*[{;]?\s*$"),
    (
        5,
        r"\b(?:public|private|protected|internal)\s+(?:(?:static|override|async|sealed|abstract|partial|final|virtual|readonly)\s+)*(?:class|void|string|int|bool|interface|enum|struct|String|boolean)\s+\w",
    ),
    (
        6,
        r"^\s*(?:package\s+[\w.]+\s*;|import\s+(?:static\s+)?[\w.]+(?:\.\*)?\s*;)",
    ),
    (
        5,
        r"^\s*(?:async\s+)?def\s+\w+\s*\([^\n]*(?:\)\s*(?:->[^\n]*)?:)?\s*$",
    ),
    (4, r"^\s*from\s+[\w.]+\s+import\s"),
    (
        3,
        r"^\s*import\s+[\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+)*\s*$",
    ),
    (
        3,
        r"^\s*(?:if|elif|else|for|while|with|try|except|class)\b[^\n{;]*:\s*$",
    ),
    (
        4,
        r"^\s*(?:module|class)\s+[A-Z]\w*(?:\s*<\s*[A-Z][\w:]*)?\s*$|^\s*require(?:_relative)?\s+['\x22]",
    ),
    (4, r"^\s*end\s*$"),
    (
        6,
        r"^\s*(?:use\s+(?:strict|warnings)\b|my\s+[$@%(]|sub\s+\w+\s*\{)",
    ),
    (20, r"^\s*<\?(?:php|=|xml)"),
    (
        20,
        r"^#!.*\b(?:sh|bash|zsh|dash|ksh|python[\d.]*|perl|ruby|php|lua|tclsh)\b",
    ),
    (5, r"^\s*(?:fi|done|esac)\s*;?\s*$|^\s*if\s+\[\[?\s"),
    (
        5,
        r"^package\s+\w+\s*$|^func\s+(?:\(\w+\s+\*?\w+\)\s*)?\w+\(",
    ),
    (
        5,
        r"\bfn\s+\w+\s*[(<]|\blet\s+mut\s|^\s*use\s+\w+::|^\s*impl\b",
    ),
    (
        4,
        r"^\s*local\s+(?:function\s|\w+\s*=)|\bthen\s*$[^\n]*\n[^\n]*\n?[^\n]*\bend\b",
    ),
    (
        5,
        r"(?i)^\s*(?:SELECT\s[^\n]*\sFROM\s|INSERT\s+INTO\s|CREATE\s+(?:TABLE|PROCEDURE|DATABASE|VIEW|INDEX)\s|ALTER\s+TABLE\s|DECLARE\s+@)",
    ),
    (
        5,
        r"^\s*(?:export\s+)?(?:declare\s+)?(?:interface\s+\w+[^\n]*\{|type\s+\w+(?:<[^\n]*>)?\s*=|enum\s+\w+\s*\{|abstract\s+class\s)",
    ),
    (
        4,
        r"\w\??:\s*(?:string|number|boolean|void|any|unknown|never)(?:\[\])?\s*[;,)=|{]",
    ),
    (
        6,
        r"^\s*import\s+type\s|^\s*declare\s+(?:module|const|function|global)\b",
    ),
    (
        6,
        r"^\s*@(?:media|import|font-face|charset|keyframes|supports)\b|^\s*:root\s*\{",
    ),
    (
        6,
        r"[\w\])]\s*\{\s*(?:-?[a-z][a-z-]*\s*:\s*[^;{}()=\n]+;\s*)+(?:-?[a-z][a-z-]*\s*:\s*[^;{}()=\n]+)?\}",
    ),
    (
        4,
        r"^\s*[.#]?[\w-]+(?:[.#:>, ][\w.#:>, -]*)?\s*\{\s*\n\s*-?[a-z][a-z-]*\s*:\s*[^;{}\n]+;",
    ),
    (
        10,
        r"^(?:diff --git |@@ -\d+|Index: |Windows Registry Editor|REGEDIT4)",
    ),
    (5, r"^\[[\w .:/\\@-]+\]\s*$"),
    (20, r"^```"),
    (
        12,
        r"^\s*(?:fu(?:nc(?:tion)?)?!\s|endf(?:unc(?:tion)?)?\s*$|let\s+[gsabwl]:\w)",
    ),
    (4, r"\]\(https?://|^#{1,4}\s+\w[^\n{}();$]*\n\s*\n"),
    (4, r"^[\w-]+:\s*$\n\s+-?\s*[\w-]+:?\s"),
    (4, r"(?:^\[?\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d[^\n]*\n){3}"),
    (
        12,
        r"(?i)\bAs\s+(?:String|Integer|Long|Object|Boolean|Variant|New)\b|^\s*Imports\s+\w|^Attribute\s+VB_|^VERSION\s+\d",
    ),
    (
        6,
        r"(?i)^\s*(?:EndFunc|EndIf|Func\s+\w+\s*\(|cmake_minimum_required|#NoEnv|#NoTrayIcon)",
    ),
    (4, r"\w\s*:=\s"),
    (5, r"^[\w.$()/-]+\s*:[^=\n]*\n\t\S"),
];

struct Language {
    format: Format,
    extensions: &'static [&'static str],
    features: Matcher,
}

struct Matcher {
    set: RegexSet,
    weights: Vec<u32>,
}

impl Matcher {
    fn new(features: Features, ignores_case: bool) -> Option<Self> {
        let set = RegexSetBuilder::new(features.iter().map(|(_, pattern)| pattern))
            .multi_line(true)
            .crlf(true)
            .unicode(false)
            .case_insensitive(ignores_case)
            .build()
            .ok()?;
        let weights = features.iter().map(|(weight, _)| *weight).collect();
        Some(Self { set, weights })
    }

    fn score(&self, sample: &str) -> u32 {
        self.set
            .matches(sample.as_bytes())
            .iter()
            .filter_map(|index| self.weights.get(index))
            .sum()
    }
}

static LANGUAGES: LazyLock<Option<Vec<Language>>> = LazyLock::new(|| {
    [
        (
            Format::Powershell,
            &["ps1", "psm1", "psd1"][..],
            POWERSHELL,
            true,
        ),
        (
            Format::Javascript,
            &["js", "jse", "mjs", "cjs"][..],
            JAVASCRIPT,
            false,
        ),
        (Format::Vbscript, &["vbs", "vbe"][..], VBSCRIPT, true),
        (Format::Batch, &["bat", "cmd"][..], BATCH, true),
    ]
    .into_iter()
    .map(|(format, extensions, features, ignores_case)| {
        Some(Language {
            format,
            extensions,
            features: Matcher::new(features, ignores_case)?,
        })
    })
    .collect()
});

static OTHER_LANGUAGES: LazyLock<Option<Matcher>> = LazyLock::new(|| Matcher::new(OTHERS, false));

pub fn identify(name: &str, text: &str) -> Option<Format> {
    let extension = name.rsplit_once('.').map(|(_, extension)| extension);
    let has_extension = |language: &Language| {
        extension.is_some_and(|extension| {
            language
                .extensions
                .iter()
                .any(|known| known.eq_ignore_ascii_case(extension))
        })
    };
    let languages = LANGUAGES.as_ref()?;
    let hinted = languages.iter().find(|language| has_extension(language));
    let sample = code_sample(text);
    if is_data(&sample) {
        return None;
    }
    if is_symbols_only(&sample) {
        return Some(Format::Javascript);
    }
    let confirmed =
        hinted.filter(|language| language.features.score(&sample) >= SCORE_CONFIRMING_EXTENSION);
    if let Some(language) = confirmed {
        return Some(language.format);
    }
    let others = OTHER_LANGUAGES.as_ref()?.score(&sample);
    languages
        .iter()
        .map(|language| {
            let score = language.features.score(&sample);
            let is_hinted = hinted.is_some_and(|hinted| hinted.format == language.format);
            let (needed, bonus) = if is_hinted {
                (SCORE_WITH_EXTENSION, EXTENSION_BONUS)
            } else {
                (SCORE_WITHOUT_EXTENSION, 0)
            };
            let is_enough = score >= needed && score + bonus > others;
            (if is_enough { score + bonus } else { 0 }, language.format)
        })
        .filter(|(score, _)| *score > 0)
        .reduce(|best, next| if next.0 > best.0 { next } else { best })
        .map(|(_, format)| format)
        .or_else(|| {
            let runs_as_named = others == 0 && !sample.is_empty() && !is_encoded(&sample);
            hinted
                .filter(|_| runs_as_named)
                .map(|language| language.format)
        })
}

fn is_encoded(sample: &str) -> bool {
    sample.starts_with("#@~^")
}

fn code_sample(text: &str) -> String {
    let mut sample = String::new();
    let mut rest = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    while !rest.is_empty() && sample.len() < SAMPLE {
        let block_end = [("/*", "*/"), ("<#", "#>")]
            .iter()
            .find(|(open, _)| rest.starts_with(open))
            .map(|(_, close)| rest.find(close).map_or(rest.len(), |end| end + close.len()));
        if let Some(end) = block_end {
            rest = rest.get(end..).unwrap_or("").trim_start();
            continue;
        }
        let end = rest.find('\n').map_or(rest.len(), |end| end + 1);
        let line = rest.get(..end).unwrap_or("");
        if !is_comment(line) {
            let mut kept = line.len().min(SAMPLE);
            while !line.is_char_boundary(kept) {
                kept -= 1;
            }
            sample.push_str(line.get(..kept).unwrap_or(""));
        }
        rest = rest.get(end..).unwrap_or("");
        let indent = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        let next = rest.get(indent..).unwrap_or("");
        if next.starts_with("/*") || next.starts_with("<#") {
            rest = next;
        }
    }
    sample
}

fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    let is_directive = line.starts_with("#!")
        || line
            .get(..9)
            .is_some_and(|start| start.eq_ignore_ascii_case("#requires"))
        || line.starts_with("#include")
        || line.starts_with("#if")
        || line.starts_with("#pragma");
    line.is_empty()
        || line.starts_with("//")
        || (line.starts_with('#') && !is_directive && !line.starts_with("#N"))
        || (line.starts_with('\'') && !line.trim_end().ends_with(['\'', ',', ';', ')']))
}

fn is_data(sample: &str) -> bool {
    let text = sample.trim();
    if text.is_empty() || text.starts_with('<') {
        return true;
    }
    let after_open = text
        .strip_prefix(['{', '['])
        .map(str::trim_start)
        .unwrap_or("");
    let has_quoted_key = text.starts_with('{')
        && after_open.strip_prefix('"').is_some_and(|key| {
            key.split_once('"')
                .is_some_and(|(_, after)| after.trim_start().starts_with(':'))
        });
    let is_list = text.starts_with('[')
        && after_open.starts_with(['"', '{', '[', '-', ']'])
        && !text.contains(['(', ';']);
    has_quoted_key || is_list || text == "{}" || text == "[]"
}

pub fn is_symbols_only(text: &str) -> bool {
    let is_symbol = |byte: &u8| b"[]()!+".contains(byte) || byte.is_ascii_whitespace();
    let bytes = text.as_bytes();
    let bytes = bytes.get(..SAMPLE).unwrap_or(bytes);
    bytes.len() >= MIN_SYMBOLS_ONLY
        && bytes.iter().filter(|byte| is_symbol(byte)).count() * 100 >= bytes.len() * 98
        && bytes.windows(3).any(|symbols| symbols == b"![]")
}
