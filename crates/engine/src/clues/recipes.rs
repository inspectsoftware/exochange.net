use report::{BehaviourId, SignalId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Term {
    Function(&'static str),
    Phrase(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub enum Meaning {
    Signal(SignalId),
    Behaviour(BehaviourId),
}

pub struct Need {
    pub at_least: usize,
    pub terms: &'static [Term],
}

pub struct Recipe {
    pub means: &'static [Meaning],
    pub needs: &'static [Need],
}

impl Recipe {
    pub fn terms(&self) -> impl Iterator<Item = Term> {
        self.needs.iter().flat_map(|need| need.terms).copied()
    }
}

use Term::{Function, Phrase};

const fn any(terms: &'static [Term]) -> Need {
    Need { at_least: 1, terms }
}

const fn several(at_least: usize, terms: &'static [Term]) -> Need {
    Need { at_least, terms }
}

const fn behaviour(id: BehaviourId) -> Meaning {
    Meaning::Behaviour(id)
}

const fn signal(id: SignalId) -> Meaning {
    Meaning::Signal(id)
}

const INJECTION: &[Meaning] = &[
    signal(SignalId::CodeInjection),
    behaviour(BehaviourId::InjectsCode),
];
const BROWSER_SECRETS: &[Meaning] = &[
    signal(SignalId::StoredSecrets),
    behaviour(BehaviourId::ReadsBrowserPasswords),
];
const WALLET_SECRETS: &[Meaning] = &[
    signal(SignalId::StoredSecrets),
    behaviour(BehaviourId::ReadsWallets),
];
const DEBUGGER_CHECK: &[Meaning] = &[
    signal(SignalId::AnalysisEvasion),
    behaviour(BehaviourId::DetectsDebugger),
];
const MACHINE_CHECK: &[Meaning] = &[
    signal(SignalId::AnalysisEvasion),
    behaviour(BehaviourId::DetectsVirtualMachine),
];

const WRITE_ELSEWHERE: Need = any(&[
    Function("WriteProcessMemory"),
    Function("NtWriteVirtualMemory"),
]);
const START_ELSEWHERE: Need = any(&[
    Function("CreateRemoteThread"),
    Function("CreateRemoteThreadEx"),
    Function("NtCreateThreadEx"),
    Function("RtlCreateUserThread"),
    Function("QueueUserAPC"),
    Function("NtQueueApcThread"),
    Function("SetThreadContext"),
    Function("Wow64SetThreadContext"),
    Function("NtSetContextThread"),
]);
const TAKE_OVER_THREAD: Need = any(&[
    Function("CreateRemoteThread"),
    Function("CreateRemoteThreadEx"),
    Function("NtCreateThreadEx"),
    Function("RtlCreateUserThread"),
    Function("NtQueueApcThread"),
    Function("SetThreadContext"),
    Function("Wow64SetThreadContext"),
    Function("NtSetContextThread"),
]);
const RESERVE_ELSEWHERE: Need = any(&[
    Function("VirtualAllocEx"),
    Function("VirtualAllocExNuma"),
    Function("NtAllocateVirtualMemory"),
    Function("NtUnmapViewOfSection"),
]);

const BROWSER_PROFILES: Need = any(&[
    Phrase("\\Google\\Chrome\\User Data"),
    Phrase("\\Microsoft\\Edge\\User Data"),
    Phrase("\\BraveSoftware\\Brave-Browser"),
    Phrase("\\Opera Software\\Opera"),
    Phrase("\\Yandex\\YandexBrowser"),
    Phrase("\\Vivaldi\\User Data"),
    Phrase("\\Chromium\\User Data"),
    Phrase("\\Mozilla\\Firefox\\Profiles"),
    Phrase("\\User Data\\Default"),
]);
const BROWSER_STORES: Need = any(&[
    Phrase("\\Login Data"),
    Phrase("Login Data"),
    Phrase("password_value"),
    Phrase("encryptedPassword"),
    Phrase("logins.json"),
    Phrase("signons.sqlite"),
    Phrase("moz_logins"),
    Phrase("key4.db"),
    Phrase("key3.db"),
]);

const HTTP_REQUEST: Need = any(&[
    Function("HttpSendRequest"),
    Function("HttpSendRequestEx"),
    Function("InternetOpenUrl"),
    Function("WinHttpSendRequest"),
    Function("URLDownloadToFile"),
    Function("URLDownloadToCacheFile"),
    Function("curl_easy_perform"),
    Function("HttpWebRequest"),
    Function("WebClient"),
    Function("HttpClient"),
]);
const START_PROGRAM: Need = any(&[
    Function("CreateProcess"),
    Function("CreateProcessAsUser"),
    Function("ShellExecute"),
    Function("ShellExecuteEx"),
    Function("WinExec"),
    Function("_popen"),
    Function("_wpopen"),
    Function("_wsystem"),
    Function("ProcessStartInfo"),
]);
const WRITE_REGISTRY: Need = any(&[
    Function("RegSetValueEx"),
    Function("RegSetValue"),
    Function("RegSetKeyValue"),
    Function("NtSetValueKey"),
    Function("SHSetValue"),
    Function("SetValue"),
    Phrase("reg add "),
    Phrase("reg.exe add "),
]);

pub const RECIPES: &[Recipe] = &[
    Recipe {
        means: INJECTION,
        needs: &[WRITE_ELSEWHERE, RESERVE_ELSEWHERE, START_ELSEWHERE],
    },
    Recipe {
        means: INJECTION,
        needs: &[
            any(&[Function("NtMapViewOfSection")]),
            any(&[Function("NtCreateSection")]),
            TAKE_OVER_THREAD,
        ],
    },
    Recipe {
        means: BROWSER_SECRETS,
        needs: &[BROWSER_PROFILES, BROWSER_STORES],
    },
    Recipe {
        means: WALLET_SECRETS,
        needs: &[several(
            2,
            &[
                Phrase("wallet.dat"),
                Phrase("\\Ethereum\\keystore"),
                Phrase("\\Electrum\\wallets"),
                Phrase("\\Electrum-LTC\\wallets"),
                Phrase("\\ElectronCash\\wallets"),
                Phrase("\\Exodus\\exodus.wallet"),
                Phrase("\\atomic\\Local Storage"),
                Phrase("\\Coinomi\\Coinomi\\wallets"),
                Phrase("\\Guarda\\Local Storage"),
                Phrase("\\com.liberty.jaxx"),
                Phrase("\\Binance\\app-store"),
                Phrase("\\MultiDoge\\multidoge.wallet"),
                Phrase("\\Ledger Live"),
                Phrase("\\WalletWasabi\\Client\\Wallets"),
                Phrase("nkbihfbeogaeaoehlefnkodbefgpgknn"),
                Phrase("ibnejdfjmmkpcnlpebklmnkoeoihofec"),
                Phrase("bfnaelmomeimhlpmgjnjophhpkkoljpa"),
                Phrase("fhbohimaelbohpjbbldcngcnapndodjp"),
                Phrase("hnfanknocfeofbddgcijnmhnfnkdnaad"),
                Phrase("egjidjbpglichdcondbcbdnbeeppgdph"),
            ],
        )],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DetectsDebugger)],
        needs: &[
            any(&[Function("CheckRemoteDebuggerPresent")]),
            any(&[
                Function("NtQueryInformationProcess"),
                Function("NtSetInformationThread"),
            ]),
        ],
    },
    Recipe {
        means: &[signal(SignalId::AnalysisEvasion)],
        needs: &[
            any(&[Function("CheckRemoteDebuggerPresent")]),
            any(&[Function("NtSetInformationThread")]),
        ],
    },
    Recipe {
        means: DEBUGGER_CHECK,
        needs: &[several(
            3,
            &[
                Phrase("ollydbg"),
                Phrase("x64dbg"),
                Phrase("x32dbg"),
                Phrase("immunitydebugger"),
                Phrase("ida64.exe"),
                Phrase("idaq.exe"),
                Phrase("idaq64.exe"),
                Phrase("windbg.exe"),
                Phrase("wireshark"),
                Phrase("dumpcap"),
                Phrase("fiddler"),
                Phrase("httpdebugger"),
                Phrase("processhacker"),
                Phrase("procmon"),
                Phrase("procexp"),
                Phrase("tcpview"),
                Phrase("regmon"),
                Phrase("filemon"),
                Phrase("pestudio"),
                Phrase("lordpe"),
                Phrase("importrec"),
                Phrase("dnspy"),
                Phrase("de4dot"),
                Phrase("scylla_x64"),
                Phrase("cheatengine"),
            ],
        )],
    },
    Recipe {
        means: MACHINE_CHECK,
        needs: &[several(
            2,
            &[
                Phrase("cuckoomon.dll"),
                Phrase("joeboxserver"),
                Phrase("joeboxcontrol"),
                Phrase("vboxservice"),
                Phrase("vboxtray"),
                Phrase("vboxguest"),
                Phrase("vboxmouse"),
                Phrase("vboxhook"),
                Phrase("vbox__"),
                Phrase("vmtoolsd"),
                Phrase("vmwaretray"),
                Phrase("vmwareuser"),
                Phrase("vmacthlp"),
                Phrase("vmhgfs"),
                Phrase("vmmouse"),
                Phrase("vmsrvc.exe"),
                Phrase("vmusrvc.exe"),
                Phrase("prl_tools.exe"),
                Phrase("prl_cc.exe"),
                Phrase("xenservice.exe"),
                Phrase("qemu-ga"),
                Phrase("SystemBiosVersion"),
                Phrase("VideoBiosVersion"),
                Phrase("wine_get_unix_file_name"),
            ],
        )],
    },
    Recipe {
        means: MACHINE_CHECK,
        needs: &[
            any(&[Phrase("Win32_ComputerSystem")]),
            any(&[Phrase("vmware"), Phrase("VirtualBox")]),
        ],
    },
    Recipe {
        means: MACHINE_CHECK,
        needs: &[any(&[Phrase("SbieDll.dll")])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::LogsKeystrokes)],
        needs: &[
            any(&[
                Function("SetWindowsHookEx"),
                Function("GetAsyncKeyState"),
                Function("GetKeyboardState"),
                Function("GetRawInputData"),
            ]),
            several(
                2,
                &[
                    Phrase("[enter]"),
                    Phrase("[backspace]"),
                    Phrase("[back]"),
                    Phrase("[capslock"),
                    Phrase("[caps lock"),
                    Phrase("[tab]"),
                    Phrase("[ctrl]"),
                    Phrase("[shift]"),
                    Phrase("[space]"),
                    Phrase("[del]"),
                    Phrase("[esc]"),
                    Phrase("keylog"),
                ],
            ),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::CapturesScreen)],
        needs: &[any(&[Function("CopyFromScreen")])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::CapturesScreen)],
        needs: &[
            any(&[Function("BitBlt"), Function("StretchBlt")]),
            any(&[Function("GetDesktopWindow")]),
            any(&[
                Function("GdipSaveImageToStream"),
                Function("GdipSaveImageToFile"),
            ]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::ReadsClipboard)],
        needs: &[
            any(&[Function("GetClipboardData")]),
            any(&[
                Function("AddClipboardFormatListener"),
                Function("SetClipboardViewer"),
                Function("GetClipboardSequenceNumber"),
            ]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::StartsWithWindows)],
        needs: &[any(&[Phrase("\\CurrentVersion\\Run")]), WRITE_REGISTRY],
    },
    Recipe {
        means: &[behaviour(BehaviourId::StartsWithWindows)],
        needs: &[
            any(&[Phrase("\\Start Menu\\Programs\\Startup")]),
            any(&[Function("CopyFile"), Function("CreateShortcut")]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::CreatesTask)],
        needs: &[any(&[
            Phrase("schtasks /create"),
            Phrase("schtasks.exe /create"),
            Phrase("/create /tn"),
            Phrase("/create /sc"),
            Phrase("/create /f"),
            Phrase("Register-ScheduledTask"),
            Function("RegisterTaskDefinition"),
        ])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::CreatesService)],
        needs: &[
            any(&[Function("CreateService")]),
            any(&[Function("OpenSCManager")]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DownloadsFiles)],
        needs: &[any(&[
            Function("URLDownloadToFile"),
            Function("URLDownloadToCacheFile"),
            Phrase("bitsadmin /transfer"),
            Phrase("Start-BitsTransfer"),
            Phrase("certutil -urlcache"),
            Phrase("Invoke-WebRequest"),
        ])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DownloadsFiles)],
        needs: &[
            any(&[
                Function("InternetReadFile"),
                Function("InternetReadFileEx"),
                Function("WinHttpReadData"),
            ]),
            HTTP_REQUEST,
            any(&[Function("WriteFile")]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DownloadsFiles)],
        needs: &[
            any(&[Function("WebClient")]),
            any(&[
                Function("DownloadFile"),
                Function("DownloadFileAsync"),
                Function("DownloadFileTaskAsync"),
                Function("DownloadData"),
                Function("DownloadString"),
            ]),
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::TalksOverHttp)],
        needs: &[HTTP_REQUEST],
    },
    Recipe {
        means: &[behaviour(BehaviourId::RunsCommands)],
        needs: &[
            any(&[
                Phrase("cmd /c"),
                Phrase("cmd.exe /c"),
                Phrase("cmd.exe\" /c"),
                Phrase("powershell -"),
                Phrase("powershell.exe -"),
                Phrase("powershell.exe\" -"),
                Phrase("wscript.exe "),
                Phrase("cscript.exe "),
                Phrase("mshta.exe "),
            ]),
            START_PROGRAM,
        ],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DeletesBackups)],
        needs: &[any(&[
            Phrase("delete shadows"),
            Phrase("shadowcopy delete"),
            Phrase("wbadmin delete"),
            Phrase("recoveryenabled no"),
            Phrase("bootstatuspolicy ignoreallfailures"),
        ])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::DisablesSecurity)],
        needs: &[any(&[
            Phrase("DisableAntiSpyware"),
            Phrase("DisableRealtimeMonitoring"),
            Phrase("DisableBehaviorMonitoring"),
            Phrase("DisableIOAVProtection"),
            Phrase("Add-MpPreference"),
            Phrase("Set-MpPreference"),
            Phrase("stop windefend"),
            Phrase("allprofiles state off"),
            Phrase("firewall set opmode disable"),
        ])],
    },
    Recipe {
        means: &[behaviour(BehaviourId::ChangesPrivileges)],
        needs: &[
            any(&[
                Function("AdjustTokenPrivileges"),
                Function("NtAdjustPrivilegesToken"),
                Function("RtlAdjustPrivilege"),
            ]),
            any(&[
                Phrase("SeDebugPrivilege"),
                Phrase("SeTcbPrivilege"),
                Phrase("SeTakeOwnershipPrivilege"),
                Phrase("SeLoadDriverPrivilege"),
                Phrase("SeImpersonatePrivilege"),
            ]),
        ],
    },
];
