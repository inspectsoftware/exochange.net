use crate::fixtures::{has, lines, run};
use report::{BehaviourId, Format};

#[test]
fn behaviours_are_seen_with_their_line() {
    let cases = [
        (
            Format::Batch,
            BehaviourId::StartsWithWindows,
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Tool /d C:\\tool.exe",
        ),
        (
            Format::Batch,
            BehaviourId::CreatesTask,
            "schtasks /create /tn Tool /tr C:\\tool.exe /sc onlogon",
        ),
        (
            Format::Batch,
            BehaviourId::CreatesService,
            "sc create Tool binPath= C:\\tool.exe",
        ),
        (
            Format::Batch,
            BehaviourId::DeletesBackups,
            "vssad¤min delete shad¤ows /all /quiet",
        ),
        (
            Format::Batch,
            BehaviourId::DisablesSecurity,
            "netsh advfirewall set allprofiles state off",
        ),
        (
            Format::Batch,
            BehaviourId::RunsCommands,
            "start notepad.exe",
        ),
        (
            Format::Batch,
            BehaviourId::DownloadsFiles,
            "curl -o a.json https://example.test/a.json",
        ),
        (
            Format::Powershell,
            BehaviourId::DisablesSecurity,
            "Set-MpPref¤erence -DisableRealtimeMoni¤toring $true",
        ),
        (
            Format::Powershell,
            BehaviourId::DisablesSecurity,
            "Add-MpPref¤erence -Exclus¤ionPath C:\\",
        ),
        (
            Format::Powershell,
            BehaviourId::StartsWithWindows,
            "New-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name Tool -Value C:\\tool.exe",
        ),
        (
            Format::Powershell,
            BehaviourId::CreatesTask,
            "Register-ScheduledTask -TaskName Tool -Action $a",
        ),
        (
            Format::Powershell,
            BehaviourId::ReadsClipboard,
            "$c = Get-Clipboard",
        ),
        (
            Format::Powershell,
            BehaviourId::CapturesScreen,
            "$g.CopyFromScr¤een(0, 0, 0, 0, $size)",
        ),
        (
            Format::Powershell,
            BehaviourId::InjectsCode,
            "$k::CreateRemoteThr¤ead($h, 0, 0, $a, 0, 0, 0)",
        ),
        (
            Format::Powershell,
            BehaviourId::ReadsBrowserPasswords,
            "Copy-Item \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default\\Login Da¤ta\" $t",
        ),
        (
            Format::Powershell,
            BehaviourId::ReadsWallets,
            "Get-ChildItem $env:APPDATA -Filter wallet.d¤at",
        ),
        (
            Format::Powershell,
            BehaviourId::LogsKeystrokes,
            "$api::GetAsyncKeySt¤ate($i)",
        ),
        (
            Format::Powershell,
            BehaviourId::DownloadsFiles,
            "Invoke-WebRequest https://example.test/a.csv -OutFile a.csv",
        ),
        (
            Format::Powershell,
            BehaviourId::DetectsVirtualMachine,
            "Get-Process vmtoolsd",
        ),
        (
            Format::Powershell,
            BehaviourId::ChangesPrivileges,
            "Start-Process tool.exe -Verb RunAs",
        ),
        (
            Format::Vbscript,
            BehaviourId::StartsWithWindows,
            "s.RegWrite \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Tool\", \"C:\\tool.exe\"",
        ),
        (
            Format::Vbscript,
            BehaviourId::RunsCommands,
            "CreateObject(\"WScript.Shell\").Run \"notepad.exe\"",
        ),
        (
            Format::Javascript,
            BehaviourId::DeletesBackups,
            "new ActiveXObject('WScript.Shell').Run('vssad¤min delete shad¤ows /all');",
        ),
    ];
    let missed: Vec<String> = cases
        .iter()
        .filter_map(|(format, behaviour, script)| {
            let analysis = run(*format, &format!("\n\n{script}\n"));
            let found = analysis
                .observations
                .iter()
                .find(|observation| observation.behaviour == *behaviour);
            match found {
                Some(observation) if lines(&observation.proofs) == [3] => None,
                other => Some(format!("{behaviour:?} in {script}: {other:?}")),
            }
        })
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn split_keywords_are_still_seen() {
    let script =
        "$a = 'Set-MpPref' + 'erence -DisableRealtime' + 'Monitoring $true'\nInvoke-Expression $a";
    assert!(has(
        &run(Format::Powershell, script),
        BehaviourId::DisablesSecurity
    ));
    let script = "v^s^s^a^d^m^i^n delete sha^dows /all";
    assert!(has(
        &run(Format::Batch, script),
        BehaviourId::DeletesBackups
    ));
}

#[test]
fn ordinary_scripts_have_no_alarming_behaviours() {
    let website = "document.querySelector('#copy').onclick = () => navigator.clipboard.writeText(text);\nfetch('/api').then(r => r.json()).then(show);\nsetTimeout(() => run(), 100);";
    let analysis = run(Format::Javascript, website);
    assert!(
        analysis.observations.is_empty(),
        "{:?}",
        analysis.observations
    );
    let report = "Get-ChildItem C:\\Logs | Where-Object Length -gt 1MB | Remove-Item -WhatIf";
    let analysis = run(Format::Powershell, report);
    assert!(
        analysis.observations.is_empty(),
        "{:?}",
        analysis.observations
    );
}
