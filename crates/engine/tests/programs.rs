mod support;

use md5::{Digest, Md5};
use report::{
    BehaviourId, Format, Gap, IndicatorKind, PeImport, Proof, Report, SignalId, SignatureStatus,
    StageState,
};
use sha2::Sha256;
use std::time::{Duration, Instant};
use support::pe::{self, Builder, CODE, DATA, DLL};
use support::{der, has_behaviour, has_signal, scan};

fn md5_of(text: &str) -> String {
    Md5::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn noise(size: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    })
    .take(size)
    .collect()
}

fn as_digest(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex digest"))
}

#[test]
fn describes_an_ordinary_program() {
    let program = Builder {
        pdb_path: Some("C:\\work\\tool.pdb"),
        ..Builder::default()
    }
    .section(".rdata", vec![b'A'; 0x400], DATA)
    .import("KERNEL32.dll", &["CreateFileW", "ExitProcess"])
    .build();
    let report = scan("tool.exe", &program);

    assert_eq!(report.file.format, Format::Exe);
    assert_eq!(report.gaps, []);
    assert_eq!(report.stages.structure, StageState::Done);
    let details = report.pe.expect("program details");
    assert_eq!(details.machine, "x64");
    assert_eq!(details.subsystem, "Windows console");
    assert_eq!(details.built_at.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(details.image_base, 0x1_4000_0000);
    assert_eq!(details.entry_point, 0x1000);
    assert_eq!(details.pdb_path.as_deref(), Some("C:\\work\\tool.pdb"));
    assert_eq!(details.signature.status, SignatureStatus::None);
    assert!(details.overlay.is_none());
    assert!(!details.dotnet);
    let names: Vec<_> = details.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, [".text", ".rdata", ".idata", ".debug"]);
    assert!(details.sections[0].executable && !details.sections[0].writable);
    assert_eq!(details.sections[1].entropy, 0.0);
    let PeImport {
        library,
        delayed,
        functions,
    } = &details.imports[0];
    assert_eq!((library.as_str(), *delayed), ("KERNEL32.dll", false));
    assert_eq!(functions, &["CreateFileW", "ExitProcess"]);
}

#[test]
fn an_ordinary_program_raises_only_the_missing_signature() {
    let program = Builder::default()
        .import(
            "KERNEL32.dll",
            &[
                "IsDebuggerPresent",
                "CreateProcessW",
                "VirtualAlloc",
                "WriteFile",
            ],
        )
        .import(
            "USER32.dll",
            &["GetClipboardData", "GetAsyncKeyState", "GetDesktopWindow"],
        )
        .build();
    let report = scan("report viewer.exe", &program);
    let signals: Vec<_> = report.signals.iter().map(|s| s.id).collect();
    assert_eq!(signals, [SignalId::Unsigned]);
    assert!(report.behaviours.is_empty(), "{:?}", report.behaviours);
}

#[test]
fn import_hash_follows_the_published_recipe() {
    let program = Builder::default()
        .import("KERNEL32.dll", &["CreateFileA"])
        .import_ordinals("WS2_32.dll", &[1, 115])
        .import_ordinals("OLEAUT32.dll", &[2])
        .import_ordinals("Custom.ocx", &[7])
        .import("driver.x.sys", &["Run"])
        .build();
    let expected = md5_of(
        "kernel32.createfilea,ws2_32.accept,ws2_32.wsastartup,oleaut32.sysallocstring,custom.ord7,driver.x.run",
    );
    assert_eq!(scan("a.exe", &program).hashes.imphash, Some(expected));
    let without_imports = Builder::default().build();
    assert_eq!(scan("a.exe", &without_imports).hashes.imphash, None);
}

#[test]
fn numbered_functions_get_the_names_of_their_own_library() {
    let program = Builder::default()
        .import_ordinals("WSOCK32.dll", &[10, 11, 12, 52, 1141, 30])
        .import_ordinals("OLEAUT32.dll", &[2, 445, 452, 9_999])
        .import_ordinals("WS2_32.dll", &[10, 11, 12])
        .build();
    let report = scan("a.exe", &program);
    let details = report.pe.as_ref().expect("program details");
    let names: Vec<_> = details
        .imports
        .iter()
        .map(|import| import.functions.join(" "))
        .collect();
    assert_eq!(
        names,
        [
            "inet_addr inet_ntoa ioctlsocket gethostbyname AcceptEx ord30",
            "SysAllocString HWND_UserFree HWND_UserUnmarshal64 ord9999",
            "ioctlsocket inet_addr inet_ntoa",
        ]
    );
    let expected = md5_of(
        "wsock32.inet_addr,wsock32.inet_ntoa,wsock32.ioctlsocket,wsock32.gethostbyname,wsock32.acceptex,wsock32.ord30,oleaut32.sysallocstring,oleaut32.hwnd_userfree,oleaut32.hwnd_userunmarshal64,oleaut32.ord9999,ws2_32.ioctlsocket,ws2_32.inet_addr,ws2_32.inet_ntoa",
    );
    assert_eq!(report.hashes.imphash, Some(expected));
}

#[test]
fn import_lists_that_lead_nowhere_end_quickly_and_leave_a_gap() {
    let with_shared_list = |libraries: usize| {
        let mut table = vec![0u8; 0x1000];
        for index in 0..libraries {
            let start = table.len();
            table.resize(start + 20, 0);
            table[start..start + 4].copy_from_slice(&0x2000u32.to_le_bytes());
            table[start + 12..start + 16].copy_from_slice(&0x2f00u32.to_le_bytes());
            table[start + 16..start + 20].copy_from_slice(&(0x2000 + index as u32).to_le_bytes());
        }
        table.resize(table.len() + 20, 0);
        for list in table[..0xe00].as_chunks_mut::<8>().0 {
            *list = 0x7fff_fff0u64.to_le_bytes();
        }
        table[0xf00..0xf0b].copy_from_slice(b"library.dll");
        let size = table.len() as u32;
        let mut program = Builder::default().section(".idata", table, DATA).build();
        let imports = 0x80 + 24 + 112 + 8;
        program[imports..imports + 4].copy_from_slice(&0x3000u32.to_le_bytes());
        program[imports + 4..imports + 8].copy_from_slice(&size.to_le_bytes());
        program
    };
    let started = Instant::now();
    let report = scan("a.exe", &with_shared_list(16_000));
    assert_eq!(report.gaps, [Gap::Damaged]);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(scan("a.exe", &with_shared_list(10)).gaps.is_empty());
}

#[test]
fn only_real_exports_are_listed() {
    let program = Builder {
        export_slots: vec![Some("Alpha"), None, None, Some("Beta"), None],
        ..Builder::default()
    };
    let report = scan("a.dll", &program.build());
    let details = report.pe.as_ref().expect("program details");
    assert_eq!(details.exports, ["Alpha", "Beta"]);
    assert!(!details.exports_truncated);

    let many = Builder {
        export_slots: vec![Some("Same"); 16_500],
        ..Builder::default()
    };
    let report = scan("a.dll", &many.build());
    let details = report.pe.as_ref().expect("program details");
    assert!(details.exports.len() < 16_500);
    assert!(details.exports_truncated);
}

#[test]
fn resources_without_bytes_in_the_file_are_marked() {
    let resource = |address: u32| {
        let program = Builder {
            resource_address: Some(address),
            ..Builder::default()
        };
        let report = scan("a.exe", &program.build());
        let details = report.pe.expect("program details");
        let resource = details.resources.first().expect("a resource");
        (resource.offset, resource.only_in_memory)
    };
    assert_eq!(resource(0x1010), (0x410, false));
    assert_eq!(resource(0x9000), (0, true));
}

#[test]
fn the_time_comes_from_the_stamp_of_the_first_signature() {
    let program = Builder::default().build();
    let stamped = |stamps: &[Vec<u8>]| {
        let signed = pe::sign_with_stamps(program.clone(), &[1; 32], stamps);
        let details = scan("a.exe", &signed).pe.expect("program details");
        details.signature.countersigned_at
    };
    assert_eq!(stamped(&[]), None);
    assert_eq!(
        stamped(&[der::stamp_token("20191207005824.123Z")]).as_deref(),
        Some("2019-12-07T00:58:24Z")
    );
    assert_eq!(
        stamped(&[der::older_stamp("120229101112Z")]).as_deref(),
        Some("2012-02-29T10:11:12Z")
    );
    assert_eq!(stamped(&[der::stamp_token("20191307005824Z")]), None);
}

#[test]
fn data_added_after_the_signature_is_an_overlay() {
    let program = Builder::default().build();
    let digest = scan("a.exe", &program)
        .hashes
        .authentihash
        .expect("authentihash");
    let mut signed = pe::sign(program, &as_digest(&digest));
    let end = signed.len();
    signed.extend(noise(3_000));
    let report = scan("a.exe", &signed);
    let details = report.pe.as_ref().expect("program details");
    let overlay = details.overlay.as_ref().expect("an overlay");
    assert_eq!((overlay.offset, overlay.size), (end as u64, 3_000));
    assert!(has_signal(&report, SignalId::SignatureMismatch));
    let says_so = report.evidence.iter().any(|evidence| {
        matches!(&evidence.proof, Proof::Fact { label, value }
            if label == "Added after the signature" && value == "3000 bytes")
    });
    assert!(says_so, "{:?}", report.evidence);
}

#[test]
fn an_unsigned_file_is_hashed_as_if_its_size_were_a_multiple_of_eight() {
    let program = Builder::default().build();
    let hash = |extra: &[u8]| {
        let file = [&program[..], extra].concat();
        scan("a.exe", &file).hashes.authentihash
    };
    assert_eq!(hash(b"abc"), hash(b"abc\0\0\0\0\0"));
    assert_ne!(hash(b"abc"), hash(b""));
}

#[test]
fn a_signature_is_compared_with_the_content() {
    let program = Builder::default().build();
    let digest = scan("a.exe", &program)
        .hashes
        .authentihash
        .expect("authentihash");

    let signed = pe::sign(program.clone(), &as_digest(&digest));
    let report = scan("a.exe", &signed);
    assert_eq!(report.hashes.authentihash.as_deref(), Some(digest.as_str()));
    let details = report.pe.as_ref().expect("program details");
    assert_eq!(details.signature.status, SignatureStatus::Matches);
    assert!(details.overlay.is_none());
    assert!(!has_signal(&report, SignalId::SignatureMismatch));
    assert!(!has_signal(&report, SignalId::Unsigned));

    let mut tampered = signed.clone();
    tampered[0x500] ^= 1;
    let report = scan("a.exe", &tampered);
    let details = report.pe.as_ref().expect("program details");
    assert_eq!(details.signature.status, SignatureStatus::Mismatch);
    assert!(has_signal(&report, SignalId::SignatureMismatch));

    let mut garbled = signed;
    let end = garbled.len();
    garbled[program.len() + 8..end].fill(0xff);
    let report = scan("a.exe", &garbled);
    let details = report.pe.as_ref().expect("program details");
    assert_eq!(details.signature.status, SignatureStatus::Unreadable);
    assert!(!has_signal(&report, SignalId::SignatureMismatch));
}

#[test]
fn the_checksum_does_not_change_the_authentihash() {
    let program = Builder::default().build();
    let mut with_checksum = program.clone();
    with_checksum[0x80 + 24 + 64] = 0x77;
    assert_eq!(
        scan("a.exe", &program).hashes.authentihash,
        scan("a.exe", &with_checksum).hashes.authentihash
    );
}

#[test]
fn packed_programs() {
    let named = Builder::default()
        .section("UPX1", vec![1; 64], CODE)
        .build();
    let report = scan("a.exe", &named);
    assert_eq!(report.pe.as_ref().expect("details").packers, ["UPX"]);
    assert!(has_signal(&report, SignalId::Packed));

    let dense = Builder::default().section(".x", noise(8_192), CODE).build();
    assert!(has_signal(&scan("a.exe", &dense), SignalId::Packed));

    let dense_data = Builder::default().section(".x", noise(8_192), DATA).build();
    assert!(!has_signal(&scan("a.exe", &dense_data), SignalId::Packed));

    let small = Builder::default().section(".x", noise(2_048), CODE).build();
    assert!(!has_signal(&scan("a.exe", &small), SignalId::Packed));
}

#[test]
fn injection_needs_the_whole_combination() {
    let partial = Builder::default()
        .import("KERNEL32.dll", &["WriteProcessMemory", "VirtualAllocEx"])
        .build();
    assert!(!has_signal(
        &scan("a.exe", &partial),
        SignalId::CodeInjection
    ));

    let own_threads = Builder::default()
        .import("ntdll.dll", &["ZwCreateSection", "ZwMapViewOfSection"])
        .import("KERNEL32.dll", &["QueueUserAPC"])
        .build();
    assert!(!has_signal(
        &scan("a.exe", &own_threads),
        SignalId::CodeInjection
    ));

    let complete = Builder::default()
        .import(
            "KERNEL32.dll",
            &["WriteProcessMemory", "VirtualAllocEx", "CreateRemoteThread"],
        )
        .build();
    let report = scan("a.exe", &complete);
    assert!(has_signal(&report, SignalId::CodeInjection));
    assert!(has_behaviour(&report, BehaviourId::InjectsCode));
    let signal = report
        .signals
        .iter()
        .find(|s| s.id == SignalId::CodeInjection)
        .expect("signal");
    assert_eq!(signal.evidence.len(), 3);
    assert_every_claim_has_evidence(&report);
}

#[test]
fn names_resolved_at_run_time_count_too() {
    let content = [
        "NtWriteVirtual",
        "Memory\0NtUnmapViewOf",
        "Section\0ZwCreate",
        "ThreadEx\0",
    ]
    .concat()
    .into_bytes();
    let program = Builder::default().section(".rdata", content, DATA).build();
    let report = scan("a.exe", &program);
    assert!(has_signal(&report, SignalId::CodeInjection));
    assert!(report.evidence.iter().any(|e| matches!(
        &e.proof,
        Proof::Bytes { offset, text, .. } if *offset == 0x800 && text == &["NtWriteVirtual", "Memory"].concat()
    )));
}

#[test]
fn secrets_need_a_profile_and_a_store() {
    let wide = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let profile = ["\\Google\\Chrome", "\\User Data\\"].concat();
    let store = ["Login", " Data"].concat();

    let only_profile = Builder::default()
        .section(".rdata", wide(&profile), DATA)
        .build();
    assert!(!has_signal(
        &scan("a.exe", &only_profile),
        SignalId::StoredSecrets
    ));

    let both = Builder::default()
        .section(".rdata", [wide(&profile), wide(&store)].concat(), DATA)
        .build();
    let report = scan("a.exe", &both);
    assert!(has_signal(&report, SignalId::StoredSecrets));
    assert!(has_behaviour(&report, BehaviourId::ReadsBrowserPasswords));
}

#[test]
fn analysis_checks_need_several_names() {
    let one = Builder::default()
        .section(".rdata", b"vmtoolsd.exe\0".to_vec(), DATA)
        .build();
    assert!(!has_signal(&scan("a.exe", &one), SignalId::AnalysisEvasion));
    let two = Builder::default()
        .section(".rdata", b"vmtoolsd.exe\0VBoxService.exe\0".to_vec(), DATA)
        .build();
    let report = scan("a.exe", &two);
    assert!(has_signal(&report, SignalId::AnalysisEvasion));
    assert!(has_behaviour(&report, BehaviourId::DetectsVirtualMachine));
}

#[test]
fn checks_for_virtual_machines_and_sandboxes_are_recognised() {
    let holding = |strings: &[&[&str]]| {
        let text: Vec<u8> = strings
            .iter()
            .flat_map(|pieces| pieces.concat().into_bytes().into_iter().chain([0]))
            .collect();
        let program = Builder::default().section(".rdata", text, DATA).build();
        has_signal(&scan("a.exe", &program), SignalId::AnalysisEvasion)
    };
    let query: &[&str] = &["Select * from Win32_", "ComputerSystem"];
    assert!(holding(&[query, &["vm", "ware"]]));
    assert!(holding(&[query, &["Virtual", "Box"]]));
    assert!(holding(&[&["Sbie", "Dll.dll"]]));
    assert!(!holding(&[query, &["Manufacturer"]]));
    assert!(!holding(&[&["vm", "ware"], &["Virtual", "Box"]]));
}

#[test]
fn a_common_pair_of_debugger_functions_is_no_warning_sign() {
    let importing = |native: &'static str| {
        let program = Builder::default()
            .import("KERNEL32.dll", &["CheckRemoteDebuggerPresent"])
            .import("ntdll.dll", &[native])
            .build();
        scan("a.exe", &program)
    };
    let common = importing("ZwQueryInformationProcess");
    assert!(has_behaviour(&common, BehaviourId::DetectsDebugger));
    assert!(!has_signal(&common, SignalId::AnalysisEvasion));
    let hiding = importing("NtSetInformationThread");
    assert!(has_behaviour(&hiding, BehaviourId::DetectsDebugger));
    assert!(has_signal(&hiding, SignalId::AnalysisEvasion));
}

#[test]
fn libraries_drivers_and_native_programs_are_told_apart() {
    let library = Builder {
        characteristics: 0x0022 | DLL,
        ..Builder::default()
    };
    assert_eq!(scan("a", &library.build()).file.format, Format::Dll);
    let native = |library| {
        Builder {
            subsystem: 1,
            ..Builder::default()
        }
        .import(library, &["Anything"])
        .build()
    };
    assert_eq!(
        scan("a", &native("ntoskrnl.exe")).file.format,
        Format::Driver
    );
    assert_eq!(scan("a", &native("ntdll.dll")).file.format, Format::Exe);

    let native_library = |library: Option<&'static str>| {
        let mut builder = Builder {
            characteristics: 0x0022 | DLL,
            subsystem: 1,
            ..Builder::default()
        };
        if let Some(library) = library {
            builder = builder.import(library, &["Anything"]);
        }
        scan("a", &builder.build()).file.format
    };
    assert_eq!(native_library(None), Format::Dll);
    assert_eq!(native_library(Some("ntdll.dll")), Format::Dll);
    assert_eq!(native_library(Some("ntoskrnl.exe")), Format::Driver);
}

#[test]
fn a_cut_down_program_still_shows_what_parsed() {
    let program = Builder::default()
        .section(".rdata", b"https://panel.bad-host.ru/gate\0".to_vec(), DATA)
        .section(".more", vec![3; 0x2000], DATA)
        .build();
    let report = scan("a.exe", &program[..0xa00]);
    assert_eq!(report.file.format, Format::Exe);
    assert_eq!(report.gaps, [Gap::Damaged]);
    assert_eq!(report.pe.as_ref().map(|pe| pe.sections.len()), Some(3));
    assert!(
        report
            .indicators
            .iter()
            .any(|i| i.kind == IndicatorKind::Url)
    );

    let headerless = scan("a.exe", &program[..0x70]);
    assert_eq!(headerless.gaps, [Gap::Damaged]);
    assert_eq!(headerless.stages.structure, StageState::Failed);
    assert_eq!(headerless.stages.strings, StageState::Done);
}

#[test]
fn no_cut_or_flipped_byte_makes_the_engine_crash() {
    let program = Builder {
        pdb_path: Some("C:\\work\\tool.pdb"),
        ..Builder::default()
    }
    .import("KERNEL32.dll", &["CreateFileW"])
    .build();
    let digest: [u8; 32] = Sha256::digest(b"other content").into();
    let program = pe::sign(program, &digest);
    for end in (0..program.len()).step_by(7) {
        scan("a.exe", &program[..end]);
    }
    for [low, high, value] in noise(3_000).as_chunks::<3>().0 {
        let index = usize::from(u16::from_le_bytes([*low, *high])) % program.len();
        let mut broken = program.clone();
        broken[index] = *value;
        scan("a.exe", &broken);
    }
}

fn assert_every_claim_has_evidence(report: &Report) {
    let known: Vec<_> = report.evidence.iter().map(|e| e.id.as_str()).collect();
    let claimed = report
        .signals
        .iter()
        .map(|s| &s.evidence)
        .chain(report.behaviours.iter().map(|b| &b.evidence));
    for evidence in claimed {
        assert!(!evidence.is_empty());
        assert!(evidence.iter().all(|id| known.contains(&id.as_str())));
    }
}
