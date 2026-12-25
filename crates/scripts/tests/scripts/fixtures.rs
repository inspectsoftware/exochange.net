use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use report::{BehaviourId, Format, Proof, SignalId};
use scripts::{ScriptAnalysis, analyze};
use std::io::Write;

const SEAM: char = '¤';

pub fn joined(text: &str) -> String {
    text.replace(SEAM, "")
}

pub fn run(format: Format, script: &str) -> ScriptAnalysis {
    analyze(format, &joined(script))
}

pub fn fires(analysis: &ScriptAnalysis) -> bool {
    analysis
        .findings
        .iter()
        .any(|finding| finding.signal == SignalId::ScriptDropper)
}

pub fn assert_fires(format: Format, scripts: &[(&str, String)]) {
    let mut missed = Vec::new();
    for (name, script) in scripts {
        let analysis = run(format, script);
        assert!(analysis.findings.len() <= 1, "{name} fired more than once");
        match analysis.findings.first() {
            Some(finding) => assert!(!finding.proofs.is_empty(), "{name} has no proof"),
            None => missed.push(*name),
        }
    }
    assert!(missed.is_empty(), "stayed silent: {missed:#?}");
}

pub fn assert_silent(format: Format, scripts: &[(&str, String)]) {
    let fired: Vec<String> = scripts
        .iter()
        .filter_map(|(name, script)| {
            let analysis = run(format, script);
            fires(&analysis).then(|| format!("{name}: {:?}", analysis.findings))
        })
        .collect();
    assert!(fired.is_empty(), "fired: {fired:#?}");
}

pub fn has(analysis: &ScriptAnalysis, behaviour: BehaviourId) -> bool {
    analysis
        .observations
        .iter()
        .any(|observation| observation.behaviour == behaviour)
}

pub fn lines(proofs: &[Proof]) -> Vec<u32> {
    proofs
        .iter()
        .filter_map(|proof| match proof {
            Proof::Code { line, .. } => *line,
            _ => None,
        })
        .collect()
}

pub fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for group in bytes.chunks(3) {
        let bits = group
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0_usize, |bits, byte| (bits << 8) | usize::from(*byte));
        for position in 0..4 {
            if position <= group.len() {
                let letter = LETTERS[(bits >> (18 - 6 * position)) & 63];
                encoded.push(char::from(letter));
            } else {
                encoded.push('=');
            }
        }
    }
    encoded
}

pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn encoded_command(script: &str) -> String {
    base64(&utf16(&joined(script)))
}

pub fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn reversed(text: &str) -> String {
    text.chars().rev().collect()
}

pub fn character_codes(text: &str, separator: &str) -> String {
    let codes: Vec<String> = text
        .chars()
        .map(|letter| u32::from(letter).to_string())
        .collect();
    codes.join(separator)
}

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).expect("memory accepts writes");
    encoder.finish().expect("memory accepts writes")
}

pub fn deflate(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).expect("memory accepts writes");
    encoder.finish().expect("memory accepts writes")
}
