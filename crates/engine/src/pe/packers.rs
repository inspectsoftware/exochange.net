use crate::claims::fact;
use report::{PeSection, Proof};

const COMPRESSED_ENTROPY: f64 = 7.2;
const SMALLEST_COMPRESSED_SECTION: u64 = 4_096;

const SECTION_NAMES: [(&str, &[&str]); 16] = [
    ("UPX", &["UPX0", "UPX1", "UPX2", "UPX!", ".UPX0", ".UPX1"]),
    ("ASPack", &[".aspack", ".adata"]),
    ("MPRESS", &[".MPRESS1", ".MPRESS2"]),
    ("Themida", &[".themida", "Themida"]),
    ("WinLicense", &[".winlice", "WinLicen"]),
    ("VMProtect", &[".vmp0", ".vmp1", ".vmp2", ".vmp3"]),
    ("Enigma Protector", &[".enigma1", ".enigma2"]),
    ("Petite", &[".petite", "petite"]),
    ("PECompact", &["PEC2", "PEC2TO", "PEC2MO", "pec1", "pec2"]),
    ("NsPack", &[".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1"]),
    ("FSG", &["FSG!"]),
    ("MEW", &["MEW"]),
    ("PELock", &["PELOCKnt", ".pelock"]),
    ("RLPack", &[".RLPack", "RLPack"]),
    ("Obsidium", &[".obsid"]),
    ("StarForce", &[".sforce3"]),
];

pub fn named_by(sections: &[PeSection]) -> Vec<String> {
    SECTION_NAMES
        .iter()
        .filter(|(_, names)| {
            sections
                .iter()
                .any(|section| names.contains(&section.name.as_str()))
        })
        .map(|(packer, _)| (*packer).to_owned())
        .collect()
}

pub fn proofs(packers: &[String], sections: &[PeSection]) -> Vec<Proof> {
    let mut proofs: Vec<Proof> = packers
        .iter()
        .map(|packer| fact("Packer", packer))
        .collect();
    proofs.extend(
        sections
            .iter()
            .filter(|s| {
                s.executable
                    && s.entropy >= COMPRESSED_ENTROPY
                    && s.raw_size >= SMALLEST_COMPRESSED_SECTION
            })
            .map(|s| {
                fact(
                    format!("Entropy of the program section {}", s.name),
                    format!("{:.2} of 8", s.entropy),
                )
            }),
    );
    proofs
}
