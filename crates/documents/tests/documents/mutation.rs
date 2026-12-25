use crate::fixtures::identify;
use crate::fixtures::samples::samples;
use documents::{Limits, analyze_office, analyze_pdf, office_format};
use report::{ExtractedPart, Finding, Format, Proof};
use std::time::{Duration, Instant};

const CASES: u64 = 2_000;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(end.max(1)).unwrap()).unwrap()
    }
}

fn mutate(bytes: &mut Vec<u8>, random: &mut Random) {
    let position = random.below(bytes.len());
    let length = random.below(64).min(bytes.len() - position);
    match random.below(7) {
        0 => bytes[position] ^= 1 << random.below(8),
        1 => bytes[position] = [0, 1, 0x7f, 0x80, 0xff][random.below(5)],
        2 => bytes[position..position + length].fill(0xff),
        3 => {
            bytes.drain(position..position + length);
        }
        4 => {
            let copied = bytes[position..position + length].to_vec();
            let target = random.below(bytes.len());
            bytes.splice(target..target, copied);
        }
        5 => {
            let source = random.below(bytes.len() - length + 1);
            bytes.copy_within(source..source + length, position);
        }
        _ if random.below(4) == 0 => bytes.truncate(position + 1),
        _ => bytes[position] = u8::try_from(random.below(256)).unwrap(),
    }
}

fn check(findings: &[Finding], parts: &[ExtractedPart], limits: &Limits) {
    let kept: usize = parts.iter().map(|part| part.bytes.len()).sum();
    assert!(u64::try_from(kept).unwrap() <= limits.total * 2);
    for proof in findings.iter().flat_map(|finding| &finding.proofs) {
        let text = match proof {
            Proof::Code { text, .. } => text,
            Proof::Fact { value, .. } => value,
            other => panic!("unexpected proof {other:?}"),
        };
        assert!(text.chars().count() <= 400);
    }
}

#[test]
fn every_sample_fires_before_it_is_changed() {
    for (name, format, bytes) in samples() {
        let findings = if format == Format::Pdf {
            analyze_pdf(&bytes, &Limits::default(), &identify).findings
        } else {
            assert_eq!(office_format(&bytes), Some(format), "{name}");
            analyze_office(&bytes, format, &Limits::default(), &identify).findings
        };
        assert_eq!(findings.is_empty(), format == Format::Rtf, "{name}");
    }
}

#[test]
fn two_thousand_changed_files_neither_panic_nor_run_away() {
    let limits = Limits {
        total: 32 * 1024 * 1024,
        item: 8 * 1024 * 1024,
        ..Limits::default()
    };
    let samples = samples();
    let mut random = Random(0x2026_1222_0000_0001);
    let mut slowest = (Duration::ZERO, "");
    for case in 0..CASES {
        let (name, format, original) = &samples[random.below(samples.len())];
        let mut bytes = original.clone();
        for _ in 0..=random.below(12) {
            if !bytes.is_empty() {
                mutate(&mut bytes, &mut random);
            }
        }
        let started = Instant::now();
        office_format(&bytes);
        if *format == Format::Pdf {
            let analysis = analyze_pdf(&bytes, &limits, &identify);
            check(&analysis.findings, &analysis.parts, &limits);
        } else {
            let analysis = analyze_office(&bytes, *format, &limits, &identify);
            check(&analysis.findings, &analysis.parts, &limits);
        }
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(20),
            "case {case} of {name}: {took:?}"
        );
        slowest = slowest.max((took, name));
    }
    println!("slowest case: {slowest:?}");
}
