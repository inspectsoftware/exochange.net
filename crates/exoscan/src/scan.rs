use engine::{Input, RulePack, analyze};
use md5::Md5;
use report::{Hashes, Report};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::fs::File;
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const STACK_SIZE: usize = 8 * 1024 * 1024;

pub struct Scan {
    pub report: Report,
    pub duration: Duration,
}

pub enum Outcome {
    Scanned(Box<Scan>),
    TooLarge,
    Unreadable(io::Error),
    Crashed,
    TimedOut,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub most_bytes: u64,
    pub longest: Duration,
}

/// Scans one file on a thread of its own. When the time is up the thread is left behind, because
/// a thread can't be stopped from outside, and ends with the program at the latest.
pub fn scan(path: PathBuf, rules: Arc<RulePack>, limits: Limits) -> Outcome {
    let (sender, outcome) = mpsc::sync_channel(1);
    let work = move || {
        let _ = sender.send(scan_here(&path, &rules, limits.most_bytes));
    };
    match thread::Builder::new().stack_size(STACK_SIZE).spawn(work) {
        Ok(_) => match outcome.recv_timeout(limits.longest) {
            Ok(outcome) => outcome,
            Err(mpsc::RecvTimeoutError::Timeout) => Outcome::TimedOut,
            Err(mpsc::RecvTimeoutError::Disconnected) => Outcome::Crashed,
        },
        Err(error) => Outcome::Unreadable(error),
    }
}

fn scan_here(path: &Path, rules: &RulePack, most_bytes: u64) -> Outcome {
    let bytes = match read(path, most_bytes) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Outcome::TooLarge,
        Err(error) => return Outcome::Unreadable(error),
    };
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let started = Instant::now();
    let analysis = catch_unwind(AssertUnwindSafe(|| {
        let input = Input {
            name: &name,
            bytes: &bytes,
            hashes: hashes(&bytes),
        };
        analyze(input, Some(rules), &mut |_| {})
    }));
    match analysis {
        Ok(report) => Outcome::Scanned(Box::new(Scan {
            report,
            duration: started.elapsed(),
        })),
        Err(_) => Outcome::Crashed,
    }
}

fn read(path: &Path, most_bytes: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(most_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= most_bytes).then_some(bytes))
}

fn hashes(bytes: &[u8]) -> Hashes {
    Hashes {
        md5: hex(&Md5::digest(bytes)),
        sha1: hex(&Sha1::digest(bytes)),
        sha256: hex(&Sha256::digest(bytes)),
        ..Hashes::default()
    }
}

fn hex(digest: &[u8]) -> String {
    digest.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}
