use crate::scan::Scan;
use report::{Format, Gap, Grade, SignalId, Stages};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Serialize)]
pub struct Summary<'a> {
    path: Cow<'a, str>,
    size: u64,
    sha256: &'a str,
    format: Format,
    signals: Vec<SignalId>,
    graded: BTreeSet<&'a str>,
    ungraded: BTreeSet<&'a str>,
    gaps: &'a [Gap],
    stages: &'a Stages,
    milliseconds: u128,
}

impl<'a> Summary<'a> {
    pub fn of(path: &'a Path, scan: &'a Scan) -> Self {
        let report = &scan.report;
        let keys = |is_wanted: fn(Grade) -> bool| {
            report
                .rules
                .iter()
                .filter(|found| is_wanted(found.grade))
                .map(|found| found.key.as_str())
                .collect()
        };
        Self {
            path: path.to_string_lossy(),
            size: report.file.size,
            sha256: &report.hashes.sha256,
            format: report.file.format,
            signals: report.signals.iter().map(|signal| signal.id).collect(),
            graded: keys(|grade| grade != Grade::Ungraded),
            ungraded: keys(|grade| grade == Grade::Ungraded),
            gaps: &report.gaps,
            stages: &report.stages,
            milliseconds: scan.duration.as_millis(),
        }
    }
}
