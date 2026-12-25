use report::{Behaviour, Evidence, Finding, Observation, Proof, Report, Signal};

const MOST_PROOFS: usize = 24;

pub fn fact(label: impl Into<String>, value: impl Into<String>) -> Proof {
    Proof::Fact {
        label: label.into(),
        value: value.into(),
    }
}

pub fn add_findings(report: &mut Report, findings: Vec<Finding>) {
    for finding in findings {
        let evidence = record(&mut report.evidence, finding.proofs);
        if evidence.is_empty() {
            continue;
        }
        match report.signals.iter_mut().find(|s| s.id == finding.signal) {
            Some(signal) => merge(&mut signal.evidence, evidence),
            None => report.signals.push(Signal {
                id: finding.signal,
                evidence,
            }),
        }
    }
    report.signals.sort_by_key(|signal| signal.id);
}

pub fn add_observations(report: &mut Report, observations: Vec<Observation>) {
    for observation in observations {
        let evidence = record(&mut report.evidence, observation.proofs);
        if evidence.is_empty() {
            continue;
        }
        match report
            .behaviours
            .iter_mut()
            .find(|b| b.id == observation.behaviour)
        {
            Some(behaviour) => merge(&mut behaviour.evidence, evidence),
            None => report.behaviours.push(Behaviour {
                id: observation.behaviour,
                evidence,
            }),
        }
    }
    report.behaviours.sort_by_key(|behaviour| behaviour.id);
}

fn record(evidence: &mut Vec<Evidence>, proofs: Vec<Proof>) -> Vec<String> {
    let mut ids = Vec::new();
    for proof in proofs.into_iter().take(MOST_PROOFS) {
        let id = match evidence.iter().find(|known| known.proof == proof) {
            Some(known) => known.id.clone(),
            None => {
                let id = format!("e{}", evidence.len() + 1);
                evidence.push(Evidence {
                    id: id.clone(),
                    proof,
                });
                id
            }
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

fn merge(known: &mut Vec<String>, added: Vec<String>) {
    for id in added {
        if known.len() < MOST_PROOFS && !known.contains(&id) {
            known.push(id);
        }
    }
}
