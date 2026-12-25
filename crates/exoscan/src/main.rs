mod arguments;
mod scan;
mod summary;
mod walk;

use arguments::{Arguments, USAGE};
use engine::RulePack;
use report::Report;
use scan::{Limits, Outcome};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use summary::Summary;
use walk::Walk;

const MOST_THREADS: usize = 4;

fn main() -> ExitCode {
    let arguments = match Arguments::parse(std::env::args_os().skip(1)) {
        Ok(arguments) => arguments,
        Err(problem) => {
            eprintln!("{problem}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&arguments) {
        Ok(tally) if tally.is_clean() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(problem) => {
            eprintln!("{problem}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Default)]
struct Tally {
    scanned: usize,
    unreadable: usize,
    too_large: usize,
    crashed: usize,
    timed_out: usize,
    missing_targets: usize,
}

impl Tally {
    fn is_clean(&self) -> bool {
        self.crashed == 0 && self.timed_out == 0 && self.missing_targets == 0
    }
}

fn run(arguments: &Arguments) -> Result<Tally, String> {
    let rules = Arc::new(load_rules(&arguments.rules)?);
    let limits = Limits {
        most_bytes: arguments.most_bytes,
        longest: arguments.longest,
    };
    let mut reports = arguments
        .reports
        .as_deref()
        .map(|path| {
            File::create(path)
                .map(BufWriter::new)
                .map_err(|error| format!("{}: {error}", path.display()))
        })
        .transpose()?;

    let targets =
        Mutex::new(Walk::over(&arguments.files, &arguments.folders).take(arguments.limit));
    let next_target = || {
        targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next()
    };
    let (sender, outcomes) = mpsc::sync_channel(MOST_THREADS);
    let threads = thread::available_parallelism().map_or(1, |count| count.get().min(MOST_THREADS));

    thread::scope(|scope| {
        for _ in 0..threads {
            let sender = sender.clone();
            let work = || {
                let sender = sender;
                while let Some(target) = next_target() {
                    let outcome = scan::scan(target.path.clone(), Arc::clone(&rules), limits);
                    if sender.send((target, outcome)).is_err() {
                        break;
                    }
                }
            };
            thread::Builder::new()
                .spawn_scoped(scope, work)
                .map_err(|error| error.to_string())?;
        }
        drop(sender);

        let mut tally = Tally::default();
        let mut output = io::stdout().lock();
        for (target, outcome) in outcomes {
            match outcome {
                Outcome::Scanned(scan) => {
                    tally.scanned += 1;
                    if arguments.summaries {
                        write_line(&mut output, &Summary::of(&target.path, &scan))?;
                    } else {
                        write_line::<Report>(&mut output, &scan.report)?;
                    }
                    if let Some(reports) = &mut reports {
                        write_line::<Report>(reports, &scan.report)?;
                    }
                }
                Outcome::TooLarge => tally.too_large += 1,
                Outcome::Unreadable(problem) => {
                    tally.unreadable += 1;
                    if target.is_named {
                        tally.missing_targets += 1;
                        eprintln!("{}: {problem}", target.path.display());
                    }
                }
                Outcome::Crashed => {
                    tally.crashed += 1;
                    eprintln!("the engine crashed on {}", target.path.display());
                }
                Outcome::TimedOut => {
                    tally.timed_out += 1;
                    eprintln!("the engine took too long on {}", target.path.display());
                }
            }
        }
        if let Some(reports) = &mut reports {
            reports.flush().map_err(|error| error.to_string())?;
        }
        eprintln!(
            "{} scanned, {} unreadable, {} too large, {} crashed, {} out of time",
            tally.scanned, tally.unreadable, tally.too_large, tally.crashed, tally.timed_out
        );
        Ok(tally)
    })
}

fn load_rules(folder: &Path) -> Result<RulePack, String> {
    let read = |name: &str| {
        let path = folder.join(name);
        fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))
    };
    RulePack::load(&read("rules.bin")?, &read("catalog.json")?)
        .map_err(|error| format!("the rule pack in {}: {error}", folder.display()))
}

fn write_line<T: serde::Serialize>(output: &mut impl Write, value: &T) -> Result<(), String> {
    serde_json::to_writer(&mut *output, value).map_err(|error| error.to_string())?;
    output.write_all(b"\n").map_err(|error| error.to_string())
}
