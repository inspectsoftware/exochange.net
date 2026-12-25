use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "\
Usage: exoscan [options] <file>...
       exoscan [options] --folder <folder> [--folder <folder>]...

Prints one report per file as a line of JSON.

  --folder <folder>    scan the files in a folder and the folders inside it
  --limit <count>      stop after this many files, taken from the folders in turn
  --max-bytes <count>  skip larger files, 104857600 when not given
  --seconds <count>    give up on a file after this long, 120 when not given
  --jsonl              print a short summary per file instead of the report
  --reports <file>     also write every report to this file
  --rules <folder>     where rules.bin and catalog.json are,
                       site/src/engine/generated when not given";

const DEFAULT_RULES: &str = "site/src/engine/generated";
const DEFAULT_MOST_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_LONGEST: Duration = Duration::from_secs(120);

#[derive(Debug, PartialEq, Eq)]
pub struct Arguments {
    pub files: Vec<PathBuf>,
    pub folders: Vec<PathBuf>,
    pub limit: usize,
    pub most_bytes: u64,
    pub longest: Duration,
    pub summaries: bool,
    pub reports: Option<PathBuf>,
    pub rules: PathBuf,
}

impl Arguments {
    pub fn parse(given: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut arguments = Self {
            files: Vec::new(),
            folders: Vec::new(),
            limit: usize::MAX,
            most_bytes: DEFAULT_MOST_BYTES,
            longest: DEFAULT_LONGEST,
            summaries: false,
            reports: None,
            rules: PathBuf::from(DEFAULT_RULES),
        };
        let mut given = given;
        while let Some(argument) = given.next() {
            let Some(option) = argument.to_str().filter(|text| text.starts_with("--")) else {
                arguments.files.push(argument.into());
                continue;
            };
            let mut value = || {
                given
                    .next()
                    .ok_or_else(|| format!("{option} needs a value"))
            };
            match option {
                "--folder" => arguments.folders.push(value()?.into()),
                "--limit" => arguments.limit = number(option, &value()?)?,
                "--max-bytes" => arguments.most_bytes = number(option, &value()?)?,
                "--seconds" => {
                    arguments.longest = Duration::from_secs(number(option, &value()?)?);
                }
                "--jsonl" => arguments.summaries = true,
                "--reports" => arguments.reports = Some(value()?.into()),
                "--rules" => arguments.rules = value()?.into(),
                _ => return Err(format!("{option} is not an option")),
            }
        }
        if arguments.files.is_empty() && arguments.folders.is_empty() {
            return Err("Name a file or a folder".to_owned());
        }
        Ok(arguments)
    }
}

fn number<T: std::str::FromStr>(option: &str, value: &OsString) -> Result<T, String> {
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("{option} needs a whole number"))
}
