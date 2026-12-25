use report::Grade;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Deserialize)]
pub struct Catalog {
    pub id: String,
    pub rules: HashMap<String, Entry>,
}

#[derive(Debug, Deserialize)]
pub struct Entry {
    pub author: String,
    pub licence: String,
    pub url: String,
    pub description: Option<String>,
    pub reference: Option<String>,
    pub grade: EntryGrade,
    pub family: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryGrade {
    Malicious,
    Suspicious,
    Ungraded,
}

impl From<EntryGrade> for Grade {
    fn from(grade: EntryGrade) -> Self {
        match grade {
            EntryGrade::Malicious => Self::Malicious,
            EntryGrade::Suspicious => Self::Suspicious,
            EntryGrade::Ungraded => Self::Ungraded,
        }
    }
}
