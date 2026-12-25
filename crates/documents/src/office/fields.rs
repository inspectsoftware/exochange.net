use super::address::is_remote;
use super::xml::{self, Element, Node};
use crate::budget::Budget;
use crate::bytes::{from, head};
use crate::programs::names_program;
use crate::text::single_byte;

const DEEPEST_FIELD: usize = 64;
const LONGEST_INSTRUCTION: usize = 16 * 1024;
const LONGEST_BINARY_INSTRUCTION: usize = 2 * 1024;
const MOST_INSTRUCTIONS: usize = 10_000;
const OFFICE_SERVICES: [&str; 8] = [
    "excel",
    "msaccess",
    "msword",
    "powerpoint",
    "powerpnt",
    "soffice",
    "winword",
    "word",
];

/// Word joins the pieces of an instruction across any number of text runs, and a nested QUOTE
/// field can supply characters by number.
struct Instructions<'b> {
    budget: &'b Budget,
    open: Vec<Field>,
    too_deep: usize,
    finished: Vec<String>,
}

#[derive(Default)]
struct Field {
    instruction: String,
    shows_result: bool,
}

impl<'b> Instructions<'b> {
    fn new(budget: &'b Budget) -> Self {
        Self {
            budget,
            open: Vec::new(),
            too_deep: 0,
            finished: Vec::new(),
        }
    }

    fn begin(&mut self) {
        if self.open.len() < DEEPEST_FIELD {
            self.open.push(Field::default());
        } else {
            self.too_deep += 1;
        }
    }

    fn separate(&mut self) {
        if self.too_deep == 0
            && let Some(field) = self.open.last_mut()
        {
            field.shows_result = true;
        }
    }

    fn end(&mut self) {
        if self.too_deep > 0 {
            self.too_deep -= 1;
        } else if let Some(field) = self.open.pop()
            && self.budget.spend(field.instruction.len())
        {
            self.append(&quoted_characters(&field.instruction));
            self.keep(field.instruction);
        }
    }

    fn keep(&mut self, instruction: String) {
        keep(&mut self.finished, instruction, self.budget);
    }

    fn append(&mut self, text: &str) {
        if let Some(field) = self.open.last_mut()
            && !field.shows_result
            && field.instruction.len() + text.len() <= LONGEST_INSTRUCTION
        {
            field.instruction.push_str(text);
        }
    }
}

fn keep(instructions: &mut Vec<String>, instruction: String, budget: &Budget) {
    if !is_command(&instruction) && linked_object(&instruction).is_none() {
        return;
    }
    if instructions.len() < MOST_INSTRUCTIONS {
        instructions.push(instruction);
    } else {
        budget.stop();
    }
}

fn quoted_characters(instruction: &str) -> String {
    let mut words = instruction.split_whitespace();
    if !words
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("QUOTE"))
    {
        return String::new();
    }
    words
        .map(|word| match word.parse().ok().and_then(char::from_u32) {
            Some(character) => character.to_string(),
            None => word.trim_matches('"').to_owned(),
        })
        .collect()
}

pub struct Read {
    pub instructions: Vec<String>,
    pub whole: bool,
}

pub fn read(part: &[u8], budget: &Budget) -> Read {
    let mut fields = Instructions::new(budget);
    let mut reads_text = false;
    let whole = xml::walk(part, |node| match node {
        Node::Open(element) => {
            reads_text = matches!(element.name, "instrText" | "t");
            open(&element, &mut fields);
        }
        Node::Text(text) if reads_text => fields.append(text),
        Node::Close(_) => reads_text = false,
        Node::Text(_) => {}
    });
    while !fields.open.is_empty() {
        fields.end();
    }
    Read {
        instructions: fields.finished,
        whole,
    }
}

fn open(element: &Element, fields: &mut Instructions) {
    match element.name {
        "fldSimple" => {
            if let Some(instruction) = element.attribute("instr") {
                fields.keep(instruction);
            }
        }
        "fldChar" => match element.attribute("fldCharType").as_deref() {
            Some("begin") => fields.begin(),
            Some("separate") => fields.separate(),
            Some("end") => fields.end(),
            _ => {}
        },
        _ => {}
    }
}

pub fn read_binary(stream: &[u8], budget: &Budget) -> Vec<String> {
    const BEGIN: u8 = 0x13;
    let mut instructions = Vec::new();
    for start in memchr::memchr_iter(BEGIN, stream) {
        let window = head(from(stream, start + 1), LONGEST_BINARY_INSTRUCTION);
        let (skipped, step) = if window.first() == Some(&0) {
            (1, 2)
        } else {
            (0, 1)
        };
        let units = window.iter().skip(skipped).step_by(step).copied();
        if !may_reach_outside(units.clone()) {
            continue;
        }
        if !budget.spend(LONGEST_BINARY_INSTRUCTION) {
            break;
        }
        if let Some(instruction) = up_to_end_mark(units) {
            keep(&mut instructions, instruction, budget);
        }
    }
    instructions
}

fn may_reach_outside(units: impl Iterator<Item = u8>) -> bool {
    let word: Vec<u8> = units
        .skip_while(|unit| unit.is_ascii_whitespace() || *unit == b'"')
        .take(4)
        .map(|unit| unit.to_ascii_uppercase())
        .collect();
    word.starts_with(b"DDE") || word == b"LINK"
}

fn up_to_end_mark(units: impl Iterator<Item = u8>) -> Option<String> {
    const ENDS: [u8; 2] = [0x14, 0x15];
    let mut is_closed = false;
    let text: Vec<u8> = units
        .take_while(|unit| {
            is_closed = ENDS.contains(unit);
            !is_closed
        })
        .collect();
    is_closed.then(|| single_byte(&text))
}

pub fn is_command(instruction: &str) -> bool {
    matches!(
        words(instruction)
            .first()
            .map(|word| word.to_ascii_uppercase())
            .as_deref(),
        Some("DDE" | "DDEAUTO")
    )
}

pub fn linked_object(instruction: &str) -> Option<String> {
    let words = words(instruction);
    words
        .first()
        .filter(|word| word.eq_ignore_ascii_case("LINK"))?;
    words.into_iter().skip(1).find(|word| is_remote(word))
}

fn words(instruction: &str) -> Vec<String> {
    let mut words = Vec::new();
    for (index, piece) in instruction.split('"').enumerate() {
        if index % 2 == 1 {
            words.push(piece.replace("\\\\", "\\"));
        } else {
            words.extend(piece.split_whitespace().map(str::to_owned));
        }
    }
    words
}

pub fn field_starts_program(instruction: &str) -> bool {
    let words = words(instruction);
    let service = words.get(1).map_or("", String::as_str);
    let topic = words.get(2..).unwrap_or_default().join(" ");
    starts_program(service, &topic)
}

pub fn starts_program(service: &str, topic: &str) -> bool {
    let family = service
        .split('.')
        .next()
        .unwrap_or(service)
        .to_ascii_lowercase();
    !OFFICE_SERVICES.contains(&family.as_str()) || names_program(topic) || is_remote(topic)
}
