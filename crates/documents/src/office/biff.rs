use super::Collector;
use super::fields::starts_program;
use super::ooxml::is_automatic_name;
use crate::budget::Budget;
use crate::bytes::{between, from, slice_at, u16_at, u32_at};
use crate::macros::{Sheet, review_sheets};
use crate::text::{single_byte, utf16le};
use report::OfficeLinkKind;
use std::collections::HashMap;

mod formula;

const FORMULA: u16 = 0x0006;
const NAME: u16 = 0x0018;
const EXTERNAL_NAME: u16 = 0x0023;
const FILE_PASSWORD: u16 = 0x002f;
const SHEET: u16 = 0x0085;
const EXTERNAL_BOOK: u16 = 0x01ae;
const SUBSTREAM: u16 = 0x0809;

const EXCEL_97: u16 = 0x0600;
const MACRO_SUBSTREAM: u16 = 0x0040;
const MACRO_SHEET: u8 = 1;
const BUILT_IN_NAME: u16 = 0x0020;
const OLE_LINK: u16 = 0x0010;
const LINK_SEPARATOR: char = '\u{3}';
const LONGEST_EXTERNAL_NAME: u16 = 0x00ff;
const MOST_LISTED: usize = 1_000;
const MOST_CELLS: usize = 100_000;

#[derive(Default)]
struct Workbook {
    is_excel_97: bool,
    encrypted: bool,
    sheets: Vec<Listed>,
    automatic_names: Vec<String>,
    links: Vec<Link>,
    macro_cells: HashMap<usize, Vec<(String, String)>>,
    macro_substream: Option<usize>,
    cells_read: usize,
}

struct Listed {
    position: usize,
    name: String,
}

struct Link {
    service: String,
    topic: String,
    is_ole: bool,
}

struct Record<'b> {
    position: usize,
    kind: u16,
    data: &'b [u8],
}

fn records(stream: &[u8]) -> impl Iterator<Item = Record<'_>> {
    let mut position = 0;
    std::iter::from_fn(move || {
        let kind = u16_at(stream, position)?;
        let length = usize::from(u16_at(stream, position + 2)?);
        let record = Record {
            position,
            kind,
            data: between(stream, position + 4, position + 4 + length),
        };
        position += 4 + length;
        Some(record)
    })
}

pub fn inspect(origin: &str, stream: &[u8], collector: &mut Collector) {
    let mut workbook = Workbook::default();
    for record in records(stream) {
        workbook.read(&record, collector.context.budget);
        if workbook.cells_read == MOST_CELLS {
            collector.context.budget.stop();
        }
        if workbook.encrypted {
            collector.encrypted();
            break;
        }
    }
    for link in &workbook.links {
        if link.is_ole {
            collector.link(OfficeLinkKind::Object, origin, &link.topic);
        } else {
            let command = format!("{}|{}", link.service, link.topic);
            let risky = starts_program(&link.service, &link.topic);
            collector.command(origin, &command, risky);
        }
    }
    let sheets = workbook
        .sheets
        .into_iter()
        .map(|listed| Sheet {
            origin: format!("{origin}/{}", listed.name),
            name: listed.name,
            cells: workbook
                .macro_cells
                .remove(&listed.position)
                .unwrap_or_default(),
        })
        .collect();
    review_sheets(sheets, &workbook.automatic_names, collector);
}

impl Workbook {
    fn read(&mut self, record: &Record, budget: &Budget) {
        match record.kind {
            SUBSTREAM => {
                self.is_excel_97 = u16_at(record.data, 0) == Some(EXCEL_97);
                self.macro_substream =
                    (u16_at(record.data, 2) == Some(MACRO_SUBSTREAM)).then_some(record.position);
            }
            FILE_PASSWORD => self.encrypted = true,
            SHEET => {
                let sheet = self.macro_sheet(record.data);
                list(&mut self.sheets, sheet, budget);
            }
            NAME => {
                let name = self.automatic_name(record.data);
                list(&mut self.automatic_names, name, budget);
            }
            EXTERNAL_BOOK => {
                let link = self.link(record.data);
                list(&mut self.links, link, budget);
            }
            EXTERNAL_NAME => {
                if let Some(link) = self.links.last_mut()
                    && u16_at(record.data, 0).is_some_and(|flags| flags & OLE_LINK != 0)
                {
                    link.is_ole = true;
                }
            }
            FORMULA if self.cells_read < MOST_CELLS => {
                if let Some(position) = self.macro_substream {
                    self.cells_read += 1;
                    let cells = self.macro_cells.entry(position).or_default();
                    cells.extend(formula_cell(record.data, budget));
                }
            }
            _ => {}
        }
    }

    /// Characters are preceded by a width flag since Excel 97.
    fn string(&self, data: &[u8], characters: usize) -> Option<String> {
        if !self.is_excel_97 {
            return Some(single_byte(slice_at(data, 0, characters)?));
        }
        let is_wide = data.first()? & 1 == 1;
        Some(if is_wide {
            utf16le(slice_at(data, 1, characters * 2)?)
        } else {
            single_byte(slice_at(data, 1, characters)?)
        })
    }

    fn macro_sheet(&self, data: &[u8]) -> Option<Listed> {
        if *data.get(5)? != MACRO_SHEET {
            return None;
        }
        Some(Listed {
            position: usize::try_from(u32_at(data, 0)?).ok()?,
            name: self.string(data.get(7..)?, usize::from(*data.get(6)?))?,
        })
    }

    fn automatic_name(&self, data: &[u8]) -> Option<String> {
        let flags = u16_at(data, 0)?;
        let characters = usize::from(*data.get(3)?);
        let name = self.string(data.get(14..)?, characters)?;
        if flags & BUILT_IN_NAME == 0 {
            return is_automatic_name(&name).then_some(name);
        }
        let name = match name.chars().next()? {
            '\u{1}' => "Auto_Open",
            '\u{2}' => "Auto_Close",
            '\u{a}' => "Auto_Activate",
            '\u{b}' => "Auto_Deactivate",
            _ => return None,
        };
        Some(name.to_owned())
    }

    fn link(&self, data: &[u8]) -> Option<Link> {
        let characters = u16_at(data, 2)?;
        if characters == 0 || characters > LONGEST_EXTERNAL_NAME {
            return None;
        }
        let path = self.string(from(data, 4), usize::from(characters))?;
        let (service, topic) = path.split_once(LINK_SEPARATOR)?;
        Some(Link {
            service: service.to_owned(),
            topic: topic.to_owned(),
            is_ole: false,
        })
    }
}

fn list<T>(listed: &mut Vec<T>, found: Option<T>, budget: &Budget) {
    if found.is_some() && listed.len() == MOST_LISTED {
        budget.stop();
    } else {
        listed.extend(found);
    }
}

fn formula_cell(data: &[u8], budget: &Budget) -> Option<(String, String)> {
    let row = u16_at(data, 0)?;
    let column = u16_at(data, 2)?;
    let length = usize::from(u16_at(data, 20)?);
    let tokens = between(data, 22, 22 + length);
    Some((
        format!("R{}C{}", u32::from(row) + 1, u32::from(column) + 1),
        formula::text(tokens, budget),
    ))
}
