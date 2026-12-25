use crate::text;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use std::borrow::Cow;

pub enum Node<'n> {
    Open(Element<'n>),
    Close(&'n str),
    Text(&'n str),
}

pub struct Element<'n> {
    pub name: &'n str,
    start: &'n BytesStart<'n>,
}

impl Element<'_> {
    pub fn attribute(&self, name: &str) -> Option<String> {
        self.start
            .attributes()
            .with_checks(false)
            .flatten()
            .find(|attribute| {
                let key: &str = attribute.key.local_name().into_inner();
                key == name
            })
            .map(|attribute| {
                attribute
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_or_else(|_| attribute.value.to_string(), Cow::into_owned)
            })
    }
}

pub fn walk(part: &[u8], mut visit: impl FnMut(Node)) -> bool {
    let source = text::marked(part).unwrap_or_else(|| text::unmarked(part));
    let mut reader = Reader::from_str(&source);
    let config = reader.config_mut();
    config.check_end_names = false;
    config.allow_dangling_amp = true;
    config.allow_unmatched_ends = true;
    let mut unclosed = 0_i64;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                unclosed += 1;
                open(&start, &mut visit);
            }
            Ok(Event::Empty(start)) => {
                open(&start, &mut visit);
                visit(Node::Close(start.local_name().into_inner()));
            }
            Ok(Event::End(end)) => {
                unclosed -= 1;
                visit(Node::Close(end.local_name().into_inner()));
            }
            Ok(Event::Text(content)) => visit(Node::Text(&content.xml10_content())),
            Ok(Event::CData(content)) => visit(Node::Text(&content.xml10_content())),
            Ok(Event::GeneralRef(reference)) => {
                if let Some(character) = resolve(&reference.xml10_content(), || {
                    reference.resolve_char_ref().ok().flatten()
                }) {
                    visit(Node::Text(character.encode_utf8(&mut [0; 4])));
                }
            }
            Ok(Event::Eof) => return unclosed == 0,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

fn open(start: &BytesStart, visit: &mut impl FnMut(Node)) {
    visit(Node::Open(Element {
        name: start.local_name().into_inner(),
        start,
    }));
}

fn resolve(name: &str, numeric: impl FnOnce() -> Option<char>) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => numeric(),
    }
}
