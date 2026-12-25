use crate::office::xml::{self, Node};

const OPENING_EVENTS: [&str; 4] = ["docReady", "initialize", "layoutReady", "formReady"];

pub struct FormScript {
    pub source: String,
    pub runs_on_opening: bool,
}

/// FormCalc is the default language of XFA scripts and cannot leave the form, so only JavaScript
/// is returned.
pub fn scripts(form: &[u8]) -> Vec<FormScript> {
    let mut scripts = Vec::new();
    let mut runs_on_opening = false;
    let mut current: Option<String> = None;
    xml::walk(form, |node| match node {
        Node::Open(element) if element.name == "event" => {
            runs_on_opening = element
                .attribute("activity")
                .is_some_and(|activity| OPENING_EVENTS.contains(&activity.as_str()));
        }
        Node::Open(element) if element.name == "script" => {
            current = element
                .attribute("contentType")
                .is_some_and(|language| language.to_ascii_lowercase().contains("javascript"))
                .then(String::new);
        }
        Node::Text(text) => {
            if let Some(source) = &mut current {
                source.push_str(text);
            }
        }
        Node::Close("event") => runs_on_opening = false,
        Node::Close("script") => scripts.extend(
            current
                .take()
                .filter(|source| !source.trim().is_empty())
                .map(|source| FormScript {
                    source,
                    runs_on_opening,
                }),
        ),
        _ => {}
    });
    scripts
}
