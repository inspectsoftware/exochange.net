use super::xml::{self, Node};
use report::OfficeLinkKind;

pub struct Relationship {
    pub kind: OfficeLinkKind,
    pub target: String,
}

pub struct Read {
    pub external: Vec<Relationship>,
    pub whole: bool,
}

pub fn read(part: &[u8]) -> Read {
    let mut external = Vec::new();
    let whole = xml::walk(part, |node| {
        let Node::Open(element) = node else {
            return;
        };
        let leaves_the_file = element.name == "Relationship"
            && element
                .attribute("TargetMode")
                .is_some_and(|mode| mode.eq_ignore_ascii_case("External"));
        if leaves_the_file && let Some(target) = element.attribute("Target") {
            external.push(Relationship {
                kind: kind(&element.attribute("Type").unwrap_or_default()),
                target,
            });
        }
    });
    Read { external, whole }
}

fn kind(relationship_type: &str) -> OfficeLinkKind {
    let name = relationship_type
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    match name.to_ascii_lowercase().as_str() {
        "attachedtemplate" => OfficeLinkKind::Template,
        "frame" | "oleobject" | "subdocument" => OfficeLinkKind::Object,
        _ => OfficeLinkKind::Other,
    }
}
