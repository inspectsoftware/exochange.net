use lopdf::{Dictionary, Object};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    DocumentOpens,
    PageOpens,
    Unknown,
    Click,
    Pointer,
    FormField,
    PageCloses,
    DocumentClosesOrPrints,
}

impl Trigger {
    pub fn is_automatic(self) -> bool {
        matches!(self, Self::DocumentOpens | Self::PageOpens)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DocumentOpens => "When the document opens",
            Self::PageOpens => "When a page opens",
            Self::Unknown => "Unknown",
            Self::Click => "On a click",
            Self::Pointer => "When the pointer touches it",
            Self::FormField => "When a form field changes",
            Self::PageCloses => "When a page closes",
            Self::DocumentClosesOrPrints => "When the document is closed, saved or printed",
        }
    }

    /// ISO 32000-1 tables 194 to 197.
    fn of_event(key: &[u8]) -> Option<Self> {
        Some(match key {
            b"O" | b"PO" | b"PV" => Self::PageOpens,
            b"PC" | b"PI" => Self::PageCloses,
            b"E" | b"X" | b"D" | b"U" => Self::Pointer,
            b"Fo" | b"Bl" | b"K" | b"F" | b"V" | b"C" => Self::FormField,
            b"WC" | b"WS" | b"DS" | b"WP" | b"DP" => Self::DocumentClosesOrPrints,
            _ => return None,
        })
    }
}

pub fn events(additional_actions: &Dictionary) -> impl Iterator<Item = (Trigger, &Object)> {
    additional_actions
        .iter()
        .filter_map(|(key, action)| Some((Trigger::of_event(key)?, action)))
}
