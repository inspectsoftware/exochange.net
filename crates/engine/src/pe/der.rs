pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const OBJECT: u8 = 0x06;
pub const OCTETS: u8 = 0x04;
pub const JOINED_OCTETS: u8 = 0x24;
pub const SHORT_TIME: u8 = 0x17;
pub const LONG_TIME: u8 = 0x18;
pub const FIRST: u8 = 0xa0;
pub const SECOND: u8 = 0xa1;

#[derive(Clone, Copy)]
pub struct Element<'b> {
    pub tag: u8,
    pub content: &'b [u8],
}

impl<'b> Element<'b> {
    pub fn children(self) -> Elements<'b> {
        elements(self.content)
    }

    pub fn child(self, tag: u8) -> Option<Self> {
        self.children().find(|child| child.tag == tag)
    }
}

#[derive(Clone)]
pub struct Elements<'b> {
    rest: &'b [u8],
}

pub const fn elements(bytes: &[u8]) -> Elements<'_> {
    Elements { rest: bytes }
}

impl<'b> Iterator for Elements<'b> {
    type Item = Element<'b>;

    fn next(&mut self) -> Option<Element<'b>> {
        let (element, rest) = split(self.rest)?;
        self.rest = rest;
        Some(element)
    }
}

fn split(bytes: &[u8]) -> Option<(Element<'_>, &[u8])> {
    const LONG_FORM: u8 = 0x80;
    let (&[tag, length], rest) = bytes.split_first_chunk::<2>()?;
    let (length, rest) = if length < LONG_FORM {
        (usize::from(length), rest)
    } else {
        let (digits, rest) = rest.split_at_checked(usize::from(length - LONG_FORM))?;
        if digits.is_empty() || digits.len() > size_of::<u32>() {
            return None;
        }
        let length = digits
            .iter()
            .fold(0usize, |length, &digit| length << 8 | usize::from(digit));
        (length, rest)
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((Element { tag, content }, rest))
}
