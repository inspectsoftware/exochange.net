use crate::bytes::clip;
use crate::strings::escaped_size;

const LONGEST_NAME: usize = 1_000;
const MOST_JSON_BYTES: usize = 4_000_000;
const JSON_BYTES_AROUND: usize = 3;

pub struct Names {
    room: usize,
    pub is_cut: bool,
}

impl Default for Names {
    fn default() -> Self {
        Self {
            room: MOST_JSON_BYTES,
            is_cut: false,
        }
    }
}

impl Names {
    pub fn keep(&mut self, name: &str) -> Option<String> {
        let shown = clip(name, LONGEST_NAME);
        match self
            .room
            .checked_sub(escaped_size(shown) + JSON_BYTES_AROUND)
        {
            Some(room) if !self.is_cut => {
                self.room = room;
                Some(shown.to_owned())
            }
            _ => {
                self.is_cut = true;
                None
            }
        }
    }
}
