use report::Proof;

const BLOCK: usize = 64 * 1024;
const MAX_PROOF_CHARACTERS: usize = 400;
const MAX_LINE_LOOKBACK: usize = 1_600;
const CONTINUATION_MARKS: [char; 2] = ['^', '`'];
const CHARACTERS_BEFORE_MATCH: usize = 80;

pub struct Source<'a> {
    text: &'a str,
    origin: Option<String>,
    lines_before_block: Vec<usize>,
}

fn count_lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}

impl<'a> Source<'a> {
    pub fn new(text: &'a str, origin: Option<String>) -> Self {
        let lines_before_block = text
            .as_bytes()
            .chunks(BLOCK)
            .scan(0, |lines, block| {
                let before = *lines;
                *lines += count_lines(block);
                Some(before)
            })
            .collect();
        Self {
            text,
            origin,
            lines_before_block,
        }
    }

    pub fn line_number(&self, at: usize) -> u32 {
        let block = at / BLOCK;
        let before = self.lines_before_block.get(block).copied().unwrap_or(0);
        let inside = self
            .text
            .as_bytes()
            .get(block * BLOCK..at)
            .map_or(0, count_lines);
        u32::try_from(before + inside + 1).unwrap_or(u32::MAX)
    }

    pub fn proof(&self, at: usize) -> Proof {
        Proof::Code {
            origin: self.origin.clone(),
            line: Some(self.line_number(at)),
            text: self.excerpt(at),
        }
    }

    fn excerpt(&self, at: usize) -> String {
        let bytes = self.text.as_bytes();
        let earliest = at.saturating_sub(MAX_LINE_LOOKBACK);
        let line_start = bytes
            .get(earliest..at)
            .and_then(|before| before.iter().rposition(|byte| *byte == b'\n'))
            .map(|position| earliest + position + 1);
        let fits_from_start = line_start
            .or_else(|| (earliest == 0).then_some(0))
            .filter(|start| at - start <= MAX_PROOF_CHARACTERS / 2);
        let mut start = fits_from_start.unwrap_or(at.saturating_sub(CHARACTERS_BEFORE_MATCH));
        while !self.text.is_char_boundary(start) {
            start -= 1;
        }
        let mut excerpt = String::new();
        for line in self.text.get(start..).unwrap_or("").lines() {
            let line = line.trim();
            let continued = line.strip_suffix(CONTINUATION_MARKS);
            let room = MAX_PROOF_CHARACTERS.saturating_sub(excerpt.chars().count());
            excerpt.extend(continued.unwrap_or(line).chars().take(room));
            if continued.is_none() || room == 0 {
                break;
            }
        }
        excerpt.trim_end().to_owned()
    }
}
