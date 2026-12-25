use memchr::memmem;
use std::borrow::Cow;
use std::ops::Range;

const SAMPLE: usize = 64;
const LONGEST_PIECE: usize = 4_096;
const STEP: usize = 4 * 1024;
const SHORTEST_STRETCH: usize = 8 * 1024;
const KEPT_OF_A_NEW_PIECE: usize = 16 * 1024;
const KEPT_OF_A_KNOWN_PIECE: usize = 1_024;
const MOST_KNOWN_PIECES: usize = 64;
const LEAST_REPETITION: usize = 1 << 20;

#[derive(Default)]
pub struct Repetitions {
    seen: usize,
    known_pieces: Vec<Vec<u8>>,
}

struct Stretch {
    range: Range<usize>,
    piece: usize,
}

impl Repetitions {
    pub fn thin<'b>(&mut self, bytes: Cow<'b, [u8]>) -> Cow<'b, [u8]> {
        let stretches = stretches(&bytes);
        self.seen += stretches
            .iter()
            .map(|stretch| stretch.range.len())
            .sum::<usize>();
        if stretches.is_empty() || self.seen < LEAST_REPETITION {
            return bytes;
        }
        let mut thinned = bytes.into_owned();
        for Stretch { range, piece } in stretches {
            let first = thinned
                .get(range.start..range.start + piece)
                .unwrap_or_default();
            let kept = if self.knows(first) {
                KEPT_OF_A_KNOWN_PIECE
            } else {
                self.learn(first);
                KEPT_OF_A_NEW_PIECE
            };
            if let Some(middle) =
                thinned.get_mut(range.start + kept..range.end - kept.min(range.len()))
            {
                middle.fill(0);
            }
        }
        Cow::Owned(thinned)
    }

    fn knows(&self, piece: &[u8]) -> bool {
        self.known_pieces
            .iter()
            .any(|twice| twice.len() == piece.len() * 2 && memmem::find(twice, piece).is_some())
    }

    fn learn(&mut self, piece: &[u8]) {
        if self.known_pieces.len() < MOST_KNOWN_PIECES {
            self.known_pieces.push(piece.repeat(2));
        }
    }
}

fn stretches(bytes: &[u8]) -> Vec<Stretch> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(rest) = bytes
        .get(start..)
        .filter(|rest| rest.len() >= SHORTEST_STRETCH)
    {
        let (piece, length) = repeated(rest).unwrap_or_default();
        if length >= SHORTEST_STRETCH {
            found.push(Stretch {
                range: start..start + length,
                piece,
            });
        }
        start += length.max(STEP);
    }
    found
}

fn repeated(bytes: &[u8]) -> Option<(usize, usize)> {
    let reach = bytes.len().min(SAMPLE + LONGEST_PIECE);
    let (sample, ahead) = (bytes.get(..SAMPLE)?, bytes.get(1..reach)?);
    if sample.iter().all(|&byte| byte == 0) {
        return None;
    }
    let piece = memmem::find(ahead, sample)? + 1;
    let shifted = bytes.get(piece..).unwrap_or_default();
    let same = bytes
        .iter()
        .zip(shifted)
        .take_while(|(byte, next)| byte == next)
        .count();
    Some((piece, piece + same))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEGABYTE: usize = 1 << 20;

    #[test]
    fn long_repetitions_keep_only_their_ends() {
        let head = b"a different start ".to_vec();
        let tail = b" and a different end".to_vec();
        let bytes = [&head[..], &b"get_".repeat(MEGABYTE), &tail].concat();
        let thinned = Repetitions::default().thin(Cow::Borrowed(&bytes));
        assert_eq!(thinned.len(), bytes.len());
        assert!(thinned.starts_with(&bytes[..16 * 1024]));
        assert!(thinned.ends_with(&bytes[bytes.len() - 16 * 1024..]));
        let zeros = thinned.iter().filter(|&&byte| byte == 0).count();
        assert!(zeros > bytes.len() - 100 * 1024, "{zeros}");
    }

    #[test]
    fn ordinary_and_short_repetitions_stay_as_they_are() {
        let numbered: Vec<u8> = (0..200_000)
            .flat_map(|line: u32| format!("line {line} of a log\n").into_bytes())
            .collect();
        let short = b"get_".repeat(200_000);
        let padding = vec![0; 3 * MEGABYTE];
        for bytes in [numbered, short, padding, Vec::new()] {
            assert!(matches!(
                Repetitions::default().thin(Cow::Borrowed(&bytes)),
                Cow::Borrowed(_)
            ));
        }
    }

    #[test]
    fn repetitions_of_several_parts_count_together() {
        let part = b"get_".repeat(200_000);
        let mut repetitions = Repetitions::default();
        assert!(matches!(
            repetitions.thin(Cow::Borrowed(&part)),
            Cow::Borrowed(_)
        ));
        let text = |bytes: &[u8]| bytes.iter().filter(|&&byte| byte != 0).count();
        assert_eq!(text(&repetitions.thin(Cow::Borrowed(&part))), 32 * 1024);
        assert_eq!(text(&repetitions.thin(Cow::Borrowed(&part))), 2 * 1024);
    }

    #[test]
    fn an_interrupted_repetition_is_thinned_as_well() {
        let bytes = [&b"get_".repeat(15_000)[..], b"something else"]
            .concat()
            .repeat(60);
        let thinned = Repetitions::default().thin(Cow::Borrowed(&bytes));
        let left = thinned.iter().filter(|&&byte| byte != 0).count();
        assert!(left < bytes.len() / 6, "{left}");
    }
}
