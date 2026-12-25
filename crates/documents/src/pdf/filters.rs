use crate::budget::{Budget, Completeness, Unpacked};
use crate::bytes::from;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use lopdf::filters::png;
use lopdf::{DecompressError, Dictionary, Error, Object, Stream};

const MOST_FILTERS: usize = 16;
const ZLIB_HEADER: usize = 2;
const PNG_PREDICTORS: std::ops::RangeInclusive<i64> = 10..=15;

pub struct Filter {
    pub name: Vec<u8>,
    pub parameters: Option<Dictionary>,
}

pub fn is_picture(filter: &[u8]) -> bool {
    matches!(
        filter,
        b"DCTDecode" | b"DCT" | b"JPXDecode" | b"CCITTFaxDecode" | b"CCF" | b"JBIG2Decode"
    )
}

pub fn decode(content: Vec<u8>, filters: &[Filter], budget: &Budget) -> Unpacked {
    let mut current = Unpacked {
        bytes: content,
        completeness: Completeness::Whole,
    };
    for (index, filter) in filters.iter().enumerate() {
        if index == MOST_FILTERS {
            budget.stop();
            current.completeness = Completeness::Stopped;
            break;
        }
        let next = match filter.name.as_slice() {
            b"FlateDecode" | b"Fl" => inflate(&current.bytes, filter.parameters.as_ref(), budget),
            b"Crypt" => continue,
            name if is_picture(name) => break,
            _ => delegate(current.bytes, filter, budget),
        };
        current = Unpacked {
            bytes: next.bytes,
            completeness: if next.completeness == Completeness::Whole {
                current.completeness
            } else {
                next.completeness
            },
        };
    }
    current
}

fn inflate(content: &[u8], parameters: Option<&Dictionary>, budget: &Budget) -> Unpacked {
    let mut unpacked = budget.unpack(ZlibDecoder::new(content));
    if unpacked.bytes.is_empty() && unpacked.completeness == Completeness::Damaged {
        unpacked = budget.unpack(DeflateDecoder::new(from(content, ZLIB_HEADER)));
    }
    if let Some(parameters) = parameters
        && let Some(predicted) = undo_prediction(&mut unpacked.bytes, parameters)
    {
        budget.charge(predicted.len());
        unpacked.bytes = predicted;
    }
    unpacked
}

fn undo_prediction(bytes: &mut Vec<u8>, parameters: &Dictionary) -> Option<Vec<u8>> {
    let number = |key: &[u8], default: usize| match parameters.get(key).and_then(Object::as_i64) {
        Ok(value) => usize::try_from(value).ok().filter(|&value| value > 0),
        Err(_) => Some(default),
    };
    let predictor = parameters.get(b"Predictor").and_then(Object::as_i64).ok()?;
    if !PNG_PREDICTORS.contains(&predictor) {
        return None;
    }
    let pixel_bits = number(b"Colors", 1)?.checked_mul(number(b"BitsPerComponent", 8)?)?;
    let row = number(b"Columns", 1)?.checked_mul(pixel_bits)?.div_ceil(8);
    if row >= bytes.len() {
        return None;
    }
    let row_with_filter = row + 1;
    bytes.resize(bytes.len().next_multiple_of(row_with_filter), 0);
    png::decode_frame(bytes, pixel_bits.div_ceil(8), row).ok()
}

fn delegate(content: Vec<u8>, filter: &Filter, budget: &Budget) -> Unpacked {
    let mut dictionary = Dictionary::new();
    dictionary.set("Filter", Object::Name(filter.name.clone()));
    if let Some(parameters) = &filter.parameters {
        dictionary.set("DecodeParms", parameters.clone());
    }
    let stream = Stream::new(dictionary, content);
    let decoded = stream.decompressed_content_with_limit(budget.allowance());
    let (bytes, completeness) = match decoded {
        Ok(bytes) => (bytes, Completeness::Whole),
        Err(Error::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
            budget.stop();
            budget.charge(budget.allowance());
            (Vec::new(), Completeness::Stopped)
        }
        Err(_) => (Vec::new(), Completeness::Damaged),
    };
    budget.charge(bytes.len());
    Unpacked {
        bytes,
        completeness,
    }
}
