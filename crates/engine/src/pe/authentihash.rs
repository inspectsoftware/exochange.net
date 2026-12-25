use super::layout::Layout;
use crate::bytes::hex;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const CHECKSUM_SIZE: usize = 4;
const SECURITY_ENTRY_SIZE: usize = 8;
const SIGNED_ALIGNMENT: usize = 8;

pub fn sha256(bytes: &[u8], layout: &Layout) -> Option<String> {
    digest::<Sha256>(bytes, layout)
}

pub fn with_length(bytes: &[u8], layout: &Layout, hex_length: usize) -> Option<String> {
    match hex_length {
        32 => digest::<Md5>(bytes, layout),
        40 => digest::<Sha1>(bytes, layout),
        64 => digest::<Sha256>(bytes, layout),
        96 => digest::<Sha384>(bytes, layout),
        128 => digest::<Sha512>(bytes, layout),
        _ => None,
    }
}

fn digest<D: Digest>(bytes: &[u8], layout: &Layout) -> Option<String> {
    let after_checksum = layout.checksum.checked_add(CHECKSUM_SIZE)?;
    let after_entry = layout.security_entry.checked_add(SECURITY_ENTRY_SIZE)?;
    let mut hasher = D::new();
    hasher.update(bytes.get(..layout.checksum)?);
    hasher.update(bytes.get(after_checksum..layout.security_entry)?);
    match layout.certificates {
        Some((start, size)) => {
            let end = start.checked_add(size)?;
            hasher.update(bytes.get(after_entry..start)?);
            hasher.update(bytes.get(end..)?);
        }
        None => {
            hasher.update(bytes.get(after_entry..)?);
            let missing = bytes.len().next_multiple_of(SIGNED_ALIGNMENT) - bytes.len();
            hasher.update([0; SIGNED_ALIGNMENT].get(..missing)?);
        }
    }
    Some(hex(&hasher.finalize()))
}
