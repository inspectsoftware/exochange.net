pub fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

pub fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    array_at(bytes, offset).map(u16::from_le_bytes)
}

pub fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    array_at(bytes, offset).map(u32::from_le_bytes)
}

pub fn length_at(bytes: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, offset)?).ok()
}

pub fn slice_at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(length)?)
}

pub fn from(bytes: &[u8], offset: usize) -> &[u8] {
    bytes.get(offset..).unwrap_or_default()
}

pub fn between(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    bytes
        .get(start.min(bytes.len())..end.clamp(start.min(bytes.len()), bytes.len()))
        .unwrap_or_default()
}

pub fn head(bytes: &[u8], length: usize) -> &[u8] {
    between(bytes, 0, length)
}

pub fn until_nul(bytes: &[u8]) -> &[u8] {
    head(bytes, memchr::memchr(0, bytes).unwrap_or(bytes.len()))
}

pub fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(bytes, needle).is_some()
}
