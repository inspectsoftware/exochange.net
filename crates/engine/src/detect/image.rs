use crate::bytes::{has_at, u16_at, u32_at};

const SIGNATURES: [&[u8]; 8] = [
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"II*\0",
    b"MM\0*",
    b"8BPS\0",
    b"\0\0\0\x0cJXL ",
];
const HEIF_BRANDS: [&[u8]; 6] = [b"heic", b"heix", b"hevc", b"mif1", b"avif", b"avis"];
const BITMAP_HEADER_SIZES: [u32; 7] = [12, 40, 52, 56, 64, 108, 124];
const ICON_DIRECTORY_SIZE: u32 = 6;
const ICON_ENTRY_SIZE: u32 = 16;

pub fn is_image(bytes: &[u8]) -> bool {
    SIGNATURES.iter().any(|magic| bytes.starts_with(magic))
        || is_webp(bytes)
        || is_heif(bytes)
        || is_bitmap(bytes)
        || is_icon(bytes)
}

fn is_webp(bytes: &[u8]) -> bool {
    bytes.starts_with(b"RIFF") && has_at(bytes, 8, b"WEBP")
}

fn is_heif(bytes: &[u8]) -> bool {
    has_at(bytes, 4, b"ftyp") && HEIF_BRANDS.iter().any(|brand| has_at(bytes, 8, brand))
}

fn is_bitmap(bytes: &[u8]) -> bool {
    bytes.starts_with(b"BM")
        && u32_at(bytes, 14).is_some_and(|size| BITMAP_HEADER_SIZES.contains(&size))
}

fn is_icon(bytes: &[u8]) -> bool {
    let is_icon_or_cursor = matches!((u16_at(bytes, 0), u16_at(bytes, 2)), (Some(0), Some(1 | 2)));
    let count = u32::from(u16_at(bytes, 4).unwrap_or_default());
    let first_image = u32_at(bytes, 18).unwrap_or_default();
    is_icon_or_cursor
        && count > 0
        && bytes.get(9) == Some(&0)
        && first_image >= ICON_DIRECTORY_SIZE + count * ICON_ENTRY_SIZE
        && usize::try_from(first_image).is_ok_and(|offset| offset < bytes.len())
}
