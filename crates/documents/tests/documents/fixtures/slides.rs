use super::compound::length;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::Write;

pub fn record(version: u16, kind: u16, content: &[u8]) -> Vec<u8> {
    let mut record = version.to_le_bytes().to_vec();
    record.extend_from_slice(&kind.to_le_bytes());
    record.extend_from_slice(&length(content));
    record.extend_from_slice(content);
    record
}

pub fn stored_object(storage: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(length(storage).to_vec(), Compression::default());
    encoder.write_all(storage).unwrap();
    record(0x0010, 0x1011, &encoder.finish().unwrap())
}

pub fn current_user(encrypted: bool) -> Vec<u8> {
    let token: u32 = if encrypted { 0xf3d1_c4df } else { 0xe391_c05f };
    let mut content = 0x14_u32.to_le_bytes().to_vec();
    content.extend_from_slice(&token.to_le_bytes());
    content.resize(0x20, 0);
    record(0, 0x0ff6, &content)
}
