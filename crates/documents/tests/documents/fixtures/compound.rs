use cfb::CompoundFile;
use std::io::{Cursor, Write};
use std::path::Path;

pub fn compound(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (path, content) in streams {
        if let Some(parent) = Path::new(path).parent() {
            file.create_storage_all(parent).unwrap();
        }
        file.create_stream(path)
            .unwrap()
            .write_all(content)
            .unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

pub fn packager_object(name: &str, content: &[u8]) -> Vec<u8> {
    let mut body = 2_u16.to_le_bytes().to_vec();
    for path in [name.to_owned(), format!("C:\\Temp\\{name}")] {
        body.extend_from_slice(path.as_bytes());
        body.push(0);
    }
    body.extend_from_slice(&0x0003_0000_u32.to_le_bytes());
    let temporary = format!("C:\\Temp\\{name}\0");
    body.extend_from_slice(&length(temporary.as_bytes()));
    body.extend_from_slice(temporary.as_bytes());
    body.extend_from_slice(&length(content));
    body.extend_from_slice(content);
    let mut stream = length(&body).to_vec();
    stream.extend(body);
    stream
}

pub fn web_link(address: &str) -> Vec<u8> {
    let mut stream = vec![0; 24];
    stream.extend_from_slice(&[
        0xe0, 0xc9, 0xea, 0x79, 0xf9, 0xba, 0xce, 0x11, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9,
        0x0b,
    ]);
    let address: Vec<u8> = address
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    stream.extend_from_slice(&length(&address));
    stream.extend(address);
    stream
}

pub fn length(content: &[u8]) -> [u8; 4] {
    u32::try_from(content.len()).unwrap().to_le_bytes()
}
