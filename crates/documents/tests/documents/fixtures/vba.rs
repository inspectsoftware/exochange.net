use super::compound::compound;

const CHUNK: usize = 4096;

pub struct Source<'s> {
    pub name: &'s str,
    pub text: String,
    pub compiled: Vec<u8>,
}

pub fn module(name: &str, text: impl Into<String>) -> Source<'_> {
    Source {
        name,
        text: text.into(),
        compiled: vec![0x01, 0x16, 0x03, 0x00],
    }
}

pub fn project(modules: &[Source]) -> Vec<u8> {
    let streams = project_streams("", modules);
    let streams: Vec<_> = streams
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_slice()))
        .collect();
    compound(&streams)
}

pub fn project_streams(parent: &str, modules: &[Source]) -> Vec<(String, Vec<u8>)> {
    let mut streams = vec![
        (format!("{parent}/VBA/dir"), compress(&directory(modules))),
        (
            format!("{parent}/VBA/_VBA_PROJECT"),
            [&[0xcc, 0x61, 0xff, 0xff, 0, 0, 0][..], &names(modules)].concat(),
        ),
        (
            format!("{parent}/PROJECT"),
            b"ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n".to_vec(),
        ),
    ];
    for module in modules {
        let mut content = module.compiled.clone();
        content.extend(compress(module.text.as_bytes()));
        streams.push((format!("{parent}/VBA/{}", module.name), content));
    }
    streams
}

fn names(modules: &[Source]) -> Vec<u8> {
    modules
        .iter()
        .flat_map(|module| module.name.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn record(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut record = kind.to_le_bytes().to_vec();
    record.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    record.extend_from_slice(data);
    record
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn directory(modules: &[Source]) -> Vec<u8> {
    let count = u16::try_from(modules.len()).unwrap().to_le_bytes();
    let mut stream = [
        record(0x01, &1_u32.to_le_bytes()),
        record(0x02, &0x409_u32.to_le_bytes()),
        record(0x14, &0x409_u32.to_le_bytes()),
        record(0x03, &1252_u16.to_le_bytes()),
        record(0x04, b"Project"),
        record(0x05, b""),
        record(0x40, b""),
        record(0x06, b""),
        record(0x3d, b""),
        record(0x07, &0_u32.to_le_bytes()),
        record(0x08, &0_u32.to_le_bytes()),
        [
            &[0x09, 0x00][..],
            &4_u32.to_le_bytes(),
            &1_u32.to_le_bytes(),
            &1_u16.to_le_bytes(),
        ]
        .concat(),
        record(0x0c, b""),
        record(0x3c, b""),
        record(0x0f, &count),
        record(0x13, &0xffff_u16.to_le_bytes()),
    ]
    .concat();
    for module in modules {
        let offset = u32::try_from(module.compiled.len()).unwrap();
        for part in [
            record(0x19, module.name.as_bytes()),
            record(0x47, &wide(module.name)),
            record(0x1a, module.name.as_bytes()),
            record(0x32, &wide(module.name)),
            record(0x1c, b""),
            record(0x48, b""),
            record(0x31, &offset.to_le_bytes()),
            record(0x1e, &0_u32.to_le_bytes()),
            record(0x2c, &0xffff_u16.to_le_bytes()),
            record(0x21, b""),
            record(0x2b, b""),
        ] {
            stream.extend(part);
        }
    }
    stream.extend(record(0x10, b""));
    stream
}

pub fn compress(content: &[u8]) -> Vec<u8> {
    let mut container = vec![1];
    for chunk in content.chunks(CHUNK) {
        let packed = compress_chunk(chunk);
        if packed.len() <= CHUNK {
            let header = 0xb000 | u16::try_from(packed.len() - 1).unwrap();
            container.extend_from_slice(&header.to_le_bytes());
            container.extend(packed);
        } else {
            container.extend_from_slice(&0x3fff_u16.to_le_bytes());
            container.extend_from_slice(chunk);
            container.resize(container.len() + CHUNK - chunk.len(), 0);
        }
    }
    container
}

fn compress_chunk(chunk: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    let mut position = 0;
    while position < chunk.len() {
        let mut flags = 0_u8;
        let mut tokens = Vec::new();
        for bit in 0..8 {
            if position == chunk.len() {
                break;
            }
            let bits = offset_bits(position);
            let longest = (0xffff >> bits) + 3;
            match longest_match(chunk, position, longest) {
                Some((distance, length)) => {
                    let token = (distance - 1) << (16 - bits) | (length - 3);
                    tokens.extend_from_slice(&u16::try_from(token).unwrap().to_le_bytes());
                    flags |= 1 << bit;
                    position += length;
                }
                None => {
                    tokens.push(chunk[position]);
                    position += 1;
                }
            }
        }
        packed.push(flags);
        packed.extend(tokens);
    }
    packed
}

fn offset_bits(position: usize) -> usize {
    (4..12).find(|bits| 1 << bits >= position).unwrap_or(12)
}

fn longest_match(chunk: &[u8], position: usize, longest: usize) -> Option<(usize, usize)> {
    (1..=position)
        .map(|distance| {
            let length = (0..longest)
                .take_while(|step| {
                    position + step < chunk.len()
                        && chunk[position + step] == chunk[position + step - distance]
                })
                .count();
            (distance, length)
        })
        .filter(|(_, length)| *length >= 3)
        .max_by_key(|(_, length)| *length)
}
