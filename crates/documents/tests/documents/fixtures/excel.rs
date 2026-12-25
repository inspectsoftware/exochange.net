pub struct Cell {
    pub row: u16,
    pub column: u16,
    pub tokens: Vec<u8>,
}

pub fn record(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut record = kind.to_le_bytes().to_vec();
    record.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    record.extend_from_slice(data);
    record
}

fn start(kind: u16) -> Vec<u8> {
    let mut data = 0x0600_u16.to_le_bytes().to_vec();
    data.extend_from_slice(&kind.to_le_bytes());
    data.resize(16, 0);
    record(0x0809, &data)
}

fn end() -> Vec<u8> {
    record(0x000a, &[])
}

pub fn workbook(globals: &[Vec<u8>]) -> Vec<u8> {
    let mut stream = start(0x0005);
    stream.extend(globals.concat());
    stream.extend(end());
    stream
}

pub fn macro_workbook(automatic_name: Option<Vec<u8>>, cells: &[Cell]) -> Vec<u8> {
    let name = automatic_name.unwrap_or_default();
    let mut stream = start(0x0005);
    let sheet_position = stream.len() + 4 + 14 + name.len() + end().len();
    let mut sheet = u32::try_from(sheet_position)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    sheet.extend_from_slice(&[0, 1, 6, 0]);
    sheet.extend_from_slice(b"Macro1");
    stream.extend(record(0x0085, &sheet));
    stream.extend(name);
    stream.extend(end());
    assert_eq!(stream.len(), sheet_position);
    stream.extend(start(0x0040));
    for cell in cells {
        let mut data = cell.row.to_le_bytes().to_vec();
        data.extend_from_slice(&cell.column.to_le_bytes());
        data.resize(20, 0);
        data.extend_from_slice(&u16::try_from(cell.tokens.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&cell.tokens);
        stream.extend(record(0x0006, &data));
    }
    stream.extend(end());
    stream
}

pub fn built_in_name(number: u8) -> Vec<u8> {
    let mut data = 0x0020_u16.to_le_bytes().to_vec();
    data.extend_from_slice(&[0, 1]);
    data.resize(14, 0);
    data.extend_from_slice(&[0, number]);
    record(0x0018, &data)
}

pub fn text_token(text: &str) -> Vec<u8> {
    let mut token = vec![0x17, u8::try_from(text.len()).unwrap(), 0];
    token.extend_from_slice(text.as_bytes());
    token
}

pub fn call_token(function: u16, arguments: u8) -> Vec<u8> {
    let mut token = vec![0x42, arguments];
    token.extend_from_slice(&function.to_le_bytes());
    token
}

pub fn dde_link(service: &str, topic: &str) -> Vec<u8> {
    let path = format!("{service}\u{3}{topic}");
    let mut data = 1_u16.to_le_bytes().to_vec();
    data.extend_from_slice(&u16::try_from(path.len()).unwrap().to_le_bytes());
    data.push(0);
    data.extend_from_slice(path.as_bytes());
    record(0x01ae, &data)
}
