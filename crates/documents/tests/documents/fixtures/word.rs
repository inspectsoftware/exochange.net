pub struct Document {
    pub body: Vec<u8>,
    pub flags: u16,
}

impl Document {
    pub fn plain(text: &str) -> Self {
        Self {
            body: text.as_bytes().to_vec(),
            flags: 0,
        }
    }

    pub fn stream(&self, table: &[u8]) -> Vec<u8> {
        let mut stream = vec![0; 0x600];
        stream[0..2].copy_from_slice(&0xa5ec_u16.to_le_bytes());
        stream[2..4].copy_from_slice(&0x00c1_u16.to_le_bytes());
        stream[0x0a..0x0c].copy_from_slice(&self.flags.to_le_bytes());
        stream[0x19e..0x1a2].copy_from_slice(&super::compound::length(table));
        stream.extend_from_slice(&self.body);
        stream
    }
}

pub fn associated_strings(template: &str) -> Vec<u8> {
    let mut table = 0xffff_u16.to_le_bytes().to_vec();
    table.extend_from_slice(&0x12_u16.to_le_bytes());
    table.extend_from_slice(&0_u16.to_le_bytes());
    for index in 0..0x12 {
        let text: Vec<u16> = if index == 1 {
            template.encode_utf16().collect()
        } else {
            Vec::new()
        };
        table.extend_from_slice(&u16::try_from(text.len()).unwrap().to_le_bytes());
        table.extend(text.into_iter().flat_map(u16::to_le_bytes));
    }
    table
}

pub fn field(runs: &[&str]) -> String {
    let instruction: String = runs
        .iter()
        .map(|run| {
            let run = run.replace('&', "&amp;").replace('"', "&quot;");
            format!(r#"<w:r><w:instrText xml:space="preserve">{run}</w:instrText></w:r>"#)
        })
        .collect();
    format!(
        r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>{instruction}<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>shown text</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#
    )
}
