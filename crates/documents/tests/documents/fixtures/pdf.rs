use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::Write;

#[derive(Default, Clone)]
pub struct Pdf {
    objects: Vec<(u32, Vec<u8>)>,
    trailer: String,
}

impl Pdf {
    pub fn with_catalog(entries: &str) -> Self {
        Self::default()
            .object(1, format!("<</Type/Catalog/Pages 2 0 R {entries}>>"))
            .object(2, "<</Type/Pages/Kids[3 0 R]/Count 1>>")
    }

    pub fn page(self, entries: &str) -> Self {
        self.object(3, format!("<</Type/Page/Parent 2 0 R {entries}>>"))
    }

    pub fn object(mut self, number: u32, body: impl Into<Vec<u8>>) -> Self {
        self.objects.push((number, body.into()));
        self
    }

    pub fn stream(self, number: u32, entries: &str, content: &[u8]) -> Self {
        let mut body = format!("<<{entries}/Length {}>>\nstream\n", content.len()).into_bytes();
        body.extend_from_slice(content);
        body.extend_from_slice(b"\nendstream");
        self.object(number, body)
    }

    pub fn packed_stream(self, number: u32, entries: &str, content: &[u8]) -> Self {
        let entries = format!("{entries}/Filter/FlateDecode");
        self.stream(number, &entries, &deflated(content))
    }

    pub fn object_stream(self, number: u32, objects: &[(u32, &str)]) -> Self {
        let mut listing = String::new();
        let mut bodies = String::new();
        for (number, body) in objects {
            listing.push_str(&format!("{number} {} ", bodies.len()));
            bodies.push_str(body);
            bodies.push(' ');
        }
        let entries = format!("/Type/ObjStm/N {}/First {}", objects.len(), listing.len());
        self.packed_stream(number, &entries, format!("{listing}{bodies}").as_bytes())
    }

    pub fn trailer(mut self, entries: &str) -> Self {
        self.trailer = entries.to_owned();
        self
    }

    pub fn build(self) -> Vec<u8> {
        let mut file = b"%PDF-1.7\n".to_vec();
        let mut table = String::new();
        for (number, body) in &self.objects {
            table.push_str(&format!("{number} 1\n{:010} 00000 n \n", file.len()));
            file.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            file.extend_from_slice(body);
            file.extend_from_slice(b"\nendobj\n");
        }
        let start = file.len();
        file.extend_from_slice(
            format!(
                "xref\n{table}trailer\n<</Root 1 0 R/Size {} {}>>\nstartxref\n{start}\n%%EOF\n",
                self.objects.len() + 1,
                self.trailer
            )
            .as_bytes(),
        );
        file
    }
}

pub fn deflated(content: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}
