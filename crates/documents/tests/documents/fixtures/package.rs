use std::io::{Cursor, Write};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const OFFICE_TYPES: &str = "application/vnd.openxmlformats-officedocument.";
const RELATIONSHIPS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/";

pub struct Package {
    types: String,
    parts: Vec<(String, Vec<u8>)>,
}

impl Package {
    pub fn word(body: &str) -> Self {
        Self::empty().part(
            "word/document.xml",
            &format!("{OFFICE_TYPES}wordprocessingml.document.main+xml"),
            format!(
                r#"<?xml version="1.0"?><w:document xmlns:w="urn:w"><w:body>{body}</w:body></w:document>"#
            ),
        )
    }

    pub fn macro_word(body: &str) -> Self {
        Self::empty().part(
            "word/document.xml",
            "application/vnd.ms-word.document.macroEnabled.main+xml",
            format!(r#"<w:document xmlns:w="urn:w"><w:body>{body}</w:body></w:document>"#),
        )
    }

    pub fn excel(workbook: &str) -> Self {
        Self::empty().part(
            "xl/workbook.xml",
            &format!("{OFFICE_TYPES}spreadsheetml.sheet.main+xml"),
            format!("<workbook>{workbook}</workbook>"),
        )
    }

    pub fn powerpoint() -> Self {
        Self::empty().part(
            "ppt/presentation.xml",
            &format!("{OFFICE_TYPES}presentationml.presentation.main+xml"),
            "<p:presentation xmlns:p=\"urn:p\"/>",
        )
    }

    pub fn empty() -> Self {
        Self {
            types: r#"<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>"#.to_owned(),
            parts: Vec::new(),
        }
    }

    pub fn part(mut self, name: &str, content_type: &str, content: impl Into<Vec<u8>>) -> Self {
        self.types.push_str(&format!(
            r#"<Override PartName="/{name}" ContentType="{content_type}"/>"#
        ));
        self.file(name, content)
    }

    pub fn file(mut self, name: &str, content: impl Into<Vec<u8>>) -> Self {
        self.parts.push((name.to_owned(), content.into()));
        self
    }

    pub fn external(self, owner: &str, kind: &str, target: &str) -> Self {
        let target = target.replace('&', "&amp;");
        self.file(
            owner,
            format!(
                r#"<Relationships><Relationship Id="rId1" Type="{RELATIONSHIPS}{kind}" Target="{target}" TargetMode="External"/></Relationships>"#
            ),
        )
    }

    pub fn build(self) -> Vec<u8> {
        let types = format!("<Types>{}</Types>", self.types);
        let mut files = vec![("[Content_Types].xml".to_owned(), types.into_bytes())];
        files.extend(self.parts);
        archive(&files)
    }
}

pub fn archive(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        writer
            .start_file(name.as_str(), SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}
