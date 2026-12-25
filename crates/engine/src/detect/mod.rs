mod archive;
mod compound;
mod executable;
mod image;
mod text;

use report::Format;

#[derive(Debug)]
pub struct Identity {
    pub format: Format,
    pub locked: bool,
    pub script: Option<String>,
}

const PDF_HEADER: &[u8] = b"%PDF-";
const PDF_HEADER_REACH: usize = 1024;

pub fn identify(name: &str, bytes: &[u8]) -> Identity {
    if let Some(format) = by_leading_bytes(bytes).or_else(|| text::markup(bytes)) {
        return Identity {
            format,
            locked: archive::has_locked_entry(bytes),
            script: None,
        };
    }
    if let Some((format, script)) = script(name, bytes) {
        return Identity {
            format,
            locked: false,
            script: Some(script),
        };
    }
    let format = late_pdf(bytes)
        .or_else(|| text::is_text(bytes).then_some(Format::Text))
        .unwrap_or(Format::Unknown);
    Identity {
        format,
        locked: false,
        script: None,
    }
}

fn by_leading_bytes(bytes: &[u8]) -> Option<Format> {
    executable::format(bytes)
        .or_else(|| documents::office_format(bytes))
        .or_else(|| compound::is_installer(bytes).then_some(Format::Msi))
        .or_else(|| archive::format(bytes))
        .or_else(|| {
            text::skip_blank(bytes)
                .starts_with(PDF_HEADER)
                .then_some(Format::Pdf)
        })
        .or_else(|| image::is_image(bytes).then_some(Format::Image))
}

fn script(name: &str, bytes: &[u8]) -> Option<(Format, String)> {
    let text = scripts::decode_text(bytes)?;
    Some((scripts::identify(name, &text)?, text))
}

fn late_pdf(bytes: &[u8]) -> Option<Format> {
    let reach = crate::bytes::head(bytes, PDF_HEADER_REACH + PDF_HEADER.len());
    reach
        .windows(PDF_HEADER.len())
        .any(|window| window == PDF_HEADER)
        .then_some(Format::Pdf)
}
