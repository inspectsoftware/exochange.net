use super::ordinals::function_name;
use crate::bytes::hex;
use md5::{Digest, Md5};
use yara_x::mods::pe::PE;

const TRIMMED_EXTENSIONS: [&str; 3] = ["dll", "sys", "ocx"];

pub fn of(pe: &PE) -> Option<String> {
    let mut hasher = Md5::new();
    let mut is_first = true;
    for import in &pe.import_details {
        let library = import.library_name().to_lowercase();
        let library = without_extension(&library);
        for function in &import.functions {
            if !is_first {
                hasher.update(b",");
            }
            is_first = false;
            hasher.update(library.as_bytes());
            hasher.update(b".");
            let name = function_name(import.library_name(), function);
            hasher.update(name.to_lowercase().as_bytes());
        }
    }
    (!is_first).then(|| hex(&hasher.finalize()))
}

fn without_extension(library: &str) -> &str {
    match library.rsplit_once('.') {
        Some((stem, extension)) if TRIMMED_EXTENSIONS.contains(&extension) => stem,
        _ => library,
    }
}
