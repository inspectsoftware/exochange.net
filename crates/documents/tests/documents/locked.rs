use crate::fixtures::compound::compound;
use crate::fixtures::excel::{record, workbook};
use crate::fixtures::pdf::Pdf;
use crate::fixtures::slides::current_user;
use crate::fixtures::word::Document;
use crate::fixtures::{joined, office, part, pdf, signals};
use lopdf::encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter};
use lopdf::{EncryptionState, EncryptionVersion, Permissions};
use report::{Gap, SignalId};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn locked_office_files_are_reported_as_encrypted() {
    let mut document = Document::plain("unreadable");
    document.flags = 0x0100;
    for (name, file) in [
        (
            "modern",
            compound(&[
                ("/EncryptionInfo", &[4, 0, 4, 0]),
                ("/EncryptedPackage", &[0x5a; 512]),
            ]),
        ),
        ("doc", compound(&[("/WordDocument", &document.stream(&[]))])),
        (
            "xls",
            compound(&[("/Workbook", &workbook(&[record(0x2f, &[1, 0, 1, 0])]))]),
        ),
        (
            "ppt",
            compound(&[
                ("/PowerPoint Document", &[0; 16]),
                ("/Current User", &current_user(true)),
            ]),
        ),
    ] {
        let analysis = office(&file);
        assert!(analysis.details.encrypted, "{name}");
        assert_eq!(analysis.gaps, [Gap::Encrypted], "{name}");
        assert!(analysis.findings.is_empty(), "{name}");
    }
}

#[test]
fn open_office_files_are_not_reported_as_encrypted() {
    for file in [
        compound(&[("/WordDocument", &Document::plain("text").stream(&[]))]),
        compound(&[("/Workbook", &workbook(&[]))]),
        compound(&[
            ("/PowerPoint Document", &[0; 16]),
            ("/Current User", &current_user(false)),
        ]),
    ] {
        let analysis = office(&file);
        assert!(!analysis.details.encrypted);
        assert!(analysis.gaps.is_empty());
    }
}

fn source() -> String {
    joined(&["app.al", "ert('opened');"])
}

fn open_pdf() -> lopdf::Document {
    let file = Pdf::with_catalog("/OpenAction 4 0 R")
        .page("")
        .object(4, "<</S/JavaScript/JS 5 0 R>>")
        .packed_stream(5, "", source().as_bytes())
        .trailer("/ID[<00112233445566778899aabbccddeeff><00112233445566778899aabbccddeeff>]")
        .build();
    lopdf::Document::load_mem(&file).unwrap()
}

fn saved(mut document: lopdf::Document, state: &EncryptionState) -> Vec<u8> {
    document.encrypt(state).unwrap();
    let mut file = Vec::new();
    document.save_to(&mut file).unwrap();
    file
}

fn locked_with_rc4(password: &str) -> Vec<u8> {
    let document = open_pdf();
    let state = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &document,
        owner_password: "owner",
        user_password: password,
        key_length: 128,
        permissions: Permissions::all(),
    })
    .unwrap();
    saved(document, &state)
}

fn filters(filter: Arc<dyn CryptFilter>) -> BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> {
    BTreeMap::from([(b"StdCF".to_vec(), filter)])
}

fn locked_with_aes_128(password: &str) -> Vec<u8> {
    let document = open_pdf();
    let state = EncryptionState::try_from(EncryptionVersion::V4 {
        document: &document,
        encrypt_metadata: true,
        crypt_filters: filters(Arc::new(Aes128CryptFilter)),
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: "owner",
        user_password: password,
        permissions: Permissions::all(),
    })
    .unwrap();
    saved(document, &state)
}

fn locked_with_aes_256(password: &str) -> Vec<u8> {
    let state = EncryptionState::try_from(EncryptionVersion::V5 {
        encrypt_metadata: true,
        crypt_filters: filters(Arc::new(Aes256CryptFilter)),
        file_encryption_key: &[7; 32],
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: "owner",
        user_password: password,
        permissions: Permissions::all(),
    })
    .unwrap();
    saved(open_pdf(), &state)
}

#[test]
fn a_pdf_that_opens_without_a_password_is_read() {
    for (name, file) in [
        ("RC4", locked_with_rc4("")),
        ("AES-128", locked_with_aes_128("")),
        ("AES-256", locked_with_aes_256("")),
    ] {
        let analysis = pdf(&file);
        assert!(analysis.details.encrypted, "{name}");
        assert!(analysis.gaps.is_empty(), "{name}: {:?}", analysis.gaps);
        assert_eq!(signals(&analysis.findings), [SignalId::PdfActive], "{name}");
        assert!(
            part(&analysis.parts, "PDF JavaScript").starts_with(source().as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn a_pdf_with_a_password_is_reported_as_encrypted() {
    for file in [
        locked_with_rc4("secret"),
        locked_with_aes_128("secret"),
        locked_with_aes_256("secret"),
    ] {
        let analysis = pdf(&file);
        assert!(analysis.details.encrypted);
        assert_eq!(analysis.gaps, [Gap::Encrypted]);
        assert!(analysis.details.objects > 3);
    }
}

#[test]
fn an_unreadable_encryption_dictionary_counts_as_locked() {
    let file = Pdf::with_catalog("")
        .page("")
        .trailer("/Encrypt<</Filter/Unknown/V 9>>")
        .build();
    assert_eq!(pdf(&file).gaps, [Gap::Encrypted]);
}
