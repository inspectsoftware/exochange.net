use sha2::{Digest, Sha256};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BYTES: u8 = 0x04;
const SHORT_TIME: u8 = 0x17;
const LONG_TIME: u8 = 0x18;
const UNSIGNED_ATTRIBUTES: u8 = 0xa1;
const NOTHING: &[u8] = &[0x05, 0x00];
const ATTRIBUTES: u8 = 0xa0;
const CONTENT: u8 = 0xa0;

const SIGNED_DATA: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const CONTENT_TYPE: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
const MESSAGE_DIGEST: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
const SIGNING_TIME: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 5];
const COUNTERSIGNATURE: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 6];
const STAMP_TOKEN: &[u8] = &[0x06, 10, 0x2b, 0x06, 1, 4, 1, 0x82, 0x37, 3, 3, 1];
const STAMP_POLICY: &[u8] = &[0x06, 3, 0x2a, 3, 4];
const STAMP_INFORMATION: &[u8] = &[0x06, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 4];
const RSA: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const SHA256: &[u8] = &[0x06, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 3, 4, 2, 1];
const INDIRECT_DATA: &[u8] = &[0x06, 10, 0x2b, 0x06, 1, 4, 1, 0x82, 0x37, 2, 1, 4];
const PE_IMAGE: &[u8] = &[0x06, 10, 0x2b, 0x06, 1, 4, 1, 0x82, 0x37, 2, 1, 15];

fn tagged(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut encoded = vec![tag];
    match content.len() {
        short @ 0..=0x7f => encoded.push(short as u8),
        long => {
            encoded.push(0x82);
            encoded.extend((long as u16).to_be_bytes());
        }
    }
    encoded.extend(content);
    encoded
}

fn attribute(kind: &[u8], value: &[u8]) -> Vec<u8> {
    tagged(SEQUENCE, &[kind, &tagged(SET, &[value])])
}

pub fn older_stamp(signed_at: &str) -> Vec<u8> {
    let digest = tagged(BYTES, &[&[7; 32]]);
    let attributes = tagged(
        ATTRIBUTES,
        &[
            &attribute(SIGNING_TIME, &tagged(SHORT_TIME, &[signed_at.as_bytes()])),
            &attribute(MESSAGE_DIGEST, &digest),
        ],
    );
    attribute(COUNTERSIGNATURE, &signer(&attributes, &[]))
}

pub fn stamp_token(stamped_at: &str) -> Vec<u8> {
    let sha256 = tagged(SEQUENCE, &[SHA256, NOTHING]);
    let imprint = tagged(SEQUENCE, &[&sha256, &tagged(BYTES, &[&[7; 32]])]);
    let information = tagged(
        SEQUENCE,
        &[
            &tagged(INTEGER, &[&[1]]),
            STAMP_POLICY,
            &imprint,
            &tagged(INTEGER, &[&[9]]),
            &tagged(LONG_TIME, &[stamped_at.as_bytes()]),
        ],
    );
    let content = tagged(
        SEQUENCE,
        &[
            STAMP_INFORMATION,
            &tagged(CONTENT, &[&tagged(BYTES, &[&information])]),
        ],
    );
    let digest = tagged(BYTES, &[&Sha256::digest(&information)]);
    let attributes = tagged(ATTRIBUTES, &[&attribute(MESSAGE_DIGEST, &digest)]);
    let token = message(&content, &signer(&attributes, &[]));
    attribute(STAMP_TOKEN, &token)
}

fn signer(attributes: &[u8], unsigned: &[Vec<u8>]) -> Vec<u8> {
    let issuer_and_serial = tagged(
        SEQUENCE,
        &[&tagged(SEQUENCE, &[]), &tagged(INTEGER, &[&[1]])],
    );
    let unsigned = if unsigned.is_empty() {
        Vec::new()
    } else {
        tagged(UNSIGNED_ATTRIBUTES, &[&unsigned.concat()])
    };
    tagged(
        SEQUENCE,
        &[
            &tagged(INTEGER, &[&[1]]),
            &issuer_and_serial,
            &tagged(SEQUENCE, &[SHA256, NOTHING]),
            attributes,
            &tagged(SEQUENCE, &[RSA, NOTHING]),
            &tagged(BYTES, &[&[0x5a; 64]]),
            &unsigned,
        ],
    )
}

fn message(content: &[u8], signer: &[u8]) -> Vec<u8> {
    let sha256 = tagged(SEQUENCE, &[SHA256, NOTHING]);
    let signed = tagged(
        SEQUENCE,
        &[
            &tagged(INTEGER, &[&[1]]),
            &tagged(SET, &[&sha256]),
            content,
            &tagged(SET, &[signer]),
        ],
    );
    tagged(SEQUENCE, &[SIGNED_DATA, &tagged(CONTENT, &[&signed])])
}

pub fn authenticode(digest: &[u8; 32], stamps: &[Vec<u8>]) -> Vec<u8> {
    let sha256 = tagged(SEQUENCE, &[SHA256, NOTHING]);
    let image = tagged(SEQUENCE, &[PE_IMAGE, &tagged(SEQUENCE, &[])]);
    let claimed = tagged(SEQUENCE, &[&sha256, &tagged(BYTES, &[digest])]);
    let indirect = [image, claimed].concat();
    let content = tagged(
        SEQUENCE,
        &[
            INDIRECT_DATA,
            &tagged(CONTENT, &[&tagged(SEQUENCE, &[&indirect])]),
        ],
    );
    let content_digest = tagged(BYTES, &[&Sha256::digest(&indirect)]);
    let attributes = tagged(
        ATTRIBUTES,
        &[
            &attribute(CONTENT_TYPE, INDIRECT_DATA),
            &attribute(MESSAGE_DIGEST, &content_digest),
        ],
    );
    message(&content, &signer(&attributes, stamps))
}
