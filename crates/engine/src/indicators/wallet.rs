use regex::Regex;
use report::IndicatorKind;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::sync::LazyLock;

const SHORTEST: usize = 26;
const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CHECKS: [u32; 2] = [1, 0x2bc8_30a3];
const BITCOIN_BYTES: usize = 25;
const BITCOIN_VERSIONS: [u8; 2] = [0x00, 0x05];
const MONERO_BYTES: usize = 69;
const MONERO_BLOCK: usize = 11;
const MONERO_BLOCK_BYTES: usize = 8;
const MONERO_LAST_BLOCK_BYTES: usize = 5;
const MONERO_VERSIONS: [u8; 2] = [18, 42];
const CHECKSUM_BYTES: usize = 4;

static CANDIDATE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:0x[0-9a-fA-F]{40}|bc1[02-9ac-hj-np-z]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|[48][1-9A-HJ-NP-Za-km-z]{94})\b",
    )
    .ok()
});

pub fn find(text: &str, keep: &mut dyn FnMut(IndicatorKind, String)) {
    if text.len() < SHORTEST {
        return;
    }
    let hits = CANDIDATE
        .as_ref()
        .into_iter()
        .flat_map(|pattern| pattern.find_iter(text));
    for hit in hits {
        if is_wallet(hit.as_str()) {
            keep(IndicatorKind::Wallet, hit.as_str().to_owned());
        }
    }
}

fn is_wallet(candidate: &str) -> bool {
    if let Some(digits) = candidate.strip_prefix("0x") {
        return is_ethereum(digits);
    }
    if let Some(data) = candidate.strip_prefix("bc1") {
        return is_segwit(data);
    }
    if candidate.starts_with(['1', '3']) {
        return is_bitcoin(candidate);
    }
    is_monero(candidate)
}

fn is_ethereum(digits: &str) -> bool {
    let lowercase = digits.to_ascii_lowercase();
    if lowercase == digits || digits.to_ascii_uppercase() == digits {
        return false;
    }
    let hash = Keccak256::digest(lowercase.as_bytes());
    let nibbles = hash.iter().flat_map(|byte| [byte >> 4, byte & 0x0f]);
    digits.bytes().zip(nibbles).all(|(digit, nibble)| {
        !digit.is_ascii_alphabetic() || digit.is_ascii_uppercase() == (nibble >= 8)
    })
}

fn is_segwit(data: &str) -> bool {
    const PREFIX_VALUES: [u8; 5] = [3, 3, 0, 2, 3];
    let values = data
        .bytes()
        .map(|c| BECH32.iter().position(|known| *known == c))
        .map(|value| value.and_then(|value| u8::try_from(value).ok()));
    let mut check = 1u32;
    for value in PREFIX_VALUES.into_iter().map(Some).chain(values) {
        let Some(value) = value else {
            return false;
        };
        check = bech32_step(check, value);
    }
    BECH32_CHECKS.contains(&check)
}

fn bech32_step(check: u32, value: u8) -> u32 {
    const GENERATORS: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let top = check >> 25;
    let shifted = ((check & 0x01ff_ffff) << 5) ^ u32::from(value);
    GENERATORS
        .iter()
        .enumerate()
        .filter(|(bit, _)| (top >> bit) & 1 == 1)
        .fold(shifted, |check, (_, generator)| check ^ generator)
}

fn is_bitcoin(candidate: &str) -> bool {
    let Some(decoded) = base58(candidate.as_bytes(), BITCOIN_BYTES) else {
        return false;
    };
    let Some((payload, checksum)) = decoded.split_last_chunk::<CHECKSUM_BYTES>() else {
        return false;
    };
    payload
        .first()
        .is_some_and(|version| BITCOIN_VERSIONS.contains(version))
        && Sha256::digest(Sha256::digest(payload)).starts_with(checksum)
}

fn is_monero(candidate: &str) -> bool {
    let mut decoded = Vec::with_capacity(MONERO_BYTES);
    for block in candidate.as_bytes().chunks(MONERO_BLOCK) {
        let size = if block.len() == MONERO_BLOCK {
            MONERO_BLOCK_BYTES
        } else {
            MONERO_LAST_BLOCK_BYTES
        };
        let Some(bytes) = base58(block, size) else {
            return false;
        };
        decoded.extend(bytes);
    }
    let Some((payload, checksum)) = decoded.split_last_chunk::<CHECKSUM_BYTES>() else {
        return false;
    };
    payload
        .first()
        .is_some_and(|version| MONERO_VERSIONS.contains(version))
        && Keccak256::digest(payload).starts_with(checksum)
}

fn base58(text: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut number = vec![0u8; size];
    for c in text {
        let mut carry = BASE58.iter().position(|known| known == c)?;
        for byte in number.iter_mut().rev() {
            carry += usize::from(*byte) * BASE58.len();
            *byte = u8::try_from(carry & 0xff).ok()?;
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(number)
}
