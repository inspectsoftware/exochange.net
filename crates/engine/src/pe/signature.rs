use super::authentihash;
use super::layout::Layout;
use super::signing_time;
use crate::claims::fact;
use crate::moment;
use report::{Certificate, Finding, PeSignature, Proof, SignalId, SignatureStatus};
use yara_x::mods::pe::{PE, Signature};

const MOST_CERTIFICATES: usize = 64;

pub struct Inspection {
    pub details: PeSignature,
    pub finding: Option<Finding>,
}

struct Comparison<'a> {
    claimed: &'a str,
    actual: String,
}

pub fn inspect(pe: &PE, bytes: &[u8], layout: &Layout) -> Inspection {
    let comparison = pe
        .signatures
        .iter()
        .find_map(|signature| compare(signature, bytes, layout));
    let status = match &comparison {
        _ if layout.certificates.is_none() => SignatureStatus::None,
        None => SignatureStatus::Unreadable,
        Some(digests) if digests.claimed == digests.actual => SignatureStatus::Matches,
        Some(_) => SignatureStatus::Mismatch,
    };
    let finding = comparison
        .filter(|_| status == SignatureStatus::Mismatch)
        .map(|digests| Finding {
            signal: SignalId::SignatureMismatch,
            proofs: [
                fact("Digest in the signature", digests.claimed),
                fact("Digest of this file", digests.actual),
            ]
            .into_iter()
            .chain(added_later(bytes, layout))
            .collect(),
        });
    Inspection {
        details: PeSignature {
            status,
            countersigned_at: countersigned_at(pe, bytes, layout),
            certificates: certificates(pe),
        },
        finding,
    }
}

fn compare<'a>(signature: &'a Signature, bytes: &[u8], layout: &Layout) -> Option<Comparison<'a>> {
    let claimed = signature.digest.as_deref()?;
    let actual = authentihash::with_length(bytes, layout, claimed.len())?;
    let actual = if signature.file_digest() == claimed {
        claimed.to_owned()
    } else {
        actual
    };
    Some(Comparison { claimed, actual })
}

fn added_later(bytes: &[u8], layout: &Layout) -> Option<Proof> {
    let (_, extra) = layout.after_signature(bytes)?;
    Some(fact(
        "Added after the signature",
        format!("{} bytes", extra.len()),
    ))
}

fn countersigned_at(pe: &PE, bytes: &[u8], layout: &Layout) -> Option<String> {
    let by_library = || {
        pe.signatures
            .first()?
            .countersignatures
            .iter()
            .find_map(|countersignature| countersignature.sign_time)
            .and_then(moment::iso_8601)
    };
    layout
        .signature(bytes)
        .and_then(signing_time::read)
        .or_else(by_library)
}

fn certificates(pe: &PE) -> Vec<Certificate> {
    let signers = pe
        .signatures
        .iter()
        .flat_map(|signature| &signature.signer_info.chain);
    let others = pe
        .signatures
        .iter()
        .flat_map(|signature| &signature.certificates);
    let mut found: Vec<Certificate> = Vec::new();
    for certificate in signers.chain(others) {
        if found.len() == MOST_CERTIFICATES {
            break;
        }
        if found
            .iter()
            .any(|known| known.thumbprint == certificate.thumbprint())
        {
            continue;
        }
        found.push(Certificate {
            subject: certificate.subject().to_owned(),
            issuer: certificate.issuer().to_owned(),
            serial: certificate.serial().to_owned(),
            thumbprint: certificate.thumbprint().to_owned(),
            valid_from: certificate.not_before.and_then(moment::iso_8601),
            valid_to: certificate.not_after.and_then(moment::iso_8601),
        });
    }
    found
}
