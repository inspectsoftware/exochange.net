use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

const LONGEST_HOST: usize = 253;
const LONGEST_LABEL: usize = 63;
const TOP_LEVEL_DOMAINS: &str = include_str!("../../data/top-level-domains.txt");

const SCHEMA_HOSTS: [&str; 24] = [
    "w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "schemas.xmlsoap.org",
    "schemas.android.com",
    "docs.oasis-open.org",
    "json-schema.org",
    "xml.org",
    "xmlpull.org",
    "purl.org",
    "purl.oclc.org",
    "ns.adobe.com",
    "iptc.org",
    "exslt.org",
    "relaxng.org",
    "uri.etsi.org",
    "xml.apache.org",
    "java.sun.com",
    "opengis.net",
    "inkscape.org",
    "sodipodi.sourceforge.net",
    "tempuri.org",
    "manifests.microsoft.com",
    "aiim.org",
];
const CERTIFICATE_HOSTS: [&str; 26] = [
    "digicert.com",
    "verisign.com",
    "symantec.com",
    "symcb.com",
    "symcd.com",
    "ws.symantec.com",
    "thawte.com",
    "geotrust.com",
    "globalsign.com",
    "globalsign.net",
    "comodoca.com",
    "sectigo.com",
    "usertrust.com",
    "entrust.net",
    "certum.pl",
    "starfieldtech.com",
    "identrust.com",
    "lencr.org",
    "letsencrypt.org",
    "amazontrust.com",
    "quovadisglobal.com",
    "startssl.com",
    "wosign.com",
    "ssl.com",
    "trustcenter.de",
    "valicert.com",
];
const CERTIFICATE_SERVICES: [&str; 14] = [
    "ocsp",
    "ocsp1",
    "ocsp2",
    "ocsp3",
    "crl",
    "crl1",
    "crl2",
    "crl3",
    "crl4",
    "cacerts",
    "certs",
    "certificates",
    "aia",
    "crt",
];
const EXAMPLE_HOSTS: [&str; 6] = [
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "contoso.com",
    "fabrikam.com",
];

pub fn is_domain(host: &str) -> bool {
    host.len() <= LONGEST_HOST
        && host.contains('.')
        && host.split('.').all(is_label)
        && host.rsplit('.').next().is_some_and(is_top_level)
}

fn is_label(label: &str) -> bool {
    (1..=LONGEST_LABEL).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_top_level(label: &str) -> bool {
    static KNOWN: OnceLock<HashSet<&'static str>> = OnceLock::new();
    KNOWN
        .get_or_init(|| TOP_LEVEL_DOMAINS.lines().collect())
        .contains(label.to_ascii_lowercase().as_str())
}

pub fn is_infrastructure(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let service = host.split(['.', '-']).next().unwrap_or_default();
    CERTIFICATE_SERVICES.contains(&service)
        || SCHEMA_HOSTS
            .iter()
            .chain(&CERTIFICATE_HOSTS)
            .chain(&EXAMPLE_HOSTS)
            .any(|known| belongs_to(&host, known))
}

fn belongs_to(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

pub fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    let is_shared = a == 100 && (64..128).contains(&b);
    let is_protocol_assignment = a == 192 && b == 0 && c == 0;
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    !(a == 0
        || a >= 224
        || address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_documentation()
        || is_shared
        || is_protocol_assignment
        || is_benchmark)
}

pub fn is_public_v6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    let is_global_unicast = first & 0xe000 == 0x2000;
    let is_documentation = first == 0x2001 && second == 0x0db8;
    is_global_unicast && !is_documentation
}
