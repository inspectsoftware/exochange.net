use super::host::{is_domain, is_infrastructure, is_public_v4, is_public_v6};
use crate::bytes::clip;
use regex::Regex;
use report::IndicatorKind;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::LazyLock;

const LONGEST_URL: usize = 2_048;
const SHORTEST_BARE_NAME: usize = 3;
const SHORTEST_BARE_NATIONAL_NAME: usize = 5;
const FEWEST_V6_GROUPS: usize = 4;
const LIKELY_VERSION_BELOW: u8 = 32;
const LONGEST_VERSION_LABEL: usize = 24;

static URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:https?|ftp|wss?|tcp|udp|socks5?)://[^\s"'<>\\^`{|}]+"#).ok()
});
static DOTTED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+").ok());
static EMAIL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+-]{2,64}@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)").ok()
});
static COLONS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,7}").ok());

const UNAMBIGUOUS_ENDINGS: [&str; 78] = [
    "com", "net", "org", "biz", "ru", "su", "cn", "de", "uk", "fr", "nl", "eu", "br", "pl", "ua",
    "kr", "jp", "ir", "tk", "ga", "gq", "us", "ca", "au", "ch", "be", "se", "cz", "hu", "gr", "tr",
    "vn", "th", "sg", "hk", "tw", "za", "mx", "es", "it", "pt", "dk", "fi", "bg", "lt", "lv", "ee",
    "kz", "il", "ae", "pk", "bd", "ng", "ke", "nz", "ie", "co", "io", "gg", "pw", "ws", "tv",
    "site", "online", "club", "shop", "icu", "vip", "space", "fun", "tech", "website", "cyou",
    "cfd", "sbs", "monster", "buzz", "onion",
];
const FILE_OR_PRODUCT_NAMES: [&str; 15] = [
    "socket.io",
    "asp.net",
    "ado.net",
    "vb.net",
    "ml.net",
    "paint.net",
    "json.net",
    "command.com",
    "format.com",
    "edit.com",
    "more.com",
    "mode.com",
    "tree.com",
    "chcp.com",
    "win.com",
];
const NAMES_SSH_ALGORITHMS: [&str; 4] =
    ["openssh.com", "libssh.org", "tinyssh.org", "lysator.liu.se"];
const REVERSED_NAME_STARTS: [&str; 7] = ["com", "org", "net", "io", "edu", "gov", "de"];
const CODE_WORDS: [&str; 22] = [
    "this", "self", "window", "document", "module", "exports", "locale", "locales", "lang", "i18n",
    "moment", "object", "data", "event", "node", "math", "array", "string", "date", "config",
    "options", "params",
];

pub fn find(text: &str, keep: &mut dyn FnMut(IndicatorKind, String)) {
    let mut urls = Covered::default();
    let mut emails = Covered::default();
    if text.contains("://") {
        for hit in matches(&URL, text) {
            urls.add(hit.range());
            if let Some(url) = clean_url(hit.as_str()) {
                keep(IndicatorKind::Url, url.to_owned());
            }
        }
    }
    if text.contains('@') {
        for hit in matches(&EMAIL, text).filter(|hit| !urls.contains(hit.start())) {
            emails.add(hit.range());
            let host = hit.as_str().rsplit('@').next().unwrap_or_default();
            let is_address = is_domain(host) && !is_infrastructure(host);
            if is_address && !NAMES_SSH_ALGORITHMS.contains(&host) {
                keep(IndicatorKind::Email, hit.as_str().to_owned());
            }
        }
    }
    if text.contains('.') {
        for hit in matches(&DOTTED, text) {
            if urls.contains(hit.start()) || emails.contains(hit.start()) {
                continue;
            }
            let around = Around::new(text, hit.range());
            if let Some(address) = address_v4(hit.as_str(), &around) {
                keep(IndicatorKind::Ipv4, address);
            } else if is_bare_domain(hit.as_str(), &around) {
                keep(IndicatorKind::Domain, hit.as_str().to_owned());
            }
        }
    }
    if text.contains(':') {
        for hit in matches(&COLONS, text) {
            let around = Around::new(text, hit.range());
            if let Some(address) = address_v6(hit.as_str(), &around) {
                keep(IndicatorKind::Ipv6, address);
            }
        }
    }
}

#[derive(Default)]
struct Covered {
    in_order: Vec<Range<usize>>,
}

impl Covered {
    fn add(&mut self, range: Range<usize>) {
        self.in_order.push(range);
    }

    fn contains(&self, position: usize) -> bool {
        let started = self
            .in_order
            .partition_point(|range| range.start <= position);
        started
            .checked_sub(1)
            .and_then(|last| self.in_order.get(last))
            .is_some_and(|range| range.contains(&position))
    }
}

fn matches<'t>(
    pattern: &'static LazyLock<Option<Regex>>,
    text: &'t str,
) -> impl Iterator<Item = regex::Match<'t>> {
    pattern
        .as_ref()
        .into_iter()
        .flat_map(move |pattern| pattern.find_iter(text))
}

struct Around<'t> {
    before: &'t str,
    after: &'t str,
}

impl<'t> Around<'t> {
    fn new(text: &'t str, range: Range<usize>) -> Self {
        Self {
            before: text.get(..range.start).unwrap_or_default(),
            after: text.get(range.end..).unwrap_or_default(),
        }
    }

    fn touches(&self, characters: &[char]) -> bool {
        self.before.ends_with(characters) || self.after.starts_with(characters)
    }

    fn has_port(&self) -> bool {
        self.after
            .strip_prefix(':')
            .is_some_and(|port| port.starts_with(|c: char| c.is_ascii_digit()))
    }
}

fn clean_url(found: &str) -> Option<&str> {
    let url = clip(found, LONGEST_URL)
        .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '*', '$', '&']);
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?;
    let is_reachable = match host.parse::<Ipv4Addr>() {
        Ok(address) => is_public_v4(address),
        Err(_) => is_domain(host) && !is_infrastructure(host) && !is_certificate_file(url),
    };
    is_reachable.then_some(url)
}

fn is_certificate_file(url: &str) -> bool {
    let url = url.trim_end_matches('0').to_ascii_lowercase();
    [".crl", ".crt", ".cer", ".p7c", "/pkiops", "/pki"]
        .iter()
        .any(|end| url.ends_with(end))
        || url.contains("microsoft.com/pki")
}

fn address_v4(token: &str, around: &Around) -> Option<String> {
    let address: Ipv4Addr = token.parse().ok()?;
    if !is_public_v4(address) || around.touches(&['.', '-', '_']) {
        return None;
    }
    if around.before.ends_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    let is_target = around.has_port() || around.after.starts_with('/');
    (is_target || !reads_like_a_version(address, around)).then(|| token.to_owned())
}

fn reads_like_a_version(address: Ipv4Addr, around: &Around) -> bool {
    const WELL_KNOWN: [Ipv4Addr; 5] = [
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 4, 4),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(9, 9, 9, 9),
    ];
    if WELL_KNOWN.contains(&address) {
        return false;
    }
    let octets = address.octets();
    let is_letter = |c: char| c.is_ascii_alphabetic();
    let label = last_characters(around.before, LONGEST_VERSION_LABEL)
        .trim_end_matches(|c| !is_letter(c))
        .rsplit(|c| !is_letter(c))
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_labelled = label.ends_with("version") || label == "ver" || label == "v";
    let is_key_identifier = matches!(octets, [2, 5, 4 | 29, _] | [1, 3, 101, _]);
    is_labelled
        || is_key_identifier
        || octets.ends_with(&[0])
        || octets.iter().all(|&octet| octet < LIKELY_VERSION_BELOW)
}

fn last_characters(text: &str, count: usize) -> &str {
    text.char_indices()
        .rev()
        .take(count)
        .last()
        .and_then(|(start, _)| text.get(start..))
        .unwrap_or_default()
}

fn address_v6(token: &str, around: &Around) -> Option<String> {
    if around.touches(&[':', '.'])
        || around.before.ends_with(|c: char| c.is_ascii_alphanumeric())
        || around
            .after
            .starts_with(|c: char| c.is_ascii_alphanumeric())
    {
        return None;
    }
    let groups = token.split(':').filter(|group| !group.is_empty()).count();
    let address: Ipv6Addr = token.parse().ok()?;
    (groups >= FEWEST_V6_GROUPS && is_public_v6(address)).then(|| token.to_owned())
}

fn is_bare_domain(token: &str, around: &Around) -> bool {
    let is_lowercase = !token.bytes().any(|byte| byte.is_ascii_uppercase());
    let is_inside_something = around
        .before
        .ends_with(['\\', '/', '_', '$', '@', '.', '%', '-', '#'])
        || around
            .after
            .starts_with(['\\', '_', '(', '=', '@', '%', '-', '[']);
    if !is_lowercase || is_inside_something || !is_domain(token) || is_infrastructure(token) {
        return false;
    }
    let mut labels = token.rsplit('.');
    let ending = labels.next().unwrap_or_default();
    let name = labels.next().unwrap_or_default();
    let first = token.split('.').next().unwrap_or_default();
    let is_numeric = token
        .strip_suffix(ending)
        .is_some_and(|rest| rest.bytes().all(|byte| !byte.is_ascii_alphabetic()));
    let is_code = is_numeric
        || FILE_OR_PRODUCT_NAMES.contains(&token)
        || CODE_WORDS.contains(&first)
        || REVERSED_NAME_STARTS.contains(&first);
    let has_address_context = first == "www" || around.has_port() || around.after.starts_with('/');
    let has_clear_ending = UNAMBIGUOUS_ENDINGS.contains(&ending);
    let shortest = if ending.len() == 2 {
        SHORTEST_BARE_NATIONAL_NAME
    } else {
        SHORTEST_BARE_NAME
    };
    !is_code && (has_address_context || (has_clear_ending && name.len() >= shortest))
}
