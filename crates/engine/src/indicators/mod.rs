mod host;
mod network;
mod places;
mod wallet;

use report::{Indicator, IndicatorKind};
use std::collections::{BTreeMap, HashSet};

const MOST_INDICATORS: usize = 2_000;
const FILL_ORDER: [IndicatorKind; 8] = [
    IndicatorKind::Wallet,
    IndicatorKind::Url,
    IndicatorKind::Domain,
    IndicatorKind::Ipv4,
    IndicatorKind::Ipv6,
    IndicatorKind::Email,
    IndicatorKind::RegistryKey,
    IndicatorKind::FilePath,
];

#[derive(Default)]
struct Shelf {
    seen: HashSet<String>,
    found: Vec<Indicator>,
}

#[derive(Default)]
pub struct Collector {
    ignored: HashSet<String>,
    shelves: BTreeMap<IndicatorKind, Shelf>,
}

impl Collector {
    pub fn ignoring(values: impl Iterator<Item = String>) -> Self {
        Self {
            ignored: values.collect(),
            ..Self::default()
        }
    }

    pub fn read(&mut self, text: &str, origin: Option<&str>) {
        let mut keep = |kind: IndicatorKind, value: String| {
            self.keep(kind, value, origin);
        };
        network::find(text, &mut keep);
        places::find(text, &mut keep);
        wallet::find(text, &mut keep);
    }

    fn keep(&mut self, kind: IndicatorKind, value: String, origin: Option<&str>) {
        let shelf = self.shelves.entry(kind).or_default();
        if shelf.found.len() >= MOST_INDICATORS || self.ignored.contains(&value) {
            return;
        }
        let identity = match kind {
            IndicatorKind::Url | IndicatorKind::Wallet => value.clone(),
            _ => value.to_lowercase(),
        };
        if shelf.seen.insert(identity) {
            shelf.found.push(Indicator {
                kind,
                value,
                origin: origin.map(str::to_owned),
            });
        }
    }

    pub fn into_indicators(mut self) -> Vec<Indicator> {
        let mut kept: Vec<Indicator> = FILL_ORDER
            .iter()
            .filter_map(|kind| self.shelves.remove(kind))
            .flat_map(|shelf| shelf.found)
            .take(MOST_INDICATORS)
            .collect();
        kept.sort_by_key(|indicator| indicator.kind);
        kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(IndicatorKind, String)> {
        let mut collector = Collector::default();
        collector.read(text, None);
        collector
            .into_indicators()
            .into_iter()
            .map(|indicator| (indicator.kind, indicator.value))
            .collect()
    }

    fn only(kind: IndicatorKind, value: &str) -> Vec<(IndicatorKind, String)> {
        vec![(kind, value.to_owned())]
    }

    #[test]
    fn urls() {
        use IndicatorKind::Url;
        assert_eq!(
            found("open https://Files.Bad-Host.ru/a/b.php?x=1&y=2, then"),
            only(Url, "https://Files.Bad-Host.ru/a/b.php?x=1&y=2")
        );
        assert_eq!(
            found("(http://203.0.113.9/x)"),
            Vec::new(),
            "documentation addresses are reserved"
        );
        assert_eq!(
            found("tcp://91.107.44.12:4449"),
            only(Url, "tcp://91.107.44.12:4449")
        );
        assert_eq!(found("http://localhost:8080/x"), Vec::new());
        assert_eq!(found("http://%s:%d/%s"), Vec::new());
    }

    #[test]
    fn schemas_and_certificate_addresses_are_dropped() {
        for text in [
            "http://www.w3.org/2001/XMLSchema",
            "http://schemas.microsoft.com/winfx/2006/xaml",
            "http://schemas.openxmlformats.org/package/2006/relationships",
            "http://ocsp.digicert.com0A",
            "http://crl3.digicert.com/DigiCertTrustedRootG4.crl0",
            "http://cacerts.example-ca.com/root.crt0",
            "http://www.microsoft.com/pkiops/certs/x.crt0",
            "premium-server@thawte.com",
        ] {
            assert_eq!(found(text), Vec::new(), "{text}");
        }
    }

    #[test]
    fn domains() {
        use IndicatorKind::Domain;
        assert_eq!(
            found("panel.stealer-c2.ru"),
            only(Domain, "panel.stealer-c2.ru")
        );
        assert_eq!(
            found("host=evil-gate.top/gate"),
            only(Domain, "evil-gate.top")
        );
        assert_eq!(found("api.telegram.org"), only(Domain, "api.telegram.org"));
        for text in [
            "kernel32.dll",
            "System.IO",
            "System.Net",
            "System.Security.Cryptography",
            "Microsoft.Win32",
            "ASP.NET",
            "asp.net",
            "config.name",
            "this.id",
            "com.google.android",
            "readme.md",
            "main.py",
            "command.com",
            "e.ca",
            "foo.cc",
            "math.pi",
            "setup.app",
            "object.link(target)",
            "locale.de",
            "cmp4.lt",
            "gpu.util.gr",
        ] {
            assert_eq!(found(text), Vec::new(), "{text}");
        }
    }

    #[test]
    fn addresses() {
        use IndicatorKind::{Ipv4, Ipv6};
        assert_eq!(
            found("connect 91.107.44.12 now"),
            only(Ipv4, "91.107.44.12")
        );
        assert_eq!(found("8.8.8.8"), only(Ipv4, "8.8.8.8"));
        assert_eq!(found("5.4.3.2:4444"), only(Ipv4, "5.4.3.2"));
        assert_eq!(
            found("2a01:4f8:c17:b0f::2"),
            only(Ipv6, "2a01:4f8:c17:b0f::2")
        );
        for text in [
            "192.168.1.10",
            "10.0.0.5",
            "127.0.0.1",
            "169.254.1.1",
            "172.20.3.4",
            "100.64.2.3",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "4.0.0.0",
            "1.2.3.4",
            "6.3.9600.16384",
            "143.0.7499.41",
            "Version=31.0.101.44",
            "v91.107.44.12",
            "1.3.6.1.5.5.7",
            "2.5.29.37",
            "192.0.2.77",
            "fe80::1",
            "::1",
            "2001:db8::1:2:3",
            "abc::def",
            "12:34:56",
        ] {
            assert_eq!(found(text), Vec::new(), "{text}");
        }
    }

    #[test]
    fn emails() {
        use IndicatorKind::Email;
        assert_eq!(
            found("write to restore.files@proton.me today"),
            only(Email, "restore.files@proton.me")
        );
        assert_eq!(found("icon@2x.png"), Vec::new());
        assert_eq!(found("someone@example.com"), Vec::new());
        assert_eq!(found("chacha20-poly1305@openssh.com"), Vec::new());
    }

    #[test]
    fn places() {
        use IndicatorKind::{FilePath, RegistryKey};
        assert_eq!(
            found("\"C:\\Users\\Public\\svc.exe\" /quiet"),
            only(FilePath, "C:\\Users\\Public\\svc.exe")
        );
        assert_eq!(
            found("C:\\Windows\\System32\\cmd.exe /c start"),
            only(FilePath, "C:\\Windows\\System32\\cmd.exe")
        );
        assert_eq!(
            found("%APPDATA%\\Updater\\run.vbs"),
            only(FilePath, "%APPDATA%\\Updater\\run.vbs")
        );
        assert_eq!(
            found("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            only(
                RegistryKey,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            )
        );
        assert_eq!(
            found("HKCU\\\\Software\\\\Thing"),
            only(RegistryKey, "HKCU\\Software\\Thing")
        );
        assert_eq!(
            found("[HKEY_CURRENT_USER\\Software\\Thing]"),
            only(RegistryKey, "HKEY_CURRENT_USER\\Software\\Thing")
        );
        assert_eq!(found("a:\\"), Vec::new());
    }

    #[test]
    fn wallets_need_a_valid_checksum() {
        use IndicatorKind::Wallet;
        for wallet in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
        ] {
            assert_eq!(found(wallet), only(Wallet, wallet));
        }
        for wrong in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdp",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD",
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3B",
        ] {
            assert_eq!(found(wrong), Vec::new(), "{wrong}");
        }
    }

    #[test]
    fn repeats_and_ignored_values_are_dropped() {
        let mut collector = Collector::ignoring(std::iter::once("91.107.44.12".to_owned()));
        collector.read("https://one-host.ru/a", None);
        collector.read("https://one-host.ru/a", Some("Module1"));
        collector.read("91.107.44.12", None);
        let indicators = collector.into_indicators();
        assert_eq!(indicators.len(), 1);
        assert_eq!(indicators.first().and_then(|i| i.origin.clone()), None);
    }

    #[test]
    fn the_total_is_capped_and_rare_kinds_survive() {
        let mut collector = Collector::default();
        for index in 0..3_000 {
            collector.read(&format!("C:\\data\\file{index}.bin"), None);
        }
        collector.read("https://one-host.ru/a", None);
        let indicators = collector.into_indicators();
        assert_eq!(indicators.len(), 2_000);
        assert!(indicators.iter().any(|i| i.kind == IndicatorKind::Url));
    }
}
