use std::net::IpAddr;

use tc_asn1::{DecodingContext, DecodingOptions};
use tc_asn1_x509::name::GeneralName;
use tc_x509::cert::X509Certificate;

// 憑證是否涵蓋這個名稱（RFC 9525）：只看 subjectAltName，不看早已淘汰的 CN。
// 解不開的擴充當作不符
pub(crate) fn matches_host(certificate: &X509Certificate, host: &str) -> bool {
    let mut context = DecodingContext::new(DecodingOptions::default());
    let Some(Ok(Some(names))) = certificate
        .extensions()
        .map(|extensions| extensions.get_subject_alt_name(&mut context))
    else {
        return false;
    };
    let address = host.parse::<IpAddr>().ok();
    names.names().iter().any(|name| match (name, address) {
        (GeneralName::DnsName(pattern), None) => matches_dns_name(pattern.as_str(), host),
        (GeneralName::IpAddress(octets), Some(IpAddr::V4(address))) => {
            octets.as_bytes() == address.octets()
        }
        (GeneralName::IpAddress(octets), Some(IpAddr::V6(address))) => {
            octets.as_bytes() == address.octets()
        }
        _ => false,
    })
}

// 萬用字元只能是最左邊的一整個標籤，並且恰好代表一個標籤；後面至少還要有兩個標籤，
// 不讓 *.com 這種涵蓋整個頂級網域
fn matches_dns_name(pattern: &str, host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return suffix.contains('.')
            && !suffix.contains('*')
            && host.split_once('.').is_some_and(|(label, rest)| {
                !label.is_empty() && rest.eq_ignore_ascii_case(suffix)
            });
    }
    !pattern.is_empty() && !pattern.contains('*') && pattern.eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::matches_dns_name;

    #[test]
    fn a_name_matches_itself_in_any_case() {
        assert!(matches_dns_name("Example.com", "example.COM"));
        assert!(matches_dns_name("example.com", "example.com."));
        assert!(!matches_dns_name("example.com", "www.example.com"));
        assert!(!matches_dns_name("", ""));
    }

    #[test]
    fn a_wildcard_stands_for_exactly_one_leftmost_label() {
        assert!(matches_dns_name("*.example.com", "www.example.com"));
        for host in ["example.com", "a.b.example.com", ".example.com"] {
            assert!(!matches_dns_name("*.example.com", host), "{host}");
        }
        assert!(!matches_dns_name("*.com", "example.com"));
        assert!(!matches_dns_name("w*.example.com", "www.example.com"));
        assert!(!matches_dns_name("*.*.com", "a.b.com"));
    }
}
