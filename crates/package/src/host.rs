//! Host names and `https` URLs in manifests.
//!
//! A `net:` capability lets a plugin reach one host, so its host must be exactly one
//! name the user can read on the install card: a lowercase ASCII DNS name (IDN in
//! punycode), never a wildcard, an IP address, a port other than 443 or a name that
//! only exists on the local network. URLs the browser shows or fetches for a plugin
//! follow the same host rules. These checks are syntax only; nothing here resolves a
//! name.

/// Longest DNS name, in bytes (RFC 1035, section 2.3.4, without the root's dot).
const MAX_HOST: usize = 253;

/// Longest DNS label, in bytes (RFC 1035, section 2.3.4).
const MAX_LABEL: usize = 63;

/// Longest URL in a manifest, in bytes.
pub const MAX_URL: usize = 2048;

/// Names that only exist on the local machine or network (RFC 6761, RFC 6762, ICANN's
/// `.internal`, RFC 8375). Plugins reach hosts the user enters themselves through
/// `net:user`, never through a fixed name of these.
const LOCAL_NAMES: &[&str] = &["localhost", "local", "internal", "home.arpa"];

/// Checks that `host` is a lowercase ASCII DNS name of at least two labels, each of
/// `[a-z0-9-]`, 1 to 63 bytes, not starting or ending with `-`; `--` at the third and
/// fourth byte only in IDNA's `xn--` labels; the last label not all digits (which
/// refuses IPv4 addresses in every spelling); and not a local-only name.
pub(crate) fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("has an empty host".to_string());
    }
    if host.len() > MAX_HOST {
        return Err(format!("has a host longer than {MAX_HOST} bytes"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("has a host with a single label".to_string());
    }
    for label in &labels {
        if label.is_empty() {
            return Err("has a host with an empty label".to_string());
        }
        if label.len() > MAX_LABEL {
            return Err(format!("has a host label longer than {MAX_LABEL} bytes"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(
                "has a host with characters other than lowercase a-z, 0-9, - and . \
                 (internationalized names are written in punycode)"
                    .to_string(),
            );
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("has a host label that starts or ends with -".to_string());
        }
        if label.get(2..4) == Some("--") && !(label.starts_with("xn--") && label.len() > 4) {
            return Err("has a host label with -- reserved for punycode".to_string());
        }
    }
    if labels
        .last()
        .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("has an IP address or a numeric top-level label as host".to_string());
    }
    for local in LOCAL_NAMES {
        if host == *local
            || host
                .strip_suffix(local)
                .is_some_and(|rest| rest.ends_with('.'))
        {
            return Err(format!("has a host under the local-only name {local}"));
        }
    }
    Ok(())
}

/// Checks an `https` URL: at most [`MAX_URL`] bytes; the scheme `https://` in
/// lowercase; no user info; a host that passes [`check_host`]; no port, or 443; then a
/// path, query and (when `fragment` is true) fragment of URL characters (RFC 3986)
/// with well-formed percent escapes.
pub(crate) fn check_https_url(url: &str, fragment: bool) -> Result<(), String> {
    if url.len() > MAX_URL {
        return Err(format!("is longer than {MAX_URL} bytes"));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("does not start with https:// in lowercase".to_string());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err("has user info".to_string());
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return Err("has a port other than 443".to_string()),
        None => authority,
    };
    check_host(host)?;
    if !fragment && tail.contains('#') {
        return Err("has a fragment".to_string());
    }
    let bytes = tail.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let allowed = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'/'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
            );
        if !allowed {
            return Err("has a character that is not allowed in a URL".to_string());
        }
        if b == b'%'
            && !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        {
            return Err("has a malformed percent escape".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_and_punycode_hosts() {
        for host in [
            "example.org",
            "api.example.org",
            "a-b.example.org",
            "1password.com",
            "xn--bcher-kva.example",
            "a.b.c.d.example.org",
            "ex.co",
        ] {
            assert_eq!(check_host(host), Ok(()), "{host}");
        }
    }

    #[test]
    fn refuses_hosts_that_are_not_one_readable_dns_name() {
        for host in [
            "",
            "example",
            "Example.org",
            "EXAMPLE.ORG",
            "*.example.org",
            "example.org.",
            ".example.org",
            "example..org",
            "-a.example.org",
            "a-.example.org",
            "ab--c.example.org",
            "xn--.example.org",
            "exa mple.org",
            "exa_mple.org",
            "bücher.example",
            "ex\u{0}ample.org",
            "ex\u{202E}ample.org",
            "example.org:443",
            "user@example.org",
            "127.0.0.1",
            "0x7f.0.0.1",
            "10.1",
            "[::1]",
            "::1",
            "example.123",
            "localhost",
            "app.localhost",
            "printer.local",
            "router.internal",
            "nas.home.arpa",
        ] {
            assert!(check_host(host).is_err(), "{host:?} accepted");
        }
    }

    #[test]
    fn local_names_are_matched_by_label_not_by_suffix() {
        assert_eq!(check_host("notlocal.org"), Ok(()));
        assert_eq!(check_host("mylocal.example"), Ok(()));
        assert!(check_host("x.local").is_err());
    }

    #[test]
    fn host_and_label_lengths_at_and_past_the_limit() {
        let label = "a".repeat(MAX_LABEL);
        assert_eq!(check_host(&format!("{label}.org")), Ok(()));
        assert!(check_host(&format!("{label}a.org")).is_err());
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
        let at = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(at.len(), MAX_HOST);
        assert_eq!(check_host(&at), Ok(()));
        let past = format!("{label}.{label}.{label}.{}", "b".repeat(62));
        assert!(check_host(&past).is_err());
    }

    #[test]
    fn accepts_https_urls() {
        for url in [
            "https://example.org",
            "https://example.org/",
            "https://example.org:443/weather",
            "https://example.org/a/b?c=d&e=%2F#top",
            "https://xn--bcher-kva.example/~me",
        ] {
            assert_eq!(check_https_url(url, true), Ok(()), "{url}");
        }
    }

    #[test]
    fn refuses_urls_that_are_not_plain_https() {
        for url in [
            "http://example.org",
            "HTTPS://example.org",
            "Https://example.org",
            "https:example.org",
            "https:/example.org",
            "https:///example.org",
            "//example.org",
            "javascript:alert(1)",
            "data:text/html,x",
            "https://user@example.org",
            "https://user:pass@example.org/",
            "https://example.org@evil.example/",
            "https://example.org:8443/",
            "https://example.org:/",
            "https://example.org:443:443/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://Example.org/",
            "https://example.org/a b",
            "https://example.org/a\\b",
            "https://example.org/\u{202E}",
            "https://example.org/é",
            "https://example.org/<script>",
            "https://example.org/%",
            "https://example.org/%2",
            "https://example.org/%zz",
            "https://example.org/\"",
            "https://example.org/\n",
        ] {
            assert!(check_https_url(url, true).is_err(), "{url:?} accepted");
        }
    }

    #[test]
    fn fragments_only_where_allowed() {
        assert_eq!(check_https_url("https://example.org/#x", true), Ok(()));
        assert!(check_https_url("https://example.org/#x", false).is_err());
        assert!(check_https_url("https://example.org#x", false).is_err());
    }

    #[test]
    fn url_length_at_and_past_the_limit() {
        let base = "https://example.org/";
        let at = format!("{base}{}", "a".repeat(MAX_URL - base.len()));
        assert_eq!(check_https_url(&at, true), Ok(()));
        let past = format!("{at}a");
        assert!(check_https_url(&past, true).is_err());
    }
}
