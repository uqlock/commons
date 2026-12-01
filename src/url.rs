//! The form of the web addresses plugins send: what `tab_open`, `net_fetch` and
//! suggestion rows accept before the browser looks any further.
//!
//! Only a canonical, unambiguous spelling passes: printable ASCII (international host
//! names in their `xn--` form), a lowercase `http` or `https` scheme, a lowercase host,
//! no user name or password, no backslash. Anything a URL parser might read in two
//! ways is refused rather than normalised, so the browser and the plugin always mean
//! the same address. Resolving the host and checking the plugin's grants happen later,
//! in the browser.

use crate::limits::MAX_URL;
use crate::names::is_host_name;
use std::fmt;

/// The parts of an accepted address the browser's checks look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebUrl<'a> {
    /// `http` or `https`.
    pub scheme: &'a str,
    /// The host as written: a host name, a dotted IPv4 address or a bracketed IPv6 one.
    pub host: &'a str,
    /// The port, when one is written.
    pub port: Option<u16>,
}

impl WebUrl<'_> {
    /// Whether the host is written as an IP address rather than a name. Following the
    /// WHATWG URL standard, a host whose last label is a number (decimal, or `0x` hex)
    /// is an IPv4 address, so `127.1`, `0x7f.0.0.1`, `2130706433` and even `a.0x` all
    /// count.
    pub fn host_is_ip(&self) -> bool {
        if self.host.starts_with('[') {
            return true;
        }
        let last = self.host.rsplit('.').next().unwrap_or(self.host);
        let hex = last
            .strip_prefix("0x")
            .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        hex || (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// Why an address is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlProblem {
    TooLong,
    /// A character outside printable ASCII: a space, a control or a non-ASCII character.
    Character,
    Backslash,
    /// Not `http://` or `https://` in lowercase.
    Scheme,
    /// A user name or password before the host.
    Credentials,
    /// No host, or a host that is not a lowercase host name or an IP address.
    Host,
    Port,
}

impl fmt::Display for UrlProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the address is too long",
            Self::Character => "the address has a space, control or non-ASCII character",
            Self::Backslash => "the address has a backslash",
            Self::Scheme => "the address is not http or https",
            Self::Credentials => "the address has a user name or password",
            Self::Host => "the address has no valid host",
            Self::Port => "the address has an invalid port",
        })
    }
}

impl std::error::Error for UrlProblem {}

/// The parts of `url`, or why it is not an acceptable web address.
pub fn parse_web_url(url: &str) -> Result<WebUrl<'_>, UrlProblem> {
    if url.len() > MAX_URL {
        return Err(UrlProblem::TooLong);
    }
    if !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(UrlProblem::Character);
    }
    if url.contains('\\') {
        return Err(UrlProblem::Backslash);
    }
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(UrlProblem::Scheme);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(UrlProblem::Credentials);
    }
    let (host, port) = split_port(authority)?;
    if !(is_host_name(host) || is_ipv6_literal(host)) {
        return Err(UrlProblem::Host);
    }
    Ok(WebUrl { scheme, host, port })
}

/// `host` and the port after it, if any.
fn split_port(authority: &str) -> Result<(&str, Option<u16>), UrlProblem> {
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => {
                let (host, after) = authority.split_at(end + 1);
                match after.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None if after.is_empty() => (host, None),
                    None => return Err(UrlProblem::Host),
                }
            }
            None => return Err(UrlProblem::Host),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => {
            // Digits only (no sign, no leading zero), 1 to 65535.
            if p.is_empty()
                || p.len() > 5
                || p.starts_with('0')
                || !p.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(UrlProblem::Port);
            }
            match p.parse::<u16>() {
                Ok(n) => Some(n),
                Err(_) => return Err(UrlProblem::Port),
            }
        }
    };
    Ok((host, port))
}

/// `[` hex digits, colons and dots `]`, as an IPv6 literal is written; whether it is a
/// valid address is left to the browser's resolver checks.
fn is_ipv6_literal(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .is_some_and(|inner| {
            inner.contains(':')
                && inner.bytes().all(|b| {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':' || b == b'.'
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_web_addresses() {
        let url = parse_web_url("https://api.example.org/v1/weather?city=Oslo#now").unwrap();
        assert_eq!(
            url,
            WebUrl {
                scheme: "https",
                host: "api.example.org",
                port: None
            }
        );
        let url = parse_web_url("http://xn--bcher-kva.example:8080").unwrap();
        assert_eq!(url.port, Some(8080));
        assert!(parse_web_url("https://[::1]:443/").is_ok());
        assert!(parse_web_url("https://example.org?q").is_ok());
    }

    #[test]
    fn refuses_other_schemes_in_any_case() {
        for bad in [
            "HTTPS://example.org",
            "Http://example.org",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "ftp://example.org",
            "https:example.org",
            "https:/example.org",
            "//example.org",
            "chrome://settings",
            "blob:https://example.org/x",
        ] {
            assert_eq!(parse_web_url(bad), Err(UrlProblem::Scheme), "{bad}");
        }
    }

    #[test]
    fn refuses_credentials_controls_and_ambiguous_spellings() {
        assert_eq!(
            parse_web_url("https://user:pw@example.org/"),
            Err(UrlProblem::Credentials)
        );
        assert_eq!(
            parse_web_url("https://example.org@evil.example/"),
            Err(UrlProblem::Credentials)
        );
        for bad in [
            "https://exa mple.org",
            "https://example.org/\n",
            "https://example.org/\t",
            "https://bücher.example/",
            "https://example.org/\u{202E}",
            " https://example.org",
        ] {
            assert_eq!(parse_web_url(bad), Err(UrlProblem::Character), "{bad:?}");
        }
        assert_eq!(
            parse_web_url("https://example.org\\@evil.example"),
            Err(UrlProblem::Backslash)
        );
    }

    #[test]
    fn refuses_bad_hosts_and_ports() {
        for bad in [
            "https://",
            "https:///path",
            "https://Example.org",
            "https://example.org.",
            "https://-example.org",
            "https://exa_mple.org",
            "https://[::1",
            "https://[::1]x",
            "https://[zz::1]",
        ] {
            assert_eq!(parse_web_url(bad), Err(UrlProblem::Host), "{bad}");
        }
        for bad in [
            "https://example.org:",
            "https://example.org:0",
            "https://example.org:0443",
            "https://example.org:65536",
            "https://example.org:+443",
            "https://example.org:443:443",
        ] {
            assert_eq!(parse_web_url(bad), Err(UrlProblem::Port), "{bad}");
        }
    }

    #[test]
    fn recognises_ip_literals_in_every_notation() {
        for ip in [
            "https://127.0.0.1/",
            "https://127.1/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://0x7f000001/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            // WHATWG reads a bare `0x` as the number 0, so this is an (invalid) IPv4
            // address, never a name.
            "https://a.0x/",
        ] {
            assert!(parse_web_url(ip).unwrap().host_is_ip(), "{ip}");
        }
        for name in [
            "https://example.org/",
            "https://1password.com/",
            "https://a.0xg/",
        ] {
            assert!(!parse_web_url(name).unwrap().host_is_ip(), "{name}");
        }
    }

    #[test]
    fn length_is_limited() {
        let base = "https://example.org/";
        let at = format!("{base}{}", "a".repeat(MAX_URL - base.len()));
        assert!(parse_web_url(&at).is_ok());
        assert_eq!(parse_web_url(&format!("{at}a")), Err(UrlProblem::TooLong));
    }
}
