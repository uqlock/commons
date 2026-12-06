//! Match patterns: the form in which content scripts name the pages they apply to,
//! as Chrome's extensions write them (`https://*.example.org/*`, `<all_urls>`), so
//! that an extension's `matches` carry over unchanged where they fit.
//!
//! The patterns are hostile input, and the install card shows them as the sites a
//! plugin may change, so only a strict subset is accepted: the schemes `http`, `https`
//! and `*` (both), a host that is `*`, a DNS name with the rules of `net:` hosts
//! (lowercase ASCII, punycode for IDN, no IP address, no local-only name, at least two
//! labels), or `*.` before such a name, and a path. Ports, user names, percent
//! escapes, backslashes, whitespace and other schemes (`file`, `ftp`, `chrome`, ...)
//! are refused rather than read one way here and another way elsewhere.
//!
//! Matching follows Chrome: `*.example.org` covers `example.org` and every host under
//! it; the port of the address is ignored; the path pattern is matched against the
//! address's path and query, `*` standing for any run of characters.

use crate::host::check_host;

/// Longest match pattern, in bytes.
pub const MAX_PATTERN: usize = 512;

/// Chrome's pattern for every page of every `http` and `https` site.
const ALL_URLS: &str = "<all_urls>";

/// A match pattern, checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MatchPattern {
    text: String,
    scheme: Scheme,
    host: Host,
    /// Starts with `/`; `*` is the only wildcard.
    path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scheme {
    Http,
    Https,
    /// `*`: `http` and `https`.
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Host {
    /// `*`: every host.
    Any,
    /// `*.<name>`: the name and every host under it.
    Under(String),
    /// Exactly this name.
    Exact(String),
}

impl MatchPattern {
    /// Parses `text`; the error says what is wrong with it.
    pub fn parse(text: &str) -> Result<MatchPattern, String> {
        if text.len() > MAX_PATTERN {
            return Err(format!("is longer than {MAX_PATTERN} bytes"));
        }
        if text == ALL_URLS {
            return Ok(MatchPattern {
                text: text.to_string(),
                scheme: Scheme::Both,
                host: Host::Any,
                path: "/*".to_string(),
            });
        }
        if let Some(bad) = text
            .chars()
            .find(|c| !c.is_ascii() || c.is_ascii_control() || c.is_ascii_whitespace())
        {
            return Err(format!(
                "has the character {bad:?}: patterns are ASCII without spaces (internationalized \
                 names are written in punycode)"
            ));
        }
        if text.contains('\\') || text.contains('%') {
            return Err("has a backslash or a percent escape".to_string());
        }
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| "is not <scheme>://<host><path> or <all_urls>".to_string())?;
        let scheme = match scheme {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            "*" => Scheme::Both,
            _ => return Err(format!("has the scheme {scheme:?}: only http, https and *")),
        };
        let slash = rest
            .find('/')
            .ok_or_else(|| "has no path: end it with /* for every page".to_string())?;
        let (host, path) = rest.split_at(slash);
        let host = match host {
            "*" => Host::Any,
            _ if host.contains('@') => return Err("has a user name".to_string()),
            _ if host.contains(':') => return Err("has a port".to_string()),
            _ => match host.strip_prefix("*.") {
                Some(name) => {
                    no_wildcard(name)?;
                    check_host(name)?;
                    Host::Under(name.to_string())
                }
                None => {
                    no_wildcard(host)?;
                    check_host(host)?;
                    Host::Exact(host.to_string())
                }
            },
        };
        Ok(MatchPattern {
            text: text.to_string(),
            scheme,
            host,
            path: path.to_string(),
        })
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the pattern reaches every site (its host is `*`), whatever its path.
    pub fn is_all_sites(&self) -> bool {
        self.host == Host::Any
    }

    /// Whether the page at `url` matches. Only `http` and `https` addresses can; an
    /// address that cannot be read matches nothing.
    pub fn matches(&self, url: &str) -> bool {
        let Some(parts) = split(url) else {
            return false;
        };
        self.matches_site(&parts) && glob(&self.path, parts.path)
    }

    /// Whether a document of origin `origin` (`https://host[:port]`, as DevTools
    /// reports a frame's security origin) can be on a page this pattern matches: its
    /// scheme and host, whatever the path.
    pub fn matches_origin(&self, origin: &str) -> bool {
        split(origin).is_some_and(|parts| self.matches_site(&parts))
    }

    /// The pattern's parts, for a matcher written in another language that must
    /// agree with [`MatchPattern::matches`].
    pub fn parts(&self) -> PatternParts<'_> {
        let (host_rule, host) = match &self.host {
            Host::Any => ("any", ""),
            Host::Under(name) => ("under", name.as_str()),
            Host::Exact(name) => ("exact", name.as_str()),
        };
        PatternParts {
            scheme: match self.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
                Scheme::Both => "*",
            },
            host_rule,
            host,
            path: &self.path,
        }
    }

    fn matches_site(&self, parts: &Parts<'_>) -> bool {
        let scheme = matches!(
            (self.scheme, parts.scheme.as_str()),
            (Scheme::Both, "http" | "https") | (Scheme::Http, "http") | (Scheme::Https, "https")
        );
        let host = match &self.host {
            Host::Any => true,
            Host::Exact(name) => parts.host == *name,
            Host::Under(name) => {
                parts.host == *name
                    || parts
                        .host
                        .strip_suffix(name.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        };
        scheme && host
    }
}

/// A pattern's parts (see [`MatchPattern::parts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternParts<'a> {
    /// `http`, `https` or `*` for both.
    pub scheme: &'static str,
    /// `any` (every host), `under` (the host and every host under it) or `exact`.
    pub host_rule: &'static str,
    /// Lowercase, empty for `any`.
    pub host: &'a str,
    /// Starts with `/`; `*` stands for any run of characters.
    pub path: &'a str,
}

/// Refuses a `*` anywhere in a host name but a leading `*.`.
fn no_wildcard(name: &str) -> Result<(), String> {
    if name.contains('*') {
        return Err("has a * inside its host: only * alone or *. before a name".to_string());
    }
    Ok(())
}

/// An address split for matching.
struct Parts<'a> {
    /// Lowercase.
    scheme: String,
    /// Lowercase, without a trailing dot.
    host: String,
    /// The path and query, from the first `/`; `/` when the address has none.
    path: &'a str,
}

/// Splits `url` into its scheme, host and path with query, the fragment dropped. The
/// browser's addresses are canonical; this reads them as Chromium does where it
/// matters for matching: the host is after any user name and before any port.
fn split(url: &str) -> Option<Parts<'_>> {
    let (scheme, rest) = url.split_once("://")?;
    let rest = rest.split('#').next().unwrap_or_default();
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = authority.rsplit('@').next().unwrap_or_default();
    // A bracketed IPv6 literal keeps its colons; no pattern names one.
    let host = if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or_default()
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    let path = if path.starts_with('/') { path } else { "/" };
    Some(Parts {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        path,
    })
}

/// Whether `text` matches `pattern`, in which `*` stands for any run of characters.
/// Greedy with backtracking to the last `*`: linear in practice and at most
/// pattern length times text length.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> MatchPattern {
        MatchPattern::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn chrome_patterns_within_the_subset_are_accepted() {
        for text in [
            "<all_urls>",
            "*://*/*",
            "https://example.org/*",
            "http://*.example.org/news/*",
            "*://mail.example.org/",
            "https://xn--bcher-kva.example/*",
            "https://example.org/a?b=*",
        ] {
            assert_eq!(parse(text).as_str(), text);
        }
    }

    #[test]
    fn hostile_patterns_are_refused() {
        let long = format!("https://example.org/{}", "a".repeat(MAX_PATTERN));
        for text in [
            "",
            "*",
            "<ALL_URLS>",
            "<all_urls> ",
            "all_urls",
            // Schemes: case, other schemes, and none.
            "HTTPS://example.org/*",
            "Https://example.org/*",
            "file:///*",
            "file://*/*",
            "chrome://settings/*",
            "ftp://example.org/*",
            "ws://example.org/*",
            "javascript://example.org/*",
            "data://example.org/*",
            "://example.org/*",
            "example.org/*",
            "https:/example.org/*",
            "https:\\\\example.org/*",
            // Wildcards inside hosts.
            "https://ex*ample.org/*",
            "https://*example.org/*",
            "https://**.example.org/*",
            "https://*.*.example.org/*",
            "https://example.*/*",
            "https://a.*.example.org/*",
            "https://*./*",
            // Public-suffix-like and local names.
            "https://*.com/*",
            "https://com/*",
            "https://localhost/*",
            "*://*.local/*",
            "https://router.home.arpa/*",
            // Ports, user names, IP literals.
            "https://example.org:443/*",
            "https://example.org:*/*",
            "https://user@example.org/*",
            "https://example.org@evil.example/*",
            "https://127.0.0.1/*",
            "https://0x7f.1/*",
            "https://[::1]/*",
            // Malformed names.
            "https://example.org./*",
            "https://.example.org/*",
            "https://example..org/*",
            "https://EXAMPLE.org/*",
            "https://-example.org/*",
            "https://ex%61mple.org/*",
            "https://example.org\\/*",
            "https://example.org/a\\b",
            "https://bücher.example/*",
            "https://例え.jp/*",
            "https://ex\u{0430}mple.org/*",
            // Empty hosts, no path, whitespace and controls.
            "https:///*",
            "https://",
            "https://example.org",
            " https://example.org/*",
            "https://example.org/* ",
            "https://example.org/a b",
            "https://example.org/\t",
            "https://example.org/\u{0}",
            "https://example.org/\u{202E}",
            &long,
        ] {
            assert!(MatchPattern::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_wildcard_subdomain_covers_the_name_and_hosts_under_it_only() {
        let p = parse("*://*.example.org/*");
        for url in [
            "https://example.org/",
            "http://example.org/a",
            "https://a.b.example.org/x?y#z",
            "https://EXAMPLE.org/",
            "https://example.org./",
            "https://example.org:8443/",
            "https://user:pass@example.org/",
            "https://example.org",
            "https://example.org?q",
        ] {
            assert!(p.matches(url), "{url}");
        }
        for url in [
            "https://badexample.org/",
            "https://example.org.evil.example/",
            "https://example.org@evil.example/",
            "https://evil.example/?https://example.org/",
            "https://evil.example/#https://example.org/",
            "https://evil.example/example.org",
            "ftp://example.org/",
            "file://example.org/etc/passwd",
            "wss://example.org/",
            "example.org/",
            "https://",
            "",
        ] {
            assert!(!p.matches(url), "{url}");
        }
    }

    #[test]
    fn exact_hosts_schemes_and_paths_must_all_match() {
        let p = parse("https://example.org/news/*");
        assert!(p.matches("https://example.org/news/"));
        assert!(p.matches("https://example.org/news/a/b?c=d"));
        assert!(!p.matches("https://example.org/newsx"));
        assert!(!p.matches("https://example.org/news"));
        assert!(!p.matches("http://example.org/news/a"));
        assert!(!p.matches("https://www.example.org/news/a"));
        let root = parse("http://example.org/");
        assert!(root.matches("http://example.org"));
        assert!(root.matches("HTTP://example.org/"));
        assert!(!root.matches("http://example.org/a"));
        let query = parse("https://example.org/a?b=*");
        assert!(query.matches("https://example.org/a?b=1"));
        assert!(!query.matches("https://example.org/a?c=1"));
        let middle = parse("https://example.org/*/edit*");
        assert!(middle.matches("https://example.org/doc/1/edit"));
        assert!(middle.matches("https://example.org/x/editor"));
        assert!(!middle.matches("https://example.org/edit"));
    }

    #[test]
    fn all_urls_reaches_every_web_page_and_nothing_else() {
        for text in ["<all_urls>", "*://*/*"] {
            let p = parse(text);
            assert!(p.is_all_sites(), "{text}");
            for url in [
                "https://example.org/",
                "http://127.0.0.1:8080/a",
                "https://[::1]/",
            ] {
                assert!(p.matches(url), "{text} {url}");
            }
            for url in [
                "file:///etc/passwd",
                "data:text/html,hi",
                "about:blank",
                "chrome://settings/",
                "devtools://devtools/bundled/inspector.html",
                "view-source:https://example.org/",
                "blob:https://example.org/uuid",
                "chrome-extension://abc/page.html",
            ] {
                assert!(!p.matches(url), "{text} {url}");
            }
        }
        assert!(!parse("https://*.example.org/*").is_all_sites());
        assert!(parse("https://*/admin/*").is_all_sites());
    }

    #[test]
    fn long_paths_match_without_blowing_up() {
        let p = parse(&format!("https://example.org/{}b", "*a".repeat(100)));
        let url = format!("https://example.org/{}", "a".repeat(8000));
        assert!(!p.matches(&url));
        assert!(p.matches(&format!("{url}b")));
    }

    #[test]
    fn origins_match_by_scheme_and_host_whatever_the_path() {
        let p = parse("https://*.example.org/mail/*");
        for origin in [
            "https://example.org",
            "https://a.example.org:8443",
            "https://A.Example.org",
        ] {
            assert!(p.matches_origin(origin), "{origin}");
        }
        for origin in [
            "http://example.org",
            "https://example.org.evil",
            "https://badexample.org",
            "null",
            "",
            "https://",
        ] {
            assert!(!p.matches_origin(origin), "{origin}");
        }
        assert!(parse("<all_urls>").matches_origin("http://127.0.0.1:8080"));
        let pattern = parse("http://*.example.org/a*");
        let parts = pattern.parts();
        assert_eq!(
            (parts.scheme, parts.host_rule, parts.host, parts.path),
            ("http", "under", "example.org", "/a*")
        );
    }
}
