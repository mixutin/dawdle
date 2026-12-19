//! Set-Cookie parsing (RFC 6265 / 6265bis subset) and the in-memory jar.

use std::net::IpAddr;
use url::{Host, Url};

/// Max bytes of name + value (RFC 6265bis).
pub const MAX_COOKIE_SIZE: usize = 4096;
/// Max bytes of any single attribute value (RFC 6265bis).
pub const MAX_ATTR_SIZE: usize = 1024;
/// Max cookies held by one partition; the oldest are evicted beyond this.
pub const MAX_COOKIES_PER_PARTITION: usize = 500;
/// Cookies never live longer than 400 days (RFC 6265bis).
const MAX_LIFETIME_SECS: i64 = 400 * 24 * 3600;

/// Why a `Set-Cookie` header was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieError {
    Malformed,
    TooLarge,
    /// Third-party cookies are disabled by policy.
    ThirdParty,
    /// Domain attribute does not match the request host, or is a bare single label.
    BadDomain,
    /// `Secure` (or a `__Secure-`/`__Host-` prefix) used from an insecure origin or with
    /// missing attributes, or `SameSite=None` without `Secure`.
    InsecureOrigin,
    /// Cross-site context but the cookie is not `SameSite=None`.
    SameSite,
    /// Would overwrite a Secure cookie from an insecure origin.
    OverwriteSecure,
    UnsupportedScheme,
    /// The partition has been destroyed.
    Destroyed,
}

impl std::fmt::Display for CookieError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cookie rejected: {self:?}")
    }
}
impl std::error::Error for CookieError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

/// How same-site a request is, per RFC 6265bis section 5.2. Decides which
/// `SameSite` cookies are sent and which may be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSiteContext {
    /// Request, initiator and every earlier redirect hop share the top-level site.
    SameSite,
    /// Cross-site top-level GET navigation (link from another site, or a
    /// redirect chain through another site): `Lax` and `None` cookies only.
    LaxNavigation,
    /// Any other cross-site request: `SameSite=None` cookies only.
    CrossSite,
}

impl From<bool> for SameSiteContext {
    fn from(same_site: bool) -> Self {
        if same_site {
            Self::SameSite
        } else {
            Self::CrossSite
        }
    }
}

impl SameSiteContext {
    fn sends(self, attr: SameSite) -> bool {
        match self {
            Self::SameSite => true,
            Self::LaxNavigation => attr != SameSite::Strict,
            Self::CrossSite => attr == SameSite::None,
        }
    }
}

#[derive(Debug, Default)]
struct Parsed {
    name: String,
    value: String,
    domain: Option<String>,
    path: Option<String>,
    secure: bool,
    http_only: bool,
    same_site: Option<SameSite>,
    max_age: Option<i64>,
    expires: Option<i64>,
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn parse(header: &str) -> Result<Parsed, CookieError> {
    if has_ctl(header) {
        return Err(CookieError::Malformed);
    }
    let mut parts = header.split(';');
    let first = parts.next().unwrap_or("");
    let (name, value) = first.split_once('=').ok_or(CookieError::Malformed)?;
    let (name, value) = (name.trim(), value.trim());
    if name.is_empty() {
        return Err(CookieError::Malformed);
    }
    if name.len() + value.len() > MAX_COOKIE_SIZE {
        return Err(CookieError::TooLarge);
    }
    let mut p = Parsed {
        name: name.to_string(),
        value: value.to_string(),
        ..Default::default()
    };
    for attr in parts {
        let (k, v) = match attr.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (attr.trim(), ""),
        };
        if v.len() > MAX_ATTR_SIZE {
            return Err(CookieError::TooLarge);
        }
        match k.to_ascii_lowercase().as_str() {
            "domain" => {
                let d = v
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                p.domain = if d.is_empty() { None } else { Some(d) };
            }
            "path" => {
                if v.starts_with('/') {
                    p.path = Some(v.to_string());
                } else {
                    p.path = None;
                }
            }
            "secure" => p.secure = true,
            "httponly" => p.http_only = true,
            "samesite" => {
                p.same_site = match v.to_ascii_lowercase().as_str() {
                    "strict" => Some(SameSite::Strict),
                    "none" => Some(SameSite::None),
                    // "lax" and unknown values both mean Lax.
                    _ => Some(SameSite::Lax),
                }
            }
            "max-age" => {
                let ok = !v.is_empty()
                    && v.bytes()
                        .enumerate()
                        .all(|(i, b)| b.is_ascii_digit() || (i == 0 && b == b'-'));
                if ok {
                    // Saturate on overflow; sign decides the meaning.
                    p.max_age = Some(v.parse::<i64>().unwrap_or(if v.starts_with('-') {
                        i64::MIN
                    } else {
                        i64::MAX
                    }));
                }
            }
            "expires" => p.expires = parse_http_date(v),
            _ => {}
        }
    }
    Ok(p)
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Lenient parser for `Wed, 21 Oct 2015 07:28:00 GMT` and the dashed variant.
fn parse_http_date(s: &str) -> Option<i64> {
    let mut day = None;
    let mut month = None;
    let mut year = None;
    let mut time = None;
    for tok in s.split([' ', ',', '-']) {
        if tok.is_empty() {
            continue;
        }
        if time.is_none() && tok.contains(':') {
            let mut it = tok.split(':');
            let h: i64 = it.next()?.parse().ok()?;
            let m: i64 = it.next()?.parse().ok()?;
            let sec: i64 = it.next().unwrap_or("0").parse().ok()?;
            if h > 23 || m > 59 || sec > 60 {
                return None;
            }
            time = Some((h, m, sec));
        } else if tok.bytes().all(|b| b.is_ascii_digit()) && tok.len() <= 4 {
            let n: i64 = tok.parse().ok()?;
            if day.is_none() && tok.len() <= 2 {
                day = Some(n);
            } else if year.is_none() {
                year = Some(if tok.len() <= 2 {
                    if n >= 70 {
                        1900 + n
                    } else {
                        2000 + n
                    }
                } else {
                    n
                });
            }
        } else if month.is_none() && tok.len() >= 3 {
            const M: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            let l = tok[..3].to_ascii_lowercase();
            month = M.iter().position(|m| *m == l).map(|i| i as i64 + 1);
        }
    }
    let (day, month, year, (h, m, sec)) = (day?, month?, year?, time?);
    if !(1..=31).contains(&day) || year < 1601 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec)
}

/// Request host, lowercased and without trailing dot. Only http(s) URLs qualify.
pub(crate) fn host_of(url: &Url) -> Option<String> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    match url.host()? {
        Host::Domain(d) => Some(d.trim_end_matches('.').to_ascii_lowercase()),
        Host::Ipv4(a) => Some(a.to_string()),
        Host::Ipv6(a) => Some(a.to_string()),
    }
}

fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Registrable domain per the public suffix list (or the host itself if it is an IP,
/// a public suffix, or has no known suffix).
pub(crate) fn site_of(host: &str) -> String {
    if is_ip(host) {
        return host.to_string();
    }
    psl::domain_str(host).unwrap_or(host).to_string()
}

/// True if `domain` is itself a public suffix (e.g. `co.uk`, `github.io`).
fn is_public_suffix(domain: &str) -> bool {
    psl::domain_str(domain).is_none()
}

fn domain_match(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
            && !is_ip(host))
}

fn path_match(req: &str, cookie: &str) -> bool {
    req == cookie
        || (req.starts_with(cookie)
            && (cookie.ends_with('/') || req.as_bytes()[cookie.len()] == b'/'))
}

fn default_path(url: &Url) -> String {
    let p = url.path();
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_string(),
    }
}

#[derive(Debug)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    /// Unix seconds; `None` = session cookie.
    expires: Option<i64>,
    seq: u64,
}

fn wipe(s: &mut String) {
    let mut b = std::mem::take(s).into_bytes();
    b.iter_mut().for_each(|x| *x = 0);
    std::hint::black_box(&b);
}

impl Cookie {
    fn wipe(&mut self) {
        wipe(&mut self.name);
        wipe(&mut self.value);
        wipe(&mut self.domain);
        wipe(&mut self.path);
    }
    fn expired(&self, now: i64) -> bool {
        self.expires.is_some_and(|e| e <= now)
    }
}

/// Cookie jar for exactly one partition. Callers decide third-party-ness and pass
/// `same_site` (request site == partition top-level site).
#[derive(Debug, Default)]
pub(crate) struct Jar {
    cookies: Vec<Cookie>,
    seq: u64,
    destroyed: bool,
}

impl Jar {
    pub(crate) fn len(&self) -> usize {
        self.cookies.len()
    }

    #[cfg(test)]
    pub(crate) fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    pub(crate) fn destroy(&mut self) {
        for c in &mut self.cookies {
            c.wipe();
        }
        self.cookies.clear();
        self.cookies.shrink_to_fit();
        self.destroyed = true;
    }

    pub(crate) fn store(
        &mut self,
        url: &Url,
        ctx: impl Into<SameSiteContext>,
        header: &str,
        now: i64,
    ) -> Result<(), CookieError> {
        let ctx = ctx.into();
        if self.destroyed {
            return Err(CookieError::Destroyed);
        }
        let host = host_of(url).ok_or(CookieError::UnsupportedScheme)?;
        let https = url.scheme() == "https";
        let p = parse(header)?;

        let (domain, host_only) = match &p.domain {
            None => (host.clone(), true),
            Some(d) => {
                let valid_chars = d
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'));
                if !valid_chars {
                    return Err(CookieError::BadDomain);
                }
                if !d.contains('.') {
                    // Bare single label (TLD-like): only acceptable as the exact host.
                    if *d == host {
                        (host.clone(), true)
                    } else {
                        return Err(CookieError::BadDomain);
                    }
                } else if is_ip(&host) {
                    if *d == host {
                        (host.clone(), true)
                    } else {
                        return Err(CookieError::BadDomain);
                    }
                } else if is_public_suffix(d) {
                    // Supercookie guard: a suffix like `co.uk` may only be the exact host.
                    if *d == host {
                        (host.clone(), true)
                    } else {
                        return Err(CookieError::BadDomain);
                    }
                } else if domain_match(&host, d) {
                    (d.clone(), false)
                } else {
                    return Err(CookieError::BadDomain);
                }
            }
        };

        let path = p.path.clone().unwrap_or_else(|| default_path(url));
        let same_site_attr = p.same_site.unwrap_or(SameSite::Lax);

        if p.secure && !https {
            return Err(CookieError::InsecureOrigin);
        }
        if same_site_attr == SameSite::None && !p.secure {
            return Err(CookieError::InsecureOrigin);
        }
        // Cross-site subresources may only set `SameSite=None`; a cross-site
        // top-level navigation may set any (RFC 6265bis 5.6, step 15).
        if ctx == SameSiteContext::CrossSite && same_site_attr != SameSite::None {
            return Err(CookieError::SameSite);
        }
        if p.name.starts_with("__Secure-") && !(p.secure && https) {
            return Err(CookieError::InsecureOrigin);
        }
        if p.name.starts_with("__Host-")
            && !(p.secure && https && p.domain.is_none() && p.path.as_deref() == Some("/"))
        {
            return Err(CookieError::InsecureOrigin);
        }

        let expires = match (p.max_age, p.expires) {
            (Some(a), _) => Some(now.saturating_add(a.min(MAX_LIFETIME_SECS))),
            (None, Some(e)) => Some(e.min(now.saturating_add(MAX_LIFETIME_SECS))),
            (None, None) => None,
        };

        // Don't let an insecure origin clobber a Secure cookie.
        if !https
            && self.cookies.iter().any(|c| {
                c.secure
                    && !c.expired(now)
                    && c.name == p.name
                    && (domain_match(&domain, &c.domain) || domain_match(&c.domain, &domain))
            })
        {
            return Err(CookieError::OverwriteSecure);
        }

        let existing = self.cookies.iter().position(|c| {
            c.name == p.name && c.domain == domain && c.path == path && c.host_only == host_only
        });
        let seq = match existing {
            Some(i) => {
                let mut old = self.cookies.remove(i);
                let seq = old.seq;
                old.wipe();
                seq
            }
            None => {
                self.seq += 1;
                self.seq
            }
        };
        if expires.is_some_and(|e| e <= now) {
            return Ok(()); // deletion
        }

        // Purge expired, then evict oldest while at the cap.
        self.purge_expired(now);
        while self.cookies.len() >= MAX_COOKIES_PER_PARTITION {
            let oldest = self
                .cookies
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.seq)
                .map(|(i, _)| i)
                .expect("non-empty");
            self.cookies.swap_remove(oldest).wipe();
        }
        self.cookies.push(Cookie {
            name: p.name,
            value: p.value,
            domain,
            host_only,
            path,
            secure: p.secure,
            http_only: p.http_only,
            same_site: same_site_attr,
            expires,
            seq,
        });
        Ok(())
    }

    fn purge_expired(&mut self, now: i64) {
        let mut i = 0;
        while i < self.cookies.len() {
            if self.cookies[i].expired(now) {
                self.cookies.swap_remove(i).wipe();
            } else {
                i += 1;
            }
        }
    }

    /// `Cookie` header value for a request, or `None`. `script` excludes HttpOnly.
    pub(crate) fn header_for(
        &mut self,
        url: &Url,
        ctx: impl Into<SameSiteContext>,
        script: bool,
        now: i64,
    ) -> Option<String> {
        let ctx = ctx.into();
        if self.destroyed {
            return None;
        }
        let host = host_of(url)?;
        let https = url.scheme() == "https";
        self.purge_expired(now);
        let mut hits: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                (if c.host_only {
                    c.domain == host
                } else {
                    domain_match(&host, &c.domain)
                }) && path_match(url.path(), &c.path)
                    && (https || !c.secure)
                    && !(script && c.http_only)
                    && ctx.sends(c.same_site)
            })
            .collect();
        if hits.is_empty() {
            return None;
        }
        hits.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
        Some(
            hits.iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn date_parsing() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(
            parse_http_date("Wed, 21-Oct-15 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(parse_http_date("garbage"), None);
    }

    #[test]
    fn sites() {
        assert_eq!(site_of("a.b.example.com"), "example.com");
        assert_eq!(site_of("example.com"), "example.com");
        assert_eq!(site_of("127.0.0.1"), "127.0.0.1");
        assert_eq!(site_of("a.co.uk"), "a.co.uk");
        assert_eq!(site_of("www.a.co.uk"), "a.co.uk");
        assert_ne!(site_of("a.co.uk"), site_of("b.co.uk"));
        assert_ne!(site_of("a.github.io"), site_of("b.github.io"));
        assert_eq!(site_of("localhost"), "localhost");
    }

    #[test]
    fn host_only_vs_domain() {
        let mut j = Jar::default();
        j.store(&u("https://www.example.com/"), true, "a=1", NOW)
            .unwrap();
        j.store(
            &u("https://www.example.com/"),
            true,
            "b=2; Domain=example.com",
            NOW,
        )
        .unwrap();
        assert_eq!(
            j.header_for(&u("https://www.example.com/"), true, false, NOW)
                .as_deref(),
            Some("a=1; b=2")
        );
        // Subdomain gets only the Domain cookie; host-only is exact.
        assert_eq!(
            j.header_for(&u("https://api.example.com/"), true, false, NOW)
                .as_deref(),
            Some("b=2")
        );
        assert_eq!(
            j.header_for(&u("https://notexample.com/"), true, false, NOW),
            None
        );
    }

    #[test]
    fn bad_domains() {
        let mut j = Jar::default();
        let url = u("https://www.example.com/");
        for d in [
            "com",
            "other.com",
            "ample.com",
            "xample.com.evil.org",
            "co.uk",
            "github.io",
        ] {
            assert_eq!(
                j.store(&url, true, &format!("a=1; Domain={d}"), NOW),
                Err(CookieError::BadDomain),
                "{d}"
            );
        }
        // Bare label equal to the host is fine (host-only), e.g. localhost.
        j.store(&u("http://localhost/"), true, "a=1; Domain=localhost", NOW)
            .unwrap();
        // IP hosts cannot use parent domains.
        assert_eq!(
            j.store(&u("http://1.2.3.4/"), true, "a=1; Domain=2.3.4", NOW),
            Err(CookieError::BadDomain)
        );
    }

    #[test]
    fn path_matching_and_default() {
        let mut j = Jar::default();
        j.store(&u("https://e.com/a/b/c"), true, "d=1", NOW)
            .unwrap(); // default /a/b
        j.store(&u("https://e.com/"), true, "p=1; Path=/a", NOW)
            .unwrap();
        let h =
            |j: &mut Jar, p: &str| j.header_for(&u(&format!("https://e.com{p}")), true, false, NOW);
        assert_eq!(h(&mut j, "/a/b/x").as_deref(), Some("d=1; p=1"));
        assert_eq!(h(&mut j, "/a/b").as_deref(), Some("d=1; p=1"));
        assert_eq!(h(&mut j, "/a/bc").as_deref(), Some("p=1"));
        assert_eq!(h(&mut j, "/ab"), None);
        assert_eq!(h(&mut j, "/"), None);
    }

    #[test]
    fn secure_only_over_https() {
        let mut j = Jar::default();
        j.store(&u("https://e.com/"), true, "s=1; Secure", NOW)
            .unwrap();
        assert!(j
            .header_for(&u("http://e.com/"), true, false, NOW)
            .is_none());
        assert!(j
            .header_for(&u("https://e.com/"), true, false, NOW)
            .is_some());
        assert_eq!(
            j.store(&u("http://e.com/"), true, "x=1; Secure", NOW),
            Err(CookieError::InsecureOrigin)
        );
        assert_eq!(
            j.store(&u("http://e.com/"), true, "s=evil", NOW),
            Err(CookieError::OverwriteSecure)
        );
    }

    #[test]
    fn prefixes() {
        let mut j = Jar::default();
        let https = u("https://e.com/");
        assert!(j.store(&https, true, "__Secure-a=1", NOW).is_err());
        assert!(j.store(&https, true, "__Secure-a=1; Secure", NOW).is_ok());
        assert!(j.store(&https, true, "__Host-a=1; Secure", NOW).is_err());
        assert!(j
            .store(
                &https,
                true,
                "__Host-a=1; Secure; Path=/; Domain=e.com",
                NOW
            )
            .is_err());
        assert!(j
            .store(&https, true, "__Host-a=1; Secure; Path=/", NOW)
            .is_ok());
    }

    #[test]
    fn http_only_hidden_from_script() {
        let mut j = Jar::default();
        j.store(&u("https://e.com/"), true, "h=1; HttpOnly", NOW)
            .unwrap();
        j.store(&u("https://e.com/"), true, "v=2", NOW).unwrap();
        assert_eq!(
            j.header_for(&u("https://e.com/"), true, true, NOW)
                .as_deref(),
            Some("v=2")
        );
        assert_eq!(
            j.header_for(&u("https://e.com/"), true, false, NOW)
                .as_deref(),
            Some("h=1; v=2")
        );
    }

    #[test]
    fn expiry_and_deletion() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        j.store(&url, true, "a=1; Max-Age=10", NOW).unwrap();
        j.store(
            &url,
            true,
            "b=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            NOW,
        )
        .unwrap();
        assert_eq!(j.len(), 1, "already-expired cookie is not stored");
        assert!(j.header_for(&url, true, false, NOW + 9).is_some());
        assert!(j.header_for(&url, true, false, NOW + 10).is_none());
        assert_eq!(j.len(), 0);
        // Max-Age wins over Expires; Max-Age<=0 deletes.
        j.store(&url, true, "c=1", NOW).unwrap();
        j.store(
            &url,
            true,
            "c=2; Max-Age=0; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
            NOW,
        )
        .unwrap();
        assert!(j.header_for(&url, true, false, NOW).is_none());
        // Far-future lifetimes are capped at 400 days.
        j.store(&url, true, "d=1; Max-Age=999999999999", NOW)
            .unwrap();
        assert!(j
            .header_for(&url, true, false, NOW + MAX_LIFETIME_SECS + 1)
            .is_none());
    }

    #[test]
    fn replace_keeps_one() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        j.store(&url, true, "a=1", NOW).unwrap();
        j.store(&url, true, "a=2", NOW).unwrap();
        assert_eq!(j.header_for(&url, true, false, NOW).as_deref(), Some("a=2"));
    }

    #[test]
    fn size_caps() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        let big = "x".repeat(MAX_COOKIE_SIZE);
        assert_eq!(
            j.store(&url, true, &format!("a={big}"), NOW),
            Err(CookieError::TooLarge)
        );
        let ok = "x".repeat(MAX_COOKIE_SIZE - 1);
        assert!(j.store(&url, true, &format!("a={ok}"), NOW).is_ok());
        let path = "/".to_string() + &"p".repeat(MAX_ATTR_SIZE);
        assert_eq!(
            j.store(&url, true, &format!("b=1; Path={path}"), NOW),
            Err(CookieError::TooLarge)
        );
    }

    #[test]
    fn count_cap_evicts_oldest() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        for i in 0..MAX_COOKIES_PER_PARTITION + 20 {
            j.store(&url, true, &format!("c{i}=1"), NOW).unwrap();
        }
        assert_eq!(j.len(), MAX_COOKIES_PER_PARTITION);
        let h = j.header_for(&url, true, false, NOW).unwrap();
        assert!(!h.contains("c0=") && h.contains(&format!("c{}=", MAX_COOKIES_PER_PARTITION + 19)));
    }

    #[test]
    fn samesite_rules() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        j.store(&url, true, "lax=1", NOW).unwrap();
        j.store(&url, true, "none=1; SameSite=None; Secure", NOW)
            .unwrap();
        assert_eq!(
            j.store(&url, true, "bad=1; SameSite=None", NOW),
            Err(CookieError::InsecureOrigin)
        );
        // Cross-site: only SameSite=None cookies are sent or accepted.
        assert_eq!(
            j.header_for(&url, false, false, NOW).as_deref(),
            Some("none=1")
        );
        assert_eq!(j.store(&url, false, "x=1", NOW), Err(CookieError::SameSite));
        assert_eq!(
            j.store(&url, false, "x=1; SameSite=Strict", NOW),
            Err(CookieError::SameSite)
        );
        assert!(j
            .store(&url, false, "x=1; SameSite=None; Secure", NOW)
            .is_ok());
    }

    #[test]
    fn malformed() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        for h in ["", "novalue", "=v", "a=b\r\nSet-Cookie: x=y", "a=\u{1}"] {
            assert_eq!(
                j.store(&url, true, h, NOW),
                Err(CookieError::Malformed),
                "{h:?}"
            );
        }
        assert_eq!(
            j.store(&u("ftp://e.com/"), true, "a=1", NOW),
            Err(CookieError::UnsupportedScheme)
        );
    }

    #[test]
    fn destroy_wipes() {
        let mut j = Jar::default();
        let url = u("https://e.com/");
        j.store(&url, true, "a=1", NOW).unwrap();
        j.destroy();
        assert_eq!(j.len(), 0);
        assert!(j.is_destroyed());
        assert_eq!(j.store(&url, true, "a=1", NOW), Err(CookieError::Destroyed));
        assert!(j.header_for(&url, true, false, NOW).is_none());
    }
}
