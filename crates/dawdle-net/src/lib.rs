//! Policy-enforcing HTTPS fetcher for Dawdle.
//!
//! Every behavior here is derived from a [`PrivacyPolicy`]: HTTPS-only (including
//! redirects), DNS-over-HTTPS with no system-resolver fallback, no referrer, no
//! ambient proxy settings, and a uniform request fingerprint.

mod dns;
mod headers;
mod tab;
mod tls;

pub use tab::{Browser, Tab};

/// Entry points for the cargo-fuzz targets; not a stable API.
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::dns::{build_query, parse_response};
}

use dawdle_core::{Dns, PrivacyPolicy, Proxy};
use dawdle_filter::{AllowList, Filter};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Identical for every user so it carries no information (same approach as Tor
/// Browser). Defined in `dawdle_core::fingerprint`; re-exported for callers.
pub use dawdle_core::fingerprint::USER_AGENT;
const MAX_REDIRECTS: usize = 10;
const MAX_DNS_RESPONSE: usize = 64 * 1024;
/// Long TTLs are cut so a resolver cannot pin an answer (or a tracking IP) for long.
const DNS_CACHE_MAX_TTL: u32 = 300;
const DNS_CACHE_MAX_ENTRIES: usize = 512;
pub const DEFAULT_MAX_BODY: usize = 10 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    /// Blocked by the privacy policy before or during the request.
    Policy(String),
    /// The policy asks for something not implemented yet.
    Unsupported(&'static str),
    Config(String),
    Dns(String),
    BodyTooLarge {
        limit: usize,
    },
    Http(reqwest::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Policy(m) => write!(f, "blocked by policy: {m}"),
            Error::Unsupported(m) => write!(f, "not supported yet: {m}"),
            Error::Config(m) => write!(f, "configuration error: {m}"),
            Error::Dns(m) => write!(f, "DNS error: {m}"),
            Error::BodyTooLarge { limit } => write!(f, "response body exceeds {limit} bytes"),
            Error::Http(e) => write!(f, "http error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e)
    }
}

impl From<dns::DnsError> for Error {
    fn from(e: dns::DnsError) -> Self {
        Error::Dns(e.to_string())
    }
}

/// In memory only; lives exactly as long as its `Fetcher`.
#[derive(Default)]
struct DnsCache(HashMap<String, (Vec<IpAddr>, Instant)>);

impl DnsCache {
    fn get(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let (ips, expires) = self.0.get(host)?;
        (now < *expires).then(|| ips.clone())
    }

    fn insert(&mut self, host: &str, ips: Vec<IpAddr>, ttl: u32, now: Instant) {
        let ttl = ttl.min(DNS_CACHE_MAX_TTL);
        if ttl == 0 {
            return;
        }
        if self.0.len() >= DNS_CACHE_MAX_ENTRIES && !self.0.contains_key(host) {
            self.0.retain(|_, (_, expires)| *expires > now);
            let soonest = self.0.iter().min_by_key(|(_, (_, e))| *e);
            if let (true, Some((k, _))) = (self.0.len() >= DNS_CACHE_MAX_ENTRIES, soonest) {
                let k = k.clone();
                self.0.remove(&k);
            }
        }
        let expires = now + Duration::from_secs(ttl.into());
        self.0.insert(host.to_owned(), (ips, expires));
    }
}

#[derive(Clone)]
struct DohResolver {
    client: reqwest::Client,
    url: Url,
    cache: Arc<Mutex<DnsCache>>,
}

impl DohResolver {
    fn new(resolver: &str, bootstrap: &[IpAddr]) -> Result<Self, Error> {
        let url = Url::parse(resolver).map_err(|e| Error::Config(format!("DoH URL: {e}")))?;
        if url.scheme() != "https" {
            return Err(Error::Policy("DoH resolver must use https".into()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| Error::Config("DoH URL has no host".into()))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);

        // This client must never use the DoH resolver itself, or resolving the
        // DoH server would recurse. It reaches the server through pinned IPs.
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(tls::client_config()?);
        if host.parse::<IpAddr>().is_err() {
            let addrs: Vec<SocketAddr> = bootstrap
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect();
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        Ok(Self {
            client: builder.build()?,
            url,
            cache: Arc::default(),
        })
    }

    async fn query(&self, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32), Error> {
        let query = dns::build_query(name, qtype)?;
        let mut resp = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query)
            .send()
            .await?
            .error_for_status()?;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > MAX_DNS_RESPONSE {
                return Err(Error::Dns("DoH response too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(dns::parse_response(&body, qtype)?)
    }
}

impl Resolve for DohResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        Box::pin(async move {
            let host = name.as_str().to_ascii_lowercase();
            let cached = this.cache.lock().unwrap().get(&host, Instant::now());
            if let Some(ips) = cached {
                let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let (v4, v6) = tokio::join!(
                this.query(&host, dns::TYPE_A),
                this.query(&host, dns::TYPE_AAAA)
            );
            // Only cache when both lookups succeeded, so a transient failure is not pinned.
            let complete = v4.is_ok() && v6.is_ok();
            let mut ips = Vec::new();
            let mut ttl = u32::MAX;
            let mut first_err = None;
            for r in [v4, v6] {
                match r {
                    Ok((v, t)) => {
                        if !v.is_empty() {
                            ttl = ttl.min(t);
                        }
                        ips.extend(v);
                    }
                    Err(e) => first_err = first_err.or(Some(e)),
                }
            }
            if ips.is_empty() {
                let err =
                    first_err.unwrap_or_else(|| Error::Dns(format!("no addresses for {host}")));
                return Err(Box::new(err) as Box<dyn std::error::Error + Send + Sync>);
            }
            if complete {
                let mut cache = this.cache.lock().unwrap();
                cache.insert(&host, ips.clone(), ttl, Instant::now());
            }
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Builds a policy-conforming client. `redirect` defaults to no auto-redirect;
/// `resolver` overrides the DoH resolver that would be built from the policy.
fn build_client(
    policy: &PrivacyPolicy,
    redirect: Option<reqwest::redirect::Policy>,
    resolver: Option<Arc<DohResolver>>,
) -> Result<reqwest::Client, Error> {
    // No client-wide UA or default headers: every request carries the full,
    // ordered set from `headers::RequestHeaders`, so the order is ours.
    let mut builder = tls::h2_settings(reqwest::Client::builder())
        .referer(false)
        .https_only(policy.https_only)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .tls_backend_preconfigured(tls::client_config()?)
        .redirect(redirect.unwrap_or_else(reqwest::redirect::Policy::none));

    // Direct: ignore HTTP(S)_PROXY and friends so nothing routes implicitly.
    // SOCKS5: socks5h makes the proxy resolve names, so DNS never leaves via us.
    let proxied = match &policy.proxy {
        Proxy::Direct => {
            builder = builder.no_proxy();
            false
        }
        Proxy::Tor => return Err(Error::Unsupported("Tor routing (board task t67dfc8)")),
        Proxy::Socks5 { addr } => {
            let proxy = reqwest::Proxy::all(format!("socks5h://{addr}"))
                .map_err(|e| Error::Config(format!("SOCKS5 proxy: {e}")))?;
            builder = builder.no_proxy().proxy(proxy);
            true
        }
    };

    if !proxied {
        if let Dns::Doh {
            resolver: url,
            bootstrap,
        } = &policy.dns
        {
            let r = match resolver {
                Some(r) => r,
                None => Arc::new(DohResolver::new(url, bootstrap)?),
            };
            builder = builder.dns_resolver(r);
        }
    }
    Ok(builder.build()?)
}

async fn read_body(resp: &mut reqwest::Response, max: usize) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(Error::BodyTooLarge { limit: max });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug)]
pub struct Fetched {
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// A single-tab convenience wrapper around [`Browser`] and [`Tab`]: one
/// isolated client and one ephemeral cookie session, destroyed on drop.
/// Navigations and every redirect hop go through the same policy, filter and
/// header code as any other tab.
pub struct Fetcher {
    tab: Tab,
}

impl Fetcher {
    /// Uses the policy's third-party default-deny with no filter lists.
    pub fn new(policy: &PrivacyPolicy) -> Result<Self, Error> {
        Self::with_filter(policy, Filter::from_policy(policy, "", AllowList::new()))
    }

    /// Every navigation and redirect hop is checked against `filter` before it is sent.
    pub fn with_filter(policy: &PrivacyPolicy, filter: Filter) -> Result<Self, Error> {
        let tab = Browser::with_filter(policy, filter)?.open_tab()?;
        Ok(Self { tab })
    }

    pub fn with_max_body(mut self, bytes: usize) -> Self {
        self.tab.set_max_body(bytes);
        self
    }

    pub async fn fetch(&self, url: &str) -> Result<Fetched, Error> {
        self.tab.fetch(url).await
    }

    /// The tab behind this fetcher, for subresource requests.
    pub fn tab(&self) -> &Tab {
        &self.tab
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plain_http_is_blocked_before_any_network() {
        let f = Fetcher::new(&PrivacyPolicy::default()).unwrap();
        let err = f.fetch("http://example.com/").await.unwrap_err();
        assert!(matches!(err, Error::Policy(_)), "{err}");
    }

    #[tokio::test]
    async fn non_web_schemes_are_blocked() {
        let f = Fetcher::new(&PrivacyPolicy::default()).unwrap();
        for u in [
            "file:///etc/passwd",
            "ftp://example.com/x",
            "data:text/plain,hi",
        ] {
            assert!(matches!(f.fetch(u).await, Err(Error::Policy(_))), "{u}");
        }
    }

    #[tokio::test]
    async fn filter_list_blocks_navigation_before_any_network() {
        let p = PrivacyPolicy::default();
        let rules = "||ads.example^$document";
        let f = Fetcher::with_filter(&p, Filter::from_policy(&p, rules, AllowList::new())).unwrap();
        let err = f.fetch("https://ads.example/x").await.unwrap_err();
        assert!(
            matches!(&err, Error::Policy(m) if m.contains("filter")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn filter_blocks_redirect_hop() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 4096]);
            let _ = s.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://ads.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let p = PrivacyPolicy {
            https_only: false,
            ..Default::default()
        };
        let filter = Filter::from_policy(&p, "||ads.example^$document", AllowList::new());
        let f = Fetcher::with_filter(&p, filter).unwrap();
        let err = f
            .fetch(&format!("http://127.0.0.1:{port}/"))
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("redirect blocked by filter"),
            "{err:?}"
        );
    }

    /// Header order is observable on the wire; this pins it so changes are deliberate.
    #[tokio::test]
    async fn navigation_headers_are_fixed_in_value_and_order() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let p = PrivacyPolicy {
            https_only: false,
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{port}/");
        Fetcher::new(&p).unwrap().fetch(&url).await.unwrap();
        let raw = server.join().unwrap();
        let headers: Vec<&str> = raw.lines().skip(1).take_while(|l| !l.is_empty()).collect();
        use dawdle_core::fingerprint as fp;
        assert_eq!(
            headers,
            [
                format!("user-agent: {}", fp::USER_AGENT).as_str(),
                format!("accept: {}", fp::ACCEPT_NAVIGATION).as_str(),
                format!("accept-language: {}", fp::ACCEPT_LANGUAGE).as_str(),
                format!("accept-encoding: {}", fp::ACCEPT_ENCODING).as_str(),
                "upgrade-insecure-requests: 1",
                "sec-fetch-dest: document",
                "sec-fetch-mode: navigate",
                "sec-fetch-site: none",
                "sec-fetch-user: ?1",
                format!("host: 127.0.0.1:{port}").as_str(),
            ]
        );
    }

    #[test]
    fn dns_cache_honors_ttl_and_cap() {
        let t0 = Instant::now();
        let ip = vec![IpAddr::from([1, 2, 3, 4])];
        let mut c = DnsCache::default();
        c.insert("a.example", ip.clone(), 30, t0);
        assert_eq!(
            c.get("a.example", t0 + Duration::from_secs(29)),
            Some(ip.clone())
        );
        assert_eq!(c.get("a.example", t0 + Duration::from_secs(30)), None);
        c.insert("zero.example", ip.clone(), 0, t0);
        assert_eq!(c.get("zero.example", t0), None);
        c.insert("long.example", ip.clone(), 86_400, t0);
        let cap = Duration::from_secs(DNS_CACHE_MAX_TTL.into());
        assert_eq!(c.get("long.example", t0 + cap), None);
    }

    #[test]
    fn dns_cache_size_is_capped() {
        let t0 = Instant::now();
        let mut c = DnsCache::default();
        for i in 0..DNS_CACHE_MAX_ENTRIES + 50 {
            let ttl = 1 + (i % 200) as u32;
            c.insert(&format!("h{i}.example"), vec![], ttl, t0);
        }
        assert_eq!(c.0.len(), DNS_CACHE_MAX_ENTRIES);
        let last = format!("h{}.example", DNS_CACHE_MAX_ENTRIES + 49);
        assert!(c.get(&last, t0).is_some());
    }

    #[test]
    fn tor_is_reported_unsupported() {
        let p = PrivacyPolicy {
            proxy: Proxy::Tor,
            ..Default::default()
        };
        assert!(matches!(Fetcher::new(&p), Err(Error::Unsupported(_))));
    }

    #[test]
    fn invalid_policy_is_rejected() {
        let p = PrivacyPolicy {
            dns: Dns::Doh {
                resolver: "http://insecure.example/dns".into(),
                bootstrap: vec![IpAddr::from([9, 9, 9, 9])],
            },
            ..Default::default()
        };
        assert!(matches!(Fetcher::new(&p), Err(Error::Policy(_))));
    }

    #[test]
    fn socks5_policy_builds() {
        let p = PrivacyPolicy {
            proxy: Proxy::Socks5 {
                addr: "127.0.0.1:9050".into(),
            },
            ..Default::default()
        };
        assert!(Fetcher::new(&p).is_ok());
    }

    #[tokio::test]
    #[ignore = "needs internet"]
    async fn doh_failure_never_falls_back_to_system_dns() {
        let p = PrivacyPolicy {
            dns: Dns::Doh {
                resolver: "https://dns.quad9.net/dns-query".into(),
                // TEST-NET-1 (RFC 5737): guaranteed unreachable.
                bootstrap: vec![IpAddr::from([192, 0, 2, 1])],
            },
            ..Default::default()
        };
        let f = Fetcher::new(&p).unwrap();
        assert!(f.fetch("https://example.com/").await.is_err());
    }

    #[tokio::test]
    #[ignore = "needs internet"]
    async fn live_fetch_over_doh() {
        let f = Fetcher::new(&PrivacyPolicy::default()).unwrap();
        let r = f.fetch("https://example.com/").await.unwrap();
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&r.body).contains("Example Domain"));
    }
}
