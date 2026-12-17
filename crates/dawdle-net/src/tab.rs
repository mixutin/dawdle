//! Per-tab fetching: each [`Tab`] owns its own HTTP client (connection pool,
//! TLS session cache, DoH resolver and its connections) and its own storage
//! [`Session`], so nothing about one tab is observable from another through
//! connection reuse, session resumption, or cookies.
//!
//! Redirects are followed manually (the client never auto-redirects) so that
//! on every hop the scheme policy and filter are re-checked and cookies are
//! sent and stored.

use super::{build_client, read_body, Error, Fetched, DEFAULT_MAX_BODY, MAX_REDIRECTS};
use dawdle_core::PrivacyPolicy;
use dawdle_filter::{AllowList, Decision, Filter, RequestType};
use dawdle_storage::{PartitionJar, Session, StorageManager};
use reqwest::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use reqwest::Url;
use std::sync::Arc;

/// Factory for isolated [`Tab`]s. Shares only immutable configuration
/// (policy, filter) between tabs; no network state.
#[derive(Clone)]
pub struct Browser {
    policy: PrivacyPolicy,
    filter: Arc<Filter>,
    storage: StorageManager,
    max_body: usize,
}

impl Browser {
    /// Uses the policy's third-party default-deny with no filter lists.
    pub fn new(policy: &PrivacyPolicy) -> Result<Self, Error> {
        Self::with_filter(policy, Filter::from_policy(policy, "", AllowList::new()))
    }

    pub fn with_filter(policy: &PrivacyPolicy, filter: Filter) -> Result<Self, Error> {
        policy.validate().map_err(Error::Policy)?;
        let storage = StorageManager::new(policy).map_err(|e| Error::Policy(e.to_string()))?;
        let b = Self {
            policy: policy.clone(),
            filter: Arc::new(filter),
            storage,
            max_body: DEFAULT_MAX_BODY,
        };
        b.open_tab().map(drop)?; // fail early on unsupported proxy/DNS config
        Ok(b)
    }

    pub fn with_max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// Open a tab with a brand-new client and a brand-new storage session.
    pub fn open_tab(&self) -> Result<Tab, Error> {
        // `None` resolver: each tab builds its own DoH resolver (and so its own
        // connections to the DoH server) from the shared policy config.
        let client = build_client(&self.policy, None, None)?;
        Ok(Tab {
            client,
            session: self.storage.open_session(),
            filter: self.filter.clone(),
            https_only: self.policy.https_only,
            max_body: self.max_body,
        })
    }

    pub fn storage(&self) -> &StorageManager {
        &self.storage
    }
}

/// One tab's network and cookie state. Dropping it drops the client (closing
/// its connections) and destroys the tab's cookie jars.
pub struct Tab {
    client: reqwest::Client,
    session: Session,
    filter: Arc<Filter>,
    https_only: bool,
    max_body: usize,
}

impl Tab {
    /// Top-level navigation. Every hop is itself a top-level page, so cookies
    /// are partitioned by that hop's own site.
    pub async fn fetch(&self, url: &str) -> Result<Fetched, Error> {
        let start = Url::parse(url).map_err(|e| Error::Config(format!("URL: {e}")))?;
        self.run(start, None).await
    }

    /// Subresource request made by the page `top_level`. The filter sees the
    /// page as source and `kind` as type on every hop (third-party rules apply),
    /// and cookies use the partition of `top_level`.
    pub async fn fetch_subresource(
        &self,
        top_level: &str,
        url: &str,
        kind: RequestType,
    ) -> Result<Fetched, Error> {
        let top = Url::parse(top_level).map_err(|e| Error::Config(format!("URL: {e}")))?;
        let start = Url::parse(url).map_err(|e| Error::Config(format!("URL: {e}")))?;
        self.run(start, Some((top, kind))).await
    }

    /// The cookie partition for a top-level page (for tests and diagnostics).
    pub fn partition(&self, top_level: &str) -> Result<PartitionJar, Error> {
        let u = Url::parse(top_level).map_err(|e| Error::Config(format!("URL: {e}")))?;
        self.session
            .partition(&u)
            .map_err(|e| Error::Policy(format!("storage: {e}")))
    }

    /// Destroy this tab's connections and cookies now.
    pub fn close(self) {}

    async fn run(&self, start: Url, ctx: Option<(Url, RequestType)>) -> Result<Fetched, Error> {
        let mut url = start;
        for hop in 0..=MAX_REDIRECTS {
            let what = if hop == 0 { "" } else { "redirect " };
            match url.scheme() {
                "https" => {}
                "http" if !self.https_only => {}
                other => {
                    return Err(Error::Policy(format!(
                        "{what}scheme '{other}' is not allowed"
                    )))
                }
            }
            let (source, kind) = match &ctx {
                Some((top, kind)) => (Some(top.as_str()), *kind),
                None => (None, RequestType::Document),
            };
            if let Decision::Block { reason } = self.filter.check(url.as_str(), source, kind) {
                return Err(Error::Policy(format!("{what}blocked by filter: {reason}")));
            }

            let top = ctx.as_ref().map_or(&url, |(t, _)| t);
            let jar = self
                .session
                .partition(top)
                .map_err(|e| Error::Policy(format!("storage: {e}")))?;

            let mut req = self.client.get(url.clone());
            if let Some(c) = jar.cookies_for_request(&url) {
                req = req.header(COOKIE, c);
            }
            let mut resp = req.send().await?;

            let set: Vec<&str> = resp
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            jar.store_set_cookie_headers(&url, set);

            let status = resp.status();
            if status.is_redirection() {
                if let Some(loc) = resp.headers().get(LOCATION) {
                    let loc = loc
                        .to_str()
                        .map_err(|_| Error::Policy("redirect Location is not valid text".into()))?;
                    url = url
                        .join(loc)
                        .map_err(|e| Error::Policy(format!("bad redirect Location: {e}")))?;
                    continue;
                }
            }

            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = read_body(&mut resp, self.max_body).await?;
            return Ok(Fetched {
                final_url: url.to_string(),
                status: status.as_u16(),
                content_type,
                body,
            });
        }
        Err(Error::Policy("too many redirects".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dawdle_core::Dns;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    type Handler = dyn Fn(&str) -> String + Send + Sync;

    struct Server {
        port: u16,
        ports: Arc<Mutex<Vec<u16>>>,
    }

    impl Server {
        fn conns(&self) -> Vec<u16> {
            self.ports.lock().unwrap().clone()
        }
    }

    /// Keep-alive HTTP server; `h` maps the raw request text to a raw response.
    fn serve(addr: &str, h: impl Fn(&str) -> String + Send + Sync + 'static) -> Server {
        let l = TcpListener::bind(format!("{addr}:0")).unwrap();
        let port = l.local_addr().unwrap().port();
        let ports = Arc::new(Mutex::new(Vec::new()));
        let h: Arc<Handler> = Arc::new(h);
        let p2 = ports.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                p2.lock().unwrap().push(s.peer_addr().unwrap().port());
                let h = h.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        if s.write_all(h(&req).as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Server { port, ports }
    }

    fn ok(extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(loc: &str, extra: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n{extra}Content-Length: 0\r\n\r\n")
    }

    fn has_cookie(req: &str, c: &str) -> bool {
        req.lines()
            .any(|l| l.to_ascii_lowercase().starts_with("cookie:") && l.contains(c))
    }

    fn policy() -> PrivacyPolicy {
        PrivacyPolicy {
            https_only: false,
            dns: Dns::System,
            ..Default::default()
        }
    }

    /// Sets `a=1` on /set, echoes whether the cookie arrived otherwise.
    fn cookie_server() -> Server {
        serve("127.0.0.1", |req| {
            if req.starts_with("GET /set") {
                ok("Set-Cookie: a=1\r\n", "set")
            } else if has_cookie(req, "a=1") {
                ok("", "cookie")
            } else {
                ok("", "nocookie")
            }
        })
    }

    async fn body(t: &Tab, url: String) -> String {
        String::from_utf8(t.fetch(&url).await.unwrap().body).unwrap()
    }

    #[tokio::test]
    async fn cookie_set_then_sent_in_same_tab() {
        let s = cookie_server();
        let b = Browser::new(&policy()).unwrap();
        let t = b.open_tab().unwrap();
        let base = format!("http://127.0.0.1:{}", s.port);
        assert_eq!(body(&t, format!("{base}/x")).await, "nocookie");
        body(&t, format!("{base}/set")).await;
        assert_eq!(body(&t, format!("{base}/x")).await, "cookie");
    }

    #[tokio::test]
    async fn cookie_not_visible_from_second_tab() {
        let s = cookie_server();
        let b = Browser::new(&policy()).unwrap();
        let (t1, t2) = (b.open_tab().unwrap(), b.open_tab().unwrap());
        let base = format!("http://127.0.0.1:{}", s.port);
        body(&t1, format!("{base}/set")).await;
        assert_eq!(body(&t1, format!("{base}/x")).await, "cookie");
        assert_eq!(body(&t2, format!("{base}/x")).await, "nocookie");
    }

    #[tokio::test]
    async fn third_party_cookie_rejected() {
        // Page on 127.0.0.1 embeds a resource from 127.0.0.2 that sets a cookie.
        let tp = cookie_server_on("127.0.0.2");
        let p = PrivacyPolicy {
            third_party_requests: true,
            third_party_cookies: false,
            ..policy()
        };
        let b = Browser::new(&p).unwrap();
        let t = b.open_tab().unwrap();
        let page = "http://127.0.0.1/";
        let base = format!("http://127.0.0.2:{}", tp.port);
        let get = |path: &str| {
            let u = format!("{base}{path}");
            let t = &t;
            async move {
                let r = t
                    .fetch_subresource(page, &u, RequestType::Image)
                    .await
                    .unwrap();
                String::from_utf8(r.body).unwrap()
            }
        };
        get("/set").await;
        assert_eq!(get("/x").await, "nocookie");
        assert!(t.partition(page).unwrap().is_empty());
    }

    fn cookie_server_on(addr: &str) -> Server {
        serve(addr, |req| {
            if req.starts_with("GET /set") {
                ok("Set-Cookie: a=1; SameSite=None; Secure\r\n", "set")
            } else if has_cookie(req, "a=1") {
                ok("", "cookie")
            } else {
                ok("", "nocookie")
            }
        })
    }

    #[tokio::test]
    async fn secure_cookie_not_sent_over_http() {
        let s = serve("127.0.0.1", |req| {
            if req.starts_with("GET /set") {
                ok("Set-Cookie: s=1; Secure\r\n", "set")
            } else if has_cookie(req, "s=1") {
                ok("", "cookie")
            } else {
                ok("", "nocookie")
            }
        });
        let t = Browser::new(&policy()).unwrap().open_tab().unwrap();
        let base = format!("http://127.0.0.1:{}", s.port);
        body(&t, format!("{base}/set")).await;
        assert_eq!(body(&t, format!("{base}/x")).await, "nocookie");
    }

    #[tokio::test]
    async fn set_cookie_on_redirect_hop_is_stored() {
        let s = serve("127.0.0.1", |req| {
            if req.starts_with("GET /start") {
                redirect("/next", "Set-Cookie: r=1\r\n")
            } else if has_cookie(req, "r=1") {
                ok("", "cookie")
            } else {
                ok("", "nocookie")
            }
        });
        let t = Browser::new(&policy()).unwrap().open_tab().unwrap();
        let r = t
            .fetch(&format!("http://127.0.0.1:{}/start", s.port))
            .await
            .unwrap();
        // Relative Location resolved, and the hop's cookie was sent on the next hop.
        assert_eq!(r.final_url, format!("http://127.0.0.1:{}/next", s.port));
        assert_eq!(r.body, b"cookie");
    }

    #[tokio::test]
    async fn redirect_to_filtered_host_is_blocked() {
        let s = serve("127.0.0.1", |_| redirect("http://ads.example/x", ""));
        let p = policy();
        let f = Filter::from_policy(&p, "||ads.example^$document", AllowList::new());
        let t = Browser::with_filter(&p, f).unwrap().open_tab().unwrap();
        let err = t
            .fetch(&format!("http://127.0.0.1:{}/", s.port))
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("redirect blocked by filter"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn https_only_blocks_http_navigation() {
        // https_only refuses plain http before any I/O (hops use the same check).
        let t = Browser::new(&PrivacyPolicy::default())
            .unwrap()
            .open_tab()
            .unwrap();
        assert!(matches!(
            t.fetch("http://127.0.0.1:1/").await,
            Err(Error::Policy(_))
        ));
    }

    #[tokio::test]
    async fn redirect_loop_is_capped() {
        let s = serve("127.0.0.1", |_| redirect("/again", ""));
        let t = Browser::new(&policy()).unwrap().open_tab().unwrap();
        let err = t
            .fetch(&format!("http://127.0.0.1:{}/", s.port))
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("too many redirects"), "{err:?}");
    }

    #[tokio::test]
    async fn dropping_tab_clears_jar() {
        let s = cookie_server();
        let b = Browser::new(&policy()).unwrap();
        let t = b.open_tab().unwrap();
        let base = format!("http://127.0.0.1:{}", s.port);
        body(&t, format!("{base}/set")).await;
        let jar = t.partition(&base).unwrap();
        assert!(!jar.is_empty());
        assert_eq!(b.storage().partition_count(), 1);
        drop(t);
        assert!(jar.is_empty());
        assert_eq!(b.storage().partition_count(), 0);
    }

    #[tokio::test]
    async fn tabs_use_separate_connections_but_a_tab_reuses_its_own() {
        let s = serve("127.0.0.1", |_| ok("", "hi"));
        let b = Browser::new(&policy()).unwrap();
        let (t1, t2) = (b.open_tab().unwrap(), b.open_tab().unwrap());
        let url = format!("http://127.0.0.1:{}/", s.port);
        t1.fetch(&url).await.unwrap();
        t1.fetch(&url).await.unwrap();
        assert_eq!(s.conns().len(), 1, "same tab should reuse its connection");
        t2.fetch(&url).await.unwrap();
        let c = s.conns();
        assert_eq!(c.len(), 2, "second tab must not reuse the first's pool");
        assert_ne!(c[0], c[1]);
    }
}
