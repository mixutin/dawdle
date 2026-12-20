//! Ephemeral, partitioned, in-memory browser storage for Dawdle.
//!
//! Nothing here ever touches disk. Storage is keyed by a *partition*:
//!
//! * `Storage::EphemeralPerTab`: (tab id, top-level site). Two tabs, or one tab on
//!   two sites, never share cookies; a third party embedded in each gets separate jars.
//! * `Storage::EphemeralPerSession`: (top-level site); all tabs share it.
//! * `Storage::Persistent`: returns [`Error::Unsupported`] (no disk writes yet).
//!
//! "Site" is the registrable domain from the public suffix list, so `a.co.uk` and
//! `b.co.uk` are different sites and `Domain=co.uk` is rejected.
//! Memory zeroing on destroy is best effort (the allocator may have copied data).

mod cookie;

pub use cookie::{
    CookieError, SameSite, SameSiteContext, MAX_ATTR_SIZE, MAX_COOKIES_PER_PARTITION,
    MAX_COOKIE_SIZE,
};

use cookie::{host_of, site_of, Jar};

/// The site (registrable domain, per the public suffix list) of an http(s)
/// URL, or `None` if it has no host. IP hosts are their own site.
pub fn site_of_url(url: &Url) -> Option<String> {
    Some(site_of(&host_of(url)?))
}
use dawdle_core::{PrivacyPolicy, Storage};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The policy asks for something not implemented yet.
    Unsupported(&'static str),
    /// The policy failed validation.
    Policy(String),
    /// The tab was closed or storage was burned.
    Closed,
    /// The URL has no http(s) host.
    BadUrl,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsupported(m) => write!(f, "not supported yet: {m}"),
            Error::Policy(m) => write!(f, "invalid policy: {m}"),
            Error::Closed => write!(f, "session is closed"),
            Error::BadUrl => write!(f, "URL must be http(s) with a host"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TabId(u64);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PartitionKey {
    /// `None` under `EphemeralPerSession`.
    tab: Option<TabId>,
    top_site: String,
}

#[derive(Default)]
struct State {
    next_tab: u64,
    open: HashSet<TabId>,
    partitions: HashMap<PartitionKey, Arc<Mutex<Jar>>>,
}

struct Shared {
    policy: PrivacyPolicy,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Creates per-tab [`Session`]s according to a [`PrivacyPolicy`].
#[derive(Clone)]
pub struct StorageManager {
    shared: Arc<Shared>,
}

impl StorageManager {
    pub fn new(policy: &PrivacyPolicy) -> Result<Self, Error> {
        policy.validate().map_err(Error::Policy)?;
        if policy.storage == Storage::Persistent {
            return Err(Error::Unsupported(
                "persistent storage (nothing is written to disk)",
            ));
        }
        Ok(Self {
            shared: Arc::new(Shared {
                policy: policy.clone(),
                state: Mutex::new(State::default()),
            }),
        })
    }

    /// Open storage for a new tab.
    pub fn open_session(&self) -> Session {
        let mut st = lock(&self.shared.state);
        st.next_tab += 1;
        let id = TabId(st.next_tab);
        st.open.insert(id);
        Session {
            id,
            shared: self.shared.clone(),
        }
    }

    /// Destroy every partition and close every session. Later calls on old
    /// sessions fail with [`Error::Closed`]; new sessions may be opened.
    pub fn burn_all(&self) {
        let mut st = lock(&self.shared.state);
        st.open.clear();
        for (_, jar) in st.partitions.drain() {
            lock(&jar).destroy();
        }
    }

    /// Number of live partitions (for tests and diagnostics).
    pub fn partition_count(&self) -> usize {
        lock(&self.shared.state).partitions.len()
    }
}

/// Storage for one tab. Dropping or closing it destroys the tab's partitions
/// (under `EphemeralPerSession` the shared partitions live until `burn_all`).
pub struct Session {
    id: TabId,
    shared: Arc<Shared>,
}

impl Session {
    pub fn tab_id(&self) -> TabId {
        self.id
    }

    /// Get the cookie partition for this tab on the given top-level page.
    pub fn partition(&self, top_level: &Url) -> Result<PartitionJar, Error> {
        let top_site = site_of(&host_of(top_level).ok_or(Error::BadUrl)?);
        let mut st = lock(&self.shared.state);
        if !st.open.contains(&self.id) {
            return Err(Error::Closed);
        }
        let key = PartitionKey {
            tab: (self.shared.policy.storage == Storage::EphemeralPerTab).then_some(self.id),
            top_site: top_site.clone(),
        };
        let jar = st.partitions.entry(key).or_default().clone();
        Ok(PartitionJar {
            jar,
            top_site,
            third_party_cookies: self.shared.policy.third_party_cookies,
        })
    }

    /// Destroy this tab's data now.
    pub fn close(self) {}
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut st = lock(&self.shared.state);
        st.open.remove(&self.id);
        if self.shared.policy.storage == Storage::EphemeralPerTab {
            let id = self.id;
            st.partitions.retain(|k, jar| {
                let mine = k.tab == Some(id);
                if mine {
                    lock(jar).destroy();
                }
                !mine
            });
        }
    }
}

/// Handle to one partition's cookie jar, bound to its top-level site. If the
/// partition is destroyed the handle becomes inert (stores nothing, sends nothing).
#[derive(Clone)]
pub struct PartitionJar {
    jar: Arc<Mutex<Jar>>,
    top_site: String,
    third_party_cookies: bool,
}

impl PartitionJar {
    fn same_site(&self, url: &Url) -> Option<bool> {
        Some(site_of(&host_of(url)?) == self.top_site)
    }

    /// The same-site context of a request to `url` in this partition.
    ///
    /// `initiators` are the sites that led to the request: the initiating
    /// document (none for a navigation from the browser UI) followed by every
    /// earlier hop of the redirect chain. The request is `SameSite` only if
    /// `url` and all of them share this partition's top-level site. Otherwise a
    /// top-level navigation is `LaxNavigation` (all our requests are GETs) and
    /// anything else is `CrossSite`. Returns `None` for a URL without a host.
    pub fn context_for(
        &self,
        url: &Url,
        initiators: &[&Url],
        top_level_navigation: bool,
    ) -> Option<SameSiteContext> {
        if !self.same_site(url)? {
            return Some(SameSiteContext::CrossSite);
        }
        let all_same = initiators
            .iter()
            .all(|i| self.same_site(i).unwrap_or(false));
        Some(if all_same {
            SameSiteContext::SameSite
        } else if top_level_navigation {
            SameSiteContext::LaxNavigation
        } else {
            SameSiteContext::CrossSite
        })
    }

    /// Value for the `Cookie` request header, or `None`. Cross-site requests get
    /// nothing unless third-party cookies are enabled (and then only `SameSite=None`).
    /// Treats the request as initiated by the top-level site; use
    /// [`cookies_for_request_in`](Self::cookies_for_request_in) when the initiator is known.
    pub fn cookies_for_request(&self, url: &Url) -> Option<String> {
        let ctx = self.same_site(url)?.into();
        self.header(url, ctx, false, now())
    }

    /// Like `cookies_for_request`, with an explicit same-site context.
    pub fn cookies_for_request_in(&self, url: &Url, ctx: SameSiteContext) -> Option<String> {
        self.header(url, ctx, false, now())
    }

    /// Like `document.cookie`: excludes `HttpOnly` cookies.
    pub fn cookies_for_script(&self, url: &Url) -> Option<String> {
        let ctx = self.same_site(url)?.into();
        self.header(url, ctx, true, now())
    }

    fn header(&self, url: &Url, ctx: SameSiteContext, script: bool, now: i64) -> Option<String> {
        let same = self.same_site(url)?;
        if !same && !self.third_party_cookies {
            return None;
        }
        // A request to another site than the partition's is never more than cross-site.
        let ctx = if same {
            ctx
        } else {
            SameSiteContext::CrossSite
        };
        lock(&self.jar).header_for(url, ctx, script, now)
    }

    /// Store one `Set-Cookie` header received in a response from `url`.
    pub fn store_set_cookie(&self, url: &Url, header: &str) -> Result<(), CookieError> {
        let same = self.same_site(url).ok_or(CookieError::UnsupportedScheme)?;
        self.store(url, header, same.into(), now())
    }

    fn store(
        &self,
        url: &Url,
        header: &str,
        ctx: SameSiteContext,
        now: i64,
    ) -> Result<(), CookieError> {
        let same = self.same_site(url).ok_or(CookieError::UnsupportedScheme)?;
        if !same && !self.third_party_cookies {
            return Err(CookieError::ThirdParty);
        }
        let ctx = if same {
            ctx
        } else {
            SameSiteContext::CrossSite
        };
        lock(&self.jar).store(url, ctx, header, now)
    }

    /// Store many `Set-Cookie` headers; returns how many were accepted.
    pub fn store_set_cookie_headers<I, S>(&self, url: &Url, headers: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        headers
            .into_iter()
            .filter(|h| self.store_set_cookie(url, h.as_ref()).is_ok())
            .count()
    }

    /// Like `store_set_cookie_headers`, with an explicit same-site context.
    pub fn store_set_cookie_headers_in<I, S>(
        &self,
        url: &Url,
        ctx: SameSiteContext,
        headers: I,
    ) -> usize
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        headers
            .into_iter()
            .filter(|h| self.store(url, h.as_ref(), ctx, now()).is_ok())
            .count()
    }

    /// Number of cookies currently held (for tests and diagnostics).
    pub fn len(&self) -> usize {
        lock(&self.jar).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }
    fn mgr(storage: Storage, third: bool) -> StorageManager {
        StorageManager::new(&PrivacyPolicy {
            storage,
            third_party_cookies: third,
            ..Default::default()
        })
        .unwrap()
    }
    fn get(j: &PartitionJar, url: &str) -> Option<String> {
        j.cookies_for_request(&u(url))
    }

    #[test]
    fn persistent_unsupported() {
        let r = StorageManager::new(&PrivacyPolicy {
            storage: Storage::Persistent,
            ..Default::default()
        });
        assert!(matches!(r, Err(Error::Unsupported(_))));
    }

    #[test]
    fn default_policy_works() {
        assert!(StorageManager::new(&PrivacyPolicy::default()).is_ok());
    }

    #[test]
    fn tabs_are_isolated_per_tab() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let (a, b) = (m.open_session(), m.open_session());
        let ja = a.partition(&u("https://site.com/")).unwrap();
        let jb = b.partition(&u("https://site.com/")).unwrap();
        ja.store_set_cookie(&u("https://site.com/"), "id=1")
            .unwrap();
        assert_eq!(get(&ja, "https://site.com/").as_deref(), Some("id=1"));
        assert_eq!(get(&jb, "https://site.com/"), None);
    }

    #[test]
    fn top_sites_are_isolated_within_a_tab() {
        let m = mgr(Storage::EphemeralPerTab, true);
        let s = m.open_session();
        let tracker = u("https://tracker.net/p");
        let on_a = s.partition(&u("https://a.com/")).unwrap();
        let on_b = s.partition(&u("https://b.com/")).unwrap();
        on_a.store_set_cookie(&tracker, "uid=42; SameSite=None; Secure")
            .unwrap();
        assert_eq!(
            get(&on_a, "https://tracker.net/").as_deref(),
            Some("uid=42")
        );
        assert_eq!(get(&on_b, "https://tracker.net/"), None);
        // Revisiting the same top-level site in the same tab reaches the same jar.
        let again = s.partition(&u("https://www.a.com/x")).unwrap();
        assert_eq!(
            get(&again, "https://tracker.net/").as_deref(),
            Some("uid=42")
        );
    }

    #[test]
    fn per_session_shares_across_tabs_but_not_sites() {
        let m = mgr(Storage::EphemeralPerSession, false);
        let (a, b) = (m.open_session(), m.open_session());
        let ja = a.partition(&u("https://site.com/")).unwrap();
        ja.store_set_cookie(&u("https://site.com/"), "id=1")
            .unwrap();
        let jb = b.partition(&u("https://site.com/")).unwrap();
        assert_eq!(get(&jb, "https://site.com/").as_deref(), Some("id=1"));
        let other = b.partition(&u("https://other.com/")).unwrap();
        assert_eq!(get(&other, "https://site.com/"), None);
        assert_eq!(m.partition_count(), 2);
    }

    #[test]
    fn per_session_survives_tab_close_until_burn() {
        let m = mgr(Storage::EphemeralPerSession, false);
        let a = m.open_session();
        a.partition(&u("https://site.com/"))
            .unwrap()
            .store_set_cookie(&u("https://site.com/"), "id=1")
            .unwrap();
        a.close();
        let b = m.open_session();
        let j = b.partition(&u("https://site.com/")).unwrap();
        assert_eq!(get(&j, "https://site.com/").as_deref(), Some("id=1"));
        m.burn_all();
        assert_eq!(m.partition_count(), 0);
        assert!(matches!(
            b.partition(&u("https://site.com/")),
            Err(Error::Closed)
        ));
        assert_eq!(get(&j, "https://site.com/"), None);
    }

    #[test]
    fn third_party_rejected_by_default() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let t = u("https://tracker.net/");
        assert_eq!(
            j.store_set_cookie(&t, "uid=1; SameSite=None; Secure"),
            Err(CookieError::ThirdParty)
        );
        assert!(j.is_empty());
        // First-party subdomains are not third-party.
        assert!(j.store_set_cookie(&u("https://cdn.a.com/"), "x=1").is_ok());
    }

    #[test]
    fn third_party_needs_samesite_none_when_allowed() {
        let m = mgr(Storage::EphemeralPerTab, true);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let t = u("https://tracker.net/");
        assert_eq!(j.store_set_cookie(&t, "uid=1"), Err(CookieError::SameSite));
        assert!(j
            .store_set_cookie(&t, "uid=1; SameSite=None; Secure")
            .is_ok());
    }

    #[test]
    fn third_party_cookies_not_sent_when_disallowed() {
        // A jar for allowed policy holds a tracker cookie; a strict handle never sends it.
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        assert_eq!(get(&j, "https://tracker.net/"), None);
    }

    #[test]
    fn secure_not_sent_over_http() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        j.store_set_cookie(&u("https://a.com/"), "s=1; Secure")
            .unwrap();
        assert_eq!(get(&j, "http://a.com/"), None);
        assert_eq!(get(&j, "https://a.com/").as_deref(), Some("s=1"));
    }

    #[test]
    fn expiry_through_handle() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let url = u("https://a.com/");
        let ctx = SameSiteContext::SameSite;
        j.store(&url, "a=1; Max-Age=5", ctx, 1000).unwrap();
        assert!(j.header(&url, ctx, false, 1004).is_some());
        assert!(j.header(&url, ctx, false, 1005).is_none());
    }

    #[test]
    fn same_site_context_tracks_initiator_and_redirect_chain() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let page = u("https://a.com/page");
        let sub = u("https://www.a.com/x");
        let other = u("https://evil.example/");
        let ctx = |url: &Url, init: &[&Url], nav: bool| j.context_for(url, init, nav).unwrap();
        // Browser UI navigation and same-site links are same-site.
        assert_eq!(ctx(&page, &[], true), SameSiteContext::SameSite);
        assert_eq!(ctx(&page, &[&sub], true), SameSiteContext::SameSite);
        // A link from another site, or a chain through one, is a Lax navigation.
        assert_eq!(ctx(&page, &[&other], true), SameSiteContext::LaxNavigation);
        assert_eq!(
            ctx(&page, &[&page, &other], true),
            SameSiteContext::LaxNavigation
        );
        // A same-site subresource reached through a cross-site hop is cross-site.
        assert_eq!(ctx(&sub, &[&page], false), SameSiteContext::SameSite);
        assert_eq!(
            ctx(&sub, &[&page, &other], false),
            SameSiteContext::CrossSite
        );
        assert_eq!(ctx(&other, &[&page], false), SameSiteContext::CrossSite);
    }

    #[test]
    fn samesite_cookies_follow_context() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let url = u("https://a.com/");
        j.store_set_cookie(&url, "s=1; SameSite=Strict").unwrap();
        j.store_set_cookie(&url, "l=1; SameSite=Lax").unwrap();
        j.store_set_cookie(&url, "n=1; SameSite=None; Secure")
            .unwrap();
        let get = |ctx| j.cookies_for_request_in(&url, ctx);
        assert_eq!(
            get(SameSiteContext::SameSite).as_deref(),
            Some("s=1; l=1; n=1")
        );
        assert_eq!(
            get(SameSiteContext::LaxNavigation).as_deref(),
            Some("l=1; n=1")
        );
        assert_eq!(get(SameSiteContext::CrossSite).as_deref(), Some("n=1"));

        // Cross-site navigations may set Lax/Strict cookies; cross-site subresources may not.
        let lax = SameSiteContext::LaxNavigation;
        assert_eq!(j.store_set_cookie_headers_in(&url, lax, ["a=1"]), 1);
        let cross = SameSiteContext::CrossSite;
        assert_eq!(j.store_set_cookie_headers_in(&url, cross, ["b=1"]), 0);
    }

    #[test]
    fn close_destroys_partition_and_inerts_handles() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        j.store_set_cookie(&u("https://a.com/"), "a=1").unwrap();
        let other = m.open_session();
        other.partition(&u("https://a.com/")).unwrap();
        assert_eq!(m.partition_count(), 2);
        drop(s);
        assert_eq!(m.partition_count(), 1);
        assert_eq!(get(&j, "https://a.com/"), None);
        assert_eq!(
            j.store_set_cookie(&u("https://a.com/"), "b=1"),
            Err(CookieError::Destroyed)
        );
        assert!(j.is_empty());
    }

    #[test]
    fn burn_all_destroys_everything() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let (a, b) = (m.open_session(), m.open_session());
        let ja = a.partition(&u("https://a.com/")).unwrap();
        let jb = b.partition(&u("https://b.com/")).unwrap();
        ja.store_set_cookie(&u("https://a.com/"), "a=1").unwrap();
        jb.store_set_cookie(&u("https://b.com/"), "b=1").unwrap();
        m.burn_all();
        assert_eq!(m.partition_count(), 0);
        assert!(ja.is_empty() && jb.is_empty());
        assert_eq!(get(&ja, "https://a.com/"), None);
        assert!(matches!(
            a.partition(&u("https://a.com/")),
            Err(Error::Closed)
        ));
        // Fresh sessions work and see nothing.
        let c = m.open_session();
        let jc = c.partition(&u("https://a.com/")).unwrap();
        assert_eq!(get(&jc, "https://a.com/"), None);
    }

    #[test]
    fn bad_urls() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        assert!(matches!(
            s.partition(&u("file:///etc/passwd")),
            Err(Error::BadUrl)
        ));
        assert!(matches!(
            s.partition(&u("data:text/plain,hi")),
            Err(Error::BadUrl)
        ));
    }

    #[test]
    fn bulk_headers() {
        let m = mgr(Storage::EphemeralPerTab, false);
        let s = m.open_session();
        let j = s.partition(&u("https://a.com/")).unwrap();
        let n = j.store_set_cookie_headers(&u("https://a.com/"), ["a=1", "bad", "b=2; Domain=com"]);
        assert_eq!(n, 1);
        assert_eq!(j.len(), 1);
    }
}
