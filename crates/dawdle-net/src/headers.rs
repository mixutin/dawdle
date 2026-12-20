//! Request headers derived from [`FingerprintProfile`], so `dawdle-net` has no
//! fingerprint constants of its own (docs/FINGERPRINTING.md section 2.3).
//!
//! Every request is built from one ordered list. hyper appends `host` itself
//! (last on HTTP/1.1), so the order below is Firefox's minus `Host`,
//! `Connection` and `Priority`: user-agent, accept, accept-language,
//! accept-encoding, cookie, upgrade-insecure-requests, sec-fetch-dest,
//! sec-fetch-mode, sec-fetch-site, sec-fetch-user.

use dawdle_core::fingerprint::{AcceptTable, FingerprintProfile, ProfileValue};
use dawdle_core::PrivacyPolicy;
use dawdle_filter::RequestType;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, COOKIE,
    UPGRADE_INSECURE_REQUESTS, USER_AGENT,
};
use reqwest::Url;

const SEC_FETCH_DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");
const SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_USER: HeaderName = HeaderName::from_static("sec-fetch-user");

/// `Sec-Fetch-Site`: how the request relates to whatever led to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FetchSite {
    /// Started from the browser UI (typed URL, bookmark), first hop only.
    None,
    SameOrigin,
    SameSite,
    CrossSite,
}

impl FetchSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossSite => "cross-site",
        }
    }

    /// As in the Fetch Metadata spec: `none` when the browser itself started
    /// the request (kept across redirects), otherwise the most cross relation
    /// between the initiator and any URL in the redirect list (`urls`, which
    /// ends with the URL being requested now).
    pub(crate) fn compute<'a>(
        initiator: Option<&Url>,
        urls: impl IntoIterator<Item = &'a Url>,
    ) -> Self {
        let Some(init) = initiator else {
            return Self::None;
        };
        let init_site = dawdle_storage::site_of_url(init);
        urls.into_iter()
            .map(|u| {
                if u.origin() == init.origin() {
                    Self::SameOrigin
                } else if init_site.is_some() && dawdle_storage::site_of_url(u) == init_site {
                    Self::SameSite
                } else {
                    Self::CrossSite
                }
            })
            .max()
            .unwrap_or(Self::SameOrigin)
    }
}

/// Per-request metadata for the Fetch Metadata headers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FetchMeta {
    pub site: FetchSite,
    /// A top-level navigation the user started (typed, or a link they followed).
    pub user_activated: bool,
}

/// `(Sec-Fetch-Dest, Sec-Fetch-Mode)` for a request type.
fn dest_and_mode(kind: RequestType) -> (&'static str, &'static str) {
    match kind {
        RequestType::Document => ("document", "navigate"),
        RequestType::Subdocument => ("iframe", "navigate"),
        RequestType::Script => ("script", "no-cors"),
        RequestType::Stylesheet => ("style", "no-cors"),
        RequestType::Image => ("image", "no-cors"),
        RequestType::Font => ("font", "cors"),
        // The filter has one media type; <audio> would be "audio" in a browser.
        RequestType::Media => ("video", "no-cors"),
        RequestType::Xhr => ("empty", "cors"),
        RequestType::Websocket => ("websocket", "websocket"),
        RequestType::Other => ("empty", "no-cors"),
    }
}

/// `Uniform` and `Randomized` carry a value to send. `Native` means "leave it
/// to the stack", which for reqwest is: send nothing. `Absent` sends nothing.
fn value<T>(v: &ProfileValue<T>) -> Option<&T> {
    match v {
        ProfileValue::Uniform(x) | ProfileValue::Randomized(x) => Some(x),
        ProfileValue::Native | ProfileValue::Absent => None,
    }
}

fn header(s: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(s).ok()
}

#[derive(Debug, Clone)]
pub(crate) struct RequestHeaders {
    user_agent: Option<HeaderValue>,
    accept_language: Option<HeaderValue>,
    accept_encoding: Option<HeaderValue>,
    accept: Option<AcceptTable>,
    upgrade_insecure_requests: bool,
    sec_fetch: bool,
}

impl RequestHeaders {
    pub(crate) fn from_policy(policy: &PrivacyPolicy) -> Self {
        Self::from_profile(&FingerprintProfile::from_policy(policy))
    }

    pub(crate) fn from_profile(p: &FingerprintProfile) -> Self {
        let n = &p.network;
        Self {
            user_agent: value(&n.user_agent).and_then(|s| header(s)),
            accept_language: value(&n.accept_language).and_then(|s| header(s)),
            accept_encoding: value(&n.accept_encoding).and_then(|s| header(s)),
            accept: value(&n.accept).cloned(),
            upgrade_insecure_requests: value(&n.upgrade_insecure_requests) == Some(&true),
            sec_fetch: value(&n.sec_fetch) == Some(&true),
        }
    }

    /// The `Accept` value for a request type, from the profile's table.
    pub(crate) fn accept_for(&self, kind: RequestType) -> Option<&str> {
        let t = self.accept.as_ref()?;
        Some(match kind {
            RequestType::Document | RequestType::Subdocument => &t.navigation,
            RequestType::Image => &t.image,
            RequestType::Script => &t.script,
            RequestType::Stylesheet => &t.style,
            RequestType::Font
            | RequestType::Media
            | RequestType::Xhr
            | RequestType::Websocket
            | RequestType::Other => &t.fetch,
        })
    }

    /// The full, ordered header set for one request.
    pub(crate) fn build(
        &self,
        kind: RequestType,
        cookie: Option<&str>,
        meta: Option<FetchMeta>,
    ) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = &self.user_agent {
            h.insert(USER_AGENT, v.clone());
        }
        if let Some(v) = self.accept_for(kind).and_then(header) {
            h.insert(ACCEPT, v);
        }
        if let Some(v) = &self.accept_language {
            h.insert(ACCEPT_LANGUAGE, v.clone());
        }
        if let Some(v) = &self.accept_encoding {
            h.insert(ACCEPT_ENCODING, v.clone());
        }
        if let Some(v) = cookie.and_then(header) {
            h.insert(COOKIE, v);
        }
        let navigation = matches!(kind, RequestType::Document | RequestType::Subdocument);
        if navigation && self.upgrade_insecure_requests {
            h.insert(UPGRADE_INSECURE_REQUESTS, HeaderValue::from_static("1"));
        }
        if let (true, Some(meta)) = (self.sec_fetch, meta) {
            let (dest, mode) = dest_and_mode(kind);
            h.insert(SEC_FETCH_DEST, HeaderValue::from_static(dest));
            h.insert(SEC_FETCH_MODE, HeaderValue::from_static(mode));
            h.insert(SEC_FETCH_SITE, HeaderValue::from_static(meta.site.as_str()));
            if meta.user_activated && kind == RequestType::Document {
                h.insert(SEC_FETCH_USER, HeaderValue::from_static("?1"));
            }
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dawdle_core::fingerprint as fp;
    use dawdle_core::Fingerprint;

    const TYPED: FetchMeta = FetchMeta {
        site: FetchSite::None,
        user_activated: true,
    };
    const PAGE: FetchMeta = FetchMeta {
        site: FetchSite::CrossSite,
        user_activated: false,
    };

    fn names(h: &HeaderMap) -> Vec<&str> {
        h.keys().map(|k| k.as_str()).collect()
    }

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn fetch_site_follows_the_spec() {
        let page = u("https://www.example.com/");
        let same_origin = u("https://www.example.com/a");
        let same_site = u("https://cdn.example.com/a");
        let cross = u("https://tracker.test/a");
        assert_eq!(FetchSite::compute(None, [&cross]), FetchSite::None);
        assert_eq!(
            FetchSite::compute(Some(&page), [&same_origin]),
            FetchSite::SameOrigin
        );
        assert_eq!(
            FetchSite::compute(Some(&page), [&same_site]),
            FetchSite::SameSite
        );
        assert_eq!(
            FetchSite::compute(Some(&page), [&cross]),
            FetchSite::CrossSite
        );
        // http vs https on the same host is a different origin, same site.
        assert_eq!(
            FetchSite::compute(Some(&page), [&u("http://www.example.com/")]),
            FetchSite::SameSite
        );
        // A redirect through another site taints the rest of the chain.
        assert_eq!(
            FetchSite::compute(Some(&page), [&cross, &same_origin]),
            FetchSite::CrossSite
        );
        // Browser-started navigations stay "none" across redirects.
        assert_eq!(FetchSite::compute(None, [&page, &cross]), FetchSite::None);
        // Public-suffix hosts are not one site.
        assert_eq!(
            FetchSite::compute(
                Some(&u("https://a.github.io/")),
                [&u("https://b.github.io/")]
            ),
            FetchSite::CrossSite
        );
    }

    #[test]
    fn dest_and_mode_follow_request_type() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        for (kind, dest, mode) in [
            (RequestType::Subdocument, "iframe", "navigate"),
            (RequestType::Image, "image", "no-cors"),
            (RequestType::Script, "script", "no-cors"),
            (RequestType::Stylesheet, "style", "no-cors"),
            (RequestType::Font, "font", "cors"),
            (RequestType::Xhr, "empty", "cors"),
            (RequestType::Websocket, "websocket", "websocket"),
        ] {
            let m = h.build(kind, None, Some(PAGE));
            assert_eq!(m[SEC_FETCH_DEST], dest, "{kind:?}");
            assert_eq!(m[SEC_FETCH_MODE], mode, "{kind:?}");
            assert_eq!(m[SEC_FETCH_SITE], "cross-site", "{kind:?}");
            assert!(!m.contains_key(SEC_FETCH_USER), "{kind:?}");
        }
        // No metadata, no Sec-Fetch-* (callers that are not page loads).
        let m = h.build(RequestType::Document, None, None);
        assert!(!m.contains_key(SEC_FETCH_SITE));
    }

    #[test]
    fn uniform_values_come_from_the_profile() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        let nav = h.build(RequestType::Document, Some("a=1"), Some(TYPED));
        assert_eq!(
            names(&nav),
            [
                "user-agent",
                "accept",
                "accept-language",
                "accept-encoding",
                "cookie",
                "upgrade-insecure-requests",
                "sec-fetch-dest",
                "sec-fetch-mode",
                "sec-fetch-site",
                "sec-fetch-user"
            ]
        );
        assert_eq!(nav[SEC_FETCH_DEST], "document");
        assert_eq!(nav[SEC_FETCH_MODE], "navigate");
        assert_eq!(nav[SEC_FETCH_SITE], "none");
        assert_eq!(nav[SEC_FETCH_USER], "?1");
        assert_eq!(nav[USER_AGENT], fp::USER_AGENT);
        assert_eq!(nav[ACCEPT], fp::ACCEPT_NAVIGATION);
        assert_eq!(nav[ACCEPT_LANGUAGE], fp::ACCEPT_LANGUAGE);
        assert_eq!(nav[ACCEPT_ENCODING], fp::ACCEPT_ENCODING);
    }

    #[test]
    fn accept_and_uir_follow_request_type() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        for (kind, accept) in [
            (RequestType::Subdocument, fp::ACCEPT_NAVIGATION),
            (RequestType::Image, fp::ACCEPT_IMAGE),
            (RequestType::Script, fp::ACCEPT_SCRIPT),
            (RequestType::Stylesheet, fp::ACCEPT_STYLE),
            (RequestType::Xhr, fp::ACCEPT_FETCH),
            (RequestType::Font, fp::ACCEPT_FETCH),
        ] {
            let m = h.build(kind, None, Some(PAGE));
            assert_eq!(m[ACCEPT], accept, "{kind:?}");
            let nav = matches!(kind, RequestType::Subdocument);
            assert_eq!(m.contains_key(UPGRADE_INSECURE_REQUESTS), nav, "{kind:?}");
            assert!(!m.contains_key(COOKIE));
        }
    }

    #[test]
    fn fingerprint_off_sends_no_overrides() {
        let p = PrivacyPolicy {
            fingerprint: Fingerprint::Off,
            ..Default::default()
        };
        let h = RequestHeaders::from_policy(&p);
        assert!(h.build(RequestType::Document, None, Some(TYPED)).is_empty());
    }

    #[test]
    fn never_sends_tracking_or_hint_headers() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        let m = h.build(RequestType::Document, None, Some(TYPED));
        for n in ["dnt", "sec-gpc", "sec-ch-ua", "referer"] {
            assert!(!m.contains_key(n), "{n}");
        }
    }
}
