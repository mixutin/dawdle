//! Request headers derived from [`FingerprintProfile`], so `dawdle-net` has no
//! fingerprint constants of its own (docs/FINGERPRINTING.md section 2.3).
//!
//! Every request is built from one ordered list. hyper appends `host` itself
//! (last on HTTP/1.1), so the order below is Firefox's minus `Host` and
//! `Connection`: user-agent, accept, accept-language, accept-encoding, cookie,
//! upgrade-insecure-requests.

use dawdle_core::fingerprint::{AcceptTable, FingerprintProfile, ProfileValue};
use dawdle_core::PrivacyPolicy;
use dawdle_filter::RequestType;
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, COOKIE,
    UPGRADE_INSECURE_REQUESTS, USER_AGENT,
};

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
    pub(crate) fn build(&self, kind: RequestType, cookie: Option<&str>) -> HeaderMap {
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
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dawdle_core::fingerprint as fp;
    use dawdle_core::Fingerprint;

    fn names(h: &HeaderMap) -> Vec<&str> {
        h.keys().map(|k| k.as_str()).collect()
    }

    #[test]
    fn uniform_values_come_from_the_profile() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        let nav = h.build(RequestType::Document, Some("a=1"));
        assert_eq!(
            names(&nav),
            [
                "user-agent",
                "accept",
                "accept-language",
                "accept-encoding",
                "cookie",
                "upgrade-insecure-requests"
            ]
        );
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
            let m = h.build(kind, None);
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
        assert!(h.build(RequestType::Document, None).is_empty());
    }

    #[test]
    fn never_sends_tracking_or_hint_headers() {
        let h = RequestHeaders::from_policy(&PrivacyPolicy::default());
        let m = h.build(RequestType::Document, None);
        for n in ["dnt", "sec-gpc", "sec-ch-ua", "referer"] {
            assert!(!m.contains_key(n), "{n}");
        }
    }
}
