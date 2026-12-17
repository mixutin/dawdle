//! Request blocking for Dawdle: third-party default-deny plus caller-supplied filter lists.
//!
//! Fails closed: anything that cannot be parsed or classified is blocked.

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use dawdle_core::PrivacyPolicy;
use std::collections::HashSet;
use std::fmt;
use url::{Host, Url};

/// Tiny ruleset for tests and examples only; real lists come from the caller.
pub const TEST_RULES: &str = "||tracker.example^\n/ads/banner.\n";

/// Kind of resource being requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestType {
    Document,
    Subdocument,
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    Xhr,
    Websocket,
    Other,
}

impl RequestType {
    fn as_adblock(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Subdocument => "subdocument",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Media => "media",
            Self::Xhr => "xmlhttprequest",
            Self::Websocket => "websocket",
            Self::Other => "other",
        }
    }
}

/// Why a request was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    /// A URL failed to parse or has no usable host (fail closed).
    InvalidUrl,
    /// Scheme other than http(s)/ws(s).
    UnsupportedScheme,
    /// Different registrable site than the source page.
    ThirdParty,
    /// Non-navigation request with no source page (fail closed).
    MissingSource,
    /// Matched a rule from a supplied filter list.
    FilterList,
}

impl fmt::Display for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid url",
            Self::UnsupportedScheme => "unsupported scheme",
            Self::ThirdParty => "third-party request",
            Self::MissingSource => "missing source page",
            Self::FilterList => "matched filter list rule",
        })
    }
}

/// Outcome of [`Filter::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block { reason: BlockReason },
}

impl Decision {
    /// True if the request must not be sent.
    pub fn is_blocked(&self) -> bool {
        matches!(self, Decision::Block { .. })
    }
}

/// Explicit per-site exceptions to third-party blocking.
#[derive(Debug, Clone, Default)]
pub struct AllowList {
    pairs: HashSet<(String, String)>,
}

impl AllowList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Let pages on `source_site` load third-party content from `request_site`.
    /// Returns false (and adds nothing) if either is not a valid host.
    pub fn allow(&mut self, source_site: &str, request_site: &str) -> bool {
        match (site_of_host(source_site), site_of_host(request_site)) {
            (Some(s), Some(r)) => {
                self.pairs.insert((s, r));
                true
            }
            _ => false,
        }
    }

    fn contains(&self, source: &str, request: &str) -> bool {
        self.pairs
            .contains(&(source.to_owned(), request.to_owned()))
    }
}

/// Request filter: third-party blocking, an allow list, and filter-list rules.
pub struct Filter {
    engine: Engine,
    block_third_party: bool,
    allow: AllowList,
}

impl Filter {
    /// Build from filter-list text (Adblock Plus syntax); bad rules are skipped.
    pub fn new(rules: &str) -> Self {
        let mut set = FilterSet::new(false);
        set.add_filter_list(rules.to_owned(), ParseOptions::default());
        Self {
            engine: Engine::new_with_filter_set(set),
            block_third_party: true,
            allow: AllowList::new(),
        }
    }

    /// Like [`Filter::new`]; third-party blocking follows `policy.third_party_requests`.
    pub fn from_policy(policy: &PrivacyPolicy, rules: &str, allow: AllowList) -> Self {
        let mut f = Self::new(rules);
        f.block_third_party = !policy.third_party_requests;
        f.allow = allow;
        f
    }

    /// Replace the allow list.
    pub fn with_allow_list(mut self, allow: AllowList) -> Self {
        self.allow = allow;
        self
    }

    /// Decide whether a request may be sent; `source` is the page URL (required unless `kind` is `Document`).
    pub fn check(&self, request: &str, source: Option<&str>, kind: RequestType) -> Decision {
        let block = |reason| Decision::Block { reason };
        let Some(req_url) = parse_supported(request) else {
            return block(unsupported_or_invalid(request));
        };
        let source_url = match source {
            Some(s) => match parse_supported(s) {
                Some(u) => Some(u),
                None => return block(unsupported_or_invalid(s)),
            },
            None => None,
        };
        let Some(req_site) = url_site(&req_url) else {
            return block(BlockReason::InvalidUrl);
        };

        // Only top-level navigations may omit the source; anything else without one is blocked.
        if source_url.is_none() && kind != RequestType::Document {
            return block(BlockReason::MissingSource);
        }
        // Top-level navigations are not third-party.
        if let (Some(src), false) = (&source_url, kind == RequestType::Document) {
            let Some(src_site) = url_site(src) else {
                return block(BlockReason::InvalidUrl);
            };
            if self.block_third_party
                && src_site != req_site
                && !self.allow.contains(&src_site, &req_site)
            {
                return block(BlockReason::ThirdParty);
            }
        }

        let source_str = source_url.as_ref().map_or("", |u| u.as_str());
        let Ok(req) = Request::new(req_url.as_str(), source_str, kind.as_adblock(), "GET") else {
            return block(BlockReason::InvalidUrl);
        };
        if self.engine.check_network_request(&req).should_block() {
            return block(BlockReason::FilterList);
        }
        Decision::Allow
    }
}

fn parse_supported(s: &str) -> Option<Url> {
    let u = Url::parse(s).ok()?;
    matches!(u.scheme(), "http" | "https" | "ws" | "wss").then_some(u)
}

fn unsupported_or_invalid(s: &str) -> BlockReason {
    match Url::parse(s) {
        Ok(_) => BlockReason::UnsupportedScheme,
        Err(_) => BlockReason::InvalidUrl,
    }
}

fn url_site(u: &Url) -> Option<String> {
    match u.host()? {
        Host::Domain(d) => site_of_host(d),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// Registrable domain (public suffix list), or the host itself when none exists.
fn site_of_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let reg = psl::domain_str(&host).unwrap_or(&host);
    Some(reg.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequestType::*;

    const PAGE: &str = "https://www.news.example.com/story";

    fn reason(d: Decision) -> BlockReason {
        match d {
            Decision::Block { reason } => reason,
            Decision::Allow => panic!("expected block"),
        }
    }

    #[test]
    fn third_party_blocked_by_default() {
        let f = Filter::new("");
        let d = f.check("https://cdn.other.net/a.js", Some(PAGE), Script);
        assert_eq!(reason(d), BlockReason::ThirdParty);
    }

    #[test]
    fn first_party_allowed_across_subdomains() {
        let f = Filter::new("");
        let d = f.check("https://static.example.com/a.css", Some(PAGE), Stylesheet);
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn multi_label_suffix_is_not_first_party() {
        let f = Filter::new("");
        let d = f.check("https://b.co.uk/x", Some("https://a.co.uk/"), Image);
        assert_eq!(reason(d), BlockReason::ThirdParty);
    }

    #[test]
    fn navigation_is_not_third_party_and_sourceless_subresources_fail_closed() {
        let f = Filter::new("");
        assert_eq!(
            f.check("https://other.net/", Some(PAGE), Document),
            Decision::Allow
        );
        assert_eq!(
            f.check("https://other.net/", None, Document),
            Decision::Allow
        );
        let d = f.check("https://example.com/a.js", None, Script);
        assert_eq!(reason(d), BlockReason::MissingSource);
    }

    #[test]
    fn allow_list_overrides() {
        let mut allow = AllowList::new();
        assert!(allow.allow("example.com", "other.net"));
        let f = Filter::new("").with_allow_list(allow);
        assert_eq!(
            f.check("https://cdn.other.net/a.js", Some(PAGE), Script),
            Decision::Allow
        );
        let d = f.check("https://cdn.third.org/a.js", Some(PAGE), Script);
        assert_eq!(reason(d), BlockReason::ThirdParty);
        let d = f.check(
            "https://cdn.other.net/a.js",
            Some("https://elsewhere.org/"),
            Script,
        );
        assert!(d.is_blocked());
    }

    #[test]
    fn allow_list_does_not_bypass_filter_rules() {
        let mut allow = AllowList::new();
        allow.allow("example.com", "tracker.example");
        let f = Filter::new(TEST_RULES).with_allow_list(allow);
        let d = f.check("https://tracker.example/p.js", Some(PAGE), Script);
        assert_eq!(reason(d), BlockReason::FilterList);
    }

    #[test]
    fn filter_list_rule_blocks_first_party() {
        let f = Filter::new(TEST_RULES);
        let d = f.check("https://www.example.com/ads/banner.png", Some(PAGE), Image);
        assert_eq!(reason(d), BlockReason::FilterList);
    }

    #[test]
    fn policy_can_loosen_third_party() {
        let policy = PrivacyPolicy {
            third_party_requests: true,
            ..Default::default()
        };
        let f = Filter::from_policy(&policy, "", AllowList::new());
        assert_eq!(
            f.check("https://other.net/a.png", Some(PAGE), Image),
            Decision::Allow
        );
        let strict = Filter::from_policy(&PrivacyPolicy::default(), "", AllowList::new());
        assert!(strict
            .check("https://other.net/a.png", Some(PAGE), Image)
            .is_blocked());
    }

    #[test]
    fn allowing_third_party_cookies_does_not_loosen_request_blocking() {
        let policy = PrivacyPolicy {
            third_party_cookies: true,
            ..Default::default()
        };
        let f = Filter::from_policy(&policy, "", AllowList::new());
        assert!(f
            .check("https://other.net/a.png", Some(PAGE), Image)
            .is_blocked());
    }

    #[test]
    fn malformed_rules_do_not_panic() {
        let junk = "||\n@@\n$$$\n/(unclosed/$script\n##\n\u{0}\u{ffff}\n||a.com^$bogus=1\n";
        let f = Filter::new(junk);
        let _ = f.check("https://example.com/", Some(PAGE), Other);
    }

    #[test]
    fn unparsable_urls_fail_closed() {
        let f = Filter::new("");
        for bad in ["", "not a url", "http://", "https://exa mple.com/"] {
            assert_eq!(
                reason(f.check(bad, Some(PAGE), Image)),
                BlockReason::InvalidUrl,
                "{bad}"
            );
            assert!(
                f.check("https://example.com/", Some(bad), Image)
                    .is_blocked(),
                "{bad}"
            );
        }
        let d = f.check("data:text/plain,hi", Some(PAGE), Image);
        assert_eq!(reason(d), BlockReason::UnsupportedScheme);
    }
}
