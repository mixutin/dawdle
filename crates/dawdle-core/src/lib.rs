//! Privacy policy model for Dawdle.
//!
//! This crate only *describes* policy. Enforcement belongs in the shell and
//! engine integration. `PrivacyPolicy::default()` is the maximum-privacy
//! profile: users may loosen settings, but nothing is looser out of the box.

pub mod config;
pub use config::{Config, ConfigError, SiteOverride};

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub mod fingerprint;
pub mod letterbox;
pub use fingerprint::FingerprintProfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaScript {
    Off,
    AllowList,
    On,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum Dns {
    /// DNS-over-HTTPS only; never fall back to the system resolver.
    Doh {
        resolver: String,
        /// IPs used to reach the DoH server itself, so resolving its hostname never needs DNS.
        bootstrap: Vec<IpAddr>,
    },
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    EphemeralPerTab,
    EphemeralPerSession,
    Persistent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fingerprint {
    /// Every user presents identical values.
    Uniform,
    /// Values are randomized per session.
    Randomize,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Referrer {
    None,
    SameOriginOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum Proxy {
    Direct,
    Tor,
    Socks5 { addr: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    pub javascript: JavaScript,
    pub https_only: bool,
    pub dns: Dns,
    pub proxy: Proxy,
    pub storage: Storage,
    pub third_party_cookies: bool,
    /// Allow subresource requests to other registrable sites (default: blocked).
    pub third_party_requests: bool,
    pub fingerprint: Fingerprint,
    pub referrer: Referrer,
    pub webrtc: bool,
    pub webgl: bool,
    pub webgpu: bool,
    pub webassembly: bool,
    pub device_apis: bool,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            javascript: JavaScript::Off,
            https_only: true,
            // Placeholder default; must stay user-configurable.
            dns: Dns::Doh {
                resolver: "https://dns.quad9.net/dns-query".into(),
                bootstrap: vec![
                    IpAddr::from([9, 9, 9, 9]),
                    IpAddr::from([149, 112, 112, 112]),
                ],
            },
            // Tor routing is not implemented yet, so the default stays Direct.
            proxy: Proxy::Direct,
            storage: Storage::EphemeralPerTab,
            third_party_cookies: false,
            third_party_requests: false,
            fingerprint: Fingerprint::Uniform,
            referrer: Referrer::None,
            webrtc: false,
            webgl: false,
            webgpu: false,
            webassembly: false,
            device_apis: false,
        }
    }
}

impl PrivacyPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if let Dns::Doh {
            resolver,
            bootstrap,
        } = &self.dns
        {
            if !resolver.starts_with("https://") {
                return Err(format!(
                    "DoH resolver must be an https:// URL, got '{resolver}'"
                ));
            }
            if bootstrap.is_empty() {
                return Err("DoH needs at least one bootstrap IP for the resolver".into());
            }
        }
        if let Proxy::Socks5 { addr } = &self.proxy {
            if addr.trim().is_empty() {
                return Err("SOCKS5 proxy address must not be empty".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_maximally_private() {
        let p = PrivacyPolicy::default();
        assert_eq!(p.javascript, JavaScript::Off);
        assert!(p.https_only);
        assert!(!p.webrtc && !p.webgl && !p.webgpu && !p.webassembly && !p.device_apis);
        assert!(!p.third_party_cookies && !p.third_party_requests);
        assert_eq!(p.storage, Storage::EphemeralPerTab);
        assert_eq!(p.referrer, Referrer::None);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn json_roundtrip() {
        let p = PrivacyPolicy::default();
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<PrivacyPolicy>(&s).unwrap(), p);
    }

    #[test]
    fn rejects_plain_http_doh() {
        let p = PrivacyPolicy {
            dns: Dns::Doh {
                resolver: "http://example.com/dns".into(),
                bootstrap: vec![IpAddr::from([9, 9, 9, 9])],
            },
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_doh_without_bootstrap() {
        let p = PrivacyPolicy {
            dns: Dns::Doh {
                resolver: "https://dns.example/dns-query".into(),
                bootstrap: vec![],
            },
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }
}
