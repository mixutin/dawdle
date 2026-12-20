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

/// Preset bundles of the settings that trade compatibility for attack surface,
/// in the spirit of Tor Browser's and Mullvad Browser's security levels.
/// Everything else (HTTPS-only, DoH, ephemeral storage, third-party blocking,
/// uniform fingerprint, no referrer) is the same at every level, so the level
/// is the only fingerprint-relevant choice and splits users into at most
/// three groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// JavaScript and WebAssembly on. Most compatible.
    Standard,
    /// JavaScript only on sites the user allows; no WebAssembly.
    Safer,
    /// No JavaScript or WebAssembly. Equals `PrivacyPolicy::default()`.
    Safest,
}

impl SecurityLevel {
    pub const ALL: [SecurityLevel; 3] = [Self::Standard, Self::Safer, Self::Safest];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.name() == s)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Safer => "safer",
            Self::Safest => "safest",
        }
    }
}

impl PrivacyPolicy {
    /// The policy for a security level. WebGL, WebGPU, WebRTC and device APIs
    /// stay off at every level: no uniform version of them is designed yet
    /// (docs/FINGERPRINTING.md 3.4, 3.9).
    pub fn for_level(level: SecurityLevel) -> Self {
        let mut p = Self::default();
        match level {
            SecurityLevel::Safest => {}
            SecurityLevel::Safer => p.javascript = JavaScript::AllowList,
            SecurityLevel::Standard => {
                p.javascript = JavaScript::On;
                p.webassembly = true;
            }
        }
        p
    }

    /// The level whose settings this policy has, if any. Policies with
    /// individually changed settings match no level.
    pub fn security_level(&self) -> Option<SecurityLevel> {
        SecurityLevel::ALL.into_iter().find(|l| {
            let preset = Self::for_level(*l);
            self.javascript == preset.javascript
                && self.webassembly == preset.webassembly
                && self.webgl == preset.webgl
                && self.webgpu == preset.webgpu
                && self.webrtc == preset.webrtc
                && self.device_apis == preset.device_apis
        })
    }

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
    fn default_is_the_safest_level() {
        assert_eq!(
            PrivacyPolicy::for_level(SecurityLevel::Safest),
            PrivacyPolicy::default()
        );
        assert_eq!(
            PrivacyPolicy::default().security_level(),
            Some(SecurityLevel::Safest)
        );
    }

    #[test]
    fn levels_round_trip_and_differ_only_in_surface_settings() {
        for l in SecurityLevel::ALL {
            let p = PrivacyPolicy::for_level(l);
            assert_eq!(p.security_level(), Some(l));
            assert_eq!(SecurityLevel::parse(l.name()), Some(l));
            assert!(p.validate().is_ok());
            // Network, storage and fingerprint settings never change with the level.
            let d = PrivacyPolicy::default();
            assert_eq!(
                (
                    p.https_only,
                    &p.dns,
                    &p.proxy,
                    p.storage,
                    p.fingerprint,
                    p.referrer
                ),
                (
                    d.https_only,
                    &d.dns,
                    &d.proxy,
                    d.storage,
                    d.fingerprint,
                    d.referrer
                )
            );
            assert!(!p.third_party_cookies && !p.third_party_requests);
            assert!(!p.webgl && !p.webgpu && !p.webrtc && !p.device_apis);
        }
        let std = PrivacyPolicy::for_level(SecurityLevel::Standard);
        assert_eq!(std.javascript, JavaScript::On);
        let safer = PrivacyPolicy::for_level(SecurityLevel::Safer);
        assert_eq!(safer.javascript, JavaScript::AllowList);
        assert!(!safer.webassembly);
        let custom = PrivacyPolicy { webgl: true, ..std };
        assert_eq!(custom.security_level(), None);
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
