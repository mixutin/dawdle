//! User configuration: a TOML file layered over [`PrivacyPolicy::default()`].
//!
//! Omitted keys keep the maximum-privacy default. Unknown keys are errors.
//! Per-site overrides (`[sites."example.com"]`) may only touch a safe subset
//! of settings; `dns`, `proxy`, `https_only`, `fingerprint` and `referrer`
//! are global-only and rejected in site tables.
//!
//! # Host matching
//!
//! Site keys are lowercase hostnames (no scheme, port, path or wildcard):
//! - `"example.com"` matches exactly that host.
//! - `".example.com"` matches `example.com` and every subdomain of it.
//!
//! A suffix key must contain at least two labels (`".com"` is rejected) so a
//! single entry cannot loosen a whole TLD. When several keys match, less
//! specific ones apply first: suffix keys by increasing length, then the
//! exact key last, so the most specific entry wins per field.

use crate::{Dns, Fingerprint, JavaScript, PrivacyPolicy, Proxy, Referrer, SecurityLevel, Storage};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::Path;

/// Maximum config file size accepted by [`Config::load`].
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    TooLarge,
    /// TOML syntax or schema error; the message includes line/column info.
    Parse(String),
    /// Well-formed but semantically invalid (bad site key, invalid policy).
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read config: {e}"),
            Self::TooLarge => write!(f, "config file exceeds {MAX_CONFIG_BYTES} bytes"),
            Self::Parse(m) => write!(f, "config parse error: {m}"),
            Self::Invalid(m) => write!(f, "invalid config: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Global settings: every field optional, layered over the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyPatch {
    javascript: Option<JavaScript>,
    https_only: Option<bool>,
    dns: Option<Dns>,
    proxy: Option<Proxy>,
    storage: Option<Storage>,
    third_party_cookies: Option<bool>,
    third_party_requests: Option<bool>,
    fingerprint: Option<Fingerprint>,
    referrer: Option<Referrer>,
    webrtc: Option<bool>,
    webgl: Option<bool>,
    webgpu: Option<bool>,
    webassembly: Option<bool>,
    device_apis: Option<bool>,
}

impl PolicyPatch {
    fn apply(&self, p: &mut PrivacyPolicy) {
        macro_rules! set {
            ($($f:ident),*) => {$(if let Some(v) = &self.$f { p.$f = v.clone(); })*};
        }
        set!(
            javascript,
            https_only,
            dns,
            proxy,
            storage,
            third_party_cookies,
            third_party_requests,
            fingerprint,
            referrer,
            webrtc,
            webgl,
            webgpu,
            webassembly,
            device_apis
        );
    }
}

/// The safe subset a site may override.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteOverride {
    pub javascript: Option<JavaScript>,
    pub storage: Option<Storage>,
    pub third_party_cookies: Option<bool>,
    pub third_party_requests: Option<bool>,
    pub webgl: Option<bool>,
    pub webassembly: Option<bool>,
}

impl SiteOverride {
    fn apply(&self, p: &mut PrivacyPolicy) {
        if let Some(v) = self.javascript {
            p.javascript = v;
        }
        if let Some(v) = self.storage {
            p.storage = v;
        }
        if let Some(v) = self.third_party_cookies {
            p.third_party_cookies = v;
        }
        if let Some(v) = self.third_party_requests {
            p.third_party_requests = v;
        }
        if let Some(v) = self.webgl {
            p.webgl = v;
        }
        if let Some(v) = self.webassembly {
            p.webassembly = v;
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    /// Base preset; `[policy]` keys are applied on top of it.
    #[serde(default)]
    security_level: Option<SecurityLevel>,
    #[serde(default)]
    policy: PolicyPatch,
    #[serde(default)]
    sites: BTreeMap<String, SiteOverride>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    level: Option<SecurityLevel>,
    global: PolicyPatch,
    sites: BTreeMap<String, SiteOverride>,
}

fn normalize_host(h: &str) -> String {
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn check_site_key(key: &str) -> Result<(), ConfigError> {
    let bad = |why: &str| ConfigError::Invalid(format!("site key '{key}': {why}"));
    if key != key.to_ascii_lowercase() {
        return Err(bad("must be lowercase"));
    }
    match key.strip_prefix('.') {
        Some(rest) => {
            if !valid_hostname(rest) {
                return Err(bad("not a valid hostname"));
            }
            if !rest.contains('.') {
                return Err(bad(
                    "suffix match needs at least two labels (e.g. \".example.com\")",
                ));
            }
        }
        None if !valid_hostname(key) => {
            return Err(bad(
                "not a valid hostname (no scheme, port, path or wildcard)",
            ))
        }
        None => {}
    }
    Ok(())
}

fn suffix_matches(rest: &str, host: &str) -> bool {
    host == rest
        || host
            .strip_suffix(rest)
            .is_some_and(|pre| pre.ends_with('.'))
}

impl Config {
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        if s.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let raw: RawConfig = toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let cfg = Config {
            level: raw.security_level,
            global: raw.policy,
            sites: raw.sites,
        };
        for k in cfg.sites.keys() {
            check_site_key(k)?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read and parse a config file, refusing files over [`MAX_CONFIG_BYTES`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let f = std::fs::File::open(path).map_err(ConfigError::Io)?;
        let mut buf = Vec::new();
        f.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(ConfigError::Io)?;
        if buf.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let s = String::from_utf8(buf)
            .map_err(|_| ConfigError::Parse("file is not valid UTF-8".into()))?;
        Self::from_toml_str(&s)
    }

    /// The security level the file starts from (`Safest` if not set).
    pub fn security_level(&self) -> SecurityLevel {
        self.level.unwrap_or(SecurityLevel::Safest)
    }

    /// Replace the file's base security level (e.g. from a command-line flag).
    pub fn with_security_level(mut self, level: SecurityLevel) -> Result<Self, ConfigError> {
        self.level = Some(level);
        self.validate()?;
        Ok(self)
    }

    /// The global policy (security level plus `[policy]`), with no site applied.
    pub fn global_policy(&self) -> PrivacyPolicy {
        let mut p = PrivacyPolicy::for_level(self.security_level());
        self.global.apply(&mut p);
        p
    }

    /// Validate the global policy and every site's effective policy.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.global_policy()
            .validate()
            .map_err(|e| ConfigError::Invalid(format!("[policy]: {e}")))?;
        for k in self.sites.keys() {
            self.policy_for_key(k)
                .validate()
                .map_err(|e| ConfigError::Invalid(format!("[sites.\"{k}\"]: {e}")))?;
        }
        Ok(())
    }

    /// Effective policy for `host`: the global policy with matching site overrides applied.
    pub fn policy_for(&self, host: &str) -> PrivacyPolicy {
        let host = normalize_host(host);
        let mut p = self.global_policy();
        let mut suffixes: Vec<&String> = self
            .sites
            .keys()
            .filter(|k| {
                k.strip_prefix('.')
                    .is_some_and(|r| suffix_matches(r, &host))
            })
            .collect();
        suffixes.sort_by_key(|k| k.len());
        for k in suffixes {
            self.sites[k].apply(&mut p);
        }
        if let Some(o) = self.sites.get(&host) {
            o.apply(&mut p);
        }
        p
    }

    fn policy_for_key(&self, key: &str) -> PrivacyPolicy {
        let mut p = self.global_policy();
        self.sites[key].apply(&mut p);
        p
    }

    /// Human-readable list of settings that differ from the maximum-privacy
    /// defaults in a way that weakens privacy, for the UI to warn about.
    pub fn loosened(&self) -> Vec<String> {
        let global = loosened_in(&self.global_policy());
        let mut out: Vec<String> = global
            .iter()
            .map(|(f, w)| format!("policy.{f}: {w}"))
            .collect();
        for k in self.sites.keys() {
            // Report only what the site loosens beyond the global policy.
            for (f, w) in loosened_in(&self.policy_for_key(k)) {
                if !global.contains(&(f, w.clone())) {
                    out.push(format!("sites.\"{k}\".{f}: {w}"));
                }
            }
        }
        out
    }
}

fn loosened_in(p: &PrivacyPolicy) -> Vec<(&'static str, String)> {
    let d = PrivacyPolicy::default();
    let mut v = Vec::new();
    let mut note = |field: &'static str, what: String| v.push((field, what));
    if p.javascript != d.javascript {
        note(
            "javascript",
            format!("{:?} (default {:?})", p.javascript, d.javascript),
        );
    }
    if !p.https_only {
        note("https_only", "disabled".into());
    }
    match &p.dns {
        Dns::System => note("dns", "system resolver (no DoH)".into()),
        Dns::Doh { .. } if p.dns != d.dns => note("dns", "custom DoH resolver".into()),
        Dns::Doh { .. } => {}
    }
    if let Proxy::Socks5 { .. } = p.proxy {
        note("proxy", "custom SOCKS5 proxy".into());
    }
    if p.storage != d.storage {
        note(
            "storage",
            format!("{:?} (default {:?})", p.storage, d.storage),
        );
    }
    if p.fingerprint != d.fingerprint {
        note(
            "fingerprint",
            format!("{:?} (default {:?})", p.fingerprint, d.fingerprint),
        );
    }
    if p.referrer != d.referrer {
        note(
            "referrer",
            format!("{:?} (default {:?})", p.referrer, d.referrer),
        );
    }
    for (name, on) in [
        ("third_party_cookies", p.third_party_cookies),
        ("third_party_requests", p.third_party_requests),
        ("webrtc", p.webrtc),
        ("webgl", p.webgl),
        ("webgpu", p.webgpu),
        ("webassembly", p.webassembly),
        ("device_apis", p.device_apis),
    ] {
        if on {
            note(name, "enabled".into());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(s: &str) -> Config {
        Config::from_toml_str(s).unwrap()
    }

    #[test]
    fn empty_file_is_defaults() {
        let c = cfg("");
        assert_eq!(c.policy_for("example.com"), PrivacyPolicy::default());
        assert!(c.loosened().is_empty());
    }

    #[test]
    fn layering_global_then_site() {
        let c = cfg(r#"
            [policy]
            javascript = "allow_list"
            [sites."example.com"]
            javascript = "on"
            webgl = true
        "#);
        let g = c.policy_for("other.org");
        assert_eq!(g.javascript, JavaScript::AllowList);
        assert!(!g.webgl);
        let s = c.policy_for("example.com");
        assert_eq!(s.javascript, JavaScript::On);
        assert!(s.webgl);
        assert!(s.https_only);
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(Config::from_toml_str("[policy]\njavascrpt = \"on\"").is_err());
        assert!(Config::from_toml_str("bogus = 1").is_err());
        assert!(Config::from_toml_str("[sites.\"a.com\"]\nbogus = 1").is_err());
    }

    #[test]
    fn unknown_dns_subfield_rejected() {
        let r = Config::from_toml_str("[policy.dns]\nmode = \"doh\"\nresolver = \"https://a.example/d\"\nbootstrap = [\"9.9.9.9\"]\nextra = 1\n");
        assert!(r.is_err());
    }

    #[test]
    fn forbidden_site_fields_rejected() {
        for f in [
            "https_only = false",
            "fingerprint = \"off\"",
            "referrer = \"same_origin_only\"",
            "proxy = { mode = \"tor\" }",
            "dns = { mode = \"system\" }",
        ] {
            let r = Config::from_toml_str(&format!("[sites.\"a.com\"]\n{f}"));
            assert!(matches!(r, Err(ConfigError::Parse(_))), "{f}");
        }
    }

    #[test]
    fn parse_error_has_line_info() {
        let e = Config::from_toml_str("[policy]\n\nwebgl = maybe\n").unwrap_err();
        assert!(e.to_string().contains("line 3"), "{e}");
    }

    #[test]
    fn host_matching() {
        let c = cfg(r#"
            [sites."example.com"]
            webgl = true
            [sites.".example.org"]
            webassembly = true
            [sites.".a.example.org"]
            webassembly = false
            webgl = true
        "#);
        assert!(c.policy_for("EXAMPLE.com.").webgl);
        assert!(!c.policy_for("www.example.com").webgl);
        assert!(!c.policy_for("notexample.com").webgl);
        assert!(c.policy_for("example.org").webassembly);
        assert!(c.policy_for("x.example.org").webassembly);
        assert!(!c.policy_for("badexample.org").webassembly);
        // More specific suffix wins.
        let p = c.policy_for("b.a.example.org");
        assert!(!p.webassembly && p.webgl);
    }

    #[test]
    fn bad_site_keys_rejected() {
        for k in [
            ".com",
            "https://a.com",
            "a.com:80",
            "*.a.com",
            "A.com",
            "",
            "a..com",
        ] {
            let r = Config::from_toml_str(&format!("[sites.\"{k}\"]\nwebgl = true"));
            assert!(matches!(r, Err(ConfigError::Invalid(_))), "{k}");
        }
    }

    #[test]
    fn invalid_doh_rejected_by_validate() {
        let r = Config::from_toml_str(
            "[policy.dns]\nmode = \"doh\"\nresolver = \"http://x.example/dns\"\nbootstrap = [\"9.9.9.9\"]\n",
        );
        assert!(matches!(r, Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn oversized_input_rejected() {
        let big = format!("# {}\n", "x".repeat(MAX_CONFIG_BYTES as usize));
        assert!(matches!(
            Config::from_toml_str(&big),
            Err(ConfigError::TooLarge)
        ));
        let path = std::env::temp_dir().join(format!("dawdle-cfg-big-{}.toml", std::process::id()));
        std::fs::write(&path, &big).unwrap();
        let r = Config::load(&path);
        std::fs::remove_file(&path).ok();
        assert!(matches!(r, Err(ConfigError::TooLarge)));
    }

    #[test]
    fn load_reads_file() {
        let path = std::env::temp_dir().join(format!("dawdle-cfg-ok-{}.toml", std::process::id()));
        std::fs::write(&path, "[policy]\nwebgl = true\n").unwrap();
        let r = Config::load(&path);
        std::fs::remove_file(&path).ok();
        assert!(r.unwrap().policy_for("a.com").webgl);
        assert!(matches!(
            Config::load("/nonexistent/dawdle.toml"),
            Err(ConfigError::Io(_))
        ));
    }

    #[test]
    fn loosened_lists_changes() {
        let c = cfg(r#"
            [policy]
            javascript = "allow_list"
            dns = { mode = "system" }
            [sites."example.com"]
            javascript = "allow_list"
            webgl = true
            storage = "ephemeral_per_tab"
        "#);
        let l = c.loosened();
        assert_eq!(
            l,
            vec![
                "policy.javascript: AllowList (default Off)".to_string(),
                "policy.dns: system resolver (no DoH)".to_string(),
                "sites.\"example.com\".webgl: enabled".to_string(),
            ]
        );
    }

    #[test]
    fn security_level_is_the_base_for_policy_and_sites() {
        let c = Config::from_toml_str(
            r#"
            security_level = "standard"
            [policy]
            webassembly = false
            [sites."bank.example"]
            javascript = "off"
            "#,
        )
        .unwrap();
        assert_eq!(c.security_level(), SecurityLevel::Standard);
        let g = c.global_policy();
        assert_eq!(g.javascript, JavaScript::On);
        assert!(!g.webassembly);
        assert_eq!(c.policy_for("bank.example").javascript, JavaScript::Off);
        // Standard turns on JavaScript and WebAssembly, so it is reported as loosened.
        assert!(c
            .loosened()
            .iter()
            .any(|w| w.starts_with("policy.javascript")));
    }

    #[test]
    fn security_level_defaults_to_safest_and_can_be_replaced() {
        let c = Config::from_toml_str("").unwrap();
        assert_eq!(c.security_level(), SecurityLevel::Safest);
        assert_eq!(c.global_policy(), PrivacyPolicy::default());
        let c = c.with_security_level(SecurityLevel::Safer).unwrap();
        assert_eq!(c.global_policy().javascript, JavaScript::AllowList);
        assert!(Config::from_toml_str("security_level = \"paranoid\"").is_err());
    }
}
