//! Pinned TLS client configuration (docs/FINGERPRINTING.md section 2.4).
//!
//! rustls' default provider lists cipher suites and key-exchange groups in an
//! order chosen by the rustls version (and, for some providers, by CPU
//! features). Here every list is spelled out so the ClientHello is identical
//! for every user and only changes when this file does. The JA4/JA3N test
//! below fails on any unintended change; record new values in
//! docs/TLS_FINGERPRINT.md when changing it on purpose.
//!
//! rustls shuffles the order of most extensions per connection (as Chromium
//! does) and has no switch for it, so plain JA3 differs per connection. JA4
//! and JA3N sort extensions and are stable; they are what we pin.

use super::Error;
use rustls::crypto::aws_lc_rs::{self as provider, cipher_suite as cs, kx_group as kx};
use rustls::crypto::CryptoProvider;
use rustls_platform_verifier::BuilderVerifierExt;
use std::sync::Arc;

/// Firefox's preference order: AES-128-GCM, ChaCha20, AES-256-GCM, ECDSA before RSA.
/// Fixed, so hardware AES support is not visible in the ClientHello.
const CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    cs::TLS13_AES_128_GCM_SHA256,
    cs::TLS13_CHACHA20_POLY1305_SHA256,
    cs::TLS13_AES_256_GCM_SHA384,
    cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// Hybrid post-quantum first (as current Firefox and Chromium do), then classical.
const KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] =
    &[kx::X25519MLKEM768, kx::X25519, kx::SECP256R1, kx::SECP384R1];

const VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// ALPN in this order; `h3` is never offered (section 2.5).
const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: CIPHER_SUITES.to_vec(),
        kx_groups: KX_GROUPS.to_vec(),
        ..provider::default_provider()
    }
}

/// A fresh config, so each client (one per tab) has its own session-ticket
/// store and resumption cannot link tabs. 0-RTT stays off.
pub(crate) fn client_config() -> Result<rustls::ClientConfig, Error> {
    let tls_err = |e: rustls::Error| Error::Config(format!("TLS: {e}"));
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(VERSIONS)
        .map_err(tls_err)?
        .with_platform_verifier()
        .map_err(tls_err)?
        .with_no_client_auth();
    cfg.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// HTTP/2 flow-control values, fixed rather than left to hyper's defaults
/// (section 2.5). Firefox's values: 128 KiB stream window, 12 MiB connection
/// window, 16 KiB frames. Adaptive windows stay off, since they would make the
/// WINDOW_UPDATE pattern depend on measured bandwidth.
pub(crate) const H2_STREAM_WINDOW: u32 = 131_072;
pub(crate) const H2_CONNECTION_WINDOW: u32 = 12_582_912;
pub(crate) const H2_MAX_FRAME: u32 = 16_384;

pub(crate) fn h2_settings(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    b.http2_initial_stream_window_size(H2_STREAM_WINDOW)
        .http2_initial_connection_window_size(H2_CONNECTION_WINDOW)
        .http2_max_frame_size(H2_MAX_FRAME)
        .http2_adaptive_window(false)
}

#[cfg(test)]
pub(crate) mod hello {
    //! Minimal ClientHello parser for fingerprint tests (JA3N string and JA4).

    fn u16_at(b: &[u8], i: usize) -> u16 {
        u16::from_be_bytes([b[i], b[i + 1]])
    }

    fn is_grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
    }

    #[derive(Debug, Default)]
    pub struct Hello {
        pub version: u16,
        pub ciphers: Vec<u16>,
        pub extensions: Vec<u16>,
        pub groups: Vec<u16>,
        pub point_formats: Vec<u8>,
        pub sig_algs: Vec<u16>,
        pub alpn: Vec<String>,
        pub versions: Vec<u16>,
        pub sni: bool,
    }

    /// `rec` is the raw TLS record carrying the ClientHello.
    pub fn parse(rec: &[u8]) -> Hello {
        assert_eq!(rec[0], 0x16, "not a handshake record");
        let hs = &rec[5..];
        assert_eq!(hs[0], 0x01, "not a ClientHello");
        let b = &hs[4..];
        let mut h = Hello {
            version: u16_at(b, 0),
            ..Default::default()
        };
        let mut p = 2 + 32;
        p += 1 + b[p] as usize; // session id
        let n = u16_at(b, p) as usize;
        h.ciphers = (0..n / 2).map(|i| u16_at(b, p + 2 + 2 * i)).collect();
        p += 2 + n;
        p += 1 + b[p] as usize; // compression methods
        let end = p + 2 + u16_at(b, p) as usize;
        p += 2;
        while p < end {
            let (t, len) = (u16_at(b, p), u16_at(b, p + 2) as usize);
            let d = &b[p + 4..p + 4 + len];
            h.extensions.push(t);
            let list16 = |d: &[u8], skip: usize| -> Vec<u16> {
                (skip..d.len()).step_by(2).map(|i| u16_at(d, i)).collect()
            };
            match t {
                0x0000 => h.sni = true,
                0x000a => h.groups = list16(d, 2),
                0x000b => h.point_formats = d[1..].to_vec(),
                0x000d => h.sig_algs = list16(d, 2),
                0x0010 => {
                    let mut i = 2;
                    while i < d.len() {
                        let l = d[i] as usize;
                        h.alpn
                            .push(String::from_utf8_lossy(&d[i + 1..i + 1 + l]).into_owned());
                        i += 1 + l;
                    }
                }
                0x002b => h.versions = d[1..].chunks(2).map(|c| u16_at(c, 0)).collect(),
                _ => {}
            }
            p += 4 + len;
        }
        h
    }

    fn join<T: ToString>(v: impl IntoIterator<Item = T>, sep: &str) -> String {
        v.into_iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(sep)
    }

    impl Hello {
        /// JA3N: JA3 with extensions sorted, stable under extension shuffling.
        pub fn ja3n(&self) -> String {
            let mut s = Hello {
                extensions: self.extensions.clone(),
                ..Default::default()
            };
            s.extensions.sort_unstable();
            format!(
                "{},{},{},{},{}",
                self.version,
                join(self.ciphers.iter().filter(|x| !is_grease(**x)), "-"),
                join(s.extensions.iter().filter(|x| !is_grease(**x)), "-"),
                join(self.groups.iter().filter(|x| !is_grease(**x)), "-"),
                join(&self.point_formats, "-")
            )
        }

        /// JA4 (FoxIO spec): `t13d<ciphers><exts><alpn>_<hash>_<hash>`.
        pub fn ja4(&self) -> String {
            let hex4 = |v: &u16| format!("{v:04x}");
            let sha12 = |s: &str| {
                let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
                join(d.as_ref()[..6].iter().map(|b| format!("{b:02x}")), "")
            };
            let ciphers: Vec<u16> = self
                .ciphers
                .iter()
                .copied()
                .filter(|c| !is_grease(*c))
                .collect();
            let exts: Vec<u16> = self
                .extensions
                .iter()
                .copied()
                .filter(|e| !is_grease(*e))
                .collect();
            let ver = match self
                .versions
                .iter()
                .copied()
                .filter(|v| !is_grease(*v))
                .max()
            {
                Some(0x0304) => "13",
                Some(0x0303) | None => "12",
                Some(_) => "00",
            };
            let alpn = self.alpn.first().map_or("00".to_string(), |a| {
                let c: Vec<char> = a.chars().collect();
                format!("{}{}", c[0], c[c.len() - 1])
            });
            let mut sc = ciphers.clone();
            sc.sort_unstable();
            let mut se: Vec<u16> = exts
                .iter()
                .copied()
                .filter(|e| *e != 0x0000 && *e != 0x0010)
                .collect();
            se.sort_unstable();
            let mut b = join(se.iter().map(hex4), ",");
            if !self.sig_algs.is_empty() {
                b = format!("{b}_{}", join(self.sig_algs.iter().map(hex4), ","));
            }
            format!(
                "t{ver}{}{:02}{:02}{alpn}_{}_{}",
                if self.sni { 'd' } else { 'i' },
                ciphers.len().min(99),
                exts.len().min(99),
                sha12(&join(sc.iter().map(hex4), ",")),
                sha12(&b),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fetcher, PrivacyPolicy};
    use dawdle_core::Dns;
    use std::io::Read;

    /// Captures the first TLS record a `Fetcher` sends to `https://localhost`.
    async fn capture_client_hello() -> Vec<u8> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            let len = u16::from_be_bytes([head[3], head[4]]) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            [head.to_vec(), body].concat()
        });
        let p = PrivacyPolicy {
            dns: Dns::System,
            ..Default::default()
        };
        let f = Fetcher::new(&p).unwrap();
        let url = format!("https://localhost:{port}/");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), f.fetch(&url)).await;
        srv.join().unwrap()
    }

    #[test]
    fn config_has_pinned_lists() {
        let c = client_config().unwrap();
        assert_eq!(c.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(!c.enable_early_data);
        let names: Vec<_> = c
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            names,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp384r1
            ]
        );
    }

    /// Regression test for the wire fingerprint. If this fails after a
    /// dependency update, the ClientHello changed: decide whether that is
    /// acceptable, then update these values and docs/TLS_FINGERPRINT.md.
    #[tokio::test]
    async fn client_hello_fingerprint_is_pinned() {
        let h = hello::parse(&capture_client_hello().await);
        assert_eq!(
            h.ciphers,
            [0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0x00ff]
        );
        assert_eq!(h.groups, [0x11ec, 0x001d, 0x0017, 0x0018]);
        assert_eq!(h.alpn, ["h2", "http/1.1"]);
        assert_eq!(h.versions, [0x0304, 0x0303]);
        assert!(h.sni);
        assert_eq!(h.ja3n(), JA3N);
        assert_eq!(h.ja4(), JA4);
    }

    /// Two ClientHellos from fresh tabs are identical up to extension order.
    #[tokio::test]
    async fn client_hello_is_stable_across_tabs() {
        let a = hello::parse(&capture_client_hello().await);
        let b = hello::parse(&capture_client_hello().await);
        assert_eq!(a.ja3n(), b.ja3n());
        assert_eq!(a.ja4(), b.ja4());
        assert_eq!(a.sig_algs, b.sig_algs);
    }

    const JA3N: &str = "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-255,0-5-10-11-13-16-23-35-43-45-51,4588-29-23-24,0";
    const JA4: &str = "t13d1011h2_61a7ad8aa9b6_0d308c48d2a3";

    /// Pins the SETTINGS frame and the connection WINDOW_UPDATE the client
    /// sends. Uses h2c prior knowledge so no TLS server is needed; the h2
    /// settings are the same ones the real client applies.
    #[tokio::test]
    async fn h2_settings_are_pinned() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut preface = [0u8; 24];
            s.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            let mut frames = Vec::new();
            for _ in 0..2 {
                let mut h = [0u8; 9];
                s.read_exact(&mut h).unwrap();
                let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).unwrap();
                frames.push((h[3], body));
            }
            frames
        });
        let c = h2_settings(reqwest::Client::builder().http2_prior_knowledge())
            .build()
            .unwrap();
        let url = format!("http://127.0.0.1:{port}/");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), c.get(url).send()).await;
        let frames = srv.join().unwrap();
        let (kind, settings) = &frames[0];
        assert_eq!(*kind, 0x4, "first frame is SETTINGS");
        let pairs: Vec<(u16, u32)> = settings
            .chunks(6)
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect();
        assert_eq!(pairs, H2_SETTINGS);
        let (kind, wu) = &frames[1];
        assert_eq!(*kind, 0x8, "then WINDOW_UPDATE");
        let inc = u32::from_be_bytes([wu[0], wu[1], wu[2], wu[3]]) & 0x7fff_ffff;
        assert_eq!(inc, H2_CONNECTION_WINDOW - 65_535);
    }

    /// ENABLE_PUSH=0, INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE (hyper default).
    const H2_SETTINGS: &[(u16, u32)] = &[(2, 0), (4, 131_072), (5, 16_384), (6, 16_384)];
}
