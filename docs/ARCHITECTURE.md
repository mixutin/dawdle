# Architecture

Dawdle is a Rust browser shell around an embedded engine. We write the shell, network stack, and privacy layer; we do not write a web engine from scratch.

## Layers

```
dawdle-shell      window, tabs, UI, per-tab ephemeral sessions
   |
dawdle-core       PrivacyPolicy: the single source of truth for what is allowed
   |
dawdle-net        HTTPS-only fetcher + DoH resolver (done); Tor via arti (planned)
(planned) dawdle-filter   request blocking (adblock-rs)
(planned) dawdle-engine   engine adapter (Servo first), with fingerprint hardening
```

## Principles

1. **Policy is data.** Every privacy decision reads from `PrivacyPolicy`. Features are denied unless the policy allows them.
2. **Strictest by default.** `PrivacyPolicy::default()` is the maximum-privacy profile. Loosening is an explicit user action.
3. **No telemetry code.** Not disabled, absent.
4. **Small trusted surface.** Prefer fewer dependencies; audit what we add.
5. **Be honest about limits.** A young engine lacks Chromium's sandboxing and years of fuzzing. Docs must say so (see the threat model).

## Open questions

- Servo embedding API stability and which version to pin.
- JavaScript engine: none by default; if enabled, which one and how sandboxed.
- Where fingerprint resistance can be enforced (shell vs engine patches).
- Fingerprint resistance specification: [FINGERPRINTING.md](FINGERPRINTING.md).

## dawdle-net notes

- **HTTPS-only** is checked before any I/O and again on every redirect, so a redirect cannot downgrade to http.
- **DoH, no fallback.** Names resolve through the policy's DoH server, reached via pinned bootstrap IPs so resolving the resolver needs no DNS. If DoH fails the fetch fails; it never uses the system resolver.
- **Hand-rolled DNS codec** (`dns.rs`, ~100 lines) instead of a DNS crate, to keep the trusted surface small. It only builds A/AAAA queries and reads A/AAAA answers, is fully bounds-checked, and is tested against truncated and random input. Worth an independent review or fuzzing.
- **Proxy:** `Direct` ignores `HTTP(S)_PROXY` env vars. `Socks5` uses `socks5h`, so the proxy resolves names and DoH is skipped (otherwise DNS would leak around the proxy). `Tor` returns `Unsupported` until implemented.
- **Uniform headers:** fixed User-Agent and Accept-Language, no Referer. Cookies are not stored.
- Not done yet: DNS caching, ECH, certificate pinning, connection isolation per tab.

## dawdle-storage notes

- **Partitions:** cookies live in memory only, keyed by (tab id, top-level site) under `EphemeralPerTab` or by top-level site under `EphemeralPerSession`. `Persistent` returns `Unsupported`. Closing/dropping a `Session` destroys its partitions; `StorageManager::burn_all()` destroys everything and closes all sessions. Destroy wipes strings best-effort; outstanding handles go inert.
- **Third parties:** a request whose site differs from the partition's top-level site is dropped (set and send) unless `third_party_cookies` is on, and then only `SameSite=None; Secure` cookies are stored or sent.
- **Hand-rolled Set-Cookie parser** (no `cookie`/`cookie_store` crates) to keep dependencies to `url`. Caps: 4096 bytes name+value, 1024 per attribute, 500 cookies per partition (oldest evicted), 400-day max lifetime.
- **Gap:** no public-suffix list. "Site" is the last two labels, so `*.co.uk` counts as one site and `Domain=co.uk` is accepted; only bare single-label domains are rejected. SameSite assumes a request is same-site iff its site equals the top-level site (initiator is not tracked).
- Not integrated into `dawdle-net` yet; use `PartitionJar::cookies_for_request` / `store_set_cookie_headers`.
