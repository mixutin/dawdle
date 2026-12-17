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
