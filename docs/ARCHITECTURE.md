# Architecture

Dawdle is a Rust browser shell around an embedded engine. We write the shell, network stack, and privacy layer; we do not write a web engine from scratch.

## Layers

```
dawdle-shell      window, tabs, UI, per-tab ephemeral sessions
   |
dawdle-core       PrivacyPolicy: the single source of truth for what is allowed
   |
dawdle-net        HTTPS-only fetcher + DoH resolver (done); Tor via arti (planned)
dawdle-filter     request blocking (adblock-rs), enforced in dawdle-net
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
- Normalized fingerprint values live in `dawdle_core::fingerprint::FingerprintProfile`; the engine adapter should consume it.

## dawdle-net notes

- **HTTPS-only** is checked before any I/O and again on every redirect, so a redirect cannot downgrade to http.
- **DoH, no fallback.** Names resolve through the policy's DoH server, reached via pinned bootstrap IPs so resolving the resolver needs no DNS. If DoH fails the fetch fails; it never uses the system resolver.
- **Hand-rolled DNS codec** (`dns.rs`, ~100 lines) instead of a DNS crate, to keep the trusted surface small. It only builds A/AAAA queries and reads A/AAAA answers, is fully bounds-checked, and is covered by `proptest` property tests (hostile pointers, count/rdlength lies, random bytes) and caps responses at 64 addresses. Fuzz it with `cd crates/dawdle-net && cargo +nightly fuzz run parse_response` (or `build_query`); targets live in `crates/dawdle-net/fuzz/` (outside the workspace) and reach the codec via the `#[doc(hidden)] dawdle_net::fuzzing` module.
- **Proxy:** `Direct` ignores `HTTP(S)_PROXY` env vars. `Socks5` uses `socks5h`, so the proxy resolves names and DoH is skipped (otherwise DNS would leak around the proxy). `Tor` returns `Unsupported` until implemented.
- **Uniform headers from the profile:** every request header value comes from `dawdle_core::fingerprint::FingerprintProfile` (`headers.rs`); `dawdle-net` has no fingerprint constants of its own. Each request carries one ordered set: user-agent, accept (per request type), accept-language, accept-encoding, cookie, upgrade-insecure-requests (navigations only); hyper adds `host` last. No Referer, DNT, Sec-GPC or client hints. With `Fingerprint::Off` no overrides are sent.
- **Content decoding:** reqwest's `gzip`, `brotli` and `deflate` features are on so the `Accept-Encoding` we send (`gzip, deflate, br`) is true. The body limit applies to the decoded size, so a compression bomb fails with `BodyTooLarge`.
- **Per-tab isolation:** `Browser::open_tab()` returns a `Tab` with its own `reqwest::Client` (own connection pool and TLS session cache), its own DoH resolver instance, and its own `dawdle-storage` `Session`. Only the policy and `Filter` (immutable, `Arc`) are shared. Dropping a `Tab` closes its connections and destroys its cookie jars.
- **Cookies + redirects:** `Tab` disables auto-redirect and follows `Location` itself (max 10 hops), re-checking https-only and the filter on every hop, sending `Cookie` from and storing `Set-Cookie` into the storage partition on every hop. `Tab::fetch` is a top-level navigation (each hop partitions by its own site); `Tab::fetch_subresource(top, url, kind)` passes the page as source and the request type to the filter on every hop and uses the page's partition, so third-party rules apply.
- **DNS cache:** in memory, one per resolver instance, so one per `Tab` (never shared across tabs). Honors answer TTLs capped at 300 s, never caches TTL 0, failures, or partial (A ok / AAAA failed) answers, and holds at most 512 hosts. Never written to disk.
- **`Fetcher`** is now a thin single-tab wrapper over `Browser`/`Tab`, so there is one request path. `dawdle --fetch` uses `Browser::open_tab` directly and fetches several URLs in one tab.
- **Pinned TLS/H2:** every client (including the DoH client) uses `tls::client_config()`, with explicit cipher suite, group, version and ALPN lists, 0-RTT off and one config per client. It also gets fixed HTTP/2 window and frame settings. Tests capture the real ClientHello and SETTINGS frame and pin JA4/JA3N; values are recorded in [TLS_FINGERPRINT.md](TLS_FINGERPRINT.md), along with the network-identity recommendation.
- Not done yet: ECH, certificate pinning, Sec-Fetch-* headers (wait on the identity decision).

## dawdle-filter notes

- **Third-party default-deny.** `Filter::check(request, source, type)` blocks requests whose registrable site (public suffix list, compiled in) differs from the source page, unless an explicit `AllowList` entry (source site, request site) exists. Top-level `Document` requests are not treated as third-party; any other request without a source page is blocked (fail closed). `from_policy` turns third-party blocking off only if `third_party_requests` is true; `third_party_cookies` does not affect it.
- **Filter lists** (Adblock Plus syntax) are supplied as text by the caller and matched with `adblock` (Brave's adblock-rust). No fetching, no bundled lists. The allow list does not override list rules.
- **Fail closed.** Unparsable request or source URLs and non-http(s)/ws(s) schemes are blocked. Malformed list rules are skipped.
- **Wired into dawdle-net:** each `Tab` shares the `Browser`'s `Filter` and checks every request and every redirect hop before it is sent. Navigations are checked as `Document` with no source; `Tab::fetch_subresource` checks every hop with the original page as source and the original request type, so a first-party redirect to a tracker is still a third-party request (tested). `dawdle --fetch <url> --filter-list <file>` loads lists from files.
- **adblock features:** default features are off except `embedded-domain-resolver`. `full-regex-handling` is off, so complex regex rules may be unsupported; cosmetic filtering is not used.

## dawdle-storage notes

- **Partitions:** cookies live in memory only, keyed by (tab id, top-level site) under `EphemeralPerTab` or by top-level site under `EphemeralPerSession`. `Persistent` returns `Unsupported`. Closing/dropping a `Session` destroys its partitions; `StorageManager::burn_all()` destroys everything and closes all sessions. Destroy wipes strings best-effort; outstanding handles go inert.
- **Third parties:** a request whose site differs from the partition's top-level site is dropped (set and send) unless `third_party_cookies` is on, and then only `SameSite=None; Secure` cookies are stored or sent.
- **Hand-rolled Set-Cookie parser** (no `cookie`/`cookie_store` crates) to keep dependencies to `url`. Caps: 4096 bytes name+value, 1024 per attribute, 500 cookies per partition (oldest evicted), 400-day max lifetime.
- **Sites** use the public suffix list (`psl` crate, compiled in): `a.co.uk` and `b.co.uk` are different sites, and a `Domain` attribute that is itself a public suffix is rejected.
- **SameSite** follows RFC 6265bis: `PartitionJar::context_for(url, initiators, top_level_navigation)` gives `SameSite` only when the request, its initiating document and every earlier redirect hop share the top-level site. Otherwise a top-level navigation is `LaxNavigation` (`Lax` and `None` cookies are sent, and any cookie may be set) and anything else is `CrossSite` (only `SameSite=None`). `Tab` passes the initiator: none for `fetch` (browser UI), the page for `fetch_from` (links) and `fetch_subresource`, plus the redirect chain so far. Missing `SameSite` is treated as `Lax`. All requests are GETs, so the Lax unsafe-method rule does not arise yet.
- Integrated into `dawdle-net` via `Tab` (see above), which uses `cookies_for_request` / `store_set_cookie_headers` and does not reimplement any cookie rule.
