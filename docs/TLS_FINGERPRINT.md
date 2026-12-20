# Network fingerprint record

This file records the TLS and HTTP/2 fingerprint `dawdle-net` presents, per release, as asked in [FINGERPRINTING.md](FINGERPRINTING.md) section 2.4. Tests in `crates/dawdle-net/src/tls.rs` fail when any value here changes, so a change is always deliberate. When you change one, update this file in the same PR.

## Current values (unreleased, main)

Stack: reqwest 0.13, hyper/h2, rustls 0.23 with the aws-lc-rs provider and the platform certificate verifier.

### TLS ClientHello

| Field | Value |
|---|---|
| Versions | TLS 1.3, TLS 1.2 (supported_versions `0304, 0303`) |
| Cipher suites, in order | `1301` AES_128_GCM, `1303` CHACHA20_POLY1305, `1302` AES_256_GCM, `c02b` ECDHE_ECDSA_AES_128_GCM, `c02f` ECDHE_RSA_AES_128_GCM, `cca9` ECDHE_ECDSA_CHACHA20, `cca8` ECDHE_RSA_CHACHA20, `c02c` ECDHE_ECDSA_AES_256_GCM, `c030` ECDHE_RSA_AES_256_GCM, `00ff` renegotiation SCSV (added by rustls) |
| Groups, in order | `11ec` X25519MLKEM768, `001d` X25519, `0017` secp256r1, `0018` secp384r1 |
| ALPN | `h2`, `http/1.1` (never `h3`) |
| SNI | sent for host names. ECH is not implemented. |
| GREASE | none (rustls does not send it) |
| 0-RTT | off |
| Session tickets | one ticket store per `ClientConfig`, and every tab builds its own, so resumption cannot link tabs |
| Extension order | **shuffled per connection by rustls** (see below) |
| JA4 | `t13d1011h2_61a7ad8aa9b6_0d308c48d2a3` |
| JA3N (sorted extensions) | `771,4865-4867-4866-49195-49199-52393-52392-49196-49200-255,0-5-10-11-13-16-23-35-43-45-51,4588-29-23-24,0` |

Plain JA3 is not recorded because it changes on every connection.

### HTTP/2

| Field | Value |
|---|---|
| SETTINGS, in order | ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=131072, MAX_FRAME_SIZE=16384, MAX_HEADER_LIST_SIZE=16384 |
| Connection WINDOW_UPDATE | 12517377 (window 12582912) |
| Adaptive window | off |
| Pseudo-header order | whatever the `h2` crate emits; not controllable without patching |
| PRIORITY frames | none |

### HTTP/1.1 header order

user-agent, accept, accept-language, accept-encoding, [cookie], upgrade-insecure-requests, sec-fetch-dest, sec-fetch-mode, sec-fetch-site, [sec-fetch-user], host. Names are lowercase. See `crates/dawdle-net/src/headers.rs`.

## What could not be pinned

- **Extension order.** rustls 0.23 shuffles every extension that has no required position, using a seed drawn per connection, and offers no option to turn it off. The spec (2.4) asks for a fixed order. JA4 sorts extensions, so JA4-keyed tracking sees one stable value. Only JA3-keyed tracking sees noise, and that noise is the same as what Chromium produces. Getting a fixed order would need a patched rustls, a fork, or a different TLS stack.
- **H2 pseudo-header order and HPACK choices** come from the `h2` crate.
- **MAX_HEADER_LIST_SIZE** is hyper's default. Firefox does not send it, and sends HEADER_TABLE_SIZE=65536, which hyper's client builder does not expose.

## Network identity: decided (board task t3bf3ba)

**Decision: own identity (option 1 in FINGERPRINTING.md 2.2).** It follows from the owner's choice on 2026-12-20 to keep the Rust + Servo path rather than build on Firefox ESR (see ARCHITECTURE.md, "Decisions").

Reasons, from building the pinning above:

1. **The stack cannot pass as Firefox.** Firefox's NSS ClientHello does not shuffle extensions, includes extensions rustls does not implement (for example `record_size_limit` and `delegated_credentials` **[verify against a captured Firefox ESR hello]**), and uses a different suite list and H2 SETTINGS (HEADER_TABLE_SIZE, no MAX_HEADER_LIST_SIZE). None of these can be changed through reqwest or rustls configuration.
2. **Mimicking would mean swapping the TLS stack.** NSS or BoringSSL bindings would put a large C library in the trusted surface, against principle 4 in ARCHITECTURE.md, and would need tracking of every ESR change.
3. **A half-mimic is worse than none.** Right now the UA says Firefox while JA4 says "rustls". That combination is rarer than either part alone.

Follow-up work:

- Choose the UA (still open for the owner). Either keep the Firefox-shaped string for site compatibility, accepting the mismatch at the TLS layer, or adopt a generic Dawdle UA. The JS-visible `navigator.userAgent` must match whichever is chosen. Then update `USER_AGENT` in `dawdle-core/src/fingerprint.rs` and the golden snapshot.
- Sec-Fetch-* headers: done. Sent per request type and initiator, as every current browser does (see ARCHITECTURE.md, dawdle-net notes).
- Keep this file's values stable across releases and change them only together with deliberate stack upgrades.
