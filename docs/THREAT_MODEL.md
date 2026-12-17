# Threat model (draft)

## In scope

- **Trackers and advertisers:** cross-site tracking via cookies, storage, referrers, and fingerprinting.
- **Network observers on the path:** DNS and plaintext HTTP leakage.
- **Local forensics:** history, cache, and cookies left on disk.

## Partially in scope

- **Malicious sites:** reduced by defaulting JavaScript and risky APIs (WebRTC, WebGL, WebGPU, WebAssembly, device APIs) to off. Site isolation and sandboxing are not implemented yet.
- **A global passive adversary:** only addressed through optional Tor routing, which is not implemented yet.

## Out of scope (for now)

- A compromised OS or hardware.
- Targeted exploitation of the embedded engine. Until sandboxing exists, Dawdle should not be presented as safer than a mainstream browser against exploits.

## Non-goals

- Telemetry, crash reporting, or update pings that identify users.
