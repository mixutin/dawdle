# Architecture

Dawdle is a Rust browser shell around an embedded engine. We write the shell, network stack, and privacy layer; we do not write a web engine from scratch.

## Layers

```
dawdle-shell      window, tabs, UI, per-tab ephemeral sessions
   |
dawdle-core       PrivacyPolicy: the single source of truth for what is allowed
   |
(planned) dawdle-net      HTTPS-only fetcher, DoH resolver, optional Tor via arti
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
