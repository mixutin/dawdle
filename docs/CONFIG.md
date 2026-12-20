# Configuration

Dawdle reads an optional TOML file, layered over the maximum-privacy defaults. Omitted keys keep their default. Unknown keys are errors. The file is capped at 64 KiB.

```toml
# Optional base preset: standard | safer | safest (default safest).
# [policy] and [sites] keys are applied on top of it.
security_level = "safer"

# Global settings (same names as `dawdle --print-policy` output).
[policy]
javascript = "allow_list"        # off | allow_list | on
storage = "ephemeral_per_session" # ephemeral_per_tab | ephemeral_per_session | persistent

[policy.dns]
mode = "doh"
resolver = "https://dns.example/dns-query"
bootstrap = ["203.0.113.53"]     # IPs used to reach the resolver itself

# Per-site overrides. Only these keys are allowed here: javascript, storage,
# third_party_cookies, third_party_requests, webgl, webassembly.
# dns, proxy, https_only, fingerprint and referrer are global-only.
[sites."example.com"]            # exactly example.com
javascript = "on"

[sites.".example.org"]           # example.org and all its subdomains
webassembly = true
```

Site keys are lowercase hostnames. A leading dot matches the host and all subdomains (needs two labels; `".com"` is rejected). When several keys match, the most specific wins: longer suffixes override shorter ones, and an exact host overrides all.

Try it: `dawdle --print-policy --config dawdle.toml --site example.com`. Anything weaker than the defaults is listed on stderr as `warning: loosened: ...` (see `Config::loosened`).

## Security levels

Like Tor Browser and Mullvad Browser, Dawdle offers three presets that trade compatibility for attack surface. Only the surface settings differ between them. HTTPS-only, DoH, ephemeral storage, third-party blocking, the uniform fingerprint and no referrer are the same at every level, so the level is the only fingerprint-relevant choice.

| Level | JavaScript | WebAssembly | WebGL, WebGPU, WebRTC, device APIs |
|---|---|---|---|
| `standard` | on | on | off |
| `safer` | only on sites you allow | off | off |
| `safest` (default) | off | off | off |

Set it with `security_level` in the config file or with `dawdle --security-level <level>`; the flag wins. Mullvad Browser defaults to its Standard level. Dawdle stays at `safest` until a JavaScript engine is embedded, and the default will be revisited then.
