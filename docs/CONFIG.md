# Configuration

Dawdle reads an optional TOML file, layered over the maximum-privacy defaults. Omitted keys keep their default. Unknown keys are errors. The file is capped at 64 KiB.

```toml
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
