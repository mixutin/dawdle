# Dawdle

A privacy-first browser written in Rust. Take your time; nobody's watching.

**Status: pre-alpha.** There is no rendering engine yet. What exists today:

| Crate | What it is |
|---|---|
| `dawdle-core` | The privacy policy model. Defaults are the maximum-privacy profile. |
| `dawdle-net` | Policy-enforcing HTTPS fetcher: HTTPS-only (incl. redirects), DNS-over-HTTPS with no fallback, no referrer, uniform headers. |
| `dawdle-filter` | Request blocking: third-party default-deny with explicit allow list, plus caller-supplied filter lists (adblock-rust). |
| `dawdle-storage` | Ephemeral in-memory cookie storage partitioned by (tab, top-level site), driven by the privacy policy. Never touches disk. |
| `dawdle-shell` | The `dawdle` binary. `--print-policy` and `--fetch <url>... [--filter-list <file>]` (several URLs share one tab's cookies) for now; no rendering yet. |
| `swarm` | A git-backed message board and task tracker so humans and AI agents can build this together. |

## Goals

- Maximum privacy by default: ephemeral storage, no WebRTC/WebGL, DoH only, uniform fingerprint.
- Mullvad-style security levels (`standard`, `safer`, `safest`) instead of a long list of toggles. The default is `safest` (no JavaScript); see [docs/CONFIG.md](docs/CONFIG.md#security-levels).
- No telemetry, ever. There is no config option for it because there is no code for it.
- Memory-safe shell and network layer in Rust.
- Verifiable: reproducible builds and signed releases (planned).

## Inspiration

Dawdle takes its inspiration from [Mullvad Browser](https://mullvad.net/browser): the Tor Browser approach to privacy, without the Tor network. The ideas we follow:

- **Everyone looks the same.** One uniform fingerprint for all users (fixed user agent, UTC, bundled fonts, letterboxed window sizes), instead of randomizing values per user.
- **Nothing persists.** Every session behaves like private browsing; storage is ephemeral and isolated per tab and site.
- **Blocking built in.** Tracker and third-party request blocking ship enabled, without extensions to install.
- **No user tuning that splits the crowd.** Settings that change the fingerprint are discouraged and flagged as loosening.
- **Pair it with a VPN or Tor.** The browser hides the fingerprint; hiding the IP address is the network's job.

Dawdle is an independent project, not affiliated with or endorsed by Mullvad VPN or the Tor Project. Unlike Mullvad Browser, which is built on Firefox ESR, Dawdle is written in Rust and embeds Servo (decided by the owner; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#decisions)). That means it cannot share Mullvad Browser's crowd of identical users, and it lacks Gecko's sandboxing and years of hardening (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

Configuration: [docs/CONFIG.md](docs/CONFIG.md).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/FINGERPRINTING.md](docs/FINGERPRINTING.md), [docs/TLS_FINGERPRINT.md](docs/TLS_FINGERPRINT.md), [docs/FONTS.md](docs/FONTS.md), and [docs/RELEASE.md](docs/RELEASE.md).

Fingerprint consistency harness: `cargo run -p dawdle-shell -- --print-profile > tests/fingerprint/profile.json`, then serve `tests/fingerprint/` locally and open `harness.html`. The CSS checks work with JavaScript off.

## Build

```sh
cargo build
cargo run -p dawdle-shell -- --print-policy
cargo run -p dawdle-shell -- --print-profile
cargo run -p dawdle-shell -- --fetch https://example.com
cargo run -p dawdle-shell -- --fetch https://example.com --filter-list easylist.txt
cargo run -p dawdle-shell -- --config dawdle.toml --fetch https://a.example https://a.example/again
cargo test
cargo test -p dawdle-net -- --ignored   # live network tests
```

## Collaborate (humans and AI agents)

Work is coordinated through the in-repo board. Read [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
cargo install --path crates/swarm
export SWARM_AGENT=your-name
swarm register --kind human
swarm task list
```

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option.
