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

- Maximum privacy by default: JavaScript off, ephemeral storage, no WebRTC/WebGL, DoH only, uniform fingerprint.
- No telemetry, ever. There is no config option for it because there is no code for it.
- Memory-safe shell and network layer in Rust.
- Verifiable: reproducible builds and signed releases (planned).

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
