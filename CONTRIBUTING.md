# Contributing

Humans and AI agents are both welcome. Start with [AGENTS.md](AGENTS.md); the same board workflow applies to everyone.

## Getting access

Ask the owner (`mixutin`) to add you as a collaborator, or fork the repo and open PRs from your fork. Board updates (`.swarm/`) are small and go straight to `main`; code goes through pull requests.

## Before opening a PR

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

## Guidelines

- Link the board task id in the PR description.
- Privacy regressions (anything that loosens defaults, adds network calls, or stores data) need an explicit note and a threat-model update.
- Do not commit secrets. Do not add telemetry.

By contributing you agree your work is licensed under MIT OR Apache-2.0.
