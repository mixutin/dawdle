# Reproducible builds and release signing

Board task t456c9b. Goal: anyone can rebuild a released `dawdle` binary from the tagged source and get the same bytes, and can check that the binary they downloaded is the one the maintainers signed. This lets users trust the binary without trusting the build machine.

## Status

| Piece | State |
|---|---|
| Deterministic release profile (`Cargo.toml` `[profile.release]`) | done |
| `scripts/repro-check.sh`: two builds from two directories, hashes compared | done, passes on Linux x86_64 |
| Locked dependencies (`Cargo.lock` committed, `--locked` everywhere) | done |
| Pinned toolchain (`rust-toolchain.toml`) | planned, at the first release |
| Release workflow that builds, hashes and signs | planned |
| Independent rebuilders | planned |

## What makes the build reproducible

- **Same inputs:** `Cargo.lock` is committed and every build uses `--locked`. The source comes from `git archive` of the tag, not a working tree, so stray local files cannot get in.
- **Same compiler:** releases are built with one pinned Rust version. Add `rust-toolchain.toml` with the exact version (for example `channel = "1.97.0"`) when cutting the first release, and record it in the release notes.
- **No paths in the binary:** `--remap-path-prefix` maps the checkout to `/build` and `CARGO_HOME` to `/cargo`, so the builder's directory layout, and with it their username, are not embedded.
- **No build IDs or timestamps:** `-Wl,--build-id=none`; `SOURCE_DATE_EPOCH` is the tag's commit time, for any build script that reads it. `TZ=UTC`, `LC_ALL=C`.
- **Deterministic codegen:** `codegen-units = 1`, fat LTO, `incremental = false`, symbols stripped.

`scripts/repro-check.sh` applies all of the above and builds twice. It is the check to run in CI and before every release.

## Release process (proposed)

1. Bump the version, update `docs/TLS_FINGERPRINT.md` if the network fingerprint changed, tag `vX.Y.Z` (signed tag).
2. CI on the tag runs `scripts/repro-check.sh` for each target. It fails the release if the two builds differ.
3. CI writes `SHA256SUMS` with the hash of each artifact.
4. **Signing:** the maintainer signs `SHA256SUMS` offline with a dedicated release key, not on CI:
   - `minisign -Sm SHA256SUMS` (Ed25519; small, simple). The public key goes in this file and on the project website.
   - Optionally also a Sigstore/cosign keyless signature from CI, which records *that CI built it* in a public transparency log. This adds to the offline signature; it does not replace it.
5. Upload artifacts, `SHA256SUMS` and `SHA256SUMS.minisig` to the GitHub release.
6. Rebuilders (anyone) run the check script at the tag and confirm their hash matches `SHA256SUMS`. Matches are posted on the board or in the release discussion.

Users verify with:

```sh
minisign -Vm SHA256SUMS -P <release public key>
sha256sum -c SHA256SUMS --ignore-missing
```

## Key handling

- The release key is generated offline and kept off CI and off developer laptops used for browsing; a hardware token is preferred.
- Rotation: a new key is announced in a release signed by the old key.
- Never commit private keys. `.gitignore` already excludes `*.key` and `*.pem`.

## Not covered yet

- **macOS and Windows** builds need their own determinism checks (code signing and notarization add non-reproducible signatures; the usual approach is to compare hashes of the unsigned binaries).
- **Servo** will add C/C++ dependencies (SpiderMonkey, etc.) whose builds are much harder to make reproducible. Re-check when the engine lands.
- **Bootstrapping trust in rustc** itself (trusting trust) is out of scope.
