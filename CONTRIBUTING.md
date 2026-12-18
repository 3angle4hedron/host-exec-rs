# Contributing

Gates every change must pass:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo doc --locked --no-deps --document-private-items   # RUSTDOCFLAGS=-D warnings in CI
cargo build --release --locked
sh -n install.sh
```

Rules:

- Rust only. Keep runtime dependencies to `serde` and `serde_json`; HTTP, policy, execution
  and receipts use `std`.
- No shell execution anywhere. Commands are fixed `Vec<String>` argv lists.
- Any new allowlisted default, forbidden pattern or confirm rule needs unit tests in
  `src/policy.rs`, docs in `README.md` and `docs/MANUAL.md`, and the skill updated.
- Any route or response change needs an integration test in `tests/bridge.rs` against the
  real binary on loopback.
- Never log tokens or request bodies; receipts stay 0600.
- Public-safe: no personal names, private paths or tokens in code, docs, tests or skills.
- MIT licence; new files carry the repo licence in `Cargo.toml` and `LICENSE`.

Release:

1. Bump `Cargo.toml` version, `CHANGELOG.md`, `RELEASE_NOTES.md`.
2. Commit on `main`, push, wait for green CI.
3. Tag `vX.Y.Z` matching `Cargo.toml`, push the tag; the release workflow tests, builds,
   packages `host-exec-vX.Y.Z-x86_64-linux` + `SHA256SUMS.txt`, creates and publishes the
   GitHub release.
