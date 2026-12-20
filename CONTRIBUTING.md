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


## Community contribution path — built by community, for community

**Built by community, for community.** Anyone can push a change: you do not need write access to
the repo. The path is always **fork → branch → pull request**.

```sh
# 1. fork on GitHub, clone your fork
git clone git@github.com:<you>/host-exec-rs.git && cd host-exec-rs
git remote add upstream https://github.com/Lobotomy-Labs/host-exec-rs.git
# 2. short-lived branch off main
git switch -c feat/my-change
# 3. commit with a DCO sign-off and a Conventional Commit subject
git commit -s -m "feat(scope): imperative summary"
# 4. push to your fork and open the PR
git push -u origin feat/my-change
gh pr create --repo Lobotomy-Labs/host-exec-rs --base main --fill
```

- **Branches:** `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>`, `refactor/<slug>`,
  `test/<slug>`, `perf/<slug>`, `ci/<slug>`, `build/<slug>`. `main` is the only long-lived branch.
- **Commits:** Conventional Commits (`<type>(<scope>): <imperative summary>`) and a DCO sign-off
  (`git commit -s`, [developercertificate.org](https://developercertificate.org/)). No CLA form.
- **Gates:** the repo's `.github/workflows/ci.yml` is the source of truth; run it locally before
  pushing — `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`,
  `cargo test --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`, plus `sh -n`
  on install scripts. A PR merges only with CI green.
- **Licence:** MIT OR Apache-2.0; contributions are accepted under the same dual licence.
- **Labels:** `good first issue` marks scoped starter work (file pointer + expected test);
  `build-request` feeds the community loop. See [docs/LABELS.md](docs/LABELS.md).
- **Community loop:** issues, feature requests and build requests go through
  `community-build scan` → `plan` (master brain) → `build` (branch, gates, PR) → `release`
  (next tagged version); see
  [community-build-rs](https://github.com/Lobotomy-Labs/community-build-rs) and the
  *Community loop* section of
  [HOW-IT-WORKS.md](https://github.com/Lobotomy-Labs/lobotomy-stack/blob/main/HOW-IT-WORKS.md).
- **After merge:** a release is tagged `vX.Y.Z` (matching `Cargo.toml`), the release workflow
  builds artifacts + `SHA256SUMS` and publishes the GitHub release automatically.
- **Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). **Security:** report privately, see
  [SECURITY.md](SECURITY.md).
