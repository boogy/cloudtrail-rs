# Development

- [Everyday commands](#everyday-commands)
- [Makefile targets](#makefile-targets)
- [Integration tests (MiniStack)](#integration-tests-ministack)
- [CI](#ci)
- [Release process](#release-process)
- [Required repo secrets](#required-repo-secrets)
- [Contributing](#contributing)

## Everyday commands

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check
```

Every crate is `#![forbid(unsafe_code)]`; `core` has zero `aws-sdk-*` dependencies by design — the hexagonal boundary is enforced by the crate graph, not just convention.

Two suites carry more weight than the rest and are worth running deliberately when you touch the processing path:

```sh
cargo test -p cloudtrail-rs-core --all-features --test mode_parity
cargo test -p cloudtrail-rs-core --all-features metrics
```

`mode_parity` is the buffer-vs-stream equivalence harness: the mode is chosen by object **size**, so the two must agree on survivors, output bytes, failure classification and every counter, or an object changes meaning at `stream_threshold_bytes`. At `gzip_level: 1` or with `gzip_chunks` above 1 the compressed bytes may differ, never the payload. Each case asserts both reconciliation identities from [Metrics](metrics.md). **Any change to `process/buffer.rs` or `process/stream.rs` belongs in that file as a new case**, not only in the module's own unit tests.

First-time setup installs every dev/release tool and the musl cross-targets:

```sh
make install-tools
```

## Makefile targets

`make` (or `make help`) lists them all. The full set:

| Target                            | What it does                                                                       |
| --------------------------------- | ---------------------------------------------------------------------------------- |
| `build`                           | Debug build of the whole workspace.                                                |
| `release`                         | Fast local `release`-profile build (lean, no LTO) — verify it builds/links.        |
| `lambda-build`                    | Cross-compile the four Lambda `bootstrap` binaries, `dist` profile (cargo-lambda). |
| `test`                            | Run the full test suite (all features).                                            |
| `clippy`                          | Lint with clippy, warnings as errors.                                              |
| `fmt` / `fmt-check`               | Format in place / verify formatting without writing.                               |
| `check`                           | Fast type-check without producing binaries.                                        |
| `ci`                              | The CI checks that need no container or cross-build: `fmt-check`, `clippy`, `tree-features`, `core-no-aws`, `deny-policy`, `test`, `audit`. |
| `audit`                           | Scan dependencies for RUSTSEC advisories (needs cargo-audit).                      |
| `deny`                            | Check licenses, bans, advisories, sources via `deny.toml` (needs cargo-deny).      |
| `deny-policy`                     | The part of `deny` that blocks CI: bans, licenses, sources.                        |
| `coverage`                        | Workspace coverage, HTML + lcov (needs cargo-llvm-cov + llvm-tools-preview).       |
| `version`                         | Print the one workspace version.                                                   |
| `version-check`                   | Fail if crates disagree, or if `TAG` != the workspace version (release gate).      |
| `bump`                            | `make bump VERSION=1.2.3` — set the workspace version + refresh `Cargo.lock`.      |
| `tag`                             | Tag merged `main` with the workspace version; refuses to tag off `main`.           |
| `is-latest`                       | Print whether `TAG` is the highest non-prerelease version tag on origin.           |
| `release-musl`                    | Local static-musl `dist`-profile build of the whole workspace for one target.      |
| `validate`                        | Validate the example ruleset (prints always-bucket warnings).                      |
| `sample`                          | Show KEEP/DROP breakdown for the sample fixture.                                   |
| `ministack-up` / `ministack-down` | Start / stop the local S3/SSM stack on `:4566`.                                    |
| `ministack-test`                  | Run the `#[ignore]`d MiniStack tests (requires `ministack-up` first).              |
| `update` / `upgrade` / `outdated` | Dependency maintenance.                                                            |
| `install-tools`                   | Install every dev/release tool + rustup targets and components.                    |
| `clean`                           | Remove the `target/` build directory.                                              |
| `tree-features`                   | Prove each Lambda binary pulls in exactly one decoder feature.                     |
| `core-no-aws`                     | Prove `crates/core` has no AWS dependency.                                         |

## Integration tests (MiniStack)

`crates/aws` and other crates have `#[ignore]`d tests that exercise the real AWS SDK calls against [MiniStack](https://github.com/ministack-org/ministack) (a local S3/SSM-compatible stack) instead of mocks. Bring it up first:

```sh
docker compose -f docker-compose.test.yml up -d
cargo test --workspace -- --ignored
# or: make ministack-up && make ministack-test
```

## CI

`.github/workflows/ci.yml` runs on every PR and push to `main`, and on the tagged commit as a release gate. Parallel jobs:

- **lint** — `cargo fmt --check` + `cargo clippy … -D warnings` on one runner.
- **test** — one instrumented `cargo llvm-cov` job that counts BOTH unit and MiniStack coverage: it starts MiniStack, runs two `--no-report` passes (unit, then `-- --ignored`), and merges a coverage summary (testkit scaffolding excluded). The spawned `bootstrap-<mod>` bins are instrumented, so the lambda `main.rs` roots and the ring HTTP client count instead of reading as 0%.
- **build** — static-musl `cargo build --workspace --release` on both arches (`x86_64` on `ubuntu-latest`, `aarch64` on the GitHub-hosted arm64 runner), the real release artifact path — no zig, no cross-linker. This is where the musl / `ring`-vs-`aws-lc-rs` breakage surfaces.
- **security** — `cargo deny check bans licenses sources` blocks. `cargo deny check advisories`, `cargo audit` and the Trivy filesystem scan are advisory (`continue-on-error`).

`.github/workflows/codeql.yml` runs CodeQL (`language: rust`, `build-mode: none`) on push/PR/weekly. `cargo-audit`/`cargo-deny` in CI are the reliable backstop.

## Versioning

There is exactly **one** version, `[workspace.package] version` in the root `Cargo.toml`; all eight crates inherit it with `version.workspace = true`. It is not a publishing version — nothing is published (`publish = false`) and every internal dependency is a path dependency — it exists so cargo's view of the tree matches the artifacts.

What actually ships is the **git tag**: `release.yml` passes `$GITHUB_REF_NAME` as `CLOUDTRAIL_RS_VERSION`, and [`crates/core/build.rs`](../crates/core/build.rs) bakes it into every binary (`core::build_info::VERSION`, logged at cold start and printed by `cloudtrail-rs --version`).

`make version-check` is what keeps the two from drifting. It fails if any crate carries its own version, and — given a `TAG` (or a tag on `HEAD`) — if that tag disagrees with the workspace version. It runs in release.yml's `setup` job, which every other job `needs`, so a mismatched tag fails the release before a single binary is built.

## Release process

```sh
git switch -c release/v1.2.3
make bump VERSION=1.2.3        # sets [workspace.package] version + Cargo.lock
git commit -am "release: v1.2.3"
git push -u origin HEAD        # open the PR, merge it

git checkout main && git pull
make tag                       # tags v1.2.3 on merged main
git push origin v1.2.3
```

`make bump` refuses non-semver input, runs `version-check` on the result, and prints those next steps. Skipping it is not a silent mistake: the tag push fails in `setup`. The `Cargo.lock` refresh matters — release builds use `cargo build --locked`, which errors on a stale lockfile.

### Why the PR and the `main` checkout are not optional

GitHub generates the release's **"What's Changed"** section from the pull requests merged inside the tag's commit range (`generate_release_notes: true`, grouped by [`.github/release.yml`](../.github/release.yml)). Two things make that list come out empty, and both are procedural rather than configuration:

- **Tagging a branch.** v0.2.0 was tagged on `fix/aws-config-ring-http-client` before the squash-merge, so its range held eleven un-merged commits and zero merged PRs. The release shipped with nothing but a Full Changelog link.
- **Pushing straight to `main`.** A commit that never had a PR has nothing to list, however good its message is.

`make tag` enforces the first: it refuses to run off `main`, on a dirty tree, or when local `main` has drifted from `origin/main`. release.yml's `setup` job enforces it again, failing any tag whose commit is not on `main`, prereleases included. The second is a habit — everything lands by PR, and [`pr-label.yml`](../.github/workflows/pr-label.yml) labels each one opened from this repository (not a fork) from its conventional-commit title so it files under the right heading instead of "Other Changes".

Everything after the tag is automated by [`.github/workflows/release.yml`](../.github/workflows/release.yml) — plain GitHub Actions, no goreleaser and no zig.

```mermaid
flowchart TD
    BUMP["make bump VERSION=1.2.3<br/>commit on a branch"] --> PR["release PR<br/>merged into main"]
    PR --> TAG["make tag (on merged main)<br/>git push origin v1.2.3"]
    TAG --> GATE["setup job<br/>make version-check TAG=$GITHUB_REF_NAME<br/>(gates every job below)"]
    GATE --> CI["ci job<br/>full ci.yml on the tagged commit"]
    CI -->|passes| REL
    GATE --> B["build job (matrix)<br/>x86_64 + aarch64 native runners"]
    GATE --> BM["build-macos job<br/>aarch64-apple-darwin<br/>(native macOS runner)"]
    B --> BINS["4 lambda bootstrap zips<br/>+ CLI tar.gz<br/>(aarch64 & x86_64 musl)"]
    B --> RAW["raw bootstrap binaries<br/>(artifacts, for images)"]
    BM --> DARWIN["CLI darwin tar.gz"]
    BINS --> REL["release job"]
    DARWIN --> REL
    REL --> SUMS["checksums.txt + cosign sig"]
    REL --> GH["GitHub Release<br/>(prerelease auto-detected from '-')"]
    REL --> ATT["attest-build-provenance<br/>over dist/*.zip, *.tar.gz, checksums.txt"]
    REL --> BREW["homebrew job<br/>push CLI cask → homebrew-tap<br/>(skipped on prerelease)"]
    RAW --> SCAN["scan job (per module)<br/>smoke test + Trivy per arch"]
    SCAN -->|all modules pass| REL
    REL --> PUSH["images job: push multi-arch → GHCR + Docker Hub<br/>+ cosign manifest signature"]
```

Details:

- **build** — a 2-entry matrix builds every static-musl binary on its **native-arch runner** (`x86_64-unknown-linux-musl` on `ubuntu-latest`, `aarch64-unknown-linux-musl` on `ubuntu-24.04-arm`). No cross-linker: `musl-tools` supplies `musl-gcc` for `ring`'s C sources and rustc links musl self-contained. Each lambda crate builds a uniquely-named bin (`bootstrap-<mod>`) — avoiding an output-path collision under a `--workspace` build — which is then installed as `bootstrap` for the archive and image context. Uploads the release archives and the raw per-arch binaries.
- **build-macos** — the CLI's Apple Silicon (`aarch64-apple-darwin`) binary for the Homebrew cask, built on a **native `macos-26` runner** so `Security`/`CoreFoundation` link against the real Xcode SDK. This replaces the old zigbuild darwin cross-compile that failed for lack of a macOS SDK. Intel Macs are not targeted.
- **Arches** — `aarch64-unknown-linux-musl` + `x86_64-unknown-linux-musl` for all four lambdas and the CLI, plus `aarch64-apple-darwin` for the CLI (Homebrew only).
- **release** — merges every arch's archives (linux musl + darwin), writes one `checksums.txt`, cosign keyless `sign-blob`s it, then `softprops/action-gh-release` creates the GitHub Release with auto-generated notes (merged PRs since the previous tag + a Full Changelog link, like goreleaser's `changelog: use: github`); `prerelease` is set when the tag contains `-`. Provenance is attested over the archives + checksums.
- **scan** — builds each module's image for both arches, starts each on its own architecture, and runs Trivy on both, failing on fixable HIGH/CRITICAL. `release` (and so `homebrew` and `images`) needs every module to pass, so a failure publishes nothing.
- **images** — one multi-arch image per module, pushed only after `release` succeeds. `docker buildx` stitches both arches from the pre-built binaries via the COPY-only [`docker/Dockerfile.lambda`](../docker/Dockerfile.lambda) on `gcr.io/distroless/static-debian13` (no QEMU). Pushed by digest to GHCR + Docker Hub and signed with cosign; only then tagged `<module>-<version>` and `<module>-latest` (latest only for the highest non-prerelease tag, per `make is-latest`).
- **homebrew** — renders the CLI cask from the darwin archive and pushes it to `github.com/<owner>/homebrew-tap` (`brew install <owner>/tap/cloudtrail-rs`), using the `HOMEBREW_TAP_TOKEN` PAT since the default `GITHUB_TOKEN` can't push to another repo. Pushes only if `make is-latest`, run again in this job, says the tag is the highest non-prerelease version, so neither an `-rc` nor a re-run of an older release moves the tap.
- **Supply chain** — cosign keyless (needs `id-token: write`) for the checksums and the image manifests; `attest-build-provenance` for the archive artifacts; Trivy scans the base image content, and a blocking `cargo deny check advisories` in `setup` covers the Rust crates, which Trivy cannot see inside a static binary. To ship despite an advisory, add it to `ignore` in `deny.toml` with a reason.

If a job fails after the GitHub Release is published, use **Re-run failed jobs**, never **Re-run all jobs**: published releases are immutable, so a full re-run fails in `release` and skips `images` and `homebrew`. If that has already happened, update the cask by hand from the published `checksums.txt`.

Dry-run a release build locally before tagging (per target):

```sh
rustup target add x86_64-unknown-linux-musl   # once
make release-musl                             # MUSL_TARGET overrides the target
```

### Docker Hub namespace

GHCR uses `${{ github.repository_owner }}` (lowercased) so a fork stays correct. The Docker Hub namespace comes from the `DOCKER_HUB_USER` secret.

## Required repo secrets

| Secret               | Purpose                                                  |
| -------------------- | -------------------------------------------------------- |
| `DOCKER_HUB_USER`    | Docker Hub login + namespace for pushing images.         |
| `DOCKER_HUB_TOKEN`   | Docker Hub access token.                                 |
| `HOMEBREW_TAP_TOKEN` | PAT (repo scope on `homebrew-tap`) to push the CLI cask. |

GHCR needs no extra secret beyond the automatic `GITHUB_TOKEN`. Cosign keyless signing and build-provenance attestation use the workflow's OIDC identity (`id-token: write`) — no long-lived signing key to manage.

## Contributing

1. Branch off `main`.
2. `make ci` must be green.
3. If you touch rules/config behavior, run `make validate` and `make sample`.
4. If you touch a processing mode, add a case to `mode_parity.rs`; if you touch a metric, prove the new behavior fails without your change before claiming the test guards it.
5. Keep `#![forbid(unsafe_code)]` intact and `core` free of `aws-sdk-*` deps.
6. Open a PR; CI gates the same checks plus CodeQL and the security scan.

---

See also: [Deployment](deployment.md) · [Architecture](architecture.md) · [CLI](cli.md)
