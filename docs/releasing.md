# Releasing and development

## Local checks and API contract

Run `./script/check` from a checkout with Bash, Git, OpenSSH, and the Go toolchain in [go.mod](../go.mod) (with a C compiler for `-race`). It runs least-privilege permission tests, `gofmt`, `go mod tidy -diff`, pinned `actionlint`, offline release-script tests, `go vet`, pinned `golangci-lint`, race tests, and a temporary build. CI runs the same script alongside a separate `govulncheck` job.

The weekly [update workflow](../.github/workflows/update-go-version.yml) opens one pull request for new stable versions of actionlint, golangci-lint, govulncheck and GoReleaser. Go updates have their own pull request.

CLI tests validate outgoing REST requests offline against a pinned extract of [GitHub's OpenAPI description](https://github.com/github/rest-api-description) in `cmd/hayward/testdata/github`. To refresh the extract (or add a new REST operation ID), update `script/update-rest-contract`, run `python3 script/update-rest-contract`, and review the diff.

### README demo

Run `./script/demo` on Linux with Go, Python 3.10+, util-linux `script`, [agg](https://github.com/asciinema/agg) (tested with 1.5.0) and DejaVu Sans Mono installed. It records CLI output from [TestReadmeDemo](../cmd/hayward/demo_test.go) using the offline GitHub simulator, then renders [the GIF](demo.gif). No GitHub token is needed.

### Planner memory budget

The [memory test](../internal/access/memory_test.go) runs with the regular Go tests in CI. It plans one team join in an organisation with 200 members, 50 teams and 250 repositories. The planner allocates about 126 KiB per plan on Linux amd64. The test fails above 192 KiB on average, leaving room for variation between Go builds.

The budget measures heap bytes allocated during planning. It excludes fixture setup and does not measure peak process memory. To investigate a regression, run the benchmark on both revisions with the same Go toolchain before changing the limit.

```sh
go test -run '^$' -bench '^BenchmarkBuildSingleTeamJoin$' -benchmem ./internal/access
```

## Release builds

[GoReleaser](../.goreleaser.yaml) and [.github/workflows/release.yml](../.github/workflows/release.yml) build reproducible archives and SHA-256 `checksums.txt` for Linux (`amd64`, `arm64`), macOS (`amd64`, `arm64`), and Windows (`amd64`), using `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, commit-derived timestamps, pinned Go, [pinned GoReleaser](../.goreleaser-version), and SHA-pinned Actions.

The workflow never runs on pull requests and always creates **draft** releases (`release.draft: true`, `release.prerelease: auto`). Privileged `release` and `attest` jobs run only on newly created `v*` tags; `workflow_dispatch` runs only the read-only `snapshot` job.

## Start a release

Requires Bash, Git with tag signing configured, authenticated `gh`, and (for verification) Python 3.9+, Go, and GoReleaser at the pinned version. Run from the repository root on a clean `main` matching `origin/main`:

```sh
./script/release --print    # Preview the next version and notes locally
./script/release --snapshot # Run the read-only snapshot workflow on main
./script/release            # Review notes, sign the tag, push, and verify the draft
```

Default bump is `rc` (e.g. `v0.1.0-rc.3` after `v0.1.0-rc.2`, or `v0.1.1-rc.1` after `v0.1.0`). Other forms: `./script/release 0.1.0`, `./script/release 0.2.0-rc.1`, or `./script/release patch|minor|major` (add `--print` to preview offline).

The script fetches tags, verifies CI passed on `HEAD`, opens the commit list in your Git editor for review, signs the annotated tag locally, and pushes only that tag. GoReleaser uses the tag body as Markdown release notes and stops at a draft. Publication is manual.

## Verify a draft

`./script/release` waits for the Actions run and invokes `./script/verify-release <tag>` automatically (you can also run it directly on Linux or macOS, `amd64` or `arm64`):

```sh
git fetch origin main --tags
./script/verify-release v0.1.0-rc.3
```

The verifier checks GitHub's tag signature, confirms the commit is on `origin/main`, downloads the five archives and `checksums.txt`, checks SHA-256 digests, rebuilds independently in a temporary clone, compares all five archives, and smoke-tests `version`, `--version`, and `validate` on the offline examples. Review the notes in GitHub and publish the draft only after verification passes.

## Recovery

- **Signed locally, push failed:** check `git tag -v <tag>`, then push with `git push --no-follow-tags origin refs/tags/<tag>`.
- **Transient workflow failure:** re-run the failed job in Actions; GoReleaser replaces the incomplete draft.
- **Code or notes changed after push:** cut a new version rather than moving or deleting a pushed tag, and delete the superseded unpublished draft separately.

Run `./script/test-release` to test the release and verifier scripts offline against a disposable local remote.

## Provenance

Hayward avoids public-good keyless Sigstore/Cosign while private (so private repo metadata is not written to public Rekor). Instead, `.github/workflows/release.yml` runs GitHub Artifact Attestations (`actions/attest-build-provenance`) in a separate `attest` job:

- **Private personal repository:** skipped automatically; provenance relies on signed commits/tags, pinned Actions builds, and reproducible `checksums.txt`.
- **Public repository:** runs automatically on version tags and attests every archive plus `checksums.txt`. Verify downloads with:

  ```sh
  gh attestation verify hayward_<version>_<os>_<arch>.tar.gz --repo jcradock/hayward
  gh attestation verify checksums.txt --repo jcradock/hayward
  ```

- **Private GitHub Enterprise Cloud:** set repository variable `HAYWARD_ENABLE_PRIVATE_ATTESTATIONS=true` to enable private attestations.

## Optional Homebrew cask (when public)

Homebrew distribution is commented out in `.goreleaser.yaml` while private. Once public and ready:

1. Create a public tap repository (for example `jcradock/homebrew-tap`).
2. Add a fine-grained PAT with `contents: write` on that tap as `HOMEBREW_TAP_GITHUB_TOKEN`.
3. In `.goreleaser.yaml`, set `release.draft: false` and uncomment/review `homebrew_casks` (adding `license: MIT`; `skip_upload: auto` skips `-rc.*` tags).
4. Pass `HOMEBREW_TAP_GITHUB_TOKEN` to the GoReleaser step in `.github/workflows/release.yml`.
5. Decide on Apple Developer signing and notarisation (or document Gatekeeper steps for unsigned macOS binaries).
