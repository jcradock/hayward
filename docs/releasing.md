# Releasing Hayward

Hayward uses [GoReleaser](../.goreleaser.yaml) and the
[Release workflow](../.github/workflows/release.yml) to build reproducible release
archives and SHA-256 checksums for:

- Linux (`amd64`, `arm64`) as `.tar.gz`
- macOS (`amd64`, `arm64`) as `.tar.gz`
- Windows (`amd64`) as `.zip`

Builds use `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, deterministic
`ldflags` (`-s -w -X main.version={{ .Version }} -X main.commit={{ .Commit }}`),
commit-derived timestamps (`mod_timestamp` and archive `mtime`), pinned Go from
`go.mod`, pinned GoReleaser `v2.20.7` and SHA-pinned GitHub Actions.

The workflow never runs on pull requests, never requests `pull-requests: write`
and always creates GitHub releases as **drafts** (`release.draft: true`) with
automatic pre-release detection (`release.prerelease: auto`). Privileged
`release` and `attest` jobs run only on newly created, non-deleted version tags
(`github.event.created == true` and `github.event.deleted == false`), while
manual `workflow_dispatch` runs only the read-only `snapshot` job.

## Safe private `v0.1.0-rc.2` release procedure

Follow these steps in order. Do not create tags, drafts or releases until all
intended pull requests are merged to `main` and CI is green.

### 1. Prepare a clean checkout of `main`

Confirm that all target PRs (including the CLI version/commit `ldflags` wiring
and this release automation) are merged into `main` and that CI passed on the
commit you plan to tag.

```sh
git fetch origin --tags
git checkout main
git pull --ff-only origin main
git status
git log --oneline v0.1.0-rc.1..HEAD
```

Verify commit and tag signing is configured locally (`git config --get commit.gpgsign`
and `git config --get user.signingkey`).

### 2. Verify tests and run a local GoReleaser snapshot

Run the repository checks and a local snapshot build with the same Go version
declared in `go.mod` and GoReleaser `v2.20.7`:

```sh
test -z "$(gofmt -l . | tee /dev/stderr)"
go mod tidy -diff
go vet ./...
go test -race ./...
goreleaser check
goreleaser release --snapshot --clean
```

Inspect `dist/` and `dist/checksums.txt`:

- Confirm exactly five archives exist:
  `hayward_*_linux_amd64.tar.gz`, `hayward_*_linux_arm64.tar.gz`,
  `hayward_*_darwin_amd64.tar.gz`, `hayward_*_darwin_arm64.tar.gz` and
  `hayward_*_windows_amd64.zip`.
- Confirm `dist/checksums.txt` lists SHA-256 digests for all five archives.
- Smoke-test the native binary from `dist/` (for example,
  `./dist/hayward_linux_amd64_v1/hayward --help`).

Optionally run the `Release` workflow manually via `workflow_dispatch` on `main`
to execute the read-only `snapshot` job (`contents: read`) on GitHub Actions
before creating a tag.

### 3. Create and verify a signed tag

Create an annotated, cryptographically signed tag on the verified `main` commit:

```sh
git tag -s v0.1.0-rc.2 -m "Hayward v0.1.0-rc.2"
git tag -v v0.1.0-rc.2
```

### 4. Push the tag to build the draft pre-release

Push only the new tag:

```sh
git push origin v0.1.0-rc.2
```

Wait for the `Release` workflow on `jcradock/hayward` to complete:

- The `release` job (`contents: write` only) runs only on newly created,
  non-deleted version tag pushes (tag updates and deletions are ignored). It
  re-runs formatting, module tidy, vet, least-privilege and race tests, then
  runs GoReleaser to create a **draft** pre-release for `v0.1.0-rc.2` with all
  five archives and `checksums.txt`.
- The `attest` job is automatically **skipped** while `jcradock/hayward` is a
  private personal repository (see [Provenance](#provenance)).

### 5. Inspect and verify the draft release

Before publishing the draft release:

1. Open the draft release in `jcradock/hayward` and confirm:
   - Tag is `v0.1.0-rc.2` pointing to the expected commit SHA.
   - **Pre-release** is checked.
   - Release notes match `git log v0.1.0-rc.1..v0.1.0-rc.2`.
   - All five archives and `checksums.txt` are attached.
2. Download an archive and `checksums.txt` and verify the digest:

   ```sh
   sha256sum --ignore-missing -c checksums.txt
   ```

   (On macOS, use `shasum -a 256 --ignore-missing -c checksums.txt`.)
3. Optional reproducibility check: on the signed `v0.1.0-rc.2` checkout with the
   same Go version (`go.mod`) and GoReleaser `v2.20.7`, rebuild locally without
   publishing and compare checksums:

   ```sh
   goreleaser release --skip=publish --clean
   diff -u /path/to/downloaded/checksums.txt dist/checksums.txt
   ```

### 6. Publish the private pre-release

Once verified, publish the draft in the GitHub UI or with the GitHub CLI:

```sh
gh release edit v0.1.0-rc.2 --repo jcradock/hayward --draft=false --prerelease
```

### Recovering from a failed unpublished draft

Do not move or force-push a tag after pushing it to `origin`—the workflow
intentionally ignores tag updates and deletions (`github.event.created == true`
and `github.event.deleted == false`), and immutable tags keep release history
clear:

- **Transient failure (runner, network or GitHub API error with no code change):**
  Re-run the failed `Release` workflow in GitHub Actions. Because
  `release.draft: true` and `release.replace_existing_draft: true` are set, the
  re-run safely replaces any incomplete draft for that tag.
- **Code or configuration fix required:** Merge the fix to `main`, delete the
  superseded unpublished draft release in GitHub if one was created, and cut a
  fresh signed pre-release tag instead (for example, `v0.1.0-rc.3`).

Never delete or move a tag after a release has been published; always cut the
next version tag instead.

## Provenance

Hayward intentionally does **not** use public-good keyless Sigstore / Cosign
signing while the repository is private, because public-good Sigstore writes the
repository name, workflow path, tag and commit SHA to the public, immutable
Rekor transparency log.

GitHub Artifact Attestations (`actions/attest-build-provenance`) are available
on all GitHub plans for **public** repositories, and on **GitHub Enterprise
Cloud** for private or internal repositories (using GitHub's private Sigstore
instance without a public transparency log). They are not available for private
personal or Team repositories, where calling the attestation API fails.

Accordingly, `.github/workflows/release.yml` splits provenance into a separate
`attest` job (`contents: read`, `id-token: write`, `attestations: write`):

- **Private personal repository (current `v0.1.0-rc.2`):** The `attest` job is
  skipped. Provenance relies on signed commits and signed tags, builds running
  exclusively in GitHub Actions from pinned actions and toolchain versions, and
  reproducible SHA-256 `checksums.txt` that collaborators can independently
  reproduce from the tagged commit.
- **Public repository:** Once `jcradock/hayward` is public, the `attest` job
  runs automatically on version tags and attests every archive in
  `checksums.txt` plus `checksums.txt` itself. Consumers can verify downloaded
  files with:

  ```sh
  gh attestation verify hayward_<version>_<os>_<arch>.tar.gz --repo jcradock/hayward
  gh attestation verify checksums.txt --repo jcradock/hayward
  ```

- **Private GitHub Enterprise Cloud repository:** If Hayward is later hosted in
  a private GitHub Enterprise Cloud organisation, set the repository variable
  `HAYWARD_ENABLE_PRIVATE_ATTESTATIONS=true` to enable private GitHub Artifact
  Attestations without changing the workflow.

## Optional future Homebrew support (when public)

Homebrew distribution is intentionally commented out in `.goreleaser.yaml` while
`jcradock/hayward` is private. Do not create a Homebrew tap repository or token
for private release candidates.

Once Hayward is public and ready for Homebrew distribution:

1. Create a dedicated public tap repository (for example,
   `jcradock/homebrew-tap`).
2. Create a fine-grained personal access token scoped **only** to
   `contents: write` on `jcradock/homebrew-tap` and save it as the
   `HOMEBREW_TAP_GITHUB_TOKEN` secret in `jcradock/hayward`.
3. Update `.goreleaser.yaml`:
   - Set `release.draft: false` so Homebrew Cask download URLs resolve to a
     published release.
   - Uncomment and review the `homebrew_casks:` block (including `license` once
     the repository licence is finalised). `skip_upload: auto` prevents
     pre-release tags (such as `-rc.*`) from updating the stable cask.
4. Pass `HOMEBREW_TAP_GITHUB_TOKEN: ${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN }}` to
   the GoReleaser step in `.github/workflows/release.yml`.
5. Decide whether to add Apple Developer code signing and notarisation before
   advertising `brew install --cask` on macOS, or document macOS Gatekeeper
   handling for unsigned binaries.
