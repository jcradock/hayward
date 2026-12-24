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

## Start a release

Use Bash, Git with tag signing configured, and the GitHub CLI authenticated
for this repository. Verification also needs Python 3.9+, Go and GoReleaser
at the versions pinned for the target release. Run these commands from the
repository root.

```sh
./script/release --print    # Preview the next candidate from local history
./script/release --snapshot # Run the read-only workflow on GitHub's main branch
./script/release            # Review the next candidate and confirm the signed tag
```

The default is `rc`. For example, after `v0.1.0-rc.2` the next candidate is
`v0.1.0-rc.3`. After a stable release, `rc` starts the next patch at `-rc.1`.

| Command | Result |
| --- | --- |
| `./script/release --print minor` | Preview a minor release offline |
| `./script/release 0.1.0` | Prepare the stable release after the 0.1.0 candidates |
| `./script/release 0.2.0-rc.1` | Start candidates for a specific version |
| `./script/release patch`, `minor` or `major` | Increment that part of the latest version and prepare a stable release |

For a release, start on a clean `main` matching `origin/main`. The script
fetches tags, checks the exact commit passed CI and opens the commit list in
your Git editor. Candidate notes start after the previous tag. Stable notes
include all changes since the previous stable release, or all history for the
first stable release. Review the notes for sensitive details before signing.
Empty notes abort. Answering anything other than yes cancels the release.

After confirmation the script rechecks the checkout, signs the annotated tag
locally and pushes only that tag. The tag push starts the
[Release workflow](https://github.com/jcradock/hayward/actions/workflows/release.yml).
GoReleaser uses the tag body as Markdown release notes. Tags without a body
use the automatic changelog. Signing keys stay local. The workflow stops at a
draft and publication is a separate decision.

## Verify the draft

After pushing, `./script/release` waits for the Actions run for that exact tag
and commit. If the run succeeds, it calls the verifier automatically. You can
also run it independently for a draft or an existing release from RC2 onwards:

```sh
git fetch origin main --tags
./script/verify-release v0.1.0-rc.2
```

The verifier checks GitHub's tag signature result, matches the tag against
local Git and requires its commit to be on `origin/main`. It downloads exactly
five archives and the checksum manifest, verifies SHA-256 digests and compares
them with an independent GoReleaser build in a temporary clone. After all
five match, it runs the native binary's version and offline example checks.
Run on Linux or macOS with amd64 or arm64. Temporary files are cleaned up
and the current checkout and `dist/` stay untouched.

Review the notes in GitHub and publish the verified draft separately. Keep
the pre-release flag set for release candidates. If verification fails, leave
the draft unpublished and investigate before retrying.

## Recovery

- If signing succeeded but the push failed, verify the local tag with
  `git tag -v <tag>` and check its target and notes. If absent from the remote,
  retry with `git push --no-follow-tags origin refs/tags/<tag>`.
- For transient workflow failures, re-run the failed job in GitHub Actions.
  GoReleaser replaces the incomplete draft for that tag.
- For changes to code or notes after pushing, use a new version. Never move or
  delete a pushed tag. Remove a superseded unpublished draft separately.

Run `./script/test-release` to exercise the script offline with a temporary
signing key, local Git remote and stub GitHub CLI.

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

- **Private personal repository:** The `attest` job is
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
