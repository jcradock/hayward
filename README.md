# Hayward

**See who would gain or lose GitHub access before you make a change.**

Hayward is an open-source CLI and GitHub Action for managing organisation members, teams and repository access in YAML. Import your existing organisation, edit the YAML and run `hayward plan` to preview the impact. Only `hayward apply` writes to GitHub.

Adding Bob to Engineering looks like one membership change. In this example, it also gives him admin access to three repositories.

![Hayward previews Bob gaining admin on api, billing and deploy through Engineering](docs/demo.gif)

[Walk through the example](docs/access-review.md) or run it from a source checkout with Go installed. The demo uses a simulated GitHub organisation and needs no credentials.

```sh
go test -v ./cmd/hayward -run '^TestReadmeDemo$' -count=1
```

## Install

**Release binary:** download the archive for Linux, macOS, or Windows from [GitHub Releases](https://github.com/jcradock/hayward/releases), extract `hayward`, and place it on your `PATH`. Checksums are published in `checksums.txt` (and public releases include GitHub build provenance attestations).

**Go:** install from source using the Go version in [go.mod](go.mod):

```sh
go install github.com/jcradock/hayward/cmd/hayward@latest
```

## Quick start

Export a `GITHUB_TOKEN` with `read:org` and `repo` scopes (start with an organisation owner's account; see [GitHub permissions](docs/configuration.md#github-permissions) for GitHub Apps, fine-grained tokens, and write scopes).

```sh
export GITHUB_TOKEN="$(gh auth token --hostname github.com)"

hayward import --org acme      # Export existing access into hayward.yaml
hayward validate               # Check syntax offline (no token needed)
hayward plan                   # Preview drift (read-only)
hayward audit --user alice     # Inspect one user's observed access (read-only)
hayward audit --repo payments  # Inspect one repository's observed access (read-only)
```

Import writes to `hayward.yaml` by default (use `--output path/to/file.yaml` to choose another path, or `--output -` for stdout) and refuses to overwrite an existing file.

**Review the preview before applying.** Declared sections are authoritative by default. To [adopt Hayward incrementally](docs/configuration.md#management-modes-and-removals), set `management.teams: partial` to manage selected teams, set `management.repositories: partial` to manage selected grants, or override individual repositories with `repositories.<name>.management`. Hayward enforces the full roster of each declared team by default; set `teams.<slug>.management.members: unmanaged` to leave an externally controlled roster untouched.

When you are ready to make the reviewed changes, run `hayward apply --verify` to apply them and check the result. Runs stop before writing if changes exceed `--max-changes` (25) or `--max-removals` (10), or if any change is blocked.

## Example configuration

Use [hayward.schema.json](hayward.schema.json) for editor completion and validation.

```yaml
version: 1
organization: acme

members:
  alice: {role: admin, id: 123456}
  bob: {}

teams:
  engineering:
    name: Engineering
    maintainers: [alice]
    members: [bob]

defaults:
  repositories:
    teams: {engineering: read}

repositories:
  api:
    teams: {engineering: write}
    collaborators:
      guest: read
      contractor: {permission: write, expires: 2027-03-01}
  private-tools:
    teams: {engineering: none}
```

See [examples/hayward.yaml](examples/hayward.yaml) for a minimal starter and [examples/worked/README.md](examples/worked/README.md) for a multi-file setup.

## GitHub Actions

Use Hayward in a trusted workflow (such as a schedule or default-branch push) to check for access drift. Pass an organisation-authorised token through `token` and pin the action to a reviewed commit SHA. On untrusted pull requests, run `hayward validate` offline without secrets.

```yaml
name: Access drift check

on:
  schedule:
    - cron: '0 8 * * 1-5'
  workflow_dispatch:

permissions: {}

concurrency:
  group: hayward-acme
  cancel-in-progress: false

jobs:
  access:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: jcradock/hayward@<commit SHA>
        with:
          token: ${{ secrets.HAYWARD_TOKEN }}
          config: hayward.yaml
          strict: true
```

## Documentation

- [Configuration and permissions](docs/configuration.md): YAML reference, split files, management modes, token scopes, and limits.
- [Worked multi-file example](examples/worked/README.md): split configuration and staged adoption walkthrough.
- [CLI reference](docs/cli.md): flags, effective access previews, `--json` output, and terminal formatting.
- [Safety guarantees](docs/safety.md): owner protection, removal limits, and dependency handling.
- [Visibility and auth diagnostics](docs/visibility.md): partial-visibility checks and permission error fixes.
- [Releasing and development](docs/releasing.md): local checks, signed releases, and verification.
- [Security](SECURITY.md), [Licence](LICENSE) (MIT), and [Third-party notices](THIRD_PARTY_NOTICES.md).
