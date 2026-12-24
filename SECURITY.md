# Security Policy

## Supported versions

Hayward has not yet published a stable public release. Security fixes target
the `main` branch and will apply to tagged releases once published.

## Reporting a vulnerability

Please **do not** report suspected security vulnerabilities in public GitHub
issues, pull requests or discussions.

A private vulnerability reporting channel is not yet configured for this
repository. Before making this repository public, the maintainer should enable
GitHub Private Vulnerability Reporting (or designate an approved private
contact) and update this section with the active reporting instructions.

When submitting a report through an active private channel, please include:

- The Hayward commit SHA or version affected.
- The CLI flags, GitHub Action inputs or a minimal sanitised YAML configuration
  needed to reproduce the issue.
- The observed behaviour, the expected behaviour and any unexpected GitHub API
  endpoints or permission scopes involved.
- Your assessment of the potential impact.

Never include live GitHub tokens, credentials or private organisation data in a
vulnerability report.

## Security model and scope

Hayward manages privileged GitHub organisation access. The following areas are
in scope for security reports:

- **Write gating and guardrails:** Any GitHub write occurring without `--apply`
  (or `apply: true` in `action.yml`), bypassing `--max-changes` or
  `--max-removals`, or proceeding past blocked changes.
- **Least-privilege API access:** Unexpected network destinations, endpoints or
  required scopes during offline validation (`--validate`), import or preview.
- **Configuration loading:** Path traversal or file reads outside the main
  configuration directory via `include`, or YAML validation bypasses.
- **Credential handling:** Token disclosure in CLI output, error messages,
  reports or GitHub Actions step summaries.
- **Dependencies:** Known vulnerabilities in Hayward's Go dependencies or
  composite GitHub Action setup.

The following are outside scope and remain the operator's responsibility:

- Intended removals or permission changes resulting from applying an
  authoritative configuration that omits existing members, teams or grants.
- Over-scoped GitHub tokens or exposing privileged tokens to untrusted
  workflows (such as forked pull requests or `pull_request_target`).
- GitHub API availability, permissions enforcement or rate-limit behaviour.

## Disclosure

Reports are reviewed by the maintainer as time permits. Please allow reasonable
time for investigation and a fix before disclosing details publicly.
