# Which repositories would a new team member be able to administer?

A pull request adds Bob to Engineering. Bob already belongs to the organisation. The only change in the team definition is one line.

```diff
 teams:
   engineering:
+    members: [bob]
     maintainers:
       - alice
```

The reviewer needs to know what Engineering can do. In this fictional organisation the team has admin access to three repositories. None of their definitions changed, so none appears in the diff.

## Read the plan

Here is an excerpt from the [simulated example](../cmd/hayward/demo_test.go).

```text
CHANGE (1: +1 add, ~0 modify, -0 remove)
  + add bob to team engineering

EFFECTIVE ACCESS (1 person, 3 repositories; 3 known admin paths)
  bob: gains admin on 3 repositories (api, billing, deploy) via team:engineering [known admin path]
```

If Bob only needs to push to the API, stop here. Look for a team with write access to that repository and preview that membership instead. A limit on the number of changes alone would miss the problem. This plan has just one.

Hayward projects access from the grants visible to the token. Organisation base permissions and organisation roles are outside this calculation. Check the [visibility limits](visibility.md) before relying on the result.

## Try a change without applying it

With [Hayward installed and authenticated](../README.md#quick-start), work in a private, empty directory. The exported files may contain sensitive membership and repository information.

```sh
hayward import --org acme
cp hayward.yaml proposed.yaml
```

Replace `acme` with your organisation. Edit the copy, keeping the team's existing members. Compare both configurations against the same live snapshot.

```sh
hayward plan --base-config hayward.yaml --config proposed.yaml
```

The [base comparison](cli.md#comparing-against-a-base-configuration---base-config) separates the proposal from changes that were already outstanding. Both commands only read from GitHub. For a scheduled drift check, see the [GitHub Action example](../README.md#github-actions).

## Where Hayward fits

- If you already manage teams with the [Terraform GitHub provider](https://registry.terraform.io/providers/integrations/github/latest/docs), keep a single writer for each grant. Hayward can import a snapshot and preview an alternative in YAML without a Terraform state file.
- [Safe Settings](https://github.com/github/safe-settings) is a GitHub App for enforcing repository settings. Hayward runs on demand and focuses on membership and access.
- [Peribolos](https://docs.prow.k8s.io/docs/components/cli-tools/peribolos/) also manages GitHub organisations declaratively. To evaluate Hayward alongside it, compare how each presents the effect of a team change on individual people and repositories.
