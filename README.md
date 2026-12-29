# Korrigan

Korrigan loads Azure Key Vault secrets as environment variables for all
subsequent steps in the same GitHub Actions job.
It exchanges a GitHub OpenID Connect (OIDC) token for a short-lived Azure
access token. You don't need the Korrigan service, Azure CLI, or a client secret.

## Load secrets for a job

Configure a Microsoft Entra federated credential for GitHub's issuer
`https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`,
and the exact subject for your repository and protected `report` environment.
Grant the identity `Key Vault Secrets User` only on the required secrets or
on a dedicated vault. Store the client ID, tenant ID, and vault name as
GitHub environment variables under **Settings > Environments > report**.

Copy the `uses:` line from a reviewed
[Korrigan release](https://github.com/yoannchaudet/korrigan-action/releases)
to replace the line with `FULL_COMMIT_SHA`.

```yaml
on: workflow_dispatch
permissions: {}

jobs:
  report:
    runs-on: ubuntu-latest
    environment: report
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yoannchaudet/korrigan-action@FULL_COMMIT_SHA
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          vault: ${{ vars.AZURE_VAULT_NAME }}
          secrets: |
            REPORT_CLIENT_ID
            REPORT_CLIENT_SECRET
            REPORT_AUTHORIZATION
      - run: ./scripts/report.sh
```

Use UUIDs for both IDs and a vault name, not a URL, in public Azure.
List one uppercase variable per line. For example, `REPORT_CLIENT_ID`
reads the latest version of `report-client-id`. Korrigan masks each value
and appends the requested variables to `GITHUB_ENV` only after all reads
succeed. It doesn't export authentication tokens or set action outputs.

### Select fields from a JSON credential

Use `VARIABLE=secret-name.field` to load one top-level string field.
Pin a release that supports field selection. Version `v1.0.0` only accepts
whole secrets.

```yaml
secrets: |
  AWS_ACCESS_KEY_ID=r2-credentials.accessKeyId
  AWS_SECRET_ACCESS_KEY=r2-credentials.secretAccessKey
  REPORT_CLIENT_ID=report-client.clientId
  REPORT_CLIENT_SECRET=report-client.clientSecret
  REPORT_AUTHORIZATION
```

A bare `R2_CREDENTIALS` still loads the original `r2-credentials` string
without parsing it. You can request it alongside either field. Each action
invocation reads one version per secret and masks the raw value and each
selected field before exporting any variables. Selecting a field doesn't
restrict the identity's access to the rest of the secret.

Destination variables must be unique. Secret names ignore case. Field
names match case exactly and use `[A-Za-z_][A-Za-z0-9_]*`. Nested paths
and array indexes aren't supported. Invalid selectors, malformed JSON,
and missing, nonstring, blank, or NUL-containing fields fail the action
without appending any variables to `GITHUB_ENV`.

### Request timeouts and retries

Each GitHub OIDC, Microsoft Entra, and Key Vault request has a 30-second
timeout per attempt. Korrigan retries network failures, timeouts, and HTTP
`408`, `429`, and `5xx` responses up to three times with exponential backoff
and jitter. It honors `Retry-After` and `x-ms-retry-after-ms` but fails if
the server requests a wait longer than 60 seconds. Other HTTP errors, such
as `403` and `404`, fail immediately.

## Choose what to trust

Grant `id-token: write` to the job, not the workflow. Every step in that job
can request an OIDC token. The environment subject doesn't identify a specific
workflow or job: other workflows that can use the same environment can also
authenticate. Restrict deployment branches and require approval for `report`.

Load secrets immediately before you need them. Every later step, including
cleanup actions, can read them. Masking limits what appears in logs, not
who can read the values. Run only reviewed actions and scripts in this job.
Keep untrusted pull request code in a separate job without OIDC permissions.

## Test offline

Run `node --test` with Node.js 24. The tests use synthetic responses
and don't contact GitHub or Azure.

## Update Korrigan

Pin the full commit SHA of an immutable release, not an untagged commit
on `main`. To get update pull requests, add the `github-actions` entry from
[Korrigan's Dependabot configuration](https://github.com/yoannchaudet/korrigan-action/blob/main/.github/dependabot.yml)
to `.github/dependabot.yml` in the repository that uses Korrigan.
Before merging, review the changes and check that the proposed SHA matches
the release. The version comment alone doesn't enforce this.

## Publish a release

After you merge your changes into `main`, open **Actions > Test and release >
Run workflow**. Select `main`, enter an unused version such as `v1.0.0`,
and select **Run workflow**. Use a patch version for fixes, a minor version
for compatible features, and a major version for breaking changes.

The workflow tests the selected commit, publishes an immutable release,
and verifies its attestation. The release notes include the pinned `uses:`
line. Pushes and pull requests only run tests.

If a release has a problem, warn users in the release notes and publish
a fix under a new version. Don't move or reuse the tag.
