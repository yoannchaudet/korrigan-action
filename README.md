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

Replace `FULL_COMMIT_SHA` with a reviewed commit of this action.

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
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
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
