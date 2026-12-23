import { randomUUID } from 'node:crypto';
import { appendFile, constants } from 'node:fs/promises';
import { EOL } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';

const maxRetries = 3;
const maxRetryDelay = 60_000;

class ActionError extends Error {}

function inputs(env) {
  function required(name) {
    const value = env[`INPUT_${name.toUpperCase()}`]?.trim();
    if (!value) throw new ActionError(`Missing input: ${name}.`);
    return value;
  }

  const client = required('client-id');
  const tenant = required('tenant-id');
  const vault = required('vault');
  const names = required('secrets').split('\n').map(line => line.trim()).filter(Boolean);
  if (!env.GITHUB_ENV) throw new ActionError('Missing GitHub environment file: GITHUB_ENV.');
  const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
  if (!uuid.test(client) || !uuid.test(tenant)) {
    throw new ActionError('Use UUIDs for client-id and tenant-id.');
  }
  if (!/^[a-z][a-z0-9-]{1,22}[a-z0-9]$/i.test(vault) || vault.includes('--')) {
    throw new ActionError('Invalid Azure Key Vault name.');
  }
  for (const name of names) {
    if (!/^[A-Z][A-Z0-9_]{0,126}$/.test(name) ||
        /^(?:GITHUB_|RUNNER_|ACTIONS_|INPUT_|PATH$|BASH_ENV$|ENV$|NODE_OPTIONS$)/.test(name)) {
      throw new ActionError('Invalid or reserved environment variable name in secrets.');
    }
  }
  if (new Set(names).size !== names.length) {
    throw new ActionError('Duplicate environment variable name in secrets.');
  }
  return { client, tenant, vault, names };
}

function oidcUrl(env) {
  const url = URL.parse(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if (url?.protocol !== 'https:' || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    throw new ActionError('GitHub OIDC is unavailable. Grant the job id-token: write.');
  }
  url.searchParams.set('audience', 'api://AzureADTokenExchange');
  return url;
}

function retryAfterMs(headers) {
  const azure = headers.get('x-ms-retry-after-ms');
  const retryAfter = headers.get('retry-after');
  const milliseconds = /^\d+$/.test(azure) ? Number(azure) : 0;
  const delay = /^\d+$/.test(retryAfter)
    ? Number(retryAfter) * 1000
    : Date.parse(retryAfter) - Date.now();
  return Math.max(milliseconds, delay || 0);
}

export async function run(env, request, write, wait = sleep) {
  const { client, tenant, vault, names } = inputs(env);

  async function requestJson(label, url, options) {
    for (let retry = 0; ; retry++) {
      let response;
      try {
        response = await request(url, {
          ...options,
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
        if (response.ok) return await response.json();
      } catch (error) {
        if (error instanceof SyntaxError) throw new ActionError(`${label} returned invalid JSON.`);
        if (!(error instanceof TypeError) && !['TimeoutError', 'AbortError'].includes(error.name)) {
          throw new ActionError(`${label} request failed or timed out.`);
        }
        // A transport failure can also interrupt the body after a successful status.
        response = undefined;
      }

      const status = response?.status;
      const failure = status ? `${label} failed (HTTP ${status}).` : `${label} request failed or timed out.`;
      await response?.body?.cancel();
      if (retry === maxRetries || (status && status !== 408 && status !== 429 && status < 500)) {
        throw new ActionError(failure);
      }

      const backoff = Math.round((500 + Math.random() * 500) * 2 ** retry);
      const delay = Math.max(backoff, response ? retryAfterMs(response.headers) : 0);
      if (delay > maxRetryDelay) {
        throw new ActionError(`${failure} Server requested a delay longer than ${maxRetryDelay / 1000} seconds.`);
      }
      await write(`${failure} Retrying in ${delay} ms (${retry + 1}/${maxRetries}).\n`);
      await wait(delay);
    }
  }

  async function readMasked(label, url, options, field) {
    const data = await requestJson(label, url, options);
    const value = data?.[field];
    if (typeof value !== 'string' || !value.trim() || value.includes('\0')) {
      throw new ActionError(`${label} returned a missing or invalid value.`);
    }
    const escaped = value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
    await write(`::add-mask::${escaped}\n`);
    return value;
  }

  const assertion = await readMasked('GitHub OIDC', oidcUrl(env), {
    headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  }, 'value');
  const token = await readMasked('Microsoft Entra token exchange',
    `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
      method: 'POST',
      body: new URLSearchParams({
        client_id: client,
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: assertion,
        scope: 'https://vault.azure.net/.default',
      }),
    }, 'access_token');

  const entries = [];
  for (const name of names) {
    const secret = name.toLowerCase().replaceAll('_', '-');
    const value = await readMasked(`Key Vault read for ${name}`,
      `https://${vault}.vault.azure.net/secrets/${secret}?api-version=7.4`, {
        headers: { Authorization: `Bearer ${token}` },
      }, 'value');
    let delimiter = randomUUID();
    while (value.includes(delimiter)) delimiter = randomUUID();
    entries.push(`${name}<<${delimiter}${EOL}${value}${EOL}${delimiter}${EOL}`);
  }

  // Append only to the runner's existing file, after all reads and masks succeed.
  await appendFile(env.GITHUB_ENV, entries.join(''), {
    flag: constants.O_WRONLY | constants.O_APPEND,
  }).catch(() => {
    throw new ActionError('Could not append secrets to GITHUB_ENV.');
  });
}

if (import.meta.main) {
  try {
    await run(process.env, fetch, promisify(process.stdout.write.bind(process.stdout)));
  } catch (error) {
    // Unexpected exceptions can contain URLs, credentials, or response bodies.
    console.error(error instanceof ActionError ? error.message : 'Korrigan action failed.');
    process.exitCode = 1;
  }
}
