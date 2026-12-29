import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { EOL, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { run } from '../action.mjs';

const env = {
  'INPUT_CLIENT-ID': '11111111-1111-1111-1111-111111111111',
  'INPUT_TENANT-ID': '22222222-2222-2222-2222-222222222222',
  INPUT_VAULT: 'example-vault',
  INPUT_SECRETS: 'REPORT_CLIENT_ID',
  ACTIONS_ID_TOKEN_REQUEST_URL: 'https://runner.example.invalid/token?job=42',
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'synthetic-request',
};

function job(t) {
  const dir = mkdtempSync(join(tmpdir(), 'korrigan-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const GITHUB_ENV = join(dir, 'env');
  const GITHUB_OUTPUT = join(dir, 'output');
  writeFileSync(GITHUB_ENV, `EXISTING=keep${EOL}`);
  writeFileSync(GITHUB_OUTPUT, '');
  return { ...env, GITHUB_ENV, GITHUB_OUTPUT };
}

function fixture(jobEnv, ...responses) {
  const masks = [];
  const notices = [];
  const delays = [];
  const calls = [];
  const request = async (url, options) => {
    calls.push({ url: String(url), options, masks: masks.length });
    const response = responses.shift();
    if (response instanceof Error) throw response;
    return response;
  };
  const write = line => (line.startsWith('::add-mask::') ? masks : notices).push(line);
  return {
    calls, masks, notices, delays,
    execute: overrides => run({ ...jobEnv, ...overrides }, request, write, ms => delays.push(ms)),
  };
}

const oidc = () => Response.json({ value: 'synthetic-assertion' });
const entra = () => Response.json({ access_token: 'synthetic-access' });

test('masks and exports only the requested secrets, preserving multiline values', async t => {
  const runner = job(t);
  const multiline = '  10%\r\n::warning::example\nEOF\nOTHER=value\n';
  const f = fixture(runner, oidc(), entra(), Response.json({ value: 'sample-id' }),
    Response.json({ value: multiline }),
    Response.json({ value: 'sample-auth' }));
  await f.execute({
    INPUT_SECRETS: ' REPORT_CLIENT_ID\r\n\nREPORT_CLIENT_SECRET\nREPORT_AUTHORIZATION\n',
  });
  let contents = readFileSync(runner.GITHUB_ENV, 'utf8');
  assert.ok(contents.startsWith(`EXISTING=keep${EOL}`));
  contents = contents.slice(contents.indexOf('\n') + 1);
  for (const [name, expected] of [
    ['REPORT_CLIENT_ID', 'sample-id'], ['REPORT_CLIENT_SECRET', multiline], ['REPORT_AUTHORIZATION', 'sample-auth'],
  ]) {
    const header = contents.slice(0, contents.indexOf(EOL));
    const [key, delimiter] = header.split('<<');
    assert.equal(key, name);
    assert.ok(delimiter && !expected.includes(delimiter));
    const entry = `${header}${EOL}${expected}${EOL}${delimiter}${EOL}`;
    assert.ok(contents.startsWith(entry));
    contents = contents.slice(entry.length);
  }
  assert.equal(contents, '');
  assert.equal(readFileSync(runner.GITHUB_OUTPUT, 'utf8'), '');
  assert.deepEqual(f.calls.map(c => c.masks), [0, 1, 2, 3, 4]);
  assert.deepEqual(f.masks, [
    '::add-mask::synthetic-assertion\n',
    '::add-mask::synthetic-access\n',
    '::add-mask::sample-id\n',
    '::add-mask::  10%25%0D%0A::warning::example%0AEOF%0AOTHER=value%0A\n',
    '::add-mask::sample-auth\n',
  ]);
  const [github, azure, ...reads] = f.calls;
  assert.equal(github.url, 'https://runner.example.invalid/token?job=42&audience=api%3A%2F%2FAzureADTokenExchange');
  assert.equal(github.options.headers.Authorization, 'Bearer synthetic-request');
  assert.equal(azure.url, `https://login.microsoftonline.com/${env['INPUT_TENANT-ID']}/oauth2/v2.0/token`);
  assert.equal(azure.options.method, 'POST');
  assert.deepEqual(Object.fromEntries(azure.options.body), {
    client_id: env['INPUT_CLIENT-ID'],
    grant_type: 'client_credentials',
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: 'synthetic-assertion',
    scope: 'https://vault.azure.net/.default',
  });
  assert.deepEqual(reads.map(c => c.url), ['report-client-id', 'report-client-secret', 'report-authorization']
    .map(name => `https://example-vault.vault.azure.net/secrets/${name}?api-version=7.4`));
  for (const read of reads) assert.equal(read.options.headers.Authorization, 'Bearer synthetic-access');
  for (const call of f.calls) assert.equal(call.options.redirect, 'error');
});

test('selects and masks string fields from one read, preserving the original whole value', async t => {
  const runner = job(t);
  const raw = ' { "accessKeyId":"sample", "secretAccessKey":"  %\\r\\n::warning::line", "other":"private" } ';
  const f = fixture(runner, oidc(), entra(), Response.json({ value: raw }), Response.json({ value: 'not JSON' }));
  await f.execute({ INPUT_SECRETS: [
    'AWS_ACCESS_KEY_ID=r2-credentials.accessKeyId', 'PLAIN', 'R2_CREDENTIALS',
    'AWS_SECRET_ACCESS_KEY=R2-Credentials.secretAccessKey',
  ].join('\n') });
  assert.deepEqual(f.calls.slice(2).map(call => new URL(call.url).pathname), ['/secrets/r2-credentials', '/secrets/plain']);
  assert.equal(f.calls[3].masks, 4);
  assert.deepEqual(f.masks.slice(2), [
    `::add-mask::${raw.replace('%', '%25')}\n`, '::add-mask::sample\n', '::add-mask::not JSON\n',
    '::add-mask::  %25%0D%0A::warning::line\n',
  ]);
  const contents = readFileSync(runner.GITHUB_ENV, 'utf8');
  const entries = [...contents.matchAll(/^(\w+)<<([-\w]+)\r?\n([\s\S]*?)\r?\n\2\r?$/gm)];
  assert.deepEqual(entries.map(([, name, , value]) => [name, value]), [
    ['AWS_ACCESS_KEY_ID', 'sample'], ['PLAIN', 'not JSON'], ['R2_CREDENTIALS', raw],
    ['AWS_SECRET_ACCESS_KEY', '  %\r\n::warning::line'],
  ]);
  assert.deepEqual(f.notices, []);
});

test('a field-only mapping never exports the composite or its other fields', async t => {
  const runner = job(t);
  const raw = JSON.stringify({ clientId: 'selected', clientSecret: 'unselected' });
  const f = fixture(runner, oidc(), entra(), Response.json({ value: raw }));
  await f.execute({ INPUT_SECRETS: 'CLIENT_ID=service-token.clientId' });
  assert.match(readFileSync(runner.GITHUB_ENV, 'utf8'), /^EXISTING=keep\r?\nCLIENT_ID<<([-\w]+)\r?\nselected\r?\n\1\r?\n$/);
  assert.deepEqual(f.masks.slice(2), [`::add-mask::${raw}\n`, '::add-mask::selected\n']);
  assert.deepEqual(f.notices, []);
});

test('field errors omit parser details and leave the entire environment unchanged', async t => {
  const runner = job(t);
  for (const value of ['private', 'null', '["private"]', '{"ClientId":"private"}',
    ...[null, 0, false, {}, ['private'], ' ', 'private\0', '\ud800'].map(clientId => JSON.stringify({ clientId }))]) {
    const f = fixture(runner, oidc(), entra(), Response.json({ value }));
    await assert.rejects(f.execute({ INPUT_SECRETS: 'CLIENT\nID=client.clientId' }), {
      message: /^Key Vault read for ID (expected a JSON object|returned a missing or invalid value)\.$/,
    });
    assert.deepEqual(f.notices, []);
    assert.equal(readFileSync(runner.GITHUB_ENV, 'utf8'), `EXISTING=keep${EOL}`);
  }
});

test('rejects unsafe inputs and missing runner settings before any request', async t => {
  const f = fixture(job(t));
  for (const [key, value] of [
    ['INPUT_CLIENT-ID', ''], ['INPUT_TENANT-ID', '../tenant'], ['INPUT_VAULT', 'other.invalid/path'],
    ['INPUT_SECRETS', ' \n'], ['INPUT_SECRETS', 'NAME=value'], ['INPUT_SECRETS', 'A\nA'],
    ['INPUT_SECRETS', 'GITHUB_ENV'], ['INPUT_SECRETS', 'NODE_OPTIONS'],
    ...['A=a.b.c', 'A=a.', 'A=.key', 'A=a.0', 'A=a.key[0]', 'A=../a.key', 'A=a.*', 'A=a.key=',
      'A\nA=b.c', 'GITHUB_ENV=a.b', 'NODE_OPTIONS=a.b', `A=${'a'.repeat(128)}.key`].map(line => ['INPUT_SECRETS', line]),
    ['GITHUB_ENV', ''], ['ACTIONS_ID_TOKEN_REQUEST_TOKEN', ''],
  ]) {
    await assert.rejects(f.execute({ [key]: value }), /Missing|Invalid|Duplicate|UUIDs|id-token: write/);
  }
  assert.equal(f.calls.length, 0);
});

test('retries each service independently and respects server delays without logging details', async t => {
  const runner = job(t);
  const now = Date.UTC(2026, 0, 1);
  t.mock.method(Date, 'now', () => now);
  const unavailable = new Response('private body', { status: 503, headers: { 'Retry-After': '3' } });
  const throttled = new Response('private body', {
    status: 429, headers: { 'Retry-After': new Date(now + 5000).toUTCString() },
  });
  const f = fixture(runner,
    new TypeError('private network failure'), oidc(),
    unavailable, entra(),
    throttled, new Response(null, { status: 408, headers: { 'x-ms-retry-after-ms': '2500' } }),
    Response.json({ value: 'sample-secret' }));
  await f.execute();

  assert.deepEqual(f.calls.map(c => c.masks), [0, 0, 1, 1, 2, 2, 2]);
  assert.deepEqual(f.calls.map(c => new URL(c.url).hostname), [
    'runner.example.invalid', 'runner.example.invalid',
    'login.microsoftonline.com', 'login.microsoftonline.com',
    'example-vault.vault.azure.net', 'example-vault.vault.azure.net', 'example-vault.vault.azure.net',
  ]);
  assert.equal(f.calls[3].options.body.get('client_assertion'), 'synthetic-assertion');
  assert.deepEqual(f.delays.slice(1), [3000, 5000, 2500]);
  assert.equal(f.notices.length, 4);
  assert.doesNotMatch(f.notices.join(''), /private|synthetic|https:|sample-secret/);
  assert.match(readFileSync(runner.GITHUB_ENV, 'utf8'), /sample-secret/);
});

test('bounds retries and renews timeouts even when a response body is interrupted', async t => {
  const runner = job(t);
  const interrupted = new Response(new ReadableStream({
    start(controller) { controller.error(new TypeError('connection reset')); },
  }));
  const f = fixture(runner, oidc(), entra(), Response.json({ value: 'first' }),
    new DOMException('timeout', 'TimeoutError'), interrupted,
    new Response(null, { status: 500, headers: { 'Retry-After': 'invalid' } }),
    new Response('private body', { status: 503 }));
  await assert.rejects(f.execute({ INPUT_SECRETS: 'FIRST\nSECOND' }), {
    message: 'Key Vault read for SECOND failed (HTTP 503).',
  });
  assert.equal(f.calls.length, 7);
  assert.equal(new Set(f.calls.slice(3).map(c => c.options.signal)).size, 4);
  assert.equal(f.delays.length, 3);
  for (const [i, ms] of f.delays.entries()) {
    assert.ok(ms >= 500 * 2 ** i && ms <= 1000 * 2 ** i);
  }
  assert.equal(readFileSync(runner.GITHUB_ENV, 'utf8'), `EXISTING=keep${EOL}`);
});

test('does not retry missing secrets or retry earlier than a long server delay', async t => {
  for (const status of [404, 429]) {
    const f = fixture(job(t), oidc(), entra(),
      new Response(null, { status, headers: { 'Retry-After': '61' } }));
    await assert.rejects(f.execute(), status === 404 ? /HTTP 404\)\.$/ : /longer than 60 seconds/);
    assert.equal(f.calls.length, 3);
    assert.deepEqual(f.delays, []);
  }
});

test('failed reads leave the job environment unchanged and omit private error details', async t => {
  const runner = job(t);
  await assert.rejects(fixture(runner, new Error('private details')).execute(), {
    message: 'GitHub OIDC request failed or timed out.',
  });
  await assert.rejects(fixture(runner, oidc(), new Response('private details', { status: 401 })).execute(), {
    message: 'Microsoft Entra token exchange failed (HTTP 401).',
  });
  const f = fixture(runner, oidc(), entra(), Response.json({ value: 'first' }),
    new Response('private details', { status: 403 }));
  await assert.rejects(f.execute({ INPUT_SECRETS: 'FIRST\nSECOND\nTHIRD' }), {
    message: 'Key Vault read for SECOND failed (HTTP 403).',
  });
  assert.equal(f.calls.length, 4);
  for (const response of [new Response('bad JSON'), Response.json({}), Response.json({ value: 'a\0b' })]) {
    await assert.rejects(fixture(runner, oidc(), entra(), response).execute(), /Key Vault read .*invalid/);
  }
  assert.equal(readFileSync(runner.GITHUB_ENV, 'utf8'), `EXISTING=keep${EOL}`);
});

test('fails without creating a replacement for a missing runner file', async t => {
  const runner = job(t);
  rmSync(runner.GITHUB_ENV);
  const f = fixture(runner, oidc(), entra(), Response.json({ value: 'sample' }));
  await assert.rejects(f.execute(), /Could not append secrets to GITHUB_ENV/);
  assert.equal(existsSync(runner.GITHUB_ENV), false);
});

test('the action entry point exits unsuccessfully without GitHub OIDC', t => {
  const main = fileURLToPath(new URL('../action.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [main], {
    env: { ...job(t), ACTIONS_ID_TOKEN_REQUEST_URL: '' }, encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /id-token: write/);
  assert.equal(result.stdout, '');
});
